import pytest

from fda_sbom.model import Component, Confidence, Provenance
from fda_sbom.normalize import identity_key, merge


def prov(source: str, detail: str) -> Provenance:
    return Provenance(source=source, detail=detail, confidence=Confidence.parsed)


def comp(name: str, version: str = "unknown", detail: str = "a.json", **kw) -> Component:
    return Component(name=name, version=version, provenance=[prov("manifest", detail)], **kw)


def test_name_variants_dedupe():
    merged, conflicts = merge([
        comp("OpenSSL"),
        comp("openssl"),
        comp("pkg:generic/openssl@1.1.1k"),
    ])
    assert len(merged) == 1
    assert merged[0].id == identity_key("OpenSSL", None, [])
    assert conflicts == []


def test_purl_in_identifiers_dedupes_with_plain_name():
    merged, _ = merge([
        comp("OpenSSL"),
        comp("OpenSSL library", identifiers=["pkg:generic/openssl@1.1.1k"]),
    ])
    assert len(merged) == 1


def test_identity_key_prefers_cpe_name():
    key = identity_key("Some Name", None, ["cpe:2.3:a:openssl:openssl:1.1.1k:*:*:*:*:*:*:*"])
    assert key == "openssl"


def test_version_conflict_reported():
    merged, conflicts = merge([
        comp("openssl", "1.1.1k", detail="a.json"),
        comp("OpenSSL", "1.1.1l", detail="b.json"),
    ])
    assert len(merged) == 1
    assert merged[0].version == "unknown"
    assert len(conflicts) == 1
    assert conflicts[0].component_id == merged[0].id
    assert conflicts[0].versions == {"1.1.1k": "a.json", "1.1.1l": "b.json"}
    assert "version" in merged[0].unknown_fields


def test_known_fills_unknown():
    merged, conflicts = merge([
        comp("openssl", "unknown", detail="a.json"),
        comp("openssl", "1.1.1k", detail="b.json", producer="OpenSSL Project"),
    ])
    assert merged[0].version == "1.1.1k"
    assert merged[0].producer == "OpenSSL Project"
    assert conflicts == []


def test_same_version_is_not_conflict():
    merged, conflicts = merge([comp("zlib", "1.2.13"), comp("zlib", "1.2.13", detail="b")])
    assert merged[0].version == "1.2.13"
    assert conflicts == []


def test_provenance_merged():
    merged, _ = merge([comp("openssl", detail="a.json"), comp("openssl", detail="b.json")])
    assert [p.detail for p in merged[0].provenance] == ["a.json", "b.json"]


def test_failed_lookup_not_replaced():
    a = comp("openssl")
    a.lookup_status = {"vuln": "failed", "support": "not_run"}
    b = comp("openssl", detail="b")
    b.lookup_status = {"vuln": "ok", "support": "ok"}
    merged, _ = merge([a, b])
    assert merged[0].lookup_status["vuln"] == "failed"
    assert merged[0].lookup_status["support"] == "ok"


def test_purl_namespace_kept_in_key():
    merged, conflicts = merge([
        comp("pkg:npm/@types/node@1.0.0"),
        comp("pkg:npm/node@2.0.0"),
        comp("pkg:maven/org.a/core@1"),
        comp("pkg:maven/org.b/core@2"),
    ])
    assert len(merged) == 4
    assert conflicts == []


def test_purl_percent_decoded():
    assert identity_key("pkg:npm/%40types/node", None, []) == identity_key(
        "pkg:npm/@types/node", None, []
    )


def test_purl_version_conflicts_with_explicit_version():
    merged, conflicts = merge([
        comp("pkg:generic/openssl@1.1.1k", detail="a.json"),
        comp("openssl", "1.1.1l", detail="b.json"),
    ])
    assert len(merged) == 1
    assert merged[0].version == "unknown"
    assert conflicts[0].versions == {"1.1.1k": "a.json", "1.1.1l": "b.json"}


def test_identifier_purl_version_conflicts_and_agreement():
    _, conflicts = merge([
        comp("openssl", "1.1.1l", identifiers=["pkg:generic/openssl@1.1.1k"]),
    ])
    assert set(conflicts[0].versions) == {"1.1.1k", "1.1.1l"}
    merged, conflicts = merge([
        comp("pkg:generic/openssl@1.1.1k"),
        comp("openssl", "1.1.1k", detail="b.json"),
    ])
    assert merged[0].version == "1.1.1k"
    assert conflicts == []


def test_display_name_prefers_non_purl():
    merged, _ = merge([comp("pkg:generic/openssl@1.1.1k"), comp("OpenSSL", detail="b")])
    assert merged[0].name == "OpenSSL"
    merged, _ = merge([comp("pkg:generic/openssl@1.1.1k")])
    assert merged[0].name == "openssl"


def test_empty_key_falls_back_to_raw_name():
    merged, _ = merge([comp("日本語"), comp("中文"), comp("+++"), comp("---")])
    assert len(merged) == 4
    assert all(m.id for m in merged)
    assert identity_key("日本語", None, []) != identity_key("中文", None, [])


def test_display_name_from_scoped_purl():
    merged, _ = merge([comp("pkg:npm/@types/node@1.0.0")])
    assert merged[0].name == "node"


def test_display_name_from_qualifier_purl():
    merged, _ = merge([comp("pkg:maven/a/core?type=jar")])
    assert merged[0].name == "core"


def test_display_name_from_cpe_name():
    merged, _ = merge([comp("cpe:2.3:a:openssl:openssl:1.1.1k:*:*:*:*:*:*:*")])
    assert merged[0].name == "openssl"
    assert merged[0].version == "1.1.1k"


# ---- separators collapse to one hyphen and are never deleted

def test_separator_variants_dedupe_to_one_component():
    merged, conflicts = merge([comp("Foo_Bar"), comp("foo.bar"), comp("foo-bar"), comp("FOO  BAR")])
    assert len(merged) == 1 and conflicts == []


def test_names_that_differ_only_in_where_the_hyphens_fall_stay_distinct():
    merged, _ = merge([comp("pkg-1-10"), comp("pkg-11-0")])
    assert len(merged) == 2
    assert identity_key("pkg-1-10", None, []) != identity_key("pkg-11-0", None, [])


def test_a_name_with_and_without_a_separator_is_distinct():
    assert identity_key("lib-ssl", None, []) != identity_key("libssl", None, [])


def _generated_names(half):
    return [f"pkg-{i // 100}-{i % 100}" for i in range(half)] + [f"lib{i}-{i + 7}" for i in range(half)]


def test_five_thousand_generated_names_produce_no_false_merges():
    names = _generated_names(2_500)
    assert len(set(names)) == 5_000
    merged, conflicts = merge([comp(n, "1.0") for n in names])
    assert len(merged) == 5_000 and conflicts == []


@pytest.mark.slow
def test_twenty_thousand_generated_names_produce_no_false_merges():
    names = _generated_names(10_000)
    assert len(set(names)) == 20_000
    merged, conflicts = merge([comp(n, "1.0") for n in names])
    assert len(merged) == 20_000 and conflicts == []


def test_purl_path_segments_use_the_same_separator_rule():
    assert identity_key("x", None, ["pkg:pypi/Foo_Bar@1"]) == identity_key("foo-bar", None, [])
    assert identity_key("x", None, ["pkg:npm/pkg-1-10@1"]) != identity_key("x", None, ["pkg:npm/pkg-11-0@1"])
