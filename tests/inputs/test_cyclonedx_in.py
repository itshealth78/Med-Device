import json
from pathlib import Path

import pytest

from fda_sbom.inputs.cyclonedx_in import parse_sbom
from fda_sbom.inputs.errors import UnsupportedFormat
from fda_sbom.model import Confidence, Reason
from fda_sbom.normalize import identity_key, merge

FIXTURES = Path(__file__).parent.parent / "fixtures"


def _by_name(components):
    return {c.name: c for c in components}


def test_cyclonedx_components_loaded():
    comps = parse_sbom(FIXTURES / "sample.cdx.json")
    assert len(comps) == 3
    c = _by_name(comps)
    assert c["openssl"].version == "3.0.13"
    assert c["openssl"].identifiers == ["pkg:generic/openssl@3.0.13"]
    assert c["openssl"].producer == "OpenSSL Project"
    assert c["openssl"].licenses == ["Apache-2.0"]
    assert c["openssl"].hashes[0].algorithm == "SHA-256"
    prov = c["zlib"].provenance[0]
    assert prov.source == "existing_sbom"
    assert prov.detail == "sample.cdx.json"
    assert prov.confidence == Confidence.parsed


def test_cyclonedx_dependencies_use_identity_keys():
    c = _by_name(parse_sbom(FIXTURES / "sample.cdx.json"))
    openssl = identity_key("openssl", None, ["pkg:generic/openssl@3.0.13"])
    zlib = identity_key("zlib", None, ["pkg:generic/zlib@1.3.1"])
    assert c["device-app"].depends_on == [openssl, zlib]
    assert c["openssl"].depends_on == [zlib]


def test_spdx_components_loaded():
    comps = parse_sbom(FIXTURES / "sample.spdx.json")
    assert len(comps) == 3
    c = _by_name(comps)
    assert c["openssl"].version == "3.0.13"
    assert c["openssl"].identifiers == ["pkg:generic/openssl@3.0.13"]
    assert c["openssl"].producer == "OpenSSL Project"
    assert c["openssl"].licenses == ["Apache-2.0"]
    assert c["zlib"].licenses == []
    assert c["openssl"].provenance[0].source == "existing_sbom"
    assert c["openssl"].provenance[0].confidence == Confidence.parsed
    openssl = identity_key("openssl", None, ["pkg:generic/openssl@3.0.13"])
    zlib = identity_key("zlib", None, [])
    assert c["zlib"].depends_on == []
    assert c["device-app"].depends_on == [openssl, zlib]


def test_unsupported_format_raises(tmp_path):
    p = tmp_path / "parts.csv"
    p.write_text("name,version\nfoo,1.0\n")
    with pytest.raises(UnsupportedFormat):
        parse_sbom(p)


def test_missing_version_becomes_unknown(tmp_path):
    p = tmp_path / "nov.cdx.json"
    p.write_text(json.dumps({
        "bomFormat": "CycloneDX",
        "components": [{"type": "library", "name": "mystery"}],
    }))
    (comp,) = parse_sbom(p)
    assert comp.version == "unknown"
    assert comp.unknown_fields["version"].reason == Reason.unknown


def test_malformed_json_raises_not_crashes(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text('{"bomFormat": "CycloneDX", "components": [')
    with pytest.raises(UnsupportedFormat):
        parse_sbom(p)


@pytest.mark.parametrize("body", [
    "[]",
    '{"components": [{"name": "x"}]}',
    '"just a string"',
])
def test_hostile_shapes_raise_unsupported(tmp_path, body):
    p = tmp_path / "x.json"
    p.write_text(body)
    with pytest.raises(UnsupportedFormat):
        parse_sbom(p)


def test_binary_file_raises(tmp_path):
    p = tmp_path / "x.bin"
    p.write_bytes(b"\xff\xfe\x00\x01")
    with pytest.raises(UnsupportedFormat):
        parse_sbom(p)


def _write(tmp_path, doc, name="t.cdx.json"):
    p = tmp_path / name
    p.write_text(json.dumps(doc))
    return p


def _cdx(components, **extra):
    return {"bomFormat": "CycloneDX", "components": components, **extra}


def test_nested_cyclonedx_components_imported(tmp_path):
    p = _write(tmp_path, _cdx([
        {"name": "parent", "version": "1", "components": [
            {"name": "child", "version": "2", "components": [
                {"name": "grandchild", "version": "3"}]}]},
        {"name": "sibling", "version": "4"},
    ]))
    comps = parse_sbom(p)
    assert [c.name for c in comps] == ["parent", "child", "grandchild", "sibling"]


def test_deep_nesting_is_depth_limited_not_a_crash(tmp_path):
    node = {"name": "leaf", "version": "1"}
    for i in range(60):
        node = {"name": f"n{i}", "version": "1", "components": [node]}
    comps = parse_sbom(_write(tmp_path, _cdx([node])))
    assert len(comps) == 21  # root plus MAX_DEPTH levels of nesting


def test_cyclic_dependency_graph_does_not_hang(tmp_path):
    p = _write(tmp_path, _cdx(
        [{"bom-ref": "a", "name": "a", "version": "1", "components": [
            {"bom-ref": "a", "name": "a-inner", "version": "1"}]},
         {"bom-ref": "b", "name": "b", "version": "1"}],
        dependencies=[{"ref": "a", "dependsOn": ["a", "b"]},
                      {"ref": "b", "dependsOn": ["a"]}],
    ))
    comps = parse_sbom(p)
    assert len(comps) == 3


def test_spdx_noassertion_version_becomes_unknown(tmp_path):
    p = _write(tmp_path, {"spdxVersion": "SPDX-2.3",
                          "packages": [{"SPDXID": "SPDXRef-x", "name": "x",
                                        "versionInfo": "NOASSERTION"}]}, "t.spdx.json")
    (comp,) = parse_sbom(p)
    assert comp.version == "unknown"
    assert comp.unknown_fields["version"].reason == Reason.unknown


def test_nameless_component_gets_placeholder_and_others_load(tmp_path):
    p = _write(tmp_path, _cdx([
        {"bom-ref": "ref-1", "version": "1"},
        {"name": "", "version": "1", "purl": "pkg:generic/zed@1"},
        {"version": "1"},
        {"name": "ok", "version": "2"},
    ]))
    comps = parse_sbom(p)
    assert [c.name for c in comps] == ["unnamed-t-cdx-0", "pkg:generic/zed@1", "unnamed-t-cdx-2", "ok"]
    for c in comps[:3]:
        assert c.unknown_fields["name"].reason == Reason.unknown
        assert c.unknown_fields["name"].justification
    assert "name" not in comps[3].unknown_fields


def test_numeric_version_coerced(tmp_path):
    (comp,) = parse_sbom(_write(tmp_path, _cdx([{"name": "n", "version": 3}])))
    assert comp.version == "3"
    assert "version" not in comp.unknown_fields


def test_bad_hash_entries_skipped(tmp_path):
    p = _write(tmp_path, _cdx([{"name": "n", "version": "1", "hashes": [
        {"alg": "SHA-256"}, {"content": "abc"},
        {"alg": "SHA-1", "content": "def"}]}]))
    (comp,) = parse_sbom(p)
    assert [(h.algorithm, h.value) for h in comp.hashes] == [("SHA-1", "def")]


def test_malformed_cyclonedx_entry_becomes_placeholder(tmp_path):
    comps = parse_sbom(_write(tmp_path, _cdx([42, {"name": "ok", "version": "1"}])))
    assert [c.name for c in comps] == ["unnamed-t-cdx-0", "ok"]
    assert comps[0].unknown_fields["name"].justification == "malformed entry in source"


def test_malformed_spdx_entry_becomes_placeholder(tmp_path):
    p = _write(tmp_path, {"spdxVersion": "SPDX-2.3", "packages": [{"name": 5}, "x"]},
               "s.spdx.json")
    comps = parse_sbom(p)
    assert [c.name for c in comps] == ["unnamed-s-spdx-0", "unnamed-s-spdx-1"]
    assert comps[0].unknown_fields["name"].reason == Reason.unknown
    assert comps[1].unknown_fields["name"].justification == "malformed entry in source"


def test_wrong_shaped_optional_fields_treated_as_absent(tmp_path):
    p = _write(tmp_path, _cdx([{"name": "n", "version": True, "supplier": "acme",
                                "hashes": "nope", "licenses": {"a": 1}}]))
    (comp,) = parse_sbom(p)
    assert comp.name == "n"
    assert comp.version == "unknown"
    assert comp.unknown_fields["version"].reason == Reason.unknown
    assert comp.producer is None
    assert comp.hashes == [] and comp.licenses == []


def test_nameless_components_in_different_files_stay_distinct(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    a = parse_sbom(_write(tmp_path / "a", _cdx([{"version": "1"}]), "one.cdx.json"))
    b = parse_sbom(_write(tmp_path / "b", _cdx([{"version": "1"}]), "two.cdx.json"))
    merged, _ = merge(a + b)
    assert len(merged) == 2


def test_non_list_components_is_flagged_not_empty(tmp_path):
    (comp,) = parse_sbom(_write(tmp_path, _cdx("nope")))
    assert comp.name == "unnamed-t-cdx-0"
    assert comp.unknown_fields["name"].justification == "malformed entry in source"


def test_non_list_spdx_packages_is_flagged_not_empty(tmp_path):
    p = _write(tmp_path, {"spdxVersion": "SPDX-2.3", "packages": "x"}, "s.spdx.json")
    (comp,) = parse_sbom(p)
    assert comp.unknown_fields["name"].justification == "malformed entry in source"


def test_non_list_nested_components_is_flagged(tmp_path):
    comps = parse_sbom(_write(tmp_path, _cdx([{"name": "p", "version": "1", "components": "x"}])))
    assert [c.name for c in comps] == ["p", "unnamed-t-cdx-1"]
    assert comps[1].unknown_fields["name"].justification == "malformed entry in source"


def test_non_list_dependencies_and_relationships_do_not_crash(tmp_path):
    cdx = parse_sbom(_write(tmp_path, _cdx([{"name": "a", "version": "1"}], dependencies="x")))
    assert [c.name for c in cdx] == ["a"]
    spdx = parse_sbom(_write(tmp_path, {"spdxVersion": "SPDX-2.3", "relationships": 5,
                                        "packages": [{"name": "a", "versionInfo": "1"}]},
                             "s.spdx.json"))
    assert [c.name for c in spdx] == ["a"]


def _assert_no_secrets(components):
    dumped = "".join(c.model_dump_json() for c in components)
    for secret in ("token", "pw", "user:"):
        assert secret not in dumped


def _one(tmp_path, component):
    path = tmp_path / "s.cdx.json"
    path.write_text(json.dumps({"bomFormat": "CycloneDX", "components": [component]}))
    return parse_sbom(path)


def test_cyclonedx_url_name_becomes_placeholder_without_credentials(tmp_path):
    comps = _one(tmp_path, {"name": "https://user:pw@host.example/x?token=abc", "version": "1"})
    _assert_no_secrets(comps)
    assert comps[0].name == "unnamed-s-cdx-0"
    assert comps[0].unknown_fields["name"].justification == (
        "name was a URL in the source and is not imported")


def test_cyclonedx_name_embedding_credentials_is_sanitized(tmp_path):
    comps = _one(tmp_path, {"name": "fetched from https://user:pw@host.example/x?token=abc"})
    _assert_no_secrets(comps)
    assert comps[0].name == "fetched from https://host.example/.../x"


def test_cyclonedx_purl_repository_url_qualifier_dropped(tmp_path):
    comps = _one(tmp_path, {"name": "a", "purl":
                            "pkg:maven/g/a@1?type=jar&repository_url=https://user:pw@h.example/r"})
    _assert_no_secrets(comps)
    assert comps[0].identifiers == ["pkg:maven/g/a@1?type=jar"]


def test_cyclonedx_purl_benign_qualifier_preserved(tmp_path):
    comps = _one(tmp_path, {"name": "a", "purl": "pkg:maven/g/a@1?type=jar"})
    assert comps[0].identifiers == ["pkg:maven/g/a@1?type=jar"]


def test_cyclonedx_purl_other_qualifier_url_loses_credentials(tmp_path):
    comps = _one(tmp_path, {"name": "a", "purl":
                            "pkg:generic/a@1?mirror=https://user:pw@h.example/p?token=abc"})
    _assert_no_secrets(comps)


def test_cyclonedx_credentialed_purl_placeholder_name_is_clean(tmp_path):
    comps = _one(tmp_path, {"purl": "pkg:generic/a@1?vcs_url=git%2Bhttps://user:pw@h.example/a"})
    _assert_no_secrets(comps)
    assert comps[0].name == "pkg:generic/a@1"


def test_cyclonedx_producer_with_credentialed_url_sanitized(tmp_path):
    comps = _one(tmp_path, {"name": "a", "supplier": {"name": "Acme https://user:pw@h.example/s?token=abc"}})
    _assert_no_secrets(comps)
    assert comps[0].producer == "Acme https://h.example/.../s"


def test_cyclonedx_license_with_credentialed_url_sanitized(tmp_path):
    comps = _one(tmp_path, {"name": "a", "licenses": [
        {"license": {"name": "Custom https://user:pw@h.example/l?token=abc"}}]})
    _assert_no_secrets(comps)


def test_cyclonedx_normal_component_unchanged(tmp_path):
    (c,) = _one(tmp_path, {"name": "@types/node", "version": "1.2.3", "purl": "pkg:npm/%40types/node@1.2.3",
                           "supplier": {"name": "OpenSSL Project"},
                           "licenses": [{"license": {"id": "Apache-2.0"}}]})
    assert (c.name, c.version, c.producer, c.licenses) == (
        "@types/node", "1.2.3", "OpenSSL Project", ["Apache-2.0"])
    assert c.identifiers == ["pkg:npm/%40types/node@1.2.3"]


def test_spdx_external_ref_purl_credentials_removed(tmp_path):
    path = tmp_path / "s.spdx.json"
    path.write_text(json.dumps({"spdxVersion": "SPDX-2.3", "packages": [{
        "name": "a", "externalRefs": [{"referenceType": "purl", "referenceLocator":
            "pkg:generic/a@1?download_url=https://user:pw@h.example/a?token=abc"}]}]}))
    comps = parse_sbom(path)
    _assert_no_secrets(comps)
    assert comps[0].identifiers == ["pkg:generic/a@1"]


def test_cyclonedx_dropped_identifier_is_flagged(tmp_path):
    (c,) = _one(tmp_path, {"name": "a", "purl": "pkg:generic/user:pw@h/a@1"})
    _assert_no_secrets([c])
    assert c.identifiers == []
    info = c.unknown_fields["identifiers"]
    assert info.reason == Reason.unknown
    assert info.justification == "identifier contained a URL or credentials and was not imported"


def test_cyclonedx_dropped_qualifier_is_flagged(tmp_path):
    (c,) = _one(tmp_path, {"name": "a", "purl": "pkg:generic/a@1?repository_url=https://u:pw@h/"})
    assert c.identifiers == ["pkg:generic/a@1"]
    assert "identifiers" in c.unknown_fields


def test_cyclonedx_benign_identifier_not_flagged(tmp_path):
    (c,) = _one(tmp_path, {"name": "a", "purl": "pkg:maven/org.a/core@1?type=jar"})
    assert "identifiers" not in c.unknown_fields


def test_cyclonedx_credentialed_purl_namespace_never_becomes_name(tmp_path):
    comps = _one(tmp_path, {"purl": "pkg:generic/user:pw@h/a@1"})
    _assert_no_secrets(comps)
    assert comps[0].name == "unnamed-s-cdx-0"


def test_cyclonedx_purl_subpath_credentials_dropped(tmp_path):
    comps = _one(tmp_path, {"name": "a", "purl": "pkg:generic/a@1#sub/https://u:pw@h/x?token=1"})
    _assert_no_secrets(comps)


def test_cyclonedx_cpe_with_url_dropped(tmp_path):
    comps = _one(tmp_path, {"name": "a", "cpe": "cpe:2.3:a:v:p:1.0:http://user:pw@h/x"})
    _assert_no_secrets(comps)
    assert comps[0].identifiers == []


def test_cyclonedx_double_encoded_qualifier_dropped(tmp_path):
    comps = _one(tmp_path, {"name": "a", "purl":
                            "pkg:generic/a@1?m=https%253A%252F%252Fuser%253Apw%2540h%252Fx%253Ftoken"})
    _assert_no_secrets(comps)
    assert comps[0].identifiers == ["pkg:generic/a@1"]


import time

BIG = "a:" * 20000


def _timed(fn):
    start = time.monotonic()
    result = fn()
    assert time.monotonic() - start < 1.0
    return result


def test_cyclonedx_huge_cpe_is_dropped_quickly_and_flagged(tmp_path):
    (c,) = _timed(lambda: _one(tmp_path, {"name": "a", "cpe": BIG}))
    assert c.identifiers == []
    assert "identifiers" in c.unknown_fields


def test_cyclonedx_huge_purl_is_dropped_quickly_and_flagged(tmp_path):
    (c,) = _timed(lambda: _one(tmp_path, {"name": "a", "purl": "pkg:generic/" + BIG}))
    assert c.identifiers == []
    assert "identifiers" in c.unknown_fields


def test_cyclonedx_huge_name_becomes_flagged_placeholder_quickly(tmp_path):
    (c,) = _timed(lambda: _one(tmp_path, {"name": BIG}))
    assert c.name == "unnamed-s-cdx-0"
    assert c.unknown_fields["name"].justification == (
        "name exceeded the length limit and was not imported")


def test_spdx_huge_external_ref_is_dropped_quickly_and_flagged(tmp_path):
    path = tmp_path / "s.spdx.json"
    path.write_text(json.dumps({"spdxVersion": "SPDX-2.3", "packages": [{
        "name": "a", "externalRefs": [{"referenceType": "cpe23Type", "referenceLocator": BIG}]}]}))
    (c,) = _timed(lambda: parse_sbom(path))
    assert c.identifiers == []
    assert "identifiers" in c.unknown_fields


def test_cyclonedx_empty_user_credential_namespace_dropped(tmp_path):
    comps = _one(tmp_path, {"name": "a", "purl": "pkg:generic/:pw@h/a@1"})
    _assert_no_secrets(comps)
    assert comps[0].identifiers == []


def test_cyclonedx_free_text_with_empty_user_credentials_scrubbed(tmp_path):
    comps = _one(tmp_path, {"name": "a", "supplier": {"name": "Acme :pw@h.example"}})
    _assert_no_secrets(comps)
    assert comps[0].producer == "Acme h.example"
