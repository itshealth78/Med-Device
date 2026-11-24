import json
from pathlib import Path

import pytest

from fda_sbom.inputs.errors import UnsupportedFormat
from fda_sbom.inputs.manifests import parse_manifest
from fda_sbom.model import Confidence, Origin, Reason
from fda_sbom.normalize import identity_key

FIXTURES = Path(__file__).parent.parent / "fixtures" / "manifests"


def _by_name(components):
    return {c.name: c for c in components}


def _write(tmp_path, name, text):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def _req(tmp_path, text):
    return parse_manifest(_write(tmp_path, "requirements.txt", text))


def _lock(tmp_path, doc):
    return parse_manifest(_write(tmp_path, "package-lock.json", json.dumps(doc)))


def _cargo(tmp_path, text):
    return parse_manifest(_write(tmp_path, "Cargo.lock", text))


def _assert_flagged_placeholder(comps, name):
    assert len(comps) == 1
    assert comps[0].name == name
    info = comps[0].unknown_fields["name"]
    assert info.reason == Reason.unknown
    assert info.justification == "malformed entry in source"


# requirements.txt

def test_requirements_pinned_and_unpinned():
    c = _by_name(parse_manifest(FIXTURES / "requirements.txt"))
    assert set(c) == {"requests", "flask", "Django", "unnamed-requirements-0"}
    assert c["requests"].version == "2.31.0"
    assert "version" not in c["requests"].unknown_fields
    assert c["flask"].version == "unknown"


def test_requirements_pinned_component_metadata():
    requests = _by_name(parse_manifest(FIXTURES / "requirements.txt"))["requests"]
    assert requests.identifiers == ["pkg:pypi/requests@2.31.0"]
    assert requests.origin == Origin.open_source
    prov = requests.provenance[0]
    assert (prov.source, prov.detail, prov.confidence) == (
        "manifest", "requirements.txt", Confidence.parsed)


def test_requirements_bare_name_is_flagged_unknown_version():
    flask = _by_name(parse_manifest(FIXTURES / "requirements.txt"))["flask"]
    info = flask.unknown_fields["version"]
    assert info.reason == Reason.unknown
    assert "no version specified" in info.justification
    assert flask.identifiers == ["pkg:pypi/flask"]


def test_requirements_range_is_not_stored_as_version():
    django = _by_name(parse_manifest(FIXTURES / "requirements.txt"))["Django"]
    assert django.version == "unknown"
    assert ">=4.2,<5" in django.unknown_fields["version"].justification


def test_requirements_wildcard_pin_is_a_range(tmp_path):
    (c,) = _req(tmp_path, "numpy==1.*\n")
    assert c.version == "unknown"
    assert "==1.*" in c.unknown_fields["version"].justification


def test_requirements_comments_blanks_and_config_options_ignored(tmp_path):
    comps = _req(tmp_path, "# top\n\n--index-url https://x.example\n-i https://y.example\n"
                           "a==1.0  # trailing\n")
    assert [c.name for c in comps] == ["a"]


@pytest.mark.parametrize("line", ["-r base.txt", "-c base.txt", "-rbase.txt",
                                  "--requirement base.txt", "--constraint=base.txt"])
def test_requirements_include_becomes_flagged_placeholder(tmp_path, line):
    (c,) = _req(tmp_path, line + "\n")
    assert c.name == "unnamed-requirements-0"
    info = c.unknown_fields["name"]
    assert info.reason == Reason.unknown
    assert info.justification == "included file base.txt not part of this upload"


def test_requirements_comment_ending_in_backslash_does_not_swallow_next_line(tmp_path):
    comps = _req(tmp_path, "# note \\\nrequests==2.0\n")
    assert [(c.name, c.version) for c in comps] == [("requests", "2.0")]


def test_requirements_utf8_bom_does_not_lose_first_name(tmp_path):
    path = tmp_path / "requirements.txt"
    path.write_bytes(b"\xef\xbb\xbfrequests==2.0\n")
    assert [c.name for c in parse_manifest(path)] == ["requests"]


def test_package_lock_utf8_bom_is_accepted(tmp_path):
    path = tmp_path / "package-lock.json"
    path.write_bytes(b"\xef\xbb\xbf" + json.dumps(
        {"lockfileVersion": 3, "packages": {"node_modules/a": {"version": "1"}}}).encode())
    assert [c.name for c in parse_manifest(path)] == ["a"]


def test_cargo_lock_utf8_bom_is_accepted(tmp_path):
    path = tmp_path / "Cargo.lock"
    path.write_bytes(b"\xef\xbb\xbf" + b'[[package]]\nname = "a"\nversion = "1"\n')
    assert [c.name for c in parse_manifest(path)] == ["a"]


def test_requirements_extras_markers_and_hashes_stripped(tmp_path):
    (c,) = _req(tmp_path, 'pkg[extra]==1.0 ; python_version > "3" --hash=sha256:ab\n')
    assert (c.name, c.version) == ("pkg", "1.0")


def test_requirements_continuation_lines_joined(tmp_path):
    (c,) = _req(tmp_path, "pkg==1.0 \\\n    --hash=sha256:ab\n")
    assert (c.name, c.version) == ("pkg", "1.0")


def test_requirements_pypi_purl_name_normalized(tmp_path):
    (c,) = _req(tmp_path, "Flask_Cors==4.0.0\n")
    assert c.name == "Flask_Cors"
    assert c.identifiers == ["pkg:pypi/flask-cors@4.0.0"]


def test_requirements_malformed_line_becomes_flagged_placeholder(tmp_path):
    comps = _req(tmp_path, "a==1.0\n???\n")
    assert [c.name for c in comps] == ["a", "unnamed-requirements-1"]
    assert comps[1].unknown_fields["name"].justification == "malformed entry in source"
    assert comps[1].identifiers == []


def test_requirements_url_line_becomes_flagged_placeholder(tmp_path):
    _assert_flagged_placeholder(_req(tmp_path, "git+https://example.com/x.git\n"),
                                "unnamed-requirements-0")


def test_requirements_editable_install_becomes_flagged_placeholder(tmp_path):
    _assert_flagged_placeholder(_req(tmp_path, "-e ./local\n"), "unnamed-requirements-0")


def test_requirements_producer_flagged_unknown(tmp_path):
    (c,) = _req(tmp_path, "a==1.0\n")
    assert c.producer is None
    assert c.unknown_fields["producer"].reason == Reason.unknown


def test_requirements_non_utf8_raises(tmp_path):
    path = tmp_path / "requirements.txt"
    path.write_bytes(b"a==1.0\n\xff\xfe")
    with pytest.raises(UnsupportedFormat):
        parse_manifest(path)


def test_requirements_binary_content_raises(tmp_path):
    path = tmp_path / "requirements.txt"
    path.write_bytes(b"a==1.0\x00\x01")
    with pytest.raises(UnsupportedFormat):
        parse_manifest(path)


# package-lock.json

def test_package_lock_includes_transitive():
    c = _by_name(parse_manifest(FIXTURES / "package-lock.json"))
    assert set(c) == {"express", "body-parser", "@scope/util", "qs"}
    assert c["body-parser"].version == "1.20.1"
    assert c["qs"].identifiers == ["pkg:npm/qs@6.11.0"]


def test_package_lock_root_project_is_not_a_component():
    assert "device-ui" not in _by_name(parse_manifest(FIXTURES / "package-lock.json"))


def test_package_lock_depends_on_resolves_declared_dependencies():
    c = _by_name(parse_manifest(FIXTURES / "package-lock.json"))
    assert c["express"].depends_on == [identity_key("body-parser", None, ["pkg:npm/body-parser"])]


def test_package_lock_scoped_name_purl_encodes_at_sign():
    c = _by_name(parse_manifest(FIXTURES / "package-lock.json"))
    assert c["@scope/util"].identifiers == ["pkg:npm/%40scope/util@2.0.0"]


def test_package_lock_metadata():
    c = _by_name(parse_manifest(FIXTURES / "package-lock.json"))["express"]
    assert c.origin == Origin.open_source
    prov = c.provenance[0]
    assert (prov.source, prov.detail, prov.confidence) == (
        "manifest", "package-lock.json", Confidence.parsed)


def test_package_lock_v1_nested_dependencies_flattened(tmp_path):
    comps = _lock(tmp_path, {"lockfileVersion": 1, "dependencies": {
        "a": {"version": "1.0.0", "requires": {"b": "^2"},
              "dependencies": {"b": {"version": "2.1.0"}}}}})
    c = _by_name(comps)
    assert set(c) == {"a", "b"}
    assert c["a"].depends_on == [identity_key("b", None, ["pkg:npm/b"])]


def test_package_lock_missing_version_flagged(tmp_path):
    (c,) = _lock(tmp_path, {"lockfileVersion": 3, "packages": {"node_modules/a": {}}})
    assert c.version == "unknown"
    assert c.unknown_fields["version"].reason == Reason.unknown


def test_package_lock_package_without_name_becomes_flagged_placeholder(tmp_path):
    comps = _lock(tmp_path, {"lockfileVersion": 3, "packages": {"vendor/x": {"version": "1"}}})
    _assert_flagged_placeholder(comps, "unnamed-package-lock-0")
    assert comps[0].version == "1"


def test_package_lock_non_object_package_becomes_flagged_placeholder(tmp_path):
    comps = _lock(tmp_path, {"lockfileVersion": 3, "packages": {"node_modules/a": "nope"}})
    assert len(comps) == 1
    assert comps[0].unknown_fields["name"].justification == "malformed entry in source"


def test_package_lock_wrong_shaped_packages_yields_one_placeholder(tmp_path):
    _assert_flagged_placeholder(_lock(tmp_path, {"lockfileVersion": 3, "packages": "nope"}),
                                "unnamed-package-lock-0")


def test_package_lock_wrong_shaped_v1_dependencies_yields_one_placeholder(tmp_path):
    _assert_flagged_placeholder(_lock(tmp_path, {"lockfileVersion": 1, "dependencies": []}),
                                "unnamed-package-lock-0")


def test_package_lock_without_packages_is_empty(tmp_path):
    assert _lock(tmp_path, {"lockfileVersion": 3}) == []


def test_package_lock_not_a_lockfile_raises(tmp_path):
    with pytest.raises(UnsupportedFormat):
        _lock(tmp_path, {"hello": "world"})


def test_package_lock_top_level_array_raises(tmp_path):
    with pytest.raises(UnsupportedFormat):
        _lock(tmp_path, [1, 2])


def test_package_lock_invalid_json_raises(tmp_path):
    with pytest.raises(UnsupportedFormat):
        parse_manifest(_write(tmp_path, "package-lock.json", "{nope"))


def test_package_lock_hostile_nesting_raises(tmp_path):
    with pytest.raises(UnsupportedFormat):
        parse_manifest(_write(tmp_path, "package-lock.json", "[" * 200000))


# Cargo.lock

def test_cargo_lock_parsed():
    c = _by_name(parse_manifest(FIXTURES / "Cargo.lock"))
    assert set(c) == {"serde", "serde_derive"}
    assert c["serde"].version == "1.0.190"
    assert c["serde"].identifiers == ["pkg:cargo/serde@1.0.190"]
    assert c["serde"].origin == Origin.open_source
    prov = c["serde"].provenance[0]
    assert (prov.source, prov.detail, prov.confidence) == (
        "manifest", "Cargo.lock", Confidence.parsed)


def test_cargo_lock_depends_on_resolves_dependency_names():
    c = _by_name(parse_manifest(FIXTURES / "Cargo.lock"))
    assert c["serde"].depends_on == [identity_key("serde_derive", None, ["pkg:cargo/serde_derive"])]


def test_cargo_lock_dependency_with_version_suffix_resolved(tmp_path):
    comps = _cargo(tmp_path, '[[package]]\nname = "a"\nversion = "1"\n'
                             'dependencies = ["b 2.0.0 (registry+x)"]\n'
                             '[[package]]\nname = "b"\nversion = "2.0.0"\n')
    assert _by_name(comps)["a"].depends_on == [identity_key("b", None, ["pkg:cargo/b"])]


def test_cargo_lock_package_without_name_becomes_flagged_placeholder(tmp_path):
    _assert_flagged_placeholder(_cargo(tmp_path, '[[package]]\nversion = "1"\n'),
                                "unnamed-cargo-0")


def test_cargo_lock_missing_version_flagged(tmp_path):
    (c,) = _cargo(tmp_path, '[[package]]\nname = "a"\n')
    assert c.version == "unknown"
    assert c.unknown_fields["version"].reason == Reason.unknown


def test_cargo_lock_wrong_shaped_package_yields_one_placeholder(tmp_path):
    _assert_flagged_placeholder(_cargo(tmp_path, 'version = 3\npackage = "nope"\n'),
                                "unnamed-cargo-0")


def test_cargo_lock_non_table_package_entry_becomes_flagged_placeholder(tmp_path):
    _assert_flagged_placeholder(_cargo(tmp_path, "version = 3\npackage = [1]\n"),
                                "unnamed-cargo-0")


def test_cargo_lock_without_packages_is_empty(tmp_path):
    assert _cargo(tmp_path, "version = 3\n") == []


def test_cargo_lock_not_a_lockfile_raises(tmp_path):
    with pytest.raises(UnsupportedFormat):
        _cargo(tmp_path, 'hello = "world"\n')


def test_cargo_lock_invalid_toml_raises(tmp_path):
    with pytest.raises(UnsupportedFormat):
        _cargo(tmp_path, "[[package\n")


# dispatch

def test_unknown_manifest_name_raises(tmp_path):
    with pytest.raises(UnsupportedFormat):
        parse_manifest(_write(tmp_path, "pom.xml", "<project/>"))


def test_missing_file_raises(tmp_path):
    with pytest.raises(UnsupportedFormat):
        parse_manifest(tmp_path / "requirements.txt")


@pytest.mark.parametrize("name", ["requirements.txt", "package-lock.json", "Cargo.lock"])
def test_empty_file_returns_empty_list(tmp_path, name):
    assert parse_manifest(_write(tmp_path, name, "")) == []


# secrets in source text must never reach a component

def _assert_no_secrets(components):
    dumped = "".join(c.model_dump_json() for c in components)
    for secret in ("token", "pw", "user:"):
        assert secret not in dumped


def test_requirements_include_with_credentialed_url_is_sanitized(tmp_path):
    comps = _req(tmp_path, "-r https://user:pw@host.example/dir/reqs.txt?token=abc\n")
    _assert_no_secrets(comps)
    assert comps[0].unknown_fields["name"].justification == (
        "included file https://host.example/.../reqs.txt not part of this upload")


def test_requirements_plain_include_keeps_file_name(tmp_path):
    (c,) = _req(tmp_path, "-r base.txt\n")
    assert c.unknown_fields["name"].justification == "included file base.txt not part of this upload"


def test_requirements_include_path_reduced_to_basename(tmp_path):
    (c,) = _req(tmp_path, "-r ../secret-dir/base.txt\n")
    assert c.unknown_fields["name"].justification == "included file base.txt not part of this upload"


def test_requirements_include_control_characters_removed(tmp_path):
    (c,) = _req(tmp_path, "-r ba\x07se\x1b.txt\n")
    assert c.unknown_fields["name"].justification == "included file base.txt not part of this upload"


def test_requirements_include_target_truncated(tmp_path):
    (c,) = _req(tmp_path, "-r " + "a" * 5000 + ".txt\n")
    justification = c.unknown_fields["name"].justification
    assert len(justification) < 300
    assert "…" in justification


def test_requirements_include_scp_style_target_drops_user(tmp_path):
    (c,) = _req(tmp_path, "-r git@github.com:org/repo.git\n")
    assert c.unknown_fields["name"].justification == (
        "included file github.com:repo.git not part of this upload")


def test_requirements_editable_vcs_url_does_not_leak_credentials(tmp_path):
    comps = _req(tmp_path, "-e git+https://user:pw@host.example/x.git\n")
    _assert_no_secrets(comps)
    assert comps[0].name == "unnamed-requirements-0"


def test_requirements_bare_vcs_url_does_not_leak_credentials(tmp_path):
    comps = _req(tmp_path, "git+https://user:pw@host.example/x.git?token=abc\n")
    _assert_no_secrets(comps)
    assert comps[0].name == "unnamed-requirements-0"


def test_requirements_direct_reference_url_sanitized_in_version_note(tmp_path):
    comps = _req(tmp_path, "pkg @ https://user:pw@host.example/p.whl?token=abc\n")
    _assert_no_secrets(comps)
    assert comps[0].name == "pkg"
    assert comps[0].unknown_fields["version"].justification == (
        "version not pinned in manifest (specifier: @ https://host.example/.../p.whl)")


def test_package_lock_url_version_does_not_leak_credentials(tmp_path):
    comps = _lock(tmp_path, {"lockfileVersion": 1, "dependencies": {
        "a": {"version": "git+https://user:pw@host.example/a.git#sha?token=abc"}}})
    _assert_no_secrets(comps)
    assert comps[0].version == "unknown"


def test_package_lock_url_name_never_becomes_a_name(tmp_path):
    comps = _lock(tmp_path, {"lockfileVersion": 3, "packages": {
        "node_modules/x": {"name": "https://user:pw@host.example/a", "version": "1"}}})
    _assert_no_secrets(comps)
    assert comps[0].name == "unnamed-package-lock-0"
    assert comps[0].identifiers == []


def test_parse_manifest_text_matches_the_path_parser(tmp_path):
    from fda_sbom.inputs.manifests import parse_manifest_text
    path = tmp_path / "requirements.txt"
    path.write_text("requests==2.31.0\nflask\n")
    assert parse_manifest_text(path.read_text(), "requirements.txt") == parse_manifest(path)


def test_parse_manifest_text_records_the_given_detail_and_unique_placeholder():
    from fda_sbom.inputs.manifests import parse_manifest_text
    a = parse_manifest_text("==1.0\n", "requirements.txt", detail="my reqs.txt", unique="u3")
    b = parse_manifest_text("==1.0\n", "requirements.txt", detail="my reqs.txt", unique="u4")
    assert a[0].provenance[0].detail == "my reqs.txt"
    assert (a[0].name, b[0].name) == ("unnamed-my-reqs-u3-0", "unnamed-my-reqs-u4-0")


def test_parse_manifest_text_rejects_an_unknown_name():
    from fda_sbom.inputs.manifests import parse_manifest_text
    with pytest.raises(UnsupportedFormat, match="not a supported manifest"):
        parse_manifest_text("x", "setup.py")


def _lock_v3(n):
    return json.dumps({"lockfileVersion": 3, "packages": {"": {}, **{f"node_modules/p{i}": {"version": "1.0.0"}
                                                                     for i in range(n)}}})


def _lock_v1(n):  # n entries in all: one parent with n - 1 nested children
    nested = {f"c{i}": {"version": "1"} for i in range(n - 1)}
    return json.dumps({"lockfileVersion": 1, "dependencies": {"parent": {"version": "1", "dependencies": nested}}})


def _cargo_n(n):
    return "version = 3\n" + "".join(f'[[package]]\nname = "c{i}"\nversion = "1.0.0"\n' for i in range(n))


@pytest.mark.parametrize("name,make", [
    ("requirements.txt", lambda n: "".join(f"p{i}==1.0\n" for i in range(n))),
    ("package-lock.json", _lock_v3), ("package-lock.json", _lock_v1), ("Cargo.lock", _cargo_n)])
def test_manifest_at_the_limit_parses_and_one_over_is_refused_before_building(name, make, monkeypatch):
    from fda_sbom.inputs import manifests
    from fda_sbom.inputs.errors import ComponentLimitExceeded
    assert len(manifests.parse_manifest_text(make(5), name, limit=5)) == 5
    built = []
    real = manifests._build
    monkeypatch.setattr(manifests, "_build", lambda *a, **k: (built.append(1), real(*a, **k))[1])
    with pytest.raises(ComponentLimitExceeded, match="^component limit exceeded$"):
        manifests.parse_manifest_text(make(6), name, limit=5)
    assert built == []  # nothing was built before the refusal


def test_requirements_option_and_comment_lines_do_not_count_against_the_limit():
    from fda_sbom.inputs.manifests import parse_manifest_text
    text = "# c\n--index-url https://x/simple\n\nflask==3.0\nrequests==2.31.0\n"
    assert len(parse_manifest_text(text, "requirements.txt", limit=2)) == 2


def test_no_limit_means_unlimited_and_limit_is_not_sticky():
    from fda_sbom.inputs.errors import ComponentLimitExceeded
    from fda_sbom.inputs.manifests import parse_manifest_text
    with pytest.raises(ComponentLimitExceeded):
        parse_manifest_text("a==1\nb==1\n", "requirements.txt", limit=1)
    assert len(parse_manifest_text("a==1\nb==1\n", "requirements.txt")) == 2


@pytest.mark.parametrize("name,text", [
    ("package-lock.json", '{"lockfileVersion": 3, "packages": []}'),
    ("package-lock.json", '{"lockfileVersion": 1, "dependencies": []}'),
    ("Cargo.lock", "version = 3\npackage = 1\n")])
def test_wrong_shaped_container_counts_its_placeholder_against_the_limit(name, text):
    from fda_sbom.inputs.errors import ComponentLimitExceeded
    from fda_sbom.inputs.manifests import parse_manifest_text
    assert len(parse_manifest_text(text, name, limit=1)) == 1
    with pytest.raises(ComponentLimitExceeded):
        parse_manifest_text(text, name, limit=0)


def test_v1_lock_with_wrong_shaped_nested_dependencies_builds_no_more_than_the_limit(monkeypatch):
    from fda_sbom.inputs import manifests
    from fda_sbom.inputs.errors import ComponentLimitExceeded
    text = json.dumps({"lockfileVersion": 1, "dependencies": {"a": {"version": "1", "dependencies": 5},
                                                              "b": {"version": "1", "dependencies": "x"}}})
    assert len(manifests.parse_manifest_text(text, "package-lock.json", limit=4)) == 4  # a, b and two placeholders
    built = []
    real = manifests._build
    monkeypatch.setattr(manifests, "_build", lambda *a, **k: (built.append(1), real(*a, **k))[1])
    with pytest.raises(ComponentLimitExceeded):
        manifests.parse_manifest_text(text, "package-lock.json", limit=3)
    assert built == []
