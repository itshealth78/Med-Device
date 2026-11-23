import json
from pathlib import Path

import pytest

from fda_sbom.inputs.cyclonedx_in import parse_sbom
from fda_sbom.inputs.errors import UnsupportedFormat
from fda_sbom.model import Confidence, Reason
from fda_sbom.normalize import identity_key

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
    '{"bomFormat": "CycloneDX", "components": "nope"}',
    '{"bomFormat": "CycloneDX", "components": [42, {"name": ""}]}',
    '{"spdxVersion": "SPDX-2.3", "packages": [{"name": 5}]}',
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
