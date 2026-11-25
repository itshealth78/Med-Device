import json
import re
import time
from datetime import date, datetime, timezone

import pytest
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator
from fda_sbom.export.spdx_out import DRAFT_NOTICE
from spdx_tools.spdx.parser.jsonlikedict.json_like_dict_parser import JsonLikeDictParser
from spdx_tools.spdx.validation.document_validator import validate_full_spdx_document

from fda_sbom.export._common import content_uuid
from fda_sbom.export.cyclonedx_out import dumps, to_cyclonedx
from fda_sbom.export.spdx_out import to_spdx
from fda_sbom.gaps import Gap, analyze, summarize
from fda_sbom.inputs.cyclonedx_in import parse_sbom
from fda_sbom.model import (
    Component,
    Confidence,
    Hash,
    Vulnerability,
    Origin,
    Provenance,
    Reason,
    SbomDocument,
    SupportLevel,
    UnknownInfo,
    Vulnerability,
)

CREATED = datetime(2026, 11, 23, 9, 30, 15, tzinfo=timezone.utc)
SHA256 = "a" * 64


def prov(source="manifest", confidence=Confidence.parsed, detail="a.json"):
    return Provenance(source=source, detail=detail, confidence=confidence)


def comp(cid="c1", **kw) -> Component:
    base = dict(
        id=cid, name=cid, producer="Acme", version="1.0",
        identifiers=[f"pkg:generic/{cid}@1.0"], origin=Origin.open_source,
        support_level=SupportLevel.actively_maintained,
        provenance=[prov()], lookup_status={"vuln": "ok", "support": "ok"},
    )
    base.update(kw)
    return Component(**base)


def make_doc(components, **kw) -> SbomDocument:
    base = dict(device_name="Pump X", build_version="2.1", components=components,
                author="Acme Med", generation_context="manifest", created=CREATED)
    base.update(kw)
    return SbomDocument(**base)


def export(doc, tool_version="0.1.0"):
    gaps = analyze(doc, [], [], today=date(2026, 11, 23))
    return to_cyclonedx(doc, gaps, tool_version), gaps


def validate_cdx(bom: dict):
    return JsonStrictValidator(SchemaVersion.V1_6).validate_str(dumps(bom))


def props(node: dict) -> list[tuple[str, str]]:
    return [(p["name"], p["value"]) for p in node.get("properties", [])]


def prop(node: dict, name: str) -> list[str]:
    return [v for n, v in props(node) if n == name]


def spdx_messages(d: dict):
    return validate_full_spdx_document(JsonLikeDictParser().parse(d))


def test_cyclonedx_validates_against_schema():
    bom, _ = export(make_doc([comp("a"), comp("b", depends_on=["a"])]))
    assert validate_cdx(bom) is None


def test_cisa_2026_metadata_present():
    doc = make_doc([comp("a", provenance=[prov("manifest"), prov("container_scan")])])
    bom, gaps = export(doc, "9.9.9")
    meta = bom["metadata"]
    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.6"
    assert bom["version"] == 1
    assert bom["serialNumber"].startswith("urn:uuid:")
    assert meta["timestamp"] == "2026-11-23T09:30:15Z"
    assert meta["authors"] == [{"name": "Acme Med"}]
    assert meta["tools"]["components"] == [
        {"type": "application", "name": "fda-sbom-draft", "version": "9.9.9"}]
    assert meta["lifecycles"] == [{"phase": "pre-build"}, {"phase": "post-build"}]
    assert prop(meta, "fda:generation_context") == ["container_scan,manifest"]
    assert prop(meta, "fda:author_signature") == ["not signed"]
    assert prop(meta, "fda:device") == ["Pump X"]
    assert prop(meta, "fda:build_version") == ["2.1"]
    assert prop(meta, "fda:draft") == [
        "drafting aid: the manufacturer reviews, owns, and submits this document"]
    c = summarize(doc, gaps)
    assert prop(meta, "fda:completeness.total") == ["1"]
    assert prop(meta, "fda:completeness.gap_count") == [str(c.gap_count)]
    assert prop(meta, "fda:completeness.duplicate_ids") == ["0"]


def test_serial_number_is_deterministic_and_content_derived():
    a, _ = export(make_doc([comp("a")]))
    again, _ = export(make_doc([comp("a")]))
    other, _ = export(make_doc([comp("b")]))
    assert a["serialNumber"] == again["serialNumber"]
    assert a["serialNumber"] != other["serialNumber"]


def test_naive_created_is_exported_as_utc_z():
    bom, _ = export(make_doc([comp("a")], created=datetime(2026, 1, 2, 3, 4, 5)))
    assert bom["metadata"]["timestamp"] == "2026-01-02T03:04:05Z"


def test_document_level_gap_is_exported():
    doc = make_doc([comp("a")])
    gaps = [Gap(component_id=None, field="q7", kind="unanswered_question", message="m")]
    bom = to_cyclonedx(doc, gaps, "1")
    assert prop(bom["metadata"], "fda:gap") == ["unanswered_question:q7"]


def test_gap_for_component_absent_from_document_is_not_dropped():
    gaps = [Gap(component_id="ghost", field="version", kind="missing_version", message="m")]
    bom = to_cyclonedx(make_doc([comp("a")]), gaps, "1")
    assert prop(bom["metadata"], "fda:gap") == ["missing_version:version@ghost"]


def test_unknown_version_serialized_as_unknown():
    bom, _ = export(make_doc([comp("a", version="unknown")]))
    assert bom["components"][0]["version"] == "unknown"
    assert validate_cdx(bom) is None


def test_support_fields_present():
    c = comp("a", support_level=SupportLevel.no_longer_maintained,
             end_of_support=date(2025, 6, 30))
    bom, _ = export(make_doc([c, comp("b")]))
    a, b = bom["components"]
    assert prop(a, "fda:support_level") == ["no_longer_maintained"]
    assert prop(a, "fda:end_of_support") == ["2025-06-30"]
    assert prop(a, "fda:origin") == ["open_source"]
    assert prop(b, "fda:support_level") == ["actively_maintained"]
    assert prop(b, "fda:end_of_support") == []


def test_unknown_fields_carry_reason():
    c = comp("a", unknown_fields={
        "version": UnknownInfo(reason=Reason.withheld, justification="vendor refuses"),
        "weird_key": UnknownInfo(reason=Reason.unknown, justification=""),
    })
    bom, _ = export(make_doc([c]))
    a = bom["components"][0]
    assert prop(a, "fda:unknown.version") == ["withheld: vendor refuses"]
    assert prop(a, "fda:unknown.weird_key") == ["unknown: "]


def test_unknown_producer_omits_supplier_and_says_so():
    bom, _ = export(make_doc([comp("a", producer=None)]))
    a = bom["components"][0]
    assert "supplier" not in a
    assert prop(a, "fda:producer") == ["unknown"]
    assert len(prop(a, "fda:unknown.producer")) == 1
    assert validate_cdx(bom) is None


def test_known_producer_becomes_supplier_without_producer_property():
    bom, _ = export(make_doc([comp("a")]))
    a = bom["components"][0]
    assert a["supplier"] == {"name": "Acme"}
    assert prop(a, "fda:producer") == []


def test_unknown_producer_entry_is_not_duplicated():
    c = comp("a", producer=None, unknown_fields={
        "producer": UnknownInfo(reason=Reason.unknown, justification="not stated")})
    a = export(make_doc([c]))[0]["components"][0]
    assert prop(a, "fda:unknown.producer") == ["unknown: not stated"]


def test_identifiers_split_into_purl_cpe_and_extras():
    c = comp("a", identifiers=["PKG:npm/x@1", "cpe:2.3:a:v:p:1:*:*:*:*:*:*:*",
                               "pkg:npm/y@2", "weird-id"])
    a = export(make_doc([c]))[0]["components"][0]
    assert a["purl"] == "PKG:npm/x@1"
    assert a["cpe"] == "cpe:2.3:a:v:p:1:*:*:*:*:*:*:*"
    assert prop(a, "fda:identifier") == ["pkg:npm/y@2", "weird-id"]


def test_hashes_mapped_and_unmappable_hash_flagged():
    c = comp("a", hashes=[Hash(algorithm="sha256", value=SHA256.upper()),
                          Hash(algorithm="sha-1", value="b" * 40),
                          Hash(algorithm="ADLER32", value="deadbeef"),
                          Hash(algorithm="SHA-256", value="not-hex")])
    bom, _ = export(make_doc([c]))
    a = bom["components"][0]
    assert a["hashes"] == [{"alg": "SHA-256", "content": SHA256.upper()},
                           {"alg": "SHA-1", "content": "b" * 40}]
    unknown = prop(a, "fda:unknown.hashes")
    assert len(unknown) == 2 and "ADLER32" in unknown[0] and "deadbeef" in unknown[0]
    assert validate_cdx(bom) is None


def test_license_id_name_and_expression():
    c1 = comp("a", licenses=["mit"])
    c2 = comp("b", licenses=["Acme Proprietary EULA"])
    c3 = comp("c", licenses=["Apache-2.0 OR MIT"])
    c4 = comp("d", licenses=["MIT", "Apache-2.0 OR MIT"])
    bom, _ = export(make_doc([c1, c2, c3, c4]))
    a, b, c, d = bom["components"]
    assert a["licenses"] == [{"license": {"id": "MIT"}}]
    assert b["licenses"] == [{"license": {"name": "Acme Proprietary EULA"}}]
    assert c["licenses"] == [{"expression": "Apache-2.0 OR MIT"}]
    assert d["licenses"] == [{"license": {"id": "MIT"}},
                             {"license": {"name": "Apache-2.0 OR MIT"}}]
    assert validate_cdx(bom) is None


def test_dependencies_listed_for_every_component_and_unknown_target_recorded():
    a, b = comp("a", depends_on=["b", "missing"]), comp("b")
    bom, _ = export(make_doc([a, b]))
    assert bom["dependencies"] == [{"ref": "device-root", "dependsOn": ["a"]},
                                   {"ref": "a", "dependsOn": ["b"]},
                                   {"ref": "b", "dependsOn": []}]
    assert prop(bom["components"][0], "fda:unknown.depends_on") == ["missing"]
    assert validate_cdx(bom) is None


def test_bom_refs_unique_for_empty_and_duplicate_ids():
    comps = [comp("", name="x y"), comp("", name="x y"), comp("d"), comp("d"), comp("d")]
    bom, _ = export(make_doc(comps))
    refs = [c["bom-ref"] for c in bom["components"]]
    assert len(set(refs)) == 5 and all(refs)
    assert refs[2] == "d" and refs[0] == "c-0-x-y"
    assert [d["ref"] for d in bom["dependencies"]] == ["device-root", *refs]
    assert validate_cdx(bom) is None


def test_vulnerabilities_exported_with_kev_and_rationale():
    v = Vulnerability(id="CVE-2024-1", source="OSV", in_kev=True,
                      looked_up_on=date(2026, 11, 20), customer_rationale="not reachable")
    v2 = Vulnerability(id="CVE-2024-2", source="OSV", in_kev=False,
                       looked_up_on=date(2026, 11, 20))
    bom, _ = export(make_doc([comp("a", vulnerabilities=[v, v2])]))
    assert bom["vulnerabilities"] == [
        {"id": "CVE-2024-1", "source": {"name": "OSV"}, "affects": [{"ref": "a"}],
         "analysis": {"detail": "not reachable"},
         "properties": [{"name": "fda:in_kev", "value": "true"},
                        {"name": "fda:looked_up_on", "value": "2026-11-20"}]},
        {"id": "CVE-2024-2", "source": {"name": "OSV"}, "affects": [{"ref": "a"}],
         "properties": [{"name": "fda:in_kev", "value": "false"},
                        {"name": "fda:looked_up_on", "value": "2026-11-20"}]},
    ]
    assert validate_cdx(bom) is None


def test_failed_lookup_is_never_presented_as_clean():
    failed = comp("a", lookup_status={"vuln": "failed", "support": "ok"})
    bom, _ = export(make_doc([failed, comp("b")]))
    assert "vulnerabilities" not in bom
    a = bom["components"][0]
    assert prop(a, "fda:lookup_status.vuln") == ["failed"]
    assert "lookup_failed:vuln" in prop(a, "fda:gap")


def test_every_component_field_unknown_and_gap_is_present():
    c = Component(
        id="full", name="libfull", producer="ProdCo", version="3.2.1",
        identifiers=["pkg:npm/libfull@3.2.1", "cpe:2.3:a:p:libfull:3.2.1:*:*:*:*:*:*:*"],
        hashes=[Hash(algorithm="SHA-512", value="c" * 128)], licenses=["MIT"],
        origin=Origin.commercial, depends_on=["other"],
        provenance=[Provenance(source="questionnaire", detail="q3",
                               confidence=Confidence.customer_entered),
                    prov("existing_sbom", Confidence.parsed, "old.json")],
        support_level=SupportLevel.abandoned, end_of_support=date(2024, 1, 31),
        device_functions=["infusion control", "alarm"],
        vulnerabilities=[Vulnerability(id="CVE-1", source="NVD", in_kev=False,
                                       looked_up_on=date(2026, 11, 1),
                                       customer_rationale="mitigated")],
        lookup_status={"vuln": "ok", "support": "failed"},
        unknown_fields={"mitigation": UnknownInfo(reason=Reason.unknown, justification="none")},
    )
    other = comp("other")
    doc = make_doc([c, other])
    bom, gaps = export(doc)
    out = bom["components"][0]
    assert (out["name"], out["version"], out["supplier"]) == ("libfull", "3.2.1", {"name": "ProdCo"})
    assert out["purl"] == "pkg:npm/libfull@3.2.1" and out["cpe"].startswith("cpe:2.3:")
    assert out["hashes"] == [{"alg": "SHA-512", "content": "c" * 128}]
    assert out["licenses"] == [{"license": {"id": "MIT"}}]
    assert prop(out, "fda:origin") == ["commercial"]
    assert prop(out, "fda:support_level") == ["abandoned"]
    assert prop(out, "fda:end_of_support") == ["2024-01-31"]
    assert prop(out, "fda:confidence") == ["customer_entered", "parsed"]
    assert prop(out, "fda:provenance") == [
        "questionnaire|q3|customer_entered", "existing_sbom|old.json|parsed"]
    assert prop(out, "fda:lookup_status.vuln") == ["ok"]
    assert prop(out, "fda:lookup_status.support") == ["failed"]
    assert prop(out, "fda:device_function") == ["infusion control", "alarm"]
    assert prop(out, "fda:mitigation") == ["none"] and prop(out, "fda:unknown.mitigation") == []
    assert {v for v in prop(out, "fda:gap")} == {
        f"{g.kind}:{g.field}" for g in gaps if g.component_id == "full"}
    assert bom["dependencies"][1] == {"ref": "full", "dependsOn": ["other"]}
    assert bom["vulnerabilities"][0]["id"] == "CVE-1"
    assert validate_cdx(bom) is None


def test_confidence_property_lists_each_distinct_confidence():
    c = comp("a", provenance=[prov(confidence=Confidence.parsed),
                              prov("ai_extraction", Confidence.ai_unconfirmed),
                              prov(confidence=Confidence.parsed, detail="b.json")])
    a = export(make_doc([c]))[0]["components"][0]
    assert prop(a, "fda:confidence") == ["parsed", "ai_unconfirmed"]


def test_hostile_and_long_strings_validate():
    long = "é" * 5000
    comps = [comp("u", name='na"me </script> ünï 😀', version="1.0</"),
             comp("l", name=long, version=long, licenses=[long]),
             comp("d1", name="dup"), comp("d2", name="dup")]
    bom, _ = export(make_doc(comps, device_name="<b>Pump</b> \"X\""))
    assert validate_cdx(bom) is None
    assert json.loads(dumps(bom)) == bom
    assert bom["components"][0]["name"] == 'na"me </script> ünï 😀'
    long_comp = bom["components"][1]
    assert long_comp["version"] == long[:1024]
    assert prop(long_comp, "fda:version.full") == [long]


def test_dumps_is_deterministic_text():
    bom, _ = export(make_doc([comp("a")]))
    assert dumps(bom) == dumps(export(make_doc([comp("a")]))[0])
    assert dumps({"x": "é"}) == '{\n  "x": "é"\n}'


def chain(n):
    return make_doc([comp(f"c{i}", name=f"lib{i}", depends_on=[f"c{i - 1}"] if i else [])
                     for i in range(n)])


def test_large_document_exports_fast():
    doc = chain(5000)
    t = time.perf_counter()
    gaps = analyze(doc, [], [], today=date(2026, 11, 23))
    bom = to_cyclonedx(doc, gaps, "1")
    spdx = to_spdx(doc)
    assert time.perf_counter() - t < 5
    assert len(bom["components"]) == 5000 and len(spdx["packages"]) == 5001


def test_medium_document_validates_in_both_formats():
    doc = chain(300)
    bom = to_cyclonedx(doc, analyze(doc, [], [], today=date(2026, 11, 23)), "1")
    assert validate_cdx(bom) is None
    assert spdx_messages(to_spdx(doc)) == []


@pytest.mark.slow
def test_large_document_validates_in_both_formats():
    doc = chain(5000)
    bom = to_cyclonedx(doc, analyze(doc, [], [], today=date(2026, 11, 23)), "1")
    assert validate_cdx(bom) is None
    assert spdx_messages(to_spdx(doc)) == []


def test_round_trip_through_importer(tmp_path):
    comps = [comp("a", name="liba", version="1.0", identifiers=["pkg:npm/liba@1.0"]),
             comp("b", name="libb", version="unknown", identifiers=["pkg:pypi/libb"],
                  producer=None),
             comp("c", name="dup", version="2"), comp("d", name="dup", version="2")]
    bom, _ = export(make_doc(comps))
    path = tmp_path / "out.cdx.json"
    path.write_text(dumps(bom), encoding="utf-8")
    back = parse_sbom(path)
    assert [(b.name, b.version, b.identifiers) for b in back] == [
        (c.name, c.version, c.identifiers) for c in comps]
    # documented loss: the importer does not read fda:* properties, so support
    # level, vulnerabilities and justifications do not survive a re-import
    assert all(b.support_level == SupportLevel.unknown for b in back)


def test_spdx_has_all_components():
    comps = [comp("a", depends_on=["b"], hashes=[Hash(algorithm="SHA-256", value=SHA256)],
                  licenses=["MIT"], end_of_support=date(2030, 1, 1),
                  identifiers=["pkg:npm/a@1.0", "cpe:2.3:a:v:a:1.0:*:*:*:*:*:*:*"]),
             comp("b", version="unknown", producer=None, licenses=["Weird EULA"],
                  unknown_fields={"version": UnknownInfo(reason=Reason.unknown,
                                                         justification="not stated")})]
    d = to_spdx(make_doc(comps))
    assert [p["name"] for p in d["packages"]] == ["Pump X", "a", "b"]
    assert d["spdxVersion"] == "SPDX-2.3" and d["dataLicense"] == "CC0-1.0"
    assert d["documentNamespace"].startswith("https://fda-sbom-draft.invalid/spdx/")
    assert d["creationInfo"] == {"created": "2026-11-23T09:30:15Z",
                                 "creators": ["Tool: fda-sbom-draft", "Organization: Acme Med"]}
    a, b = d["packages"][1:]
    assert a["supplier"] == "Organization: Acme" and b["supplier"] == "NOASSERTION"
    assert a["versionInfo"] == "1.0" and "versionInfo" not in b
    assert "version unknown" in b["comment"] and "not stated" in b["comment"]
    assert "2030-01-01" in a["comment"] and "actively_maintained" in a["comment"]
    assert a["licenseDeclared"] == "MIT"
    assert b["licenseDeclared"] == "NOASSERTION" and "Weird EULA" in b["licenseComments"]
    assert a["checksums"] == [{"algorithm": "SHA256", "checksumValue": SHA256}]
    assert a["externalRefs"] == [
        {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
         "referenceLocator": "pkg:npm/a@1.0"},
        {"referenceCategory": "SECURITY", "referenceType": "cpe23Type",
         "referenceLocator": "cpe:2.3:a:v:a:1.0:*:*:*:*:*:*:*"}]
    rels = {(r["spdxElementId"], r["relationshipType"], r["relatedSpdxElement"])
            for r in d["relationships"]}
    assert rels == {("SPDXRef-DOCUMENT", "DESCRIBES", "SPDXRef-DeviceRoot"),
                    ("SPDXRef-DeviceRoot", "CONTAINS", a["SPDXID"]),
                    (a["SPDXID"], "DEPENDS_ON", b["SPDXID"])}
    assert spdx_messages(d) == []


def test_spdx_hostile_text_never_reaches_name_or_namespace():
    evil = "Pump\nX </a> ../../ \"q\" 😀"
    d = to_spdx(make_doc([comp("", name="x/y z"), comp("", name="x/y z")],
                         device_name=evil, author="Evil\nOrg: Admin"))
    assert d["name"].startswith("fda-sbom-draft-") and d["name"].isascii()
    assert re.fullmatch(r"https://fda-sbom-draft\.invalid/spdx/[0-9a-f-]{36}",
                        d["documentNamespace"])
    assert d["documentNamespace"].endswith(str(content_uuid(make_doc(
        [comp("", name="x/y z"), comp("", name="x/y z")], device_name=evil,
        author="Evil\nOrg: Admin"))))
    assert "\n" not in "".join(d["creationInfo"]["creators"])
    ids = [p["SPDXID"] for p in d["packages"][1:]]
    assert len(set(ids)) == 2 and all(i.replace("-", "").replace(".", "").isalnum() for i in ids)
    assert spdx_messages(d) == []


def test_spdx_is_deterministic_and_omits_empty_author():
    doc = make_doc([comp("a")], author="")
    assert to_spdx(doc) == to_spdx(doc)
    assert to_spdx(doc)["creationInfo"]["creators"] == ["Tool: fda-sbom-draft"]


@pytest.mark.parametrize("alg,spdx", [("SHA3-256", "SHA3-256"), ("BLAKE2b-256", "BLAKE2b-256"),
                                      ("MD5", "MD5"), ("sha-1", "SHA1")])
def test_spdx_checksum_algorithm_names_validate(alg, spdx):
    n = {"SHA3-256": 64, "BLAKE2b-256": 64, "MD5": 32, "sha-1": 40}[alg]
    d = to_spdx(make_doc([comp("a", hashes=[Hash(algorithm=alg, value="f" * n)])]))
    assert d["packages"][1]["checksums"] == [{"algorithm": spdx, "checksumValue": "f" * n}]
    assert spdx_messages(d) == []


def test_spdx_short_blake3_goes_to_comment_and_cyclonedx_keeps_it():
    h = Hash(algorithm="BLAKE3", value="d" * 64)
    doc = make_doc([comp("a", hashes=[h])])
    d = to_spdx(doc)
    assert "checksums" not in d["packages"][1]
    assert f"BLAKE3: {'d' * 64}" in d["packages"][1]["comment"]
    assert spdx_messages(d) == []
    a = export(doc)[0]["components"][0]
    assert a["hashes"] == [{"alg": "BLAKE3", "content": "d" * 64}]


def test_base64_hash_converted_to_hex_in_both_formats():
    import base64
    b64 = base64.b64encode(bytes.fromhex(SHA256)).decode()
    doc = make_doc([comp("a", hashes=[Hash(algorithm="SHA-256", value=b64)])])
    a = export(doc)[0]["components"][0]
    assert a["hashes"] == [{"alg": "SHA-256", "content": SHA256}]
    assert prop(a, "fda:unknown.hashes") == []
    assert to_spdx(doc)["packages"][1]["checksums"] == [
        {"algorithm": "SHA256", "checksumValue": SHA256}]


@pytest.mark.parametrize("text", ["(MIT OR Apache-2.0) AND GPL-2.0-only",
                                  "MIT AND (Apache-2.0 OR BSD-3-Clause)"])
def test_spdx_compound_license_expression_is_intact(text):
    d = to_spdx(make_doc([comp("a", licenses=[text])]))
    assert d["packages"][1]["licenseDeclared"] == text
    assert spdx_messages(d) == []


def test_spdx_several_licenses_are_joined_with_and():
    d = to_spdx(make_doc([comp("a", licenses=["MIT", "Apache-2.0 OR BSD-3-Clause"])]))
    assert d["packages"][1]["licenseDeclared"] == "MIT AND (Apache-2.0 OR BSD-3-Clause)"
    assert spdx_messages(d) == []


def test_licenseref_is_a_name_in_cyclonedx_and_noassertion_in_spdx():
    doc = make_doc([comp("a", licenses=["LicenseRef-scancode-proprietary-license"]),
                    comp("b", licenses=["MIT OR LicenseRef-scancode-x"])])
    bom, _ = export(doc)
    assert bom["components"][0]["licenses"] == [
        {"license": {"name": "LicenseRef-scancode-proprietary-license"}}]
    assert bom["components"][1]["licenses"] == [
        {"license": {"name": "MIT OR LicenseRef-scancode-x"}}]
    assert validate_cdx(bom) is None
    d = to_spdx(doc)
    a = d["packages"][1]
    assert a["licenseDeclared"] == "NOASSERTION"
    assert "LicenseRef-scancode-proprietary-license" in a["licenseComments"]
    assert spdx_messages(d) == []


def test_spdx_id_missing_from_cyclonedx_enum_is_a_name(monkeypatch):
    from fda_sbom.export import _common
    monkeypatch.setattr(_common, "cdx_license_ids", lambda: frozenset())
    monkeypatch.setattr("fda_sbom.export.cyclonedx_out.cdx_license_ids", lambda: frozenset())
    a = export(make_doc([comp("a", licenses=["MIT"])]))[0]["components"][0]
    assert a["licenses"] == [{"license": {"name": "MIT"}}]


def test_components_without_known_dependencies_are_marked_unknown_not_empty():
    bom, _ = export(make_doc([comp("a", depends_on=["b"]), comp("b"), comp("c")]))
    assert bom["compositions"] == [{"aggregate": "unknown", "dependencies": ["b", "c"]}]
    assert validate_cdx(bom) is None


def test_no_compositions_when_every_component_has_dependencies():
    bom, _ = export(make_doc([comp("a", depends_on=["b"]), comp("b", depends_on=["a"])]))
    assert "compositions" not in bom
    assert validate_cdx(bom) is None


def test_serial_and_namespace_depend_on_device_build_and_created():
    base = make_doc([comp("a")])
    variants = [make_doc([comp("a")], device_name="Other"),
                make_doc([comp("a")], build_version="9.9"),
                make_doc([comp("a")], created=datetime(2027, 1, 1, tzinfo=timezone.utc))]
    serial = {export(d)[0]["serialNumber"] for d in [base, *variants]}
    space = {to_spdx(d)["documentNamespace"] for d in [base, *variants]}
    assert len(serial) == 4 and len(space) == 4
    assert to_spdx(base)["documentNamespace"] == to_spdx(make_doc([comp("a")]))["documentNamespace"]


def test_serial_depends_on_gaps():
    doc = make_doc([comp("a")])
    g = [Gap(component_id=None, field="q", kind="unanswered_question", message="m")]
    assert to_cyclonedx(doc, [], "1")["serialNumber"] != to_cyclonedx(doc, g, "1")["serialNumber"]


def test_missing_hashes_and_licenses_are_stated_unknown():
    a, b = export(make_doc([comp("a"), comp("b", hashes=[Hash(algorithm="MD5", value="e" * 32)],
                                            licenses=["MIT"])]))[0]["components"]
    assert prop(a, "fda:unknown.hashes") == ["unknown: not provided by any input"]
    assert prop(a, "fda:unknown.licenses") == ["unknown: not provided by any input"]
    assert prop(b, "fda:unknown.hashes") == [] and prop(b, "fda:unknown.licenses") == []


def test_missing_hashes_not_duplicated_when_component_has_the_flag():
    c = comp("a", unknown_fields={"hashes": UnknownInfo(reason=Reason.unknown,
                                                        justification="dropped")})
    assert prop(export(make_doc([c]))[0]["components"][0], "fda:unknown.hashes") == [
        "unknown: dropped"]


def test_cyclonedx_has_device_root_with_top_level_dependencies():
    bom, _ = export(make_doc([comp("a", depends_on=["b"]), comp("b"), comp("c")]))
    assert bom["metadata"]["component"] == {
        "type": "device", "bom-ref": "device-root", "name": "Pump X", "version": "2.1"}
    assert bom["dependencies"][0] == {"ref": "device-root", "dependsOn": ["a", "c"]}
    assert validate_cdx(bom) is None


def test_component_id_device_root_does_not_collide_with_the_root_ref():
    bom, _ = export(make_doc([comp("device-root")]))
    refs = [c["bom-ref"] for c in bom["components"]]
    assert refs == ["c-0-device-root"]
    assert validate_cdx(bom) is None


def test_empty_document_validates_in_both_formats():
    doc = make_doc([])
    bom, _ = export(doc)
    assert validate_cdx(bom) is None
    d = to_spdx(doc)
    assert [p["SPDXID"] for p in d["packages"]] == ["SPDXRef-DeviceRoot"]
    assert spdx_messages(d) == []


def test_spdx_root_names_device_with_fallback():
    d = to_spdx(make_doc([comp("a")], device_name="   ", build_version="7"))
    assert d["packages"][0]["name"] == "device" and d["packages"][0]["versionInfo"] == "7"


def test_vuln_assessment_complete_when_every_lookup_ok():
    meta = export(make_doc([comp("a"), comp("b")]))[0]["metadata"]
    assert prop(meta, "fda:vuln_assessment.complete") == ["true"]
    assert prop(meta, "fda:vuln_assessment.not_covered") == ["0"]
    assert prop(meta, "fda:vuln_assessment.not_covered_ref") == []
    assert prop(meta, "fda:vuln_assessment.note") == []


def test_vuln_assessment_lists_components_that_are_not_covered():
    doc = make_doc([comp("a"), comp("b", lookup_status={"vuln": "failed", "support": "ok"}),
                    comp("c", lookup_status={"vuln": "not_run", "support": "ok"})])
    meta = export(doc)[0]["metadata"]
    assert prop(meta, "fda:vuln_assessment.complete") == ["false"]
    assert prop(meta, "fda:vuln_assessment.not_covered") == ["2"]
    assert prop(meta, "fda:vuln_assessment.not_covered_ref") == ["b", "c"]
    assert prop(meta, "fda:vuln_assessment.note") == [
        "Components listed as not covered were NOT assessed for known vulnerabilities; "
        "absence of vulnerability entries for them does not mean none exist."]


def test_vuln_assessment_incomplete_when_nothing_was_run():
    doc = make_doc([comp("a", lookup_status={"vuln": "not_run", "support": "not_run"})])
    bom, _ = export(doc)
    assert "vulnerabilities" not in bom
    assert prop(bom["metadata"], "fda:vuln_assessment.complete") == ["false"]
    assert prop(bom["components"][0], "fda:lookup_status.vuln") == ["not_run"]
    assert "vuln_lookup_unavailable:vuln" in prop(bom["components"][0], "fda:gap")


def test_credentials_in_device_name_and_author_are_scrubbed():
    doc = make_doc([comp("a")], device_name="Pump https://user:s3cr3t@host/x",
                   author="Acme\nhttps://bob:hunter2@corp/y")
    bom, _ = export(doc)
    spdx = to_spdx(doc)
    for text in (dumps(bom), json.dumps(spdx)):
        assert "s3cr3t" not in text and "hunter2" not in text
    meta = bom["metadata"]
    note = "contained credential-shaped text or exceeded the length limit; value altered"
    assert prop(meta, "fda:unknown.device_name_redacted") == [note]
    assert prop(meta, "fda:unknown.author_redacted") == [note]
    assert "\n" not in meta["authors"][0]["name"]
    assert validate_cdx(bom) is None and spdx_messages(spdx) == []


def test_empty_author_is_omitted_and_stated_unknown():
    meta = export(make_doc([comp("a")], author=""))[0]["metadata"]
    assert "authors" not in meta
    assert prop(meta, "fda:unknown.author") == ["unknown: no SBOM author provided"]


def test_blank_producer_is_unknown():
    doc = make_doc([comp("a", producer="   ")])
    a = export(doc)[0]["components"][0]
    assert "supplier" not in a and prop(a, "fda:producer") == ["unknown"]
    assert len(prop(a, "fda:unknown.producer")) == 1
    assert to_spdx(doc)["packages"][1]["supplier"] == "NOASSERTION"


def test_identical_vulnerabilities_on_one_component_are_listed_once():
    v = Vulnerability(id="CVE-1", source="OSV", in_kev=False, looked_up_on=date(2026, 11, 1))
    bom, _ = export(make_doc([comp("a", vulnerabilities=[v, v.model_copy()])]))
    assert len(bom["vulnerabilities"]) == 1
    assert validate_cdx(bom) is None


def reachable_from_root_cdx(bom: dict) -> set[str]:
    deps = {d["ref"]: d["dependsOn"] for d in bom["dependencies"]}
    seen, stack = set(), ["device-root"]
    while stack:
        ref = stack.pop()
        if ref not in seen:
            seen.add(ref)
            stack.extend(deps[ref])
    return seen - {"device-root"}


def reachable_from_root_spdx(d: dict) -> set[str]:
    edges: dict[str, list[str]] = {}
    for r in d["relationships"]:
        if r["relationshipType"] in ("CONTAINS", "DEPENDS_ON"):
            edges.setdefault(r["spdxElementId"], []).append(r["relatedSpdxElement"])
    seen, stack = set(), ["SPDXRef-DeviceRoot"]
    while stack:
        i = stack.pop()
        if i not in seen:
            seen.add(i)
            stack.extend(edges.get(i, []))
    return seen - {"SPDXRef-DeviceRoot"}


@pytest.mark.parametrize("graph,root_list", [
    ({"a": ["b"], "b": ["a"]}, ["a"]),
    ({"a": ["b"], "b": ["c"], "c": ["a"], "d": []}, ["d", "a"]),
    ({"a": ["b"], "b": ["a"], "c": ["d"], "d": ["c"]}, ["a", "c"]),
    ({"a": ["a"]}, ["a"]),
])
def test_root_reaches_every_component_even_through_cycles(graph, root_list):
    doc = make_doc([comp(k, depends_on=v) for k, v in graph.items()])
    bom, _ = export(doc)
    assert bom["dependencies"][0] == {"ref": "device-root", "dependsOn": root_list}
    assert reachable_from_root_cdx(bom) == set(graph)
    assert validate_cdx(bom) is None
    d = to_spdx(doc)
    assert len(reachable_from_root_spdx(d)) == len(graph)
    contains = [r["relatedSpdxElement"] for r in d["relationships"]
                if r["relationshipType"] == "CONTAINS"]
    by_name = {p["name"]: p["SPDXID"] for p in d["packages"][1:]}
    assert contains == [by_name[n] for n in root_list]
    assert spdx_messages(d) == []


def test_very_long_build_version_validates_and_stays_whole_in_property():
    doc = make_doc([comp("a")], build_version="7" * 3000)
    bom, _ = export(doc)
    assert bom["metadata"]["component"]["version"] == "7" * 1024
    assert prop(bom["metadata"], "fda:build_version") == ["7" * 3000]
    assert validate_cdx(bom) is None
    assert spdx_messages(to_spdx(doc)) == []


def test_credentials_in_build_version_are_scrubbed_in_both_formats():
    doc = make_doc([comp("a")], build_version="2.1 https://u:BUILDPW@x.example/y")
    bom, _ = export(doc)
    spdx = to_spdx(doc)
    assert "BUILDPW" not in dumps(bom) and "BUILDPW" not in json.dumps(spdx)
    assert prop(bom["metadata"], "fda:unknown.build_version_redacted") == [
        "contained credential-shaped text or exceeded the length limit; value altered"]
    assert bom["metadata"]["component"]["version"] == prop(bom["metadata"], "fda:build_version")[0]
    assert spdx["packages"][0]["versionInfo"] == bom["metadata"]["component"]["version"]
    assert validate_cdx(bom) is None and spdx_messages(spdx) == []


# ---- vulnerability coverage parity with report.py ---------------------------------

STATUSES = {"ok": {"vuln": "ok"}, "failed": {"vuln": "failed"},
            "not_run": {"vuln": "not_run"}, "missing": {}}
FLAGS = {"none": [], "vuln_lookup": ["vuln_lookup"], "vuln_ids_dropped": ["vuln_ids_dropped"],
         "vulns_truncated": ["vulns_truncated"], "both": ["vuln_lookup", "vuln_ids_dropped"]}
CELLS = [(s, f, v) for s in STATUSES for f in FLAGS for v in ("1.0", "unknown")]


def expected_state(status, flags, version):
    if status != "ok" or version == "unknown":
        return "not covered"
    return "partly covered" if flags != "none" else "covered"


def matrix_comp(status, flags, version, cid):
    return comp(cid, name=cid, version=version,
                lookup_status={"support": "ok", **STATUSES[status]},
                unknown_fields={k: UnknownInfo(reason=Reason.unknown, justification="j")
                                for k in FLAGS[flags]})


@pytest.mark.parametrize("status,flags,version", CELLS)
def test_vuln_coverage_matrix_cell(status, flags, version):
    state = expected_state(status, flags, version)
    bom, _ = export(make_doc([matrix_comp(status, flags, version, "a")]))
    meta, a = bom["metadata"], bom["components"][0]
    assert prop(meta, "fda:vuln_assessment.complete") == [
        "true" if state == "covered" else "false"]
    assert prop(meta, "fda:vuln_assessment.not_covered") == [
        "1" if state == "not covered" else "0"]
    assert prop(meta, "fda:vuln_assessment.not_covered_ref") == (
        ["a"] if state == "not covered" else [])
    assert prop(meta, "fda:vuln_assessment.partly_covered") == (
        ["1"] if state == "partly covered" else [])
    assert prop(meta, "fda:vuln_assessment.partly_covered_ref") == (
        ["a"] if state == "partly covered" else [])
    assert prop(a, "fda:vuln_assessment.state") == ([] if state == "covered" else [state])
    assert (prop(meta, "fda:vuln_assessment.note") != []) == (state != "covered")


def test_matrix_document_validates_and_spdx_comment_counts_incomplete_components():
    comps = [matrix_comp(s, f, v, f"k{i}") for i, (s, f, v) in enumerate(CELLS)]
    doc = make_doc(comps)
    bom, _ = export(doc)
    assert validate_cdx(bom) is None
    incomplete = sum(expected_state(*cell) != "covered" for cell in CELLS)
    d = to_spdx(doc)
    assert d["comment"] == (f"{DRAFT_NOTICE} Vulnerability assessment is incomplete for {incomplete} component(s).")
    assert spdx_messages(d) == []


def test_all_covered_document_has_no_partial_markers_note_or_spdx_comment():
    doc = make_doc([comp("a"), comp("b")])
    bom, _ = export(doc)
    meta = bom["metadata"]
    assert prop(meta, "fda:vuln_assessment.complete") == ["true"]
    assert prop(meta, "fda:vuln_assessment.note") == []
    assert [n for n, _ in props(meta) if "partly_covered" in n] == []
    assert all(prop(c, "fda:vuln_assessment.state") == [] for c in bom["components"])
    d = to_spdx(doc)
    assert d["comment"] == DRAFT_NOTICE and "incomplete" not in d["comment"]
    assert spdx_messages(d) == []  # the document-level comment is valid SPDX 2.3


def test_spdx_document_carries_the_drafting_aid_notice():
    d = to_spdx(make_doc([comp("a")]))
    assert d["comment"].startswith("Drafting aid: the manufacturer reviews, owns, and submits this document.")


def test_mixed_document_counts_refs_and_two_sentence_note():
    flag = {"vuln_ids_dropped": UnknownInfo(reason=Reason.unknown, justification="1")}
    doc = make_doc([comp("a"), comp("b", lookup_status={"vuln": "failed"}),
                    comp("c", unknown_fields=flag), comp("d", version="unknown"),
                    comp("e", unknown_fields=flag)])
    meta = export(doc)[0]["metadata"]
    assert prop(meta, "fda:vuln_assessment.not_covered_ref") == ["b", "d"]
    assert prop(meta, "fda:vuln_assessment.partly_covered") == ["2"]
    assert prop(meta, "fda:vuln_assessment.partly_covered_ref") == ["c", "e"]
    assert prop(meta, "fda:vuln_assessment.note") == [
        "Components listed as not covered were NOT assessed for known vulnerabilities; "
        "absence of vulnerability entries for them does not mean none exist. "
        "Components listed as partly covered were only partly assessed (the package "
        "identifier named a different version than the component, some vulnerability "
        "identifiers were dropped as malformed, or more vulnerabilities were found than the "
        "500 kept per component)."]


def test_note_is_only_the_partly_sentence_when_nothing_is_not_covered():
    flag = {"vuln_lookup": UnknownInfo(reason=Reason.unknown, justification="d")}
    meta = export(make_doc([comp("a", unknown_fields=flag)]))[0]["metadata"]
    assert prop(meta, "fda:vuln_assessment.note")[0].startswith(
        "Components listed as partly covered were only partly assessed")
    assert "NOT assessed" not in prop(meta, "fda:vuln_assessment.note")[0]


def test_report_and_exporter_agree_on_not_covered_and_partly_covered_sets():
    from fda_sbom.report import render_report
    comps = [matrix_comp(s, f, v, f"k{i}") for i, (s, f, v) in enumerate(CELLS)]
    doc = make_doc(comps)
    gaps = analyze(doc, [], [], today=date(2026, 11, 23))
    html = render_report(doc, gaps, summarize(doc, gaps))
    warn = html[html.index('<div class="warn"'):]
    warn = warn[:warn.index("</div>")]
    listed = re.findall(r'<a href="#c\d+">(k\d+)</a> [^:]*: <span class="bad">([^<]*)</span>',
                        warn)
    report_not = {n for n, t in listed if not t.startswith("partly assessed")}
    report_partly = {n for n, t in listed if t.startswith("partly assessed")}
    meta = export(doc)[0]["metadata"]
    assert report_not == set(prop(meta, "fda:vuln_assessment.not_covered_ref"))
    assert report_partly == set(prop(meta, "fda:vuln_assessment.partly_covered_ref"))
    assert report_not and report_partly


# ------------------------------------------------ final review: mitigation and resolved gaps

def test_customer_mitigation_is_a_mitigation_not_an_unknown():
    mit = {"mitigation": UnknownInfo(reason=Reason.unknown, justification="Upgrade to 3.0 planned for Q3")}
    doc = make_doc([comp("a", unknown_fields=mit), comp("b")])
    bom, _ = export(doc)
    a, b = bom["components"]
    assert prop(a, "fda:mitigation") == ["Upgrade to 3.0 planned for Q3"]
    assert prop(a, "fda:unknown.mitigation") == [] and prop(b, "fda:mitigation") == []
    assert validate_cdx(bom) is None
    d = to_spdx(doc)
    assert "mitigation: Upgrade to 3.0 planned for Q3" in d["packages"][1]["comment"]
    assert "unknown mitigation" not in d["packages"][1]["comment"]
    assert spdx_messages(d) == []


def test_an_empty_mitigation_stays_unknown():
    mit = {"mitigation": UnknownInfo(reason=Reason.unknown, justification="  ")}
    bom, _ = export(make_doc([comp("a", unknown_fields=mit)]))
    assert prop(bom["components"][0], "fda:mitigation") == []
    assert len(prop(bom["components"][0], "fda:unknown.mitigation")) == 1


def test_resolved_gaps_stay_listed_and_carry_their_justification():
    doc = make_doc([comp("a", producer=None)])
    gaps = [g.model_copy(update={"justification": "Supplier is the Pallets project"}) if g.kind == "missing_producer"
            else g for g in analyze(doc, [], ["q1"], today=date(2026, 11, 23))]
    assert any(g.kind == "missing_producer" and g.justification for g in gaps)
    bom = to_cyclonedx(doc, gaps, "0.1.0")
    a = bom["components"][0]
    assert "missing_producer:producer" in prop(a, "fda:gap")  # still listed
    assert prop(a, "fda:gap.resolved") == ["missing_producer:producer"]
    assert prop(a, "fda:gap.justification") == ["missing_producer:producer: Supplier is the Pallets project"]
    assert prop(a, "fda:gap.resolved").count("missing_producer:producer") == 1
    assert validate_cdx(bom) is None
    d = to_spdx(doc, gaps)
    assert "gap resolved by the customer, missing_producer:producer: Supplier is the Pallets project" in \
        d["packages"][1]["comment"]
    assert spdx_messages(d) == []


def test_unresolved_gaps_have_no_resolution_properties_and_document_level_ones_are_carried():
    doc = make_doc([comp("a")])
    plain = Gap(component_id=None, field="q1", kind="unanswered_question", message="m")
    done = plain.model_copy(update={"justification": "Not applicable here"})
    bom = to_cyclonedx(doc, [plain], "0.1.0")
    assert prop(bom["metadata"], "fda:gap.resolved") == []
    bom = to_cyclonedx(doc, [done], "0.1.0")
    assert prop(bom["metadata"], "fda:gap") == ["unanswered_question:q1"]
    assert prop(bom["metadata"], "fda:gap.justification") == ["unanswered_question:q1: Not applicable here"]
    assert validate_cdx(bom) is None
    d = to_spdx(doc, [done])
    assert "Gap resolved by the customer, unanswered_question:q1: Not applicable here" in d["comment"]
    assert spdx_messages(d) == []


def test_vulnerability_aliases_are_cyclonedx_references_and_validate():
    v = Vulnerability(id="GHSA-xxxx-yyyy-zzzz", source="OSV", in_kev=False, looked_up_on=date(2026, 11, 23),
                      aliases=["CVE-2024-0001", "PYSEC-2024-1"])
    bom, _ = export(make_doc([comp("a", vulnerabilities=[v])]))
    [entry] = bom["vulnerabilities"]
    assert entry["id"] == "GHSA-xxxx-yyyy-zzzz"
    assert entry["references"] == [{"id": "CVE-2024-0001", "source": {"name": "NVD"}},
                                   {"id": "PYSEC-2024-1", "source": {"name": "OSV"}}]
    assert validate_cdx(bom) is None
    plain = Vulnerability(id="CVE-2024-0002", source="OSV", in_kev=False, looked_up_on=date(2026, 11, 23))
    assert "references" not in export(make_doc([comp("a", vulnerabilities=[plain])]))[0]["vulnerabilities"][0]
