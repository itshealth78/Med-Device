import re
import time
from datetime import date, datetime
from pathlib import Path

import pytest

from fda_sbom import gaps as gaps_module
from fda_sbom.gaps import KNOWN_UNKNOWN_FIELD_KINDS, Completeness, Gap, analyze, summarize
from fda_sbom.model import (
    Component,
    Confidence,
    Origin,
    Provenance,
    Reason,
    SbomDocument,
    SupportLevel,
    UnknownInfo,
)
from fda_sbom.normalize import Conflict

TODAY = date(2026, 11, 23)


def prov(confidence=Confidence.parsed):
    return Provenance(source="manifest", detail="a.json", confidence=confidence)


def clean(cid="c1", **kw) -> Component:
    base = dict(
        id=cid, name=cid, producer="Acme", version="1.0",
        identifiers=[f"pkg:generic/{cid}@1.0"], origin=Origin.open_source,
        support_level=SupportLevel.actively_maintained,
        provenance=[prov()], lookup_status={"vuln": "ok", "support": "ok"},
    )
    base.update(kw)
    return Component(**base)


def doc(*components) -> SbomDocument:
    return SbomDocument(
        device_name="d", build_version="1", components=list(components),
        author="a", generation_context="pre-market", created=datetime(2026, 11, 23, 12, 0),
    )


def run(*components, conflicts=(), unanswered=(), today=TODAY):
    return analyze(doc(*components), list(conflicts), list(unanswered), today=today)


def kinds(gaps, cid=None):
    return [g.kind for g in gaps if cid is None or g.component_id == cid]


def test_clean_component_has_no_gaps():
    assert run(clean()) == []


def test_missing_version_is_gap():
    gaps = run(clean(version="unknown"))
    g = next(g for g in gaps if g.kind == "missing_version")
    assert (g.component_id, g.field, g.reason) == ("c1", "version", Reason.unknown)
    assert g.message


def test_missing_identifier_gap():
    gaps = run(clean(identifiers=[]))
    assert kinds(gaps) == ["missing_identifier"]
    assert gaps[0].field == "identifiers"


def test_no_support_info_gap():
    gaps = run(clean(support_level=SupportLevel.unknown))
    assert kinds(gaps) == ["missing_support"]


def test_failed_lookup_is_gap_not_clean():
    gaps = run(clean(lookup_status={"vuln": "failed", "support": "ok"}))
    assert kinds(gaps) == ["lookup_failed"]
    assert gaps[0].field == "vuln"
    assert gaps[0].reason == Reason.unknown


def test_ai_component_listed_unconfirmed():
    gaps = run(clean(provenance=[prov(Confidence.ai_unconfirmed)]))
    assert kinds(gaps) == ["ai_unconfirmed"]
    assert gaps[0].reason == Reason.ai_unconfirmed


def test_conflict_becomes_gap():
    c = clean(version="unknown")
    gaps = run(c, conflicts=[Conflict(component_id="c1", versions={"1.0": "a", "2.0": "b"})])
    assert kinds(gaps) == ["version_conflict"]
    assert gaps[0].reason == Reason.unknown
    assert "1.0" not in gaps[0].message


def test_past_end_of_support_requires_mitigation():
    gaps = run(clean(end_of_support=date(2026, 1, 1)))
    assert kinds(gaps) == ["legacy_no_mitigation"]
    assert gaps[0].reason == Reason.unknown


def test_past_end_of_support_with_mitigation_text_no_gap():
    info = UnknownInfo(reason=Reason.withheld, justification="isolated network segment")
    assert run(clean(end_of_support=date(2026, 1, 1), unknown_fields={"mitigation": info})) == []


def test_past_end_of_support_blank_mitigation_still_gap():
    info = UnknownInfo(reason=Reason.withheld, justification="   ")
    gaps = run(clean(end_of_support=date(2026, 1, 1), unknown_fields={"mitigation": info}))
    assert kinds(gaps) == ["legacy_no_mitigation"]


def test_future_end_of_support_no_gap():
    assert run(clean(end_of_support=date(2027, 6, 1))) == []


def test_today_injection():
    c = clean(end_of_support=date(2026, 6, 1))
    assert run(c, today=date(2026, 5, 1)) == []
    assert kinds(run(c, today=date(2026, 7, 1))) == ["legacy_no_mitigation"]


def test_today_defaults_to_real_today():
    c = clean(end_of_support=date(1999, 1, 1))
    assert kinds(analyze(doc(c), [], [])) == ["legacy_no_mitigation"]


def test_unanswered_gap_shape():
    gaps = run(unanswered=["q3"])
    assert len(gaps) == 1
    g = gaps[0]
    assert (g.kind, g.component_id, g.field, g.reason) == (
        "unanswered_question", None, "q3", Reason.unknown)
    assert g.key == "unanswered_question:-:q3"


def test_low_confidence_scan_gap():
    gaps = run(clean(provenance=[prov(Confidence.scanned_low)]))
    assert kinds(gaps) == ["low_confidence_scan"]
    assert gaps[0].reason == Reason.unknown


def test_low_confidence_scan_confirmed_by_other_source_no_gap():
    assert run(clean(provenance=[prov(Confidence.scanned_low), prov(Confidence.verified)])) == []


def test_vuln_not_run_unknown_version_is_unavailable():
    c = clean(version="unknown", lookup_status={"vuln": "not_run", "support": "not_run"},
              support_level=SupportLevel.actively_maintained)
    gaps = run(c)
    assert "vuln_lookup_unavailable" in kinds(gaps)
    g = next(g for g in gaps if g.kind == "vuln_lookup_unavailable")
    assert "NOT covered" in g.message
    assert "lookup_failed" not in kinds(gaps)


def test_support_lookup_failed():
    gaps = run(clean(lookup_status={"vuln": "ok", "support": "failed"},
                     support_level=SupportLevel.unknown))
    assert kinds(gaps) == ["lookup_failed"]
    assert gaps[0].field == "support"


def info(text="x"):
    return UnknownInfo(reason=Reason.unknown, justification=text)


def test_missing_name_flag():
    assert kinds(run(clean(unknown_fields={"name": info()}))) == ["missing_name"]


def test_missing_producer():
    assert kinds(run(clean(producer=None))) == ["missing_producer"]


def test_missing_origin():
    assert kinds(run(clean(origin=Origin.unknown))) == ["missing_origin"]


def test_redacted_value():
    gaps = run(clean(unknown_fields={"name_redacted": info(), "licenses_redacted": info()}))
    assert [(g.kind, g.field) for g in gaps] == [
        ("redacted_value", "licenses"), ("redacted_value", "name")]


def test_identifier_dropped_replaces_missing_identifier():
    gaps = run(clean(identifiers=[], unknown_fields={"identifiers": info()}))
    assert kinds(gaps) == ["identifier_dropped"]


def test_hash_dropped():
    assert kinds(run(clean(unknown_fields={"hashes": info()}))) == ["hash_dropped"]


def test_support_not_mapped_not_doubled_with_missing_support():
    gaps = run(clean(support_level=SupportLevel.unknown,
                     unknown_fields={"support_lookup": info()}))
    assert kinds(gaps) == ["support_not_mapped"]


def test_vuln_ids_dropped():
    assert kinds(run(clean(unknown_fields={"vuln_ids_dropped": info()}))) == ["vuln_ids_dropped"]


def test_patched_component():
    assert kinds(run(clean(unknown_fields={"upstream_match": info()}))) == ["patched_component"]


def test_vuln_lookup_flag_with_ok_status_is_unavailable():
    assert kinds(run(clean(unknown_fields={"vuln_lookup": info()}))) == ["vuln_lookup_unavailable"]


def test_many_issues_one_gap_per_hole():
    c = clean(version="unknown", identifiers=[], producer=None, origin=Origin.unknown,
              support_level=SupportLevel.unknown,
              lookup_status={"vuln": "not_run", "support": "not_run"},
              provenance=[prov(Confidence.ai_unconfirmed)])
    gaps = run(c)
    assert kinds(gaps) == [
        "missing_version", "missing_identifier", "missing_producer", "missing_origin",
        "missing_support", "vuln_lookup_unavailable", "ai_unconfirmed"]
    assert len({g.key for g in gaps}) == len(gaps) == 7


def test_keys_unique_and_format():
    c = clean(version="unknown", identifiers=[])
    gaps = run(c, conflicts=[Conflict("zzz", {"1": "a", "2": "b"})], unanswered=["q1", "q2"])
    keys = [g.key for g in gaps]
    assert len(set(keys)) == len(keys)
    g = next(g for g in gaps if g.kind == "missing_version")
    assert g.key == "missing_version:c1:version"


def test_gap_key_read_only():
    g = run(clean(version="unknown"))[0]
    with pytest.raises((AttributeError, ValueError, TypeError)):
        g.key = "x"


def test_deterministic_and_ordered():
    a = clean("a", version="unknown")
    b = clean("b", identifiers=[], version="unknown")
    first = run(b, a)
    assert first == run(b, a)
    assert [g.component_id for g in first] == ["b", "b", "a"]
    assert kinds(first, "b") == ["missing_version", "missing_identifier"]


def test_empty_doc():
    assert run() == []
    assert summarize(doc(), []) == Completeness(
        total=0, verified=0, ai_unconfirmed=0, with_gaps=0, gap_count=0)


def test_completeness_counts():
    ok = clean("ok")
    customer = clean("cust", provenance=[prov(Confidence.customer_entered)])
    gappy = clean("gappy", version="unknown")
    ai = clean("ai", provenance=[prov(Confidence.ai_unconfirmed)])
    d = doc(ok, customer, gappy, ai)
    gaps = analyze(d, [], ["q1"], today=TODAY)
    comp = summarize(d, gaps)
    assert comp == Completeness(total=4, verified=2, ai_unconfirmed=1, with_gaps=2,
                                gap_count=len(gaps))
    assert len(gaps) == 3  # missing_version, ai_unconfirmed, unanswered


def test_duplicate_ids_do_not_crash():
    d = doc(clean("x"), clean("x", version="unknown"))
    gaps = analyze(d, [], [], today=TODAY)
    assert summarize(d, gaps).total == 2


def test_no_provenance_is_not_verified():
    d = doc(clean(provenance=[]))
    assert summarize(d, analyze(d, [], [], today=TODAY)).verified == 0


def test_every_unknown_field_key_in_source_is_mapped():
    src = Path(gaps_module.__file__).parents[1]
    pattern = re.compile(r'unknown(?:_fields)?\["([a-z_]+)"\]')
    found = set()
    for path in src.rglob("*.py"):
        if path.name == "gaps.py":
            continue
        found.update(pattern.findall(path.read_text()))
    assert "vuln_lookup" in found  # the scan really finds keys
    for key in found:
        assert key in KNOWN_UNKNOWN_FIELD_KINDS or key.endswith("_redacted"), key


def test_5000_components_performance():
    comps = [clean(f"c{i}", version="unknown" if i % 2 else "1.0") for i in range(5000)]
    d = doc(*comps)
    start = time.monotonic()
    gaps = analyze(d, [], [], today=TODAY)
    summarize(d, gaps)
    assert time.monotonic() - start < 5
