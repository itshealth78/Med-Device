import ast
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
    assert [(g.kind, g.field) for g in gaps] == [
        ("missing_support", "end_of_support"), ("missing_support", "support_level")]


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


def test_hash_dropped():
    assert kinds(run(clean(unknown_fields={"hashes": info()}))) == ["hash_dropped"]


def test_support_not_mapped_not_doubled_with_missing_support():
    gaps = run(clean(support_level=SupportLevel.unknown,
                     unknown_fields={"support_lookup": info()}))
    assert kinds(gaps) == ["support_not_mapped"]


def test_vuln_ids_dropped():
    assert kinds(run(clean(unknown_fields={"vuln_ids_dropped": info()}))) == ["vuln_ids_dropped"]


def test_vulns_truncated_flag_drives_its_own_gap():
    gaps = run(clean(unknown_fields={"vulns_truncated": info()}))
    assert kinds(gaps) == ["vulns_truncated"]
    assert gaps[0].field == "vulnerabilities" and "500" in gaps[0].message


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
        "missing_support", "missing_support", "vuln_lookup_unavailable", "ai_unconfirmed"]
    assert len({g.key for g in gaps}) == len(gaps) == 8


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


_ALIASES = re.compile(r"unknown|unk|flags")


def _name(node) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _is_flags(node) -> bool:
    return bool(_ALIASES.search(_name(node)))


def scan_unknown_keys(source: str, filename: str = "<src>"):
    """(literal keys, redacted-form count, dynamic f-string keys as (file, line))."""
    keys: set[str] = set()
    dynamic: list[tuple[str, int]] = []
    state = {"redacted": 0}

    def key_expr(node):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            keys.add(node.value)
        elif isinstance(node, ast.JoinedStr):
            tail = node.values[-1] if node.values else None
            if (len(node.values) == 2 and isinstance(node.values[0], ast.FormattedValue)
                    and isinstance(tail, ast.Constant) and tail.value == "_redacted"):
                state["redacted"] += 1
            else:
                dynamic.append((filename, node.lineno))

    def dict_expr(node):
        if isinstance(node, ast.Dict):
            for k in node.keys:
                if k is not None:
                    key_expr(k)

    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Subscript) and _is_flags(node.value):
            key_expr(node.slice)
        elif isinstance(node, ast.Call):
            if (isinstance(node.func, ast.Attribute) and _is_flags(node.func.value)
                    and node.func.attr in {"setdefault", "pop", "get", "update"}):
                if node.func.attr == "update":
                    for arg in node.args:
                        dict_expr(arg)
                    for kw in node.keywords:
                        if kw.arg:
                            keys.add(kw.arg)
                elif node.args:
                    key_expr(node.args[0])
            for kw in node.keywords:
                if kw.arg and _ALIASES.search(kw.arg):
                    dict_expr(kw.value)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if any(_is_flags(t) for t in targets):
                dict_expr(node.value)
        elif isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values):
                if (isinstance(k, ast.Constant) and isinstance(k.value, str)
                        and _ALIASES.search(k.value)):
                    dict_expr(v)
    return keys, state["redacted"], dynamic


def test_scanner_self_test_detects_each_pattern():
    src = (
        "unknown_fields['single'] = 1\n"
        'x.unknown_fields.setdefault("sd", 1)\n'
        'c = Component(unknown_fields={"dictlit": 1})\n'
        'c.model_copy(update={"unknown_fields": {"copyupd": 1}})\n'
        'unk[ "alias1" ] = 1\n'
        'flags["alias2"] = 1\n'
        'unknown_fields.update({"upd": 1})\n'
        'unknown_fields.pop("popped", None)\n'
        'unknown["with_digit2"] = 1\n'
        'unknown[f"{field}_redacted"] = 1\n'
        'unknown[f"{field}_other"] = 1\n'
    )
    keys, redacted, dynamic = scan_unknown_keys(src, "t.py")
    assert keys == {"single", "sd", "dictlit", "copyupd", "alias1", "alias2", "upd", "popped",
                    "with_digit2"}
    assert redacted == 1
    assert dynamic == [("t.py", 11)]


def test_every_unknown_field_key_in_source_is_mapped():
    src = Path(gaps_module.__file__).parents[1]
    found: set[str] = set()
    problems: list[str] = []
    for path in sorted(src.rglob("*.py")):
        if path.name == "gaps.py":
            continue
        keys, _, dynamic = scan_unknown_keys(path.read_text(), str(path))
        found |= keys
        problems += [f"dynamic unknown_fields key at {f}:{n}" for f, n in dynamic]
    assert not problems, problems
    assert "vuln_lookup" in found  # the scan really finds keys
    unmapped = {k for k in found if k not in KNOWN_UNKNOWN_FIELD_KINDS}
    assert not unmapped, unmapped


FLAG_DRIVEN = {k: v for k, v in KNOWN_UNKNOWN_FIELD_KINDS.items()
               if k not in {"version", "producer", "origin", "mitigation"}}


@pytest.mark.parametrize("key,kind", sorted(FLAG_DRIVEN.items()))
def test_each_mapped_flag_emits_its_kind(key, kind):
    gaps = run(clean(unknown_fields={key: info()}))
    assert kind in kinds(gaps)
    assert "unknown_field" not in kinds(gaps)


def test_runtime_unmapped_key_yields_unknown_field_gap():
    gaps = run(clean(unknown_fields={"licenses": info(), "weird": info()}))
    assert [(g.kind, g.field) for g in gaps] == [
        ("unknown_field", "licenses"), ("unknown_field", "weird")]
    assert gaps[0].message == "An unrecognized unknown-value flag was set on this component."


def test_identifiers_missing_and_flag_emit_both():
    gaps = run(clean(identifiers=[], unknown_fields={"identifiers": info()}))
    assert kinds(gaps) == ["missing_identifier", "identifier_dropped"]


def test_identifiers_present_with_flag_only_dropped():
    gaps = run(clean(unknown_fields={"identifiers": info()}))
    assert kinds(gaps) == ["identifier_dropped"]


def test_abandoned_without_eos_needs_mitigation():
    gaps = run(clean(support_level=SupportLevel.abandoned))
    assert [(g.kind, g.field) for g in gaps] == [
        ("missing_support", "end_of_support"), ("legacy_no_mitigation", "end_of_support")]


def test_no_longer_maintained_future_eos_needs_mitigation():
    gaps = run(clean(support_level=SupportLevel.no_longer_maintained,
                     end_of_support=date(2027, 6, 1)))
    assert kinds(gaps) == ["legacy_no_mitigation"]


def test_no_longer_maintained_with_mitigation_no_legacy_gap():
    m = UnknownInfo(reason=Reason.withheld, justification="air-gapped")
    gaps = run(clean(support_level=SupportLevel.no_longer_maintained,
                     end_of_support=date(2027, 6, 1), unknown_fields={"mitigation": m}))
    assert gaps == []


def test_actively_maintained_no_eos_is_exempt():
    assert run(clean(support_level=SupportLevel.actively_maintained)) == []


def test_level_unknown_future_eos_only_level_gap():
    gaps = run(clean(support_level=SupportLevel.unknown, end_of_support=date(2027, 6, 1)))
    assert [(g.kind, g.field) for g in gaps] == [("missing_support", "support_level")]


def test_end_of_support_today_is_not_past():
    assert run(clean(end_of_support=TODAY)) == []


def test_lookup_failed_messages_differ():
    v = run(clean(lookup_status={"vuln": "failed", "support": "ok"}))[0]
    s = run(clean(lookup_status={"vuln": "ok", "support": "failed"}))[0]
    assert v.message == ("The vulnerability lookup failed: this component is NOT covered by "
                         "the vulnerability assessment.")
    assert s.message == "The support-status lookup failed: support status is unknown."


def test_duplicate_ids_counted():
    d = doc(clean("x"), clean("x"), clean("y"))
    assert summarize(d, analyze(d, [], [], today=TODAY)).duplicate_ids == 2
    assert summarize(doc(clean("y")), []).duplicate_ids == 0


def test_5000_components_performance():
    comps = [clean(f"c{i}", version="unknown" if i % 2 else "1.0") for i in range(5000)]
    d = doc(*comps)
    start = time.monotonic()
    gaps = analyze(d, [], [], today=TODAY)
    summarize(d, gaps)
    assert time.monotonic() - start < 5


def test_the_vulnerability_cap_in_texts_comes_from_one_constant(monkeypatch):
    from fda_sbom import gaps, report
    from fda_sbom.enrich import enrich
    from fda_sbom.model import MAX_VULNS_PER_COMPONENT
    assert enrich.MAX_VULNS_PER_COMPONENT == MAX_VULNS_PER_COMPONENT == 500
    n = str(MAX_VULNS_PER_COMPONENT)
    assert n in gaps._MESSAGES["vulns_truncated"] and n in report.PARTIAL_REASONS["vulns_truncated"]
    assert n in enrich._TRUNCATED


# ------------------------------------------------------- customer confirmation

def confirmation():
    return Provenance(source="customer_confirmation", detail="", confidence=Confidence.customer_entered)


def test_confirmed_ai_component_has_no_ai_unconfirmed_gap():
    c = clean(provenance=[prov(Confidence.ai_unconfirmed), confirmation()])
    assert run(c) == []
    assert Confidence.ai_unconfirmed in {p.confidence for p in c.provenance}  # the trail keeps the AI entry


def test_confirmed_scan_component_has_no_low_confidence_gap():
    assert run(clean(provenance=[prov(Confidence.scanned_low), confirmation()])) == []


def test_customer_edit_alone_does_not_confirm_an_ai_component():
    edit = Provenance(source="customer_edit", detail="name", confidence=Confidence.customer_entered)
    assert kinds(run(clean(provenance=[prov(Confidence.ai_unconfirmed), edit]))) == ["ai_unconfirmed"]


def test_completeness_counts_only_unconfirmed_ai_components():
    unconfirmed = clean("a", provenance=[prov(Confidence.ai_unconfirmed)])
    confirmed = clean("b", provenance=[prov(Confidence.ai_unconfirmed), confirmation()])
    d = doc(unconfirmed, confirmed)
    comp = summarize(d, analyze(d, [], [], today=TODAY))
    assert (comp.ai_unconfirmed, comp.verified, comp.with_gaps) == (1, 1, 1)


def test_a_confirmed_component_with_another_gap_is_not_verified():
    d = doc(clean(version="unknown", provenance=[prov(Confidence.ai_unconfirmed), confirmation()]))
    comp = summarize(d, analyze(d, [], [], today=TODAY))
    assert (comp.ai_unconfirmed, comp.verified, comp.with_gaps) == (0, 0, 1)


def customer_edit():
    return Provenance(source="customer_edit", detail="licenses", confidence=Confidence.customer_entered)


def test_a_customer_edit_does_not_confirm_a_low_confidence_scan():
    c = clean(provenance=[prov(Confidence.scanned_low), customer_edit()])
    assert kinds(run(c)) == ["low_confidence_scan"]
    d = doc(c)
    comp = summarize(d, analyze(d, [], [], today=TODAY))
    assert (comp.verified, comp.with_gaps) == (0, 1)


def test_a_confirmation_after_an_edit_clears_the_low_confidence_scan():
    assert run(clean(provenance=[prov(Confidence.scanned_low), customer_edit(), confirmation()])) == []


def test_a_component_with_only_an_edit_entry_is_not_confirmed_or_verified():
    d = doc(clean(provenance=[customer_edit()]))
    gaps = analyze(d, [], [], today=TODAY)
    comp = summarize(d, gaps)
    assert gaps == [] and (comp.verified, comp.ai_unconfirmed, comp.with_gaps) == (0, 0, 0)


def test_summarize_alone_counts_an_edited_scan_as_unverified():
    d = doc(clean(provenance=[prov(Confidence.scanned_low), customer_edit()]))
    comp = summarize(d, analyze(d, [], [], today=TODAY))
    assert (comp.verified, comp.with_gaps, comp.gap_count) == (0, 1, 1)
