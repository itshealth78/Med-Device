import json
import sqlite3
import threading
import time
from pathlib import Path
from datetime import date, datetime, timedelta, timezone

import pytest

from fda_sbom.enrich.clients import VulnRecord
from fda_sbom.gaps import Gap
from fda_sbom.jobs import InputKind, JobBusy, JobError, JobLocked, JobNotFound, JobStore, pipeline, review
from fda_sbom.jobs import store as store_module
from fda_sbom.jobs.errors import ResultUnreadable
from fda_sbom.jobs.pipeline import Dependencies, load_result, load_result_summary, run_pipeline
from fda_sbom.export.cyclonedx_out import to_cyclonedx
from fda_sbom.model import Component, Confidence, Origin, Provenance, Reason, SupportLevel, UnknownInfo
from fda_sbom.report import render_report
from test_pipeline import DOC, REQ, TODAY, Clock, FakeKev, FakeLlm, FakeRunner, FakeSupport, FakeVuln

CANARY = "CANARY-customer-text"
GOOD_PURL = "pkg:pypi/requests@2.32.0"


class SpyVuln(FakeVuln):
    def __init__(self, records=()):
        super().__init__(records)
        self.calls = []

    def lookup(self, identifier, version):
        self.calls.append((identifier, version))
        return self.records


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def store(tmp_path, clock):
    return JobStore(tmp_path / "data", now=clock)


@pytest.fixture
def job(store):
    return store.create_job("alice", "Pump X", "1.0")


@pytest.fixture
def make_deps():
    def make(**overrides):
        values = dict(vuln=FakeVuln(), kev=FakeKev(), support=FakeSupport(), llm=FakeLlm(),
                      runner=FakeRunner(), today=TODAY,
                      now=lambda: datetime(2026, 11, 23, 12, tzinfo=timezone.utc), author="Acme QA")
        values.update(overrides)
        return Dependencies(**values)
    return make


@pytest.fixture
def deps(make_deps):
    return make_deps()


def go(store, job, deps):
    return run_pipeline(store, job, "alice", deps)


def seeded(store, job, deps):
    """A job with a manifest, analyzed once; returns (result, id of requests, id of flask)."""
    store.add_upload(job, "alice", "requirements.txt", REQ, InputKind.manifest)
    result = go(store, job, deps)
    ids = {c.name: c.id for c in result.document.components}
    return result, ids["requests"], ids["flask"]


def by_id(result, cid):
    return next(c for c in result.document.components if c.id == cid)


def put_overlay(store, job, blob):
    """Write review.json behind the store's back (write_result refuses that name)."""
    (store._root / job / "results" / "review.json").write_bytes(blob)


def overlay(store, job):
    return review.load_overlay(store, job, "alice")


# ------------------------------------------------------------------ confirm

def test_confirm_changes_confidence_to_customer_entered(store, job, deps):
    store.add_upload(job, "alice", "notes.txt", DOC.encode(), InputKind.document)
    first = go(store, job, deps)
    comp = first.document.components[0]
    assert [g.kind for g in first.gaps if g.kind == "ai_unconfirmed"] == ["ai_unconfirmed"]
    assert first.completeness.ai_unconfirmed == 1
    review.confirm_component(store, job, "alice", comp.id)
    second = go(store, job, deps)
    after = second.document.components[0]
    assert [(p.source, p.confidence) for p in after.provenance][-1] == ("customer_confirmation",
                                                                         Confidence.customer_entered)
    assert Confidence.ai_unconfirmed in {p.confidence for p in after.provenance}  # audit trail keeps both
    assert not [g for g in second.gaps if g.kind == "ai_unconfirmed"]
    assert second.completeness.ai_unconfirmed == 0


def test_confirming_a_component_without_unconfirmed_provenance_changes_nothing(store, job, deps):
    first, rid, _ = seeded(store, job, deps)
    review.confirm_component(store, job, "alice", rid)
    second = go(store, job, deps)
    assert by_id(second, rid).provenance == by_id(first, rid).provenance


def test_repeated_confirm_is_idempotent_and_bumps_the_revision_once(store, job, deps):
    _, rid, _ = seeded(store, job, deps)
    review.confirm_component(store, job, "alice", rid)
    review.confirm_component(store, job, "alice", rid)
    assert overlay(store, job).revision == 1
    assert list(overlay(store, job).confirmed) == [rid]


def test_unconfirm_removes_the_confirmation(store, job, deps):
    _, rid, _ = seeded(store, job, deps)
    review.confirm_component(store, job, "alice", rid)
    review.unconfirm_component(store, job, "alice", rid)
    assert dict(overlay(store, job).confirmed) == {} and overlay(store, job).revision == 2


def test_each_action_bumps_the_revision_once_and_stamps_the_store_clock(store, job, clock, deps):
    _, rid, _ = seeded(store, job, deps)
    clock.t = T = datetime(2026, 5, 5, tzinfo=timezone.utc)
    review.confirm_component(store, job, "alice", rid)
    review.edit_component(store, job, "alice", rid, version="2.0", licenses=["MIT"])
    review.resolve_gap(store, job, "alice", f"support_not_mapped:{rid}:support", "known")
    ov = overlay(store, job)
    assert ov.revision == 3
    assert ov.confirmed[rid].at == T and ov.edits[rid]["version"].at == T and ov.resolutions[
        f"support_not_mapped:{rid}:support"].at == T


def test_the_empty_overlay_when_nothing_was_saved(store, job):
    ov = overlay(store, job)
    assert (ov.revision, dict(ov.confirmed), dict(ov.edits), dict(ov.resolutions)) == (0, {}, {}, {})


# -------------------------------------------------------------------- edits

def _comp(**kw):
    base = dict(id="c1", name="old", producer="OldCo", version="1.0", origin=Origin.open_source,
                identifiers=["pkg:pypi/old@1.0"], provenance=[Provenance(source="manifest", detail="a",
                                                                         confidence=Confidence.parsed)],
                unknown_fields={n: UnknownInfo(reason=Reason.unknown, justification="x")
                                for n in ("name", "version", "producer", "origin")})
    base.update(kw)
    return Component(**base)


def _apply(store, job, **edits):
    review.edit_component(store, job, "alice", "c1", **edits)
    ov = overlay(store, job)
    return review.apply_post_enrich(review.apply_pre_enrich([_comp()], ov), ov)[0]


@pytest.mark.parametrize("field,value,attr,expected", [
    ("name", "newname", "name", "newname"),
    ("version", "2.4.1", "version", "2.4.1"),
    ("producer", "NewCo", "producer", "NewCo"),
    ("origin", "commercial", "origin", Origin.commercial),
    ("origin", Origin.manufacturer, "origin", Origin.manufacturer),
    ("support_level", "abandoned", "support_level", SupportLevel.abandoned),
    ("end_of_support", "2027-01-31", "end_of_support", date(2027, 1, 31)),
    ("end_of_support", None, "end_of_support", None),
    ("identifiers", [GOOD_PURL, "cpe:2.3:a:psf:requests:2.32.0:*:*:*:*:*:*:*"], "identifiers",
     [GOOD_PURL, "cpe:2.3:a:psf:requests:2.32.0:*:*:*:*:*:*:*"]),
    ("licenses", ["MIT", "Apache-2.0"], "licenses", ["MIT", "Apache-2.0"]),
    ("device_functions", ["infusion control"], "device_functions", ["infusion control"]),
])
def test_each_allowed_edit_is_applied(store, job, field, value, attr, expected):
    assert getattr(_apply(store, job, **{field: value}), attr) == expected


def test_a_mitigation_edit_sets_exactly_what_the_legacy_rule_reads(store, job):
    c = _apply(store, job, mitigation="network isolated")
    assert c.unknown_fields["mitigation"] == UnknownInfo(reason=Reason.unknown, justification="network isolated")


def test_an_edit_appends_customer_edit_provenance_and_clears_the_unknown_flag(store, job):
    c = _apply(store, job, version="2.0", producer="NewCo")
    assert c.provenance[-1] == Provenance(source="customer_edit", detail="producer,version",
                                          confidence=Confidence.customer_entered)
    assert "version" not in c.unknown_fields and "producer" not in c.unknown_fields
    assert "name" in c.unknown_fields and "origin" in c.unknown_fields


def test_setting_the_current_value_is_allowed(store, job):
    assert _apply(store, job, version="1.0").version == "1.0"


@pytest.mark.parametrize("field,value,message", [
    ("origin", "nonsense", "invalid value"), ("support_level", 7, "invalid value"),
    ("end_of_support", "2026-13-01", "invalid value"), ("end_of_support", "20261101", "invalid value"),
    ("end_of_support", 5, "invalid value"),
    ("version", "unknown", "invalid value"), ("version", " Unknown ", "invalid value"),
    ("name", "   ", "invalid value"), ("name", 5, "invalid value"), ("producer", "", "invalid value"),
    ("identifiers", "pkg:pypi/a@1", "invalid identifier"), ("identifiers", ["http://evil.example/x"], "invalid identifier"),
    ("identifiers", [GOOD_PURL, "pkg:npm/a@1?repository_url=https://x.example"], "invalid identifier"),
    ("identifiers", [5], "invalid identifier"),
    ("licenses", [5], "invalid value"), ("licenses", ["  "], "invalid value"), ("licenses", "MIT", "invalid value"),
    ("mitigation", "", "invalid value"),
])
def test_invalid_edit_values_raise_constant_text_and_store_nothing(store, job, field, value, message):
    with pytest.raises(ValueError) as info:
        review.edit_component(store, job, "alice", "c1", **{field: value})
    assert str(info.value) == message
    assert overlay(store, job).revision == 0


def test_an_unknown_field_is_refused_without_echoing_its_name(store, job):
    with pytest.raises(ValueError) as info:
        review.edit_component(store, job, "alice", "c1", **{CANARY: "x"})
    assert str(info.value) == "invalid field"
    with pytest.raises(ValueError, match="^invalid field$"):
        review.revert_component_edit(store, job, "alice", "c1", CANARY)


def test_one_bad_field_stores_none_of_the_edit(store, job):
    with pytest.raises(ValueError):
        review.edit_component(store, job, "alice", "c1", version="2.0", origin="nonsense")
    assert dict(overlay(store, job).edits) == {}


def test_an_edit_without_fields_is_refused(store, job):
    with pytest.raises(ValueError, match="^no edits given$"):
        review.edit_component(store, job, "alice", "c1")


def test_credential_shaped_edit_text_is_redacted_and_flagged(store, job):
    c = _apply(store, job, producer="Acme https://user:hunter2@host.example/a")
    assert "hunter2" not in c.producer and "user" not in c.producer
    assert c.unknown_fields["producer_redacted"].reason == Reason.unknown
    assert "hunter2" not in store.read_result(job, "alice", "review.json").decode()


def test_clean_edit_text_sets_no_redaction_flag(store, job):
    c = _apply(store, job, producer="Acme  Medical")  # whitespace collapse only
    assert c.producer == "Acme Medical" and "producer_redacted" not in c.unknown_fields


def test_revert_removes_the_edit(store, job):
    review.edit_component(store, job, "alice", "c1", version="2.0", licenses=["MIT"])
    review.revert_component_edit(store, job, "alice", "c1", "version")
    assert set(overlay(store, job).edits["c1"]) == {"licenses"}
    review.revert_component_edit(store, job, "alice", "c1", "licenses")
    assert dict(overlay(store, job).edits) == {}


def test_reverting_an_edit_that_does_not_exist_changes_nothing(store, job):
    review.revert_component_edit(store, job, "alice", "c1", "version")
    assert overlay(store, job).revision == 0


def test_apply_functions_do_not_mutate_their_inputs(store, job):
    review.edit_component(store, job, "alice", "c1", version="2.0", licenses=["MIT"], mitigation="m")
    review.confirm_component(store, job, "alice", "c1")
    review.resolve_gap(store, job, "alice", "legacy_no_mitigation:c1:end_of_support", "plan")
    ov = overlay(store, job)
    original = _comp(provenance=[Provenance(source="syft", detail="a", confidence=Confidence.scanned_low)])
    snapshot = original.model_dump()
    gap = Gap(component_id="c1", field="x", kind="missing_version", message="m")
    gaps = (gap,)
    pre = review.apply_pre_enrich([original], ov)
    post = review.apply_post_enrich(pre, ov)
    review.apply_gap_resolutions(gaps, ov)
    assert original.model_dump() == snapshot and gap.justification == "" and pre[0] is not original
    assert post[0].licenses == ["MIT"] and pre[0].licenses == []


# --------------------------------------------------- placement in the pipeline

def test_a_version_edit_is_used_for_the_vulnerability_lookup(store, job, make_deps):
    spy = SpyVuln([VulnRecord(id="GHSA-xxxx-yyyy-zzzz", source="osv")])
    deps = make_deps(vuln=spy)
    first, rid, _ = seeded(store, job, deps)
    assert ("pkg:pypi/requests@2.31.0", "2.31.0") in spy.calls
    review.edit_component(store, job, "alice", rid, version="2.32.0")
    spy.calls.clear()
    second = go(store, job, deps)
    assert [v for i, v in spy.calls if "requests" in i] == ["2.32.0"]
    assert by_id(second, rid).version == "2.32.0" and by_id(second, rid).id == rid


def test_licenses_and_support_edits_are_applied_after_enrichment(store, job, make_deps):
    class Support(FakeSupport):
        def lookup(self, name, version):
            raise AssertionError("not used for library purls")
    deps = make_deps(support=Support())
    _, rid, _ = seeded(store, job, deps)
    review.edit_component(store, job, "alice", rid, licenses=["MIT"], support_level="abandoned")
    result = go(store, job, deps)
    c = by_id(result, rid)
    assert (c.licenses, c.support_level) == (["MIT"], SupportLevel.abandoned)
    assert c.lookup_status["vuln"] == "ok"  # enrichment still ran on the edited component


def test_an_edited_component_keeps_its_id_and_carries_the_edit_provenance(store, job, deps):
    _, rid, _ = seeded(store, job, deps)
    review.edit_component(store, job, "alice", rid, name="Requests lib")
    c = by_id(go(store, job, deps), rid)
    assert c.name == "Requests lib"
    assert [p for p in c.provenance if p.source == "customer_edit"] == [
        Provenance(source="customer_edit", detail="name", confidence=Confidence.customer_entered)]


def test_call_order_is_load_pre_enrich_post_enrich_resolutions(store, job, deps, monkeypatch):
    store.add_upload(job, "alice", "requirements.txt", REQ, InputKind.manifest)
    calls = []
    ov = review.Overlay()
    monkeypatch.setattr(review, "load_overlay", lambda s, j, o: (calls.append("load"), ov)[1])
    monkeypatch.setattr(review, "apply_pre_enrich",
                        lambda c, o: (calls.append(("pre", [x.lookup_status["vuln"] for x in c])), c)[1])
    monkeypatch.setattr(review, "apply_post_enrich",
                        lambda c, o: (calls.append(("post", [x.lookup_status["vuln"] for x in c])), c)[1])
    monkeypatch.setattr(review, "apply_gap_resolutions", lambda g, o: (calls.append("gaps"), g)[1])
    go(store, job, deps)
    assert calls == ["load", ("pre", ["not_run", "not_run"]), ("post", ["ok", "ok"]), "gaps"]


def test_result_json_holds_no_overlay_metadata_but_the_summary_has_the_revision(store, job, deps):
    _, rid, _ = seeded(store, job, deps)
    review.edit_component(store, job, "alice", rid, version="2.0")
    go(store, job, deps)
    raw = store.read_result(job, "alice", "result.json").decode()
    assert "revision" not in raw and "2026-01-01T00" not in raw  # no overlay timestamp
    assert load_result_summary(store, job, "alice").overlay_revision == 1


# ------------------------------------------------------------ gap resolution

def test_a_resolution_sets_the_justification_and_the_gap_stays_visible(store, job, deps):
    first, rid, _ = seeded(store, job, deps)
    gap = next(g for g in first.gaps if g.kind == "support_not_mapped" and g.component_id == rid)
    review.resolve_gap(store, job, "alice", gap.key, "Supplier confirmed in writing")
    second = go(store, job, deps)
    same = next(g for g in second.gaps if g.key == gap.key)
    assert same.justification == "Supplier confirmed in writing"
    assert len(second.gaps) == len(first.gaps)
    assert second.completeness.gap_count == first.completeness.gap_count


def test_a_resolution_for_a_missing_gap_gives_one_counted_warning(store, job, deps):
    seeded(store, job, deps)
    review.resolve_gap(store, job, "alice", f"missing_version:gone-{CANARY}:version", "x")
    review.resolve_gap(store, job, "alice", "missing_version:other:version", "y")
    result = go(store, job, deps)
    assert [w for w in result.warnings if "review" in w] == [
        "2 review entries referred to components or gaps that are no longer present."]
    assert not any(CANARY in w for w in result.warnings)


def test_overlay_entries_for_missing_components_give_one_counted_warning(store, job, deps):
    seeded(store, job, deps)
    review.confirm_component(store, job, "alice", "ghost")
    review.edit_component(store, job, "alice", "ghost", version="1", licenses=["MIT"])
    result = go(store, job, deps)
    assert [w for w in result.warnings if "review" in w] == [
        "3 review entries referred to components or gaps that are no longer present."]


def test_a_matching_overlay_produces_no_warning(store, job, deps):
    _, rid, _ = seeded(store, job, deps)
    review.confirm_component(store, job, "alice", rid)
    review.edit_component(store, job, "alice", rid, licenses=["MIT"])
    assert not [w for w in go(store, job, deps).warnings if "review" in w]


@pytest.mark.parametrize("key", [
    "", "nokind", "bogus_kind:c1:version", "missing_version:version", "missing_version:c1:",
    "missing_version::version", "missing_version:c1:ver\nsion", "x" * 9000, 5, None,
    "missing_version:" + "a" * 5000 + ":version",
])
def test_malformed_gap_keys_are_rejected_with_constant_text(store, job, key):
    with pytest.raises(ValueError) as info:
        review.resolve_gap(store, job, "alice", key, "why")
    assert str(info.value) == "invalid gap key"
    assert overlay(store, job).revision == 0


@pytest.mark.parametrize("key", [
    "missing_version:c1:version", "missing_identifier:pypi/requests:identifiers",
    "missing_version:pkg:deb/x:y:version", "unanswered_question:-:q1", "unsupported_input:-:upload:3",
])
def test_well_formed_gap_keys_are_accepted(store, job, key):
    review.resolve_gap(store, job, "alice", key, "reason")
    assert key in overlay(store, job).resolutions


@pytest.mark.parametrize("text", ["", "   ", 5, None])
def test_a_resolution_needs_a_justification(store, job, text):
    with pytest.raises(ValueError, match="^invalid value$"):
        review.resolve_gap(store, job, "alice", "missing_version:c1:version", text)


def test_resolution_text_is_scrubbed(store, job):
    review.resolve_gap(store, job, "alice", "missing_version:c1:version", "see https://u:pw@host.example/x")
    assert "pw" not in overlay(store, job).resolutions["missing_version:c1:version"].justification


def test_clearing_a_resolution(store, job):
    review.resolve_gap(store, job, "alice", "missing_version:c1:version", "x")
    review.clear_gap_resolution(store, job, "alice", "missing_version:c1:version")
    review.clear_gap_resolution(store, job, "alice", "missing_version:c1:version")
    ov = overlay(store, job)
    assert dict(ov.resolutions) == {} and ov.revision == 2


def test_a_legacy_resolution_becomes_the_mitigation_and_the_gap_goes_away(store, job, deps):
    _, rid, _ = seeded(store, job, deps)
    review.edit_component(store, job, "alice", rid, support_level="abandoned")
    with_gap = go(store, job, deps)
    key = f"legacy_no_mitigation:{rid}:end_of_support"
    assert key in {g.key for g in with_gap.gaps}
    review.resolve_gap(store, job, "alice", key, "Isolated on a closed VLAN until replaced")
    result = go(store, job, deps)
    assert key not in {g.key for g in result.gaps}
    assert by_id(result, rid).unknown_fields["mitigation"].justification == "Isolated on a closed VLAN until replaced"
    assert not [w for w in result.warnings if "review" in w]
    html = render_report(result.document, list(result.gaps), result.completeness)
    assert "Isolated on a closed VLAN until replaced" in html


def test_an_explicit_mitigation_edit_wins_over_a_legacy_resolution(store, job, deps):
    _, rid, _ = seeded(store, job, deps)
    review.resolve_gap(store, job, "alice", f"legacy_no_mitigation:{rid}:end_of_support", "from resolution")
    review.edit_component(store, job, "alice", rid, mitigation="from edit")
    assert by_id(go(store, job, deps), rid).unknown_fields["mitigation"].justification == "from edit"


# --------------------------------------------------------------------- caps

def test_justification_cap(store, job):
    review.resolve_gap(store, job, "alice", "missing_version:c1:version", "j" * 2000)
    with pytest.raises(JobError, match="^review data too large$"):
        review.resolve_gap(store, job, "alice", "missing_version:c2:version", "j" * 2001)


def test_edit_value_cap(store, job):
    review.edit_component(store, job, "alice", "c1", name="n" * 500)
    for kwargs in ({"name": "n" * 501}, {"licenses": ["l" * 501]}, {"device_functions": ["f" * 501]},
                   {"mitigation": "m" * 2001}):
        with pytest.raises(JobError, match="^review data too large$"):
            review.edit_component(store, job, "alice", "c1", **kwargs)


def test_identifier_cap(store, job):
    many = [f"pkg:pypi/a{i}@1" for i in range(20)]
    review.edit_component(store, job, "alice", "c1", identifiers=many)
    with pytest.raises(JobError, match="^review data too large$"):
        review.edit_component(store, job, "alice", "c1", identifiers=many + ["pkg:pypi/z@1"])


def test_entry_cap(store, job, monkeypatch):
    monkeypatch.setattr(review, "MAX_ENTRIES", 3)
    for i in range(3):
        review.confirm_component(store, job, "alice", f"c{i}")
    with pytest.raises(JobError, match="^review data too large$"):
        review.confirm_component(store, job, "alice", "c9")
    assert overlay(store, job).revision == 3


def test_the_documented_entry_cap_is_20000():
    assert review.MAX_ENTRIES == 20_000


def test_the_overlay_blob_cap_is_5_mib(store, job, monkeypatch):
    assert store_module.MAX_OVERLAY_BYTES == 5 * 1024 * 1024
    monkeypatch.setattr(store_module, "MAX_OVERLAY_BYTES", 300)
    with pytest.raises(JobError, match="^review data too large$"):
        review.resolve_gap(store, job, "alice", "missing_version:c1:version", "x" * 400)


def test_a_component_id_over_the_limit_is_refused(store, job):
    with pytest.raises(ValueError, match="^invalid component id$"):
        review.confirm_component(store, job, "alice", "x" * 5000)
    with pytest.raises(ValueError, match="^invalid component id$"):
        review.confirm_component(store, job, "alice", "")


@pytest.mark.parametrize("text", ["‮evil‬", "nul\x00byte", "'; DROP TABLE jobs;--", "\ud800lone", "é" * 400])
def test_hostile_text_is_stored_safely_and_the_run_still_works(store, job, deps, text):
    _, rid, _ = seeded(store, job, deps)
    review.edit_component(store, job, "alice", rid, licenses=[text], mitigation=text)
    review.resolve_gap(store, job, "alice", f"support_not_mapped:{rid}:support", text)
    result = go(store, job, deps)
    assert len(by_id(result, rid).licenses) == 1
    assert store.get_job(job, "alice").id == job


def test_a_100k_value_is_refused_before_any_work(store, job):
    with pytest.raises(JobError, match="^review data too large$"):
        review.edit_component(store, job, "alice", "c1", name="a b " * 25_000)
    with pytest.raises(JobError, match="^review data too large$"):
        review.resolve_gap(store, job, "alice", "missing_version:c1:version", "x" * 100_000)


# ------------------------------------------------------- concurrency, locks

def test_concurrent_actions_lose_no_update(store, job):
    errors = []

    def act(i):
        try:
            review.edit_component(store, job, "alice", f"c{i}", licenses=[f"L{i}"])
            review.confirm_component(store, job, "alice", f"c{i}")
        except Exception as e:  # noqa: BLE001
            errors.append(e)
    threads = [threading.Thread(target=act, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    ov = overlay(store, job)
    assert errors == [] and ov.revision == 16
    assert set(ov.confirmed) == {f"c{i}" for i in range(8)}
    assert {cid: e["licenses"].value for cid, e in ov.edits.items()} == {f"c{i}": (f"L{i}",) for i in range(8)}


def _actions(store, job):
    return [
        lambda: review.confirm_component(store, job, "alice", "c1"),
        lambda: review.unconfirm_component(store, job, "alice", "c1"),
        lambda: review.edit_component(store, job, "alice", "c1", version="2"),
        lambda: review.revert_component_edit(store, job, "alice", "c1", "version"),
        lambda: review.resolve_gap(store, job, "alice", "missing_version:c1:version", "x"),
        lambda: review.clear_gap_resolution(store, job, "alice", "missing_version:c1:version"),
    ]


def test_actions_are_refused_while_a_run_is_active(store, job):
    token = store.begin_run(job, "alice")
    for action in _actions(store, job):
        with pytest.raises(JobBusy):
            action()
    store.end_run(job, "alice", token)
    _actions(store, job)[0]()


def test_actions_are_allowed_again_once_the_run_lock_is_stale(store, job, clock):
    store.begin_run(job, "alice")
    clock.t += timedelta(seconds=store_module.RUN_LOCK_TTL_S + 1)
    review.confirm_component(store, job, "alice", "c1")


def test_actions_on_a_foreign_or_unknown_job_raise_the_same_error(store, job):
    seen = set()
    for who, jid in (("mallory", job), ("alice", "0" * 32), ("alice", "not-an-id")):
        for action in (lambda: review.confirm_component(store, jid, who, "c1"),
                       lambda: review.edit_component(store, jid, who, "c1", version="2"),
                       lambda: review.resolve_gap(store, jid, who, "missing_version:c1:version", "x"),
                       lambda: review.load_overlay(store, jid, who),
                       lambda: review.finalize(store, jid, who, acknowledged=True)):
            with pytest.raises(JobNotFound) as info:
                action()
            seen.add((type(info.value), str(info.value)))
    assert seen == {(JobNotFound, "job not found")}


def test_delete_job_removes_the_overlay(store, job):
    review.confirm_component(store, job, "alice", "c1")
    path = store._root / job / "results" / "review.json"
    assert path.exists() and oct(path.stat().st_mode & 0o777) == "0o600"
    store.delete_job(job, "alice")
    assert not path.exists()


def test_a_corrupt_overlay_fails_the_run_and_keeps_the_previous_result(store, job, deps):
    seeded(store, job, deps)
    before = store.read_result(job, "alice", "result.json")
    put_overlay(store, job, b"{not json")
    with pytest.raises(JobError, match="^review data unreadable$"):
        go(store, job, deps)
    assert store.read_result(job, "alice", "result.json") == before
    store.begin_run(job, "alice")  # the lock was released


@pytest.mark.parametrize("blob", [
    b"[]", b'{"v": 2}', b'{"v": 1, "revision": -1, "confirmed": {}, "edits": {}, "resolutions": {}}',
    b'{"v": 1, "revision": 1, "confirmed": {"c": {"at": "nope"}}, "edits": {}, "resolutions": {}}',
    b'{"v": 1, "revision": 1, "confirmed": {}, "edits": {"c": {"bogus": {"value": "x", "at": "2026-01-01T00:00:00+00:00",'
    b' "redacted": false}}}, "resolutions": {}}',
    b'{"v": 1, "revision": 1, "confirmed": {}, "edits": {}, "resolutions": {"bad key": {"justification": "x",'
    b' "at": "2026-01-01T00:00:00+00:00"}}}',
])
def test_a_structurally_invalid_overlay_is_unreadable(store, job, blob):
    put_overlay(store, job, blob)
    with pytest.raises(JobError, match="^review data unreadable$"):
        review.load_overlay(store, job, "alice")
    with pytest.raises(JobError, match="^review data unreadable$"):
        review.confirm_component(store, job, "alice", "c1")


def test_an_oversized_overlay_file_is_unreadable_not_loaded(store, job, monkeypatch):
    put_overlay(store, job, b"x" * 400)
    monkeypatch.setattr(store_module, "MAX_OVERLAY_BYTES", 300)
    with pytest.raises(JobError, match="^review data unreadable$"):
        review.load_overlay(store, job, "alice")


def test_a_symlinked_overlay_is_unreadable(store, job, tmp_path):
    target = tmp_path / "elsewhere.json"
    target.write_text("{}")
    (store._root / job / "results" / "review.json").symlink_to(target)
    with pytest.raises(JobError, match="^review data unreadable$"):
        review.load_overlay(store, job, "alice")


# ----------------------------------------------------------------- finalize

def fin(store, job, deps_unused=None, **kw):
    kw.setdefault("acknowledged", True)
    return review.finalize(store, job, "alice", **kw)


def test_finalize_requires_user(store, job, deps):
    seeded(store, job, deps)
    for who in ("", None, 5):
        with pytest.raises(ValueError, match="^invalid user$"):
            review.finalize(store, job, who, acknowledged=True)
    with pytest.raises(JobNotFound):
        review.finalize(store, job, "mallory", acknowledged=True)
    assert store.get_job(job, "alice").finalized_by is None


def test_the_pipeline_never_finalizes(store, job, deps, monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("the pipeline must not finalize")
    monkeypatch.setattr(store, "finalize_job", refuse)
    seeded(store, job, deps)
    rec = store.get_job(job, "alice")
    assert (rec.status, rec.finalized_by, rec.finalized_at, rec.finalized_sha256) == ("open", None, None, None)
    source = Path(pipeline.__file__).read_text()
    assert "finalize_job" not in source and "review.finalize" not in source


@pytest.mark.parametrize("ack", [False, None, 1, "yes"])
def test_finalize_needs_a_true_acknowledgement(store, job, deps, ack):
    seeded(store, job, deps)
    with pytest.raises(ValueError, match="^acknowledgement required$"):
        review.finalize(store, job, "alice", acknowledged=ack)
    assert store.get_job(job, "alice").status == "open"


def test_finalize_without_a_result_is_refused(store, job):
    with pytest.raises(JobError, match="^no analysis to finalize$"):
        fin(store, job)


def test_finalize_records_user_time_and_pins_the_hash(store, job, deps, clock):
    seeded(store, job, deps)
    summary = load_result_summary(store, job, "alice", verify=True)
    clock.t = datetime(2026, 3, 3, tzinfo=timezone.utc)
    rec = fin(store, job)
    assert rec == review.FinalizeRecord(job, "alice", clock.t, summary.result_sha256)
    got = store.get_job(job, "alice")
    assert (got.status, got.finalized_by, got.finalized_at, got.finalized_sha256) == (
        "finalized", "alice", clock.t, summary.result_sha256)


def test_finalize_takes_an_injected_clock(store, job, deps):
    seeded(store, job, deps)
    t = datetime(2030, 1, 1, tzinfo=timezone.utc)
    assert fin(store, job, now=lambda: t).finalized_at == t


def test_double_finalize_is_locked(store, job, deps):
    seeded(store, job, deps)
    fin(store, job)
    with pytest.raises(JobLocked):
        fin(store, job)


def test_finalize_is_refused_while_a_run_is_active(store, job, deps):
    seeded(store, job, deps)
    store.begin_run(job, "alice")
    with pytest.raises(JobBusy):
        fin(store, job)


def test_unanalyzed_review_changes_block_finalize_until_a_rerun(store, job, deps):
    _, rid, _ = seeded(store, job, deps)
    review.confirm_component(store, job, "alice", rid)
    with pytest.raises(JobError, match="^review changes not yet analyzed$"):
        fin(store, job)
    go(store, job, deps)
    assert fin(store, job).finalized_by == "alice"


def test_a_tampered_result_blocks_finalize(store, job, deps):
    seeded(store, job, deps)
    p = store._root / job / "results" / "result.json"
    p.write_bytes(p.read_bytes()[:-1] + b" ")
    with pytest.raises(ResultUnreadable):
        fin(store, job)
    assert store.get_job(job, "alice").status == "open"


def test_a_finalized_job_refuses_every_change(store, job, deps):
    seeded(store, job, deps)
    fin(store, job)
    for action in _actions(store, job) + [
            lambda: store.add_upload(job, "alice", "a.txt", b"x", InputKind.document),
            lambda: store.begin_run(job, "alice"),
            lambda: store.set_keep_source(job, "alice", True),
            lambda: store.write_result(job, "alice", "result.json", b"x"),
            lambda: go(store, job, deps)]:
        with pytest.raises(JobLocked):
            action()


def test_deleting_a_finalized_job_is_still_allowed(store, job, deps):
    seeded(store, job, deps)
    fin(store, job)
    store.delete_job(job, "alice")
    with pytest.raises(JobNotFound):
        store.get_job(job, "alice")


def test_a_finalized_result_still_verifies_and_refuses_tampering(store, job, deps):
    seeded(store, job, deps)
    sha = fin(store, job).result_sha256
    assert load_result_summary(store, job, "alice", verify=True).result_sha256 == sha
    with pipeline.open_verified_result(store, job, "alice") as handle:
        assert handle.size == len(store.read_result(job, "alice", "result.json"))
    p = store._root / job / "results" / "result.json"
    p.write_bytes(p.read_bytes()[:-1] + b" ")
    with pytest.raises(ResultUnreadable):
        pipeline.open_verified_result(store, job, "alice")


def test_a_swapped_summary_cannot_unpin_a_finalized_result(store, job, deps):
    seeded(store, job, deps)
    fin(store, job)
    p = store._root / job / "results" / "result.json"
    new = p.read_bytes()[:-1] + b" "
    p.write_bytes(new)
    summary = json.loads((store._root / job / "results" / "summary.json").read_text())
    import hashlib
    summary["result_sha256"] = hashlib.sha256(new).hexdigest()
    (store._root / job / "results" / "summary.json").write_text(json.dumps(summary))
    with pytest.raises(ResultUnreadable):
        load_result_summary(store, job, "alice")


def test_finalized_job_result_can_still_be_loaded(store, job, deps):
    seeded(store, job, deps)
    fin(store, job)
    assert len(load_result(store, job, "alice").document.components) == 2


# ---------------------------------------------------------------- migration

def test_a_version_3_database_is_upgraded_and_keeps_its_finalized_jobs(tmp_path, clock):
    data = tmp_path / "v3"
    s = JobStore(data, now=clock)
    job = s.create_job("alice", "Pump", "1")
    conn = sqlite3.connect(data / "jobs.sqlite3")
    conn.execute("ALTER TABLE jobs DROP COLUMN finalized_sha256")  # what a v3 database looks like
    conn.execute("ALTER TABLE jobs DROP COLUMN author")
    conn.execute("UPDATE jobs SET status='finalized', finalized_by='alice',"
                 " finalized_at='2026-01-02T00:00:00+00:00'")
    conn.execute("PRAGMA user_version=3")
    conn.commit()
    conn.close()
    upgraded = JobStore(data, now=clock)
    rec = upgraded.get_job(job, "alice")
    assert (rec.status, rec.finalized_by, rec.finalized_sha256) == ("finalized", "alice", None)
    conn = sqlite3.connect(data / "jobs.sqlite3")
    assert conn.execute("PRAGMA user_version").fetchone()[0] == store_module.SCHEMA_VERSION == 6
    conn.close()


# ------------------------------------------------ fix round 1: confirmation rule

def _scan_job(store, job, make_deps):
    store.add_upload(job, "alice", "fw.bin", b"x", InputKind.binary)
    deps = make_deps(runner=FakeRunner("blob", "1.0"))
    result = go(store, job, deps)
    return deps, result, result.document.components[0].id


def test_an_unrelated_edit_does_not_confirm_a_low_confidence_scan(store, job, make_deps):
    deps, first, cid = _scan_job(store, job, make_deps)
    assert "low_confidence_scan" in {g.kind for g in first.gaps}
    review.edit_component(store, job, "alice", cid, licenses=["MIT"])
    second = go(store, job, deps)
    assert "low_confidence_scan" in {g.kind for g in second.gaps if g.component_id == cid}
    assert by_id(second, cid).licenses == ["MIT"]
    assert second.completeness.verified == 0


def test_confirming_after_an_edit_removes_the_low_confidence_gap(store, job, make_deps):
    deps, _, cid = _scan_job(store, job, make_deps)
    review.edit_component(store, job, "alice", cid, licenses=["MIT"])
    review.confirm_component(store, job, "alice", cid)
    second = go(store, job, deps)
    assert "low_confidence_scan" not in {g.kind for g in second.gaps}


def test_an_edited_but_unconfirmed_ai_component_stays_unconfirmed_in_every_output(store, job, deps):
    store.add_upload(job, "alice", "notes.txt", DOC.encode(), InputKind.document)
    cid = go(store, job, deps).document.components[0].id
    review.edit_component(store, job, "alice", cid, licenses=["Apache-2.0"])
    result = go(store, job, deps)
    assert [g.kind for g in result.gaps if g.kind == "ai_unconfirmed"] == ["ai_unconfirmed"]
    assert (result.completeness.ai_unconfirmed, result.completeness.verified) == (1, 0)
    html = render_report(result.document, list(result.gaps), result.completeness)
    assert "0 verified of 1 components; 1 AI-extracted, unconfirmed" in html
    props = {p["name"]: p["value"] for p in to_cyclonedx(result.document, list(result.gaps), "1")["metadata"]["properties"]}
    assert (props["fda:completeness.ai_unconfirmed"], props["fda:completeness.verified"]) == ("1", "0")


# ----------------------------------------------------- fix round 1: hardening

def tamper_same_length(store, job):
    """Change one component name in result.json to another of the same length: still valid JSON."""
    p = store._root / job / "results" / "result.json"
    raw = p.read_bytes()
    changed = raw.replace(b'"flask"', b'"flasK"', 1)
    assert changed != raw and len(changed) == len(raw)
    p.write_bytes(changed)


def test_load_result_refuses_a_same_length_valid_json_tamper_after_finalize(store, job, deps):
    seeded(store, job, deps)
    fin(store, job)
    assert load_result(store, job, "alice") is not None
    tamper_same_length(store, job)
    with pytest.raises(ResultUnreadable, match="^stored result is unreadable$"):
        load_result(store, job, "alice")


def test_load_result_does_not_pin_an_open_job(store, job, deps):
    seeded(store, job, deps)
    tamper_same_length(store, job)
    assert "flasK" in [c.id for c in load_result(store, job, "alice").document.components]


def test_read_verified_result_bytes_refuses_a_same_length_tamper(store, job, deps):
    seeded(store, job, deps)
    fin(store, job)
    tamper_same_length(store, job)
    with pytest.raises(ResultUnreadable):
        pipeline.read_verified_result_bytes(store, job, "alice")


def test_open_verified_result_and_the_verified_summary_refuse_a_same_length_tamper(store, job, deps):
    seeded(store, job, deps)
    fin(store, job)
    tamper_same_length(store, job)
    with pytest.raises(ResultUnreadable):
        pipeline.open_verified_result(store, job, "alice")
    with pytest.raises(ResultUnreadable):
        load_result_summary(store, job, "alice", verify=True)


def test_read_verified_result_bytes_returns_the_stored_bytes(store, job, deps):
    seeded(store, job, deps)
    assert pipeline.read_verified_result_bytes(store, job, "alice") == store.read_result(job, "alice", "result.json")


def test_a_summary_written_before_the_overlay_existed_is_still_readable(store, job, deps):
    seeded(store, job, deps)
    p = store._root / job / "results" / "summary.json"
    data = json.loads(p.read_text())
    del data["overlay_revision"]
    p.write_text(json.dumps(data))
    assert load_result_summary(store, job, "alice").overlay_revision == 0
    assert fin(store, job).finalized_by == "alice"


def test_a_result_swapped_between_the_hash_and_the_transaction_is_refused(store, job, deps, monkeypatch):
    seeded(store, job, deps)
    original = pipeline.load_result_summary

    def swap_after_verify(*args, **kwargs):
        out = original(*args, **kwargs)
        if kwargs.get("verify"):
            p = store._root / job / "results" / "result.json"
            data = p.read_bytes()
            tmp = p.with_name("swap")
            tmp.write_bytes(data[:-1] + b" ")
            tmp.replace(p)  # a new inode, the same size
        return out
    monkeypatch.setattr(pipeline, "load_result_summary", swap_after_verify)
    with pytest.raises(JobError, match="^stored result changed during finalize$"):
        fin(store, job)
    assert store.get_job(job, "alice").status == "open"


def test_a_review_action_between_the_hash_and_the_transaction_is_refused(store, job, deps, monkeypatch):
    _, rid, _ = seeded(store, job, deps)
    original = review.load_overlay
    calls = []

    def act_after_first_read(*args, **kwargs):
        out = original(*args, **kwargs)
        if not calls:
            calls.append(1)
            review.confirm_component(store, job, "alice", rid)
        return out
    monkeypatch.setattr(review, "load_overlay", act_after_first_read)
    with pytest.raises(JobError, match="^stored result changed during finalize$"):
        fin(store, job)
    assert store.get_job(job, "alice").status == "open"


def test_a_slow_hash_does_not_block_other_jobs(store, job, deps, monkeypatch):
    seeded(store, job, deps)
    other = store.create_job("alice", "Other", "1")
    entered = threading.Event()
    original = pipeline._sha256_of

    def slow(handle):
        entered.set()
        threading.Event().wait(1.0)
        return original(handle)
    monkeypatch.setattr(pipeline, "_sha256_of", slow)
    result = []
    t = threading.Thread(target=lambda: result.append(fin(store, job)))
    t.start()
    assert entered.wait(10)
    started = time.monotonic()
    store.add_upload(other, "alice", "a.txt", b"x", InputKind.document)
    assert time.monotonic() - started < 0.2
    t.join(30)
    assert result and result[0].finalized_by == "alice"


def test_two_concurrent_finalizes_one_wins(store, job, deps):
    seeded(store, job, deps)
    outcomes = []

    def attempt():
        try:
            outcomes.append(fin(store, job))
        except JobError as e:
            outcomes.append(e)
    threads = [threading.Thread(target=attempt) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert sum(isinstance(o, review.FinalizeRecord) for o in outcomes) == 1
    assert [type(o) for o in outcomes if not isinstance(o, review.FinalizeRecord)] == [JobLocked]


def test_a_corrupt_overlay_can_be_reset_and_the_run_then_works(store, job, deps):
    seeded(store, job, deps)
    put_overlay(store, job, b"{not json")
    with pytest.raises(JobError, match="^review data unreadable$"):
        go(store, job, deps)
    review.reset_review(store, job, "alice")
    ov = overlay(store, job)
    assert dict(ov.confirmed) == {} and ov.revision == 1
    assert go(store, job, deps).overlay_revision == 1


def test_reset_clears_a_healthy_overlay_and_moves_the_revision_forward(store, job, deps):
    _, rid, _ = seeded(store, job, deps)
    review.confirm_component(store, job, "alice", rid)
    review.edit_component(store, job, "alice", rid, licenses=["MIT"])
    review.reset_review(store, job, "alice")
    ov = overlay(store, job)
    assert (dict(ov.confirmed), dict(ov.edits), ov.revision) == ({}, {}, 3)


def test_reset_is_refused_after_finalize_and_during_a_run(store, job, deps):
    seeded(store, job, deps)
    token = store.begin_run(job, "alice")
    with pytest.raises(JobBusy):
        review.reset_review(store, job, "alice")
    store.end_run(job, "alice", token)
    fin(store, job)
    with pytest.raises(JobLocked):
        review.reset_review(store, job, "alice")


def test_after_a_reset_finalize_needs_a_rerun(store, job, deps):
    _, rid, _ = seeded(store, job, deps)
    review.confirm_component(store, job, "alice", rid)
    go(store, job, deps)  # the summary now records revision 1
    put_overlay(store, job, b"garbage")
    review.reset_review(store, job, "alice")
    assert overlay(store, job).revision == 2  # past the stored analysis even though the file was unreadable
    with pytest.raises(JobError, match="^review changes not yet analyzed$"):
        fin(store, job)
    go(store, job, deps)
    assert fin(store, job).finalized_by == "alice"


def test_reset_on_a_foreign_job_is_not_found(store, job):
    with pytest.raises(JobNotFound):
        review.reset_review(store, job, "mallory")


def test_the_review_file_name_cannot_be_written_through_write_result(store, job):
    with pytest.raises(ValueError, match="^invalid result name$"):
        store.write_result(job, "alice", "review.json", b"{}")
    assert not (store._root / job / "results" / "review.json").exists()


def test_editing_support_data_clears_the_support_not_mapped_flag(store, job, deps):
    first, rid, _ = seeded(store, job, deps)
    assert f"support_not_mapped:{rid}:support" in {g.key for g in first.gaps}
    review.edit_component(store, job, "alice", rid, support_level="actively_maintained")
    result = go(store, job, deps)
    assert "support_lookup" not in by_id(result, rid).unknown_fields
    assert f"support_not_mapped:{rid}:support" not in {g.key for g in result.gaps}


def test_one_unmatched_entry_uses_the_singular_warning(store, job, deps):
    seeded(store, job, deps)
    review.confirm_component(store, job, "alice", "ghost")
    assert [w for w in go(store, job, deps).warnings if "review" in w] == [
        "1 review entry referred to a component or gap that is no longer present."]
