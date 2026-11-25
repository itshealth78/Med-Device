import io
import json
import re
import os
import subprocess
import threading
import zipfile
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pytest

from fda_sbom.enrich.clients import LookupFailed, ServiceUnavailable, VulnRecord
from fda_sbom.gaps import summarize
from fda_sbom.inputs.errors import LlmUnavailable, MissingApiKey
from fda_sbom.inputs.questionnaire import Answer
from fda_sbom.jobs import InputKind, JobBusy, JobError, JobLocked, JobNotFound, JobStore, pipeline, review
from fda_sbom.jobs.errors import JobTooLarge, PipelineFailed, ResultTooLarge, ResultUnreadable
from fda_sbom.jobs import store as store_module
from fda_sbom.jobs.isolation import IsolationFailed
from fda_sbom.jobs.pipeline import (
    Dependencies,
    PipelineResult,
    UploadOutcome,
    load_answers,
    load_result,
    run_pipeline,
    save_answers,
)

FIXTURES = Path(__file__).parents[1] / "fixtures"
TODAY = date(2026, 11, 23)
T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
CANARY = "CANARY-customer-text"
DOC = "Bill of materials\nopenssl 3.0.13 from OpenSSL Project\n"
LLM_REPLY = json.dumps([{"name": "openssl", "version": "3.0.13", "producer": "OpenSSL Project"}])


class Clock:
    def __init__(self):
        self.t = T0

    def __call__(self):
        return self.t


class FakeVuln:
    def __init__(self, records=(), fail=False):
        self.records, self.fail = list(records), fail

    def lookup(self, identifier, version):
        if self.fail:
            raise LookupFailed("down")
        return self.records


class FakeKev:
    def is_known_exploited(self, vuln_id):
        return False


class FakeSupport:
    def __init__(self, fail=False):
        self.fail = fail

    def lookup(self, name, version):
        if self.fail:
            raise LookupFailed("down")
        return None


class FakeLlm:
    def __init__(self, reply=LLM_REPLY):
        self.reply, self.calls = reply, 0

    def complete(self, system, user):
        self.calls += 1
        if isinstance(self.reply, Exception):
            raise self.reply
        return self.reply


class FakeRunner:
    """Stands in for Syft: returns a CycloneDX document naming one component."""
    def __init__(self, name="busybox", version="1.36.1", error=None):
        self.name, self.version, self.error, self.calls = name, version, error, []

    def run(self, args, timeout):
        self.calls.append((args, timeout))
        if self.error:
            raise self.error
        return json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
            {"type": "library", "name": self.name, "version": self.version,
             "purl": f"pkg:generic/{self.name}@{self.version}"}]})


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
                      runner=FakeRunner(), today=TODAY, now=lambda: datetime(2026, 11, 23, 12, tzinfo=timezone.utc),
                      author="Acme QA")
        values.update(overrides)
        return Dependencies(**values)
    return make


@pytest.fixture
def deps(make_deps):
    return make_deps()


def add(store, job, name, data, kind):
    return store.add_upload(job, "alice", name, data, kind)


def run(store, job, deps):
    return run_pipeline(store, job, "alice", deps)


def zip_bytes(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in members.items():
            z.writestr(name, data)
    return buf.getvalue()


def names(result):
    return sorted(c.name for c in result.document.components)


def outcome(result, upload):
    return next(o for o in result.outcomes if o.upload_id == upload.id)


def work_entries(store, job):
    return sorted(p.name for p in store.work_dir(job, "alice").iterdir())


REQ = b"requests==2.31.0\nflask==3.0.0\n"


# ------------------------------------------------------------ end to end

def test_end_to_end_merges_every_source_and_reports_everything(store, job, deps):
    manifest = add(store, job, "requirements.txt", REQ, InputKind.manifest)
    sbom = add(store, job, "sample.cdx.json", (FIXTURES / "sample.cdx.json").read_bytes(), InputKind.existing_sbom)
    doc = add(store, job, "notes.txt", DOC.encode(), InputKind.document)
    bad = add(store, job, "broken.json", b"{not json", InputKind.existing_sbom)
    save_answers(store, job, "alice", {
        "local_patches": Answer(name="patched the TLS stack"),
        "rtos": Answer(name="FreeRTOS", version="10.4", producer="AWS"),
        "bogus-id": Answer(name="x")})
    result = run(store, job, deps)

    assert "FreeRTOS" in names(result) and "requests" in names(result) and "zlib" in names(result)
    assert [o.status for o in result.outcomes] == ["parsed", "parsed", "parsed", "failed"]
    assert [(o.upload_id, o.kind, o.display_name) for o in result.outcomes] == [
        (manifest.id, InputKind.manifest, "requirements.txt"), (sbom.id, InputKind.existing_sbom, "sample.cdx.json"),
        (doc.id, InputKind.document, "notes.txt"), (bad.id, InputKind.existing_sbom, "broken.json")]
    assert outcome(result, bad).reason == "unsupported_format" and outcome(result, bad).component_count == 0
    assert outcome(result, doc).component_count == 1 and outcome(result, doc).reason == "ok"
    failed_gaps = [g for g in result.gaps if g.kind == "unsupported_input"]
    assert [(g.field, g.component_id) for g in failed_gaps] == [(f"upload:{bad.id}", None)]
    assert result.local_patch_notes == ("patched the TLS stack",)
    assert any("bogus-id" in w and "unknown question" in w for w in result.warnings)
    assert any(g.kind == "unanswered_question" for g in result.gaps)
    assert result.completeness == summarize(result.document, list(result.gaps))
    assert result.document.author == "Acme QA"
    assert result.document.generation_context == "document,existing_sbom,manifest,questionnaire"
    assert (result.document.device_name, result.document.build_version) == ("Pump X", "1.0")
    assert load_result(store, job, "alice") == result


def test_created_is_the_injected_clock_and_nothing_else(store, job, make_deps):
    add(store, job, "requirements.txt", REQ, InputKind.manifest)
    stamp = datetime(2030, 5, 5, 5, 5, tzinfo=timezone.utc)
    assert run(store, job, make_deps(now=lambda: stamp)).document.created == stamp


# --------------------------------------------------------------- each kind

def test_manifest_kind(store, job, deps):
    up = add(store, job, "requirements.txt", REQ, InputKind.manifest)
    result = run(store, job, deps)
    assert names(result) == ["flask", "requests"]
    assert outcome(result, up) == UploadOutcome(up.id, "requirements.txt", InputKind.manifest, "parsed", 2, "ok")


def test_unreadable_manifest_is_failed_unsupported_format(store, job, deps):
    up = add(store, job, "weird.txt", b"\x00\x01 nothing", InputKind.manifest)
    assert outcome(run(store, job, deps), up).reason == "unsupported_format"


def test_existing_sbom_kind(store, job, deps):
    up = add(store, job, "s.json", (FIXTURES / "sample.cdx.json").read_bytes(), InputKind.existing_sbom)
    result = run(store, job, deps)
    assert names(result) == ["device-app", "openssl", "zlib"]
    assert outcome(result, up).component_count == 3


@pytest.mark.parametrize("kind", [InputKind.container, InputKind.binary])
def test_container_and_binary_are_scanned_by_syft(store, job, make_deps, kind):
    runner = FakeRunner()
    up = add(store, job, "image.tar", b"data", kind)
    result = run(store, job, make_deps(runner=runner, scan_timeout_s=42))
    assert names(result) == ["busybox"] and outcome(result, up).status == "parsed"
    args, timeout = runner.calls[0]
    assert args[:3] == ["syft", "-o", "cyclonedx-json"] and timeout == 42
    assert Path(args[3]).name.endswith("image.tar")
    expected = "container_scan" if kind == InputKind.container else "binary_scan"
    assert result.document.components[0].provenance[0].source == expected


def test_scanner_unavailable_fails_a_container_upload(store, job, make_deps):
    up = add(store, job, "image.tar", b"data", InputKind.container)
    result = run(store, job, make_deps(runner=FakeRunner(error=FileNotFoundError("syft"))))
    assert outcome(result, up).reason == "scanner_unavailable"
    assert [g.field for g in result.gaps if g.kind == "unsupported_input"] == [f"upload:{up.id}"]


def test_document_kind_uses_the_llm_and_flags_the_component_unconfirmed(store, job, deps):
    up = add(store, job, "notes.txt", DOC.encode(), InputKind.document)
    result = run(store, job, deps)
    assert names(result) == ["openssl"] and outcome(result, up).status == "parsed"
    assert any(g.kind == "ai_unconfirmed" for g in result.gaps)


def test_document_read_warnings_reach_the_result(store, job, make_deps):
    text = "openssl 3.0.13 OpenSSL Project\n" + "x" * 200_010
    add(store, job, "big.txt", text.encode(), InputKind.document)
    result = run(store, job, make_deps())
    assert "document text truncated to 200000 characters" in result.warnings


def test_questionnaire_file_upload_is_failed_unsupported_format(store, job, deps):
    up = add(store, job, "q.json", b"{}", InputKind.questionnaire)
    result = run(store, job, deps)
    assert (outcome(result, up).status, outcome(result, up).reason) == ("failed", "unsupported_format")
    assert [g.field for g in result.gaps if g.kind == "unsupported_input"] == [f"upload:{up.id}"]


def test_one_bad_upload_does_not_stop_the_others(store, job, deps):
    bad = add(store, job, "bad.json", b"nope", InputKind.existing_sbom)
    good = add(store, job, "requirements.txt", REQ, InputKind.manifest)
    result = run(store, job, deps)
    assert outcome(result, bad).status == "failed" and outcome(result, good).status == "parsed"
    assert names(result) == ["flask", "requests"]


def test_unexpected_parser_error_is_internal_error_and_leaks_no_text(store, job, deps, monkeypatch):
    def boom(text, name, **kw):
        raise RuntimeError(CANARY)
    monkeypatch.setattr(pipeline.manifests, "parse_manifest_text", boom)
    up = add(store, job, "requirements.txt", REQ, InputKind.manifest)
    result = run(store, job, deps)
    assert outcome(result, up).reason == "internal_error"
    blob = store.read_result(job, "alice", "result.json").decode()
    assert CANARY not in blob


# ------------------------------------------------- non-regular stored files

def _stored(store, job, up):
    return store._job_dir(job) / "uploads" / up.stored_name


def test_symlink_planted_at_the_stored_path_is_not_followed(store, job, deps, tmp_path):
    secret = tmp_path / "secret.txt"
    secret.write_bytes(REQ)
    up = add(store, job, "requirements.txt", REQ, InputKind.manifest)
    _stored(store, job, up).unlink()
    _stored(store, job, up).symlink_to(secret)
    result = run(store, job, deps)
    assert outcome(result, up).reason == "not_a_regular_file" and names(result) == []


def test_fifo_planted_at_the_stored_path_is_refused_without_blocking(store, job, deps):
    up = add(store, job, "notes.txt", DOC.encode(), InputKind.document)
    _stored(store, job, up).unlink()
    os.mkfifo(_stored(store, job, up))
    assert outcome(run(store, job, deps), up).reason == "not_a_regular_file"


def test_file_whose_size_changed_since_upload_is_refused(store, job, deps):
    up = add(store, job, "requirements.txt", REQ, InputKind.manifest)
    _stored(store, job, up).write_bytes(REQ + b"extra==1\n")
    assert outcome(run(store, job, deps), up).reason == "not_a_regular_file"


# ----------------------------------------------------------- source archive

def test_archive_manifests_and_scanner_components_are_both_merged(store, job, make_deps):
    up = add(store, job, "src.zip", zip_bytes({"app/requirements.txt": REQ}), InputKind.source_archive)
    runner = FakeRunner()
    result = run(store, job, make_deps(runner=runner))
    assert names(result) == ["busybox", "flask", "requests"]
    assert outcome(result, up).component_count == 3 and outcome(result, up).status == "parsed"
    assert Path(runner.calls[0][0][3]).name == "0001"  # the extracted directory, not the archive


def test_archive_manifest_names_must_match_exactly(store, job, make_deps):
    add(store, job, "src.zip", zip_bytes({"notrequirements.txt": REQ, "requirements.txt.bak": REQ,
                                          "sub/requirements.txt": b"zlib==1.3.1\n"}), InputKind.source_archive)
    result = run(store, job, make_deps(runner=FakeRunner(error=FileNotFoundError())))
    assert names(result) == ["zlib"]


def test_scanner_unavailable_with_manifests_is_a_warning_not_a_failure(store, job, make_deps):
    up = add(store, job, "src.zip", zip_bytes({"requirements.txt": REQ}), InputKind.source_archive)
    result = run(store, job, make_deps(runner=FakeRunner(error=FileNotFoundError())))
    assert outcome(result, up).status == "parsed" and names(result) == ["flask", "requests"]
    assert any("scanner unavailable" in w and "src.zip" in w for w in result.warnings)
    assert not [g for g in result.gaps if g.kind == "unsupported_input"]


def test_scanner_unavailable_without_manifests_fails_the_archive(store, job, make_deps):
    up = add(store, job, "src.zip", zip_bytes({"main.c": b"int main(){}"}), InputKind.source_archive)
    result = run(store, job, make_deps(runner=FakeRunner(error=FileNotFoundError())))
    assert outcome(result, up).reason == "scanner_unavailable"
    assert work_entries(store, job) == []


def test_unparseable_manifest_in_archive_is_a_warning(store, job, make_deps):
    add(store, job, "src.zip", zip_bytes({"package-lock.json": b"{broken"}), InputKind.source_archive)
    result = run(store, job, make_deps())
    assert any("1 manifest file(s)" in w and "could not be parsed" in w for w in result.warnings)


def test_manifest_walk_is_bounded_and_says_so(store, job, make_deps):
    members = {f"d{i}/requirements.txt": b"zlib==1.3.1\n" for i in range(3)}
    add(store, job, "src.zip", zip_bytes(members), InputKind.source_archive)
    result = run(store, job, make_deps(max_manifests_per_archive=2, runner=FakeRunner(error=FileNotFoundError())))
    assert any("truncated" in w for w in result.warnings)
    assert names(result) == ["zlib"]


def test_traversal_archive_is_unsafe_and_leaves_nothing_in_work(store, job, deps):
    up = add(store, job, "evil.zip", zip_bytes({"../evil.txt": b"x", "ok/requirements.txt": REQ}),
             InputKind.source_archive)
    result = run(store, job, deps)
    assert outcome(result, up).reason == "unsafe_archive" and names(result) == []
    assert work_entries(store, job) == []
    assert [g.field for g in result.gaps if g.kind == "unsupported_input"] == [f"upload:{up.id}"]


def test_zip_bomb_is_unsafe_and_leaves_nothing_in_work(store, job, deps):
    up = add(store, job, "bomb.zip", zip_bytes({"zeros.bin": bytes(8 * 1024 * 1024)}), InputKind.source_archive)
    result = run(store, job, deps)
    assert outcome(result, up).reason == "unsafe_archive"
    assert work_entries(store, job) == []


def test_extracted_source_is_removed_when_the_run_raises(store, job, deps, monkeypatch):
    add(store, job, "src.zip", zip_bytes({"requirements.txt": REQ}), InputKind.source_archive)

    def boom(components, overlay):
        raise RuntimeError("boom")
    monkeypatch.setattr(review, "apply_pre_enrich", boom)
    seen = {}
    original = pipeline.archive.extract_archive

    def spy(src, dest, **kw):
        files = original(src, dest, **kw)
        seen["extracted"] = (Path(dest) / "requirements.txt").exists()
        return files
    monkeypatch.setattr(pipeline.archive, "extract_archive", spy)
    with pytest.raises(PipelineFailed):
        run(store, job, deps)
    assert seen["extracted"] is True
    assert work_entries(store, job) == []


def test_leftover_work_from_a_crashed_run_does_not_block_extraction(store, job, deps):
    add(store, job, "src.zip", zip_bytes({"requirements.txt": REQ}), InputKind.source_archive)
    (store.work_dir(job, "alice") / "0001").mkdir()
    (store.work_dir(job, "alice") / "0001" / "old.txt").write_text("old")
    assert names(run(store, job, deps)) == ["busybox", "flask", "requests"]
    assert work_entries(store, job) == []


def test_keep_source_false_removes_the_archive_after_the_run(store, job, deps):
    up = add(store, job, "src.zip", zip_bytes({"requirements.txt": REQ}), InputKind.source_archive)
    run(store, job, deps)
    assert not _stored(store, job, up).exists() and work_entries(store, job) == []
    assert store.list_uploads(job, "alice")[0].purged


def test_keep_source_true_retains_the_archive_but_never_the_extracted_tree(store, job, deps):
    store.set_keep_source(job, "alice", True)
    up = add(store, job, "src.zip", zip_bytes({"requirements.txt": REQ}), InputKind.source_archive)
    run(store, job, deps)
    assert _stored(store, job, up).is_file() and not store.list_uploads(job, "alice")[0].purged
    assert work_entries(store, job) == []


def test_second_run_after_the_archive_was_purged_reproduces_its_components(store, job, deps):
    add(store, job, "src.zip", zip_bytes({"requirements.txt": REQ}), InputKind.source_archive)
    first = run(store, job, deps)
    second = run(store, job, deps)
    assert names(second) == names(first) == ["busybox", "flask", "requests"]
    assert second.outcomes == first.outcomes and second.warnings == first.warnings


def test_second_run_after_a_purged_unsafe_archive_keeps_the_failure_and_its_gap(store, job, deps):
    up = add(store, job, "evil.zip", zip_bytes({"../x": b"x"}), InputKind.source_archive)
    first = run(store, job, deps)
    second = run(store, job, deps)
    assert outcome(second, up).reason == "unsafe_archive" and second.gaps == first.gaps


def test_purged_archive_without_cached_result_is_reported_not_dropped(store, job, deps):
    up = add(store, job, "src.zip", zip_bytes({"requirements.txt": REQ}), InputKind.source_archive)
    run(store, job, deps)
    (store._job_dir(job) / "results" / f"parsed-{up.id:04d}.json").unlink()
    result = run(store, job, deps)
    assert outcome(result, up).reason == "source_purged"
    assert [g.field for g in result.gaps if g.kind == "unsupported_input"] == [f"upload:{up.id}"]


# --------------------------------------------------------------- documents

def test_no_llm_fails_a_document_with_llm_not_configured(store, job, make_deps):
    up = add(store, job, "notes.txt", DOC.encode(), InputKind.document)
    result = run(store, job, make_deps(llm=None))
    assert outcome(result, up).reason == "llm_not_configured"
    assert [g.field for g in result.gaps if g.kind == "unsupported_input"] == [f"upload:{up.id}"]


@pytest.mark.parametrize("error", [LlmUnavailable("x"), MissingApiKey("x")])
def test_llm_failures_fail_a_document_with_llm_unavailable(store, job, make_deps, error):
    up = add(store, job, "notes.txt", DOC.encode(), InputKind.document)
    result = run(store, job, make_deps(llm=FakeLlm(error)))
    assert outcome(result, up).reason == "llm_unavailable"


def test_unsupported_document_type_is_failed_unsupported_format(store, job, deps):
    up = add(store, job, "notes.rtf", b"{\\rtf1}", InputKind.document)
    assert outcome(run(store, job, deps), up).reason == "unsupported_format"


def test_document_read_that_exceeds_the_time_budget_is_failed_timeout(store, job, make_deps):
    up = add(store, job, "notes.txt", DOC.encode(), InputKind.document)
    llm = FakeLlm()
    result = run(store, job, make_deps(read_timeout_s=0.01, llm=llm))
    assert outcome(result, up).reason == "timeout" and llm.calls == 0
    assert [g.field for g in result.gaps if g.kind == "unsupported_input"] == [f"upload:{up.id}"]


def test_document_read_that_crashes_is_failed_unreadable(store, job, deps, monkeypatch):
    def crash(func, args, *, timeout_s, memory_mb):
        raise IsolationFailed("isolated task failed")
    monkeypatch.setattr(pipeline.isolation, "run_isolated", crash)
    up = add(store, job, "notes.txt", DOC.encode(), InputKind.document)
    assert outcome(run(store, job, deps), up).reason == "unreadable"


def test_documents_are_read_only_through_run_isolated(store, job, deps, monkeypatch):
    calls = []
    real = pipeline.isolation.run_isolated

    def spy(func, args, *, timeout_s, memory_mb):
        calls.append((func, timeout_s, memory_mb))
        return real(func, args, timeout_s=timeout_s, memory_mb=memory_mb)
    monkeypatch.setattr(pipeline.isolation, "run_isolated", spy)
    monkeypatch.setattr(pipeline.ai_extract, "read_document",
                        lambda path: (_ for _ in ()).throw(AssertionError("read in the parent")))
    add(store, job, "notes.txt", DOC.encode(), InputKind.document)
    run(store, job, deps)
    assert calls == [(pipeline._read_task, 60.0, 1024)]


# ------------------------------------------------------------ questionnaire

def test_no_saved_answers_means_no_questionnaire_gaps_or_components(store, job, deps):
    add(store, job, "requirements.txt", REQ, InputKind.manifest)
    result = run(store, job, deps)
    assert not [g for g in result.gaps if g.kind == "unanswered_question"]
    assert "questionnaire" not in result.document.generation_context


def test_partial_answers_produce_gaps_for_the_unanswered_questions(store, job, deps):
    save_answers(store, job, "alice", {"rtos": Answer(name="FreeRTOS", version="10.4", producer="AWS")})
    result = run(store, job, deps)
    gaps = [g.field for g in result.gaps if g.kind == "unanswered_question"]
    assert gaps and "rtos" not in gaps and len(gaps) == 6
    assert names(result) == ["FreeRTOS"]


def test_invalid_answers_file_warns_and_is_treated_as_no_answers(store, job, deps):
    add(store, job, "requirements.txt", REQ, InputKind.manifest)
    store.write_result(job, "alice", "answers.json", b'{"answers": {"rtos": {"skipped": "maybe?"}}}')
    result = run(store, job, deps)
    assert any("questionnaire answers could not be read" in w for w in result.warnings)
    assert not [g for g in result.gaps if g.kind == "unanswered_question"]
    assert load_answers(store, job, "alice") is None


def test_answers_file_that_is_not_json_does_not_crash(store, job, deps):
    store.write_result(job, "alice", "answers.json", b"\xff\xfe not json")
    assert any("could not be read" in w for w in run(store, job, deps).warnings)


def test_unknown_question_ids_warn_once_each_with_a_sanitized_id(store, job, deps):
    save_answers(store, job, "alice", {"zz-1": Answer(name="x"), "zz-2": Answer(name="y")})
    result = run(store, job, deps)
    assert sum("unknown question" in w for w in result.warnings) == 2
    assert any("zz-1" in w for w in result.warnings)


def test_unknown_question_id_warnings_are_capped(store, job, deps):
    save_answers(store, job, "alice", {f"q{i}": Answer(name="x") for i in range(60)})
    warnings = run(store, job, deps).warnings
    assert sum("unknown question" in w for w in warnings) == 21  # 20 named, one summary


def test_credential_shaped_unknown_id_is_scrubbed_in_the_warning(store, job, deps):
    save_answers(store, job, "alice", {"https://user:hunter2@host/x": Answer(name="x")})
    assert "hunter2" not in " ".join(run(store, job, deps).warnings)


def test_save_and_load_answers_roundtrip(store, job):
    answers = {"rtos": Answer(name="FreeRTOS", version="10.4", patched=True)}
    save_answers(store, job, "alice", answers)
    assert load_answers(store, job, "alice") == answers
    assert load_answers(store, store.create_job("alice", "d", "1"), "alice") is None


def test_save_answers_rejects_wrong_types(store, job):
    with pytest.raises(ValueError, match="^invalid answers$"):
        save_answers(store, job, "alice", {"rtos": {"name": "x"}})
    with pytest.raises(ValueError, match="^invalid answers$"):
        save_answers(store, job, "alice", {1: Answer()})


def test_save_answers_on_a_finalized_job_is_locked(store, job):
    _finalize(store, job)
    with pytest.raises(JobLocked):
        save_answers(store, job, "alice", {})


# ----------------------------------------------------- enrichment and gaps

def pypi_sbom() -> bytes:
    """The sample SBOM with registry purls: OSV is only asked about package types it covers."""
    return (FIXTURES / "sample.cdx.json").read_bytes().replace(b"pkg:generic/", b"pkg:pypi/")


def test_enrichment_failure_marks_lookup_failed_and_gaps(store, job, make_deps):
    add(store, job, "sample.cdx.json", pypi_sbom(), InputKind.existing_sbom)
    result = run(store, job, make_deps(vuln=FakeVuln(fail=True), support=FakeSupport(fail=True)))
    assert all(c.lookup_status["vuln"] == "failed" for c in result.document.components)
    assert any(g.kind == "lookup_failed" and g.field == "vuln" for g in result.gaps)


def test_vulnerabilities_from_the_client_are_attached(store, job, make_deps):
    add(store, job, "sample.cdx.json", pypi_sbom(), InputKind.existing_sbom)
    record = VulnRecord(id="CVE-2024-0001", source="osv", aliases=[])
    result = run(store, job, make_deps(vuln=FakeVuln([record])))
    assert all(c.lookup_status["vuln"] == "ok" for c in result.document.components if c.identifiers)


def test_gap_order_is_deterministic_with_upload_gaps_last_numerically(store, job, deps):
    add(store, job, "sample.cdx.json", (FIXTURES / "sample.cdx.json").read_bytes(), InputKind.existing_sbom)
    save_answers(store, job, "alice", {})
    ups = [add(store, job, f"bad{i}.json", b"x", InputKind.existing_sbom) for i in range(11)]
    first, second = run(store, job, deps), run(store, job, deps)
    assert first.gaps == second.gaps
    tail = [g.field for g in first.gaps[-11:]]
    assert tail == [f"upload:{u.id}" for u in ups]
    assert first.gaps[-12].kind == "unanswered_question"


def test_overlay_hooks_run_in_order_around_enrichment(store, job, deps, monkeypatch):
    add(store, job, "requirements.txt", REQ, InputKind.manifest)
    calls = []
    overlay = review.Overlay()
    monkeypatch.setattr(review, "load_overlay", lambda s, j, o: (calls.append(("load", j, o)), overlay)[1])

    def hook(name):
        def spy(components, ov):
            calls.append((name, [c.lookup_status["vuln"] for c in components], ov))
            return components
        return spy
    monkeypatch.setattr(review, "apply_pre_enrich", hook("pre"))
    monkeypatch.setattr(review, "apply_post_enrich", hook("post"))
    run(store, job, deps)
    assert calls == [("load", job, "alice"), ("pre", ["not_run", "not_run"], overlay),
                     ("post", ["ok", "ok"], overlay)]


# ------------------------------------------------------- locks, atomicity

def _finalize(store, job_id):
    import sqlite3
    conn = sqlite3.connect(store._root / "jobs.sqlite3")
    conn.execute("UPDATE jobs SET status = 'finalized' WHERE id = ?", (job_id,))
    conn.commit()
    conn.close()


def test_run_on_a_finalized_job_is_locked_and_changes_nothing(store, job, deps):
    add(store, job, "requirements.txt", REQ, InputKind.manifest)
    _finalize(store, job)
    with pytest.raises(JobLocked):
        run(store, job, deps)
    assert store.read_result(job, "alice", "result.json") is None


def test_foreign_owner_and_unknown_job_are_not_found(store, job, deps):
    with pytest.raises(JobNotFound):
        run_pipeline(store, job, "mallory", deps)
    with pytest.raises(JobNotFound):
        run_pipeline(store, "0" * 32, "alice", deps)


def test_run_while_another_run_holds_the_lock_is_busy_and_keeps_that_lock(store, job, deps):
    store.begin_run(job, "alice")
    with pytest.raises(JobBusy):
        run(store, job, deps)
    with pytest.raises(JobBusy):  # the refused run did not release the other run's lock
        store.begin_run(job, "alice")


def test_stale_lock_is_taken_over_by_a_run(store, job, deps, clock):
    store.begin_run(job, "alice")
    clock.t += timedelta(seconds=1800)
    assert run(store, job, deps).outcomes == ()


def test_two_concurrent_runs_exactly_one_proceeds(store, job, make_deps):
    entered, release = threading.Event(), threading.Event()

    class BlockingRunner(FakeRunner):
        def run(self, args, timeout):
            entered.set()
            assert release.wait(30)
            return super().run(args, timeout)

    add(store, job, "image.tar", b"data", InputKind.container)
    deps = make_deps(runner=BlockingRunner())
    outcomes = {}

    def first():
        outcomes["first"] = run(store, job, deps)
    t = threading.Thread(target=first)
    t.start()
    assert entered.wait(30)
    with pytest.raises(JobBusy):
        run(store, job, deps)
    release.set()
    t.join(30)
    assert names(outcomes["first"]) == ["busybox"]
    store.begin_run(job, "alice")  # released afterwards


def test_lock_is_released_and_previous_result_kept_when_a_run_raises(store, job, deps, monkeypatch):
    add(store, job, "requirements.txt", REQ, InputKind.manifest)
    good = run(store, job, deps)
    before = store.read_result(job, "alice", "result.json")
    monkeypatch.setattr(review, "apply_post_enrich", lambda c, o: (_ for _ in ()).throw(RuntimeError(CANARY)))
    with pytest.raises(PipelineFailed) as info:
        run(store, job, deps)
    assert str(info.value) == "pipeline failed" and info.value.stage == "overlay"
    assert CANARY not in repr(info.value) and info.value.__cause__ is None and info.value.__context__ is None
    assert store.read_result(job, "alice", "result.json") == before
    monkeypatch.undo()
    assert run(store, job, deps).document.components == good.document.components  # lock was released


def test_failed_result_write_keeps_the_previous_result(store, job, deps, monkeypatch):
    add(store, job, "requirements.txt", REQ, InputKind.manifest)
    run(store, job, deps)
    before = store.read_result(job, "alice", "result.json")
    add(store, job, "more.txt", b"zlib==1.3.1\n", InputKind.manifest)
    monkeypatch.setattr(os, "replace", lambda a, b: (_ for _ in ()).throw(OSError("disk")))
    with pytest.raises(JobError):
        run(store, job, deps)
    monkeypatch.undo()
    assert store.read_result(job, "alice", "result.json") == before


def test_two_runs_with_unchanged_inputs_are_identical_except_created(store, job, make_deps):
    add(store, job, "requirements.txt", REQ, InputKind.manifest)
    add(store, job, "notes.txt", DOC.encode(), InputKind.document)
    add(store, job, "bad.json", b"x", InputKind.existing_sbom)
    save_answers(store, job, "alice", {"rtos": Answer(name="FreeRTOS")})
    ticks = iter(range(100))
    deps = make_deps(now=lambda: datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(minutes=next(ticks)))
    a, b = run(store, job, deps), run(store, job, deps)
    assert a.document.created != b.document.created
    assert a.document.model_copy(update={"created": b.document.created}) == b.document
    assert (a.gaps, a.conflicts, a.completeness, a.warnings, a.outcomes, a.local_patch_notes) == (
        b.gaps, b.conflicts, b.completeness, b.warnings, b.outcomes, b.local_patch_notes)


def test_conflicting_versions_are_reported_not_dropped(store, job, make_deps):
    add(store, job, "a.json", (FIXTURES / "sample.cdx.json").read_bytes(), InputKind.existing_sbom)
    other = json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
        {"type": "library", "name": "openssl", "version": "1.1.1", "purl": "pkg:generic/openssl@1.1.1"}]})
    add(store, job, "b.json", other.encode(), InputKind.existing_sbom)
    result = run(store, job, make_deps())
    assert len(result.conflicts) == 1 and set(result.conflicts[0].versions) == {"3.0.13", "1.1.1"}
    assert any(g.kind == "version_conflict" for g in result.gaps)


# ------------------------------------------------------------- stored result

def test_load_result_is_none_before_any_run_and_roundtrips_after(store, job, deps):
    assert load_result(store, job, "alice") is None
    add(store, job, "requirements.txt", REQ, InputKind.manifest)
    result = run(store, job, deps)
    loaded = load_result(store, job, "alice")
    assert isinstance(loaded, PipelineResult) and loaded == result


def test_load_result_of_a_corrupt_blob_is_a_constant_job_error(store, job):
    store.write_result(job, "alice", "result.json", b'{"version": 1, "document": 5}')
    with pytest.raises(JobError, match="^stored result is unreadable$"):
        load_result(store, job, "alice")


def test_load_result_by_a_foreign_owner_is_not_found(store, job, deps):
    run(store, job, deps)
    with pytest.raises(JobNotFound):
        load_result(store, job, "mallory")


def test_result_json_is_stable_text(store, job, deps):
    add(store, job, "requirements.txt", REQ, InputKind.manifest)
    run(store, job, deps)
    first = store.read_result(job, "alice", "result.json")
    run(store, job, deps)
    assert store.read_result(job, "alice", "result.json") == first
    assert json.loads(first)["version"] == 1


def test_syft_runner_protocol_is_used_without_a_real_process(store, job, deps, monkeypatch):
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(AssertionError("real process")))
    add(store, job, "image.tar", b"data", InputKind.container)
    assert names(run(store, job, deps)) == ["busybox"]


# ================================================================ fix round 1

def test_provenance_uses_the_display_name_never_the_stored_name(store, job, deps):
    add(store, job, "requirements.txt", REQ, InputKind.manifest)
    add(store, job, "sample.cdx.json", (FIXTURES / "sample.cdx.json").read_bytes(), InputKind.existing_sbom)
    run(store, job, deps)
    blob = store.read_result(job, "alice", "result.json").decode()
    assert '"detail": "requirements.txt"' in blob and '"detail": "sample.cdx.json"' in blob
    assert "0001-" not in blob and "0002-" not in blob


def test_nameless_entries_from_two_uploads_get_distinct_placeholders(store, job, deps):
    add(store, job, "requirements.txt", b"==1.0\n", InputKind.manifest)
    other = json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [{"type": "library"}]})
    add(store, job, "requirements.txt", b"==1.0\n", InputKind.manifest)
    add(store, job, "a.json", other.encode(), InputKind.existing_sbom)
    add(store, job, "a.json", other.encode(), InputKind.existing_sbom)
    result = run(store, job, deps)
    placeholders = sorted(c.name for c in result.document.components)
    assert len(placeholders) == 4 and len(set(placeholders)) == 4
    assert all(n.startswith("unnamed-") and "-u" in n for n in placeholders)


def test_oversize_manifest_upload_fails_too_large_with_a_gap(store, job, deps, monkeypatch):
    monkeypatch.setattr(pipeline, "MAX_PARSE_BYTES", 10)
    up = add(store, job, "requirements.txt", REQ, InputKind.manifest)
    sbom = add(store, job, "s.json", b"{" + b" " * 20 + b"}", InputKind.existing_sbom)
    result = run(store, job, deps)
    assert outcome(result, up).reason == "too_large" and outcome(result, sbom).reason == "too_large"
    assert [g.field for g in result.gaps if g.kind == "unsupported_input"] == [f"upload:{up.id}", f"upload:{sbom.id}"]


def test_manifest_at_exactly_the_cap_is_read(store, job, deps, monkeypatch):
    monkeypatch.setattr(pipeline, "MAX_PARSE_BYTES", len(REQ))
    up = add(store, job, "requirements.txt", REQ, InputKind.manifest)
    assert outcome(run(store, job, deps), up).status == "parsed"


def test_oversize_manifest_inside_an_archive_is_a_warning_and_skipped(store, job, make_deps, monkeypatch):
    monkeypatch.setattr(pipeline, "MAX_PARSE_BYTES", 40)
    add(store, job, "src.zip", zip_bytes({"a/requirements.txt": b"zlib==1.3.1\n",
                                          "b/requirements.txt": REQ * 5}), InputKind.source_archive)
    result = run(store, job, make_deps(runner=FakeRunner(error=FileNotFoundError())))
    assert names(result) == ["zlib"]
    assert any("1 manifest file(s)" in w and "larger than the 20 MiB limit" in w for w in result.warnings)


def test_two_manifests_with_the_same_name_in_one_archive_keep_distinct_placeholders(store, job, make_deps):
    add(store, job, "src.zip", zip_bytes({"a/requirements.txt": b"==1.0\n", "b/requirements.txt": b"==1.0\n"}),
        InputKind.source_archive)
    result = run(store, job, make_deps(runner=FakeRunner(error=FileNotFoundError())))
    assert len(result.document.components) == 2


def test_document_reply_with_wrong_shapes_is_failed_unreadable(store, job, deps, monkeypatch):
    for bad in (("ok", 5, []), ("ok", "t", [1]), ("ok", "t", "w"), ("ok", "t")):
        monkeypatch.setattr(pipeline.isolation, "run_isolated", lambda *a, _b=bad, **k: _b)
        up = add(store, job, "n.txt", DOC.encode(), InputKind.document)
        assert outcome(run(store, job, deps), up).reason == "unreadable"


# ----------------------------------------------------------- caps and sizes

def test_the_final_safety_net_fails_the_job_and_keeps_everything(store, job, deps, monkeypatch):
    add(store, job, "requirements.txt", REQ, InputKind.manifest)
    run(store, job, deps)
    before = store.read_result(job, "alice", "result.json")
    arch = add(store, job, "src.zip", zip_bytes({"requirements.txt": REQ}), InputKind.source_archive)
    add(store, job, "requirements.txt", b"zlib==1.3.1\nsix==1.16.0\n", InputKind.manifest)
    monkeypatch.setattr(pipeline, "MAX_COMPONENTS", 3)
    ignore_limit(monkeypatch)  # only if a parser let more through than its budget does JobTooLarge apply
    with pytest.raises(JobTooLarge, match="^job too large$"):
        run(store, job, deps)
    assert store.read_result(job, "alice", "result.json") == before
    assert _stored(store, job, arch).is_file() and not store.list_uploads(job, "alice")[1].purged
    assert work_entries(store, job) == []


def test_run_lock_is_released_after_job_too_large(store, job, deps, monkeypatch):
    add(store, job, "requirements.txt", REQ, InputKind.manifest)
    monkeypatch.setattr(pipeline, "MAX_COMPONENTS", 1)
    ignore_limit(monkeypatch)
    with pytest.raises(JobTooLarge):
        run(store, job, deps)
    monkeypatch.undo()
    assert names(run(store, job, deps)) == ["flask", "requests"]


def test_archive_manifest_over_the_budget_is_skipped_with_a_warning(store, job, make_deps, monkeypatch):
    add(store, job, "src.zip", zip_bytes({"requirements.txt": REQ}), InputKind.source_archive)
    monkeypatch.setattr(pipeline, "MAX_COMPONENTS", 2)  # the scanner's one component leaves room for one
    result = run(store, job, make_deps())
    assert names(result) == ["busybox"]
    assert any("1 manifest file(s)" in w and "component limit" in w for w in result.warnings)
    assert work_entries(store, job) == []


def test_result_over_the_blob_cap_fails_as_result_too_large_keeping_result_and_archives(
        store, job, deps, monkeypatch):
    add(store, job, "requirements.txt", REQ, InputKind.manifest)
    run(store, job, deps)
    before = store.read_result(job, "alice", "result.json")
    arch = add(store, job, "src.zip", zip_bytes({"requirements.txt": REQ}), InputKind.source_archive)
    monkeypatch.setattr(store_module, "MAX_RESULT_BYTES", len(before) + 10)
    # the archive's cache blob fits; the whole result no longer does
    with pytest.raises(ResultTooLarge, match="^result too large$"):
        run(store, job, deps)
    assert store.read_result(job, "alice", "result.json") == before
    assert _stored(store, job, arch).is_file() and not store.list_uploads(job, "alice")[1].purged


def test_a_failing_cache_write_fails_only_that_archive_and_keeps_it(store, job, deps, monkeypatch):
    a1 = add(store, job, "a.zip", zip_bytes({"requirements.txt": REQ}), InputKind.source_archive)
    manifest = add(store, job, "requirements.txt", b"zlib==1.3.1\n", InputKind.manifest)
    a3 = add(store, job, "c.zip", zip_bytes({"requirements.txt": b"six==1.16.0\n"}), InputKind.source_archive)
    real = pipeline._cache_archive_result

    def flaky(run_, upload, reason, parsed):
        if upload.id == a1.id:
            raise OSError("disk full")
        return real(run_, upload, reason, parsed)
    monkeypatch.setattr(pipeline, "_cache_archive_result", flaky)
    result = run(store, job, deps)
    assert outcome(result, a1).reason == "internal_error" and outcome(result, a1).status == "failed"
    assert outcome(result, manifest).status == "parsed" and outcome(result, a3).status == "parsed"
    assert "six" in names(result) and "zlib" in names(result)
    purged = {u.id: u.purged for u in store.list_uploads(job, "alice")}
    assert purged[a1.id] is False and purged[a3.id] is True and _stored(store, job, a1).is_file()


def ignore_limit(monkeypatch):
    """Makes the parsers blind to the job budget, to reach the final JobTooLarge safety net."""
    real = pipeline.manifests.parse_manifest_text
    monkeypatch.setattr(pipeline.manifests, "parse_manifest_text",
                        lambda text, name, **kw: real(text, name, **{**kw, "limit": None}))


def _requirements(n):
    return "".join(f"package{i}=={i % 50}.{i}.0\n" for i in range(n)).encode()


@pytest.mark.slow
def test_a_thirty_thousand_line_requirements_file_succeeds_with_bounded_time_and_memory(store, job, deps):
    import resource
    import time
    add(store, job, "requirements.txt", _requirements(30_000), InputKind.manifest)
    start = time.monotonic()
    result = run(store, job, deps)
    elapsed = time.monotonic() - start
    assert len(result.document.components) == 30_000
    assert len(store.read_result(job, "alice", "result.json")) > 20 * 1024 * 1024  # over the old cap
    assert elapsed < 120
    assert resource.getrusage(resource.RUSAGE_SELF).ru_maxrss < 3_000_000  # KiB


# ----------------------------------------- bounded memory (measured in a child)

_MEASURE = r"""
import json, resource, sys, time, tempfile
from pathlib import Path
sys.path[:0] = [sys.argv[1]]
from fda_sbom.jobs import pipeline
from fda_sbom.jobs.pipeline import _read_text, _Failed
from fda_sbom.inputs import manifests
size_mb, mode = int(sys.argv[2]), sys.argv[3]
entry = '"node_modules/pkg%d":{"version":"1.%d.0","resolved":"https://registry.example/p/%d.tgz","integrity":"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}'
parts, total, i = [], 0, 0
while total < size_mb * 1024 * 1024:
    e = entry % (i, i % 100, i); parts.append(e); total += len(e) + 1; i += 1
body = '{"lockfileVersion":3,"packages":{"":{},' + ",".join(parts) + '}}'
del parts
path = Path(tempfile.mkdtemp()) / "package-lock.json"
path.write_text(body)
del body
base = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
start = time.monotonic()
try:
    text = _read_text(path, path.stat().st_size, "utf-8-sig")
    n = len(manifests.parse_manifest_text(text, "package-lock.json"))
    outcome = "parsed:%d" % n
except _Failed as e:
    outcome = e.reason
print(json.dumps({"outcome": outcome, "seconds": time.monotonic() - start,
                  "delta_mb": (resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - base) / 1024}))
"""


def _measure(size_mb):
    import subprocess as sp
    import sys
    out = sp.run([sys.executable, "-c", _MEASURE, str(Path(__file__).parents[2] / "src"), str(size_mb), "x"],
                 capture_output=True, text=True, check=True, timeout=300).stdout
    return json.loads(out.strip().splitlines()[-1])


@pytest.mark.slow
def test_a_15_mib_package_lock_parses_within_bounded_memory():
    result = _measure(15)
    assert result["outcome"].startswith("parsed:") and result["delta_mb"] < 400, result


def test_a_51_mib_package_lock_is_rejected_quickly_and_cheaply():
    result = _measure(51)
    assert result["outcome"] == "too_large", result
    assert result["seconds"] < 3 and result["delta_mb"] < 120, result


# ------------------------------------------- uploads during a run, purge scope

def test_upload_during_a_run_is_busy_and_nothing_is_lost(store, job, make_deps):
    seen = {}

    class UploadingRunner(FakeRunner):
        def run(self, args, timeout):
            try:
                add(store, job, "late.zip", zip_bytes({"requirements.txt": REQ}), InputKind.source_archive)
            except JobBusy:
                seen["busy"] = True
            return super().run(args, timeout)
    add(store, job, "image.tar", b"data", InputKind.container)
    run(store, job, make_deps(runner=UploadingRunner()))
    assert seen == {"busy": True} and len(store.list_uploads(job, "alice")) == 1


def test_an_archive_that_slipped_in_unprocessed_survives_and_is_scanned_next_run(store, job, make_deps, monkeypatch):
    late = {}

    class SlippingRunner(FakeRunner):
        def run(self, args, timeout):
            if not late:  # bypass the busy check: simulates an upload that raced the run
                with monkeypatch.context() as m:
                    m.setattr(JobStore, "_active", lambda self, row: False)
                    late["up"] = add(store, job, "late.zip", zip_bytes({"requirements.txt": REQ}),
                                     InputKind.source_archive)
            return super().run(args, timeout)
    add(store, job, "image.tar", b"data", InputKind.container)
    first = run(store, job, make_deps(runner=SlippingRunner()))
    assert [o.upload_id for o in first.outcomes] == [1]
    assert _stored(store, job, late["up"]).is_file() and not store.list_uploads(job, "alice")[1].purged
    second = run(store, job, make_deps())
    assert outcome(second, late["up"]).status == "parsed" and {"flask", "requests"} <= set(names(second))
    assert store.list_uploads(job, "alice")[1].purged


def test_run_purges_only_the_ids_it_processed_and_passes_its_token(store, job, deps, monkeypatch):
    up = add(store, job, "a.zip", zip_bytes({"requirements.txt": REQ}), InputKind.source_archive)
    calls = []
    real = JobStore.purge_source_archives

    def spy(self, job_id, owner_id, upload_ids=None, *, run_token=None):
        calls.append((list(upload_ids), bool(run_token)))
        return real(self, job_id, owner_id, upload_ids, run_token=run_token)
    monkeypatch.setattr(JobStore, "purge_source_archives", spy)
    run(store, job, deps)
    assert calls == [([up.id], True)]


# --------------------------------------------- takeover, heartbeat, supersede

def test_heartbeats_keep_a_long_run_alive_past_the_lock_ttl(store, job, make_deps, clock):
    seen = []

    class SlowRunner(FakeRunner):
        def run(self, args, timeout):
            clock.t += timedelta(seconds=1000)
            try:
                store.begin_run(job, "alice")
                seen.append("taken")
            except JobBusy:
                seen.append("busy")
            return super().run(args, timeout)
    for i in range(4):
        add(store, job, f"i{i}.tar", b"data", InputKind.container)
    result = run(store, job, make_deps(runner=SlowRunner()))
    assert seen == ["busy"] * 4 and len(result.outcomes) == 4  # 4000 s in all, longer than the ttl


def test_a_superseded_run_stops_and_changes_nothing_of_the_new_run(store, job, make_deps, clock):
    arch = add(store, job, "a.zip", zip_bytes({"requirements.txt": REQ}), InputKind.source_archive)
    add(store, job, "image.tar", b"data", InputKind.container)
    box = {}

    class TakeoverRunner(FakeRunner):
        def run(self, args, timeout):
            if "token" not in box and args[-1].endswith("0001"):
                clock.t += timedelta(seconds=1800)  # the lock goes stale while this scan runs
                box["token"] = store.begin_run(job, "alice")
                box["work"] = store.run_work_dir(job, "alice", box["token"])
                (box["work"] / "marker").write_text("run B")
            return super().run(args, timeout)
    with pytest.raises(JobBusy, match="^run superseded$"):
        run(store, job, make_deps(runner=TakeoverRunner()))
    assert store.read_result(job, "alice", "result.json") is None
    assert (box["work"] / "marker").read_text() == "run B"  # the old run only cleaned its own directory
    assert not store.list_uploads(job, "alice")[0].purged and _stored(store, job, arch).is_file()
    with pytest.raises(JobBusy, match="^job is already running$"):  # and did not release run B's lock
        store.begin_run(job, "alice")
    store.check_run(job, "alice", box["token"])


def test_extracted_trees_never_pile_up_between_archives(store, job, deps, monkeypatch):
    add(store, job, "a.zip", zip_bytes({"requirements.txt": REQ}), InputKind.source_archive)
    add(store, job, "b.zip", zip_bytes({"requirements.txt": REQ}), InputKind.source_archive)
    real = pipeline.archive.extract_archive
    leftovers = []

    def spy(src, dest, **kw):
        leftovers.append(sorted(p.name for p in store.work_dir(job, "alice").rglob("*") if p.name.startswith("000")))
        return real(src, dest, **kw)
    monkeypatch.setattr(pipeline.archive, "extract_archive", spy)
    run(store, job, deps)
    assert leftovers == [[], []]  # upload 1's tree was gone before upload 2 was extracted


def test_unreadable_answers_file_warns_instead_of_looking_unsaved(store, job, deps, tmp_path):
    save_answers(store, job, "alice", {"rtos": Answer(name="FreeRTOS")})
    path = store._job_dir(job) / "results" / "answers.json"
    path.unlink()
    path.symlink_to(tmp_path / "elsewhere")
    result = run(store, job, deps)
    assert any("could not be read" in w for w in result.warnings)
    assert "questionnaire" not in result.document.generation_context


# ================================================================ fix round 2

_PARSE_PROBE = r"""
import json, resource, sys, time
sys.path[:0] = [sys.argv[1]]
from fda_sbom.inputs import cyclonedx_in, manifests
from fda_sbom.inputs.errors import ComponentLimitExceeded
kind = sys.argv[2]
if kind == "requirements":
    text = "".join("p%d==1.0\n" % i for i in range(145_000))
    parse = lambda: manifests.parse_manifest_text(text, "requirements.txt", limit=100_000)
else:
    text = '{"bomFormat":"CycloneDX","components":[' + ",".join(["{}"] * 349_000) + "]}"
    parse = lambda: cyclonedx_in.parse_sbom_text(text, "x.json", limit=100_000)
base = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
start = time.monotonic()
try:
    parse()
    outcome = "parsed"
except ComponentLimitExceeded:
    outcome = "limit"
print(json.dumps({"outcome": outcome, "bytes": len(text), "seconds": time.monotonic() - start,
                  "delta_mb": (resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - base) / 1024}))
"""


def _probe(kind):
    import subprocess as sp
    import sys
    out = sp.run([sys.executable, "-c", _PARSE_PROBE, str(Path(__file__).parents[2] / "src"), kind],
                 capture_output=True, text=True, check=True, timeout=120).stdout
    return json.loads(out.strip().splitlines()[-1])


@pytest.mark.parametrize("kind", ["requirements", "cyclonedx"])
def test_a_one_mib_file_of_countless_entries_is_refused_fast_and_cheaply(kind):
    result = _probe(kind)
    assert result["outcome"] == "limit" and 0.9 * 2**20 < result["bytes"] < 2.5 * 2**20, result
    assert result["seconds"] < 2 and result["delta_mb"] < 150, result


def test_upload_exactly_at_the_remaining_budget_succeeds_and_one_over_fails(store, job, deps, monkeypatch):
    monkeypatch.setattr(pipeline, "MAX_COMPONENTS", 5)
    add(store, job, "requirements.txt", b"a==1\nb==1\nc==1\n", InputKind.manifest)
    sbom = lambda n: json.dumps({"bomFormat": "CycloneDX", "components": [{"name": f"s{i}"} for i in range(n)]}).encode()
    add(store, job, "ok.json", sbom(2), InputKind.existing_sbom)
    assert len(run(store, job, deps).document.components) == 5  # 3 + 2 = exactly the budget
    over = add(store, job, "over.json", sbom(1), InputKind.existing_sbom)
    result = run(store, job, deps)  # one over fails THAT upload only; the others still count
    assert outcome(result, over).reason == "over_component_limit" and outcome(result, over).status == "failed"
    assert len(result.document.components) == 5
    assert [g.field for g in result.gaps if g.kind == "unsupported_input"] == [f"upload:{over.id}"]


def test_syft_output_over_the_budget_fails_only_that_upload(store, job, deps, monkeypatch):
    monkeypatch.setattr(pipeline, "MAX_COMPONENTS", 0)
    up = add(store, job, "image.tar", b"data", InputKind.container)
    assert outcome(run(store, job, deps), up).reason == "over_component_limit"


def test_syft_output_over_the_budget_inside_an_archive_fails_the_archive_and_keeps_it(store, job, deps, monkeypatch):
    monkeypatch.setattr(pipeline, "MAX_COMPONENTS", 0)
    up = add(store, job, "src.zip", zip_bytes({"requirements.txt": REQ}), InputKind.source_archive)
    result = run(store, job, deps)
    assert outcome(result, up).reason == "over_component_limit"
    assert _stored(store, job, up).is_file() and not store.list_uploads(job, "alice")[0].purged
    assert work_entries(store, job) == []


def test_an_archive_with_skipped_manifests_is_kept_for_a_retry(store, job, make_deps, monkeypatch):
    up = add(store, job, "src.zip", zip_bytes({"requirements.txt": REQ}), InputKind.source_archive)
    monkeypatch.setattr(pipeline, "MAX_COMPONENTS", 2)  # the scanner's one component leaves room for one
    result = run(store, job, make_deps())
    assert any("component limit" in w for w in result.warnings)
    assert _stored(store, job, up).is_file() and not store.list_uploads(job, "alice")[0].purged
    monkeypatch.undo()
    again = run(store, job, make_deps())  # with budget the retry reads the manifest too
    assert names(again) == ["busybox", "flask", "requests"] and store.list_uploads(job, "alice")[0].purged


def test_two_binaries_with_nameless_syft_components_stay_two_components(store, job, make_deps):
    class Nameless(FakeRunner):
        def run(self, args, timeout):
            version = "1.0" if args[-1].endswith("fw-a.bin") else "9.9"
            return json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5",
                               "components": [{"type": "library", "version": version}]})
    add(store, job, "fw-a.bin", b"aaaa", InputKind.binary)
    add(store, job, "fw-b.bin", b"bbbb", InputKind.binary)
    result = run(store, job, make_deps(runner=Nameless()))
    assert len(result.document.components) == 2 and result.conflicts == ()


_PIPELINE_PROBE = r"""
import json, resource, sys, time, tempfile
from datetime import date, datetime, timezone
from pathlib import Path
sys.path[:0] = [sys.argv[1], sys.argv[2]]
from fda_sbom.jobs import InputKind, JobStore
from fda_sbom.jobs.pipeline import Dependencies, run_pipeline
class Vuln:
    def lookup(self, i, v): return []
class Kev:
    def is_known_exploited(self, i): return False
class Support:
    def lookup(self, n, v): return None
entry = '"node_modules/pkg%d":{"version":"1.%d.0","resolved":"https://registry.example/p/%d.tgz","integrity":"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}'
parts, total, i = [], 0, 0
while total < 7 * 1024 * 1024:  # about 33,000 packages: under the 50,000 component cap
    e = entry % (i, i % 100, i); parts.append(e); total += len(e) + 1; i += 1
body = ('{"lockfileVersion":3,"packages":{"":{},' + ",".join(parts) + '}}').encode()
del parts
store = JobStore(Path(tempfile.mkdtemp()) / "data")
import atexit, shutil
atexit.register(shutil.rmtree, str(store._root.parent), True)  # the probe leaves nothing behind
job = store.create_job("a", "Pump", "1")
store.add_upload(job, "a", "package-lock.json", body, InputKind.manifest)
del body
deps = Dependencies(Vuln(), Kev(), Support(), None, None, date(2026, 11, 23),
                    lambda: datetime(2026, 11, 23, tzinfo=timezone.utc))
base = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
start = time.monotonic()
result = run_pipeline(store, job, "a", deps)
print(json.dumps({"components": len(result.document.components), "seconds": time.monotonic() - start,
                  "delta_mb": (resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - base) / 1024}))
"""


@pytest.mark.slow
def test_the_whole_pipeline_on_a_7_mib_package_lock_stays_within_memory():
    import subprocess as sp
    import sys
    out = sp.run([sys.executable, "-c", _PIPELINE_PROBE, str(Path(__file__).parents[2] / "src"), str(Path(__file__).parent)],
                 capture_output=True, text=True, check=True, timeout=600).stdout
    result = json.loads(out.strip().splitlines()[-1])
    print(result)
    assert result["components"] > 30_000 and result["delta_mb"] < 700, result


# ---------------------------------------------------------------- the rest

def test_documents_with_the_same_display_name_keep_distinct_placeholders(store, job, make_deps):
    reply = json.dumps([{"name": "", "version": "3.0.13", "producer": "OpenSSL Project"}])
    add(store, job, "notes.txt", DOC.encode(), InputKind.document)
    add(store, job, "notes.txt", DOC.encode(), InputKind.document)
    result = run(store, job, make_deps(llm=FakeLlm(reply)))
    placeholders = [c.name for c in result.document.components]
    assert len(placeholders) == 2 and len(set(placeholders)) == 2, placeholders
    assert all(n.startswith("unnamed-notes-u") for n in placeholders)
    assert {p.detail for c in result.document.components for p in c.provenance} == {"notes.txt"}


def test_no_provenance_or_result_text_shows_a_stored_name(store, job, make_deps):
    add(store, job, "image.tar", b"data", InputKind.container)
    add(store, job, "fw.bin", b"data", InputKind.binary)
    add(store, job, "src.zip", zip_bytes({"requirements.txt": REQ}), InputKind.source_archive)
    add(store, job, "notes.txt", DOC.encode(), InputKind.document)
    run(store, job, make_deps())
    blob = store.read_result(job, "alice", "result.json").decode()
    assert not re.search(r"\b\d{4}-[A-Za-z]", blob) and "0001" not in blob.replace("00010", "")
    for name in ("image.tar", "fw.bin", "src.zip"):
        assert f'"detail": "{name}"' in blob


def test_stale_lock_with_a_start_time_in_the_future_is_taken_over(store, job, clock):
    store.begin_run(job, "alice")
    clock.t -= timedelta(seconds=1801)  # the clock moved backwards
    store.begin_run(job, "alice")


def test_lock_started_slightly_in_the_future_is_still_held(store, job, clock):
    store.begin_run(job, "alice")
    clock.t -= timedelta(seconds=100)
    with pytest.raises(JobBusy):
        store.begin_run(job, "alice")


def test_enrichment_runs_in_chunks_with_a_heartbeat_before_each(store, job, deps, monkeypatch):
    add(store, job, "requirements.txt", b"".join(f"p{i}==1.0\n".encode() for i in range(450)), InputKind.manifest)
    events = []
    real_enrich = pipeline.enrich_module.enrich
    real_touch = JobStore.touch_run
    monkeypatch.setattr(pipeline.enrich_module, "enrich",
                        lambda comps, *a: (events.append(("enrich", len(comps))), real_enrich(comps, *a))[1])
    monkeypatch.setattr(JobStore, "touch_run", lambda self, *a: (events.append(("beat",)), real_touch(self, *a))[1])
    result = run(store, job, deps)
    sizes = [e[1] for e in events if e[0] == "enrich"]
    assert sizes == [200, 200, 50] and len(result.document.components) == 450
    for index, event in enumerate(events):
        if event[0] == "enrich":
            assert events[index - 1] == ("beat",)


def test_enrichment_chunks_keep_component_order(store, job, deps):
    add(store, job, "requirements.txt", b"".join(f"p{i}==1.0\n".encode() for i in range(450)), InputKind.manifest)
    ids = [c.id for c in run(store, job, deps).document.components]
    assert ids == [f"p{i}" for i in range(450)]


def test_a_superseded_run_stops_between_enrich_chunks(store, job, deps, clock, monkeypatch):
    add(store, job, "requirements.txt", b"".join(f"p{i}==1.0\n".encode() for i in range(450)), InputKind.manifest)
    calls = []
    real = pipeline.enrich_module.enrich

    def takeover(comps, *a):
        calls.append(len(comps))
        if len(calls) == 1:
            clock.t += timedelta(seconds=1800)
            store.begin_run(job, "alice")
        return real(comps, *a)
    monkeypatch.setattr(pipeline.enrich_module, "enrich", takeover)
    with pytest.raises(JobBusy, match="^run superseded$"):
        run(store, job, deps)
    assert calls == [200] and store.read_result(job, "alice", "result.json") is None


def test_run_start_removes_only_other_workdirs_and_a_failed_removal_is_a_warning(store, job, deps, monkeypatch):
    add(store, job, "requirements.txt", REQ, InputKind.manifest)
    work = store.work_dir(job, "alice")
    (work / "0007").mkdir()
    (work / "0007" / "old.txt").write_text("old")
    (work / ("a" * 32)).mkdir()
    (work / "stray-file").write_text("x")
    real = store_module._remove_tree

    def flaky(path):
        if path.name == "a" * 32:
            raise JobError("job storage error")
        return real(path)
    monkeypatch.setattr(store_module, "_remove_tree", flaky)
    result = run(store, job, deps)
    assert sorted(p.name for p in work.iterdir()) == ["a" * 32]
    assert "1 leftover extraction director(ies) from an earlier run could not be removed" in result.warnings
    assert names(result) == ["flask", "requests"]


# ================================================================ fix round 3

class CountingVuln:
    """Returns one record per call, failing on the 1-based call numbers in `fail_calls`."""
    def __init__(self, fail_calls=(), always=False, error=ServiceUnavailable):
        self.calls, self.fail_calls, self.always, self.error = 0, set(fail_calls), always, error

    def lookup(self, identifier, version):
        self.calls += 1
        if self.always or self.calls in self.fail_calls:
            raise self.error("down")
        return []


def _manifest_with(store, job, n):
    add(store, job, "requirements.txt", b"".join(f"p{i}==1.0\n".encode() for i in range(n)), InputKind.manifest)


class DownKev:
    def __init__(self):
        self.calls = 0

    def is_known_exploited(self, vuln_id):
        self.calls += 1
        raise LookupFailed("down")


def test_a_down_kev_feed_is_called_once_for_a_whole_run_not_once_per_chunk(store, job, make_deps):
    _manifest_with(store, job, 1000)
    kev = DownKev()
    record = VulnRecord(id="CVE-2024-0001", source="osv", aliases=[])
    deps = make_deps(kev=kev, vuln=FakeVuln([record]))
    result = run(store, job, deps)
    assert kev.calls == 1  # five chunks of 200, one attempt
    assert all(c.lookup_status["vuln"] == "failed" for c in result.document.components)
    assert any("known-exploited lookup service failed repeatedly" in w for w in result.warnings)


def test_the_kev_latch_resets_on_the_next_run(store, job, make_deps):
    _manifest_with(store, job, 300)
    kev = DownKev()
    deps = make_deps(kev=kev, vuln=FakeVuln([VulnRecord(id="CVE-2024-0001", source="osv", aliases=[])]))
    run(store, job, deps)
    run(store, job, deps)
    assert kev.calls == 2


def test_a_flaky_vuln_client_failing_briefly_still_enriches_the_others(store, job, make_deps):
    _manifest_with(store, job, 600)
    vuln = CountingVuln(fail_calls=range(200, 240))  # 40 in a row: under the breaker's threshold
    result = run(store, job, make_deps(vuln=vuln))
    states = [c.lookup_status["vuln"] for c in result.document.components]
    assert states.count("failed") == 40 and states.count("ok") == 560
    assert vuln.calls == 600 and not [w for w in result.warnings if "failed repeatedly" in w]


def test_the_breaker_opens_after_fifty_consecutive_failures_and_stops_calling(store, job, make_deps):
    _manifest_with(store, job, 1000)
    vuln = CountingVuln(always=True)
    result = run(store, job, make_deps(vuln=vuln))
    assert vuln.calls == 50
    assert all(c.lookup_status["vuln"] == "failed" for c in result.document.components)
    assert sum("vulnerability lookup service failed repeatedly" in w for w in result.warnings) == 1
    assert sum(g.kind == "lookup_failed" and g.field == "vuln" for g in result.gaps) == 1000


def test_a_success_resets_the_consecutive_failure_count(store, job, make_deps):
    _manifest_with(store, job, 400)
    vuln = CountingVuln(fail_calls=[n for n in range(1, 400) if n % 50])  # 49 failures, a success, repeat
    result = run(store, job, make_deps(vuln=vuln))
    assert vuln.calls == 400 and not [w for w in result.warnings if "failed repeatedly" in w]


def test_the_breaker_resets_on_the_next_run(store, job, make_deps):
    _manifest_with(store, job, 100)
    vuln = CountingVuln(always=True)
    run(store, job, make_deps(vuln=vuln))
    run(store, job, make_deps(vuln=vuln))
    assert vuln.calls == 100  # 50 + 50


def test_the_support_and_kev_guards_use_the_same_breaker_mechanism():
    class Down:
        calls = 0

        def lookup(self, name, version):
            Down.calls += 1
            raise OSError(CANARY)
    guard = pipeline._GuardedSupport(Down(), pipeline._Breaker(50))
    for _ in range(80):
        with pytest.raises(LookupFailed) as info:
            guard.lookup("openssl", "1.0")
    assert Down.calls == 50 and guard.breaker.tripped and CANARY not in repr(info.value)


# ---------------------------------------------------------- cache identity

def test_archive_cache_without_the_current_version_is_treated_as_absent(store, job, deps):
    up = add(store, job, "src.zip", zip_bytes({"requirements.txt": REQ}), InputKind.source_archive)
    run(store, job, deps)
    blob = f"parsed-{up.id:04d}.json"
    data = json.loads(store.read_result(job, "alice", blob))
    assert data["v"] == pipeline.CACHE_VERSION == 1
    for bad in ({k: v for k, v in data.items() if k != "v"}, {**data, "v": 2}):
        store.write_result(job, "alice", blob, json.dumps(bad).encode())
        result = run(store, job, deps)
        assert outcome(result, up).reason == "source_purged"
        assert [g.field for g in result.gaps if g.kind == "unsupported_input"] == [f"upload:{up.id}"]


# --------------------------------------------------- loading stored results

def test_load_result_refuses_a_result_over_32_mib(store, job, deps, monkeypatch):
    add(store, job, "requirements.txt", REQ, InputKind.manifest)
    run(store, job, deps)
    monkeypatch.setattr(pipeline, "MAX_LOAD_BYTES", 100)
    with pytest.raises(ResultTooLarge, match="^result too large to load$"):
        load_result(store, job, "alice")
    assert pipeline.MAX_LOAD_BYTES != 32 * 1024 * 1024  # patched; the real constant is checked below
    monkeypatch.undo()
    assert pipeline.MAX_LOAD_BYTES == 32 * 1024 * 1024
    assert load_result(store, job, "alice") is not None


def test_summary_matches_the_result_without_loading_its_arrays(store, job, deps, monkeypatch):
    add(store, job, "requirements.txt", REQ, InputKind.manifest)
    add(store, job, "bad.json", b"x", InputKind.existing_sbom)
    save_answers(store, job, "alice", {"local_patches": Answer(name="patched")})
    result = run(store, job, deps)
    monkeypatch.setattr(pipeline.SbomDocument, "model_validate",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("loaded the document")))
    summary = pipeline.load_result_summary(store, job, "alice")
    assert (summary.device_name, summary.build_version, summary.created) == (
        "Pump X", "1.0", result.document.created)
    assert summary.completeness == result.completeness
    assert (summary.component_count, summary.gap_count, summary.conflict_count) == (
        len(result.document.components), len(result.gaps), len(result.conflicts))
    assert summary.warnings == result.warnings and summary.local_patch_notes == result.local_patch_notes
    assert summary.outcomes == result.outcomes


def test_summary_is_none_before_any_run(store, job):
    assert pipeline.load_result_summary(store, job, "alice") is None


def test_missing_or_mismatched_summary_is_a_constant_error(store, job, deps):
    add(store, job, "requirements.txt", REQ, InputKind.manifest)
    run(store, job, deps)
    good = store.read_result(job, "alice", "summary.json")
    store.write_result(job, "alice", "summary.json", good.replace(b'"result_size": ', b'"result_size": 1'))
    with pytest.raises(JobError, match="^stored result summary is unavailable$"):
        pipeline.load_result_summary(store, job, "alice")
    (store._job_dir(job) / "results" / "summary.json").unlink()
    with pytest.raises(JobError, match="^stored result summary is unavailable$"):
        pipeline.load_result_summary(store, job, "alice")


def test_summary_is_invalidated_first_then_result_then_the_real_summary(store, job, deps, monkeypatch):
    add(store, job, "requirements.txt", REQ, InputKind.manifest)
    order = []
    real = JobStore.write_result
    monkeypatch.setattr(JobStore, "write_result",
                        lambda self, j, o, name, data, **kw: (order.append(name), real(self, j, o, name, data, **kw))[1])
    run(store, job, deps)
    assert order == ["summary.json", "result.json", "summary.json"]  # invalidate, replace, re-validate


def test_read_result_bytes_serves_the_stored_file_untouched(store, job, deps):
    assert pipeline.read_result_bytes(store, job, "alice") is None
    add(store, job, "requirements.txt", REQ, InputKind.manifest)
    run(store, job, deps)
    assert pipeline.read_result_bytes(store, job, "alice") == store.read_result(job, "alice", "result.json")


# --------------------------------------------------- big CycloneDX memory

_SBOM_PROBE = r"""
import json, resource, sys, time, tempfile
from datetime import date, datetime, timezone
from pathlib import Path
sys.path[:0] = [sys.argv[1]]
from fda_sbom.jobs import InputKind, JobStore, pipeline
from fda_sbom.jobs.errors import JobError
class Vuln:
    def lookup(self, i, v): return []
class Kev:
    def is_known_exploited(self, i): return False
class Support:
    def lookup(self, n, v): return None
mode = sys.argv[2]
if mode == "hostile":  # just under 20 MiB of countless empty entries
    body = ('{"bomFormat":"CycloneDX","components":[' + ",".join(["{}"] * 6_900_000) + "]}").encode()
else:  # a legitimate SBOM of 90,000 real components
    parts = ['{"type":"library","name":"lib%d","version":"1.%d.0","purl":"pkg:npm/lib%d@1.%d.0","supplier":{"name":"Acme"}}' % (i, i % 50, i, i % 50) for i in range(90_000)]
    body = ('{"bomFormat":"CycloneDX","specVersion":"1.5","components":[' + ",".join(parts) + "]}").encode()
    del parts
store = JobStore(Path(tempfile.mkdtemp()) / "data")
import atexit, shutil
atexit.register(shutil.rmtree, str(store._root.parent), True)  # the probe leaves nothing behind
job = store.create_job("a", "Pump", "1")
store.add_upload(job, "a", "big.cdx.json", body, InputKind.existing_sbom)
size = len(body)
del body
deps = Dependencies = pipeline.Dependencies(Vuln(), Kev(), Support(), None, None, date(2026, 11, 23),
                                            lambda: datetime(2026, 11, 23, tzinfo=timezone.utc))
base = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
start = time.monotonic()
result = pipeline.run_pipeline(store, job, "a", deps)
out = result.outcomes[0]
print(json.dumps({"bytes": size, "components": len(result.document.components), "reason": out.reason,
                  "seconds": time.monotonic() - start,
                  "delta_mb": (resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - base) / 1024}))
"""


def _sbom_probe(mode):
    import subprocess as sp
    import sys
    out = sp.run([sys.executable, "-c", _SBOM_PROBE, str(Path(__file__).parents[2] / "src"), mode],
                 capture_output=True, text=True, check=True, timeout=900).stdout
    return json.loads(out.strip().splitlines()[-1])


@pytest.mark.slow
def test_a_20_mib_cyclonedx_of_empty_entries_is_refused_within_600_mb():
    result = _sbom_probe("hostile")
    print(result)
    assert result["reason"] == "over_component_limit" and result["components"] == 0, result
    assert result["bytes"] > 19 * 2**20 and result["delta_mb"] < 600, result


# ================================================================ fix round 4

# ------------------------------------------------- summary/result pairing

def test_a_crash_before_the_new_summary_never_serves_the_old_one(store, job, make_deps, monkeypatch):
    add(store, job, "requirements.txt", REQ, InputKind.manifest)
    run(store, job, make_deps(now=lambda: datetime(2026, 11, 23, 12, tzinfo=timezone.utc)))
    old_size = len(store.read_result(job, "alice", "result.json"))
    real = JobStore.write_result
    writes = []

    def crash_on_the_summary(self, j, o, name, data, **kw):
        writes.append(name)
        if writes == ["summary.json", "result.json", "summary.json"]:
            raise OSError("crash")
        return real(self, j, o, name, data, **kw)
    monkeypatch.setattr(JobStore, "write_result", crash_on_the_summary)
    with pytest.raises(OSError):
        run(store, job, make_deps(now=lambda: datetime(2027, 1, 2, 12, tzinfo=timezone.utc)))
    monkeypatch.undo()
    assert len(store.read_result(job, "alice", "result.json")) == old_size  # same size: the old check was blind
    with pytest.raises(ResultUnreadable, match="^stored result summary is unavailable$"):
        pipeline.load_result_summary(store, job, "alice")


def test_a_normal_run_pairs_the_summary_with_its_result(store, job, deps):
    add(store, job, "requirements.txt", REQ, InputKind.manifest)
    run(store, job, deps)
    summary = pipeline.load_result_summary(store, job, "alice", verify=True)
    import hashlib
    assert summary.result_sha256 == hashlib.sha256(store.read_result(job, "alice", "result.json")).hexdigest()
    assert re.fullmatch(r"[0-9a-f]{32}", summary.run_id)
    run(store, job, deps)
    assert pipeline.load_result_summary(store, job, "alice").run_id != summary.run_id  # a fresh id per run


def test_verify_detects_a_tampered_result_of_the_same_size(store, job, deps):
    add(store, job, "requirements.txt", REQ, InputKind.manifest)
    run(store, job, deps)
    path = store._job_dir(job) / "results" / "result.json"
    data = path.read_bytes()
    path.write_bytes(data.replace(b"requests", b"requesTs", 1))
    assert pipeline.load_result_summary(store, job, "alice") is not None  # the cheap check cannot see it
    with pytest.raises(ResultUnreadable, match="^stored result summary is unavailable$"):
        pipeline.load_result_summary(store, job, "alice", verify=True)


def test_an_invalid_summary_marker_is_refused(store, job, deps):
    add(store, job, "requirements.txt", REQ, InputKind.manifest)
    run(store, job, deps)
    store.write_result(job, "alice", "summary.json", b"{}")
    with pytest.raises(ResultUnreadable):
        pipeline.load_result_summary(store, job, "alice")


def test_a_superseded_run_writes_neither_result_nor_summary(store, job, make_deps, clock):
    add(store, job, "image.tar", b"data", InputKind.container)
    run(store, job, make_deps())
    before = (store.read_result(job, "alice", "result.json"), store.read_result(job, "alice", "summary.json"))

    class TakeoverRunner(FakeRunner):
        def run(self, args, timeout):
            clock.t += timedelta(seconds=1800)
            store.begin_run(job, "alice")
            return super().run(args, timeout)
    # run 2 is superseded while scanning; the summary must stay the valid one of run 1
    with pytest.raises(JobBusy):
        run(store, job, make_deps(runner=TakeoverRunner(), now=lambda: datetime(2030, 1, 1, tzinfo=timezone.utc)))
    after = (store.read_result(job, "alice", "result.json"), store.read_result(job, "alice", "summary.json"))
    assert after == before


# ----------------------------------------------------- 50,000 components

def test_the_component_cap_is_50000():
    assert pipeline.MAX_COMPONENTS == 50_000


def test_an_over_cap_result_fails_early_without_building_it(store, job, deps, monkeypatch):
    add(store, job, "requirements.txt", REQ, InputKind.manifest)
    run(store, job, deps)
    before = store.read_result(job, "alice", "result.json")
    arch = add(store, job, "src.zip", zip_bytes({"requirements.txt": REQ}), InputKind.source_archive)
    monkeypatch.setattr(store_module, "MAX_RESULT_BYTES", 1000)  # 4 components cannot fit in 1 KB
    built = []
    monkeypatch.setattr(pipeline.enrich_module, "enrich", lambda *a: built.append(1))
    with pytest.raises(ResultTooLarge, match="^result too large$"):
        run(store, job, deps)
    assert built == []  # failed before enrichment, on the estimate from the counts
    monkeypatch.undo()
    assert store.read_result(job, "alice", "result.json") == before
    assert _stored(store, job, arch).is_file() and not store.list_uploads(job, "alice")[1].purged
    store.begin_run(job, "alice")  # the lock was released


def test_the_streamed_dump_stops_as_soon_as_it_passes_the_cap(store, job, deps, monkeypatch):
    add(store, job, "requirements.txt", REQ, InputKind.manifest)
    monkeypatch.setattr(pipeline, "_component_bytes", lambda components: 0)  # defeat the estimate
    monkeypatch.setattr(pipeline, "EST_GAP_BYTES", 0)  # ... so that only the dump itself can object
    monkeypatch.setattr(store_module, "MAX_RESULT_BYTES", 800)
    with pytest.raises(ResultTooLarge, match="^result too large$"):
        run(store, job, deps)
    assert store.read_result(job, "alice", "result.json") is None
    assert store.read_result(job, "alice", "summary.json") is None  # nothing was invalidated or written


def test_many_vulnerabilities_make_the_estimate_fail_the_run_early(store, job, make_deps, monkeypatch):
    class Noisy:
        def lookup(self, identifier, version):
            return [VulnRecord(id=f"CVE-2024-{i:05d}", source="osv", aliases=[]) for i in range(500)]
    monkeypatch.setattr(store_module, "MAX_RESULT_BYTES", 2_500_000)  # the components alone fit
    calls = []
    real_enrich = pipeline.enrich_module.enrich
    monkeypatch.setattr(pipeline.enrich_module, "enrich", lambda *a: (calls.append(1), real_enrich(*a))[1])
    for i in range(3):
        add(store, job, f"s{i}.json", json.dumps({"bomFormat": "CycloneDX", "components": [
            {"name": f"c{i}-{n}", "version": "1", "purl": f"pkg:npm/c{i}-{n}@1"} for n in range(300)]}).encode(),
            InputKind.existing_sbom)
    with pytest.raises(ResultTooLarge):
        run(store, job, make_deps(vuln=Noisy()))
    assert len(calls) == 1  # one chunk of 200 components was enriched, then the vulnerability estimate objected


def test_a_component_with_600_vulnerabilities_keeps_500_flags_it_and_has_a_gap(store, job, make_deps):
    class Noisy:
        def lookup(self, identifier, version):
            return [VulnRecord(id=f"CVE-2024-{i:05d}", source="osv", aliases=[]) for i in range(600)]
    add(store, job, "s.json", pypi_sbom(), InputKind.existing_sbom)
    result = run(store, job, make_deps(vuln=Noisy()))
    comp = next(c for c in result.document.components if c.name == "openssl")
    assert len(comp.vulnerabilities) == 500 and "vulns_truncated" in comp.unknown_fields
    assert any(g.kind == "vulns_truncated" and g.component_id == comp.id for g in result.gaps)


_FIFTY_K_PROBE = r"""
import json, resource, sys, time, tempfile
from datetime import date, datetime, timezone
from pathlib import Path
sys.path[:0] = [sys.argv[1]]
from fda_sbom.jobs import InputKind, JobStore, pipeline, store as store_module
class Vuln:
    def lookup(self, i, v): return []
class Kev:
    def is_known_exploited(self, i): return False
class Support:
    def lookup(self, n, v): return None
mode = sys.argv[2]
if mode == "minimal":
    parts = ['{"name":"m%d"}' % i for i in range(50_000)]
else:  # purl, version, license, hash
    parts = ['{"type":"library","name":"lib%d","version":"1.%d.0","purl":"pkg:npm/lib%d@1.%d.0","licenses":[{"license":{"id":"MIT"}}],"hashes":[{"alg":"SHA-256","content":"%064x"}]}' % (i, i % 50, i, i % 50, i) for i in range(50_000)]
body = ('{"bomFormat":"CycloneDX","specVersion":"1.5","components":[' + ",".join(parts) + "]}").encode()
del parts
store = JobStore(Path(tempfile.mkdtemp()) / "data")
import atexit, shutil
atexit.register(shutil.rmtree, str(store._root.parent), True)  # the probe leaves nothing behind
job = store.create_job("a", "Pump", "1")
store.add_upload(job, "a", "big.cdx.json", body, InputKind.existing_sbom)
size = len(body)
del body
deps = pipeline.Dependencies(Vuln(), Kev(), Support(), None, None, date(2026, 11, 23),
                             lambda: datetime(2026, 11, 23, tzinfo=timezone.utc))
base = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
start = time.monotonic()
result = pipeline.run_pipeline(store, job, "a", deps)
stored = store.result_size(job, "a", "result.json")
print(json.dumps({"bytes": size, "components": len(result.document.components), "stored_mb": stored / 2**20,
                  "seconds": time.monotonic() - start,
                  "delta_mb": (resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - base) / 1024}))
"""


def _fifty_k(mode):
    import subprocess as sp
    import sys
    out = sp.run([sys.executable, "-c", _FIFTY_K_PROBE, str(Path(__file__).parents[2] / "src"), mode],
                 capture_output=True, text=True, check=True, timeout=900).stdout
    return json.loads(out.strip().splitlines()[-1])


@pytest.mark.slow
@pytest.mark.parametrize("mode", ["minimal", "realistic"])
def test_fifty_thousand_components_run_whole_pipeline_within_bounds(mode):
    result = _fifty_k(mode)
    print(mode, result)
    assert result["components"] == 50_000 and result["stored_mb"] < 160, result
    # measured +661..674 MB for the minimal case; the margin to 800 absorbs allocator noise
    assert result["delta_mb"] < 800, result


# ------------------------------------------------------------- the minors

def test_a_document_extraction_over_the_remaining_budget_fails_that_upload_only(store, job, make_deps, monkeypatch):
    reply = json.dumps([{"name": "openssl", "version": "3.0.13", "producer": "OpenSSL Project"},
                        {"name": "zlib", "version": "1.3.1", "producer": "zlib"}])
    doc = "openssl 3.0.13 OpenSSL Project\nzlib 1.3.1 zlib\n"
    up = add(store, job, "notes.txt", doc.encode(), InputKind.document)
    add(store, job, "requirements.txt", b"six==1.16.0\n", InputKind.manifest)
    monkeypatch.setattr(pipeline, "MAX_COMPONENTS", 2)  # room for two: the document brings two, the manifest one
    result = run(store, job, make_deps(llm=FakeLlm(reply)))
    assert outcome(result, up).status == "parsed"
    monkeypatch.setattr(pipeline, "MAX_COMPONENTS", 1)
    result = run(store, job, make_deps(llm=FakeLlm(reply)))
    assert outcome(result, up).reason == "over_component_limit"
    assert names(result) == ["six"]


def test_load_result_boundary_at_exactly_the_guard_size(store, job, deps, monkeypatch):
    add(store, job, "requirements.txt", REQ, InputKind.manifest)
    run(store, job, deps)
    size = store.result_size(job, "alice", "result.json")
    monkeypatch.setattr(pipeline, "MAX_LOAD_BYTES", size)
    assert load_result(store, job, "alice") is not None
    monkeypatch.setattr(pipeline, "MAX_LOAD_BYTES", size - 1)
    with pytest.raises(ResultTooLarge, match="^result too large to load$"):
        load_result(store, job, "alice")


def test_load_result_rechecks_the_size_after_the_read(store, job, deps, monkeypatch):
    add(store, job, "requirements.txt", REQ, InputKind.manifest)
    run(store, job, deps)
    size = store.result_size(job, "alice", "result.json")
    monkeypatch.setattr(pipeline, "MAX_LOAD_BYTES", size - 1)
    monkeypatch.setattr(JobStore, "result_size", lambda self, *a: 1)  # the file "grew" after the first check
    with pytest.raises(ResultTooLarge, match="^result too large to load$"):
        load_result(store, job, "alice")


def test_open_result_streams_the_stored_bytes(store, job, deps):
    assert pipeline.open_result(store, job, "alice") is None
    add(store, job, "requirements.txt", REQ, InputKind.manifest)
    run(store, job, deps)
    expected = store.read_result(job, "alice", "result.json")
    with pipeline.open_result(store, job, "alice") as handle:
        assert handle.size == len(expected) and handle.fileobj.read() == expected


def test_open_result_refuses_a_symlinked_name(store, job, tmp_path):
    secret = tmp_path / "secret"
    secret.write_bytes(b"top secret")
    store.write_result(job, "alice", "a", b"x")
    (store._job_dir(job) / "results" / "link").symlink_to(secret)
    with pytest.raises(ResultUnreadable):
        pipeline.open_result(store, job, "alice", "link")
    with pytest.raises(JobNotFound):
        pipeline.open_result(store, job, "mallory", "a")


# ---------------------------------------------------- what trips the breaker

def test_sixty_consecutive_rejections_do_not_open_the_breaker(store, job, make_deps):
    _manifest_with(store, job, 200)
    vuln = CountingVuln(fail_calls=range(1, 61), error=LookupFailed)  # 60 deterministic 4xx-style failures
    result = run(store, job, make_deps(vuln=vuln))
    states = [c.lookup_status["vuln"] for c in result.document.components]
    assert vuln.calls == 200 and states.count("failed") == 60 and states.count("ok") == 140
    assert not [w for w in result.warnings if "failed repeatedly" in w]


def test_fifty_consecutive_outages_open_the_breaker(store, job, make_deps):
    _manifest_with(store, job, 200)
    vuln = CountingVuln(always=True, error=ServiceUnavailable)
    result = run(store, job, make_deps(vuln=vuln))
    assert vuln.calls == 50 and any("vulnerability lookup service failed repeatedly" in w for w in result.warnings)


def test_an_unexpected_client_exception_counts_as_an_outage(store, job, make_deps):
    _manifest_with(store, job, 200)
    vuln = CountingVuln(always=True, error=OSError)
    run(store, job, make_deps(vuln=vuln))
    assert vuln.calls == 50


# ================================================================ fix round 5

def _fat_sbom(n_components, hashes=40):
    comp = lambda i: {"name": f"fat{i}", "version": "1", "purl": f"pkg:npm/fat{i}@1",
                      "hashes": [{"alg": "SHA-256", "content": f"{i:032x}{h:032x}"} for h in range(hashes)],
                      "licenses": [{"license": {"id": f"MIT-{h}"}} for h in range(10)]}
    return json.dumps({"bomFormat": "CycloneDX", "components": [comp(i) for i in range(n_components)]}).encode()


def test_the_estimate_uses_the_real_serialized_size_and_stops_before_the_next_upload(store, job, deps, monkeypatch):
    add(store, job, "requirements.txt", REQ, InputKind.manifest)
    run(store, job, deps)
    before = (store.read_result(job, "alice", "result.json"), store.read_result(job, "alice", "summary.json"))
    fat = add(store, job, "fat.json", _fat_sbom(20), InputKind.existing_sbom)  # about 130 KB serialized
    late = add(store, job, "src.zip", zip_bytes({"requirements.txt": REQ}), InputKind.source_archive)
    monkeypatch.setattr(store_module, "MAX_RESULT_BYTES", 100_000)
    parsed = []
    real = pipeline._parse_upload
    monkeypatch.setattr(pipeline, "_parse_upload", lambda run_, upload: (parsed.append(upload.id), real(run_, upload))[1])
    with pytest.raises(ResultTooLarge, match="^result too large$"):
        run(store, job, deps)
    assert parsed == [1, fat.id]  # the archive after the fat upload was never parsed
    assert (store.read_result(job, "alice", "result.json"), store.read_result(job, "alice", "summary.json")) == before
    assert _stored(store, job, late).is_file() and not store.list_uploads(job, "alice")[2].purged
    assert work_entries(store, job) == []
    store.begin_run(job, "alice")  # the lock was released


def test_the_old_flat_per_component_figure_would_have_missed_fat_components(store, job, deps, monkeypatch):
    add(store, job, "fat.json", _fat_sbom(20), InputKind.existing_sbom)
    monkeypatch.setattr(store_module, "MAX_RESULT_BYTES", 20 * 1800 + 20 * 5 * 300 + 1)  # what 1,800 B each said
    with pytest.raises(ResultTooLarge):
        run(store, job, deps)


def test_estimate_constants():
    assert pipeline.EST_VULN_BYTES == 150 and pipeline.EST_GAP_BYTES == 300


def test_open_verified_result_streams_the_bytes_that_were_verified(store, job, deps):
    add(store, job, "requirements.txt", REQ, InputKind.manifest)
    run(store, job, deps)
    expected = store.read_result(job, "alice", "result.json")
    handle = pipeline.open_verified_result(store, job, "alice")
    # a newer file replaces result.json after the verification: the open handle still reads the old inode
    path = store._job_dir(job) / "results" / "result.json"
    path.rename(path.with_name("moved"))
    path.write_bytes(b"newer and different")
    with handle:
        assert handle.fileobj.read() == expected and handle.size == len(expected)


def test_open_verified_result_refuses_a_tampered_file_and_closes_the_handle(store, job, deps):
    add(store, job, "requirements.txt", REQ, InputKind.manifest)
    run(store, job, deps)
    path = store._job_dir(job) / "results" / "result.json"
    path.write_bytes(path.read_bytes().replace(b"requests", b"requesTs", 1))
    opened = []
    real = JobStore.open_result
    import unittest.mock as mock
    with mock.patch.object(JobStore, "open_result", lambda self, *a: (opened.append(real(self, *a)), opened[-1])[1]):
        with pytest.raises(ResultUnreadable, match="^stored result summary is unavailable$"):
            pipeline.open_verified_result(store, job, "alice")
    assert opened[0][0].closed


def test_open_verified_result_without_a_result_or_summary_is_refused(store, job):
    with pytest.raises(ResultUnreadable):
        pipeline.open_verified_result(store, job, "alice")
