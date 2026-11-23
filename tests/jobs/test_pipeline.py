import io
import json
import os
import subprocess
import threading
import zipfile
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pytest

from fda_sbom.enrich.clients import LookupFailed, VulnRecord
from fda_sbom.gaps import summarize
from fda_sbom.inputs.errors import LlmUnavailable, MissingApiKey
from fda_sbom.inputs.questionnaire import Answer
from fda_sbom.jobs import InputKind, JobBusy, JobError, JobLocked, JobNotFound, JobStore, pipeline, review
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
    def boom(path):
        raise RuntimeError(CANARY)
    monkeypatch.setattr(pipeline.manifests, "parse_manifest", boom)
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
    monkeypatch.setattr(review, "apply_overlay", boom)
    seen = {}
    original = pipeline.archive.extract_archive

    def spy(src, dest, **kw):
        files = original(src, dest, **kw)
        seen["extracted"] = (Path(dest) / "requirements.txt").exists()
        return files
    monkeypatch.setattr(pipeline.archive, "extract_archive", spy)
    with pytest.raises(RuntimeError):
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

def test_enrichment_failure_marks_lookup_failed_and_gaps(store, job, make_deps):
    add(store, job, "sample.cdx.json", (FIXTURES / "sample.cdx.json").read_bytes(), InputKind.existing_sbom)
    result = run(store, job, make_deps(vuln=FakeVuln(fail=True), support=FakeSupport(fail=True)))
    assert all(c.lookup_status["vuln"] == "failed" for c in result.document.components)
    assert any(g.kind == "lookup_failed" and g.field == "vuln" for g in result.gaps)


def test_vulnerabilities_from_the_client_are_attached(store, job, make_deps):
    add(store, job, "sample.cdx.json", (FIXTURES / "sample.cdx.json").read_bytes(), InputKind.existing_sbom)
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


def test_overlay_hook_is_called_once_with_components_then_overlay_after_enrichment(store, job, deps, monkeypatch):
    add(store, job, "requirements.txt", REQ, InputKind.manifest)
    calls = []
    overlay = review.Overlay()
    monkeypatch.setattr(review, "load_overlay", lambda s, j, o: (calls.append(("load", j, o)), overlay)[1])

    def spy(components, ov):
        calls.append(("apply", [c.lookup_status["vuln"] for c in components], ov))
        return components
    monkeypatch.setattr(review, "apply_overlay", spy)
    run(store, job, deps)
    assert calls == [("load", job, "alice"), ("apply", ["ok", "ok"], overlay)]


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
    monkeypatch.setattr(review, "apply_overlay", lambda c, o: (_ for _ in ()).throw(RuntimeError(CANARY)))
    with pytest.raises(RuntimeError):
        run(store, job, deps)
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
