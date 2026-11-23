import dataclasses
import json
import os
import stat
from collections.abc import Callable
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path
from typing import Literal

from pydantic import ValidationError

from fda_sbom import gaps as gaps_module
from fda_sbom import normalize
from fda_sbom.enrich import enrich as enrich_module
from fda_sbom.enrich.clients import KevClient, SupportClient, VulnClient
from fda_sbom.gaps import Completeness, Gap
from fda_sbom.inputs import ai_extract, cyclonedx_in, manifests, questionnaire, syft_adapter
from fda_sbom.inputs.errors import LlmUnavailable, MissingApiKey, ScannerUnavailable, UnsupportedFormat
from fda_sbom.inputs.llm_clients import LlmClient
from fda_sbom.inputs.questionnaire import Answer
from fda_sbom.inputs.sanitize import safe_text
from fda_sbom.jobs import archive, isolation, review
from fda_sbom.jobs.errors import JobError, UnsafeArchive
from fda_sbom.jobs.store import InputKind, JobRecord, JobStore, UploadRecord
from fda_sbom.model import Component, Reason, SbomDocument
from fda_sbom.normalize import Conflict

# Customer-confidential input, untrusted files. Everything that reaches an outcome, a gap, a
# warning or an exception here is constant text or the already-scrubbed display name: never a
# raw file name, an id, or the text of an exception from a parser.

RESULT_BLOB = "result.json"
ANSWERS_BLOB = "answers.json"
RESULT_VERSION = 1
MAX_ANSWERS = 100
MAX_UNKNOWN_ID_WARNINGS = 20
MAX_WALK_ENTRIES = 100_000
MAX_WALK_DEPTH = 40
MANIFEST_NAMES = frozenset({"requirements.txt", "package-lock.json", "Cargo.lock"})

BAD_ANSWERS = "invalid answers"
UNREADABLE_RESULT = "stored result is unreadable"

OK = "ok"
# reason -> the constant gap message for a failed upload
_FAILURES = {
    "unsafe_archive": "The archive was refused as unsafe and was not scanned.",
    "unsupported_format": "The file is not in a supported format and was not read.",
    "timeout": "Reading the document exceeded its time budget and was stopped.",
    "scanner_unavailable": "The scanner could not process this input.",
    "llm_not_configured": "No LLM is configured, so this document was not read.",
    "llm_unavailable": "The LLM request failed, so this document was not read.",
    "unreadable": "The document could not be read.",
    "not_a_regular_file": "The stored file is not the file that was uploaded and was not read.",
    "source_purged": "The source archive was removed and its earlier result is not available.",
    "internal_error": "An unexpected error occurred while processing this input.",
}


@dataclass(frozen=True)
class Dependencies:
    vuln: VulnClient
    kev: KevClient
    support: SupportClient
    llm: LlmClient | None
    runner: syft_adapter.CommandRunner
    today: date
    now: Callable[[], datetime]  # the only clock: sets SbomDocument.created
    author: str = ""
    read_timeout_s: float = 60.0
    read_memory_mb: int = 1024
    scan_timeout_s: int = 300
    max_manifests_per_archive: int = 200


@dataclass(frozen=True)
class UploadOutcome:
    upload_id: int
    display_name: str
    kind: InputKind
    status: Literal["parsed", "failed"]
    component_count: int
    reason: str


@dataclass(frozen=True)
class PipelineResult:
    document: SbomDocument
    gaps: tuple[Gap, ...]
    conflicts: tuple[Conflict, ...]
    completeness: Completeness
    warnings: tuple[str, ...]
    local_patch_notes: tuple[str, ...]
    outcomes: tuple[UploadOutcome, ...]


class _Failed(Exception):
    """An upload could not be processed. Carries only a constant reason code."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass
class _Parsed:
    components: list[Component]
    warnings: list[str]


# ---------------------------------------------------------------- answers

def save_answers(store: JobStore, job_id: str, owner_id: str, answers: dict[str, Answer]) -> None:
    if (not isinstance(answers, dict) or len(answers) > MAX_ANSWERS
            or not all(isinstance(k, str) and isinstance(v, Answer) for k, v in answers.items())):
        raise ValueError(BAD_ANSWERS)
    payload = {"version": 1, "answers": {k: v.model_dump() for k, v in answers.items()}}
    store.write_result(job_id, owner_id, ANSWERS_BLOB, json.dumps(payload, sort_keys=True).encode())


def _read_answers(store: JobStore, job_id: str, owner_id: str) -> tuple[dict[str, Answer] | None, bool]:
    """(answers, valid): (None, True) when none were ever saved, (None, False) when the saved
    file is unusable."""
    raw = store.read_result(job_id, owner_id, ANSWERS_BLOB)
    if raw is None:
        return None, True
    try:
        data = json.loads(raw)
        if data["version"] != 1 or not isinstance(data["answers"], dict):
            raise ValueError
        return {k: Answer.model_validate(v) for k, v in data["answers"].items()}, True
    except (ValueError, KeyError, TypeError, ValidationError, RecursionError):
        return None, False


def load_answers(store: JobStore, job_id: str, owner_id: str) -> dict[str, Answer] | None:
    """The saved answers, or None when there are none or the saved file is unusable."""
    return _read_answers(store, job_id, owner_id)[0]


# ----------------------------------------------------------------- parsing

def _read_task(path: str) -> tuple:
    """Runs in the isolated child: plain data only comes back."""
    try:
        text, warnings = ai_extract.read_document(Path(path))
    except UnsupportedFormat:
        return ("unsupported",)
    return ("ok", text, list(warnings))


def _find_manifests(root: Path, limit: int) -> tuple[list[Path], bool]:
    """Files named exactly requirements.txt, package-lock.json or Cargo.lock under root, in
    sorted order. Never follows symlinks; bounded by file count, entries and depth.
    True when a bound cut the search short."""
    found: list[Path] = []
    truncated = False
    seen = 0

    def unreadable(_error: OSError) -> None:
        nonlocal truncated
        truncated = True

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=unreadable):
        dirnames.sort()
        filenames.sort()
        seen += len(dirnames) + len(filenames)
        if seen > MAX_WALK_ENTRIES:
            return found, True
        if len(Path(dirpath).relative_to(root).parts) >= MAX_WALK_DEPTH and dirnames:
            dirnames[:] = []
            truncated = True
        for filename in filenames:
            if filename not in MANIFEST_NAMES:
                continue
            path = Path(dirpath) / filename
            try:
                regular = stat.S_ISREG(os.lstat(path).st_mode)
            except OSError:
                regular = False
            if not regular:
                continue
            if len(found) >= limit:
                return found, True
            found.append(path)
    return found, truncated


def _parse_archive(store: JobStore, job_id: str, owner_id: str, upload: UploadRecord, path: Path,
                   deps: Dependencies) -> _Parsed:
    dest = store.work_dir(job_id, owner_id) / f"{upload.id:04d}"
    try:
        archive.extract_archive(path, dest)
    except UnsafeArchive:
        raise _Failed("unsafe_archive") from None
    name = upload.display_name
    try:
        warnings: list[str] = []
        scanned: list[Component] = []
        scanner_ok = True
        try:
            scanned = syft_adapter.scan_with_syft(dest, "source", deps.runner, deps.scan_timeout_s)
        except ScannerUnavailable:
            scanner_ok = False
        files, truncated = _find_manifests(dest, deps.max_manifests_per_archive)
        from_manifests: list[Component] = []
        parsed_files = failed_files = 0
        for file in files:
            try:
                from_manifests += manifests.parse_manifest(file)
                parsed_files += 1
            except Exception:
                failed_files += 1
        if not scanner_ok:
            if parsed_files == 0:
                raise _Failed("scanner_unavailable")
            warnings.append(f"{name}: scanner unavailable; only the manifest files in the archive were read")
        if failed_files:
            warnings.append(f"{name}: {failed_files} manifest file(s) in the source archive could not be parsed")
        if truncated:
            warnings.append(f"{name}: the manifest search in the source archive was truncated at its safety limits")
        return _Parsed(scanned + from_manifests, warnings)
    finally:
        store.clear_work(job_id, owner_id)  # extracted customer source never outlives the scan


def _parse_manifest(store: JobStore, job: JobRecord, upload: UploadRecord, path: Path) -> _Parsed:
    """parse_manifest dispatches on the file name, but stored files are named "<id>-<name>":
    the parser gets a symlink under the manifest's own name inside the work area."""
    name = upload.stored_name.partition("-")[2]
    if name not in MANIFEST_NAMES:
        raise _Failed("unsupported_format")
    link_dir = store.work_dir(job.id, job.owner_id) / f"{upload.id:04d}"
    try:
        os.mkdir(link_dir, 0o700)
        os.symlink(path, link_dir / name)
        return _Parsed(manifests.parse_manifest(link_dir / name), [])
    finally:
        store.clear_work(job.id, job.owner_id)


def _parse_document(upload: UploadRecord, path: Path, deps: Dependencies) -> _Parsed:
    if deps.llm is None:
        raise _Failed("llm_not_configured")
    try:
        reply = isolation.run_isolated(_read_task, (str(path),), timeout_s=deps.read_timeout_s,
                                       memory_mb=deps.read_memory_mb)
    except isolation.IsolationTimeout:
        raise _Failed("timeout") from None
    except isolation.IsolationFailed:
        raise _Failed("unreadable") from None
    if not isinstance(reply, tuple) or not reply or reply[0] not in ("ok", "unsupported"):
        raise _Failed("unreadable")
    if reply[0] == "unsupported":
        raise _Failed("unsupported_format")
    _, text, read_warnings = reply
    try:
        components, warnings = ai_extract.extract_components_with_warnings(text, upload.display_name, deps.llm)
    except (LlmUnavailable, MissingApiKey):
        raise _Failed("llm_unavailable") from None
    return _Parsed(components, list(read_warnings) + list(warnings))


def _parse_upload(store: JobStore, job: JobRecord, upload: UploadRecord, deps: Dependencies) -> _Parsed:
    kind = upload.kind
    if kind == InputKind.questionnaire:
        raise _Failed("unsupported_format")
    try:
        path = store.upload_path(job.id, job.owner_id, upload.id)
        info = os.lstat(path)
    except (JobError, OSError):
        raise _Failed("not_a_regular_file") from None
    if not stat.S_ISREG(info.st_mode) or info.st_size != upload.size:
        raise _Failed("not_a_regular_file")
    try:
        if kind == InputKind.manifest:
            return _parse_manifest(store, job, upload, path)
        if kind == InputKind.existing_sbom:
            return _Parsed(cyclonedx_in.parse_sbom(path), [])
        if kind in (InputKind.container, InputKind.binary):
            return _Parsed(syft_adapter.scan_with_syft(path, kind.value, deps.runner, deps.scan_timeout_s), [])
        if kind == InputKind.source_archive:
            return _parse_archive(store, job.id, job.owner_id, upload, path, deps)
        return _parse_document(upload, path, deps)
    except UnsupportedFormat:
        raise _Failed("unsupported_format") from None
    except ScannerUnavailable:
        raise _Failed("scanner_unavailable") from None


def _parsed_blob(upload: UploadRecord) -> str:
    return f"parsed-{upload.id:04d}.json"


def _cache_archive_result(store: JobStore, job: JobRecord, upload: UploadRecord, reason: str,
                          parsed: _Parsed | None) -> None:
    """What an archive produced, kept after the archive itself is purged, so a later run
    reproduces it instead of silently losing it."""
    payload = {"reason": reason,
               "components": [c.model_dump(mode="json") for c in parsed.components] if parsed else [],
               "warnings": parsed.warnings if parsed else []}
    store.write_result(job.id, job.owner_id, _parsed_blob(upload), json.dumps(payload, sort_keys=True).encode())


def _cached_archive_result(store: JobStore, job: JobRecord, upload: UploadRecord) -> tuple[str, _Parsed]:
    raw = store.read_result(job.id, job.owner_id, _parsed_blob(upload))
    if raw is None:
        raise _Failed("source_purged")
    try:
        data = json.loads(raw)
        return data["reason"], _Parsed([Component.model_validate(c) for c in data["components"]],
                                       [str(w) for w in data["warnings"]])
    except (ValueError, KeyError, TypeError, ValidationError, RecursionError):
        raise _Failed("source_purged") from None


def _process(store: JobStore, job: JobRecord, upload: UploadRecord,
             deps: Dependencies) -> tuple[UploadOutcome, _Parsed]:
    def outcome(status, count, reason):
        return UploadOutcome(upload.id, upload.display_name, upload.kind, status, count, reason)

    parsed: _Parsed | None = None
    reason = OK
    try:
        if upload.purged:
            reason, parsed = _cached_archive_result(store, job, upload)
            if reason != OK:
                raise _Failed(reason)
        else:
            parsed = _parse_upload(store, job, upload, deps)
    except _Failed as e:
        reason, parsed = e.reason, None
    except Exception:  # one bad upload never aborts the job; the exception text is never kept
        reason, parsed = "internal_error", None
    if upload.kind == InputKind.source_archive and not upload.purged and reason != "not_a_regular_file":
        _cache_archive_result(store, job, upload, reason, parsed)
    if parsed is None:
        return outcome("failed", 0, reason), _Parsed([], [])
    return outcome("parsed", len(parsed.components), OK), parsed


# --------------------------------------------------------------------- run

def _unknown_id_warnings(unknown: list[str]) -> list[str]:
    out = [f"questionnaire answer for unknown question {safe_text(qid, 40)!r} was ignored"
           for qid in unknown[:MAX_UNKNOWN_ID_WARNINGS]]
    if len(unknown) > MAX_UNKNOWN_ID_WARNINGS:
        out.append(f"{len(unknown) - MAX_UNKNOWN_ID_WARNINGS} more questionnaire answers for unknown "
                   "questions were ignored")
    return out


def _upload_gap(outcome: UploadOutcome) -> Gap:
    return Gap(component_id=None, field=f"upload:{outcome.upload_id}", kind="unsupported_input",
               reason=Reason.unknown, message=_FAILURES[outcome.reason])


def _run(store: JobStore, job: JobRecord, deps: Dependencies) -> PipelineResult:
    components: list[Component] = []
    warnings: list[str] = []
    outcomes: list[UploadOutcome] = []
    kinds: set[str] = set()
    for upload in store.list_uploads(job.id, job.owner_id):
        outcome, parsed = _process(store, job, upload, deps)
        outcomes.append(outcome)
        components += parsed.components
        warnings += parsed.warnings
        if outcome.status == "parsed":
            kinds.add(upload.kind.value)

    answers, valid = _read_answers(store, job.id, job.owner_id)
    if not valid:
        warnings.append("the saved questionnaire answers could not be read and were ignored")
    unanswered_ids: list[str] = []
    patch_notes: list[str] = []
    if answers is not None:
        kinds.add(InputKind.questionnaire.value)
        components += questionnaire.answers_to_components(answers)
        unanswered_ids = questionnaire.unanswered(answers)
        patch_notes = questionnaire.local_patch_notes(answers)
        warnings += _unknown_id_warnings(questionnaire.unknown_question_ids(answers))

    merged, conflicts = normalize.merge(components)
    enriched = enrich_module.enrich(merged, deps.vuln, deps.kev, deps.support, deps.today)
    overlay = review.load_overlay(store, job.id, job.owner_id)
    final = review.apply_overlay(enriched, overlay)

    document = SbomDocument(device_name=job.device_name, build_version=job.build_version, components=final,
                            author=deps.author, generation_context=",".join(sorted(kinds)),
                            created=deps.now())
    gaps = gaps_module.analyze(document, conflicts, unanswered_ids, deps.today)
    gaps += [_upload_gap(o) for o in sorted(outcomes, key=lambda o: o.upload_id) if o.status == "failed"]
    return PipelineResult(document, tuple(gaps), tuple(conflicts), gaps_module.summarize(document, gaps),
                          tuple(warnings), tuple(patch_notes), tuple(outcomes))


def run_pipeline(store: JobStore, job_id: str, owner_id: str, deps: Dependencies) -> PipelineResult:
    """Parse every upload, merge, enrich, analyze gaps and persist result.json. A failed run
    leaves the previous result.json in place, removes all extracted source and releases the
    run lock. JobNotFound for an unknown or foreign job, JobLocked once finalized, JobBusy
    while another run holds the lock."""
    job = store.get_job(job_id, owner_id)
    store.begin_run(job_id, owner_id)
    try:
        store.clear_work(job_id, owner_id)  # leftovers of a crashed run
        result = _run(store, job, deps)
        store.write_result(job_id, owner_id, RESULT_BLOB, _dump(result))
        if not job.keep_source:
            store.purge_source_archives(job_id, owner_id)
        return result
    finally:
        try:
            store.clear_work(job_id, owner_id)
        finally:
            store.end_run(job_id, owner_id)


# ------------------------------------------------------------ persistence

def _dump(result: PipelineResult) -> bytes:
    data = {
        "version": RESULT_VERSION,
        "document": result.document.model_dump(mode="json"),
        "gaps": [g.model_dump(mode="json") for g in result.gaps],
        "conflicts": [dataclasses.asdict(c) for c in result.conflicts],
        "completeness": result.completeness.model_dump(mode="json"),
        "warnings": list(result.warnings),
        "local_patch_notes": list(result.local_patch_notes),
        "outcomes": [{**dataclasses.asdict(o), "kind": o.kind.value} for o in result.outcomes],
    }
    return json.dumps(data, sort_keys=True, ensure_ascii=False).encode("utf-8")


def load_result(store: JobStore, job_id: str, owner_id: str) -> PipelineResult | None:
    """The result of the last successful run, or None if there has been none."""
    raw = store.read_result(job_id, owner_id, RESULT_BLOB)
    if raw is None:
        return None
    try:
        data = json.loads(raw)
        if data["version"] != RESULT_VERSION:
            raise ValueError
        return PipelineResult(
            SbomDocument.model_validate(data["document"]),
            tuple(Gap.model_validate(g) for g in data["gaps"]),
            tuple(Conflict(c["component_id"], dict(c["versions"])) for c in data["conflicts"]),
            Completeness.model_validate(data["completeness"]),
            tuple(str(w) for w in data["warnings"]),
            tuple(str(n) for n in data["local_patch_notes"]),
            tuple(UploadOutcome(o["upload_id"], o["display_name"], InputKind(o["kind"]), o["status"],
                                o["component_count"], o["reason"]) for o in data["outcomes"]))
    except (ValueError, KeyError, TypeError, ValidationError, RecursionError):
        raise JobError(UNREADABLE_RESULT) from None
