import dataclasses
import hashlib
import json
import os
import secrets
import stat
from collections.abc import Callable
from typing import BinaryIO
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path
from typing import Literal

from pydantic import ValidationError

from fda_sbom import gaps as gaps_module
from fda_sbom import normalize
from fda_sbom.enrich import enrich as enrich_module
from fda_sbom.enrich.clients import KevClient, LookupFailed, ServiceUnavailable, SupportClient, VulnClient
from fda_sbom.gaps import Completeness, Gap
from fda_sbom.inputs import ai_extract, cyclonedx_in, manifests, questionnaire, syft_adapter
from fda_sbom.inputs.errors import ComponentLimitExceeded, LlmUnavailable, MissingApiKey, ScannerUnavailable, UnsupportedFormat
from fda_sbom.inputs.llm_clients import LlmClient
from fda_sbom.inputs.questionnaire import Answer
from fda_sbom.inputs.sanitize import safe_text
from fda_sbom.jobs import archive, isolation, review
from fda_sbom.jobs import store as store_module
from fda_sbom.jobs.errors import (
    JobBusy,
    JobError,
    JobLocked,
    JobNotFound,
    JobTooLarge,
    PipelineFailed,
    ResultTooLarge,
    ResultUnreadable,
    UnsafeArchive,
)
from fda_sbom.jobs.store import InputKind, JobRecord, JobStore, UploadRecord
from fda_sbom.model import Component, Reason, SbomDocument
from fda_sbom.normalize import Conflict

# Customer-confidential input, untrusted files. Everything that reaches an outcome, a gap, a
# warning or an exception here is constant text or the already-scrubbed display name: never a
# raw file name, an id, or the text of an exception from a parser.

RESULT_BLOB = "result.json"
ANSWERS_BLOB = "answers.json"
RESULT_VERSION = 1
SUMMARY_BLOB = "summary.json"
INVALID_SUMMARY = b"{}"
MAX_LOAD_BYTES = 32 * 1024 * 1024  # load_result refuses a stored result larger than this
MAX_ANSWERS = 100
MAX_UNKNOWN_ID_WARNINGS = 20
# Per job, before merging. A component costs about 1.8 KB of result.json (the component and its
# typical five gaps): 50,000 give about 90 MB, leaving headroom under the 160 MiB result cap for
# vulnerabilities. 100,000 minimal components already exceeded the cap.
MAX_COMPONENTS = 50_000
# Result size estimate while the job runs: the REAL serialized size of every collected component,
# plus what the gaps (about five per component, 300 bytes each) and vulnerabilities (150 bytes
# each) will add. A fixed per-component figure underestimated components with many hashes and
# licenses by up to 7x.
EST_GAPS_PER_COMPONENT = 5
EST_GAP_BYTES = 300
EST_VULN_BYTES = 150
ENRICH_CHUNK = 200  # components per heartbeat while enriching
MAX_PARSE_BYTES = 20 * 1024 * 1024  # a manifest or SBOM larger than this is never read
MAX_WALK_ENTRIES = 100_000
MAX_WALK_DEPTH = 40
MANIFEST_NAMES = frozenset({"requirements.txt", "package-lock.json", "Cargo.lock"})

BAD_ANSWERS = "invalid answers"
UNREADABLE_RESULT = "stored result is unreadable"
NO_SUMMARY = "stored result summary is unavailable"
TOO_LARGE_TO_LOAD = "result too large to load"
TOO_LARGE = "job too large"
CACHE_VERSION = 1  # layout of parsed-NNNN.json; any other value is treated as absent
BREAKER_THRESHOLD = 50  # consecutive failures after which a lookup service is skipped for the run

OK = "ok"
# reason -> the constant gap message for a failed upload
_FAILURES = {
    "unsafe_archive": "The archive was refused as unsafe and was not scanned.",
    "unsupported_format": "The file is not in a supported format and was not read.",
    "over_component_limit": "The input holds more components than this job can still take and was not read.",
    "too_large": "The file is larger than the 20 MiB parse limit and was not read.",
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
    overlay_revision: int = 0  # the review state this result reflects (kept in the summary, not result.json)


class _Failed(Exception):
    """An upload could not be processed. Carries only a constant reason code."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass
class _Run:
    store: JobStore
    job: JobRecord
    deps: Dependencies
    token: str
    collected: int = 0  # components gathered so far in this run
    est_bytes: int = 0  # serialized size of the components gathered so far

    def remaining(self) -> int:
        return max(MAX_COMPONENTS - self.collected, 0)

    def beat(self) -> None:
        """Heartbeat; JobBusy if another run has taken the job over (this one must stop)."""
        self.store.touch_run(self.job.id, self.job.owner_id, self.token)


@dataclass
class _Parsed:
    components: list[Component]
    warnings: list[str]
    retry: bool = False  # part of the input was skipped for lack of budget: keep the archive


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
    try:
        raw = store.read_result(job_id, owner_id, ANSWERS_BLOB)
    except ResultUnreadable:
        return None, False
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


def _read_text(path: Path, expected_size: int | None, encoding: str) -> str:
    """The text of a manifest or SBOM through ONE descriptor: regular file only (never a
    symlink or FIFO), of the recorded size when known, never more than MAX_PARSE_BYTES read,
    so parsing in this process has a bounded input."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        raise _Failed("not_a_regular_file") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or (expected_size is not None and info.st_size != expected_size):
            raise _Failed("not_a_regular_file")
        if info.st_size > MAX_PARSE_BYTES:
            raise _Failed("too_large")
        with os.fdopen(fd, "rb", closefd=False) as f:
            data = f.read(MAX_PARSE_BYTES + 1)
    except OSError:
        raise _Failed("not_a_regular_file") from None
    finally:
        os.close(fd)
    if len(data) > MAX_PARSE_BYTES:
        raise _Failed("too_large")
    try:
        return data.decode(encoding)
    except UnicodeDecodeError:
        raise _Failed("unsupported_format") from None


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


def _parse_archive(run: _Run, upload: UploadRecord, path: Path) -> _Parsed:
    store, deps = run.store, run.deps
    work = store.run_work_dir(run.job.id, run.job.owner_id, run.token)
    dest = work / f"{upload.id:04d}"
    try:
        archive.extract_archive(path, dest)
    except UnsafeArchive:
        store.clear_work(run.job.id, run.job.owner_id, run.token)
        raise _Failed("unsafe_archive") from None
    name = upload.display_name
    try:
        warnings: list[str] = []
        scanned: list[Component] = []
        scanner_ok = True
        run.beat()
        try:
            scanned = syft_adapter.scan_with_syft(dest, "source", deps.runner, deps.scan_timeout_s,
                                                  detail=name, limit=run.remaining(),
                                                  unique=f"u{upload.id}s")
        except ScannerUnavailable:
            scanner_ok = False
        except ComponentLimitExceeded:
            raise _Failed("over_component_limit") from None
        run.beat()
        files, truncated = _find_manifests(dest, deps.max_manifests_per_archive)
        from_manifests: list[Component] = []
        parsed_files = failed_files = too_large = over_limit = 0
        for number, file in enumerate(files):
            try:
                text = _read_text(file, None, "utf-8-sig")
                budget = run.remaining() - len(scanned) - len(from_manifests)
                from_manifests += manifests.parse_manifest_text(text, file.name, unique=f"u{upload.id}f{number}",
                                                                limit=max(budget, 0))
                parsed_files += 1
            except ComponentLimitExceeded:
                over_limit += 1
            except _Failed as e:
                if e.reason == "too_large":
                    too_large += 1
                else:
                    failed_files += 1
            except Exception:
                failed_files += 1
        if not scanner_ok:
            if parsed_files == 0:
                raise _Failed("scanner_unavailable")
            warnings.append(f"{name}: scanner unavailable; only the manifest files in the archive were read")
        if failed_files:
            warnings.append(f"{name}: {failed_files} manifest file(s) in the source archive could not be parsed")
        if too_large:
            warnings.append(f"{name}: {too_large} manifest file(s) in the source archive were larger than "
                            "the 20 MiB limit and were skipped")
        if over_limit:
            warnings.append(f"{name}: {over_limit} manifest file(s) in the source archive would exceed the "
                            "job's component limit and were skipped")
        if truncated:
            warnings.append(f"{name}: the manifest search in the source archive was truncated at its safety limits")
        return _Parsed(scanned + from_manifests, warnings, retry=over_limit > 0)
    finally:
        store.clear_work(run.job.id, run.job.owner_id, run.token)  # extracted source never outlives the scan


def _parse_manifest(run: _Run, upload: UploadRecord, path: Path) -> _Parsed:
    # parse_manifest_text picks the format by name; stored files are "<id>-<name>"
    name = upload.stored_name.partition("-")[2]
    if name not in MANIFEST_NAMES:
        raise _Failed("unsupported_format")
    text = _read_text(path, upload.size, "utf-8-sig")
    return _Parsed(manifests.parse_manifest_text(text, name, detail=upload.display_name,
                                                 unique=f"u{upload.id}",
                                                 limit=run.remaining()), [])


def _parse_sbom(run: _Run, upload: UploadRecord, path: Path) -> _Parsed:
    text = _read_text(path, upload.size, "utf-8")
    doc = cyclonedx_in.load_sbom_json(text, upload.display_name)
    del text  # the raw text is not needed once decoded: peak memory is bounded by what is kept
    return _Parsed(cyclonedx_in.parse_sbom_data(doc, upload.display_name, unique=f"u{upload.id}",
                                                limit=run.remaining()), [])


def _parse_document(run: _Run, upload: UploadRecord, path: Path) -> _Parsed:
    deps = run.deps
    if deps.llm is None:
        raise _Failed("llm_not_configured")
    run.beat()
    try:
        reply = isolation.run_isolated(_read_task, (str(path),), timeout_s=deps.read_timeout_s,
                                       memory_mb=deps.read_memory_mb)
    except isolation.IsolationTimeout:
        raise _Failed("timeout") from None
    except isolation.IsolationFailed:
        raise _Failed("unreadable") from None
    run.beat()
    if not isinstance(reply, tuple) or not reply or reply[0] not in ("ok", "unsupported"):
        raise _Failed("unreadable")
    if reply[0] == "unsupported":
        raise _Failed("unsupported_format")
    if (len(reply) != 3 or not isinstance(reply[1], str) or not isinstance(reply[2], list)
            or not all(isinstance(w, str) for w in reply[2])):
        raise _Failed("unreadable")
    _, text, read_warnings = reply
    try:
        components, warnings = ai_extract.extract_components_with_warnings(text, upload.display_name, deps.llm,
                                                                       unique=f"u{upload.id}")
    except (LlmUnavailable, MissingApiKey):
        raise _Failed("llm_unavailable") from None
    if len(components) > run.remaining():  # the extraction (at most 2,000 items) does not fit the job
        raise _Failed("over_component_limit")
    return _Parsed(components, list(read_warnings) + list(warnings))


def _parse_upload(run: _Run, upload: UploadRecord) -> _Parsed:
    store, job = run.store, run.job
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
            return _parse_manifest(run, upload, path)
        if kind == InputKind.existing_sbom:
            return _parse_sbom(run, upload, path)
        if kind in (InputKind.container, InputKind.binary):
            return _Parsed(syft_adapter.scan_with_syft(path, kind.value, run.deps.runner, run.deps.scan_timeout_s,
                                                       detail=upload.display_name, limit=run.remaining(),
                                                       unique=f"u{upload.id}"), [])
        if kind == InputKind.source_archive:
            return _parse_archive(run, upload, path)
        return _parse_document(run, upload, path)
    except UnsupportedFormat:
        raise _Failed("unsupported_format") from None
    except ScannerUnavailable:
        raise _Failed("scanner_unavailable") from None
    except ComponentLimitExceeded:  # this upload alone does not fit the job's remaining budget
        raise _Failed("over_component_limit") from None


def _parsed_blob(upload: UploadRecord) -> str:
    return f"parsed-{upload.id:04d}.json"


def _cache_archive_result(run: _Run, upload: UploadRecord, reason: str, parsed: _Parsed | None) -> None:
    """What an archive produced, kept after the archive itself is purged, so a later run
    reproduces it instead of silently losing it."""
    payload = {"v": CACHE_VERSION, "reason": reason,
               "components": [c.model_dump(mode="json") for c in parsed.components] if parsed else [],
               "warnings": parsed.warnings if parsed else []}
    run.store.write_result(run.job.id, run.job.owner_id, _parsed_blob(upload),
                           json.dumps(payload, sort_keys=True).encode(), run_token=run.token)


def _cached_archive_result(run: _Run, upload: UploadRecord) -> tuple[str, _Parsed]:
    try:
        raw = run.store.read_result(run.job.id, run.job.owner_id, _parsed_blob(upload))
    except ResultUnreadable:
        raise _Failed("source_purged") from None
    if raw is None:
        raise _Failed("source_purged")
    try:
        data = json.loads(raw)
        if data["v"] != CACHE_VERSION:
            raise ValueError
        return data["reason"], _Parsed([Component.model_validate(c) for c in data["components"]],
                                       [str(w) for w in data["warnings"]])
    except (ValueError, KeyError, TypeError, ValidationError, RecursionError):
        raise _Failed("source_purged") from None


# a run that lost its lock, a finalized or vanished job: the whole run stops, never one upload
_STOP = (JobBusy, JobLocked, JobNotFound, JobTooLarge)


def _process(run: _Run, upload: UploadRecord) -> tuple[UploadOutcome, _Parsed, bool]:
    """(outcome, components and warnings, whether the archive's result is safely cached and
    the archive may be purged). Everything but a stop condition becomes a failed outcome."""
    parsed: _Parsed | None = None
    reason = OK
    cached = False
    try:
        run.beat()
        if upload.purged:
            reason, parsed = _cached_archive_result(run, upload)
            if reason != OK:
                raise _Failed(reason)
        else:
            parsed = _parse_upload(run, upload)
    except _STOP:
        raise
    except _Failed as e:
        reason, parsed = e.reason, None
    except Exception:  # one bad upload never aborts the job; the exception text is never kept
        reason, parsed = "internal_error", None
    if upload.kind == InputKind.source_archive and not upload.purged and reason != "not_a_regular_file":
        try:
            _cache_archive_result(run, upload, reason, parsed)
            cached = True
        except _STOP:
            raise
        except Exception:
            reason, parsed = "internal_error", None
    if cached and (reason == "over_component_limit" or (parsed is not None and parsed.retry)):
        cached = False  # kept for a retry once there is budget: not purgeable
    if parsed is None:
        outcome = UploadOutcome(upload.id, upload.display_name, upload.kind, "failed", 0, reason)
        return outcome, _Parsed([], []), cached
    outcome = UploadOutcome(upload.id, upload.display_name, upload.kind, "parsed", len(parsed.components), OK)
    return outcome, parsed, cached


# --------------------------------------------------------------------- run

class _Breaker:
    """Stops hammering a lookup service that keeps failing: after `threshold` consecutive
    failures every further call raises at once, without calling the client, for the rest of
    the run (one breaker per service per run, never shared between runs). Failures reach
    enrich() as a constant LookupFailed, so the components are marked failed, never clean."""

    def __init__(self, threshold: int, count_all: bool = False):
        self.threshold, self.consecutive, self.tripped = threshold, 0, False
        self.count_all = count_all  # the KEV feed is one request per run: any failure latches

    def call(self, func, *args):
        if self.tripped:
            raise LookupFailed("lookup skipped")
        try:
            result = func(*args)
        except Exception as e:  # never keep the text of a client's exception
            # A deterministic rejection of one request (a plain LookupFailed: a 4xx, an odd
            # body) says nothing about the service and does not count; an outage does.
            if self.count_all or not isinstance(e, LookupFailed) or isinstance(e, ServiceUnavailable):
                self.consecutive += 1
                self.tripped = self.consecutive >= self.threshold
            raise LookupFailed("lookup failed") from None
        self.consecutive = 0
        return result


class _GuardedVuln:
    def __init__(self, client, breaker: _Breaker):
        self._client, self.breaker = client, breaker

    def lookup(self, identifier: str, version: str):
        return self.breaker.call(self._client.lookup, identifier, version)


class _GuardedSupport(_GuardedVuln):
    pass


class _GuardedKev:
    def __init__(self, client, breaker: _Breaker):
        self._client, self.breaker = client, breaker

    def is_known_exploited(self, vuln_id: str) -> bool:
        return self.breaker.call(self._client.is_known_exploited, vuln_id)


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


def _stage(name: str, func, *args):
    """Run one pipeline stage. A failure other than a JobError becomes PipelineFailed with
    a constant message and the stage name: the original exception (its text may carry
    customer data) is neither chained nor kept as context."""
    try:
        return func(*args)
    except JobError:
        raise
    except Exception:
        failed = True
    if failed:
        raise PipelineFailed(name)


def _component_bytes(components: list[Component]) -> int:
    return sum(len(c.model_dump_json()) for c in components)


def _estimated_result_bytes(run: _Run, components: int, vulnerabilities: int) -> int:
    return (run.est_bytes + components * EST_GAPS_PER_COMPONENT * EST_GAP_BYTES
            + vulnerabilities * EST_VULN_BYTES)


def _run(run: _Run, stale_failures: int = 0) -> tuple[PipelineResult, list[int]]:
    store, job, deps = run.store, run.job, run.deps
    components: list[Component] = []
    warnings: list[str] = []
    outcomes: list[UploadOutcome] = []
    kinds: set[str] = set()
    purgeable: list[int] = []
    # first: a corrupt review file fails the run before any work is spent (JobError passes _stage)
    overlay = _stage("overlay", review.load_overlay, store, job.id, job.owner_id)
    if stale_failures:
        warnings.append(f"{stale_failures} leftover extraction director(ies) from an earlier run could not be removed")
    for upload in store.list_uploads(job.id, job.owner_id):
        outcome, parsed, cached = _process(run, upload)
        outcomes.append(outcome)
        components += parsed.components
        run.collected = len(components)
        if run.collected > MAX_COMPONENTS:
            raise JobTooLarge(TOO_LARGE)
        run.est_bytes += _component_bytes(parsed.components)
        # stop before the next upload is parsed: the result could not be stored anyway
        if _estimated_result_bytes(run, run.collected, 0) > store_module.MAX_RESULT_BYTES:
            raise ResultTooLarge(store_module.RESULT_TOO_LARGE)
        warnings += parsed.warnings
        if outcome.status == "parsed":
            kinds.add(upload.kind.value)
        if cached and not upload.purged:
            purgeable.append(upload.id)
    parsed = None  # the loop variable would keep the last upload's components alive

    answers, valid = _read_answers(store, job.id, job.owner_id)
    if not valid:
        warnings.append("the saved questionnaire answers could not be read and were ignored")
    unanswered_ids: list[str] = []
    patch_notes: list[str] = []
    if answers is not None:
        kinds.add(InputKind.questionnaire.value)

        def from_answers():
            return (questionnaire.answers_to_components(answers), questionnaire.unanswered(answers),
                    questionnaire.local_patch_notes(answers),
                    _unknown_id_warnings(questionnaire.unknown_question_ids(answers)))
        extra, unanswered_ids, patch_notes, unknown_warnings = _stage("questionnaire", from_answers)
        components += extra
        warnings += unknown_warnings

    merged, conflicts = _stage("merge", normalize.merge, components)
    del components  # the parsed copies are not needed again: peak memory is what bounds the job size
    component_ids = {c.id for c in merged}
    missing = review.unmatched_component_entries(component_ids, overlay)
    # identity edits (version, identifiers...) go in BEFORE enrichment: the lookups must ask about
    # what the customer corrected, not show vulnerability data of the old version
    merged = _stage("overlay", review.apply_pre_enrich, merged, overlay)
    guards = (_GuardedVuln(deps.vuln, _Breaker(BREAKER_THRESHOLD)),
              _GuardedKev(deps.kev, _Breaker(1, count_all=True)),  # a down feed is not retried within the run
              _GuardedSupport(deps.support, _Breaker(BREAKER_THRESHOLD)))

    def enrich_in_chunks(pending: list):
        # components are enriched independently: chunks keep the order, share the clients (and so
        # their caches) and let the run heartbeat, and notice being superseded, between chunks.
        # Each chunk's inputs are released as soon as their enriched copies exist.
        out: list[Component] = []
        vulnerabilities = 0
        total = len(pending)
        for start in range(0, total, ENRICH_CHUNK):
            run.beat()
            # fail before the memory is spent: the result would not fit its cap
            if _estimated_result_bytes(run, total, vulnerabilities) > store_module.MAX_RESULT_BYTES:
                raise ResultTooLarge(store_module.RESULT_TOO_LARGE)
            chunk = pending[start:start + ENRICH_CHUNK]
            enriched_chunk = enrich_module.enrich(chunk, *guards, deps.today)
            vulnerabilities += sum(len(c.vulnerabilities) for c in enriched_chunk)
            out += enriched_chunk
            pending[start:start + ENRICH_CHUNK] = [None] * len(chunk)
        if _estimated_result_bytes(run, total, vulnerabilities) > store_module.MAX_RESULT_BYTES:
            raise ResultTooLarge(store_module.RESULT_TOO_LARGE)
        return out
    enriched = _stage("enrich", enrich_in_chunks, merged)
    del merged
    for label, guard in zip(("vulnerability", "known-exploited", "support-status"), guards):
        if guard.breaker.tripped:
            warnings.append(f"the {label} lookup service failed repeatedly: its remaining lookups in this run "
                            "were skipped and those components are marked as failed lookups")

    final = _stage("overlay", review.apply_post_enrich, enriched, overlay)

    def assemble():
        document = SbomDocument(device_name=job.device_name, build_version=job.build_version, components=final,
                                author=job.author or deps.author, generation_context=",".join(sorted(kinds)),
                                created=deps.now())
        # Gaps of failed uploads are appended after analyze()'s own (which sort by component,
        # kind and field), in ascending upload id: a fixed, deterministic order.
        gaps = gaps_module.analyze(document, conflicts, unanswered_ids, deps.today)
        gaps += [_upload_gap(o) for o in sorted(outcomes, key=lambda o: o.upload_id) if o.status == "failed"]
        resolved = review.apply_gap_resolutions(gaps, overlay)
        unmatched = missing + review.unmatched_resolutions(component_ids, resolved, overlay)
        if unmatched:  # counts only, never an id or a key
            warnings.append("1 review entry referred to a component or gap that is no longer present."
                            if unmatched == 1 else
                            f"{unmatched} review entries referred to components or gaps that are no longer present.")
        return PipelineResult(document, resolved, tuple(conflicts), gaps_module.summarize(document, gaps),
                              tuple(warnings), tuple(patch_notes), tuple(outcomes), overlay.revision)
    return _stage("analyze", assemble), purgeable


def run_pipeline(store: JobStore, job_id: str, owner_id: str, deps: Dependencies) -> PipelineResult:
    """Parse every upload, merge, enrich, analyze gaps and persist result.json. A failed run
    leaves the previous result.json in place, removes the extracted source it created and
    releases its own run lock. JobNotFound for an unknown or foreign job, JobLocked once
    finalized, JobBusy while another run holds the lock (or once this one was superseded),
    JobTooLarge past MAX_COMPONENTS, PipelineFailed (constant text) for an unexpected stage
    failure. Archives are purged only after the result is stored, and only those this run
    processed. Applications need no __main__ guard: document reads use a fresh interpreter."""
    job = store.get_job(job_id, owner_id)
    token = store.begin_run(job_id, owner_id)
    try:
        # leftovers of dead runs (the lock is ours, so nobody owns them); a failure is a warning
        stale_failures = store.clear_stale_work(job_id, owner_id, token)
        result, purgeable = _run(_Run(store, job, deps, token), stale_failures)
        # The dump is built (and size-checked against the cap) before anything is written. Then:
        # 1. the summary is INVALIDATED ("{}" is not a summary), 2. result.json is replaced,
        # 3. the real summary, with the result's sha256 and a per-run id, is written. A crash or
        # failure after step 1 leaves an invalid summary, which load_result_summary refuses with a
        # constant error; it can never serve the previous run's summary for the new result, even
        # when both results have the same byte length. A superseded run is refused at step 1 and
        # writes nothing. (A write failure between 1 and 3 leaves the old result.json with an
        # invalid summary until the next run: a refusal, never a wrong answer.)
        blob = _dump(result, store_module.MAX_RESULT_BYTES)
        store.write_result(job_id, owner_id, SUMMARY_BLOB, INVALID_SUMMARY, run_token=token)
        store.write_result(job_id, owner_id, RESULT_BLOB, blob, run_token=token)
        summary = _dump_summary(result, len(blob), hashlib.sha256(blob).hexdigest(), secrets.token_hex(16))
        del blob
        store.write_result(job_id, owner_id, SUMMARY_BLOB, summary, run_token=token)
        if not job.keep_source:
            store.purge_source_archives(job_id, owner_id, purgeable, run_token=token)
        return result
    finally:
        try:
            store.clear_work(job_id, owner_id, token)
        finally:
            store.end_run(job_id, owner_id, token)


# ------------------------------------------------------------ persistence

class _Stream:
    """A JSON array written item by item, so a result of 100,000 components is never held as
    one huge tree of dicts next to the components themselves."""

    def __init__(self, items):
        self.items = items


def _put(out: bytearray, value, limit: int | None = None) -> None:
    if isinstance(value, _Stream):
        out += b"["
        for number, item in enumerate(value.items):
            if number:
                out += b", "
            out += json.dumps(item, sort_keys=True, ensure_ascii=False).encode("utf-8")
            if limit is not None and len(out) > limit:  # stop at once: never build a result past its cap
                raise ResultTooLarge(store_module.RESULT_TOO_LARGE)
        out += b"]"
    elif isinstance(value, dict) and any(isinstance(v, (_Stream, dict)) for v in value.values()):
        out += b"{"
        for number, key in enumerate(sorted(value)):
            if number:
                out += b", "
            out += json.dumps(key).encode() + b": "
            _put(out, value[key], limit)
        out += b"}"
    else:
        out += json.dumps(value, sort_keys=True, ensure_ascii=False).encode("utf-8")


def _dump(result: PipelineResult, limit: int | None = None) -> bytearray:
    document = result.document.model_dump(mode="json", exclude={"components"})
    document["components"] = _Stream(c.model_dump(mode="json") for c in result.document.components)
    out = bytearray()
    _put(out, {
        "version": RESULT_VERSION,
        "document": document,
        "gaps": _Stream(g.model_dump(mode="json") for g in result.gaps),
        "conflicts": [dataclasses.asdict(c) for c in result.conflicts],
        "completeness": result.completeness.model_dump(mode="json"),
        "warnings": list(result.warnings),
        "local_patch_notes": list(result.local_patch_notes),
        "outcomes": _outcome_dicts(result.outcomes),
    }, limit)
    return out


@dataclass(frozen=True)
class ResultSummary:
    """Everything of a stored result except the component and gap lists."""
    device_name: str
    build_version: str
    created: datetime
    completeness: Completeness
    component_count: int
    gap_count: int
    conflict_count: int
    warnings: tuple[str, ...]
    local_patch_notes: tuple[str, ...]
    outcomes: tuple[UploadOutcome, ...]
    run_id: str
    result_sha256: str
    overlay_revision: int = 0


def _outcome_dicts(outcomes) -> list[dict]:
    return [{**dataclasses.asdict(o), "kind": o.kind.value} for o in outcomes]


def _dump_summary(result: PipelineResult, result_size: int, result_sha256: str, run_id: str) -> bytes:
    return json.dumps({
        "version": RESULT_VERSION, "result_size": result_size, "result_sha256": result_sha256, "run_id": run_id,
        "device_name": result.document.device_name, "build_version": result.document.build_version,
        "created": result.document.created.isoformat(),
        "completeness": result.completeness.model_dump(mode="json"),
        "component_count": len(result.document.components), "gap_count": len(result.gaps),
        "conflict_count": len(result.conflicts), "overlay_revision": result.overlay_revision,
        "warnings": list(result.warnings),
        "local_patch_notes": list(result.local_patch_notes), "outcomes": _outcome_dicts(result.outcomes),
    }, sort_keys=True, ensure_ascii=False).encode("utf-8")


def _outcome(o: dict) -> UploadOutcome:
    return UploadOutcome(o["upload_id"], o["display_name"], InputKind(o["kind"]), o["status"],
                         o["component_count"], o["reason"])


def read_result_bytes(store: JobStore, job_id: str, owner_id: str) -> bytes | None:
    """The stored result.json exactly as written: no parsing, no model objects, and NO check
    against the hash pinned at finalization. Exports and downloads of a finalized job must use
    open_verified_result or read_verified_result_bytes."""
    return store.read_result(job_id, owner_id, RESULT_BLOB)


def read_verified_result_bytes(store: JobStore, job_id: str, owner_id: str) -> bytes:
    """result.json whose sha256 was verified (against the summary, and the pin once finalized)
    on the very bytes returned. ResultUnreadable (constant) on any mismatch."""
    with open_verified_result(store, job_id, owner_id) as handle:
        if handle.size > MAX_LOAD_BYTES:  # before the read: nothing this large is ever held in memory
            raise ResultTooLarge(TOO_LARGE_TO_LOAD)
        return handle.fileobj.read()


@dataclass
class ResultHandle:
    """A read-only handle on a stored blob and its size, for streaming it (a download)."""
    fileobj: BinaryIO
    size: int

    def close(self) -> None:
        self.fileobj.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def open_result(store: JobStore, job_id: str, owner_id: str, name: str = RESULT_BLOB) -> ResultHandle | None:
    """Open a stored blob for streaming (no symlink followed, regular files only); None when
    absent. read_result_bytes is for small blobs only."""
    opened = store.open_result(job_id, owner_id, name)
    return None if opened is None else ResultHandle(*opened)


def _sha256_of(handle: ResultHandle) -> str:
    digest = hashlib.sha256()
    while chunk := handle.fileobj.read(1 << 20):
        digest.update(chunk)
    return digest.hexdigest()


def open_verified_result(store: JobStore, job_id: str, owner_id: str) -> ResultHandle:
    """A handle on result.json whose sha256 was verified against the summary ON THAT SAME HANDLE
    (then rewound), so the bytes a download streams are the bytes that were checked even if a
    newer run replaces the file meanwhile. ResultUnreadable (constant) on any mismatch."""
    summary = load_result_summary(store, job_id, owner_id)
    if summary is None:
        raise ResultUnreadable(NO_SUMMARY)
    handle = open_result(store, job_id, owner_id)
    if handle is None:
        raise ResultUnreadable(NO_SUMMARY)
    try:
        if _sha256_of(handle) != summary.result_sha256:
            raise ResultUnreadable(NO_SUMMARY)
        handle.fileobj.seek(0)
    except BaseException:
        handle.close()
        raise
    return handle


def load_result_summary(store: JobStore, job_id: str, owner_id: str, *,
                        verify: bool = False) -> ResultSummary | None:
    """The small part of the last result, without loading its component and gap lists. None if
    there has been no run. ResultUnreadable (constant) when the summary is missing or does not
    belong to the stored result.json (checked by size; with verify=True also by the sha256 of the
    stored bytes, which reads the whole result: for downloads and finalization, not page renders)."""
    size = store.result_size(job_id, owner_id, RESULT_BLOB)
    if size is None:
        return None
    raw = store.read_result(job_id, owner_id, SUMMARY_BLOB)
    if raw is None:
        raise ResultUnreadable(NO_SUMMARY)
    try:
        data = json.loads(raw)
        if data["version"] != RESULT_VERSION or data["result_size"] != size:
            raise ValueError
        summary = ResultSummary(
            data["device_name"], data["build_version"], datetime.fromisoformat(data["created"]),
            Completeness.model_validate(data["completeness"]), data["component_count"], data["gap_count"],
            data["conflict_count"], tuple(str(w) for w in data["warnings"]),
            tuple(str(n) for n in data["local_patch_notes"]), tuple(_outcome(o) for o in data["outcomes"]),
            str(data["run_id"]), str(data["result_sha256"]), data.get("overlay_revision", 0))
        if type(summary.overlay_revision) is not int or summary.overlay_revision < 0:
            raise ValueError
    except (ValueError, KeyError, TypeError, ValidationError, RecursionError):
        raise ResultUnreadable(NO_SUMMARY) from None
    pinned = store.get_job(job_id, owner_id).finalized_sha256
    if pinned is not None and summary.result_sha256 != pinned:  # a finalized result is pinned to its hash
        raise ResultUnreadable(NO_SUMMARY)
    if verify:
        handle = open_result(store, job_id, owner_id)
        if handle is None:
            raise ResultUnreadable(NO_SUMMARY)
        with handle:
            if handle.size != size or _sha256_of(handle) != summary.result_sha256:
                raise ResultUnreadable(NO_SUMMARY)
    return summary


def load_result(store: JobStore, job_id: str, owner_id: str) -> PipelineResult | None:
    """The result of the last successful run, or None if there has been none. Results larger
    than MAX_LOAD_BYTES are refused (ResultTooLarge): use load_result_summary and
    open_verified_result or read_verified_result_bytes for those."""
    size = store.result_size(job_id, owner_id, RESULT_BLOB)
    if size is not None and size > MAX_LOAD_BYTES:
        raise ResultTooLarge(TOO_LARGE_TO_LOAD)
    raw = store.read_result(job_id, owner_id, RESULT_BLOB)
    if raw is None:
        return None
    if len(raw) > MAX_LOAD_BYTES:  # grew between the size check and the read
        raise ResultTooLarge(TOO_LARGE_TO_LOAD)
    pinned = store.get_job(job_id, owner_id).finalized_sha256
    if pinned is not None and hashlib.sha256(raw).hexdigest() != pinned:
        raise ResultUnreadable(UNREADABLE_RESULT)
    return parse_result_bytes(raw)


def parse_result_bytes(raw: bytes) -> PipelineResult:
    """The PipelineResult of result.json bytes the caller already holds (and verified, if it needs to).
    ResultTooLarge past MAX_LOAD_BYTES, ResultUnreadable (constant) for anything malformed."""
    if len(raw) > MAX_LOAD_BYTES:
        raise ResultTooLarge(TOO_LARGE_TO_LOAD)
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
        raise ResultUnreadable(UNREADABLE_RESULT) from None
