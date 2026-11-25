"""Analysis, questionnaire, review, finalize and download routes.

Every route resolves the job with the session user's id first, so a foreign job answers exactly like a
missing one. Responses carry constant text only; a submitted value is never echoed in an error page."""
import json
import math
from contextlib import contextmanager
from importlib import metadata
from urllib.parse import quote

from fastapi import APIRouter, Request
from starlette.concurrency import run_in_threadpool
from starlette.responses import RedirectResponse, Response

from ..export import cyclonedx_out
from ..export.spdx_out import to_spdx
from ..export._common import vuln_coverage
from ..gaps import CUSTOMER_EDIT, is_confirmed
from ..inputs.questionnaire import LOCAL_PATCHES, QUESTIONS, Answer
from ..jobs import JobError, review
from ..jobs import pipeline
from ..jobs.errors import ResultTooLarge, ResultUnreadable
from ..model import Confidence
from ..report import render_report
from .config import LLM_PROVIDERS
from .routes_jobs import OFFERED_KINDS, _store_error
from .runs import ACCEPTED, DUPLICATE
from .security import REPORT_CSP, WebError, deps_of, guarded_form, render, require_auth

router = APIRouter()

PAGE_SIZE = 50
MAX_PAGE_DIGITS = 7
MAX_ANSWER = 200  # name, version, producer
MAX_NOTE = 2000  # the free-text local patches answer
MAX_EDIT_TEXT = 5000  # a raw edit field, before the review module applies its own caps
RETRY_AFTER = "30"
LIST_FIELDS = frozenset({"identifiers", "licenses", "device_functions"})
try:
    TOOL_VERSION = metadata.version("fda-sbom")
except metadata.PackageNotFoundError:  # run from a source tree that was never installed
    TOOL_VERSION = "0.0.0"

# query code -> constant text; an unknown code shows nothing
FLASH = {
    "answers_saved": "Answers saved. Run the analysis again to include them.",
    "run_started": "Analysis started.",
    "gap_saved": "Justification saved.",
    "gap_cleared": "Justification removed.",
    "confirmed": "Component confirmed.",
    "unconfirmed": "Confirmation removed.",
    "edited": "Edit saved.",
    "reverted": "Edit reverted.",
    "nochange": "Nothing to change.",
    "review_reset": "All review decisions were discarded.",
    "finalized": "This job is finalized. Its stored analysis is now fixed.",
}
COVERAGE = {"not covered": "Not covered by the vulnerability check",
            "partly covered": "Partly covered by the vulnerability check"}

# format -> (content type, file name suffix)
FORMATS = {
    "cyclonedx": ("application/vnd.cyclonedx+json", "cdx.json"),
    "spdx": ("application/json", "spdx.json"),
    "report": ("text/html; charset=utf-8", "report.html"),
}


class NoAnalysis(Exception):
    """There is no stored analysis to export."""


def _review_error(exc: JobError) -> WebError:
    """Review and finalize failures by the module's own constants (identity), then the store's classes."""
    if isinstance(exc, ResultTooLarge):
        return WebError("result_too_large")
    if isinstance(exc, ResultUnreadable):
        return WebError("result_unreadable")
    text = exc.args[0] if exc.args else None
    for constant, key in ((review.TOO_LARGE, "too_large"), (review.UNREADABLE, "review_unreadable"),
                          (review.NO_ANALYSIS, "no_analysis_final"), (review.NOT_ANALYZED, "not_analyzed"),
                          (review.CHANGED, "changed")):
        if text is constant:
            return WebError(key)
    return _store_error(exc)


async def _call(fn, *args, **kwargs):
    """Run a store or pipeline call in the threadpool; failures map by class or constant, never by text.
    A ValueError is a review-module validation failure (constant 400; the acknowledgement by identity)."""
    try:
        return await run_in_threadpool(fn, *args, **kwargs)
    except JobError as exc:
        raise _review_error(exc) from None
    except ValueError as exc:
        if exc.args and exc.args[0] is review.NOT_ACKNOWLEDGED:
            raise WebError("ack_required") from None
        raise WebError("bad_request") from None


@contextmanager
def _load_slot(gate):
    """One of `concurrent_result_loads` slots around a full parse of a stored result (up to 32 MiB, many
    times that in memory while parsing), else a constant 503. Taken and released by the worker thread
    itself: a client that disconnects cannot free it early and a cancelled request can never leak it.
    Only code that really loads a result takes one; ownership and no-result paths never do."""
    if not gate.try_acquire():
        raise WebError("busy", {"Retry-After": RETRY_AFTER})
    try:
        yield
    finally:
        gate.release()


async def _open_job(request: Request, auth, job_id: str):
    return await _call(deps_of(request).store.get_job, job_id, auth.user_id)


async def _open_job_for_change(request: Request, auth, job_id: str):
    """The job, unless finalized or running: every state-changing route starts here."""
    deps = deps_of(request)
    job = await _open_job(request, auth, job_id)
    if job.status != "open":
        raise WebError("job_finalized")
    if await _call(deps.store.run_status, job_id, auth.user_id) == "running" or deps.runs.active(job_id):
        raise WebError("job_busy")
    return job


def _back(job_id: str, code: str, form: dict[str, str] | None = None, anchor: str = "") -> RedirectResponse:
    query = f"msg={code}"
    for name in ("page", "gpage"):  # the page the customer was on, as bounded integers
        value = _page_number((form or {}).get(name))
        if value > 1:
            query += f"&{name}={value}"
    return RedirectResponse(f"/jobs/{job_id}?{query}{anchor}", status_code=303)


def _page_number(raw: str | None) -> int:
    if raw is None or not raw.isascii() or not raw.isdigit() or len(raw) > MAX_PAGE_DIGITS:
        return 1
    return max(1, int(raw))


# ------------------------------------------------------------------ job page

def _overlay(store, job_id: str, owner_id: str):
    """(overlay, readable). JobNotFound still propagates."""
    try:
        return review.load_overlay(store, job_id, owner_id), True
    except JobError as exc:
        if exc.args and exc.args[0] is review.UNREADABLE:
            return None, False
        raise


def _paged(total: int, requested: int) -> tuple[int, int, int]:
    pages = max(1, math.ceil(total / PAGE_SIZE))
    page = min(requested, pages)
    return page, pages, (page - 1) * PAGE_SIZE


def _component_row(index: int, c, overlay) -> dict:
    needs_confirm = (not is_confirmed(c) and any(
        p.confidence in (Confidence.ai_unconfirmed, Confidence.scanned_low) for p in c.provenance))
    edited = sorted({f for p in c.provenance if p.source == CUSTOMER_EDIT for f in p.detail.split(",") if f})
    return {
        "index": index, "id": c.id, "qid": quote(c.id, safe=""), "name": c.name, "version": c.version,
        "producer": c.producer or "unknown", "origin": c.origin.value,
        "support": c.support_level.value.replace("_", " "),
        "eos": c.end_of_support.isoformat() if c.end_of_support else "unknown",
        "coverage": vuln_coverage(c), "vulns": len(c.vulnerabilities),
        "confirmed": is_confirmed(c), "needs_confirm": needs_confirm, "edited": edited,
        "pending_edits": sorted(overlay.edits.get(c.id, ())) if overlay else [],
        "pending_confirm": bool(overlay and c.id in overlay.confirmed and not is_confirmed(c)),
    }


def _gap_row(gap, names: dict[str, str], overlay) -> dict:
    pending = overlay.resolutions.get(gap.key) if overlay else None
    return {
        "key": gap.key, "qkey": quote(gap.key, safe=""), "kind": gap.kind, "field": gap.field,
        "message": gap.message, "component": names.get(gap.component_id, "") if gap.component_id else "",
        "justification": gap.justification, "resolved": bool(gap.justification),
        "pending": pending is not None and pending.justification != gap.justification,
    }


def _view(store, runs, gate, job_id: str, owner_id: str, page: int, gpage: int) -> dict:
    job = store.get_job(job_id, owner_id)
    uploads = store.list_uploads(job_id, owner_id)
    running = store.run_status(job_id, owner_id) == "running" or runs.active(job_id)
    overlay, overlay_ok = _overlay(store, job_id, owner_id)
    a = {"state": "none", "running": running, "failed": runs.failed(job_id), "overlay_ok": overlay_ok,
         "summary": None, "pending": False, "rows": [], "gaps": [], "conflicts": [], "page": 1, "pages": 1,
         "gpage": 1, "gpages": 1, "total": 0, "gap_total": 0, "warnings": (), "notes": (), "outcomes": ()}
    try:
        summary = pipeline.load_result_summary(store, job_id, owner_id)
        if summary is None:
            return {"job": job, "uploads": uploads, "a": a}
        a.update(summary=summary, state="too_large", total=summary.component_count,
                 gap_total=summary.gap_count, warnings=summary.warnings, notes=summary.local_patch_notes,
                 outcomes=summary.outcomes)
        a["pending"] = bool(overlay and overlay.revision > summary.overlay_revision)
        with _load_slot(gate):
            result = pipeline.load_result(store, job_id, owner_id)
    except ResultTooLarge:
        return {"job": job, "uploads": uploads, "a": a}
    except ResultUnreadable:
        a["state"] = "unreadable"
        return {"job": job, "uploads": uploads, "a": a}
    comps = result.document.components
    names = {c.id: c.name for c in comps}
    a["page"], a["pages"], start = _paged(len(comps), page)
    a["gpage"], a["gpages"], gstart = _paged(len(result.gaps), gpage)
    a.update(state="ok", rows=[_component_row(start + i, c, overlay)
                               for i, c in enumerate(comps[start:start + PAGE_SIZE])],
             gaps=[_gap_row(g, names, overlay) for g in result.gaps[gstart:gstart + PAGE_SIZE]],
             conflicts=[{"component": names.get(c.component_id, c.component_id),
                         "versions": sorted(c.versions.items())} for c in result.conflicts])
    return {"job": job, "uploads": uploads, "a": a}


def llm_notice(config) -> str:
    """The disclosure shown next to the upload kind selector; the provider name comes from the configuration."""
    if config.llm_extraction:
        return (f"Files of kind `document` are sent to {LLM_PROVIDERS[config.llm_provider]} to extract component "
                "names; do not upload documents you may not share with them.")
    return "Document extraction is not enabled on this server; documents are not read."


@router.get("/jobs/{job_id}")
async def job_detail(request: Request, job_id: str):
    auth = await run_in_threadpool(require_auth, request)
    deps = deps_of(request)
    query = request.query_params
    view = await _call(_view, deps.store, deps.runs, deps.loads, job_id, auth.user_id,
                       _page_number(query.get("page")), _page_number(query.get("gpage")))
    return render(request, "job.html.j2", auth=auth, kinds=OFFERED_KINDS, llm_notice=llm_notice(deps.config),
                  flash=FLASH.get(query.get("msg", "")),
                  **view)


# ------------------------------------------------------------- questionnaire

def _answers_context(answers: dict[str, Answer] | None) -> list[dict]:
    answers = answers or {}
    out = []
    for q in QUESTIONS:
        a = answers.get(q.id)
        out.append({"id": q.id, "prompt": q.prompt, "note": q.id == LOCAL_PATCHES,
                    "name": a.name or "" if a else "", "version": a.version or "" if a else "",
                    "producer": a.producer or "" if a else "", "patched": bool(a and a.patched)})
    return out


@router.get("/jobs/{job_id}/questionnaire")
async def questionnaire_page(request: Request, job_id: str):
    auth = await run_in_threadpool(require_auth, request)
    deps = deps_of(request)
    job = await _open_job(request, auth, job_id)
    answers = await _call(pipeline.load_answers, deps.store, job_id, auth.user_id)
    return render(request, "questionnaire.html.j2", auth=auth, job=job, questions=_answers_context(answers),
                  error=None, flash=FLASH.get(request.query_params.get("msg", "")))


def _parse_answers(fields: dict[str, str]) -> dict[str, Answer] | None:
    """Answers by question id from fixed field names (unknown fields are never read); None when a value
    is over its length cap. A question with nothing entered is left out: it stays unanswered."""
    answers: dict[str, Answer] = {}
    for q in QUESTIONS:
        values = {k: fields.get(f"{q.id}__{k}", "").strip() for k in ("name", "version", "producer")}
        patched = fields.get(f"{q.id}__patched") == "1" and q.id != LOCAL_PATCHES
        if any(len(v) > (MAX_NOTE if q.id == LOCAL_PATCHES and k == "name" else MAX_ANSWER)
               for k, v in values.items()):
            return None
        if q.id == LOCAL_PATCHES:
            values["version"] = values["producer"] = ""
        if not any(values.values()) and not patched:
            continue
        answers[q.id] = Answer(name=values["name"] or None, version=values["version"] or None,
                               producer=values["producer"] or None, patched=patched)
    return answers


@router.post("/jobs/{job_id}/questionnaire")
async def questionnaire_save(request: Request, job_id: str):
    auth, fields = await guarded_form(request)
    deps = deps_of(request)
    job = await _open_job_for_change(request, auth, job_id)
    answers = _parse_answers(fields)
    if answers is None:
        saved = await _call(pipeline.load_answers, deps.store, job_id, auth.user_id)
        return render(request, "questionnaire.html.j2", status=400, auth=auth, job=job, flash=None,
                      questions=_answers_context(saved),
                      error=f"An answer is too long ({MAX_ANSWER} characters at most; {MAX_NOTE} for the "
                            "local patches note). Nothing was saved.")
    await _call(pipeline.save_answers, deps.store, job_id, auth.user_id, answers)
    return RedirectResponse(f"/jobs/{job_id}/questionnaire?msg=answers_saved", status_code=303)


# ----------------------------------------------------------------------- run

@router.post("/jobs/{job_id}/run")
async def run_analysis(request: Request, job_id: str):
    auth, _ = await guarded_form(request)
    await _open_job_for_change(request, auth, job_id)
    outcome = deps_of(request).runs.submit(job_id, auth.user_id)  # never blocks: a slot or a refusal
    if outcome == DUPLICATE:
        raise WebError("job_busy")
    if outcome != ACCEPTED:
        raise WebError("busy", {"Retry-After": RETRY_AFTER})
    return RedirectResponse(f"/jobs/{job_id}?msg=run_started#analysis", status_code=303)


# -------------------------------------------------------------------- review

@router.post("/jobs/{job_id}/gaps/{key:path}")
async def gap_action(request: Request, job_id: str, key: str):
    auth, fields = await guarded_form(request)
    store = deps_of(request).store
    await _open_job_for_change(request, auth, job_id)
    try:
        review.parse_gap_key(key)
    except ValueError:
        raise WebError("bad_request") from None
    action = fields.get("action", "resolve")
    if action == "clear":
        await _call(review.clear_gap_resolution, store, job_id, auth.user_id, key)
        return _back(job_id, "gap_cleared", fields, "#gaps")
    if action != "resolve":
        raise WebError("bad_request")
    await _call(review.resolve_gap, store, job_id, auth.user_id, key, fields.get("justification", ""))
    return _back(job_id, "gap_saved", fields, "#gaps")


def _component_id(cid: str) -> str:
    if not 1 <= len(cid) <= review.MAX_COMPONENT_ID or not cid.isprintable():
        raise WebError("bad_request")
    return cid


@router.post("/jobs/{job_id}/components/{cid:path}/confirm")
async def component_confirm(request: Request, job_id: str, cid: str):
    auth, fields = await guarded_form(request)
    store = deps_of(request).store
    await _open_job_for_change(request, auth, job_id)
    cid = _component_id(cid)
    action = fields.get("action", "confirm")
    if action not in ("confirm", "unconfirm"):
        raise WebError("bad_request")
    change = review.confirm_component if action == "confirm" else review.unconfirm_component
    await _call(change, store, job_id, auth.user_id, cid)
    return _back(job_id, "confirmed" if action == "confirm" else "unconfirmed", fields, "#components")


@router.post("/jobs/{job_id}/components/{cid:path}/edit")
async def component_edit(request: Request, job_id: str, cid: str):
    auth, fields = await guarded_form(request)
    store = deps_of(request).store
    await _open_job_for_change(request, auth, job_id)
    cid = _component_id(cid)
    revert = fields.get("revert")
    if revert:
        await _call(review.revert_component_edit, store, job_id, auth.user_id, cid, revert)
        return _back(job_id, "reverted", fields, "#components")
    edits: dict[str, object] = {}
    for name in sorted(review.EDIT_FIELDS):
        raw = fields.get(name, "")
        if len(raw) > MAX_EDIT_TEXT:
            raise WebError("too_large")
        if not raw.strip():  # blank: no change
            continue
        edits[name] = [line.strip() for line in raw.splitlines() if line.strip()] if name in LIST_FIELDS \
            else raw.strip()
    if not edits:
        return _back(job_id, "nochange", fields, "#components")
    await _call(review.edit_component, store, job_id, auth.user_id, cid, **edits)
    return _back(job_id, "edited", fields, "#components")


@router.post("/jobs/{job_id}/review/reset")
async def review_reset(request: Request, job_id: str):
    auth, fields = await guarded_form(request)
    await _open_job_for_change(request, auth, job_id)
    if fields.get("ack") != "1":
        raise WebError("ack_required")
    await _call(review.reset_review, deps_of(request).store, job_id, auth.user_id)
    return _back(job_id, "review_reset", None, "#analysis")


# ------------------------------------------------------------------ finalize

@router.post("/jobs/{job_id}/finalize")
async def finalize(request: Request, job_id: str):
    auth, fields = await guarded_form(request)
    await _open_job_for_change(request, auth, job_id)
    if fields.get("ack") != "1":
        raise WebError("ack_required")
    await _call(review.finalize, deps_of(request).store, job_id, auth.user_id, acknowledged=True)
    return _back(job_id, "finalized", None, "#analysis")


# ----------------------------------------------------------------- downloads

def _export(store, gate, job_id: str, owner_id: str, fmt: str) -> bytes:
    """The export of the stored result, read through the hash-verified path: the result's sha256 must
    match its summary (and, once finalized, the hash pinned at finalization) or nothing is produced.
    The stored result already carries the review overlay as of its run (run_pipeline applies it), so it
    is not applied again here."""
    store.get_job(job_id, owner_id)
    size = store.result_size(job_id, owner_id, pipeline.RESULT_BLOB)
    if size is None:
        raise NoAnalysis
    if size > pipeline.MAX_LOAD_BYTES:
        raise ResultTooLarge(pipeline.TOO_LARGE_TO_LOAD)
    with _load_slot(gate):
        # one read: the bytes whose sha256 was checked (against the summary and any pin) are the bytes parsed
        result = pipeline.parse_result_bytes(pipeline.read_verified_result_bytes(store, job_id, owner_id))
        gaps = list(result.gaps)
        if fmt == "cyclonedx":
            return cyclonedx_out.dumps(cyclonedx_out.to_cyclonedx(result.document, gaps, TOOL_VERSION)).encode()
        if fmt == "spdx":
            return json.dumps(to_spdx(result.document, gaps), indent=2, ensure_ascii=False).encode()
        return render_report(result.document, gaps, result.completeness).encode()


@router.get("/jobs/{job_id}/download/{fmt}")
async def download(request: Request, job_id: str, fmt: str):
    auth = await run_in_threadpool(require_auth, request)
    if fmt not in FORMATS:
        raise WebError("not_found")
    try:
        body = await _call(_export, deps_of(request).store, deps_of(request).loads, job_id, auth.user_id, fmt)
    except NoAnalysis:
        raise WebError("no_analysis_download") from None
    content_type, suffix = FORMATS[fmt]
    headers = {"Content-Disposition": f'attachment; filename="fda-sbom-{job_id}.{suffix}"',
               "Cache-Control": "no-store"}
    if fmt == "report":
        headers["Content-Security-Policy"] = REPORT_CSP
    return Response(body, media_type=content_type, headers=headers)
