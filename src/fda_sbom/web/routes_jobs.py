import asyncio
import time

from fastapi import APIRouter, Request
from python_multipart.exceptions import MultipartParseError
from python_multipart.multipart import MultipartParser, parse_options_header
from starlette.concurrency import run_in_threadpool
from starlette.responses import RedirectResponse, Response

from ..jobs import (InputKind, JobBusy, JobError, JobLimitReached, JobLocked, JobNotFound, StorageLimitReached,
                    UploadRejected)
from ..jobs import store as store_module
from .security import (CSRF_HEADER, WebError, check_origin, csrf_ok, deps_of, guarded_form, render,
                       require_auth)

router = APIRouter()

OFFERED_KINDS = (InputKind.manifest, InputKind.existing_sbom, InputKind.container, InputKind.binary,
                 InputKind.source_archive, InputKind.document)  # never questionnaire
MAX_NAME = 200
MAX_FIELD_BYTES = 1024  # kind and csrf values
MAX_PARTS = 4
MAX_PART_HEADERS = 8 * 1024  # all header bytes of one part
POLL_S = 0.05
TOO_BIG = {store_module.TOO_LARGE, store_module.JOB_FULL}


def _store_error(exc: JobError) -> WebError:
    """Store failures by class, never by their text."""
    if isinstance(exc, JobNotFound):
        return WebError("not_found")
    if isinstance(exc, JobLimitReached):
        return WebError("job_limit")
    if isinstance(exc, StorageLimitReached):
        return WebError("storage_limit")
    if isinstance(exc, JobLocked):
        return WebError("job_finalized")
    if isinstance(exc, JobBusy):
        return WebError("job_busy")
    if isinstance(exc, UploadRejected):
        return WebError("too_large" if str(exc) in TOO_BIG else "bad_upload")
    raise exc  # unexpected: the 500 handler logs the class name only


async def _call(fn, *args, **kwargs):
    try:
        return await run_in_threadpool(fn, *args, **kwargs)
    except JobError as exc:
        raise _store_error(exc) from None


@router.get("/jobs")
async def jobs_list(request: Request):
    auth = await run_in_threadpool(require_auth, request)
    jobs = await _call(deps_of(request).store.list_jobs, auth.user_id)
    return render(request, "jobs.html.j2", auth=auth, jobs=jobs)


@router.get("/jobs/new")
async def job_new(request: Request):
    return render(request, "job_new.html.j2", auth=await run_in_threadpool(require_auth, request), error=None)


@router.post("/jobs")
async def job_create(request: Request):
    auth, fields = await guarded_form(request)
    name = fields.get("device_name", "").strip()
    version = fields.get("build_version", "").strip()
    if not name or len(name) > MAX_NAME or len(version) > MAX_NAME:
        return render(request, "job_new.html.j2", status=400, auth=auth,
                      error="Enter a device name and a build version (200 characters at most each).")
    deps = deps_of(request)
    jobs, _used = await _call(deps.store.owner_usage, auth.user_id)  # cheap early exit; the store enforces
    if jobs >= deps.config.max_jobs_per_user:
        raise WebError("job_limit")
    job_id = await _call(deps.store.create_job, auth.user_id, name, version,
                         max_jobs=deps.config.max_jobs_per_user)
    return RedirectResponse(f"/jobs/{job_id}", status_code=303)


@router.get("/jobs/{job_id}")
async def job_detail(request: Request, job_id: str):
    auth = await run_in_threadpool(require_auth, request)
    store = deps_of(request).store
    job = await _call(store.get_job, job_id, auth.user_id)
    uploads = await _call(store.list_uploads, job_id, auth.user_id)
    return render(request, "job.html.j2", auth=auth, job=job, uploads=uploads, kinds=OFFERED_KINDS)


async def _delete(request: Request, job_id: str, auth) -> None:
    store = deps_of(request).store
    await _call(store.get_job, job_id, auth.user_id)  # delete_job is a silent no-op: 404 comes from here
    await _call(store.delete_job, job_id, auth.user_id)


@router.post("/jobs/{job_id}/delete")
async def job_delete_form(request: Request, job_id: str):
    auth, _ = await guarded_form(request)
    await _delete(request, job_id, auth)
    return RedirectResponse("/jobs", status_code=303)


@router.delete("/jobs/{job_id}")
async def job_delete_api(request: Request, job_id: str):
    auth, _ = await guarded_form(request, body=False)
    await _delete(request, job_id, auth)
    return Response(status_code=204)


# ---------------------------------------------------------------------- uploads

class UploadForm:
    """Streams a multipart body with hard caps and keeps at most one file in memory.

    Order is enforced so nothing is buffered for a request that cannot succeed: the CSRF
    token and the kind must arrive before the file part. Memory: one file (max_upload_bytes)
    plus one parser chunk; WebConfig.concurrent_uploads bounds how many run at once."""

    def __init__(self, request: Request, auth, max_file: int, token_ok: bool):
        self.request, self.auth, self.max_file = request, auth, max_file
        self.token_ok = token_ok
        self.kind: InputKind | None = None
        self.filename: str | None = None
        self.data = bytearray()
        self.files = 0
        self._parts = 0
        self._headers: dict[bytes, bytes] = {}
        self._field = bytearray()
        self._value = bytearray()
        self._hbytes = 0
        self.ended = False
        self.file_done = False
        self._current: tuple[str, bool] | None = None  # (field name, is_file)
        self._text = bytearray()

    # parser callbacks ---------------------------------------------------
    def on_part_begin(self):
        self._parts += 1
        if self._parts > MAX_PARTS:
            raise WebError("bad_upload")
        self._headers, self._field, self._value, self._current = {}, bytearray(), bytearray(), None
        self._hbytes = 0
        self._text = bytearray()

    def _header_bytes(self, count: int) -> None:
        self._hbytes += count
        if self._hbytes > MAX_PART_HEADERS:
            raise WebError("bad_upload")

    def on_header_field(self, data, start, end):
        self._header_bytes(end - start)
        self._field += data[start:end]

    def on_header_value(self, data, start, end):
        self._header_bytes(end - start)
        self._value += data[start:end]

    def on_header_end(self):
        self._headers[bytes(self._field).lower()] = bytes(self._value)
        self._field, self._value = bytearray(), bytearray()

    def on_end(self):
        self.ended = True

    def on_headers_finished(self):
        disposition = self._headers.get(b"content-disposition")
        if disposition is None:
            raise WebError("bad_upload")
        _, params = parse_options_header(disposition)
        raw_name = params.get(b"name")
        if raw_name is None:
            raise WebError("bad_upload")
        name = raw_name.decode("utf-8", "replace")
        if b"filename" in params:
            if name != "file" or self.files:
                raise WebError("bad_upload")  # a second file, or a file under another name
            if not self.token_ok or self.kind is None:
                raise WebError("forbidden" if not self.token_ok else "bad_upload")
            self.files += 1
            self.filename = params[b"filename"].decode("utf-8", "replace")
            self._current = (name, True)
        else:
            if name not in ("csrf", "kind"):
                raise WebError("bad_upload")
            self._current = (name, False)

    def on_part_data(self, data, start, end):
        if self._current is None:
            return
        if self._current[1]:
            self.data += data[start:end]
            if len(self.data) > self.max_file:
                raise WebError("too_large")
        else:
            self._text += data[start:end]
            if len(self._text) > MAX_FIELD_BYTES:
                raise WebError("bad_upload")

    def on_part_end(self):
        if self._current is None:
            return
        if self._current[1]:
            self.file_done = True
            return
        value = self._text.decode("utf-8", "replace")
        if self._current[0] == "csrf":
            self.token_ok = csrf_ok(self.auth, self.request, value)
            if not self.token_ok:
                raise WebError("forbidden")
        else:
            try:
                kind = InputKind(value)
            except ValueError:
                raise WebError("bad_upload") from None
            if kind not in OFFERED_KINDS:
                raise WebError("bad_upload")
            self.kind = kind

    async def read(self) -> None:
        ctype = self.request.headers.get("content-type", "")
        mime, params = parse_options_header(ctype.encode("latin-1", "replace"))
        boundary = params.get(b"boundary")
        if mime != b"multipart/form-data" or not boundary or len(boundary) > 200:
            raise WebError("bad_upload")
        parser = MultipartParser(boundary, {
            name: getattr(self, name) for name in (
                "on_part_begin", "on_header_field", "on_header_value", "on_header_end",
                "on_headers_finished", "on_part_data", "on_part_end", "on_end")})
        try:
            async for chunk in self.request.stream():
                parser.write(chunk)
            parser.finalize()
        except MultipartParseError:
            raise WebError("bad_upload") from None
        if not self.token_ok:
            raise WebError("forbidden")
        # a body cut short (lying length, proxy, client) must never be stored as a complete file
        if not (self.ended and self.files and self.file_done) or self.kind is None:
            raise WebError("bad_upload")


async def _slot(request: Request):
    deps = deps_of(request)
    deadline = time.monotonic() + deps.config.upload_wait_seconds
    while not deps.gate.try_acquire():
        if time.monotonic() >= deadline:
            raise WebError("busy")
        await asyncio.sleep(POLL_S)
    return deps.gate


@router.post("/jobs/{job_id}/uploads")
async def upload(request: Request, job_id: str):
    deps = deps_of(request)
    check_origin(request, deps.config)
    auth = await run_in_threadpool(require_auth, request)
    await _call(deps.store.get_job, job_id, auth.user_id)  # unknown or foreign: 404 before any body is read
    header = request.headers.get(CSRF_HEADER)
    ctype = request.headers.get("content-type", "").lower()
    if header is not None and not csrf_ok(auth, request, None):
        raise WebError("forbidden")
    if header is None and not ctype.startswith("multipart/form-data"):
        raise WebError("forbidden")  # no way to carry a token
    _jobs, used = await _call(deps.store.owner_usage, auth.user_id)
    quota = deps.config.max_bytes_per_user
    declared = request.headers.get("content-length", "")
    if used >= quota or (declared.isdigit() and used + int(declared) > quota):
        raise WebError("storage_limit")  # decided before any body is read
    gate = await _slot(request)
    try:
        form = UploadForm(request, auth, deps.config.max_upload_bytes, token_ok=header is not None)
        try:
            async with asyncio.timeout(deps.config.upload_timeout_seconds):
                await form.read()
        except TimeoutError:
            raise WebError("timeout") from None
        await _call(deps.store.add_upload, job_id, auth.user_id, form.filename, form.data, form.kind,
                    max_owner_bytes=quota)  # re-checked atomically with the insert
    finally:
        gate.release()
    return RedirectResponse(f"/jobs/{job_id}", status_code=303)
