"""Security middleware, constant error pages and the request guards shared by every route.

Nothing here puts a request value, exception text or file name into a response or a log."""
import hmac
import logging
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from jinja2 import Environment
from starlette.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect, Request
from starlette.responses import HTMLResponse, RedirectResponse, Response

from .config import WebConfig
from .ratelimit import UNKNOWN_IP, RateLimiter, client_ip
from .sessions import FormTokens, Session, SessionStore
from .users import User, UserStore

log = logging.getLogger("fda_sbom.web")

MAX_FORM_BYTES = 16 * 1024
MAX_FORM_FIELDS = 32
UNSAFE = frozenset({"POST", "PUT", "PATCH", "DELETE"})
CSRF_HEADER = "x-csrf-token"

CSP = ("default-src 'none'; style-src 'self'; img-src 'self' data:; form-action 'self'; "
       "base-uri 'none'; frame-ancestors 'none'")
# The one policy a route may set for itself (the HTML report): no script, no network, sandboxed even
# if opened inline. The middleware keeps a downstream CSP only when it is exactly this string.
REPORT_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; sandbox; frame-ancestors 'none'"
PERMISSIONS = ("accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), "
               "microphone=(), payment=(), usb=()")

# key -> (status, title, message). Constant text: the only wording a client ever sees.
ERRORS = {
    "bad_request": (400, "Bad request", "The request could not be processed."),
    "bad_upload": (400, "Upload rejected", "The upload was rejected."),
    "unauthorized": (401, "Sign in required", "Please sign in to continue."),
    "forbidden": (403, "Request refused", "The request could not be verified. Reload the page and try again."),
    "not_found": (404, "Not found", "The page you asked for does not exist."),
    "method_not_allowed": (405, "Method not allowed", "This request method is not allowed here."),
    "job_finalized": (409, "Job finalized", "This job is finalized."),
    "job_limit": (409, "Job limit reached", "Job limit reached."),
    "storage_limit": (413, "Storage limit reached", "Storage limit reached."),
    "job_busy": (409, "Job busy", "This job is busy. Try again shortly."),
    "timeout": (408, "Request timeout", "The request took too long."),
    "too_large": (413, "Too large", "The request is too large."),
    "unsupported": (415, "Unsupported", "The request format is not supported."),
    "rate_limited": (429, "Too many attempts", "Too many attempts. Try again later."),
    "no_analysis_download": (409, "No analysis yet", "Run the analysis before downloading."),
    "no_analysis_final": (409, "No analysis yet", "Run the analysis before finalizing."),
    "not_analyzed": (409, "Run the analysis again", "Review changes are not part of the stored analysis. "
                     "Run the analysis again before finalizing."),
    "changed": (409, "Result changed", "The stored analysis changed while finalizing. Try again."),
    "ack_required": (400, "Acknowledgement required", "Tick the acknowledgement box to continue."),
    "result_too_large": (413, "Result too large", "This result is larger than the web app can open. "
                         "Review and exports need a smaller input (a known limit of this version)."),
    "result_unreadable": (409, "Result unreadable", "The stored analysis cannot be read. Run the analysis again."),
    "review_unreadable": (409, "Review data unreadable", "The review data cannot be read. "
                          "Reset the review from the job page."),
    "server_error": (500, "Something went wrong", "Something went wrong."),
    "busy": (503, "Server busy", "The server is busy. Try again shortly."),
}
STATUS_KEYS = {400: "bad_request", 401: "unauthorized", 403: "forbidden", 404: "not_found",
               405: "method_not_allowed", 413: "too_large", 415: "unsupported", 429: "rate_limited",
               503: "busy"}


class WebError(Exception):
    """Carries only an ERRORS key (and optional constant headers), never request data."""

    def __init__(self, key: str, headers: dict[str, str] | None = None):
        super().__init__(key)
        self.key = key
        self.headers = headers or {}


class ErrorPages:
    def __init__(self, env: Environment):
        self._env = env

    def response(self, key: str, *, ref: str | None = None, headers: dict[str, str] | None = None) -> HTMLResponse:
        status, title, message = ERRORS[key]
        html = self._env.get_template("error.html.j2").render(
            title=title, message=message, ref=ref, user=None, csrf="", allow_registration=False)
        return HTMLResponse(html, status_code=status, headers=headers)


class UploadGate:
    """Bounds in-flight upload bodies (memory). Non-blocking slots; callers poll with a deadline
    rather than parking a worker thread or binding to one event loop."""

    def __init__(self, limit: int):
        self._free = limit
        self._lock = threading.Lock()

    def try_acquire(self) -> bool:
        with self._lock:
            if self._free <= 0:
                return False
            self._free -= 1
            return True

    def release(self) -> None:
        with self._lock:
            self._free += 1


@dataclass
class WebDeps:
    config: WebConfig
    users: UserStore
    sessions: SessionStore
    form_tokens: FormTokens
    limiter: RateLimiter
    store: Any
    env: Environment
    errors: ErrorPages
    gate: UploadGate
    log_key: bytes  # subkey of the server secret for log/rate-limit email identifiers
    now: Any
    deps_factory: Any = None  # builds pipeline Dependencies for each run
    runs: Any = None  # runs.RunPool
    loads: Any = None  # UploadGate bounding full result loads (memory)
    xff_warned: float = float("-inf")  # when the last missing-X-Forwarded-For warning was logged

    @property
    def session_cookie(self) -> str:
        return "__Host-fda_session" if self.config.secure_cookies else "fda_session"

    @property
    def csrf_cookie(self) -> str:
        return "__Host-fda_csrf" if self.config.secure_cookies else "fda_csrf"


@dataclass(frozen=True)
class Auth:
    user: User
    session: Session

    @property
    def user_id(self) -> str:
        return self.user.id


def deps_of(request: Request) -> WebDeps:
    return request.app.state.deps


# --------------------------------------------------------------------- middleware

_MANAGED = {b"content-security-policy", b"x-content-type-options", b"referrer-policy", b"x-frame-options",
            b"permissions-policy", b"cross-origin-opener-policy", b"cross-origin-resource-policy",
            b"strict-transport-security", b"cache-control", b"server"}


class SecurityMiddleware:
    """Outermost layer: headers on every response (errors included), request body cap,
    unexpected exceptions turned into a constant 500 page, access log."""

    def __init__(self, app, *, config: WebConfig, errors: ErrorPages):
        self.app = app
        self.config = config
        self.errors = errors
        self.limit = config.max_request_bytes

    def _headers(self, path: str, status: int, csp: str = CSP) -> list[tuple[bytes, bytes]]:
        static_ok = path.startswith("/static/") and status in (200, 304)
        headers = {
            "content-security-policy": csp, "x-content-type-options": "nosniff",
            "referrer-policy": "no-referrer", "x-frame-options": "DENY",
            "permissions-policy": PERMISSIONS, "cross-origin-opener-policy": "same-origin",
            "cross-origin-resource-policy": "same-origin",
            "cache-control": "public, max-age=3600" if static_ok else "no-store",
        }
        if self.config.secure_cookies:
            headers["strict-transport-security"] = "max-age=31536000; includeSubDomains"
        return [(k.encode(), v.encode()) for k, v in headers.items()]

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        started = time.monotonic()
        state = {"status": 0}
        path = scope.get("path", "")

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                state["status"] = message["status"]
                own = message.get("headers", ())
                kept = [(k, v) for k, v in own if k.lower() not in _MANAGED]
                csp = next((v.decode("latin-1") for k, v in own
                            if k.lower() == b"content-security-policy" and v == REPORT_CSP.encode()), CSP)
                message = {**message, "headers": kept + self._headers(path, message["status"], csp)}
            await send(message)

        async def respond(response: Response):
            await response(scope, receive, send_wrapper)

        declared = dict(scope.get("headers", ())).get(b"content-length")
        if declared is not None:
            if not declared.isdigit():
                await respond(self.errors.response("bad_request"))
                return self._log(scope, state, started)
            if int(declared) > self.limit:
                await respond(self.errors.response("too_large"))
                return self._log(scope, state, started)

        total = 0

        async def counted_receive():
            nonlocal total
            message = await receive()
            if message["type"] == "http.request":
                total += len(message.get("body", b""))
                if total > self.limit:  # also covers a Content-Length that lies
                    raise WebError("too_large")
            return message

        try:
            await self.app(scope, counted_receive, send_wrapper)
        except ClientDisconnect:  # the client went away mid-body: nothing to answer, not an error
            state["status"] = 499
        except Exception as exc:
            ref = secrets.token_hex(6)
            log.error("unhandled error ref=%s type=%s", ref, type(exc).__name__)
            if state["status"] == 0:
                await respond(self.errors.response("server_error", ref=ref))
        self._log(scope, state, started)

    @staticmethod
    def _log(scope, state, started) -> None:
        route = scope.get("route")
        template = getattr(route, "path", "-")
        log.info("access method=%s path=%s status=%d duration_ms=%d", scope.get("method", "-"), template,
                 state["status"], int((time.monotonic() - started) * 1000))


# --------------------------------------------------------------------- handlers

def install_error_handlers(app, errors: ErrorPages) -> None:
    from fastapi.exceptions import RequestValidationError
    from starlette.exceptions import HTTPException

    async def web_error(request: Request, exc: WebError):
        if exc.key == "unauthorized" and request.method in ("GET", "HEAD"):
            return RedirectResponse("/login", status_code=303)
        return errors.response(exc.key, headers=exc.headers)

    async def http_error(request: Request, exc: HTTPException):
        key = STATUS_KEYS.get(exc.status_code, "bad_request" if exc.status_code < 500 else "server_error")
        return errors.response(key)

    async def invalid(request: Request, exc: RequestValidationError):
        return errors.response("bad_request")

    app.add_exception_handler(WebError, web_error)
    app.add_exception_handler(HTTPException, http_error)
    app.add_exception_handler(RequestValidationError, invalid)


# --------------------------------------------------------------------- guards

def check_origin(request: Request, config: WebConfig) -> None:
    """Defence in depth for state-changing requests: Origin (else Referer), when sent, must be
    this site. A request with neither is allowed: it still needs a valid CSRF token."""
    host = request.headers.get("host", "")
    expected = f"{'https' if config.secure_cookies else 'http'}://{host}".casefold()
    origin = request.headers.get("origin")
    if origin is not None:
        if origin.casefold() != expected:
            raise WebError("forbidden")
        return
    referer = request.headers.get("referer")
    if referer is not None:
        parts = urlsplit(referer)
        if f"{parts.scheme}://{parts.netloc}".casefold() != expected:
            raise WebError("forbidden")


def current_auth(request: Request) -> Auth | None:
    deps = deps_of(request)
    session = deps.sessions.lookup(request.cookies.get(deps.session_cookie))
    if session is None:
        return None
    user = deps.users.get(session.user_id)
    return Auth(user, session) if user and not user.disabled else None


def require_auth(request: Request) -> Auth:
    auth = current_auth(request)
    if auth is None:
        raise WebError("unauthorized")
    return auth


async def read_form(request: Request) -> dict[str, str]:
    """A small urlencoded body, read with a hard cap (never the whole request)."""
    ctype = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if ctype != "application/x-www-form-urlencoded":
        raise WebError("unsupported")
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_FORM_BYTES:
            raise WebError("too_large")
    try:
        pairs = parse_qsl(body.decode("latin-1"), keep_blank_values=True, errors="replace",
                          max_num_fields=MAX_FORM_FIELDS)
    except ValueError:
        raise WebError("bad_request") from None
    fields: dict[str, str] = {}
    for key, value in pairs:
        fields.setdefault(key, value)
    return fields


def _same(a: str | None, b: str) -> bool:
    return isinstance(a, str) and hmac.compare_digest(a.encode(), b.encode())


def csrf_ok(auth: Auth, request: Request, field: str | None) -> bool:
    return _same(request.headers.get(CSRF_HEADER) or field, auth.session.csrf)


async def guarded_form(request: Request, *, body: bool = True) -> tuple[Auth, dict[str, str]]:
    """Authenticated state-changing request: origin, session, then CSRF (header or field).
    No session means 401 before any body is read."""
    deps = deps_of(request)
    check_origin(request, deps.config)
    auth = await run_in_threadpool(require_auth, request)
    fields = await read_form(request) if body and request.method != "DELETE" else {}
    if not csrf_ok(auth, request, fields.get("csrf")):
        raise WebError("forbidden")
    return auth, fields


def peer_ip(request: Request) -> str:
    deps = deps_of(request)
    ip = client_ip(request.scope, deps.config)
    if ip == UNKNOWN_IP and deps.config.behind_proxy:
        now = deps.now().timestamp()
        if now - deps.xff_warned >= 60:  # at most one warning a minute
            deps.xff_warned = now
            log.warning("client address missing or unparseable behind a proxy: X-Forwarded-For")
    return ip


def render(request: Request, template: str, *, status: int = 200, auth: Auth | None = None,
           csrf: str = "", headers: dict[str, str] | None = None, **context: Any) -> HTMLResponse:
    """Render a page. Every customer string reaches the template as data and is autoescaped."""
    deps = deps_of(request)
    if auth is not None:
        csrf = auth.session.csrf
    html = deps.env.get_template(template).render(
        user=auth.user if auth else None, csrf=csrf, allow_registration=deps.config.allow_registration,
        **context)
    return HTMLResponse(html, status_code=status, headers=headers)
