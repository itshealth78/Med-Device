import hashlib
import hmac
import logging
import math
import unicodedata

from fastapi import APIRouter, Request
from starlette.concurrency import run_in_threadpool
from starlette.responses import RedirectResponse, Response

from .ratelimit import UNKNOWN_IP
from .security import (WebError, check_origin, current_auth, deps_of, guarded_form, peer_ip, read_form,
                       render)
from .users import normalize_email, password_problem

log = logging.getLogger("fda_sbom.web")
router = APIRouter()

LOGIN_FAILED = "Email or password is incorrect."
REGISTER_MESSAGES = {
    "email": "Enter a valid email address.",
    "length": "Passwords must be 12 to 128 characters.",
    "common": "Choose a less common password.",
}


def _email_hash(request: Request, raw: str) -> str:
    """Log and rate-limit identity for an address: HMAC keyed by a subkey of the server secret, so
    it cannot be guessed offline from candidate addresses (or from a password typed in the field)."""
    folded = unicodedata.normalize("NFKC", raw).casefold().strip()[:300]
    return hmac.new(deps_of(request).log_key, folded.encode(), hashlib.sha256).hexdigest()[:16]


def _presession(request: Request):
    """(csrf field for the form, cookie value to set or None). Reuses a still-valid cookie."""
    deps = deps_of(request)
    cookie = request.cookies.get(deps.csrf_cookie)
    if deps.form_tokens.valid(cookie):
        return deps.form_tokens.field(cookie), None
    cookie = deps.form_tokens.new_cookie()
    return deps.form_tokens.field(cookie), cookie


def _set_cookie(response: Response, name: str, value: str, request: Request, *, max_age: int) -> None:
    response.set_cookie(name, value, max_age=max_age, path="/", httponly=True,
                        secure=deps_of(request).config.secure_cookies, samesite="lax")


def _clear_cookie(response: Response, name: str, request: Request) -> None:
    response.delete_cookie(name, path="/", httponly=True, secure=deps_of(request).config.secure_cookies,
                           samesite="lax")


def _form_page(request: Request, template: str, *, status: int = 200, **ctx):
    field, new_cookie = _presession(request)
    response = render(request, template, status=status, csrf=field, **ctx)
    if new_cookie:
        _set_cookie(response, deps_of(request).csrf_cookie, new_cookie, request, max_age=3600)
    return response


def _presession_form(request: Request, fields: dict[str, str]) -> None:
    deps = deps_of(request)
    if not deps.form_tokens.check(request.cookies.get(deps.csrf_cookie), fields.get("csrf")):
        raise WebError("forbidden")


def _blocked(*waits) -> None:
    wait = max((w for w in waits if w is not None), default=None)
    if wait is not None:
        raise WebError("rate_limited", {"Retry-After": str(max(1, math.ceil(wait)))})


@router.get("/")
async def index(request: Request):
    auth = await run_in_threadpool(current_auth, request)
    return RedirectResponse("/jobs" if auth else "/login", status_code=303)


@router.get("/login")
async def login_page(request: Request):
    return _form_page(request, "login.html.j2", error=None)


@router.post("/login")
async def login(request: Request):
    deps = deps_of(request)
    check_origin(request, deps.config)
    fields = await read_form(request)
    _presession_form(request, fields)
    email, password = fields.get("email", ""), fields.get("password", "")
    ip = peer_ip(request)
    # unknown client address: the per-account bucket must not be fresh for every request
    pair = _email_hash(request, email) if ip == UNKNOWN_IP else f"{ip}|{_email_hash(request, email)}"
    # reserve both tokens atomically BEFORE the slow password check: concurrent attempts cannot all pass
    _blocked(deps.limiter.reserve((deps.limiter.login_pair, pair), (deps.limiter.login_ip, ip)))
    user = await run_in_threadpool(deps.users.authenticate, email, password)
    if user is None:  # the reservation stands: a failure costs one token from each
        log.info("auth event=login_failed email_hash=%s", _email_hash(request, email))
        return _form_page(request, "login.html.j2", status=401, error=LOGIN_FAILED)
    deps.limiter.login_pair.reset(pair)  # success refunds the pair and the IP token
    deps.limiter.login_ip.refund(ip)
    await run_in_threadpool(deps.sessions.delete, request.cookies.get(deps.session_cookie))  # rotate
    token = await run_in_threadpool(deps.sessions.create, user.id)
    log.info("auth event=login_ok user=%s", user.id)
    response = RedirectResponse("/jobs", status_code=303)
    _set_cookie(response, deps.session_cookie, token, request,
                max_age=deps.config.session_absolute_hours * 3600)
    _clear_cookie(response, deps.csrf_cookie, request)
    return response


@router.post("/logout")
async def logout(request: Request):
    deps = deps_of(request)
    auth, _ = await guarded_form(request)
    await run_in_threadpool(deps.sessions.delete, request.cookies.get(deps.session_cookie))
    log.info("auth event=logout user=%s", auth.user_id)
    response = RedirectResponse("/login", status_code=303)
    _clear_cookie(response, deps.session_cookie, request)
    return response


def _registration_open(request: Request) -> None:
    if not deps_of(request).config.allow_registration:
        raise WebError("not_found")


@router.get("/register")
async def register_page(request: Request):
    _registration_open(request)
    return _form_page(request, "register.html.j2", error=None)


@router.post("/register")
async def register(request: Request):
    deps = deps_of(request)
    _registration_open(request)
    check_origin(request, deps.config)
    fields = await read_form(request)
    _presession_form(request, fields)
    email, password = fields.get("email", ""), fields.get("password", "")
    ip, email_key = peer_ip(request), _email_hash(request, email)
    _blocked(deps.limiter.reserve((deps.limiter.register_ip, ip), (deps.limiter.register_email, email_key)))
    normalized = normalize_email(email)
    problem = "email" if normalized is None else password_problem(password, normalized)
    if problem:
        return _form_page(request, "register.html.j2", status=400, error=REGISTER_MESSAGES[problem])
    user_id = await run_in_threadpool(deps.users.create_user, email, password)
    log.info("auth event=%s email_hash=%s", "registered" if user_id else "register_duplicate", email_key)
    return render(request, "registered.html.j2")
