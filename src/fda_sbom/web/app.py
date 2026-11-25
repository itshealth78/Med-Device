import hashlib
import hmac
import logging
from collections.abc import Callable
from contextlib import asynccontextmanager
from datetime import datetime, timedelta
from pathlib import Path

from fastapi import FastAPI
from jinja2 import Environment, FileSystemLoader, StrictUndefined, select_autoescape
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.staticfiles import StaticFiles

from ..jobs import JobStore
from ..jobs.store import utc_now
from . import routes_auth, routes_jobs, routes_review
from .config import WebConfig
from .ratelimit import RateLimiter
from .runs import RunPool, production_factory
from .security import (ErrorPages, SecurityMiddleware, UploadGate, WebDeps, install_error_handlers)
from .sessions import FormTokens, SessionStore, load_secret_key
from .users import UserStore

HERE = Path(__file__).parent
log = logging.getLogger("fda_sbom.web")


def create_app(config: WebConfig, *, store: JobStore | None = None, deps_factory: Callable | None = None,
               now: Callable[[], datetime] = utc_now) -> FastAPI:
    """Build the application from explicit dependencies; no module-level state. Raises
    ConfigError (constant text) for an unsafe configuration, e.g. no trusted hosts.

    Deploy with `uvicorn --no-server-header --no-access-log` (the app logs its own constant access
    line; uvicorn's would carry raw paths) behind TLS, one process (rate limits are in-process)."""
    config.validate()
    if config.allow_registration:
        log.warning("registration enabled without email verification")
    store = store or JobStore(config.data_dir, now=now, max_upload_bytes=config.max_upload_bytes)
    users = UserStore(config.data_dir, now=now)
    secret = load_secret_key(config.data_dir)
    env = Environment(loader=FileSystemLoader(HERE / "templates"), undefined=StrictUndefined,
                      autoescape=select_autoescape(enabled_extensions=("j2",), default=True,
                                                   default_for_string=True))
    errors = ErrorPages(env)
    factory = deps_factory or production_factory(config)
    # Before the pool exists, with no run alive in this process: a killed process (SIGTERM) leaves run locks
    # behind. Single process on this data dir (as the in-process rate limiter already requires).
    released = store.release_orphaned_runs()
    if released:
        log.warning("released %d orphaned run lock(s) from a previous process", released)
    runs = RunPool(store, factory, config.concurrent_runs)

    @asynccontextmanager
    async def lifespan(_app):
        yield
        runs.shutdown()  # cancel_futures: nothing queues (a run needs a free worker), running ones finish

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False, lifespan=lifespan)
    app.state.deps = WebDeps(
        config=config, users=users,
        sessions=SessionStore(users, idle=timedelta(minutes=config.session_idle_minutes),
                              absolute=timedelta(hours=config.session_absolute_hours)),
        form_tokens=FormTokens(secret, now), log_key=hmac.new(secret, b"log-email-v1", hashlib.sha256).digest(),
        limiter=RateLimiter(config, now), store=store, env=env, errors=errors,
        gate=UploadGate(config.concurrent_uploads), now=now, deps_factory=factory, runs=runs,
        loads=UploadGate(config.concurrent_result_loads))
    app.include_router(routes_auth.router)
    app.include_router(routes_jobs.router)
    app.include_router(routes_review.router)
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
    install_error_handlers(app, errors)
    # last added is outermost: security headers wrap the host check, and both wrap the routes
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=list(config.trusted_hosts))
    app.add_middleware(SecurityMiddleware, config=config, errors=errors)
    return app
