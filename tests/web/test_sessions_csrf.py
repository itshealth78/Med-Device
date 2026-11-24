import hashlib
import hmac
import re

import pytest

from fda_sbom.jobs import JobStore
from fda_sbom.web import routes_auth, routes_jobs, routes_review
from fda_sbom.web.app import create_app
from fda_sbom.web.config import WebConfig
from web_helpers import sql, PASSWORD, SESSION, login, new_client, new_job, page_csrf, register, signed_in

UNSAFE = {"POST", "PUT", "PATCH", "DELETE"}


def _job_count(app):
    return len(app.state.deps.store.list_jobs(_uid(app)))


def _uid(app):
    return sql(app, "SELECT id FROM users ORDER BY created LIMIT 1")[0][0]


def _create(client, token, **headers):
    return client.post("/jobs", data={"csrf": token, "device_name": "Pump", "build_version": "1"},
                       headers=headers)


def test_post_without_a_token_is_refused(app):
    client = signed_in(app)
    r = client.post("/jobs", data={"device_name": "Pump", "build_version": "1"})
    assert r.status_code == 403
    assert _job_count(app) == 0


def test_post_with_a_wrong_token_is_refused(app):
    client = signed_in(app)
    r = _create(client, "0" * 64)
    assert r.status_code == 403 and _job_count(app) == 0


def test_token_from_another_session_is_refused(app):
    client = signed_in(app)
    other = signed_in(app, "bob@example.com")
    assert _create(client, page_csrf(other, "/jobs/new")).status_code == 403
    assert _job_count(app) == 0


def test_valid_token_is_accepted(app):
    client = signed_in(app)
    assert _create(client, page_csrf(client, "/jobs/new")).status_code == 303
    assert _job_count(app) == 1


def test_token_is_an_hmac_of_the_session_secret_and_hashed_id(app):
    client = signed_in(app)
    ((token_hash, secret),) = sql(app, "SELECT token_hash, csrf_secret FROM sessions")
    expected = hmac.new(bytes.fromhex(secret), token_hash.encode(), hashlib.sha256).hexdigest()
    assert page_csrf(client, "/jobs/new") == expected
    assert hashlib.sha256(client.cookies[SESSION].encode()).hexdigest() == token_hash


def test_token_is_accepted_in_the_header_for_api_clients(app):
    client = signed_in(app)
    job = new_job(client)
    token = page_csrf(client, "/jobs/new")
    assert client.delete(f"/jobs/{job}").status_code == 403
    assert client.delete(f"/jobs/{job}", headers={"X-CSRF-Token": token}).status_code == 204


@pytest.mark.parametrize("path", ["/login", "/register"])
def test_pre_session_forms_need_the_signed_cookie_and_matching_field(app, clock, path):
    client = new_client(app)
    body = {"email": "a@example.com", "password": PASSWORD}
    token = page_csrf(client, path)
    assert client.post(path, data=body).status_code == 403  # no field
    assert client.post(path, data={**body, "csrf": "0" * 64}).status_code == 403  # wrong field
    cookie = client.cookies["__Host-fda_csrf"]
    client.cookies.delete("__Host-fda_csrf")
    client.cookies.set("__Host-fda_csrf", cookie[:-2] + ("aa" if cookie[-2:] != "aa" else "bb"))
    assert client.post(path, data={**body, "csrf": token}).status_code == 403  # forged cookie
    client.cookies.delete("__Host-fda_csrf")
    client.cookies.set("__Host-fda_csrf", cookie)
    clock.advance(hours=2)
    assert client.post(path, data={**body, "csrf": token}).status_code == 403  # expired
    clock.advance(hours=-2)
    assert client.post(path, data={**body, "csrf": token}).status_code != 403


def test_pre_session_form_without_any_cookie_is_refused(app):
    token = page_csrf(new_client(app), "/login")
    r = new_client(app).post("/login", data={"csrf": token, "email": "a@example.com", "password": PASSWORD})
    assert r.status_code == 403


def test_mismatched_origin_is_refused_even_with_a_valid_token(app):
    client = signed_in(app)
    token = page_csrf(client, "/jobs/new")
    assert _create(client, token, Origin="https://evil.example").status_code == 403
    assert _create(client, token, Origin="null").status_code == 403
    assert _job_count(app) == 0
    assert _create(client, token, Origin="https://testserver").status_code == 303


def test_mismatched_referer_is_refused_when_origin_is_absent(app):
    client = signed_in(app)
    token = page_csrf(client, "/jobs/new")
    assert _create(client, token, Referer="https://evil.example/x").status_code == 403
    assert _create(client, token, Referer="https://testserver/jobs/new").status_code == 303


def test_get_requests_never_change_state(app, monkeypatch):
    client = signed_in(app)
    job = new_job(client)
    calls = []
    for name in ("create_job", "add_upload", "delete_job", "begin_run", "finalize_job"):
        monkeypatch.setattr(JobStore, name, lambda *a, _n=name, **k: calls.append(_n))
    for path in ("/", "/jobs", "/jobs/new", f"/jobs/{job}", "/login", "/register", "/nothing"):
        client.get(path)
    assert calls == []
    assert _job_count(app) == 1


def test_every_state_changing_route_enforces_the_token(app):
    client = signed_in(app)
    job = new_job(client)
    seen = 0
    for route in routes_auth.router.routes + routes_jobs.router.routes + routes_review.router.routes:
        methods = UNSAFE & set(route.methods)
        for method in methods:
            seen += 1
            path = re.sub(r"\{(?!job_id)[^}]+\}", "x", route.path.replace("{job_id}", job))
            r = client.request(method, path, data={"device_name": "x"})
            assert r.status_code == 403, (method, route.path, r.status_code)
    assert seen >= 14
    assert _job_count(app) == 1


def test_secret_key_is_created_once_and_reused(tmp_path, clock):
    cfg = WebConfig(data_dir=tmp_path / "d")
    create_app(cfg, now=clock)
    first = (cfg.data_dir / "secret.key").read_bytes()
    create_app(cfg, now=clock)
    assert (cfg.data_dir / "secret.key").read_bytes() == first and len(first) == 32


def _raw(app, method, path, headers, body=b""):
    """Raw ASGI request, so cookie bytes that no HTTP client library would send can be used."""
    import asyncio
    out = {}
    sent = []

    async def receive():
        if sent:
            return {"type": "http.disconnect"}
        sent.append(1)
        return {"type": "http.request", "body": body, "more_body": False}

    async def send(message):
        if message["type"] == "http.response.start":
            out["status"] = message["status"]

    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method,
             "path": path, "raw_path": path.encode(), "query_string": b"", "scheme": "https",
             "headers": [(b"host", b"testserver"), *headers], "client": ("peer", 1),
             "server": ("testserver", 443), "root_path": ""}
    asyncio.run(app(scope, receive, send))
    return out["status"]


@pytest.mark.parametrize("path", ["/login", "/register"])
def test_non_ascii_pre_session_values_are_refused_never_a_500(app, path):
    form = (b"content-type", b"application/x-www-form-urlencoded")
    token = page_csrf(new_client(app), path)
    for cookie in (b"\xe9.1.\xe9", b"abc.\xb2.def", b"x" * 500):
        header = (b"cookie", b"__Host-fda_csrf=" + cookie)
        assert _raw(app, "GET", path, [header]) == 200  # an unusable cookie is simply replaced
        body = b"csrf=" + token.encode() + b"&email=a%40example.com&password=x"
        assert _raw(app, "POST", path, [header, form], body) == 403
    client = new_client(app)
    page_csrf(client, path)
    for field in ("%C3%A9" * 10, "%D9%A1" * 64, token + "%C3%A9"):
        r = client.post(path, content=f"csrf={field}&email=a%40example.com&password=x".encode(),
                        headers={"content-type": "application/x-www-form-urlencoded"})
        assert r.status_code == 403


def test_last_seen_is_written_at_most_once_a_minute(app, clock):
    client = signed_in(app)
    seen = lambda: sql(app, "SELECT last_seen FROM sessions")[0][0]  # noqa: E731
    start = seen()
    clock.advance(seconds=30)
    client.get("/jobs")
    assert seen() == start
    clock.advance(seconds=31)
    client.get("/jobs")
    assert seen() == start + 61


def test_a_session_lookup_does_not_wait_for_the_database_write_lock(app):
    import threading
    import time
    client = signed_in(app)
    held, release = threading.Event(), threading.Event()

    def hold():
        with app.state.deps.users.conn(write=True):
            held.set()
            release.wait(10)

    t = threading.Thread(target=hold)
    t.start()
    held.wait(5)
    started = time.monotonic()
    try:
        assert client.get("/jobs/new").status_code == 200  # read-only: the lock is not needed
        assert time.monotonic() - started < 2
    finally:
        release.set()
        t.join()
