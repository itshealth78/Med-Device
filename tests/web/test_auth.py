import hashlib
import re
import stat

import pytest

from fda_sbom.web.app import create_app
from fda_sbom.web.config import WebConfig
from web_helpers import add_user, sql, PASSWORD, SESSION, login, new_client, new_job, page_csrf, register, signed_in

EMAIL = "alice@example.com"


def test_register_login_logout_happy_path(app, client):
    r = register(client, EMAIL)
    assert r.status_code == 200
    assert "If this address can be registered, you can now sign in" in r.text
    r = login(client, EMAIL)
    assert (r.status_code, r.headers["location"]) == (303, "/jobs")
    assert EMAIL in client.get("/jobs").text
    token = page_csrf(client, "/jobs")
    r = client.post("/logout", data={"csrf": token})
    assert (r.status_code, r.headers["location"]) == (303, "/login")
    assert client.get("/jobs").status_code == 303


def test_wrong_password_and_unknown_email_look_identical(app, client):
    add_user(app, EMAIL)
    wrong = login(client, EMAIL, "not the password!")
    unknown = login(client, "nobody@example.com", PASSWORD)
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.text == unknown.text
    assert "Email or password is incorrect" in wrong.text


def test_disabled_account_fails_like_a_wrong_password(app, client):
    uid = add_user(app, EMAIL)
    app.state.deps.users.set_disabled(uid, True)
    disabled = login(client, EMAIL)
    wrong = login(client, "nobody@example.com")
    assert (disabled.status_code, disabled.text) == (wrong.status_code, wrong.text)


def test_registering_an_existing_email_gives_the_same_page(app, client):
    fresh = register(client, EMAIL)
    again = register(client, EMAIL.upper())
    assert (again.status_code, again.text) == (fresh.status_code, fresh.text)
    count = sql(app, "SELECT COUNT(*) FROM users")[0][0]
    assert count == 1


def test_password_length_bounds(app, client):
    short = register(client, "a@example.com", "x" * 11)
    assert short.status_code == 400 and "12 to 128 characters" in short.text
    assert register(client, "b@example.com", "x1" * 6).status_code == 200
    assert register(client, "c@example.com", "y1" * 64).status_code == 200
    long = register(client, "d@example.com", "y1" * 64 + "y")
    assert long.status_code == 400 and "12 to 128 characters" in long.text
    users = sql(app, "SELECT email_normalized FROM users ORDER BY 1")
    assert users == [("b@example.com",), ("c@example.com",)]


def test_common_password_is_rejected(client):
    r = register(client, "a@example.com", "Password1234")
    assert r.status_code == 400 and "less common password" in r.text


def test_password_equal_to_the_email_local_part_is_rejected(client):
    r = register(client, "alexanderthegreat@example.com", "AlexanderTheGreat")
    assert r.status_code == 400 and "less common password" in r.text


def test_stored_hash_is_argon2id_and_the_password_is_not_stored(app, client):
    register(client, EMAIL, "unmistakable passphrase 9")
    ((stored,),) = sql(app, "SELECT password_hash FROM users")
    assert stored.startswith("$argon2id$v=19$m=65536,t=3,p=2$")
    raw = b"".join(p.read_bytes() for p in app.state.deps.users.path.parent.glob("users.sqlite3*"))
    assert b"unmistakable passphrase 9" not in raw


def test_login_rehashes_a_hash_with_weaker_parameters(app, client):
    from argon2 import PasswordHasher
    weak = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1).hash(PASSWORD)
    add_user(app, EMAIL)
    sql(app, "UPDATE users SET password_hash = ?", weak, write=True)
    assert login(client, EMAIL).status_code == 303
    ((stored,),) = sql(app, "SELECT password_hash FROM users")
    assert stored.startswith("$argon2id$v=19$m=65536,t=3,p=2$")


def test_unknown_email_still_runs_a_password_verification(app, client, monkeypatch):
    from argon2 import PasswordHasher
    calls = []
    real = PasswordHasher.verify
    monkeypatch.setattr(PasswordHasher, "verify", lambda self, h, p: calls.append(h) or real(self, h, p))
    login(client, "nobody@example.com")
    assert len(calls) == 1 and calls[0].startswith("$argon2id$")


def test_login_rotates_the_session_id(app):
    add_user(app, EMAIL)
    client = new_client(app)
    login(client, EMAIL)
    old = client.cookies[SESSION]
    login(client, EMAIL)
    new = client.cookies[SESSION]
    assert new != old
    stale = new_client(app)
    stale.cookies.set(SESSION, old)
    assert stale.get("/jobs").status_code == 303
    assert client.get("/jobs").status_code == 200


def test_logout_deletes_the_server_row_and_clears_the_cookie(app):
    client = signed_in(app)
    assert sql(app, "SELECT COUNT(*) FROM sessions")[0][0] == 1
    r = client.post("/logout", data={"csrf": page_csrf(client, "/jobs")})
    assert sql(app, "SELECT COUNT(*) FROM sessions")[0][0] == 0
    cookie = r.headers["set-cookie"]
    assert cookie.startswith(f'{SESSION}=""') or cookie.startswith(f"{SESSION}=;")
    assert "Max-age=0" in cookie or "Max-Age=0" in cookie


def test_session_idle_expiry_uses_the_injected_clock(app, clock):
    client = signed_in(app)
    clock.advance(minutes=59)
    assert client.get("/jobs").status_code == 200
    clock.advance(minutes=59)
    assert client.get("/jobs").status_code == 200  # activity slides the idle window
    clock.advance(minutes=61)
    assert client.get("/jobs").status_code == 303


def test_session_absolute_expiry_ignores_activity(app, clock):
    client = signed_in(app)
    for _ in range(23):  # 11.5 hours of activity every 30 minutes
        clock.advance(minutes=30)
        assert client.get("/jobs").status_code == 200
    clock.advance(minutes=31)
    assert client.get("/jobs").status_code == 303


def test_only_the_sha256_of_the_token_is_stored(app):
    client = signed_in(app)
    token = client.cookies[SESSION]
    raw = b"".join(p.read_bytes() for p in app.state.deps.users.path.parent.glob("users.sqlite3*"))
    assert token.encode() not in raw
    ((stored,),) = sql(app, "SELECT token_hash FROM sessions")
    assert stored == hashlib.sha256(token.encode()).hexdigest()


def _cookie_attrs(response, name):
    """The attributes of one Set-Cookie header, found by cookie name (never a joined string)."""
    (line,) = [c for c in response.headers.get_list("set-cookie") if c.startswith(f"{name}=")]
    parts = [p.strip() for p in line.split(";")]
    return parts[0], {p.split("=")[0].lower(): (p.partition("=")[2] or True) for p in parts[1:]}


def test_session_cookie_attributes(app):
    add_user(app, EMAIL)
    r = login(new_client(app), EMAIL)
    head, attrs = _cookie_attrs(r, SESSION)
    assert head.startswith(f"{SESSION}=") and len(head) > 40
    assert attrs["httponly"] is True and attrs["secure"] is True
    assert attrs["samesite"].lower() == "lax" and attrs["path"] == "/"
    assert "domain" not in attrs
    assert attrs["max-age"] == str(12 * 3600)


def test_pre_session_csrf_cookie_attributes(app):
    r = new_client(app).get("/login")
    head, attrs = _cookie_attrs(r, "__Host-fda_csrf")
    assert attrs["httponly"] is True and attrs["secure"] is True
    assert attrs["samesite"].lower() == "lax" and attrs["path"] == "/" and "domain" not in attrs
    assert attrs["max-age"] == "3600"


def test_dev_mode_uses_the_unprefixed_insecure_cookie(tmp_path, clock):
    app = create_app(WebConfig(data_dir=tmp_path / "d", secure_cookies=False), now=clock)
    add_user(app, EMAIL)
    r = login(new_client(app, base_url="http://testserver"), EMAIL)
    head, attrs = _cookie_attrs(r, "fda_session")
    assert head.startswith("fda_session=")
    assert "secure" not in attrs and attrs["httponly"] is True and attrs["path"] == "/"
    assert attrs["samesite"].lower() == "lax" and "domain" not in attrs


def test_eleventh_session_evicts_the_oldest(app, clock):
    uid = add_user(app, EMAIL)
    sessions = app.state.deps.sessions
    tokens = []
    for _ in range(11):
        tokens.append(sessions.create(uid))
        clock.advance(seconds=1)
    assert sessions.lookup(tokens[0]) is None
    assert all(sessions.lookup(t) for t in tokens[1:])
    assert sql(app, "SELECT COUNT(*) FROM sessions")[0][0] == 10


def test_sessions_created_in_the_same_second_evict_in_creation_order(app):
    uid = add_user(app, EMAIL)
    sessions = app.state.deps.sessions
    tokens = [sessions.create(uid) for _ in range(11)]  # the clock never moves
    assert sessions.lookup(tokens[0]) is None and sessions.lookup(tokens[1])


def test_disabling_a_user_kills_the_existing_session(app):
    client = signed_in(app)
    ((uid,),) = sql(app, "SELECT id FROM users")
    app.state.deps.users.set_disabled(uid, True)
    assert client.get("/jobs").status_code == 303


def test_user_database_and_key_file_permissions(app):
    path = app.state.deps.users.path
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE((path.parent / "secret.key").stat().st_mode) == 0o600


def test_user_id_not_email_owns_jobs(app):
    client = signed_in(app)
    job = new_job(client)
    ((uid,),) = sql(app, "SELECT id FROM users")
    assert app.state.deps.store.get_job(job, uid).owner_id == uid
    assert re.fullmatch(r"[0-9a-f]{32}", uid)


@pytest.mark.parametrize("email", [
    "stra\u00dfe@example.com",  # NFKC/casefold would turn this into strasse@
    "\ufb03@example.com",  # ffi ligature
    "\uff41lice@example.com",  # fullwidth a
    "alice@exa\u00e4mple.com",  # raw IDN domain: punycode only
    "alice@example.com\u200b",
    "alice@@example.com",
    "alice smith@example.com",
])
def test_emails_that_normalization_would_change_are_rejected(client, app, email):
    r = register(client, email)
    assert r.status_code == 400 and "valid email address" in r.text
    assert sql(app, "SELECT COUNT(*) FROM users")[0][0] == 0


def test_punycode_domains_and_case_are_accepted_and_folded(client, app):
    assert register(client, "Alice.Smith@Xn--Bcher-kva.Example").status_code == 200
    assert sql(app, "SELECT email_normalized FROM users") == [("alice.smith@xn--bcher-kva.example",)]


def test_logout_logs_the_user_id_only(app, caplog):
    import logging
    client = signed_in(app)
    uid = sql(app, "SELECT id FROM users")[0][0]
    with caplog.at_level(logging.INFO, logger="fda_sbom.web"):
        client.post("/logout", data={"csrf": page_csrf(client, "/jobs")})
    assert f"auth event=logout user={uid}" in [r.getMessage() for r in caplog.records]
