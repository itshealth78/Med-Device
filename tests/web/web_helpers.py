import re
import sqlite3
import uuid
from contextlib import closing
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

PASSWORD = "correct horse battery"
CSRF_RE = re.compile(r'name="csrf" value="([0-9a-f]+)"')
SESSION = "__Host-fda_session"
T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)


class Clock:
    def __init__(self):
        self.t = T0

    def __call__(self):
        return self.t

    def advance(self, **kw):
        self.t += timedelta(**kw)


def new_client(app, *, base_url="https://testserver") -> TestClient:
    return TestClient(app, base_url=base_url, follow_redirects=False)


def page_csrf(client, path) -> str:
    r = client.get(path)
    assert r.status_code == 200, (path, r.status_code)
    return CSRF_RE.search(r.text).group(1)


def register(client, email, password=PASSWORD):
    token = page_csrf(client, "/register")
    return client.post("/register", data={"csrf": token, "email": email, "password": password})


def login(client, email, password=PASSWORD):
    token = page_csrf(client, "/login")
    return client.post("/login", data={"csrf": token, "email": email, "password": password})


_HASH = []


def add_user(app, email="alice@example.com") -> str:
    """Insert an account directly with a hash computed once per test run (the real hashing
    path is covered in test_auth); the password is PASSWORD."""
    from argon2 import PasswordHasher
    if not _HASH:
        _HASH.append(PasswordHasher(time_cost=3, memory_cost=64 * 1024, parallelism=2).hash(PASSWORD))
    users = app.state.deps.users
    uid = uuid.uuid4().hex
    sql(app, "INSERT INTO users (id, email_normalized, display_email, password_hash, created)"
        " VALUES (?, ?, ?, ?, ?)", uid, email.casefold(), email, _HASH[0], users.epoch(), write=True)
    return uid


def signed_in(app, email="alice@example.com", **kw) -> TestClient:
    """A client holding a live session for a fresh account, without going through /login."""
    uid = add_user(app, email)
    client = new_client(app, **kw)
    client.cookies.set(app.state.deps.session_cookie, app.state.deps.sessions.create(uid))
    return client


def new_job(client, name="Pump X", version="1.0") -> str:
    r = client.post("/jobs", data={"csrf": page_csrf(client, "/jobs/new"),
                                   "device_name": name, "build_version": version})
    assert r.status_code == 303, r.status_code
    return r.headers["location"].rsplit("/", 1)[1]


def multipart(parts, boundary="XBOUNDARYX") -> tuple[bytes, dict]:
    """parts: (name, filename | None, content bytes); raw so hostile file names pass untouched."""
    out = b""
    for name, filename, content in parts:
        disp = f'form-data; name="{name}"'
        if filename is not None:
            disp += f'; filename="{filename}"'
        out += f"--{boundary}\r\nContent-Disposition: {disp}\r\n\r\n".encode() + content + b"\r\n"
    out += f"--{boundary}--\r\n".encode()
    return out, {"content-type": f"multipart/form-data; boundary={boundary}"}


def upload(client, job_id, filename="bom.txt", content=b"flask==3.0\n", kind="manifest",
           token=None, extra=()):
    token = token or page_csrf(client, f"/jobs/{job_id}")
    body, headers = multipart([("csrf", None, token.encode()), ("kind", None, kind.encode()),
                               ("file", filename, content), *extra])
    return client.post(f"/jobs/{job_id}/uploads", content=body, headers=headers)


def sql(app, statement, *args, write=False):
    """Run SQL against users.sqlite3 and close the connection."""
    with closing(sqlite3.connect(app.state.deps.users.path)) as conn:
        rows = conn.execute(statement, args).fetchall()
        if write:
            conn.commit()
        return rows


def more_clients(app, email, count) -> list[TestClient]:
    """`count` independent sessions for an existing account (one TestClient is not shared across threads)."""
    uid = sql(app, "SELECT id FROM users WHERE email_normalized = ?", email.casefold())[0][0]
    clients = []
    for _ in range(count):
        c = new_client(app)
        c.cookies.set(app.state.deps.session_cookie, app.state.deps.sessions.create(uid))
        clients.append(c)
    return clients


def race(count, fn):
    """Run fn(i) on `count` threads released together; results in order."""
    import threading
    barrier = threading.Barrier(count)
    out = [None] * count

    def go(i):
        barrier.wait()
        out[i] = fn(i)

    threads = [threading.Thread(target=go, args=(i,)) for i in range(count)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    return out
