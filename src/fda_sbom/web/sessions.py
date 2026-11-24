"""Server-side sessions, CSRF tokens and the signed pre-session form token.

Only sha256(session token) is stored. The CSRF token for a session is
HMAC-SHA256(csrf_secret, token_hash): the per-session secret never leaves the server."""
import hashlib
import hmac
import os
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from .users import UserStore

MAX_SESSIONS = 10
TOKEN_MAX = 64  # token_urlsafe(32) is 43 characters
KEY_BYTES = 32
TOUCH_S = 60
PRESESSION_TTL_S = 3600
KEY_ERROR = "secret key unavailable"


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


@dataclass(frozen=True)
class Session:
    user_id: str
    token_hash: str
    csrf: str  # the token a form must echo back


class SessionStore:
    def __init__(self, users: UserStore, *, idle: timedelta, absolute: timedelta, max_sessions: int = MAX_SESSIONS):
        self._users = users
        self._idle = int(idle.total_seconds())
        self._abs = int(absolute.total_seconds())
        self._max = max_sessions

    @staticmethod
    def _csrf(secret_hex: str, token_hash: str) -> str:
        return hmac.new(bytes.fromhex(secret_hex), token_hash.encode(), hashlib.sha256).hexdigest()

    def create(self, user_id: str) -> str:
        """A new session (never reuses an id: login rotates). Returns the cookie token. Expired
        sessions are purged and the user's oldest sessions evicted beyond the cap."""
        token = secrets.token_urlsafe(32)
        now = self._users.epoch()
        with self._users.conn(write=True) as conn:
            conn.execute("DELETE FROM sessions WHERE expires_abs <= ? OR expires_idle <= ?", (now, now))
            conn.execute(
                "DELETE FROM sessions WHERE user_id = ? AND token_hash NOT IN ("
                " SELECT token_hash FROM sessions WHERE user_id = ? ORDER BY created DESC, rowid DESC LIMIT ?)",
                (user_id, user_id, self._max - 1))
            conn.execute(
                "INSERT INTO sessions (token_hash, user_id, created, last_seen, expires_idle, expires_abs,"
                " csrf_secret) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (hash_token(token), user_id, now, now, now + self._idle, now + self._abs,
                 secrets.token_hex(32)))
        return token

    def lookup(self, token: str | None) -> Session | None:
        """The live session for a cookie token, extending the idle window; None when unknown,
        expired or the user is disabled (expired rows are deleted)."""
        if not isinstance(token, str) or not 0 < len(token) <= TOKEN_MAX:
            return None
        digest = hash_token(token)
        now = self._users.epoch()
        with self._users.conn() as conn:  # a plain read: no write lock on the common path
            row = conn.execute(
                "SELECT s.user_id, s.csrf_secret, s.last_seen, s.expires_idle, s.expires_abs, u.disabled"
                " FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?", (digest,)).fetchone()
        if row is None:
            return None
        if now >= row["expires_idle"] or now >= row["expires_abs"] or row["disabled"]:
            with self._users.conn(write=True) as conn:
                conn.execute("DELETE FROM sessions WHERE token_hash = ?", (digest,))
            return None
        if now - row["last_seen"] > TOUCH_S:  # slide the idle window at most once a minute
            with self._users.conn(write=True) as conn:
                conn.execute("UPDATE sessions SET last_seen = ?, expires_idle = ? WHERE token_hash = ?",
                             (now, min(now + self._idle, row["expires_abs"]), digest))
        return Session(row["user_id"], digest, self._csrf(row["csrf_secret"], digest))

    def delete(self, token: str | None) -> None:
        if isinstance(token, str) and 0 < len(token) <= TOKEN_MAX:
            with self._users.conn(write=True) as conn:
                conn.execute("DELETE FROM sessions WHERE token_hash = ?", (hash_token(token),))

    def delete_all(self, user_id: str) -> None:
        with self._users.conn(write=True) as conn:
            conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))


class FormTokens:
    """CSRF for forms shown before a session exists (login, register): a signed, short-lived
    cookie value and a form field derived from it with the server key (double submit)."""

    def __init__(self, key: bytes, now: Callable[[], datetime]):
        self._key = key
        self._now = now

    def _mac(self, purpose: str, value: str) -> str:
        return hmac.new(self._key, f"{purpose}|{value}".encode(), hashlib.sha256).hexdigest()

    def new_cookie(self) -> str:
        body = f"{secrets.token_hex(16)}.{int(self._now().timestamp())}"
        return f"{body}.{self._mac('cookie', body)}"

    def valid(self, cookie: str | None) -> bool:
        if not isinstance(cookie, str) or len(cookie) > 200:
            return False
        body, _, mac = cookie.rpartition(".")
        _nonce, _, stamp = body.partition(".")
        if (not hmac.compare_digest(mac.encode(), self._mac("cookie", body).encode())
                or not (stamp.isascii() and stamp.isdigit())):
            return False
        return 0 <= int(self._now().timestamp()) - int(stamp) < PRESESSION_TTL_S

    def field(self, cookie: str) -> str:
        return self._mac("field", cookie)

    def check(self, cookie: str | None, submitted: str | None) -> bool:
        return (self.valid(cookie) and isinstance(submitted, str)
                and hmac.compare_digest(submitted.encode(), self.field(cookie).encode()))


def load_secret_key(data_dir: Path) -> bytes:
    """data_dir/secret.key: 32 random bytes, created once (0o600). Written to a private temp
    file and linked into place, so creation is atomic and never exposes a partial key."""
    path = Path(data_dir) / "secret.key"
    try:
        if not path.exists():
            tmp = path.with_name(f".secret.key.{secrets.token_hex(8)}")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
            try:
                os.write(fd, secrets.token_bytes(KEY_BYTES))
                os.fsync(fd)
            finally:
                os.close(fd)
            try:
                os.link(tmp, path)  # fails if another process won the race: then we read theirs
            except FileExistsError:
                pass
            finally:
                os.unlink(tmp)
        os.chmod(path, 0o600)
        key = path.read_bytes()
    except OSError:
        raise RuntimeError(KEY_ERROR) from None
    if len(key) != KEY_BYTES:
        raise RuntimeError(KEY_ERROR)
    return key
