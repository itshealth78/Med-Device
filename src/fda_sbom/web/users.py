"""Accounts and the shared user database (users.sqlite3: users and sessions).

Email choice (documented): addresses must be ASCII before any folding (dot-atom local part, LDH
domain labels), then are casefolded. Internationalized domains must be given as punycode
(xn--...); raw Unicode is rejected rather than normalized, because NFKC would change the
mailbox (strasse, ffi, fullwidth letters)."""
import os
import re
import sqlite3
import threading
import unicodedata
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from ..inputs.sanitize import safe_text

SCHEMA_VERSION = 1
MIN_PASSWORD, MAX_PASSWORD = 12, 128
MAX_EMAIL = 254
HASH_PARALLEL = 4  # argon2 uses 64 MiB per hash: bound the concurrent hashes (256 MiB)
STORAGE = "user storage error"

_SCHEMA = ("""
CREATE TABLE users (
    id TEXT PRIMARY KEY,
    email_normalized TEXT NOT NULL UNIQUE,
    display_email TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    created INTEGER NOT NULL,
    last_login INTEGER,
    disabled INTEGER NOT NULL DEFAULT 0
)""", """
CREATE TABLE sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    expires_idle INTEGER NOT NULL,
    expires_abs INTEGER NOT NULL,
    csrf_secret TEXT NOT NULL
)""", "CREATE INDEX sessions_user ON sessions(user_id)")

_LOCAL = re.compile(r"[a-z0-9!#$%&'*+/=?^_`{|}~-]+(\.[a-z0-9!#$%&'*+/=?^_`{|}~-]+)*")
_LABEL = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")

# Deliberately minimal (about a hundred entries, only lengths that pass the 12 character floor);
# a real deployment should add a breached-password check.
COMMON_PASSWORDS = frozenset("""
passwordpassword password1234 password12345 password123456 passw0rd1234 p@ssw0rd1234 p@ssword1234
123456789012 1234567890123 12345678901234 123456123456 111111111111 000000000000 123412341234
qwertyuiop12 qwertyuiop123 qwertyuiopas qwertyuiop[] qwertyuiop1234 1qaz2wsx3edc 1q2w3e4r5t6y
qwerty123456 qwertyqwerty asdfghjkl123 asdfghjklzxc zxcvbnm12345 abcdefghijkl abcdefgh1234
abcd12345678 abc123abc123 iloveyou1234 iloveyou12345 iloveyouiloveyou letmein123456 letmeinletmein
welcome12345 welcome123456 welcomewelcome administrator administrator1 admin1234567 admin123456
adminadminadmin changeme1234 changeme12345 changemechangeme trustno1trustno1 monkey123456
dragon123456 football1234 baseball1234 superman1234 batman123456 sunshine1234 princess1234
master123456 shadow123456 michael12345 jennifer1234 hunter123456 starwars1234 whatever1234
freedom12345 computer1234 internet1234 corvette1234 mustang12345 testtest1234 test12345678
testingtesting secretsecret1 mysecretpassword passwordpassword1 passwordis1234 mypassword123
mypassword1234 thepassword12 loginlogin123 login12345678 default12345 default123456 guest1234567
qazwsxedcrfv qazwsx123456 zaq12wsxcde3 1234qwer1234 q1w2e3r4t5y6 aaaaaaaaaaaa bbbbbbbbbbbb
111122223333 121212121212 112233445566 123123123123 147258369147 159753159753 987654321098
09876543210987 abcabcabcabc medicaldevice1 medicaldevice123 fdasbom12345 sbomsbomsbom
""".split())

_VERIFY = Callable[[str, str], bool]


@dataclass(frozen=True)
class User:
    id: str
    email: str  # display form
    disabled: bool


def normalize_email(raw: object) -> str | None:
    """The canonical address, or None when it is not acceptable."""
    if not isinstance(raw, str):
        return None
    email = raw.strip()
    # ASCII BEFORE folding: NFKC/casefold would otherwise rewrite the mailbox (strasse, ffi, fullwidth)
    if not email or len(email) > MAX_EMAIL or email.count("@") != 1 or not email.isascii():
        return None
    if any(unicodedata.category(c)[0] == "C" or c.isspace() for c in email):
        return None
    email = email.casefold()
    local, domain = email.split("@")
    if len(local) > 64 or not _LOCAL.fullmatch(local):
        return None
    labels = domain.split(".")
    if len(labels) < 2 or not all(_LABEL.fullmatch(label) for label in labels):
        return None
    return email


def password_problem(password: object, email_normalized: str) -> str | None:
    """A constant reason code ('length' | 'common') or None when the password is acceptable."""
    if not isinstance(password, str) or not MIN_PASSWORD <= len(password) <= MAX_PASSWORD:
        return "length"
    folded = password.casefold()
    local = email_normalized.split("@")[0]
    if (folded in COMMON_PASSWORDS or folded in (local, email_normalized)
            or len(set(folded)) == 1):
        return "common"
    return None


class UserStore:
    def __init__(self, data_dir: Path, *, now: Callable[[], datetime], hasher: PasswordHasher | None = None):
        self._now = now
        self._hasher = hasher or PasswordHasher(time_cost=3, memory_cost=64 * 1024, parallelism=2)
        self._slots = threading.BoundedSemaphore(HASH_PARALLEL)
        self._dummy: str | None = None
        self._dummy_lock = threading.Lock()
        try:
            data_dir = Path(data_dir)
            data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            self.path = data_dir.resolve() / "users.sqlite3"
            os.close(os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600))
            os.chmod(self.path, 0o600)  # -wal and -shm inherit the mode
        except OSError:
            raise RuntimeError(STORAGE) from None
        with self.conn(write=True) as conn:
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            if version == 0:
                for statement in _SCHEMA:
                    conn.execute(statement)
                conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
            elif version != SCHEMA_VERSION:
                raise RuntimeError("unsupported user store schema version")
        with self.conn() as conn:
            conn.execute("PRAGMA journal_mode=WAL")

    @contextmanager
    def conn(self, *, write: bool = False) -> Iterator[sqlite3.Connection]:
        """One connection per call; write=True holds the write lock for the block."""
        conn = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA secure_delete=ON")
            if write:
                conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            if conn.in_transaction:
                conn.execute("COMMIT")
        finally:
            conn.close()

    def epoch(self) -> int:
        return int(self._now().timestamp())

    # ----------------------------------------------------------------- hashing

    def _hash(self, password: str) -> str:
        with self._slots:
            return self._hasher.hash(password)

    def _verify(self, stored: str, password: str) -> bool:
        with self._slots:
            try:
                return self._hasher.verify(stored, password)
            except (VerificationError, InvalidHashError):
                return False

    def _dummy_hash(self) -> str:
        with self._dummy_lock:
            if self._dummy is None:
                self._dummy = self._hash(uuid.uuid4().hex)
            return self._dummy

    # ---------------------------------------------------------------- accounts

    def create_user(self, email: str, password: str) -> str | None:
        """The new user's id, or None when the address is already registered. The password is
        hashed either way, so the two outcomes cost the same. ValueError on a bad email/password
        (callers validate first)."""
        normalized = normalize_email(email)
        if normalized is None or password_problem(password, normalized):
            raise ValueError("invalid account details")
        display = safe_text(email.strip(), MAX_EMAIL) or normalized
        hashed = self._hash(password)
        user_id = uuid.uuid4().hex
        try:
            with self.conn(write=True) as conn:
                conn.execute(
                    "INSERT INTO users (id, email_normalized, display_email, password_hash, created)"
                    " VALUES (?, ?, ?, ?, ?)", (user_id, normalized, display, hashed, self.epoch()))
        except sqlite3.IntegrityError:
            return None
        return user_id

    def id_for(self, email: str) -> str | None:
        normalized = normalize_email(email)
        if normalized is None:
            return None
        with self.conn() as conn:
            row = conn.execute("SELECT id FROM users WHERE email_normalized = ?", (normalized,)).fetchone()
        return row["id"] if row else None

    def get(self, user_id: str) -> User | None:
        with self.conn() as conn:
            row = conn.execute("SELECT id, display_email, disabled FROM users WHERE id = ?",
                               (user_id,)).fetchone()
        return User(row["id"], row["display_email"], bool(row["disabled"])) if row else None

    def set_disabled(self, user_id: str, disabled: bool) -> None:
        with self.conn(write=True) as conn:
            conn.execute("UPDATE users SET disabled = ? WHERE id = ?", (int(disabled), user_id))
            if disabled:
                conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))

    def set_password(self, user_id: str, password: str) -> bool:
        """Replace the password and invalidate every session of the user. False: no such user."""
        user = self.get(user_id)
        if user is None:
            return False
        local_check = password_problem(password, normalize_email(user.email) or "")
        if local_check:
            raise ValueError("invalid account details")
        hashed = self._hash(password)
        with self.conn(write=True) as conn:
            conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (hashed, user_id))
            conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
        return True

    def authenticate(self, email: str, password: str) -> User | None:
        """The user, or None for any failure (unknown, wrong password, disabled). A hash is
        verified in every case, so timing does not reveal whether the account exists."""
        normalized = normalize_email(email)
        row = None
        if normalized is not None:
            with self.conn() as conn:
                row = conn.execute("SELECT * FROM users WHERE email_normalized = ?", (normalized,)).fetchone()
        password = password[:MAX_PASSWORD + 1] if isinstance(password, str) else ""
        ok = self._verify(row["password_hash"] if row else self._dummy_hash(), password)
        if row is None or not ok or row["disabled"]:
            return None
        updates = {"last_login": self.epoch()}
        if self._hasher.check_needs_rehash(row["password_hash"]):
            updates["password_hash"] = self._hash(password)
        with self.conn(write=True) as conn:
            conn.execute(f"UPDATE users SET {', '.join(k + ' = ?' for k in updates)} WHERE id = ?",
                         (*updates.values(), row["id"]))
        return User(row["id"], row["display_email"], False)
