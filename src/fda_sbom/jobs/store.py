import functools
import hashlib
import os
import re
import secrets
import shutil
import sqlite3
import stat
import unicodedata
import uuid
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import Literal

from fda_sbom.inputs.sanitize import MAX_INPUT, safe_text
from fda_sbom.jobs.errors import (
    JobBusy,
    JobError,
    JobLimitReached,
    JobLocked,
    JobNotFound,
    ResultTooLarge,
    ResultUnreadable,
    StorageLimitReached,
    UploadRejected,
)

# Everything under the data directory is customer-confidential: ids are unguessable, paths
# are verified, nothing follows symlinks, and no exception carries a name, owner id or path.

NOT_FOUND = "job not found"
JOB_LIMIT = "job limit reached"
STORAGE_LIMIT = "storage limit reached"
STORAGE = "job storage error"
BAD_NAME = "upload file name rejected"
EMPTY = "upload is empty"
TOO_LARGE = "upload too large"
JOB_FULL = "job size limit exceeded"
TOO_MANY = "upload count limit exceeded"
BAD_KIND = "unknown input kind"
LOCKED = "job is finalized"
BUSY = "job is already running"
BAD_RESULT_NAME = "invalid result name"
SUPERSEDED = "run superseded"
RESULT_TOO_LARGE = "result too large"
RESULT_UNREADABLE = "stored result is unreadable"
REVIEW_TOO_LARGE = "review data too large"
REVIEW_UNREADABLE = "review data unreadable"

SCHEMA_VERSION = 6
MAX_RESULT_BYTES = 160 * 1024 * 1024
OVERLAY_BLOB = "review.json"  # the customer's review decisions, beside (never inside) result.json
MAX_OVERLAY_BYTES = 5 * 1024 * 1024
RUN_LOCK_TTL_S = 1800
MAX_AGE_DAYS = 36_500
DB_TIMEOUT = 30
CHECKPOINT_TIMEOUT = 1
_ID = re.compile(r"[0-9a-f]{32}")
_TOKEN = re.compile(r"[0-9a-f]{32}")
_RESULT_NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")  # no leading dot: temp files start with one
_STORED_CHARS = re.compile(r"[^A-Za-z0-9._-]")
MAX_OWNER = 128
MAX_TEXT = 200
MAX_DISPLAY = 120
MAX_FILENAME_SCAN = 1000  # longer names are cut before scrubbing; no real file name is this long
STORED_STEM = 80
STORED_EXT = 16

_SCHEMA_V1 = ("""
CREATE TABLE jobs (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    device_name TEXT NOT NULL,
    build_version TEXT NOT NULL,
    created TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    keep_source INTEGER NOT NULL DEFAULT 0,
    finalized_by TEXT,
    finalized_at TEXT
)""", """
CREATE TABLE uploads (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id TEXT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    display_name TEXT NOT NULL,
    stored_name TEXT NOT NULL,
    kind TEXT NOT NULL,
    size INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    created TEXT NOT NULL,
    purged INTEGER NOT NULL DEFAULT 0
)""", "CREATE INDEX uploads_job ON uploads(job_id)")

# upgrade statements, keyed by the version they upgrade FROM (each leads to the next version)
_MIGRATIONS = {
    1: ("ALTER TABLE jobs ADD COLUMN running INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE jobs ADD COLUMN run_started TEXT"),
    2: ("ALTER TABLE jobs ADD COLUMN run_token TEXT",),
    3: ("ALTER TABLE jobs ADD COLUMN finalized_sha256 TEXT",),
    4: ("CREATE INDEX IF NOT EXISTS jobs_owner ON jobs(owner_id, created)",),
    5: ("ALTER TABLE jobs ADD COLUMN author TEXT NOT NULL DEFAULT ''",),
}


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class InputKind(str, Enum):
    manifest = "manifest"
    existing_sbom = "existing_sbom"
    container = "container"
    binary = "binary"
    source_archive = "source_archive"
    document = "document"
    questionnaire = "questionnaire"


@dataclass(frozen=True)
class JobRecord:
    id: str
    owner_id: str
    device_name: str
    build_version: str
    created: datetime
    status: str
    keep_source: bool
    finalized_by: str | None
    finalized_at: datetime | None
    finalized_sha256: str | None = None  # the result.json hash pinned at finalization
    author: str = ""  # the SBOM author / manufacturer the customer named (scrubbed), "" when none


@dataclass(frozen=True)
class UploadRecord:
    id: int
    job_id: str
    display_name: str
    stored_name: str
    kind: InputKind
    size: int
    sha256: str
    created: datetime
    purged: bool = False


@dataclass(frozen=True)
class PurgeResult:
    deleted: tuple[str, ...]
    failed: tuple[str, ...]
    skipped: tuple[str, ...] = ()  # jobs with a live run: left alone, a later purge retries them


def _time(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


def _job(row: sqlite3.Row) -> JobRecord:
    return JobRecord(row["id"], row["owner_id"], row["device_name"], row["build_version"],
                     _time(row["created"]), row["status"], bool(row["keep_source"]),
                     row["finalized_by"], _time(row["finalized_at"]), row["finalized_sha256"], row["author"])


def _upload(row: sqlite3.Row) -> UploadRecord:
    return UploadRecord(row["id"], row["job_id"], row["display_name"], row["stored_name"],
                        InputKind(row["kind"]), row["size"], row["sha256"], _time(row["created"]),
                        bool(row["purged"]))


def _check_id(job_id: object) -> str:
    """Raised before any database or filesystem access: the id becomes a path component."""
    if not isinstance(job_id, str) or not _ID.fullmatch(job_id):
        raise JobNotFound(NOT_FOUND)
    return job_id


def _make_private_dir(path: Path) -> None:
    os.mkdir(path, 0o700)
    os.chmod(path, 0o700)  # the umask may have loosened it


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]
    os.fsync(fd)


def _unlock_dirs(root: Path) -> None:
    """Give every real directory under `root` owner rwx so it can be listed and emptied.
    Each directory is opened O_PATH|O_NOFOLLOW (works at mode 000, refuses symlinks) and
    changed through that descriptor, so a path swapped for a symlink is never chmod'ed.
    Iterative with ONE open descriptor at a time: depth is limited by neither the recursion
    limit nor the descriptor limit. Going back up reopens ".", checked by device and inode."""
    flags = os.O_DIRECTORY | os.O_CLOEXEC

    def enter(name, dir_fd):
        """chmod the directory `name`, return (listing fd, its (dev, ino), child names)."""
        pfd = os.open(name, os.O_PATH | os.O_NOFOLLOW | flags, dir_fd=dir_fd)
        try:
            os.chmod(f"/proc/self/fd/{pfd}", 0o700)
            fd = os.open(".", os.O_RDONLY | flags, dir_fd=pfd)
        finally:
            os.close(pfd)
        try:
            st = os.fstat(fd)
            with os.scandir(fd) as entries:
                names = [e.name for e in entries if e.is_dir(follow_symlinks=False)]
        except OSError:
            os.close(fd)
            raise
        return fd, (st.st_dev, st.st_ino), names

    try:
        fd, ident, names = enter(root, None)
    except OSError:
        return  # a symlink, a file, or gone
    levels = [(ident, names)]
    try:
        while levels:
            ident, names = levels[-1]
            if names:
                try:
                    child_fd, child_ident, child_names = enter(names.pop(), fd)
                except OSError:
                    continue  # the retry reports it if it still blocks removal
                os.close(fd)
                fd = child_fd
                levels.append((child_ident, child_names))
                continue
            levels.pop()
            if not levels:
                break
            parent = os.open("..", os.O_RDONLY | flags, dir_fd=fd)
            os.close(fd)
            fd = parent
            st = os.fstat(fd)
            if (st.st_dev, st.st_ino) != levels[-1][0]:
                return  # the tree changed under us: stop rather than guess
    except OSError:
        pass
    finally:
        os.close(fd)


def _remove_tree(path: Path) -> None:
    """Delete a directory tree without following symlinks. A symlink in place of the
    directory is unlinked, never entered. A permission failure (a directory left with an
    odd mode) is fixed with chmod and retried once, so no customer data is left behind."""
    try:
        if path.is_symlink():
            path.unlink()
        elif path.exists():
            try:
                shutil.rmtree(path)
            except PermissionError:
                _unlock_dirs(path)
                shutil.rmtree(path)
    except (OSError, RecursionError):
        raise JobError(STORAGE) from None


def _guarded(method):
    """A lock timeout or other database failure becomes JobError(STORAGE), constant text."""
    @functools.wraps(method)
    def wrapper(*args, **kwargs):
        try:
            return method(*args, **kwargs)
        except sqlite3.OperationalError:
            raise JobError(STORAGE) from None
    return wrapper


def _basename(filename: str) -> str:
    """Last path component (either separator) without control/format characters (NUL, bidi
    overrides), leading dots/spaces, or runs of whitespace. "" when nothing usable is left."""
    last = filename[max(filename.rfind("/"), filename.rfind("\\")) + 1:][:MAX_FILENAME_SCAN]
    kept = "".join(ch for ch in last if unicodedata.category(ch)[0] != "C" or ch in "\t\n\r ")
    return " ".join(kept.split()).lstrip(". ").rstrip(". ")


def _stored_part(base: str) -> str:
    safe = _STORED_CHARS.sub("_", base)
    stem, dot, ext = safe.rpartition(".")
    if not dot or not stem:
        return safe[:STORED_STEM]
    return stem[:STORED_STEM] + "." + ext[:STORED_EXT]


class JobStore:
    def __init__(self, data_dir: Path, *, now: Callable[[], datetime] = utc_now,
                 max_upload_bytes: int = 100 * 1024 * 1024, max_job_bytes: int = 500 * 1024 * 1024,
                 max_uploads_per_job: int = 200, run_lock_ttl_s: int = RUN_LOCK_TTL_S):
        self._now = now
        self._run_ttl = timedelta(seconds=run_lock_ttl_s)
        self._timeout = DB_TIMEOUT
        self._max_upload = max_upload_bytes
        self._max_job = max_job_bytes
        self._max_uploads = max_uploads_per_job
        data_dir = Path(data_dir)
        try:
            data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            self._root = data_dir.resolve()
            os.chmod(self._root, 0o700)
            self._db = self._root / "jobs.sqlite3"
            os.close(os.open(self._db, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600))
            os.chmod(self._db, 0o600)  # -wal and -shm inherit the main file's mode
        except OSError:
            raise JobError(STORAGE) from None
        self._init_schema()

    # ------------------------------------------------------------ database

    @contextmanager
    def _conn(self, *, write: bool = False) -> Iterator[sqlite3.Connection]:
        """One connection per call (thread safe). write=True holds the write lock for the
        whole block, so check-then-act sequences (caps, locked state, file writes) are
        serialized, and commits at the end or rolls back on any exception."""
        conn = sqlite3.connect(self._db, timeout=self._timeout, isolation_level=None)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA secure_delete=ON")  # deleted rows are zeroed in the file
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

    def _init_schema(self) -> None:
        with self._conn(write=True) as conn:
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            if version == 0:
                for statement in _SCHEMA_V1:
                    conn.execute(statement)
                version = 1
            if not 1 <= version <= SCHEMA_VERSION:
                raise JobError("unsupported job store schema version")
            for current in range(version, SCHEMA_VERSION):
                for statement in _MIGRATIONS[current]:
                    conn.execute(statement)
            conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
        with self._conn() as conn:
            conn.execute("PRAGMA journal_mode=WAL")

    def _owned(self, conn: sqlite3.Connection, job_id: str, owner_id: str) -> sqlite3.Row:
        """The job row, or JobNotFound: the same error for unknown and foreign jobs."""
        _check_id(job_id)
        row = None
        if isinstance(owner_id, str):
            row = conn.execute("SELECT * FROM jobs WHERE id = ? AND owner_id = ?",
                               (job_id, owner_id)).fetchone()
        if row is None:
            raise JobNotFound(NOT_FOUND)
        return row

    # --------------------------------------------------------------- paths

    def _job_dir(self, job_id: str) -> Path:
        return self._root / job_id

    def _sub_dir(self, job_id: str, name: str) -> Path | None:
        """<job>/uploads or <job>/work if it really is that directory (no symlink on the way)."""
        path = self._job_dir(job_id) / name
        return path if Path(os.path.realpath(path)) == path else None

    def _make_job_dirs(self, job_dir: Path) -> None:
        _make_private_dir(job_dir)
        _make_private_dir(job_dir / "uploads")
        _make_private_dir(job_dir / "work")
        _make_private_dir(job_dir / "results")

    # ---------------------------------------------------------------- jobs

    @_guarded
    def create_job(self, owner_id: str, device_name: str, build_version: str, *,
                   max_jobs: int | None = None, author: str = "") -> str:
        """max_jobs: refuse (JobLimitReached) when the owner already has that many, counted in the
        same write transaction as the insert, so concurrent creates cannot overshoot."""
        if not isinstance(owner_id, str) or not owner_id.strip() or len(owner_id) > MAX_OWNER:
            raise ValueError("invalid owner id")
        # customer text: store only the scrubbed value, never the raw credential-bearing one
        device = safe_text(str(device_name), MAX_TEXT)
        version = safe_text(str(build_version), MAX_TEXT)
        author = safe_text(str(author), MAX_TEXT)
        job_id = uuid.uuid4().hex
        job_dir = self._job_dir(job_id)
        try:
            with self._conn(write=True) as conn:
                if max_jobs is not None and conn.execute(
                        "SELECT COUNT(*) FROM jobs WHERE owner_id = ?", (owner_id,)).fetchone()[0] >= max_jobs:
                    raise JobLimitReached(JOB_LIMIT)
                conn.execute(
                    "INSERT INTO jobs (id, owner_id, device_name, build_version, created, status, keep_source, author)"
                    " VALUES (?, ?, ?, ?, ?, 'open', 0, ?)",
                    (job_id, owner_id, device, version, self._stamp(), author))
                self._make_job_dirs(job_dir)
        except BaseException as e:
            _remove_tree(job_dir)
            if isinstance(e, OSError):
                raise JobError(STORAGE) from None
            raise
        return job_id

    def timestamp(self) -> str:
        """The store clock as an ISO string: the only clock review decisions are stamped with."""
        return self._stamp()

    def _stamp(self, at: datetime | None = None) -> str:
        t = self._now() if at is None else at
        return (t if t.tzinfo else t.replace(tzinfo=timezone.utc)).astimezone(timezone.utc).isoformat()

    @_guarded
    def get_job(self, job_id: str, owner_id: str) -> JobRecord:
        _check_id(job_id)
        with self._conn() as conn:
            return _job(self._owned(conn, job_id, owner_id))

    @_guarded
    def list_jobs(self, owner_id: str, limit: int = 200) -> list[JobRecord]:
        """The owner's jobs, newest first. Owner-scoped in SQL: no foreign row is ever read."""
        if not isinstance(owner_id, str):
            return []
        with self._conn() as conn:
            rows = conn.execute("SELECT * FROM jobs WHERE owner_id = ? ORDER BY created DESC, rowid DESC LIMIT ?",
                                (owner_id, max(1, int(limit)))).fetchall()
        return [_job(r) for r in rows]

    @_guarded
    def owner_usage(self, owner_id: str) -> tuple[int, int]:
        """(job count, bytes of uploads still on disk) for an owner: the per-user quota inputs."""
        if not isinstance(owner_id, str):
            return 0, 0
        with self._conn() as conn:
            jobs = conn.execute("SELECT COUNT(*) FROM jobs WHERE owner_id = ?", (owner_id,)).fetchone()[0]
            size = conn.execute(
                "SELECT COALESCE(SUM(u.size), 0) FROM uploads u JOIN jobs j ON j.id = u.job_id"
                " WHERE j.owner_id = ? AND u.purged = 0", (owner_id,)).fetchone()[0]
        return jobs, size

    @_guarded
    def set_keep_source(self, job_id: str, owner_id: str, keep: bool) -> None:
        _check_id(job_id)
        with self._conn(write=True) as conn:
            if self._owned(conn, job_id, owner_id)["status"] != "open":
                raise JobLocked(LOCKED)
            conn.execute("UPDATE jobs SET keep_source = ? WHERE id = ?", (1 if keep else 0, job_id))

    @_guarded
    def finalize_job(self, job_id: str, owner_id: str, validate: Callable[[], str], *,
                     at: datetime | None = None) -> JobRecord:
        """Lock the job for good, in one transaction. `validate` runs under the write lock (no run
        can start and no review action can land meanwhile) and returns the result sha256 to pin (keep
        it cheap: other writers wait; expensive verification belongs before the call);
        anything it raises leaves the job open. JobLocked if already finalized, JobBusy during a run."""
        _check_id(job_id)
        with self._conn(write=True) as conn:
            job = self._owned(conn, job_id, owner_id)
            if job["status"] != "open":
                raise JobLocked(LOCKED)
            if self._active(job):
                raise JobBusy(BUSY)
            sha = validate()
            conn.execute("UPDATE jobs SET status = 'finalized', finalized_by = ?, finalized_at = ?,"
                         " finalized_sha256 = ?, running = 0, run_started = NULL, run_token = NULL WHERE id = ?",
                         (owner_id, self._stamp(at), sha, job_id))
            return _job(conn.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone())

    # ------------------------------------------------------------- uploads

    @_guarded
    def add_upload(self, job_id: str, owner_id: str, filename: str, data: bytes,
                   kind: InputKind, *, max_owner_bytes: int | None = None) -> UploadRecord:
        """max_owner_bytes: refuse (StorageLimitReached) when the owner's unpurged upload bytes
        plus this file would exceed it, summed in the same write transaction as the insert."""
        _check_id(job_id)
        created: Path | None = None
        try:
            with self._conn(write=True) as conn:
                job = self._owned(conn, job_id, owner_id)
                if job["status"] != "open":
                    raise JobLocked(LOCKED)
                if self._active(job):  # a run is reading the upload list: nothing may slip in unscanned
                    raise JobBusy(BUSY)
                kind = self._kind(kind)
                base = self._filename(filename)
                if not data:
                    raise UploadRejected(EMPTY)
                if len(data) > self._max_upload:
                    raise UploadRejected(TOO_LARGE)
                count, total = conn.execute(
                    "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM uploads WHERE job_id = ? AND purged = 0",
                    (job_id,)).fetchone()
                if count + 1 > self._max_uploads:
                    raise UploadRejected(TOO_MANY)
                if total + len(data) > self._max_job:
                    raise UploadRejected(JOB_FULL)
                if max_owner_bytes is not None and conn.execute(
                        "SELECT COALESCE(SUM(u.size), 0) FROM uploads u JOIN jobs j ON j.id = u.job_id"
                        " WHERE j.owner_id = ? AND u.purged = 0",
                        (job["owner_id"],)).fetchone()[0] + len(data) > max_owner_bytes:
                    raise StorageLimitReached(STORAGE_LIMIT)
                uploads = self._sub_dir(job_id, "uploads")
                if uploads is None:
                    raise JobError(STORAGE)
                display = safe_text(base, MAX_INPUT)
                if len(display) > MAX_DISPLAY:
                    display = display[:MAX_DISPLAY - 1] + "…"
                digest = hashlib.sha256(data).hexdigest()
                stamp = self._stamp()
                seq = conn.execute(
                    "INSERT INTO uploads (job_id, display_name, stored_name, kind, size, sha256, created)"
                    " VALUES (?, ?, '', ?, ?, ?, ?)",
                    (job_id, display or "unnamed", kind.value, len(data), digest, stamp)).lastrowid
                stored = f"{seq:04d}-{_stored_part(base)}"
                path = uploads / stored
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
                created = path
                try:
                    os.fchmod(fd, 0o600)
                    _write_all(fd, data)
                finally:
                    os.close(fd)
                self._finish_upload(conn, seq, stored)
        except BaseException as e:
            if created is not None:
                created.unlink(missing_ok=True)  # only ever a file this call created (O_EXCL)
            if isinstance(e, OSError):
                raise JobError(STORAGE) from None
            raise
        return UploadRecord(seq, job_id, display or "unnamed", stored, kind, len(data), digest,
                            datetime.fromisoformat(stamp))

    def _finish_upload(self, conn: sqlite3.Connection, seq: int, stored_name: str) -> None:
        conn.execute("UPDATE uploads SET stored_name = ? WHERE id = ?", (stored_name, seq))

    @staticmethod
    def _kind(kind: object) -> InputKind:
        try:
            return InputKind(kind)
        except ValueError:
            raise UploadRejected(BAD_KIND) from None

    @staticmethod
    def _filename(filename: object) -> str:
        base = _basename(filename) if isinstance(filename, str) else ""
        if not base:
            raise UploadRejected(BAD_NAME)
        return base

    @_guarded
    def list_uploads(self, job_id: str, owner_id: str) -> list[UploadRecord]:
        _check_id(job_id)
        with self._conn() as conn:
            self._owned(conn, job_id, owner_id)
            rows = conn.execute("SELECT * FROM uploads WHERE job_id = ? ORDER BY id", (job_id,)).fetchall()
        return [_upload(r) for r in rows]

    @_guarded
    def upload_path(self, job_id: str, owner_id: str, upload_id: int) -> Path:
        _check_id(job_id)
        with self._conn() as conn:
            self._owned(conn, job_id, owner_id)
            row = None
            if isinstance(upload_id, int) and not isinstance(upload_id, bool):
                row = conn.execute("SELECT stored_name, purged FROM uploads WHERE id = ? AND job_id = ?",
                                   (upload_id, job_id)).fetchone()
        uploads = self._sub_dir(job_id, "uploads")
        if row is None or row["purged"] or uploads is None:
            raise JobNotFound(NOT_FOUND)
        path = uploads / row["stored_name"]
        try:
            regular = os.path.dirname(os.path.realpath(path)) == str(uploads) and \
                os.lstat(path).st_mode & 0o170000 == 0o100000  # a regular file, not a symlink
        except OSError:
            regular = False
        if not regular:
            raise JobNotFound(NOT_FOUND)
        return path

    # ------------------------------------------------------------ work area

    @_guarded
    def work_dir(self, job_id: str, owner_id: str) -> Path:
        """<job>/work, the parent of every run's extraction area (never a symlink)."""
        _check_id(job_id)
        with self._conn() as conn:
            self._owned(conn, job_id, owner_id)
        work = self._sub_dir(job_id, "work")
        if work is None:
            raise JobError(STORAGE)
        return work

    @_guarded
    def run_work_dir(self, job_id: str, owner_id: str, token: str) -> Path:
        """<job>/work/<token>, created fresh for the run that holds `token`."""
        self.check_run(job_id, owner_id, token)
        path = self.work_dir(job_id, owner_id) / token
        try:
            _make_private_dir(path)
        except OSError:
            raise JobError(STORAGE) from None
        return path

    @_guarded
    def clear_work(self, job_id: str, owner_id: str, token: str | None = None) -> None:
        """Delete extracted customer source: only <job>/work/<token> with a token (a run's
        cleanup never touches another run's directory), everything without one."""
        work = self.work_dir(job_id, owner_id)
        try:
            if token is None:
                _remove_tree(work)
                _make_private_dir(work)
            else:
                _remove_tree(work / self._token(token))
        except OSError:
            raise JobError(STORAGE) from None

    @_guarded
    def clear_stale_work(self, job_id: str, owner_id: str, keep_token: str) -> int:
        """Remove every entry of <job>/work except the one named `keep_token`: once the run lock
        is ours nobody owns them. A removal that fails is counted, not raised."""
        work = self.work_dir(job_id, owner_id)
        keep, failed = self._token(keep_token), 0
        try:
            names = [e.name for e in os.scandir(work)]
        except OSError:
            return 1
        for name in names:
            if name == keep:
                continue
            path = work / name
            try:
                if path.is_symlink() or not path.is_dir():
                    path.unlink()
                else:
                    _remove_tree(path)
            except (OSError, JobError):
                failed += 1
        return failed

    # ------------------------------------------------------------- run lock

    @staticmethod
    def _token(token: object) -> str:
        if not isinstance(token, str) or not _TOKEN.fullmatch(token):
            raise ValueError("invalid run token")
        return token

    def _active(self, job: sqlite3.Row) -> bool:
        """True while a run holds the lock and has been heard from within the TTL."""
        started = _time(job["run_started"])
        if not job["running"] or started is None:
            return False
        # a timestamp further in the future than the ttl means the clock went backwards: stale
        return -self._run_ttl <= datetime.fromisoformat(self._stamp()) - started < self._run_ttl

    @_guarded
    def begin_run(self, job_id: str, owner_id: str) -> str:
        """Compare-and-set under the write lock. Returns the run's opaque token. JobBusy while
        another run holds the lock, unless it was last heard from at least run_lock_ttl_s ago
        (crashed): then the lock is taken over and the old token stops matching."""
        _check_id(job_id)
        with self._conn(write=True) as conn:
            job = self._owned(conn, job_id, owner_id)
            if job["status"] != "open":
                raise JobLocked(LOCKED)
            if self._active(job):
                raise JobBusy(BUSY)
            token = secrets.token_hex(16)
            conn.execute("UPDATE jobs SET running = 1, run_started = ?, run_token = ? WHERE id = ?",
                         (self._stamp(), token, job_id))
            return token

    def _held(self, job: sqlite3.Row, token: str) -> bool:
        return bool(job["running"]) and job["run_token"] == token

    @_guarded
    def end_run(self, job_id: str, owner_id: str, token: str) -> None:
        """Release the lock if `token` still holds it; a superseded run's end is a no-op."""
        _check_id(job_id)
        token = self._token(token)
        with self._conn(write=True) as conn:
            self._owned(conn, job_id, owner_id)
            conn.execute("UPDATE jobs SET running = 0, run_started = NULL, run_token = NULL"
                         " WHERE id = ? AND run_token = ?", (job_id, token))

    @_guarded
    def touch_run(self, job_id: str, owner_id: str, token: str) -> None:
        """Heartbeat: refresh the lock's timestamp. JobBusy if the run was superseded."""
        _check_id(job_id)
        token = self._token(token)
        with self._conn(write=True) as conn:
            if not self._held(self._owned(conn, job_id, owner_id), token):
                raise JobBusy(SUPERSEDED)
            conn.execute("UPDATE jobs SET run_started = ? WHERE id = ?", (self._stamp(), job_id))

    @_guarded
    def check_run(self, job_id: str, owner_id: str, token: str) -> None:
        _check_id(job_id)
        token = self._token(token)
        with self._conn() as conn:
            if not self._held(self._owned(conn, job_id, owner_id), token):
                raise JobBusy(SUPERSEDED)

    @_guarded
    def release_orphaned_runs(self) -> int:
        """Startup only, with no run alive in this process (a second instance on the same data dir would
        break its running jobs): clear the run lock of every open job that holds one and remove its
        extracted work. A killed process leaves the lock set until the TTL; this frees it at once.
        Results, review data and finalized jobs are never touched. Returns how many locks were released."""
        with self._conn() as conn:
            rows = conn.execute("SELECT id, owner_id FROM jobs WHERE running = 1 AND status = 'open'").fetchall()
        released = 0
        for row in rows:
            try:
                self.clear_work(row["id"], row["owner_id"])
            except JobError:  # the leftovers stay; the lock is still released
                pass
            with self._conn(write=True) as conn:
                done = conn.execute("UPDATE jobs SET running = 0, run_started = NULL, run_token = NULL"
                                    " WHERE id = ? AND running = 1 AND status = 'open'", (row["id"],))
                released += done.rowcount
        return released

    @_guarded
    def run_status(self, job_id: str, owner_id: str) -> Literal["idle", "running"]:
        """Read-only: "running" while a run holds the lock and was heard from within the TTL (the same
        test begin_run uses), else "idle". JobNotFound for an unknown or foreign job."""
        _check_id(job_id)
        with self._conn() as conn:
            return "running" if self._active(self._owned(conn, job_id, owner_id)) else "idle"

    # ------------------------------------------------------------- results

    @staticmethod
    def _result_name(name: object) -> str:
        if not isinstance(name, str) or not _RESULT_NAME.fullmatch(name):
            raise ValueError(BAD_RESULT_NAME)
        return name

    @_guarded
    def write_result(self, job_id: str, owner_id: str, name: str, data: bytes | bytearray, *,
                     run_token: str | None = None) -> None:
        """Atomically replace <job>/results/<name>: a temp file in the same directory is
        written, synced and renamed over the target, so a reader or a crash sees the old
        file or the new one, never a partial one. With run_token the write is refused (JobBusy)
        unless that run still holds the job lock."""
        _check_id(job_id)
        name = self._result_name(name)
        if name == OVERLAY_BLOB:  # the review file is written only by update_overlay
            raise ValueError(BAD_RESULT_NAME)
        with self._conn(write=True) as conn:
            job = self._owned(conn, job_id, owner_id)
            if job["status"] != "open":
                raise JobLocked(LOCKED)
            if run_token is not None and not self._held(job, self._token(run_token)):
                raise JobBusy(SUPERSEDED)
            if not isinstance(data, (bytes, bytearray)):
                raise ValueError("result data must be bytes")
            if len(data) > MAX_RESULT_BYTES:
                raise ResultTooLarge(RESULT_TOO_LARGE)
            self._store_blob(job_id, name, data)

    @_guarded
    def result_identity(self, job_id: str, owner_id: str, name: str) -> tuple[int, int, int] | None:
        """(inode, size, mtime_ns) of a stored blob, None when absent: a cheap fingerprint to
        tell whether it was replaced or rewritten between two points in time."""
        _check_id(job_id)
        name = self._result_name(name)
        with self._conn() as conn:
            self._owned(conn, job_id, owner_id)
        try:
            info = os.lstat(self._job_dir(job_id) / "results" / name)
        except FileNotFoundError:
            return None
        except OSError:
            raise ResultUnreadable(RESULT_UNREADABLE) from None
        return info.st_ino, info.st_size, info.st_mtime_ns

    def _store_blob(self, job_id: str, name: str, data: bytes | bytearray) -> None:
        """Atomic replace of <job>/results/<name>; the caller holds the write lock."""
        temp: Path | None = None
        try:
            results = self._results_dir(job_id)
            temp = results / f".tmp-{uuid.uuid4().hex}"
            fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            try:
                os.fchmod(fd, 0o600)
                _write_all(fd, data)
            finally:
                os.close(fd)
            os.replace(temp, results / name)
            temp = None
        except OSError:
            raise JobError(STORAGE) from None
        finally:
            if temp is not None:
                temp.unlink(missing_ok=True)  # only ever the O_EXCL file this call created

    # ------------------------------------------------------------- review overlay

    def _read_overlay_file(self, job_id: str) -> bytes | None:
        """review.json, or None when absent; JobError(REVIEW_UNREADABLE) for anything not a plain
        regular file within MAX_OVERLAY_BYTES. Never followed through a symlink."""
        path = self._job_dir(job_id) / "results" / OVERLAY_BLOB
        if Path(os.path.realpath(path.parent)) != path.parent:
            raise JobError(REVIEW_UNREADABLE)
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
        except FileNotFoundError:
            return None
        except OSError:
            raise JobError(REVIEW_UNREADABLE) from None
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise JobError(REVIEW_UNREADABLE)
            with os.fdopen(fd, "rb", closefd=False) as f:
                data = f.read(MAX_OVERLAY_BYTES + 1)
        except OSError:
            raise JobError(REVIEW_UNREADABLE) from None
        finally:
            os.close(fd)
        if len(data) > MAX_OVERLAY_BYTES:
            raise JobError(REVIEW_UNREADABLE)
        return data

    @_guarded
    def read_overlay(self, job_id: str, owner_id: str) -> bytes | None:
        _check_id(job_id)
        with self._conn() as conn:
            self._owned(conn, job_id, owner_id)
        return self._read_overlay_file(job_id)

    @_guarded
    def update_overlay(self, job_id: str, owner_id: str, change: Callable[[bytes | None], bytes | None]) -> None:
        """Read-modify-write of review.json under the write lock, so concurrent review actions
        cannot lose each other's updates. `change` gets the current bytes (None when absent) and
        returns the new bytes, or None for no change; what it raises leaves the file as it was.
        JobLocked on a finalized job, JobBusy while a run is active."""
        _check_id(job_id)
        with self._conn(write=True) as conn:
            job = self._owned(conn, job_id, owner_id)
            if job["status"] != "open":
                raise JobLocked(LOCKED)
            if self._active(job):
                raise JobBusy(BUSY)
            data = change(self._read_overlay_file(job_id))
            if data is None:
                return
            if len(data) > MAX_OVERLAY_BYTES:
                raise JobError(REVIEW_TOO_LARGE)
            self._store_blob(job_id, OVERLAY_BLOB, data)

    def _results_dir(self, job_id: str) -> Path:
        """<job>/results, created on first use (jobs from the 12a layout have none). Never a symlink."""
        path = self._job_dir(job_id) / "results"
        if not path.exists() and not path.is_symlink():
            _make_private_dir(path)
        if Path(os.path.realpath(path)) != path or not path.is_dir():
            raise JobError(STORAGE)
        return path

    @_guarded
    def result_size(self, job_id: str, owner_id: str, name: str) -> int | None:
        """Size in bytes of a stored blob without reading it; None when absent."""
        _check_id(job_id)
        name = self._result_name(name)
        with self._conn() as conn:
            self._owned(conn, job_id, owner_id)
        path = self._job_dir(job_id) / "results" / name
        if Path(os.path.realpath(path.parent)) != path.parent:
            raise JobError(STORAGE)
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            return None
        except OSError:
            raise ResultUnreadable(RESULT_UNREADABLE) from None
        if not stat.S_ISREG(info.st_mode):
            raise ResultUnreadable(RESULT_UNREADABLE)
        return info.st_size

    @_guarded
    def open_result(self, job_id: str, owner_id: str, name: str):
        """(file object, size) of a stored blob opened read-only without following symlinks, or
        None when absent. The caller closes it. For streaming a large result without loading it."""
        _check_id(job_id)
        name = self._result_name(name)
        with self._conn() as conn:
            self._owned(conn, job_id, owner_id)
        path = self._job_dir(job_id) / "results" / name
        if Path(os.path.realpath(path.parent)) != path.parent:
            raise JobError(STORAGE)
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
        except FileNotFoundError:
            return None
        except OSError:
            raise ResultUnreadable(RESULT_UNREADABLE) from None
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise ResultUnreadable(RESULT_UNREADABLE)
            return os.fdopen(fd, "rb"), info.st_size
        except BaseException:
            os.close(fd)
            raise

    @_guarded
    def read_result(self, job_id: str, owner_id: str, name: str) -> bytes | None:
        _check_id(job_id)
        name = self._result_name(name)
        with self._conn() as conn:
            self._owned(conn, job_id, owner_id)
        path = self._job_dir(job_id) / "results" / name
        if Path(os.path.realpath(path.parent)) != path.parent:
            raise JobError(STORAGE)
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
        except FileNotFoundError:
            return None
        except OSError:
            raise ResultUnreadable(RESULT_UNREADABLE) from None  # a symlink or other refusal: never followed
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_RESULT_BYTES:
                raise ResultUnreadable(RESULT_UNREADABLE)
            with os.fdopen(fd, "rb", closefd=False) as f:
                return f.read(MAX_RESULT_BYTES + 1)
        except OSError:
            raise JobError(STORAGE) from None
        finally:
            os.close(fd)

    # ----------------------------------------------------- purge and delete

    @_guarded
    def purge_source_archives(self, job_id: str, owner_id: str, upload_ids: Iterable[int] | None = None, *,
                              run_token: str | None = None) -> None:
        """Delete source archive files and mark their rows purged: only `upload_ids` when given
        (a run purges what it processed), else every one. While a run is active only that run
        (run_token) may purge; the shared work area is only cleared when nothing can be running."""
        _check_id(job_id)
        ids = None if upload_ids is None else {i for i in upload_ids if isinstance(i, int)}
        try:
            with self._conn(write=True) as conn:
                job = self._owned(conn, job_id, owner_id)
                if run_token is not None:
                    if not self._held(job, self._token(run_token)):
                        raise JobBusy(SUPERSEDED)
                elif self._active(job):
                    raise JobBusy(BUSY)
                uploads = self._sub_dir(job_id, "uploads")
                if uploads is None:  # never mark rows purged while their files may remain
                    raise JobError(STORAGE)
                rows = conn.execute("SELECT id, stored_name FROM uploads WHERE job_id = ? AND kind = ?"
                                    " AND purged = 0", (job_id, InputKind.source_archive.value)).fetchall()
                for row in rows:
                    if ids is not None and row["id"] not in ids:
                        continue
                    (uploads / row["stored_name"]).unlink(missing_ok=True)
                    conn.execute("UPDATE uploads SET purged = 1 WHERE id = ?", (row["id"],))
                if run_token is None:
                    work = self._job_dir(job_id) / "work"
                    _remove_tree(work)
                    _make_private_dir(work)
        except OSError:
            raise JobError(STORAGE) from None

    @_guarded
    def delete_job(self, job_id: str, owner_id: str) -> None:
        """Idempotent. A job that is gone, or is not this owner's, is a no-op: the caller
        learns nothing about other owners' jobs. Files go first and rows only after the
        tree is gone: if removal fails, JobError is raised and the rows stay, so data and
        its index remain consistent and the delete can be retried."""
        _check_id(job_id)
        with self._conn(write=True) as conn:
            try:
                self._owned(conn, job_id, owner_id)
            except JobNotFound:
                return
            self._remove(conn, job_id)
        self._checkpoint()

    def _remove(self, conn: sqlite3.Connection, job_id: str) -> None:
        _remove_tree(self._job_dir(job_id))
        conn.execute("DELETE FROM jobs WHERE id = ?", (job_id,))

    def _checkpoint(self) -> None:
        """Fold the write-ahead log into the database and truncate it, so deleted names do
        not linger in jobs.sqlite3-wal. Best effort on a dedicated connection with a short
        timeout: if readers keep the log busy it is skipped (the next delete or purge
        retries) and never stalls other writers for the full DB_TIMEOUT."""
        try:
            conn = sqlite3.connect(self._db, timeout=CHECKPOINT_TIMEOUT, isolation_level=None)
            try:
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
            finally:
                conn.close()
        except sqlite3.OperationalError:
            pass

    @_guarded
    def purge_expired(self, max_age_days: int) -> PurgeResult:
        """Delete every job whose age is at least max_age_days (the boundary is inclusive),
        finalized or not. One job that cannot be removed does not stop the others: it is
        listed in `failed`, its rows are kept, and a later run retries it."""
        if (not isinstance(max_age_days, int) or isinstance(max_age_days, bool)
                or not 1 <= max_age_days <= MAX_AGE_DAYS):
            raise ValueError(f"max_age_days must be an integer from 1 to {MAX_AGE_DAYS}")
        cutoff = datetime.fromisoformat(self._stamp()) - timedelta(days=max_age_days)
        with self._conn() as conn:
            rows = conn.execute("SELECT id, created, running, run_started FROM jobs ORDER BY created, id").fetchall()
        deleted: list[str] = []
        failed: list[str] = []
        skipped: list[str] = []
        for row in rows:
            if _time(row["created"]) > cutoff:
                continue
            if self._active(row):
                skipped.append(row["id"])
                continue
            try:
                with self._conn(write=True) as conn:
                    self._remove(conn, row["id"])
                deleted.append(row["id"])
            except (JobError, sqlite3.OperationalError):
                failed.append(row["id"])
        self._checkpoint()
        return PurgeResult(tuple(deleted), tuple(failed), tuple(skipped))
