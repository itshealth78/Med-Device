import dataclasses
import os
import re
import shutil
import sqlite3
import stat
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from fda_sbom.jobs import (InputKind, JobError, JobLimitReached, JobLocked, JobNotFound, JobStore, PurgeResult,
                           StorageLimitReached, UploadRejected)
from fda_sbom.jobs.errors import JobBusy, ResultTooLarge, ResultUnreadable
from fda_sbom.jobs import store as store_module

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)


class Clock:
    def __init__(self):
        self.t = T0

    def __call__(self):
        return self.t


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def store(tmp_path, clock):
    return JobStore(tmp_path / "data", now=clock)


@pytest.fixture
def job(store):
    return store.create_job("alice", "Pump X", "1.0")


def _db_text(data_dir: Path) -> bytes:
    """Every byte SQLite may have written (main file, WAL, shared memory)."""
    return b"".join(p.read_bytes() for p in data_dir.glob("jobs.sqlite3*"))


def _job_dir(store, job_id) -> Path:
    return store._root / job_id


# ------------------------------------------------------------------ jobs

def test_create_get_roundtrip(store, clock):
    job_id = store.create_job("alice", "Pump X", "1.0")
    rec = store.get_job(job_id, "alice")
    assert re.fullmatch(r"[0-9a-f]{32}", job_id)
    assert (rec.id, rec.owner_id, rec.device_name, rec.build_version) == (job_id, "alice", "Pump X", "1.0")
    assert rec.created == T0
    assert (rec.status, rec.keep_source, rec.finalized_by, rec.finalized_at) == ("open", False, None, None)
    assert (_job_dir(store, job_id) / "uploads").is_dir()
    assert (_job_dir(store, job_id) / "work").is_dir()


def test_schema_is_versioned_wal_with_foreign_keys(store):
    conn = sqlite3.connect(store._root / "jobs.sqlite3")
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 6
    assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    conn.close()


def test_foreign_owner_and_unknown_id_raise_the_same_error(store, job):
    with pytest.raises(JobNotFound) as foreign:
        store.get_job(job, "mallory")
    with pytest.raises(JobNotFound) as unknown:
        store.get_job("0" * 32, "alice")
    assert type(foreign.value) is type(unknown.value)
    assert str(foreign.value) == str(unknown.value) == "job not found"


@pytest.mark.parametrize("bad_id", ["../x", "a" * 31, "A" * 32, "", "a" * 31 + "\x00", "a" * 32 + "\n"])
@pytest.mark.parametrize("method", ["get_job", "list_uploads", "set_keep_source", "purge_source_archives",
                                    "delete_job", "add_upload", "upload_path"])
def test_malformed_job_id_is_rejected_before_any_db_or_filesystem_access(store, monkeypatch, method, bad_id):
    def boom(*a, **k):
        raise AssertionError("database touched")

    monkeypatch.setattr(store_module.sqlite3, "connect", boom)
    before = sorted(p.name for p in store._root.iterdir())
    args = {"get_job": ("alice",), "list_uploads": ("alice",), "set_keep_source": ("alice", True),
            "purge_source_archives": ("alice",), "delete_job": ("alice",),
            "add_upload": ("alice", "a.txt", b"x", InputKind.manifest), "upload_path": ("alice", 1)}[method]
    with pytest.raises(JobNotFound):
        getattr(store, method)(bad_id, *args)
    assert sorted(p.name for p in store._root.iterdir()) == before


@pytest.mark.parametrize("owner", ["", "   ", "o" * 129])
def test_create_job_rejects_invalid_owner(store, owner):
    with pytest.raises(ValueError, match="invalid owner id"):
        store.create_job(owner, "d", "1")
    assert [p.name for p in store._root.iterdir() if p.is_dir()] == []


def test_device_name_credentials_are_scrubbed_before_storage(store):
    job_id = store.create_job("alice", "Pump https://user:pw@h/x", "1.0 ghp:tok@host.example/p")
    rec = store.get_job(job_id, "alice")
    assert rec.device_name == "Pump https://h/.../x"
    assert "pw@" not in _db_text(store._root).decode("latin-1")
    assert "tok@" not in _db_text(store._root).decode("latin-1")


def test_device_name_is_capped_at_200_chars(store):
    job_id = store.create_job("alice", " ".join(["word"] * 100), "1")
    assert len(store.get_job(job_id, "alice").device_name) <= 200


def test_sql_metacharacters_are_data_not_sql(store):
    evil = "'); DROP TABLE jobs;--"
    job_id = store.create_job(evil, evil, evil)
    assert store.get_job(job_id, evil).owner_id == evil
    with pytest.raises(JobNotFound):
        store.get_job(job_id, "x' OR '1'='1")
    assert store.get_job(job_id, evil).id == job_id  # table survived


def test_create_job_leaves_nothing_when_directory_setup_fails(store, monkeypatch):
    def boom(self, job_dir):
        job_dir.mkdir(mode=0o700)
        raise OSError("disk full: /secret/path")

    monkeypatch.setattr(JobStore, "_make_job_dirs", boom)
    with pytest.raises(JobError) as err:
        store.create_job("alice", "d", "1")
    assert "secret" not in str(err.value)
    assert [p.name for p in store._root.iterdir() if p.is_dir()] == []
    conn = sqlite3.connect(store._root / "jobs.sqlite3")
    assert conn.execute("SELECT COUNT(*) FROM jobs").fetchone()[0] == 0
    conn.close()


def test_set_keep_source_roundtrip(store, job):
    store.set_keep_source(job, "alice", True)
    assert store.get_job(job, "alice").keep_source is True
    store.set_keep_source(job, "alice", False)
    assert store.get_job(job, "alice").keep_source is False


def test_set_keep_source_foreign_owner_raises(store, job):
    with pytest.raises(JobNotFound):
        store.set_keep_source(job, "mallory", True)


# --------------------------------------------------------------- uploads

def test_add_upload_stores_bytes_and_metadata(store, job, clock):
    rec = store.add_upload(job, "alice", "requirements.txt", b"flask==1\n", InputKind.manifest)
    assert rec.stored_name == f"{rec.id:04d}-requirements.txt"
    assert (rec.job_id, rec.display_name, rec.kind, rec.size) == (job, "requirements.txt", InputKind.manifest, 9)
    assert rec.created == T0
    path = store.upload_path(job, "alice", rec.id)
    assert path == _job_dir(store, job) / "uploads" / rec.stored_name
    assert path.read_bytes() == b"flask==1\n"


def test_sha256_is_of_the_stored_bytes(store, job):
    import hashlib
    rec = store.add_upload(job, "alice", "a.txt", b"hello", InputKind.document)
    assert rec.sha256 == hashlib.sha256(b"hello").hexdigest()


@pytest.mark.parametrize("filename, display, stem", [
    ("../../etc/passwd", "passwd", "passwd"),
    ("C:\\a\\b.txt", "b.txt", "b.txt"),
    ("a/b/c.csv", "c.csv", "c.csv"),
    (".hidden", "hidden", "hidden"),
    ("a\x00b.txt", "ab.txt", "ab.txt"),
    ("my  file (1).txt", "my file (1).txt", "my_file__1_.txt"),
    ("\u202egnp.exe", "gnp.exe", "gnp.exe"),
])
def test_filename_is_reduced_to_a_safe_basename(store, job, filename, display, stem):
    rec = store.add_upload(job, "alice", filename, b"x", InputKind.document)
    assert rec.display_name == display
    assert rec.stored_name == f"{rec.id:04d}-{stem}"
    assert (_job_dir(store, job) / "uploads" / rec.stored_name).read_bytes() == b"x"


def test_unicode_filename_stored_name_is_ascii_only(store, job):
    rec = store.add_upload(job, "alice", "r\u00e9sum\u00e9-\u05e9\u05dc\u05d5\u05dd.pdf", b"x", InputKind.document)
    assert re.fullmatch(r"\d{4}-[A-Za-z0-9._-]+", rec.stored_name)
    assert rec.stored_name.endswith(".pdf")
    assert "\u05e9" in rec.display_name  # display keeps the real characters


def test_long_filename_is_capped_and_keeps_its_extension(store, job):
    rec = store.add_upload(job, "alice", "x" * 500 + ".txt", b"x", InputKind.document)
    assert len(rec.display_name) <= 120
    assert rec.stored_name.endswith(".txt")
    assert len(rec.stored_name) <= 110
    assert (_job_dir(store, job) / "uploads" / rec.stored_name).exists()


def test_display_name_credentials_are_scrubbed(store, job):
    rec = store.add_upload(job, "alice", "https:__user:pw@h_x.txt", b"x", InputKind.document)
    assert "pw@" not in rec.display_name
    assert "pw@" not in _db_text(store._root).decode("latin-1")


@pytest.mark.parametrize("filename", ["", "   ", "..", "...", ". . .", "a/", "dir\\", "\x00", "\u202e"])
def test_unusable_filename_is_rejected_without_echo(store, job, filename):
    with pytest.raises(UploadRejected) as err:
        store.add_upload(job, "alice", filename, b"x", InputKind.document)
    assert str(err.value) == "upload file name rejected"
    assert list((_job_dir(store, job) / "uploads").iterdir()) == []
    assert store.list_uploads(job, "alice") == []


def test_same_name_uploads_get_distinct_stored_names(store, job):
    a = store.add_upload(job, "alice", "requirements.txt", b"a", InputKind.manifest)
    b = store.add_upload(job, "alice", "requirements.txt", b"b", InputKind.manifest)
    assert a.stored_name != b.stored_name
    assert store.upload_path(job, "alice", a.id).read_bytes() == b"a"
    assert store.upload_path(job, "alice", b.id).read_bytes() == b"b"


def test_empty_upload_is_rejected(store, job):
    with pytest.raises(UploadRejected, match="upload is empty"):
        store.add_upload(job, "alice", "a.txt", b"", InputKind.document)
    assert store.list_uploads(job, "alice") == []


def test_oversize_upload_is_rejected_and_leaves_nothing(tmp_path):
    small = JobStore(tmp_path / "d", max_upload_bytes=10)
    job_id = small.create_job("alice", "d", "1")
    with pytest.raises(UploadRejected, match="upload too large"):
        small.add_upload(job_id, "alice", "a.txt", b"x" * 11, InputKind.document)
    assert small.add_upload(job_id, "alice", "b.txt", b"x" * 10, InputKind.document).size == 10  # boundary kept
    assert [u.display_name for u in small.list_uploads(job_id, "alice")] == ["b.txt"]
    assert len(list((small._root / job_id / "uploads").iterdir())) == 1


def test_per_job_total_cap_is_enforced(tmp_path):
    small = JobStore(tmp_path / "d", max_job_bytes=10)
    job_id = small.create_job("alice", "d", "1")
    small.add_upload(job_id, "alice", "a.txt", b"x" * 6, InputKind.document)
    with pytest.raises(UploadRejected, match="job size limit"):
        small.add_upload(job_id, "alice", "b.txt", b"x" * 5, InputKind.document)
    assert len(small.list_uploads(job_id, "alice")) == 1
    small.add_upload(job_id, "alice", "c.txt", b"x" * 4, InputKind.document)  # exactly at the cap


def test_per_job_count_cap_is_enforced(tmp_path):
    small = JobStore(tmp_path / "d", max_uploads_per_job=2)
    job_id = small.create_job("alice", "d", "1")
    small.add_upload(job_id, "alice", "a.txt", b"x", InputKind.document)
    small.add_upload(job_id, "alice", "b.txt", b"x", InputKind.document)
    with pytest.raises(UploadRejected, match="upload count limit"):
        small.add_upload(job_id, "alice", "c.txt", b"x", InputKind.document)
    assert len(small.list_uploads(job_id, "alice")) == 2


def test_unknown_kind_is_rejected(store, job):
    with pytest.raises(UploadRejected, match="unknown input kind"):
        store.add_upload(job, "alice", "a.txt", b"x", "nonsense")
    assert store.list_uploads(job, "alice") == []


def test_add_upload_foreign_owner_raises_job_not_found(store, job):
    with pytest.raises(JobNotFound):
        store.add_upload(job, "mallory", "a.txt", b"x", InputKind.document)
    assert list((_job_dir(store, job) / "uploads").iterdir()) == []


def test_add_upload_to_finalized_job_is_locked(store, job):
    """Finalization is Task 12c; here the status is set with direct SQL."""
    conn = sqlite3.connect(store._root / "jobs.sqlite3")
    conn.execute("UPDATE jobs SET status = 'finalized' WHERE id = ?", (job,))
    conn.commit()
    conn.close()
    with pytest.raises(JobLocked, match="job is finalized"):
        store.add_upload(job, "alice", "a.txt", b"x", InputKind.document)
    assert list((_job_dir(store, job) / "uploads").iterdir()) == []


def test_database_failure_after_the_file_write_removes_the_file(store, job, monkeypatch):
    def boom(self, conn, seq, stored_name):
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(JobStore, "_finish_upload", boom)
    with pytest.raises(JobError) as err:
        store.add_upload(job, "alice", "a.txt", b"x", InputKind.document)
    assert str(err.value) == "job storage error"
    assert list((_job_dir(store, job) / "uploads").iterdir()) == []
    monkeypatch.undo()
    assert store.list_uploads(job, "alice") == []


def test_failed_file_write_leaves_no_row(store, job, monkeypatch):
    def boom(fd, data):
        raise OSError("no space left on /secret/path")

    monkeypatch.setattr(store_module, "_write_all", boom)
    with pytest.raises(JobError) as err:
        store.add_upload(job, "alice", "a.txt", b"x", InputKind.document)
    assert "secret" not in str(err.value)
    assert list((_job_dir(store, job) / "uploads").iterdir()) == []
    assert store.list_uploads(job, "alice") == []


def test_preexisting_file_is_never_overwritten_or_removed(store, job):
    victim = _job_dir(store, job) / "uploads" / "0001-a.txt"
    victim.write_bytes(b"precious")
    with pytest.raises(JobError):
        store.add_upload(job, "alice", "a.txt", b"x", InputKind.document)
    assert victim.read_bytes() == b"precious"
    assert store.list_uploads(job, "alice") == []


def test_symlinked_uploads_dir_is_refused(store, job, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    uploads = _job_dir(store, job) / "uploads"
    uploads.rmdir()
    uploads.symlink_to(outside)
    with pytest.raises(JobError) as err:
        store.add_upload(job, "alice", "a.txt", b"x", InputKind.document)
    assert type(err.value) is JobError  # a storage fault, not a rejected upload
    assert list(outside.iterdir()) == []
    assert store.list_uploads(job, "alice") == []


def test_list_uploads_is_ordered_by_id(store, job):
    names = ["c.txt", "a.txt", "b.txt"]
    for n in names:
        store.add_upload(job, "alice", n, b"x", InputKind.document)
    listed = store.list_uploads(job, "alice")
    assert [u.display_name for u in listed] == names
    assert [u.id for u in listed] == sorted(u.id for u in listed)


def test_list_uploads_foreign_owner_raises(store, job):
    with pytest.raises(JobNotFound):
        store.list_uploads(job, "mallory")


def test_upload_path_of_another_jobs_upload_is_not_found(store, job):
    other = store.create_job("alice", "d2", "1")
    rec = store.add_upload(other, "alice", "a.txt", b"x", InputKind.document)
    with pytest.raises(JobNotFound):
        store.upload_path(job, "alice", rec.id)


def test_upload_path_foreign_owner_and_unknown_upload_not_found(store, job):
    rec = store.add_upload(job, "alice", "a.txt", b"x", InputKind.document)
    with pytest.raises(JobNotFound):
        store.upload_path(job, "mallory", rec.id)
    with pytest.raises(JobNotFound):
        store.upload_path(job, "alice", rec.id + 100)


def test_upload_path_refuses_a_stored_file_replaced_by_a_symlink(store, job, tmp_path):
    rec = store.add_upload(job, "alice", "a.txt", b"x", InputKind.document)
    target = store.upload_path(job, "alice", rec.id)
    secret = tmp_path / "secret.txt"
    secret.write_text("s")
    target.unlink()
    target.symlink_to(secret)
    with pytest.raises(JobNotFound):
        store.upload_path(job, "alice", rec.id)


def test_concurrent_uploads_get_distinct_names_and_rows(store, job):
    results, errors = [], []

    def work(i):
        try:
            results.append(store.add_upload(job, "alice", "same.txt", bytes([65 + i]), InputKind.document))
        except Exception as e:  # pragma: no cover - failure path
            errors.append(e)

    threads = [threading.Thread(target=work, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    assert len({r.stored_name for r in results}) == 8
    assert len(store.list_uploads(job, "alice")) == 8
    assert len(list((_job_dir(store, job) / "uploads").iterdir())) == 8


# ------------------------------------------------- purge / delete / retention

def test_purge_source_archives_removes_only_sources_and_work(store, job):
    src = store.add_upload(job, "alice", "src.zip", b"zipdata", InputKind.source_archive)
    keep = store.add_upload(job, "alice", "req.txt", b"flask", InputKind.manifest)
    work = _job_dir(store, job) / "work"
    (work / "sub").mkdir()
    (work / "sub" / "extracted.c").write_text("int main;")
    store.purge_source_archives(job, "alice")
    uploads = _job_dir(store, job) / "uploads"
    assert not (uploads / src.stored_name).exists()
    assert (uploads / keep.stored_name).read_bytes() == b"flask"
    assert list(work.iterdir()) == []
    assert work.is_dir()
    by_id = {u.id: u for u in store.list_uploads(job, "alice")}
    assert by_id[src.id].purged is True
    assert by_id[keep.id].purged is False
    with pytest.raises(JobNotFound):
        store.upload_path(job, "alice", src.id)


def test_purge_source_archives_is_idempotent(store, job):
    store.add_upload(job, "alice", "src.zip", b"zipdata", InputKind.source_archive)
    store.purge_source_archives(job, "alice")
    store.purge_source_archives(job, "alice")
    assert (_job_dir(store, job) / "work").is_dir()


def test_purged_upload_no_longer_counts_toward_job_caps(tmp_path):
    small = JobStore(tmp_path / "d", max_job_bytes=10)
    job_id = small.create_job("alice", "d", "1")
    small.add_upload(job_id, "alice", "s.zip", b"x" * 10, InputKind.source_archive)
    small.purge_source_archives(job_id, "alice")
    small.add_upload(job_id, "alice", "b.txt", b"x" * 10, InputKind.document)


def test_purge_source_archives_foreign_owner_raises_and_keeps_data(store, job):
    rec = store.add_upload(job, "alice", "src.zip", b"z", InputKind.source_archive)
    with pytest.raises(JobNotFound):
        store.purge_source_archives(job, "mallory")
    assert store.upload_path(job, "alice", rec.id).exists()


def test_purge_source_archives_does_not_follow_a_symlink_in_work(store, job, tmp_path):
    outside = tmp_path / "outside.txt"
    outside.write_text("keep")
    (_job_dir(store, job) / "work" / "link").symlink_to(outside)
    store.purge_source_archives(job, "alice")
    assert outside.read_text() == "keep"
    assert list((_job_dir(store, job) / "work").iterdir()) == []


def test_delete_job_removes_directory_and_rows(store, job):
    store.add_upload(job, "alice", "a.txt", b"x", InputKind.document)
    store.delete_job(job, "alice")
    assert not _job_dir(store, job).exists()
    with pytest.raises(JobNotFound):
        store.get_job(job, "alice")
    conn = sqlite3.connect(store._root / "jobs.sqlite3")
    assert conn.execute("SELECT COUNT(*) FROM uploads").fetchone()[0] == 0
    conn.close()


def test_delete_job_is_idempotent(store, job):
    store.delete_job(job, "alice")
    store.delete_job(job, "alice")


def test_delete_job_by_a_foreign_owner_changes_nothing(store, job):
    store.delete_job(job, "mallory")
    assert store.get_job(job, "alice").id == job
    assert _job_dir(store, job).is_dir()


def test_delete_job_does_not_follow_symlinks_planted_in_work(store, job, tmp_path):
    outside_file = tmp_path / "outside.txt"
    outside_file.write_text("keep")
    outside_dir = tmp_path / "outside_dir"
    outside_dir.mkdir()
    (outside_dir / "f").write_text("keep too")
    work = _job_dir(store, job) / "work"
    (work / "file_link").symlink_to(outside_file)
    (work / "dir_link").symlink_to(outside_dir)
    store.delete_job(job, "alice")
    assert not _job_dir(store, job).exists()
    assert outside_file.read_text() == "keep"
    assert (outside_dir / "f").read_text() == "keep too"


def test_delete_job_when_the_job_directory_is_itself_a_symlink(store, job, tmp_path):
    outside = tmp_path / "outside_dir"
    outside.mkdir()
    (outside / "f").write_text("keep")
    jdir = _job_dir(store, job)
    for p in sorted(jdir.rglob("*"), reverse=True):
        p.rmdir()
    jdir.rmdir()
    jdir.symlink_to(outside)
    store.delete_job(job, "alice")
    assert not jdir.exists() and not jdir.is_symlink()
    assert (outside / "f").read_text() == "keep"


def test_delete_job_failure_keeps_the_rows_so_it_can_be_retried(store, job, monkeypatch):
    def boom(*a, **k):
        raise OSError("busy: /secret/path")

    monkeypatch.setattr(store_module.shutil, "rmtree", boom)
    with pytest.raises(JobError) as err:
        store.delete_job(job, "alice")
    assert "secret" not in str(err.value)
    monkeypatch.undo()
    assert store.get_job(job, "alice").id == job
    store.delete_job(job, "alice")
    assert not _job_dir(store, job).exists()


def test_deleted_data_does_not_linger_in_the_database_or_wal_file(store):
    job_id = store.create_job("alice", "Distinctive-Device-Name", "1")
    other = sqlite3.connect(store._root / "jobs.sqlite3")  # a second open connection keeps the WAL alive
    other.execute("SELECT COUNT(*) FROM jobs").fetchall()
    assert b"Distinctive-Device-Name" in _db_text(store._root)
    store.delete_job(job_id, "alice")
    assert b"Distinctive-Device-Name" not in _db_text(store._root)
    other.close()


def test_purge_expired_also_scrubs_the_wal(store, clock):
    store.create_job("alice", "Distinctive-Expired-Name", "1")
    other = sqlite3.connect(store._root / "jobs.sqlite3")
    other.execute("SELECT COUNT(*) FROM jobs").fetchall()
    clock.t = T0 + timedelta(days=3)
    store.purge_expired(1)
    assert b"Distinctive-Expired-Name" not in _db_text(store._root)
    other.close()


def test_purge_expired_boundary_exactly_max_age_is_deleted(store, clock):
    """Pinned: a job whose age equals max_age_days is expired (age >= limit)."""
    old = store.create_job("alice", "old", "1")
    clock.t = T0 + timedelta(days=7) - timedelta(seconds=1)
    young = store.create_job("alice", "young", "1")
    clock.t = T0 + timedelta(days=7)
    assert store.purge_expired(7).deleted == (old,)
    assert not _job_dir(store, old).exists()
    assert store.get_job(young, "alice").id == young


def test_purge_expired_one_second_short_of_the_limit_is_kept(store, clock):
    job_id = store.create_job("alice", "d", "1")
    clock.t = T0 + timedelta(days=7) - timedelta(seconds=1)
    assert store.purge_expired(7).deleted == ()
    assert store.get_job(job_id, "alice").id == job_id


def test_purge_expired_also_deletes_finalized_jobs(store, clock):
    job_id = store.create_job("alice", "d", "1")
    store.add_upload(job_id, "alice", "a.txt", b"x", InputKind.document)
    conn = sqlite3.connect(store._root / "jobs.sqlite3")
    conn.execute("UPDATE jobs SET status = 'finalized' WHERE id = ?", (job_id,))
    conn.commit()
    conn.close()
    clock.t = T0 + timedelta(days=30)
    assert store.purge_expired(30).deleted == (job_id,)
    assert not _job_dir(store, job_id).exists()


@pytest.mark.parametrize("days", [0, -1, True, 10**9, 36_501, 1.5])
def test_purge_expired_requires_an_integer_day_count_in_range(store, days):
    with pytest.raises(ValueError, match="max_age_days must be an integer from 1 to 36500"):
        store.purge_expired(days)


# ---------------------------------------------------------- permissions

def test_directories_are_0700_and_files_0600(store, job):
    rec = store.add_upload(job, "alice", "a.txt", b"x", InputKind.document)
    mode = lambda p: stat.S_IMODE(p.stat().st_mode)  # noqa: E731
    jdir = _job_dir(store, job)
    assert mode(store._root) == 0o700
    assert mode(jdir) == mode(jdir / "uploads") == mode(jdir / "work") == 0o700
    assert mode(jdir / "uploads" / rec.stored_name) == 0o600
    assert mode(store._root / "jobs.sqlite3") == 0o600


def test_permissions_hold_under_a_permissive_umask(tmp_path):
    old = os.umask(0o000)
    try:
        s = JobStore(tmp_path / "d")
        job_id = s.create_job("alice", "d", "1")
        rec = s.add_upload(job_id, "alice", "a.txt", b"x", InputKind.document)
    finally:
        os.umask(old)
    jdir = s._root / job_id
    assert stat.S_IMODE(jdir.stat().st_mode) == 0o700
    assert stat.S_IMODE((jdir / "uploads").stat().st_mode) == 0o700
    assert stat.S_IMODE((jdir / "uploads" / rec.stored_name).stat().st_mode) == 0o600
    assert stat.S_IMODE((s._root / "jobs.sqlite3").stat().st_mode) == 0o600


# ------------------------------------------- failed removal, retention, hardening

def _make_blocked(store, job_id, mode):
    blocked = _job_dir(store, job_id) / "work" / "blocked"
    blocked.mkdir()
    (blocked / "f.txt").write_text("customer data")
    blocked.chmod(mode)
    return blocked


def test_delete_job_fixes_an_odd_mode_directory_and_removes_it(store, job):
    _make_blocked(store, job, 0o500)
    store.delete_job(job, "alice")
    assert not _job_dir(store, job).exists()


def test_delete_job_fixes_an_unreadable_directory_and_removes_it(store, job):
    _make_blocked(store, job, 0o000)
    store.delete_job(job, "alice")
    assert not _job_dir(store, job).exists()
    with pytest.raises(JobNotFound):
        store.get_job(job, "alice")


def test_persistent_removal_failure_keeps_rows_and_raises_job_error(store, job, monkeypatch):
    store.add_upload(job, "alice", "a.txt", b"x", InputKind.document)

    def deny(path, *a, **k):
        raise PermissionError("denied: /secret/path")

    monkeypatch.setattr(store_module.shutil, "rmtree", deny)
    with pytest.raises(JobError) as err:
        store.delete_job(job, "alice")
    assert str(err.value) == "job storage error"
    monkeypatch.undo()
    assert store.get_job(job, "alice").id == job
    assert len(store.list_uploads(job, "alice")) == 1
    store.delete_job(job, "alice")  # a later retry succeeds
    assert not _job_dir(store, job).exists()


def test_purge_expired_continues_past_a_job_that_cannot_be_removed(store, clock, monkeypatch):
    stuck = store.create_job("alice", "stuck", "1")
    clock.t = T0 + timedelta(hours=1)
    younger = store.create_job("bob", "younger", "1")
    clock.t = T0 + timedelta(days=9)
    real = shutil.rmtree

    def selective(path, *a, **k):
        if stuck in str(path):
            raise PermissionError("denied")
        return real(path, *a, **k)

    monkeypatch.setattr(store_module.shutil, "rmtree", selective)
    result = store.purge_expired(7)
    assert result.deleted == (younger,)
    assert result.failed == (stuck,)
    assert not _job_dir(store, younger).exists()
    assert store.get_job(stuck, "alice").id == stuck  # rows kept with the files
    monkeypatch.undo()
    assert store.purge_expired(7) == PurgeResult(deleted=(stuck,), failed=())


def test_purge_expired_result_is_a_frozen_dataclass(store):
    result = store.purge_expired(1)
    assert (result.deleted, result.failed) == ((), ())
    assert isinstance(result.deleted, tuple) and isinstance(result.failed, tuple)
    with pytest.raises(dataclasses.FrozenInstanceError):
        result.deleted = ("x",)


def test_long_path_keeps_its_real_basename(store, job):
    rec = store.add_upload(job, "alice", "d/" * 800 + "real.txt", b"x", InputKind.document)
    assert rec.display_name == "real.txt"
    assert rec.stored_name == f"{rec.id:04d}-real.txt"


def test_long_backslash_path_keeps_its_real_basename(store, job):
    rec = store.add_upload(job, "alice", "d\\" * 800 + "real.txt", b"x", InputKind.document)
    assert rec.display_name == "real.txt"


def test_purge_source_archives_refuses_when_uploads_is_not_the_real_directory(store, job, tmp_path):
    rec = store.add_upload(job, "alice", "src.zip", b"z", InputKind.source_archive)
    uploads = _job_dir(store, job) / "uploads"
    moved = tmp_path / "moved"
    uploads.rename(moved)
    uploads.symlink_to(moved)
    with pytest.raises(JobError):
        store.purge_source_archives(job, "alice")
    assert (moved / rec.stored_name).exists()
    assert [u.purged for u in store.list_uploads(job, "alice")] == [False]


def test_database_lock_timeout_becomes_a_constant_job_error(store, job):
    store._timeout = 0.05
    blocker = sqlite3.connect(store._root / "jobs.sqlite3", isolation_level=None)
    blocker.execute("BEGIN IMMEDIATE")
    try:
        with pytest.raises(JobError) as err:
            store.set_keep_source(job, "alice", True)
    finally:
        blocker.execute("ROLLBACK")
        blocker.close()
    assert str(err.value) == "job storage error"


@pytest.mark.slow
def test_checkpoint_never_stalls_behind_an_open_reader(store, job):
    import time
    reader = sqlite3.connect(store._root / "jobs.sqlite3", isolation_level=None)
    reader.execute("BEGIN")
    reader.execute("SELECT COUNT(*) FROM jobs").fetchall()  # holds a snapshot: the checkpoint is busy
    started = time.perf_counter()
    store.delete_job(job, "alice")
    elapsed = time.perf_counter() - started
    reader.execute("ROLLBACK")
    reader.close()
    assert elapsed < 5  # not DB_TIMEOUT (30 s)
    with pytest.raises(JobNotFound):
        store.get_job(job, "alice")


def test_permission_retry_does_not_chmod_through_a_symlink(store, job, tmp_path):
    outside = tmp_path / "outside_dir"
    outside.mkdir()
    outside.chmod(0o500)
    work = _job_dir(store, job) / "work"
    (work / "link").symlink_to(outside)
    _make_blocked(store, job, 0o500)  # forces the chmod-and-retry path
    try:
        store.delete_job(job, "alice")
        assert not _job_dir(store, job).exists()
        assert stat.S_IMODE(outside.stat().st_mode) == 0o500
    finally:
        outside.chmod(0o700)


def test_delete_job_removes_a_tree_deeper_than_the_recursion_and_descriptor_limits(store, job):
    blocked = _job_dir(store, job) / "work" / "blocked"
    blocked.mkdir()
    fd = os.open(blocked, os.O_RDONLY | os.O_DIRECTORY)
    for _ in range(1200):  # fd-relative, so building it never hits PATH_MAX
        os.mkdir("d", 0o700, dir_fd=fd)
        child = os.open("d", os.O_RDONLY | os.O_DIRECTORY, dir_fd=fd)
        os.close(fd)
        fd = child
    os.close(os.open("f", os.O_WRONLY | os.O_CREAT, 0o600, dir_fd=fd))
    os.close(fd)
    blocked.chmod(0o000)
    store.delete_job(job, "alice")
    assert not _job_dir(store, job).exists()


# ------------------------------------------------------------ results blobs (Task 12b)

def _finalize(store, job_id):
    conn = sqlite3.connect(store._root / "jobs.sqlite3")
    conn.execute("UPDATE jobs SET status = 'finalized' WHERE id = ?", (job_id,))
    conn.commit()
    conn.close()


def test_result_roundtrip_and_missing_is_none(store, job):
    assert store.read_result(job, "alice", "answers.json") is None
    store.write_result(job, "alice", "answers.json", b'{"a": 1}')
    assert store.read_result(job, "alice", "answers.json") == b'{"a": 1}'
    store.write_result(job, "alice", "answers.json", b"2")
    assert store.read_result(job, "alice", "answers.json") == b"2"


def test_result_file_is_private_under_results_dir(store, job):
    store.write_result(job, "alice", "result.json", b"x")
    path = _job_dir(store, job) / "results" / "result.json"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700


@pytest.mark.parametrize("name", ["", "A.json", "../x", "a/b", ".", "..", ".hidden", "a" * 65, "a b", "a\x00b"])
def test_result_name_is_validated_before_any_file_access(store, job, name):
    with pytest.raises(ValueError, match="^invalid result name$"):
        store.write_result(job, "alice", name, b"x")
    with pytest.raises(ValueError, match="^invalid result name$"):
        store.read_result(job, "alice", name)
    assert list((_job_dir(store, job) / "results").iterdir()) == []


def test_result_size_cap_is_160_mib_and_oversize_is_result_too_large(store, job, monkeypatch):
    assert store_module.MAX_RESULT_BYTES == 160 * 1024 * 1024
    monkeypatch.setattr(store_module, "MAX_RESULT_BYTES", 1000)
    store.write_result(job, "alice", "big", b"x" * 1000)
    with pytest.raises(ResultTooLarge, match="^result too large$"):
        store.write_result(job, "alice", "big2", b"x" * 1001)
    assert store.read_result(job, "alice", "big2") is None


def test_result_over_the_cap_on_disk_is_refused_on_read(store, job, monkeypatch):
    store.write_result(job, "alice", "big", b"x" * 1000)
    monkeypatch.setattr(store_module, "MAX_RESULT_BYTES", 999)
    with pytest.raises(ResultUnreadable, match="^stored result is unreadable$"):
        store.read_result(job, "alice", "big")


def test_result_write_to_finalized_job_is_locked(store, job):
    _finalize(store, job)
    with pytest.raises(JobLocked, match="^job is finalized$"):
        store.write_result(job, "alice", "result.json", b"x")


def test_result_foreign_owner_is_not_found(store, job):
    store.write_result(job, "alice", "result.json", b"x")
    with pytest.raises(JobNotFound):
        store.read_result(job, "mallory", "result.json")
    with pytest.raises(JobNotFound):
        store.write_result(job, "mallory", "result.json", b"y")


def test_failed_result_replace_keeps_old_content_and_leaves_no_temp_file(store, job, monkeypatch):
    store.write_result(job, "alice", "result.json", b"old")

    def boom(src, dst):
        raise OSError("disk")
    monkeypatch.setattr(store_module.os, "replace", boom)
    with pytest.raises(JobError, match="^job storage error$"):
        store.write_result(job, "alice", "result.json", b"new")
    monkeypatch.undo()
    assert store.read_result(job, "alice", "result.json") == b"old"
    assert [p.name for p in (_job_dir(store, job) / "results").iterdir()] == ["result.json"]


def test_result_symlink_in_results_dir_is_not_followed(store, job, tmp_path):
    store.write_result(job, "alice", "a", b"x")
    secret = tmp_path / "secret"
    secret.write_bytes(b"top secret")
    link = _job_dir(store, job) / "results" / "link"
    link.symlink_to(secret)
    with pytest.raises(ResultUnreadable, match="^stored result is unreadable$"):
        store.read_result(job, "alice", "link")


def test_delete_job_removes_results(store, job):
    store.write_result(job, "alice", "result.json", b"x")
    store.delete_job(job, "alice")
    assert not _job_dir(store, job).exists()


# ---------------------------------------------------------------- run lock

def test_begin_run_twice_raises_busy_until_end_run(store, job):
    token = store.begin_run(job, "alice")
    assert re.fullmatch(r"[0-9a-f]{32}", token)
    with pytest.raises(JobBusy, match="^job is already running$"):
        store.begin_run(job, "alice")
    store.end_run(job, "alice", token)
    assert store.begin_run(job, "alice") != token


def test_stale_run_lock_is_taken_over_after_the_ttl(store, job, clock):
    store.begin_run(job, "alice")
    clock.t += timedelta(seconds=1799)
    with pytest.raises(JobBusy):
        store.begin_run(job, "alice")
    clock.t += timedelta(seconds=1)
    store.begin_run(job, "alice")  # exactly the ttl: stale


def test_run_lock_ttl_is_configurable(tmp_path, clock):
    s = JobStore(tmp_path / "d2", now=clock, run_lock_ttl_s=10)
    j = s.create_job("alice", "d", "1")
    s.begin_run(j, "alice")
    clock.t += timedelta(seconds=10)
    s.begin_run(j, "alice")


def test_superseded_run_cannot_end_touch_check_or_write(store, job, clock):
    a = store.begin_run(job, "alice")
    clock.t += timedelta(seconds=1800)
    b = store.begin_run(job, "alice")
    assert a != b
    store.end_run(job, "alice", a)  # a no-op: run B keeps the lock
    with pytest.raises(JobBusy):
        store.begin_run(job, "alice")
    for call in (lambda: store.check_run(job, "alice", a), lambda: store.touch_run(job, "alice", a),
                 lambda: store.write_result(job, "alice", "result.json", b"x", run_token=a),
                 lambda: store.purge_source_archives(job, "alice", [], run_token=a)):
        with pytest.raises(JobBusy, match="^run superseded$"):
            call()
    store.check_run(job, "alice", b)
    store.write_result(job, "alice", "result.json", b"x", run_token=b)
    assert store.read_result(job, "alice", "result.json") == b"x"


def test_heartbeats_keep_a_long_run_alive_past_the_ttl(store, job, clock):
    token = store.begin_run(job, "alice")
    for _ in range(5):
        clock.t += timedelta(seconds=1000)
        store.touch_run(job, "alice", token)
    with pytest.raises(JobBusy, match="^job is already running$"):
        store.begin_run(job, "alice")
    store.check_run(job, "alice", token)


def test_run_without_heartbeat_loses_the_lock(store, job, clock):
    token = store.begin_run(job, "alice")
    clock.t += timedelta(seconds=1800)
    store.begin_run(job, "alice")
    with pytest.raises(JobBusy, match="^run superseded$"):
        store.touch_run(job, "alice", token)


def test_malformed_run_token_is_rejected(store, job):
    with pytest.raises(ValueError, match="^invalid run token$"):
        store.end_run(job, "alice", "../x")


def test_two_threads_begin_run_exactly_one_wins(store, job):
    results = []
    barrier = threading.Barrier(2)

    def attempt():
        barrier.wait()
        try:
            store.begin_run(job, "alice")
            results.append("won")
        except JobBusy:
            results.append("busy")
    threads = [threading.Thread(target=attempt) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(results) == ["busy", "won"]


def test_begin_run_on_finalized_job_is_locked_and_foreign_is_not_found(store, job):
    with pytest.raises(JobNotFound):
        store.begin_run(job, "mallory")
    with pytest.raises(JobNotFound):
        store.end_run(job, "mallory", "0" * 32)
    _finalize(store, job)
    with pytest.raises(JobLocked):
        store.begin_run(job, "alice")


def test_add_upload_during_a_run_is_busy_and_allowed_again_after(store, job, clock):
    token = store.begin_run(job, "alice")
    with pytest.raises(JobBusy, match="^job is already running$"):
        store.add_upload(job, "alice", "a.txt", b"x", InputKind.document)
    assert store.list_uploads(job, "alice") == []
    store.end_run(job, "alice", token)
    store.add_upload(job, "alice", "a.txt", b"x", InputKind.document)


def test_add_upload_after_a_stale_lock_is_allowed(store, job, clock):
    store.begin_run(job, "alice")
    clock.t += timedelta(seconds=1800)
    store.add_upload(job, "alice", "a.txt", b"x", InputKind.document)


def _archive(store, job):
    return store.add_upload(job, "alice", "s.zip", b"zip", InputKind.source_archive)


def test_purge_with_ids_only_purges_those_archives(store, job):
    a, b = _archive(store, job), _archive(store, job)
    store.purge_source_archives(job, "alice", [a.id])
    assert [u.purged for u in store.list_uploads(job, "alice")] == [True, False]
    assert not (_job_dir(store, job) / "uploads" / a.stored_name).exists()
    assert (_job_dir(store, job) / "uploads" / b.stored_name).exists()


def test_customer_requested_purge_all_still_works(store, job):
    _archive(store, job)
    _archive(store, job)
    store.purge_source_archives(job, "alice")
    assert [u.purged for u in store.list_uploads(job, "alice")] == [True, True]


def test_purge_all_during_a_run_is_busy_and_does_not_touch_its_work_area(store, job):
    _archive(store, job)
    token = store.begin_run(job, "alice")
    work = store.run_work_dir(job, "alice", token)
    (work / "f").write_text("x")
    with pytest.raises(JobBusy):
        store.purge_source_archives(job, "alice")
    assert (work / "f").exists() and not store.list_uploads(job, "alice")[0].purged


def test_run_work_dir_and_clear_work_are_namespaced_by_token(store, job):
    a = store.begin_run(job, "alice")
    wa = store.run_work_dir(job, "alice", a)
    other = store.work_dir(job, "alice") / ("b" * 32)
    other.mkdir()
    store.clear_work(job, "alice", a)
    assert not wa.exists() and other.exists()
    store.clear_work(job, "alice")
    assert not other.exists() and store.work_dir(job, "alice").is_dir()


def test_purge_expired_skips_jobs_with_a_live_run_and_takes_stale_ones(store, clock):
    live = store.create_job("alice", "d", "1")
    store.begin_run(live, "alice")
    clock.t += timedelta(days=2)
    store.touch_run(live, "alice", _token_of(store, live))
    result = store.purge_expired(1)
    assert result.skipped == (live,) and result.deleted == ()
    clock.t += timedelta(seconds=1800)
    assert store.purge_expired(1).deleted == (live,)


def _token_of(store, job_id):
    conn = sqlite3.connect(store._root / "jobs.sqlite3")
    try:
        return conn.execute("SELECT run_token FROM jobs WHERE id = ?", (job_id,)).fetchone()[0]
    finally:
        conn.close()


# --------------------------------------------------------- schema upgrade

_V1_SCHEMA = (
    "CREATE TABLE jobs (id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, device_name TEXT NOT NULL,"
    " build_version TEXT NOT NULL, created TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open',"
    " keep_source INTEGER NOT NULL DEFAULT 0, finalized_by TEXT, finalized_at TEXT)",
    "CREATE TABLE uploads (id INTEGER PRIMARY KEY AUTOINCREMENT,"
    " job_id TEXT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE, display_name TEXT NOT NULL,"
    " stored_name TEXT NOT NULL, kind TEXT NOT NULL, size INTEGER NOT NULL, sha256 TEXT NOT NULL,"
    " created TEXT NOT NULL, purged INTEGER NOT NULL DEFAULT 0)",
    "CREATE INDEX uploads_job ON uploads(job_id)")


def test_store_upgrades_a_version_1_database_and_keeps_its_jobs(tmp_path, clock):
    data = tmp_path / "old"
    data.mkdir(mode=0o700)
    job_id = "a" * 32
    conn = sqlite3.connect(data / "jobs.sqlite3")
    for statement in _V1_SCHEMA:
        conn.execute(statement)
    conn.execute("INSERT INTO jobs (id, owner_id, device_name, build_version, created)"
                 " VALUES (?, 'alice', 'Pump', '1', '2026-01-01T00:00:00+00:00')", (job_id,))
    conn.execute("PRAGMA user_version=1")
    conn.commit()
    conn.close()
    (data / job_id / "uploads").mkdir(parents=True)
    (data / job_id / "work").mkdir()
    s = JobStore(data, now=clock)
    assert s.get_job(job_id, "alice").device_name == "Pump"
    token = s.begin_run(job_id, "alice")
    with pytest.raises(JobBusy):
        s.begin_run(job_id, "alice")
    s.end_run(job_id, "alice", token)
    s.write_result(job_id, "alice", "result.json", b"x")
    conn = sqlite3.connect(data / "jobs.sqlite3")
    assert conn.execute("PRAGMA user_version").fetchone()[0] == store_module.SCHEMA_VERSION == 6
    conn.close()


def test_future_schema_version_is_still_refused(tmp_path):
    data = tmp_path / "future"
    data.mkdir(mode=0o700)
    conn = sqlite3.connect(data / "jobs.sqlite3")
    conn.execute("PRAGMA user_version=7")
    conn.close()
    with pytest.raises(JobError, match="^unsupported job store schema version$"):
        JobStore(data)


def test_list_jobs_is_owner_scoped_and_newest_first(store, clock):
    first = store.create_job("alice", "Pump A", "1")
    clock.t += timedelta(seconds=5)
    second = store.create_job("alice", "Pump B", "2")
    store.create_job("bob", "Foreign", "9")
    assert [j.id for j in store.list_jobs("alice")] == [second, first]
    assert [j.device_name for j in store.list_jobs("bob")] == ["Foreign"]
    assert store.list_jobs("nobody") == []


def test_list_jobs_honours_the_limit(store, clock):
    for n in range(3):
        clock.t += timedelta(seconds=1)
        store.create_job("alice", f"Pump {n}", "1")
    assert [j.device_name for j in store.list_jobs("alice", limit=2)] == ["Pump 2", "Pump 1"]


def test_store_upgrades_a_version_4_database_with_the_owner_index(tmp_path, clock):
    s = JobStore(tmp_path / "d", now=clock)
    s.create_job("alice", "Pump", "1")
    conn = sqlite3.connect(s._root / "jobs.sqlite3")
    conn.execute("DROP INDEX jobs_owner")
    conn.execute("ALTER TABLE jobs DROP COLUMN author")
    conn.execute("PRAGMA user_version=4")
    conn.commit()
    conn.close()
    s = JobStore(tmp_path / "d", now=clock)
    conn = sqlite3.connect(s._root / "jobs.sqlite3")
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 6
    plan = conn.execute("EXPLAIN QUERY PLAN SELECT * FROM jobs WHERE owner_id = ? ORDER BY created DESC",
                        ("alice",)).fetchall()
    conn.close()
    assert any("jobs_owner" in row[3] for row in plan)
    assert [j.device_name for j in s.list_jobs("alice")] == ["Pump"]


def test_owner_usage_counts_jobs_and_unpurged_upload_bytes(store):
    a = store.create_job("alice", "A", "1")
    store.create_job("alice", "B", "1")
    other = store.create_job("bob", "C", "1")
    store.add_upload(a, "alice", "m.txt", b"x" * 10, InputKind.manifest)
    store.add_upload(other, "bob", "m.txt", b"y" * 99, InputKind.manifest)
    assert store.owner_usage("alice") == (2, 10)
    assert store.owner_usage("nobody") == (0, 0)
    store.delete_job(a, "alice")
    assert store.owner_usage("alice") == (1, 0)


def _race(count, fn):
    """Run fn(i) on `count` threads released together; returns the results (exceptions included)."""
    barrier = threading.Barrier(count)
    results = [None] * count

    def go(i):
        barrier.wait()
        try:
            results[i] = fn(i)
        except Exception as exc:  # noqa: BLE001 - the outcome is what the test inspects
            results[i] = exc

    threads = [threading.Thread(target=go, args=(i,)) for i in range(count)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return results


def test_create_job_enforces_max_jobs_atomically(store):
    results = _race(20, lambda i: store.create_job("alice", f"Pump {i}", "1", max_jobs=3))
    assert sum(isinstance(r, str) for r in results) == 3
    assert all(isinstance(r, str) or type(r).__name__ == "JobLimitReached" for r in results)
    assert store.owner_usage("alice")[0] == 3
    other = store.create_job("bob", "B", "1", max_jobs=3)  # another owner is unaffected
    assert other


def test_deleting_a_job_frees_job_quota(store):
    ids = [store.create_job("alice", f"P{i}", "1", max_jobs=2) for i in range(2)]
    with pytest.raises(JobLimitReached, match="^job limit reached$"):
        store.create_job("alice", "P3", "1", max_jobs=2)
    store.delete_job(ids[0], "alice")
    assert store.create_job("alice", "P3", "1", max_jobs=2)


def test_add_upload_enforces_max_owner_bytes_atomically_across_jobs(store):
    jobs = [store.create_job("alice", f"P{i}", "1") for i in range(4)]
    results = _race(20, lambda i: store.add_upload(jobs[i % 4], "alice", f"f{i}.txt", b"x" * 30_000,
                                                   InputKind.manifest, max_owner_bytes=100_000))
    assert sum(not isinstance(r, Exception) for r in results) == 3
    assert all(not isinstance(r, Exception) or type(r).__name__ == "StorageLimitReached" for r in results)
    assert store.owner_usage("alice")[1] == 90_000


def test_owner_byte_quota_ignores_other_owners_and_is_freed_by_deletion(store):
    a, b = store.create_job("alice", "A", "1"), store.create_job("bob", "B", "1")
    store.add_upload(b, "bob", "b.txt", b"y" * 90, InputKind.manifest, max_owner_bytes=100)
    store.add_upload(a, "alice", "a.txt", b"x" * 90, InputKind.manifest, max_owner_bytes=100)
    with pytest.raises(StorageLimitReached, match="^storage limit reached$"):
        store.add_upload(a, "alice", "a2.txt", b"x" * 20, InputKind.manifest, max_owner_bytes=100)
    store.delete_job(a, "alice")
    a2 = store.create_job("alice", "A2", "1")
    store.add_upload(a2, "alice", "a3.txt", b"x" * 100, InputKind.manifest, max_owner_bytes=100)


def test_purged_uploads_no_longer_count_against_the_owner_byte_quota(store):
    job = store.create_job("alice", "A", "1")
    store.add_upload(job, "alice", "src.zip", b"x" * 90, InputKind.source_archive, max_owner_bytes=100)
    with pytest.raises(StorageLimitReached):
        store.add_upload(job, "alice", "m.txt", b"y" * 20, InputKind.manifest, max_owner_bytes=100)
    store.purge_source_archives(job, "alice")
    store.add_upload(job, "alice", "m.txt", b"y" * 20, InputKind.manifest, max_owner_bytes=100)
    assert store.owner_usage("alice") == (1, 20)


# ------------------------------------------------------- orphaned run locks

def _running_flags(store, job):
    import sqlite3
    from contextlib import closing
    with closing(sqlite3.connect(store._db)) as conn:
        return conn.execute("SELECT running, run_started, run_token FROM jobs WHERE id = ?", (job,)).fetchone()


def test_release_orphaned_runs_frees_locks_and_work_but_nothing_else(store):
    running = store.create_job("alice", "d", "1")
    idle = store.create_job("alice", "d2", "1")
    other = store.create_job("bob", "d3", "1")
    token = store.begin_run(running, "alice")
    leftover = store.run_work_dir(running, "alice", token)
    (leftover / "extracted.c").write_bytes(b"source")
    store.write_result(running, "alice", "result.json", b"{}", run_token=token)
    store.update_overlay(idle, "alice", lambda raw: b'{"v":1}')
    other_token = store.begin_run(other, "bob")
    assert store.release_orphaned_runs() == 2
    assert _running_flags(store, running) == (0, None, None) and _running_flags(store, other) == (0, None, None)
    assert store.run_status(running, "alice") == "idle"
    assert not leftover.exists() and list(store.work_dir(running, "alice").iterdir()) == []
    assert store.read_result(running, "alice", "result.json") == b"{}"  # results untouched
    assert store.read_overlay(idle, "alice") == b'{"v":1}'
    assert store.release_orphaned_runs() == 0  # idempotent
    assert other_token and store.begin_run(running, "alice")  # runnable again


def test_release_orphaned_runs_leaves_finalized_jobs_alone(store):
    import sqlite3
    from contextlib import closing
    job = store.create_job("alice", "d", "1")
    with closing(sqlite3.connect(store._db)) as conn:
        conn.execute("UPDATE jobs SET status = 'finalized', running = 1, run_started = ?, run_token = ? "
                     "WHERE id = ?", ("2026-01-01T00:00:00+00:00", "a" * 32, job))
        conn.commit()
    assert store.release_orphaned_runs() == 0
    assert _running_flags(store, job)[0] == 1


def _plant_work(store, job, owner):
    token = store.begin_run(job, owner)
    leftover = store.run_work_dir(job, owner, token) / "extracted.c"
    leftover.write_bytes(b"source")
    return token, leftover


def test_release_orphaned_runs_keeps_the_work_of_finalized_jobs(store):
    import sqlite3
    from contextlib import closing
    job = store.create_job("alice", "d", "1")
    _, leftover = _plant_work(store, job, "alice")
    with closing(sqlite3.connect(store._db)) as conn:
        conn.execute("UPDATE jobs SET status = 'finalized' WHERE id = ?", (job,))
        conn.commit()
    assert store.release_orphaned_runs() == 0
    assert leftover.read_bytes() == b"source" and _running_flags(store, job)[0] == 1


def test_release_orphaned_runs_keeps_the_work_of_idle_jobs(store):
    job = store.create_job("alice", "d", "1")
    token, leftover = _plant_work(store, job, "alice")
    store.end_run(job, "alice", token)  # idle again, but a (later) run's files sit in work/
    assert store.release_orphaned_runs() == 0
    assert leftover.read_bytes() == b"source"


def test_release_orphaned_runs_never_follows_symlinks(store, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_bytes(b"keep")
    (tmp_path / "file.txt").write_bytes(b"keep")
    job = store.create_job("alice", "d", "1")
    token = store.begin_run(job, "alice")
    run_dir = store.run_work_dir(job, "alice", token)
    (run_dir / "dir_link").symlink_to(outside, target_is_directory=True)
    (run_dir / "file_link").symlink_to(tmp_path / "file.txt")
    assert store.release_orphaned_runs() == 1
    assert (outside / "keep.txt").read_bytes() == b"keep" and (tmp_path / "file.txt").read_bytes() == b"keep"
    assert not run_dir.exists()
    # work/ itself replaced by a link to a directory outside the data dir
    job2 = store.create_job("alice", "d2", "1")
    store.begin_run(job2, "alice")
    work = store.work_dir(job2, "alice")
    shutil_target = tmp_path / "outside2"
    shutil_target.mkdir()
    (shutil_target / "keep.txt").write_bytes(b"keep")
    work.rmdir()
    work.symlink_to(shutil_target, target_is_directory=True)
    assert store.release_orphaned_runs() == 1  # the lock is freed; the link is not followed
    assert (shutil_target / "keep.txt").read_bytes() == b"keep"


def test_job_author_is_stored_scrubbed_and_defaults_to_empty(store):
    plain = store.create_job("alice", "Pump", "1")
    named = store.create_job("alice", "Pump", "1", author="  Acme  Medical ")
    assert store.get_job(plain, "alice").author == ""
    assert store.get_job(named, "alice").author == "Acme Medical"


def test_store_upgrades_a_version_5_database_with_the_author_column(tmp_path, clock):
    s = JobStore(tmp_path / "d", now=clock)
    job = s.create_job("alice", "Pump", "1")
    conn = sqlite3.connect(s._root / "jobs.sqlite3")
    conn.execute("ALTER TABLE jobs DROP COLUMN author")
    conn.execute("PRAGMA user_version=5")
    conn.commit()
    conn.close()
    s = JobStore(tmp_path / "d", now=clock)
    assert s.get_job(job, "alice").author == ""
    assert s.get_job(s.create_job("alice", "P2", "1", author="Acme"), "alice").author == "Acme"
    conn = sqlite3.connect(s._root / "jobs.sqlite3")
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 6
    conn.close()
