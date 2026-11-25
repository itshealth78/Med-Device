import logging
import threading

import pytest

from fda_sbom.jobs import JobBusy, JobStore, pipeline
from fda_sbom.web import runs
from fda_sbom.web.app import create_app
from fda_sbom.web.config import ConfigError, WebConfig
from fda_sbom.web.security import UploadGate
from run_helpers import Blocking, analysed, fake_deps, job_with_upload, owner_id, post, token_of, wait_idle
from web_helpers import more_clients, signed_in


@pytest.fixture
def app(tmp_path, clock):
    return create_app(WebConfig(data_dir=tmp_path / "data", concurrent_result_loads=1), now=clock,
                      deps_factory=fake_deps)


# ------------------------------------------------------- I1: bounded result loads

def test_the_load_gate_is_a_bounded_non_blocking_counter():
    gate = UploadGate(2)
    assert [gate.try_acquire() for _ in range(3)] == [True, True, False]
    gate.release()
    assert gate.try_acquire() and not gate.try_acquire()


def test_result_loads_config():
    base = {"FDA_SBOM_DATA_DIR": "/x", "FDA_SBOM_TRUSTED_HOSTS": "h"}
    assert WebConfig.from_env(base).concurrent_result_loads == 2
    assert WebConfig.from_env({**base, "FDA_SBOM_CONCURRENT_RESULT_LOADS": "4"}).concurrent_result_loads == 4
    with pytest.raises(ConfigError):
        WebConfig.from_env({**base, "FDA_SBOM_CONCURRENT_RESULT_LOADS": "x"})
    import dataclasses
    with pytest.raises(ConfigError):
        dataclasses.replace(WebConfig(data_dir="/x"), concurrent_result_loads=0).validate()


def _park_loads(monkeypatch):
    """load_result and the verified read park until released: a deterministic 'load in progress'."""
    entered, release = threading.Event(), threading.Event()
    real = pipeline.load_result

    def parked(*args, **kwargs):
        entered.set()
        assert release.wait(15)
        return real(*args, **kwargs)
    monkeypatch.setattr(pipeline, "load_result", parked)
    return entered, release


def test_loads_beyond_the_cap_get_a_503_with_retry_after_and_headers(app, monkeypatch):
    client, job, _ = analysed(app)
    entered, release = _park_loads(monkeypatch)
    first = {}
    t = threading.Thread(target=lambda: first.update(r=client.get(f"/jobs/{job}")))
    t.start()
    try:
        assert entered.wait(10)
        other = more_clients(app, "alice@example.com", 1)[0]
        for path in (f"/jobs/{job}", f"/jobs/{job}/download/cyclonedx"):
            r = other.get(path)
            assert r.status_code == 503 and r.headers["retry-after"] == "30", path
            assert "The server is busy" in r.text and r.headers["x-content-type-options"] == "nosniff"
            assert "content-security-policy" in r.headers
    finally:
        release.set()
        t.join(15)
    assert first["r"].status_code == 200 and "flask" in first["r"].text
    monkeypatch.undo()
    assert client.get(f"/jobs/{job}/download/spdx").status_code == 200  # the slot came back


def test_the_slot_is_released_after_an_exception(app, monkeypatch):
    client, job, _ = analysed(app)

    def boom(*a, **k):
        raise RuntimeError("CANARY")
    monkeypatch.setattr(pipeline, "load_result", boom)
    r = client.get(f"/jobs/{job}")
    assert r.status_code == 500 and "CANARY" not in r.text
    monkeypatch.undo()
    assert client.get(f"/jobs/{job}").status_code == 200
    assert client.get(f"/jobs/{job}/download/cyclonedx").status_code == 200


def test_a_failed_download_also_releases_the_slot(app):
    client, job, _ = analysed(app)
    (app.state.deps.store._root / job / "results" / "result.json").write_bytes(b"{")
    assert client.get(f"/jobs/{job}/download/cyclonedx").status_code == 409
    assert app.state.deps.loads.try_acquire()


# ------------------------------------------------------ I2: orphaned run locks

def test_startup_releases_a_lock_left_by_a_killed_process(tmp_path, clock):
    cfg = WebConfig(data_dir=tmp_path / "data")
    first = create_app(cfg, now=clock, deps_factory=fake_deps)
    client = signed_in(first)
    job = job_with_upload(client)
    store, uid = first.state.deps.store, owner_id(first)
    token = store.begin_run(job, uid)
    store.run_work_dir(job, uid, token)  # the dying run's extraction area
    assert "Analysis in progress" in client.get(f"/jobs/{job}").text
    second = create_app(cfg, now=clock, deps_factory=fake_deps)  # the next start
    again = more_clients(second, "alice@example.com", 1)[0]
    assert "Analysis in progress" not in again.get(f"/jobs/{job}").text
    assert not list(second.state.deps.store.work_dir(job, uid).iterdir())
    assert post(again, f"/jobs/{job}/run", token_of(again, job)).status_code == 303
    wait_idle(second, job)
    assert "flask" in again.get(f"/jobs/{job}").text


# --------------------------------------------------------------- M1, M2, M4

def test_the_page_shows_a_store_held_lock_without_an_in_process_run(app):
    client = signed_in(app)
    job = job_with_upload(client)
    assert not app.state.deps.runs.active(job)
    token = app.state.deps.store.begin_run(job, owner_id(app))
    page = client.get(f"/jobs/{job}")
    assert "Analysis in progress" in page.text and "disabled>Run the analysis" in page.text
    app.state.deps.store.end_run(job, owner_id(app), token)
    assert "Analysis in progress" not in client.get(f"/jobs/{job}").text


def test_submitting_the_same_job_twice_is_a_duplicate(tmp_path, clock):
    gate = Blocking()
    store = JobStore(tmp_path / "s", now=clock)
    job = store.create_job("alice", "d", "1")
    pool = runs.RunPool(store, gate, 2)
    try:
        assert pool.submit(job, "alice") == runs.ACCEPTED
        assert pool.submit(job, "alice") == runs.DUPLICATE
        assert pool.submit("f" * 32, "alice") == runs.ACCEPTED  # another job still gets a slot
    finally:
        gate.release.set()
        pool.shutdown()


def test_a_run_that_ends_with_busy_is_logged_as_ended_with_the_class_only(tmp_path, clock, monkeypatch, caplog):
    def busy(*a, **k):
        raise JobBusy("CANARY")
    monkeypatch.setattr(runs, "run_pipeline", busy)
    pool = runs.RunPool(JobStore(tmp_path / "s", now=clock), fake_deps, 1)
    with caplog.at_level(logging.INFO, logger="fda_sbom.web"):
        pool._work("a" * 32, "alice")
    assert "run ended job=" in caplog.text and "JobBusy" in caplog.text
    assert "not started" not in caplog.text and "CANARY" not in caplog.text
    pool.shutdown()


def test_export_parses_the_bytes_that_were_verified(app, monkeypatch):
    import os
    client, job, _ = analysed(app)
    store = app.state.deps.store
    path = store._root / job / "results" / "result.json"
    original = path.read_bytes()
    real, swapped = store.open_result, []

    def open_then_replace(*args):
        opened = real(*args)  # the first open is the one whose hash is checked
        if not swapped:
            swapped.append(1)  # a newer result of the same size lands right after it (atomic rename)
            tmp = path.with_name(".swap")
            tmp.write_bytes(original.replace(b"requests", b"requesta"))
            os.replace(tmp, path)
        return opened
    monkeypatch.setattr(store, "open_result", open_then_replace)
    r = client.get(f"/jobs/{job}/download/spdx")
    assert r.status_code == 200 and "requesta" not in r.text and "requests" in r.text  # the verified bytes
    assert swapped


def test_the_result_file_is_read_once_for_an_export(app, monkeypatch):
    client, job, _ = analysed(app)
    store = app.state.deps.store
    reads = []
    real = store.read_result
    monkeypatch.setattr(store, "read_result", lambda j, o, n: reads.append(n) or real(j, o, n))
    assert client.get(f"/jobs/{job}/download/cyclonedx").status_code == 200
    assert "result.json" not in reads  # only the verified handle reads the result


# ------------------------------------------------------------- fix round 2

def test_a_parked_load_does_not_make_unrelated_pages_503(app, monkeypatch):
    client, job, _ = analysed(app)
    empty = job_with_upload(client, "No result yet")
    bob = signed_in(app, "bob@example.com")
    baseline = bob.get(f"/jobs/{'e' * 32}")
    entered, release = _park_loads(monkeypatch)
    t = threading.Thread(target=lambda: client.get(f"/jobs/{job}"))
    t.start()
    try:
        assert entered.wait(10)
        assert client.get(f"/jobs/{empty}").status_code == 200  # no result: no slot
        for target in (job, "f" * 32):  # foreign and unknown: the same 404, never a 503
            r = bob.get(f"/jobs/{target}")
            assert r.status_code == 404 and r.text == baseline.text
        assert bob.get(f"/jobs/{job}/download/cyclonedx").status_code == 404
        assert client.get(f"/jobs/{empty}/download/cyclonedx").status_code == 409
        assert client.get(f"/jobs/{job}").status_code == 503  # a real second load is still refused
    finally:
        release.set()
        t.join(15)


def test_a_cancelled_request_cannot_leak_a_slot(app, monkeypatch):
    import asyncio
    from fda_sbom.web import routes_review
    client, job, _ = analysed(app)
    real = routes_review.run_in_threadpool

    async def cancelled_before_the_thread_runs(fn, *args, **kwargs):
        if fn is routes_review._export:
            raise asyncio.CancelledError
        return await real(fn, *args, **kwargs)
    monkeypatch.setattr(routes_review, "run_in_threadpool", cancelled_before_the_thread_runs)
    try:
        client.get(f"/jobs/{job}/download/cyclonedx")
    except BaseException:  # noqa: B036 - the cancellation surfaces in the test client
        pass
    monkeypatch.undo()
    assert app.state.deps.loads.try_acquire()  # the single slot is free
    app.state.deps.loads.release()
    assert client.get(f"/jobs/{job}/download/cyclonedx").status_code == 200


def test_parse_result_bytes_refuses_oversized_input():
    from fda_sbom.jobs.errors import ResultTooLarge
    with pytest.raises(ResultTooLarge):
        pipeline.parse_result_bytes(b" " * (pipeline.MAX_LOAD_BYTES + 1))
    with pytest.raises(Exception, match="unreadable"):
        pipeline.parse_result_bytes(b" " * pipeline.MAX_LOAD_BYTES)  # at the cap: parsed, found malformed


def test_the_verified_read_checks_the_size_before_reading(app, monkeypatch):
    from fda_sbom.jobs.errors import ResultTooLarge
    client, job, _ = analysed(app)
    monkeypatch.setattr(pipeline, "MAX_LOAD_BYTES", 10)
    with pytest.raises(ResultTooLarge):
        pipeline.read_verified_result_bytes(app.state.deps.store, job, owner_id(app))
