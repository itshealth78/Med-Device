import dataclasses
import json
import logging
import threading
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from fda_sbom.jobs import JobNotFound, JobStore
from fda_sbom.web import runs
from fda_sbom.web.app import create_app
from fda_sbom.web.config import ConfigError, WebConfig
from run_helpers import (MANIFEST, Blocking, analysed, fake_deps, job_with_upload, owner_id, post, run_and_wait,
                         token_of, wait_idle)
from web_helpers import new_client, new_job, race, signed_in

CANARY = "CANARY-secret-text"


def make_app(tmp_path, clock, factory, **cfg):
    return create_app(WebConfig(data_dir=tmp_path / "data", **cfg), now=clock, deps_factory=factory)


@pytest.fixture
def blocking():
    gate = Blocking()
    yield gate
    gate.release.set()


# ---------------------------------------------------------------- the run flow

def test_upload_run_download_cyclonedx(tmp_path, clock):
    app = make_app(tmp_path, clock, fake_deps)
    client, job, token = analysed(app)
    page = client.get(f"/jobs/{job}")
    assert "flask" in page.text and "requests" in page.text and "Analysis in progress" not in page.text
    r = client.get(f"/jobs/{job}/download/cyclonedx")
    assert r.status_code == 200
    bom = json.loads(r.text)
    assert bom["bomFormat"] == "CycloneDX"
    assert sorted(c["name"] for c in bom["components"]) == ["flask", "requests"]
    assert any(p["name"] == "fda:draft" for p in bom["metadata"]["properties"])


def test_run_in_the_background_shows_progress_then_results(tmp_path, clock, blocking):
    app = make_app(tmp_path, clock, blocking)
    client = signed_in(app)
    job = job_with_upload(client)
    r = post(client, f"/jobs/{job}/run", token_of(client, job))
    assert (r.status_code, r.headers["location"].split("?")[0]) == (303, f"/jobs/{job}")
    assert blocking.entered.wait(10)
    page = client.get(f"/jobs/{job}")
    assert "Analysis in progress" in page.text and '<meta http-equiv="refresh" content="5">' in page.text
    assert "disabled>Run the analysis" in page.text
    again = post(client, f"/jobs/{job}/run", token_of(client, job))
    assert again.status_code == 409 and "busy" in again.text.lower()
    blocking.release.set()
    wait_idle(app, job)
    done = client.get(f"/jobs/{job}")
    assert "Analysis in progress" not in done.text and "http-equiv" not in done.text
    assert "flask" in done.text and "did not finish" not in done.text


def test_a_failing_factory_leaves_the_job_runnable_and_logs_only_the_class(tmp_path, clock, caplog):
    attempts = []

    def factory():
        attempts.append(1)
        if len(attempts) == 1:
            raise RuntimeError(CANARY)
        return fake_deps()
    app = make_app(tmp_path, clock, factory)
    client = signed_in(app)
    job = job_with_upload(client)
    with caplog.at_level(logging.INFO, logger="fda_sbom.web"):
        run_and_wait(app, client, job)
    page = client.get(f"/jobs/{job}")
    assert "The analysis did not finish. Run the analysis again." in page.text
    assert "RuntimeError" in caplog.text and CANARY not in caplog.text and CANARY not in page.text
    store = app.state.deps.store
    assert store.run_status(job, owner_id(app)) == "idle"
    run_and_wait(app, client, job)
    assert "did not finish" not in client.get(f"/jobs/{job}").text and "flask" in client.get(f"/jobs/{job}").text


def test_a_pipeline_failure_after_the_lock_was_taken_releases_it(tmp_path, clock, caplog):
    def broken_now():
        raise RuntimeError(CANARY)
    calls = []

    def factory():
        calls.append(1)
        return fake_deps(now=broken_now) if len(calls) == 1 else fake_deps()
    app = make_app(tmp_path, clock, factory)
    client = signed_in(app)
    job = job_with_upload(client)
    with caplog.at_level(logging.INFO, logger="fda_sbom.web"):
        run_and_wait(app, client, job)
    assert "PipelineFailed" in caplog.text and CANARY not in caplog.text
    assert app.state.deps.store.run_status(job, owner_id(app)) == "idle"
    page = client.get(f"/jobs/{job}")
    assert "did not finish" in page.text and CANARY not in page.text and "Analysis in progress" not in page.text
    run_and_wait(app, client, job)
    assert "flask" in client.get(f"/jobs/{job}").text


def test_pool_saturation_is_a_constant_503_with_retry_after(tmp_path, clock, blocking):
    app = make_app(tmp_path, clock, blocking, concurrent_runs=1)
    client = signed_in(app)
    first, second = job_with_upload(client, "A"), job_with_upload(client, "B")
    assert post(client, f"/jobs/{first}/run", token_of(client, first)).status_code == 303
    assert blocking.entered.wait(10)
    full = post(client, f"/jobs/{second}/run", token_of(client, second))
    assert full.status_code == 503 and full.headers["retry-after"] == "30"
    assert "The server is busy" in full.text and second not in full.text
    assert blocking.calls == 1
    blocking.release.set()
    wait_idle(app, first)
    assert post(client, f"/jobs/{second}/run", token_of(client, second)).status_code == 303
    wait_idle(app, second)


def test_the_run_request_does_not_block_the_event_loop(tmp_path, clock, blocking):
    app = make_app(tmp_path, clock, blocking)
    client = signed_in(app)
    job = job_with_upload(client)
    other = new_job(client, "Other")
    post(client, f"/jobs/{job}/run", token_of(client, job))  # returns while the worker is parked
    assert blocking.entered.wait(10) and client.get(f"/jobs/{other}").status_code == 200


@pytest.mark.slow
def test_twenty_concurrent_runs_start_one_run_per_job_within_the_pool(tmp_path, clock, blocking):
    app = make_app(tmp_path, clock, blocking, concurrent_runs=2, max_jobs_per_user=10)
    owner = signed_in(app)
    jobs = [job_with_upload(owner, f"J{i}") for i in range(3)]
    cookie = owner.cookies.get(app.state.deps.session_cookie)  # one session (the cap is 10 per user), 20 connections
    clients = []
    for _ in range(20):
        c = new_client(app)
        c.cookies.set(app.state.deps.session_cookie, cookie)
        clients.append(c)
    tokens = [token_of(owner, jobs[0])] * 20
    results = race(20, lambda i: clients[i].post(f"/jobs/{jobs[i % 3]}/run", data={"csrf": tokens[i]}))
    codes = [r.status_code for r in results]
    assert set(codes) <= {303, 409, 503} and codes.count(303) == 2  # pool of 2, one run per job
    started = {jobs[i % 3] for i, c in enumerate(codes) if c == 303}
    assert len(started) == 2 and blocking.calls == 2
    blocking.release.set()
    for job in started:
        wait_idle(app, job)
    for job in jobs:
        assert app.state.deps.store.run_status(job, owner_id(app)) == "idle"


def test_the_pool_is_shut_down_with_the_app(tmp_path, clock):
    app = make_app(tmp_path, clock, fake_deps)
    with TestClient(app):
        assert app.state.deps.runs.submit("0" * 32, "x") == runs.ACCEPTED
        wait_idle(app, "0" * 32)
    assert app.state.deps.runs.submit("1" * 32, "x") == runs.FULL


def test_run_of_a_finalized_job_is_refused(tmp_path, clock):
    app = make_app(tmp_path, clock, fake_deps)
    client, job, token = analysed(app)
    assert post(client, f"/jobs/{job}/finalize", token, ack="1").status_code == 303
    r = post(client, f"/jobs/{job}/run", token)
    assert r.status_code == 409 and "This job is finalized." in r.text


def test_delete_removes_job(tmp_path, clock):
    app = make_app(tmp_path, clock, fake_deps)
    client, job, token = analysed(app)
    assert client.delete(f"/jobs/{job}", headers={"X-CSRF-Token": token}).status_code == 204
    assert client.get(f"/jobs/{job}").status_code == 404
    assert not (tmp_path / "data" / "jobs" / job).exists() or not any((tmp_path / "data").rglob(job))
    assert client.get(f"/jobs/{job}/download/cyclonedx").status_code == 404


def test_production_deps_builds_the_real_lookup_clients(monkeypatch):
    monkeypatch.setattr(runs, "make_client", lambda provider: pytest.fail("no LLM unless opted in"))
    deps = runs.production_deps(WebConfig(data_dir="/x"))
    assert type(deps.vuln).__name__ == "OsvClient" and type(deps.kev).__name__ == "CisaKevClient"
    assert type(deps.support).__name__ == "EndOfLifeClient" and deps.llm is None


def test_the_default_factory_is_the_production_one(tmp_path, clock):
    config = WebConfig(data_dir=tmp_path / "d")
    factory = create_app(config, now=clock).state.deps.deps_factory
    assert factory.func is runs.production_deps and factory.args == (config,)


# ------------------------------------------------------------------- config

def test_concurrent_runs_config():
    base = {"FDA_SBOM_DATA_DIR": "/x", "FDA_SBOM_TRUSTED_HOSTS": "h"}
    assert WebConfig.from_env(base).concurrent_runs == 2
    assert WebConfig.from_env({**base, "FDA_SBOM_CONCURRENT_RUNS": "5"}).concurrent_runs == 5
    with pytest.raises(ConfigError):
        WebConfig.from_env({**base, "FDA_SBOM_CONCURRENT_RUNS": "many"})
    with pytest.raises(ConfigError):
        dataclasses.replace(WebConfig(data_dir="/x"), concurrent_runs=0).validate()


# ------------------------------------------------------- store.run_status

@pytest.fixture
def store(tmp_path, clock):
    return JobStore(tmp_path / "s", now=clock)


@pytest.mark.parametrize("steps, expected", [
    ([], "idle"),
    (["begin"], "running"),
    (["begin", "end"], "idle"),
    (["begin", ("advance", 1799)], "running"),
    (["begin", ("advance", 1800)], "idle"),  # the TTL, as begin_run reads it
    (["begin", ("advance", 1000), "touch", ("advance", 1000)], "running"),  # a heartbeat keeps it alive
    (["begin", ("advance", -2000)], "idle"),  # a clock that went backwards is stale
])
def test_run_status_honors_the_ttl(store, clock, steps, expected):
    job = store.create_job("alice", "d", "1")
    token = None
    for step in steps:
        if step == "begin":
            token = store.begin_run(job, "alice")
        elif step == "end":
            store.end_run(job, "alice", token)
        elif step == "touch":
            store.touch_run(job, "alice", token)
        else:
            clock.t += timedelta(seconds=step[1])
    assert store.run_status(job, "alice") == expected


def test_run_status_is_owner_scoped(store):
    job = store.create_job("alice", "d", "1")
    with pytest.raises(JobNotFound):
        store.run_status(job, "bob")
    with pytest.raises(JobNotFound):
        store.run_status("f" * 32, "alice")
    with pytest.raises(JobNotFound):
        store.run_status("../x", "alice")
