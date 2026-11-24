import threading
import time
from datetime import date, datetime, timezone

from fda_sbom.jobs.pipeline import Dependencies
from web_helpers import new_client, new_job, page_csrf, signed_in, sql, upload

TODAY = date(2026, 11, 23)
MANIFEST = b"flask==3.0.0\nrequests==2.31.0\n"
DRAFT_SENTENCE = "Draft prepared by software. The manufacturer reviews, owns, and submits this document."


class FakeVuln:
    def lookup(self, identifier, version):
        return []


class FakeKev:
    def is_known_exploited(self, vuln_id):
        return False


class FakeSupport:
    def lookup(self, name, version):
        return None


class NoScanner:
    def run(self, args, timeout):
        raise AssertionError("no scanner in web tests")


def fake_deps(**overrides) -> Dependencies:
    values = dict(vuln=FakeVuln(), kev=FakeKev(), support=FakeSupport(), llm=None, runner=NoScanner(),
                  today=TODAY, now=lambda: datetime(2026, 11, 23, 12, tzinfo=timezone.utc), author="Acme QA")
    values.update(overrides)
    return Dependencies(**values)


class Blocking:
    """A deps factory that parks the worker until released: a deterministic 'run in progress'."""

    def __init__(self):
        self.release = threading.Event()
        self.entered = threading.Event()
        self.calls = 0
        self._lock = threading.Lock()

    def __call__(self):
        with self._lock:
            self.calls += 1
        self.entered.set()
        assert self.release.wait(15)
        return fake_deps()


def wait_idle(app, job_id, timeout=15):
    runs = app.state.deps.runs
    end = time.monotonic() + timeout
    while runs.active(job_id):
        assert time.monotonic() < end, "run did not finish"
        time.sleep(0.01)


def owner_id(app, email="alice@example.com") -> str:
    return sql(app, "SELECT id FROM users WHERE email_normalized = ?", email.casefold())[0][0]


def post(client, path, token, **data):
    return client.post(path, data={"csrf": token, **data})


def token_of(client, job_id) -> str:
    return page_csrf(client, f"/jobs/{job_id}")


def job_with_upload(client, name="Pump X", content=MANIFEST) -> str:
    job = new_job(client, name)
    assert upload(client, job, filename="requirements.txt", content=content).status_code == 303
    return job


def run_and_wait(app, client, job) -> None:
    r = post(client, f"/jobs/{job}/run", token_of(client, job))
    assert r.status_code == 303, r.status_code
    wait_idle(app, job)


def analysed(app, email="alice@example.com", name="Pump X", content=MANIFEST):
    """(client, job id, csrf token) for a user with one uploaded manifest and a finished analysis."""
    client = signed_in(app, email)
    job = job_with_upload(client, name, content)
    run_and_wait(app, client, job)
    return client, job, token_of(client, job)
