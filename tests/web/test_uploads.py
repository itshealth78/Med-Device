import asyncio
import time

import pytest

from fda_sbom.web.app import create_app
from fda_sbom.web.config import WebConfig
from web_helpers import SESSION, multipart, new_client, new_job, page_csrf, signed_in, upload

CAP = 64 * 1024


@pytest.fixture
def small_app(tmp_path, clock):
    return create_app(WebConfig(data_dir=tmp_path / "d", max_upload_bytes=CAP), now=clock)


def _uploads(app, job):
    uid = app.state.deps.users.id_for("alice@example.com")
    return app.state.deps.store.list_uploads(job, uid)


def test_upload_happy_path_shows_in_the_list(app):
    client = signed_in(app)
    job = new_job(client)
    r = upload(client, job, "requirements.txt", b"flask==3.0\n", "manifest")
    assert (r.status_code, r.headers["location"]) == (303, f"/jobs/{job}")
    page = client.get(f"/jobs/{job}").text
    assert "requirements.txt" in page and "manifest" in page and "11" in page
    (rec,) = _uploads(app, job)
    assert (rec.display_name, rec.kind.value, rec.size) == ("requirements.txt", "manifest", 11)


@pytest.mark.parametrize("kind", ["questionnaire", "bogus", ""])
def test_kind_must_be_on_the_offered_list(app, kind):
    client = signed_in(app)
    job = new_job(client)
    assert upload(client, job, kind=kind).status_code == 400
    assert _uploads(app, job) == []


def test_file_over_the_cap_is_413(small_app):
    client = signed_in(small_app)
    job = new_job(client)
    assert upload(client, job, content=b"x" * (CAP + 1)).status_code == 413
    assert upload(client, job, content=b"x" * CAP).status_code == 303
    assert len(_uploads(small_app, job)) == 1


def _drive(app, path, headers, chunks, delay=0.0):
    """Raw ASGI call; returns (status, bytes handed to the app before it stopped reading)."""
    delivered = 0
    status = None
    it = iter(chunks)

    async def receive():
        nonlocal delivered
        await asyncio.sleep(delay)
        chunk = next(it, None)
        if chunk is None:
            return {"type": "http.disconnect"}
        delivered += len(chunk)
        return {"type": "http.request", "body": chunk, "more_body": True}

    async def send(message):
        nonlocal status
        if message["type"] == "http.response.start":
            status = message["status"]

    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST",
             "path": path, "raw_path": path.encode(), "query_string": b"", "scheme": "https",
             "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()],
             "client": ("peer", 1), "server": ("testserver", 443), "root_path": ""}
    asyncio.run(app(scope, receive, send))
    return status, delivered


def _session_headers(client, extra=None):
    return {"host": "testserver", "cookie": f"{SESSION}={client.cookies[SESSION]}", **(extra or {})}


@pytest.mark.parametrize("declared", [None, "100"])
def test_streaming_stops_reading_shortly_after_the_file_cap(small_app, declared):
    client = signed_in(small_app)
    job = new_job(client)
    token = page_csrf(client, f"/jobs/{job}")
    head, headers = multipart([("csrf", None, token.encode()), ("kind", None, b"manifest")])
    head = head.rsplit(b"--XBOUNDARYX--", 1)[0] + b'--XBOUNDARYX\r\nContent-Disposition: form-data; name="file"; filename="a.bin"\r\n\r\n'
    chunk = b"A" * 8192
    headers = _session_headers(client, headers)
    if declared:
        headers["content-length"] = declared
    status, delivered = _drive(small_app, f"/jobs/{job}/uploads", headers,
                               [head] + [chunk] * 10_000)
    assert status == 413
    assert CAP < delivered <= CAP + len(head) + 2 * len(chunk)
    assert _uploads(small_app, job) == []


def test_request_cap_is_enforced_while_streaming_without_content_length(tmp_path, clock):
    app = create_app(WebConfig(data_dir=tmp_path / "d", max_request_bytes=2000), now=clock)
    client = new_client(app)
    token = page_csrf(client, "/login")
    status, delivered = _drive(app, "/login", {"host": "testserver", "cookie": f"__Host-fda_csrf={client.cookies['__Host-fda_csrf']}",
                                             "content-type": "application/x-www-form-urlencoded"},
                               [b"a=" + b"b" * 1000] * 100)
    assert status == 413 and delivered <= 3000


def test_declared_content_length_over_the_cap_is_refused_before_reading(small_app):
    client = signed_in(small_app)
    status, delivered = _drive(small_app, "/jobs/" + "a" * 32 + "/uploads",
                               _session_headers(client, {"content-length": str(10**9)}), [b"x" * 100])
    assert status == 413 and delivered == 0


def test_missing_file_part_is_rejected(app):
    client = signed_in(app)
    job = new_job(client)
    token = page_csrf(client, f"/jobs/{job}")
    body, headers = multipart([("csrf", None, token.encode()), ("kind", None, b"manifest")])
    assert client.post(f"/jobs/{job}/uploads", content=body, headers=headers).status_code == 400


def test_two_files_are_rejected_and_nothing_is_stored(app):
    client = signed_in(app)
    job = new_job(client)
    r = upload(client, job, extra=[("file", "second.txt", b"more")])
    assert r.status_code == 400 and _uploads(app, job) == []


def test_empty_file_is_rejected(app):
    client = signed_in(app)
    job = new_job(client)
    assert upload(client, job, content=b"").status_code == 400


def test_file_before_the_token_is_never_buffered(app):
    client = signed_in(app)
    job = new_job(client)
    body, headers = multipart([("file", "a.txt", b"data"), ("csrf", None, b"0" * 64),
                               ("kind", None, b"manifest")])
    assert client.post(f"/jobs/{job}/uploads", content=body, headers=headers).status_code == 403


def test_wrong_content_type_is_rejected(app):
    client = signed_in(app)
    job = new_job(client)
    r = client.post(f"/jobs/{job}/uploads", content=b"x", headers={"content-type": "text/plain",
                                                                    "X-CSRF-Token": page_csrf(client, "/jobs/new")})
    assert r.status_code == 400


@pytest.mark.parametrize("name,shown", [
    ("../../x", "x"),
    ("a\x00b.txt", "ab.txt"),
    ("‮gnp.exe", "gnp.exe"),
])
def test_hostile_file_names_are_stored_scrubbed(app, name, shown):
    client = signed_in(app)
    job = new_job(client)
    assert upload(client, job, name).status_code == 303
    (rec,) = _uploads(app, job)
    assert rec.display_name == shown
    assert "/" not in rec.stored_name and "\x00" not in rec.stored_name


def test_long_and_html_file_names_are_truncated_and_escaped(app):
    client = signed_in(app)
    job = new_job(client)
    assert upload(client, job, "n" * 500 + ".txt").status_code == 303
    assert upload(client, job, "<img src=x onerror=alert(1)>.txt").status_code == 303
    page = client.get(f"/jobs/{job}").text
    assert "n" * 200 not in page and "&lt;img src=x onerror=alert(1)&gt;" in page and "<img" not in page
    assert page.count('<td class="name">') == 2


def test_finalized_job_refuses_uploads(app):
    client = signed_in(app)
    job = new_job(client)
    store = app.state.deps.store
    uid = app.state.deps.users.id_for("alice@example.com")
    store.finalize_job(job, uid, lambda: "a" * 64)
    r = upload(client, job)
    assert r.status_code == 409 and "finalized" in r.text


def test_busy_job_refuses_uploads(app):
    client = signed_in(app)
    job = new_job(client)
    uid = app.state.deps.users.id_for("alice@example.com")
    app.state.deps.store.begin_run(job, uid)
    r = upload(client, job)
    assert r.status_code == 409 and "busy" in r.text


def test_upload_gate_gives_a_503_after_the_wait_when_all_slots_are_taken(tmp_path, clock):
    app = create_app(WebConfig(data_dir=tmp_path / "d", concurrent_uploads=2, upload_wait_seconds=0.2),
                     now=clock)
    client = signed_in(app)
    job = new_job(client)
    gate = app.state.deps.gate
    assert gate.try_acquire() and gate.try_acquire() and not gate.try_acquire()
    started = time.monotonic()
    r = upload(client, job)
    assert r.status_code == 503 and time.monotonic() - started >= 0.2
    assert _uploads(app, job) == []
    gate.release()
    assert upload(client, job).status_code == 303
    gate.release()
    assert gate.try_acquire()


def test_upload_gate_slot_is_released_after_a_rejected_upload(tmp_path, clock):
    app = create_app(WebConfig(data_dir=tmp_path / "d", concurrent_uploads=1, max_upload_bytes=CAP),
                     now=clock)
    client = signed_in(app)
    job = new_job(client)
    assert upload(client, job, content=b"x" * (CAP + 1)).status_code == 413
    assert upload(client, job, content=b"x").status_code == 303


def test_upload_without_a_session_is_refused_before_the_body_is_read(app):
    status, delivered = _drive(app, "/jobs/" + "a" * 32 + "/uploads",
                               {"host": "testserver", "content-type": "multipart/form-data; boundary=x"},
                               [b"x" * 100] * 50)
    assert status == 401 and delivered == 0


def test_slow_body_cannot_hold_an_upload_slot_forever(tmp_path, clock):
    app = create_app(WebConfig(data_dir=tmp_path / "d", concurrent_uploads=1, upload_timeout_seconds=0.3),
                     now=clock)
    client = signed_in(app)
    job = new_job(client)
    headers = _session_headers(client, {"content-type": "multipart/form-data; boundary=XBOUNDARYX",
                                        "x-csrf-token": page_csrf(client, f"/jobs/{job}")})
    head = (b'--XBOUNDARYX\r\nContent-Disposition: form-data; name="kind"\r\n\r\nmanifest\r\n'
            b'--XBOUNDARYX\r\nContent-Disposition: form-data; name="file"; filename="a.bin"\r\n\r\n')
    status, _ = _drive(app, f"/jobs/{job}/uploads", headers, [head] + [b"x"] * 50, delay=0.1)
    assert status == 408
    assert app.state.deps.gate.try_acquire()
