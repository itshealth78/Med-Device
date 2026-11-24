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


def _drive(app, path, headers, chunks, delay=0.0, disconnect=False):
    """Raw ASGI call; returns (status, bytes handed to the app before it stopped reading)."""
    delivered = 0
    status = None
    it = iter(chunks)
    ended = False

    async def receive():
        nonlocal delivered
        await asyncio.sleep(delay)
        nonlocal ended
        chunk = next(it, None)
        if chunk is None:
            if disconnect or ended:
                return {"type": "http.disconnect"}
            ended = True  # the body is over (the server saw the declared length)
            return {"type": "http.request", "body": b"", "more_body": False}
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


# ------------------------------------------------------------ fix round 1

def _body_parts(token, *, closing=True, file_content=b"hello", kind=b"manifest", token_first=True):
    boundary = b"--XBOUNDARYX\r\n"
    fields = [boundary + b'Content-Disposition: form-data; name="csrf"\r\n\r\n' + token.encode() + b"\r\n",
              boundary + b'Content-Disposition: form-data; name="kind"\r\n\r\n' + kind + b"\r\n"]
    file_part = (boundary + b'Content-Disposition: form-data; name="file"; filename="a.bin"\r\n\r\n'
                 + file_content + b"\r\n")
    body = b"".join(fields[:1] + fields[1:] + [file_part] if token_first else [fields[1], file_part, fields[0]])
    return body + (b"--XBOUNDARYX--\r\n" if closing else b"")


def _post_raw(client, job, body, **headers):
    return client.post(f"/jobs/{job}/uploads", content=body,
                       headers={"content-type": "multipart/form-data; boundary=XBOUNDARYX", **headers})


def test_a_normal_multipart_body_still_works(app):
    client = signed_in(app)
    job = new_job(client)
    assert _post_raw(client, job, _body_parts(page_csrf(client, f"/jobs/{job}"))).status_code == 303
    assert [u.size for u in _uploads(app, job)] == [5]


@pytest.mark.parametrize("cut", [
    "no_closing_boundary", "mid_file_part", "mid_file_header", "mid_boundary"])
def test_truncated_bodies_are_never_stored_as_complete_files(app, cut):
    client = signed_in(app)
    job = new_job(client)
    full = _body_parts(page_csrf(client, f"/jobs/{job}"), file_content=b"A" * 1000)
    body = {"no_closing_boundary": full.rsplit(b"--XBOUNDARYX--", 1)[0] if full.endswith(b"--XBOUNDARYX--\r\n")
            else full,
            "mid_file_part": full[:full.index(b"AAAA") + 400],
            "mid_file_header": full[:full.index(b"filename") + 5],
            "mid_boundary": full[:-8]}[cut]
    assert body != full
    r = _post_raw(client, job, body)
    assert r.status_code == 400 and "rejected" in r.text
    assert _uploads(app, job) == []
    assert not list((app.state.deps.store._root / job / "uploads").iterdir())


def test_body_shorter_than_its_content_length_is_not_stored(app):
    client = signed_in(app)
    job = new_job(client)
    full = _body_parts(page_csrf(client, f"/jobs/{job}"), file_content=b"B" * 500)
    headers = _session_headers(client, {"content-type": "multipart/form-data; boundary=XBOUNDARYX",
                                        "content-length": str(len(full))})
    status, _ = _drive(app, f"/jobs/{job}/uploads", headers, [full[:len(full) // 2]])  # the server stops at its length
    assert status == 400 and _uploads(app, job) == []
    status, _ = _drive(app, f"/jobs/{job}/uploads", headers, [full])
    assert status == 303 and len(_uploads(app, job)) == 1


def test_client_disconnect_mid_upload_is_quiet(app, caplog):
    import logging
    client = signed_in(app)
    job = new_job(client)
    full = _body_parts(page_csrf(client, f"/jobs/{job}"), file_content=b"C" * 500)
    headers = _session_headers(client, {"content-type": "multipart/form-data; boundary=XBOUNDARYX"})
    with caplog.at_level(logging.DEBUG, logger="fda_sbom.web"):
        _drive(app, f"/jobs/{job}/uploads", headers, [full[:200]], disconnect=True)
    assert [r for r in caplog.records if r.levelno >= logging.ERROR] == []
    assert "unhandled" not in caplog.text and _uploads(app, job) == []
    assert app.state.deps.gate.try_acquire()


def test_a_huge_part_header_is_aborted_early(app):
    client = signed_in(app)
    job = new_job(client)
    start = (b"--XBOUNDARYX\r\nContent-Disposition: form-data; name=\"csrf\"\r\nX-Pad: ")
    chunk = b"p" * 4096
    headers = _session_headers(client, {"content-type": "multipart/form-data; boundary=XBOUNDARYX",
                                        "x-csrf-token": page_csrf(client, f"/jobs/{job}")})
    status, delivered = _drive(app, f"/jobs/{job}/uploads", headers, [start] + [chunk] * 256)  # 1 MiB header
    assert status == 400
    assert delivered <= 16 * 1024  # 8 KiB cap plus slack: memory stays bounded


def test_wrong_token_inside_the_body_is_refused(app):
    client = signed_in(app)
    job = new_job(client)
    r = _post_raw(client, job, _body_parts("0" * 64))
    assert r.status_code == 403 and _uploads(app, job) == []


def test_another_sessions_token_inside_the_body_is_refused(app):
    client, other = signed_in(app), signed_in(app, "bob@example.com")
    job = new_job(client)
    r = _post_raw(client, job, _body_parts(page_csrf(other, "/jobs/new")))
    assert r.status_code == 403 and _uploads(app, job) == []


def test_missing_token_field_is_refused(app):
    client = signed_in(app)
    job = new_job(client)
    body, headers = multipart([("kind", None, b"manifest"), ("file", "a.txt", b"data")])
    assert client.post(f"/jobs/{job}/uploads", content=body, headers=headers).status_code == 403
    assert _uploads(app, job) == []


def test_token_after_the_file_part_is_refused_even_when_correct(app):
    client = signed_in(app)
    job = new_job(client)
    body = _body_parts(page_csrf(client, f"/jobs/{job}"), token_first=False)
    r = _post_raw(client, job, body)
    assert r.status_code == 403 and _uploads(app, job) == []


def test_token_header_is_accepted_for_uploads_and_a_wrong_one_is_not(app):
    client = signed_in(app)
    job = new_job(client)
    body, headers = multipart([("kind", None, b"manifest"), ("file", "a.txt", b"data")])
    good = page_csrf(client, "/jobs/new")
    assert client.post(f"/jobs/{job}/uploads", content=body,
                       headers={**headers, "x-csrf-token": "0" * 64}).status_code == 403
    assert client.post(f"/jobs/{job}/uploads", content=body,
                       headers={**headers, "x-csrf-token": good}).status_code == 303
    assert len(_uploads(app, job)) == 1


def _quota_app(tmp_path, clock, quota):
    return create_app(WebConfig(data_dir=tmp_path / "d", max_bytes_per_user=quota), now=clock)


def test_storage_quota_refuses_before_the_body_is_read_using_content_length(tmp_path, clock):
    app = _quota_app(tmp_path, clock, 1000)
    client = signed_in(app)
    job = new_job(client)
    headers = _session_headers(client, {"content-type": "multipart/form-data; boundary=XBOUNDARYX",
                                        "content-length": "5000",
                                        "x-csrf-token": page_csrf(client, f"/jobs/{job}")})
    status, delivered = _drive(app, f"/jobs/{job}/uploads", headers, [b"x" * 100] * 5)
    assert status == 413 and delivered == 0


def test_storage_quota_is_checked_again_after_a_body_without_content_length(tmp_path, clock):
    app = _quota_app(tmp_path, clock, 2000)
    client = signed_in(app)
    job = new_job(client)
    assert upload(client, job, content=b"a" * 1000).status_code == 303
    full = _body_parts(page_csrf(client, f"/jobs/{job}"), file_content=b"b" * 1200)
    headers = _session_headers(client, {"content-type": "multipart/form-data; boundary=XBOUNDARYX"})
    status, delivered = _drive(app, f"/jobs/{job}/uploads", headers, [full])  # chunked: no length to check
    assert status == 413 and delivered == len(full)
    assert [u.size for u in _uploads(app, job)] == [1000]


def test_deleting_a_job_frees_storage_quota(tmp_path, clock):
    app = _quota_app(tmp_path, clock, 2000)
    client = signed_in(app)
    job = new_job(client)
    assert upload(client, job, content=b"a" * 1000).status_code == 303
    r = upload(client, job, content=b"b" * 1000)
    assert r.status_code == 413 and "Storage limit reached." in r.text
    client.post(f"/jobs/{job}/delete", data={"csrf": page_csrf(client, "/jobs/new")})
    assert upload(client, new_job(client), content=b"c" * 1000).status_code == 303


def test_storage_quota_is_per_user(tmp_path, clock):
    app = _quota_app(tmp_path, clock, 2000)
    alice, bob = signed_in(app), signed_in(app, "bob@example.com")
    ja, jb = new_job(alice), new_job(bob)
    assert upload(alice, ja, content=b"a" * 1000).status_code == 303
    assert upload(bob, jb, content=b"b" * 1000).status_code == 303


def test_concurrent_uploads_cannot_exceed_the_storage_quota(tmp_path, clock):
    from web_helpers import more_clients, race
    app = create_app(WebConfig(data_dir=tmp_path / "d", max_bytes_per_user=100_000, concurrent_uploads=8),
                     now=clock)
    first = signed_in(app)
    jobs = [new_job(first) for _ in range(2)]
    clients = more_clients(app, "alice@example.com", 8)
    tokens = [page_csrf(c, "/jobs/new") for c in clients]
    codes = [r.status_code for r in race(8, lambda i: upload(
        clients[i], jobs[i % 2], f"f{i}.bin", b"z" * 40_000, token=tokens[i]))]
    assert sorted(codes) == [303] * 2 + [413] * 6  # 40,000 x 2 fits in 100,000, a third does not
    uid = app.state.deps.users.id_for("alice@example.com")
    assert app.state.deps.store.owner_usage(uid)[1] == 80_000


def test_a_part_with_too_many_header_bytes_is_refused_though_each_header_is_small(app):
    client = signed_in(app)
    job = new_job(client)
    pad = "".join(f"X-Pad-{n}: {'p' * 3980}\r\n" for n in range(3))  # 3 headers of ~4000 bytes: 12 KB
    body = (b"--XBOUNDARYX\r\nContent-Disposition: form-data; name=\"kind\"\r\n\r\nmanifest\r\n"
            b"--XBOUNDARYX\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.bin\"\r\n"
            + pad.encode() + b"\r\ndata\r\n--XBOUNDARYX--\r\n")
    r = _post_raw(client, job, body, **{"x-csrf-token": page_csrf(client, "/jobs/new")})
    assert r.status_code == 400 and _uploads(app, job) == []
    small = body.replace(pad.encode(), b"")
    assert _post_raw(client, job, small, **{"x-csrf-token": page_csrf(client, "/jobs/new")}).status_code == 303


@pytest.mark.parametrize("tail", [
    b"\r\n--XBOUNDARYX\r\n",  # a new part starts: the file part has ended but the body never closed
    b"\r\n--XBOUNDARYX\r\nContent-Disposition: form-data; name=\"kind\"\r\n\r\n",
    b"\r\n--XBOUNDARYX",  # cut inside the closing delimiter
    b"\r\n--XBOUNDARYX-",
])
def test_a_body_that_never_closes_is_not_stored_even_when_the_file_part_ended(app, tail):
    client = signed_in(app)
    job = new_job(client)
    head = _body_parts(page_csrf(client, f"/jobs/{job}"), closing=False)
    head = head[:head.rindex(b"\r\n")] if head.endswith(b"\r\n") else head  # drop the part's own CRLF
    r = _post_raw(client, job, head + tail)
    assert r.status_code == 400 and _uploads(app, job) == []
