import re
from urllib.parse import quote

import pytest

from fda_sbom.jobs import pipeline
from fda_sbom.jobs import store as store_module
from fda_sbom.jobs.review import MAX_COMPONENT_ID
from fda_sbom.web.app import create_app
from fda_sbom.web.config import WebConfig
from run_helpers import analysed, fake_deps, job_with_upload, owner_id, post, run_and_wait, token_of, wait_idle
from web_helpers import new_client, new_job, signed_in

STALE = "Review changes are not part of the stored analysis until you run the analysis again"
GAP = "missing_producer:flask:producer"
HOSTILE = ['<script>alert(1)</script>', '"><img src=x onerror=alert(1)>', "'; DROP TABLE jobs; --"]


@pytest.fixture
def app(tmp_path, clock):
    return create_app(WebConfig(data_dir=tmp_path / "data", max_jobs_per_user=10), now=clock,
                      deps_factory=fake_deps)


def result_of(app, job, email="alice@example.com"):
    return pipeline.load_result(app.state.deps.store, job, owner_id(app, email))


def summary_of(app, job, email="alice@example.com"):
    return pipeline.load_result_summary(app.state.deps.store, job, owner_id(app, email))


def gap_path(job, key=GAP):
    return f"/jobs/{job}/gaps/{quote(key, safe='')}"


def component_path(job, cid, action):
    return f"/jobs/{job}/components/{quote(cid, safe='')}/{action}"


# --------------------------------------------------------------- access control

ROUTES = [  # (method, path template, form data)
    ("GET", "/jobs/{j}", None), ("GET", "/jobs/{j}?page=2", None), ("GET", "/jobs/{j}/questionnaire", None),
    ("POST", "/jobs/{j}/questionnaire", {"os__name": "x"}), ("POST", "/jobs/{j}/run", {"x": "1"}),
    ("POST", "/jobs/{j}/gaps/missing_producer%3Aflask%3Aproducer", {"justification": "x"}),
    ("POST", "/jobs/{j}/components/flask/confirm", {}),
    ("POST", "/jobs/{j}/components/flask/edit", {"version": "1"}),
    ("POST", "/jobs/{j}/review/reset", {"ack": "1"}), ("POST", "/jobs/{j}/finalize", {"ack": "1"}),
    ("GET", "/jobs/{j}/download/cyclonedx", None), ("GET", "/jobs/{j}/download/spdx", None),
    ("GET", "/jobs/{j}/download/report", None),
]


def test_other_users_job_returns_404(app):
    alice, job, _ = analysed(app)
    bob = signed_in(app, "bob@example.com")
    token = new_job(bob) and token_of(bob, new_job(bob, "B"))
    for method, template, data in ROUTES:
        foreign = bob.request(method, template.format(j=job), data=None if data is None else {"csrf": token, **data})
        absent = bob.request(method, template.format(j="f" * 32),
                             data=None if data is None else {"csrf": token, **data})
        assert foreign.status_code == absent.status_code == 404, (method, template)
        assert foreign.text == absent.text, (method, template)
    assert "flask" in alice.get(f"/jobs/{job}").text and result_of(app, job) is not None
    assert summary_of(app, job).overlay_revision == 0  # nothing of Bob's reached Alice's job


def test_unauthenticated_redirected(app):
    anon = new_client(app)
    job = "a" * 32
    for method, template, data in ROUTES:
        r = anon.request(method, template.format(j=job), data=data)
        if method == "GET":
            assert (r.status_code, r.headers["location"]) == (303, "/login"), template
        else:
            assert r.status_code == 401, template


def test_every_new_state_change_needs_the_token(app):
    client, job, token = analysed(app)
    for method, template, data in ROUTES:
        if method == "POST":
            r = client.post(template.format(j=job), data=data or {"x": "1"})
            assert r.status_code == 403, template
            r = client.post(template.format(j=job), data={**data, "csrf": "0" * 64})
            assert r.status_code == 403, template
    assert summary_of(app, job).overlay_revision == 0
    r = client.post(f"/jobs/{job}/run", data={"x": "1"}, headers={"X-CSRF-Token": token})
    assert r.status_code == 303  # the header is the API contract
    r = client.post(f"/jobs/{job}/finalize", data={"ack": "1", "csrf": token}, headers={"Origin": "https://evil.example"})
    assert r.status_code == 403


# ------------------------------------------------------------------ questionnaire

def test_questionnaire_round_trip_and_the_answers_reach_the_analysis(app):
    client, job, token = analysed(app)
    page = client.get(f"/jobs/{job}/questionnaire")
    assert page.status_code == 200 and "Which operating system" in page.text
    assert page.text.count("<fieldset>") == 7
    r = post(client, f"/jobs/{job}/questionnaire", token, rtos__name="FreeRTOS", rtos__version="10.4",
             rtos__producer="AWS", rtos__patched="1", local_patches__name="patched the TLS stack",
             unknown_question__name="ignored", os__name="")
    assert (r.status_code, r.headers["location"]) == (303, f"/jobs/{job}/questionnaire?msg=answers_saved")
    saved = client.get(r.headers["location"])
    assert 'value="FreeRTOS"' in saved.text and 'value="10.4"' in saved.text and "checked" in saved.text
    assert "patched the TLS stack" in saved.text and "Answers saved" in saved.text
    answers = pipeline.load_answers(app.state.deps.store, job, owner_id(app))
    assert set(answers) == {"rtos", "local_patches"}  # blank and unknown ids are not stored
    run_and_wait(app, client, job)
    assert "FreeRTOS" in client.get(f"/jobs/{job}").text
    assert "patched the TLS stack" in client.get(f"/jobs/{job}").text


@pytest.mark.parametrize("field, size", [("rtos__name", 201), ("rtos__version", 201), ("rtos__producer", 201),
                                         ("local_patches__name", 2001)])
def test_questionnaire_rejects_overlong_answers_without_echoing_them(app, field, size):
    client, job, token = analysed(app)
    canary = "Q" * size
    r = post(client, f"/jobs/{job}/questionnaire", token, **{field: canary})
    assert r.status_code == 400 and "An answer is too long" in r.text and canary not in r.text
    assert pipeline.load_answers(app.state.deps.store, job, owner_id(app)) is None


def test_questionnaire_boundary_lengths_are_accepted(app):
    client, job, token = analysed(app)
    r = post(client, f"/jobs/{job}/questionnaire", token, rtos__name="n" * 200, local_patches__name="p" * 2000)
    assert r.status_code == 303


def test_questionnaire_is_locked_when_finalized_and_busy_while_running(app):
    client, job, token = analysed(app)
    post(client, f"/jobs/{job}/finalize", token, ack="1")
    r = post(client, f"/jobs/{job}/questionnaire", token, rtos__name="x")
    assert r.status_code == 409 and "This job is finalized." in r.text
    assert "accepts no more answers" in client.get(f"/jobs/{job}/questionnaire").text


# ------------------------------------------------------------- the job page

def test_job_page_before_any_run(app):
    client = signed_in(app)
    job = new_job(client)
    page = client.get(f"/jobs/{job}")
    assert "No analysis yet" in page.text and "drafting aid, not a guarantee of clearance" in page.text
    assert f'/jobs/{job}/questionnaire' in page.text and "download/" not in page.text


def test_job_page_shows_the_analysis(app):
    client, job, _ = analysed(app)
    page = client.get(f"/jobs/{job}").text
    for text in ("Completeness", "Gaps (4)", "Components (2)", "flask", "3.0.0", "requests", "open",
                 "Not covered by the vulnerability check" if False else "Covered: 0 known listed",
                 "requirements.txt", "parsed: ok", "drafting aid, not a guarantee of clearance",
                 "Finalizing is permanent"):
        assert text in page, text
    assert "no vulnerabilities" not in page.lower()
    assert f"/jobs/{job}/download/cyclonedx" in page


def test_unreadable_and_oversized_results_show_constant_pages(app, monkeypatch):
    client, job, _ = analysed(app)
    store = app.state.deps.store
    monkeypatch.setattr(pipeline, "MAX_LOAD_BYTES", 10)
    big = client.get(f"/jobs/{job}")
    assert big.status_code == 200 and "Completeness" in big.text and "Components</dt><dd>2" in big.text
    assert "need a smaller input" in big.text and "download/" not in big.text
    assert "<td class=\"name\">flask" not in big.text
    monkeypatch.undo()
    (store._root / job / "results" / "summary.json").write_bytes(b"{}")
    bad = client.get(f"/jobs/{job}")
    assert "The last analysis did not finish saving. Run the analysis again to see current results." in bad.text
    assert "Traceback" not in bad.text


def test_pagination_is_bounded(app):
    many = "".join(f"pkg{i}==1.0\n" for i in range(120)).encode()
    client, job, _ = analysed(app, content=many)

    def rows(query):
        r = client.get(f"/jobs/{job}{query}")
        assert r.status_code == 200
        return r.text.count('name="version" maxlength'), r.text

    assert rows("")[0] == 50 and "Page 1 of 3" in rows("")[1]
    assert rows("?page=2")[0] == 50
    assert rows("?page=3")[0] == 20 and "Page 3 of 3" in rows("?page=3")[1]
    for odd in ("?page=999", "?page=0", "?page=-4", "?page=abc", "?page=", "?page=" + "9" * 50, "?page=%E0%A5%A7",
                "?page=1&page=2", "?gpage=zzz"):
        count, text = rows(odd)
        assert count in (50, 20), odd
    assert rows("?page=999")[1].count("Page 3 of 3") == 1
    assert rows("?page=" + "9" * 50)[1].count("Page 1 of 3") == 1


# ------------------------------------------------------------------- review

def test_resolving_a_gap_is_stale_until_the_next_run(app):
    client, job, token = analysed(app)
    r = post(client, gap_path(job), token, justification="Supplier is the Pallets project")
    assert (r.status_code, r.headers["location"]) == (303, f"/jobs/{job}?msg=gap_saved#gaps")
    page = client.get(r.headers["location"])
    assert "Justification saved." in page.text and STALE in page.text
    assert "Supplier is the Pallets project" not in page.text.split("<h3>Reset review")[0].split('id="gaps"')[1].split("<form")[0]
    assert "change pending a new analysis" in page.text
    run_and_wait(app, client, job)
    page = client.get(f"/jobs/{job}").text
    assert STALE not in page and "resolved with justification" in page and "Supplier is the Pallets project" in page
    assert next(g for g in result_of(app, job).gaps if g.key == GAP).justification == "Supplier is the Pallets project"
    r = post(client, gap_path(job), token, action="clear")
    assert r.headers["location"].endswith("msg=gap_cleared#gaps")
    run_and_wait(app, client, job)
    assert "Supplier is the Pallets project" not in client.get(f"/jobs/{job}").text


@pytest.mark.parametrize("key", ["bogus", "missing_producer", "nokind:flask:producer", "missing_producer:flask:",
                                 "missing_producer::producer", "x" * 5000, "missing_producer:%00:x", "a\x01b"])
def test_bad_gap_keys_get_a_constant_400(app, key):
    client, job, token = analysed(app)
    r = client.post(f"/jobs/{job}/gaps/{quote(key, safe='')}", data={"csrf": token, "justification": "x"})
    assert r.status_code == 400 and "The request could not be processed." in r.text
    assert len(key) < 6 or key not in r.text
    assert summary_of(app, job).overlay_revision == 0 and pipeline.load_result(
        app.state.deps.store, job, owner_id(app)) is not None


def test_gap_action_validation(app):
    client, job, token = analysed(app)
    assert post(client, gap_path(job), token, justification="  ").status_code == 400  # empty
    assert post(client, gap_path(job), token, justification="x", action="bogus").status_code == 400
    assert post(client, gap_path(job), token, justification="j" * 2001).status_code == 413
    assert post(client, gap_path(job), token, justification="j" * 2000).status_code == 303


def test_gap_keys_with_slashes_and_colons_route_correctly(app):
    client, job, token = analysed(app)
    key = "missing_producer:pkg:pypi/a%b c/d:producer"
    r = post(client, gap_path(job, key), token, justification="ok")
    assert r.status_code == 303
    from fda_sbom.jobs import load_overlay
    assert key in load_overlay(app.state.deps.store, job, owner_id(app)).resolutions


def test_confirm_edit_revert_and_stale_notice(app):
    client, job, token = analysed(app)
    store, uid = app.state.deps.store, owner_id(app)
    r = post(client, component_path(job, "flask", "confirm"), token)
    assert r.headers["location"] == f"/jobs/{job}?msg=confirmed#components"
    r = post(client, component_path(job, "flask", "confirm"), token, action="unconfirm")
    assert r.headers["location"].endswith("msg=unconfirmed#components")
    assert post(client, component_path(job, "flask", "confirm"), token, action="nope").status_code == 400
    r = post(client, component_path(job, "flask", "edit"), token, version="3.0.3", producer="Pallets",
             licenses="BSD-3-Clause\nMIT\n", name="", origin="open_source")
    assert r.headers["location"].endswith("msg=edited#components")
    from fda_sbom.jobs import load_overlay
    edits = load_overlay(store, job, uid).edits["flask"]
    assert set(edits) == {"version", "producer", "licenses", "origin"} and edits["licenses"].value == ("BSD-3-Clause", "MIT")
    page = client.get(f"/jobs/{job}")
    assert STALE in page.text and "Revert version" in page.text
    run_and_wait(app, client, job)
    page = client.get(f"/jobs/{job}").text
    assert STALE not in page and "edited by you: licenses, origin, producer, version" in page and "3.0.3" in page
    r = post(client, component_path(job, "flask", "edit"), token, revert="version")
    assert r.headers["location"].endswith("msg=reverted#components")
    assert "version" not in load_overlay(store, job, uid).edits["flask"]
    assert post(client, component_path(job, "flask", "edit"), token).headers["location"].endswith("msg=nochange#components")


@pytest.mark.parametrize("data, status", [
    ({"origin": "bogus"}, 400), ({"support_level": "forever"}, 400), ({"end_of_support": "2026-13-45"}, 400),
    ({"end_of_support": "soon"}, 400), ({"identifiers": "not a purl at all <x>"}, 400),
    ({"version": "unknown"}, 400), ({"revert": "nofield"}, 400), ({"version": "v" * 501}, 413),
    ({"licenses": "\n".join(str(i) for i in range(21))}, 413), ({"mitigation": "m" * 5001}, 413),
])
def test_bad_edits_are_constant_errors_and_store_nothing(app, data, status):
    client, job, token = analysed(app)
    r = post(client, component_path(job, "flask", "edit"), token, **data)
    assert r.status_code == status
    assert all(v not in r.text for v in data.values() if len(v) > 4)
    assert summary_of(app, job).overlay_revision == 0
    from fda_sbom.jobs import load_overlay
    assert load_overlay(app.state.deps.store, job, owner_id(app)).revision == 0


def test_bad_component_ids_get_a_constant_400(app):
    client, job, token = analysed(app)
    for cid in ("x" * (MAX_COMPONENT_ID + 1), "a\x01b"):
        for action in ("confirm", "edit"):
            r = client.post(component_path(job, cid, action), data={"csrf": token, "version": "1"})
            assert r.status_code == 400 and "The request could not be processed." in r.text, (len(cid), action)
    r = post(client, component_path(job, "x" * MAX_COMPONENT_ID, "confirm"), token)
    assert r.status_code == 303
    r = post(client, component_path(job, "pkg:pypi/with/slash@1", "confirm"), token)
    assert r.status_code == 303


def test_reset_needs_the_acknowledgement_and_discards_everything(app):
    client, job, token = analysed(app)
    post(client, gap_path(job), token, justification="keep?")
    post(client, component_path(job, "flask", "confirm"), token)
    r = post(client, f"/jobs/{job}/review/reset", token)
    assert r.status_code == 400 and "Tick the acknowledgement box" in r.text
    from fda_sbom.jobs import load_overlay
    assert load_overlay(app.state.deps.store, job, owner_id(app)).resolutions
    r = post(client, f"/jobs/{job}/review/reset", token, ack="1")
    assert r.headers["location"] == f"/jobs/{job}?msg=review_reset#analysis"
    ov = load_overlay(app.state.deps.store, job, owner_id(app))
    assert not ov.resolutions and not ov.confirmed and ov.revision > summary_of(app, job).overlay_revision
    assert STALE in client.get(f"/jobs/{job}").text


def test_an_unreadable_overlay_offers_the_reset(app):
    client, job, token = analysed(app)
    (app.state.deps.store._root / job / "results" / store_module.OVERLAY_BLOB).write_bytes(b"not json")
    page = client.get(f"/jobs/{job}")
    assert page.status_code == 200 and "Your review decisions cannot be read" in page.text
    assert f"/jobs/{job}/review/reset" in page.text and "Components (2)" in page.text
    r = post(client, gap_path(job), token, justification="x")
    assert r.status_code == 409 and "The review data cannot be read" in r.text
    assert post(client, f"/jobs/{job}/review/reset", token, ack="1").status_code == 303
    assert "cannot be read" not in client.get(f"/jobs/{job}").text


def test_review_and_finalize_are_refused_while_a_run_is_active(tmp_path, clock):
    from run_helpers import Blocking
    gate = Blocking()
    app = create_app(WebConfig(data_dir=tmp_path / "data"), now=clock, deps_factory=gate)
    try:
        client = signed_in(app)
        job = job_with_upload(client)
        token = token_of(client, job)
        post(client, f"/jobs/{job}/run", token)
        assert gate.entered.wait(10)
        attempts = [(f"/jobs/{job}/questionnaire", {"rtos__name": "x"}), (gap_path(job), {"justification": "x"}),
                    (component_path(job, "flask", "confirm"), {}), (component_path(job, "flask", "edit"), {"version": "1"}),
                    (f"/jobs/{job}/review/reset", {"ack": "1"}), (f"/jobs/{job}/finalize", {"ack": "1"})]
        for path, data in attempts:
            r = post(client, path, token, **data)
            assert r.status_code == 409 and "This job is busy" in r.text, path
        from fda_sbom.jobs import load_overlay
        assert load_overlay(app.state.deps.store, job, owner_id(app)).revision == 0
    finally:
        gate.release.set()
        wait_idle(app, job)


# ---------------------------------------------------------------------- finalize

def test_finalize_blocked_until_user_acts(app):
    client = signed_in(app)
    job = job_with_upload(client)
    token = token_of(client, job)
    r = post(client, f"/jobs/{job}/finalize", token)
    assert r.status_code == 400 and "Tick the acknowledgement box" in r.text  # no checkbox
    r = post(client, f"/jobs/{job}/finalize", token, ack="1")
    assert r.status_code == 409 and "Run the analysis before finalizing." in r.text  # nothing analysed
    run_and_wait(app, client, job)
    assert post(client, f"/jobs/{job}/finalize", token, ack="yes").status_code == 400
    post(client, component_path(job, "flask", "edit"), token, version="3.0.9")
    r = post(client, f"/jobs/{job}/finalize", token, ack="1")
    assert r.status_code == 409 and "Run the analysis again before finalizing." in r.text  # edit not analysed
    assert client.get(f"/jobs/{job}").text.count("This job is finalized") == 0
    run_and_wait(app, client, job)
    r = post(client, f"/jobs/{job}/finalize", token, ack="1")
    assert r.headers["location"] == f"/jobs/{job}?msg=finalized#analysis"
    page = client.get(r.headers["location"])
    assert "This job is finalized. Its stored analysis is now fixed." in page.text
    assert app.state.deps.store.get_job(job, owner_id(app)).finalized_sha256


def test_finalized_jobs_refuse_every_mutation_with_one_constant_page(app):
    client, job, token = analysed(app)
    assert post(client, f"/jobs/{job}/finalize", token, ack="1").status_code == 303
    attempts = [
        (f"/jobs/{job}/run", {}), (f"/jobs/{job}/questionnaire", {"rtos__name": "x"}),
        (gap_path(job), {"justification": "x"}), (gap_path(job), {"action": "clear"}),
        (component_path(job, "flask", "confirm"), {}), (component_path(job, "flask", "edit"), {"version": "9"}),
        (component_path(job, "flask", "edit"), {"revert": "version"}),
        (f"/jobs/{job}/review/reset", {"ack": "1"}), (f"/jobs/{job}/finalize", {"ack": "1"}),
    ]
    pages = set()
    for path, data in attempts:
        r = post(client, path, token, **data)
        assert r.status_code == 409 and "This job is finalized." in r.text, path
        pages.add(r.text)
    assert len(pages) == 1
    page = client.get(f"/jobs/{job}")
    assert "Finalize this job" not in page.text and "Save edit" not in page.text
    assert "disabled>Run the analysis" in page.text and "/download/cyclonedx" in page.text


# ------------------------------------------------------------------------- XSS

def test_hostile_customer_text_is_escaped_everywhere(app):
    client, job, token = analysed(app)
    for text in reversed(HOSTILE):  # the first one is what stays saved
        post(client, f"/jobs/{job}/questionnaire", token, **{
            "os__name": text, "os__version": text, "os__producer": text, "local_patches__name": text})
    post(client, gap_path(job), token, justification=HOSTILE[0])
    post(client, component_path(job, "flask", "edit"), token, mitigation=HOSTILE[1])
    run_and_wait(app, client, job)
    for path in (f"/jobs/{job}", f"/jobs/{job}/questionnaire", f"/jobs/{job}/download/report"):
        text = client.get(path).text
        assert "<script>alert" not in text and "<img src=x" not in text, path
        assert "onerror=alert(1)>" not in text.replace("&#34;&gt;&lt;img src=x onerror=alert(1)&gt;", ""), path
    # the questionnaire page shows what was saved, escaped
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in client.get(f"/jobs/{job}/questionnaire").text


def test_hostile_job_names_stay_out_of_headers_and_unescaped_html(app):
    client = signed_in(app)
    job = job_with_upload(client, '<script>alert(1)</script>"; filename="evil.exe')
    run_and_wait(app, client, job)
    assert "<script>alert" not in client.get(f"/jobs/{job}").text
    r = client.get(f"/jobs/{job}/download/cyclonedx")
    assert r.headers["content-disposition"] == f'attachment; filename="fda-sbom-{job}.cdx.json"'
    assert "<script>alert" not in client.get(f"/jobs/{job}/download/report").text


def test_a_newline_in_a_path_key_matches_no_route(app):
    client, job, token = analysed(app)
    r = client.post(f"/jobs/{job}/gaps/a%0Ab", data={"csrf": token, "justification": "x"})
    assert r.status_code == 404 and summary_of(app, job).overlay_revision == 0
