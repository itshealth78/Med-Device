import json

import pytest

from fda_sbom.jobs import pipeline
from fda_sbom.web.app import create_app
from fda_sbom.web.config import WebConfig
from fda_sbom.web.security import CSP, REPORT_CSP
from run_helpers import DRAFT_SENTENCE, analysed, fake_deps, job_with_upload, owner_id, post, run_and_wait, token_of
from web_helpers import new_job, signed_in

FORMATS = {"cyclonedx": "application/vnd.cyclonedx+json", "spdx": "application/json",
           "report": "text/html; charset=utf-8"}


@pytest.fixture
def app(tmp_path, clock):
    return create_app(WebConfig(data_dir=tmp_path / "data"), now=clock, deps_factory=fake_deps)


def result_path(app, job):
    return app.state.deps.store._root / job / "results" / "result.json"


def test_download_before_run_returns_409(app):
    client = signed_in(app)
    job = job_with_upload(client)
    for fmt in FORMATS:
        r = client.get(f"/jobs/{job}/download/{fmt}")
        assert r.status_code == 409 and "Run the analysis before downloading" in r.text
    assert client.get(f"/jobs/{job}/download/report").text == client.get(f"/jobs/{job}/download/spdx").text


@pytest.mark.parametrize("fmt", ["pdf", "CycloneDX", "cyclonedx.json", "%2e%2e", "x" * 300])
def test_unknown_formats_are_404(app, fmt):
    client, job, _ = analysed(app)
    r = client.get(f"/jobs/{job}/download/{fmt}")
    assert r.status_code == 404 and "The page you asked for does not exist." in r.text


def test_formats_parse_and_carry_the_headers(app):
    client, job, _ = analysed(app, name='Pump "X"; filename=evil.exe')
    for fmt, ctype in FORMATS.items():
        r = client.get(f"/jobs/{job}/download/{fmt}")
        assert r.status_code == 200 and r.headers["content-type"] == ctype, fmt
        assert r.headers["cache-control"] == "no-store" and r.headers["x-content-type-options"] == "nosniff"
        ext = {"cyclonedx": "cdx.json", "spdx": "spdx.json", "report": "report.html"}[fmt]
        assert r.headers["content-disposition"] == f'attachment; filename="fda-sbom-{job}.{ext}"'
        assert "evil" not in r.headers["content-disposition"]
    bom = json.loads(client.get(f"/jobs/{job}/download/cyclonedx").text)
    assert bom["bomFormat"] == "CycloneDX" and len(bom["components"]) == 2
    assert any(p["name"] == "fda:draft" and "drafting aid" in p["value"] for p in bom["metadata"]["properties"])
    spdx = json.loads(client.get(f"/jobs/{job}/download/spdx").text)
    assert spdx["spdxVersion"] == "SPDX-2.3" and len(spdx["packages"]) == 3  # two components and the root
    report = client.get(f"/jobs/{job}/download/report").text
    assert DRAFT_SENTENCE in report and "flask" in report and "requests" in report


def test_the_report_has_its_own_strict_csp_and_the_others_keep_the_global_one(app):
    client, job, _ = analysed(app)
    assert client.get(f"/jobs/{job}/download/report").headers["content-security-policy"] == REPORT_CSP
    assert REPORT_CSP == "default-src 'none'; style-src 'unsafe-inline'; img-src data:; sandbox; frame-ancestors 'none'"
    for fmt in ("cyclonedx", "spdx"):
        assert client.get(f"/jobs/{job}/download/{fmt}").headers["content-security-policy"] == CSP
    assert client.get(f"/jobs/{job}").headers["content-security-policy"] == CSP


def test_a_route_cannot_loosen_the_csp_beyond_the_report_policy(app):
    from fastapi import APIRouter
    from starlette.responses import Response
    router = APIRouter()

    near = {"/loose": "default-src *", "/prefix": REPORT_CSP + "; script-src *",
            "/miss": "default-src 'none'; script-src *", "/dropped": REPORT_CSP.replace("; frame-ancestors 'none'", "")}
    for path, policy in near.items():
        router.add_api_route(path, (lambda p: lambda: Response("x", headers={"Content-Security-Policy": p}))(policy))
    app.include_router(router)
    client = signed_in(app)
    for path in near:
        assert client.get(path).headers["content-security-policy"] == CSP, path


def test_downloads_match_the_stored_result(app):
    client, job, token = analysed(app)
    post(client, f"/jobs/{job}/components/flask/edit", token, version="3.0.7")
    assert "3.0.7" not in client.get(f"/jobs/{job}/download/cyclonedx").text  # stored analysis only
    run_and_wait(app, client, job)
    bom = json.loads(client.get(f"/jobs/{job}/download/cyclonedx").text)
    assert {c["name"]: c["version"] for c in bom["components"]}["flask"] == "3.0.7"
    assert "3.0.7" in client.get(f"/jobs/{job}/download/report").text


def test_finalized_download_with_a_tampered_result_is_refused(app):
    client, job, token = analysed(app)
    assert post(client, f"/jobs/{job}/finalize", token, ack="1").status_code == 303
    assert client.get(f"/jobs/{job}/download/cyclonedx").status_code == 200
    path = result_path(app, job)
    raw = path.read_bytes()
    assert b"flask" in raw
    path.chmod(0o600)
    path.write_bytes(raw.replace(b"flask", b"flusk"))  # same length: only the hash notices
    for fmt in FORMATS:
        r = client.get(f"/jobs/{job}/download/{fmt}")
        assert r.status_code == 409 and "The stored analysis cannot be read" in r.text, fmt
        assert "flusk" not in r.text and "flask" not in r.text
    page = client.get(f"/jobs/{job}")
    assert "did not finish saving" in page.text and "flusk" not in page.text


def test_open_job_download_hash_mismatch_is_refused_too(app):
    client, job, _ = analysed(app)
    path = result_path(app, job)
    raw = path.read_bytes()
    path.write_bytes(raw.replace(b"requests", b"requesta"))
    r = client.get(f"/jobs/{job}/download/spdx")
    assert r.status_code == 409 and "requesta" not in r.text


def test_unreadable_summary_and_result_are_constant_pages(app):
    client, job, _ = analysed(app)
    path = result_path(app, job)
    path.write_bytes(b"{not json")
    for fmt in FORMATS:
        r = client.get(f"/jobs/{job}/download/{fmt}")
        assert r.status_code == 409 and "The stored analysis cannot be read" in r.text
    assert client.get(f"/jobs/{job}").status_code == 200


def test_oversized_results_are_a_413_with_the_known_limit_message(app, monkeypatch):
    client, job, _ = analysed(app)
    monkeypatch.setattr(pipeline, "MAX_LOAD_BYTES", 10)
    for fmt in FORMATS:
        r = client.get(f"/jobs/{job}/download/{fmt}")
        assert r.status_code == 413 and "need a smaller input" in r.text
    page = client.get(f"/jobs/{job}")
    assert page.status_code == 200 and "need a smaller input" in page.text
    assert "<h3 id=\"components\">" not in page.text  # no component table or review forms for it


def test_downloads_stay_available_after_finalize_and_use_the_pinned_hash(app):
    client, job, token = analysed(app)
    post(client, f"/jobs/{job}/finalize", token, ack="1")
    before = client.get(f"/jobs/{job}/download/cyclonedx").text
    assert client.get(f"/jobs/{job}/download/cyclonedx").text == before
    pinned = app.state.deps.store.get_job(job, owner_id(app)).finalized_sha256
    assert pinned == pipeline.load_result_summary(app.state.deps.store, job, owner_id(app)).result_sha256
