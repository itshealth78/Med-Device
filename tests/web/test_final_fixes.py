import json
from pathlib import Path

import pytest

from fda_sbom.web.app import create_app
from fda_sbom.web.config import WebConfig
from run_helpers import fake_deps, owner_id, post, run_and_wait, token_of
from web_helpers import new_job, signed_in, upload

FIXTURES = Path(__file__).parents[1] / "fixtures"


@pytest.fixture
def app(tmp_path, clock):
    return create_app(WebConfig(data_dir=tmp_path / "data"), now=clock, deps_factory=fake_deps)


def sbom_job(app, content=None, **kw):
    client = signed_in(app)
    job = new_job(client, **kw)
    r = upload(client, job, "sample.cdx.json", content or (FIXTURES / "sample.cdx.json").read_bytes(),
               kind="existing_sbom")
    assert r.status_code == 303
    run_and_wait(app, client, job)
    return client, job


# ------------------------------------------------------------------------ M1

def test_a_generic_purl_component_is_not_covered_on_the_page_report_and_cyclonedx(app):
    client, job = sbom_job(app)
    page = client.get(f"/jobs/{job}").text
    assert "Not covered by the vulnerability check" in page and "Covered: 0 known" not in page
    report = client.get(f"/jobs/{job}/download/report").text
    assert "NOT assessed for known vulnerabilities" in report and "No known vulnerabilities found" not in report
    assert "OSV covers public package registries; private or internal packages are not covered." in report
    bom = json.loads(client.get(f"/jobs/{job}/download/cyclonedx").text)
    refs = [p["value"] for p in bom["metadata"]["properties"] if p["name"] == "fda:vuln_assessment.not_covered_ref"]
    assert "openssl" in refs


# ------------------------------------------------------------------------ M2

import dataclasses

from fda_sbom.web import runs
from fda_sbom.web.config import ConfigError


def _llm_calls(monkeypatch):
    calls = []
    monkeypatch.setattr(runs, "make_client", lambda provider: calls.append(provider) or object())
    return calls


def test_llm_extraction_is_off_by_default_even_with_an_api_key(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "k")
    calls = _llm_calls(monkeypatch)
    assert runs.production_deps(WebConfig(data_dir="/x")).llm is None and calls == []
    assert WebConfig.from_env({"FDA_SBOM_DATA_DIR": "/x", "FDA_SBOM_TRUSTED_HOSTS": "h"}).llm_extraction is False


def test_llm_extraction_on_with_a_key_builds_the_selected_client(monkeypatch):
    calls = _llm_calls(monkeypatch)
    env = {"FDA_SBOM_DATA_DIR": "/x", "FDA_SBOM_TRUSTED_HOSTS": "h", "FDA_SBOM_LLM_EXTRACTION": "1",
           "LLM_PROVIDER": "gemini"}
    cfg = WebConfig.from_env(env)
    assert cfg.llm_extraction and cfg.llm_provider == "gemini"
    assert runs.production_deps(cfg).llm is not None and calls == ["gemini"]


def test_llm_extraction_on_without_a_key_has_no_llm(monkeypatch):
    from fda_sbom.inputs.errors import MissingApiKey

    def no_key(provider):
        raise MissingApiKey("x")
    monkeypatch.setattr(runs, "make_client", no_key)
    assert runs.production_deps(WebConfig(data_dir="/x", llm_extraction=True)).llm is None


def test_a_real_client_is_not_built_without_its_key(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    assert runs.production_deps(WebConfig(data_dir="/x", llm_extraction=True)).llm is None


@pytest.mark.parametrize("env", [{"FDA_SBOM_LLM_EXTRACTION": "yes"}, {"FDA_SBOM_LLM_EXTRACTION": "true"},
                                 {"LLM_PROVIDER": "openai"}])
def test_llm_config_typos_are_refused(env):
    with pytest.raises(ConfigError):
        WebConfig.from_env({"FDA_SBOM_DATA_DIR": "/x", "FDA_SBOM_TRUSTED_HOSTS": "h", **env})
    with pytest.raises(ConfigError):
        dataclasses.replace(WebConfig(data_dir="/x"), llm_provider="openai").validate()


@pytest.mark.parametrize("on, provider, text", [
    (False, "anthropic", "Document extraction is not enabled on this server; documents are not read."),
    (True, "anthropic", "Files of kind `document` are sent to Anthropic to extract component names; "
                        "do not upload documents you may not share with them."),
    (True, "gemini", "Files of kind `document` are sent to Google Gemini to extract component names; "
                     "do not upload documents you may not share with them."),
])
def test_the_upload_form_discloses_what_happens_to_documents(tmp_path, clock, on, provider, text):
    app = create_app(WebConfig(data_dir=tmp_path / "d", llm_extraction=on, llm_provider=provider), now=clock,
                     deps_factory=fake_deps)
    client = signed_in(app)
    job = new_job(client)
    page = client.get(f"/jobs/{job}").text
    assert text.replace("`", "`") in page
    other = "Document extraction is not enabled" if on else "are sent to"
    assert other not in page


# ------------------------------------------------------------------------ S1

from web_helpers import page_csrf


def test_the_author_reaches_the_exports_and_a_missing_one_is_still_unknown(app):
    client = signed_in(app)
    token = page_csrf(client, "/jobs/new")
    r = client.post("/jobs", data={"csrf": token, "device_name": "Pump", "build_version": "1", "author": " Acme Med "})
    job = r.headers["location"].rsplit("/", 1)[1]
    assert upload(client, job, "requirements.txt", b"flask==3.0.0\n").status_code == 303
    run_and_wait(app, client, job)
    bom = json.loads(client.get(f"/jobs/{job}/download/cyclonedx").text)
    assert bom["metadata"]["authors"] == [{"name": "Acme Med"}]
    assert not any(p["name"] == "fda:unknown.author" for p in bom["metadata"]["properties"])
    assert "Organization: Acme Med" in client.get(f"/jobs/{job}/download/spdx").text
    app2 = create_app(WebConfig(data_dir=app.state.deps.config.data_dir.with_name("d2")),
                      deps_factory=lambda: fake_deps(author=""))
    client = signed_in(app2)
    anon = new_job(client)
    upload(client, anon, "requirements.txt", b"flask==3.0.0\n")
    run_and_wait(app2, client, anon)
    bom = json.loads(client.get(f"/jobs/{anon}/download/cyclonedx").text)
    assert "authors" not in bom["metadata"]
    assert any(p["name"] == "fda:unknown.author" for p in bom["metadata"]["properties"])


def test_an_overlong_author_is_a_constant_error_that_is_not_reflected(app):
    client = signed_in(app)
    token = page_csrf(client, "/jobs/new")
    canary = "A" * 201
    r = client.post("/jobs", data={"csrf": token, "device_name": "Pump", "build_version": "1", "author": canary})
    assert r.status_code == 400 and canary not in r.text and "200 characters or fewer" in r.text
    assert client.post("/jobs", data={"csrf": token, "device_name": "Pump", "author": "A" * 200}).status_code == 303


# ------------------------------------------------------------------- S2, S3

def test_review_decisions_reach_the_downloaded_cyclonedx(app):
    from urllib.parse import quote
    client = signed_in(app)
    job = new_job(client)
    upload(client, job, "requirements.txt", b"flask==3.0.0\n")
    run_and_wait(app, client, job)
    token = token_of(client, job)
    key = quote("missing_producer:flask:producer", safe="")
    assert post(client, f"/jobs/{job}/gaps/{key}", token, justification="Pallets Projects").status_code == 303
    assert post(client, f"/jobs/{job}/components/flask/edit", token,
                mitigation="Upgrade to 3.1 planned").status_code == 303
    run_and_wait(app, client, job)
    bom = json.loads(client.get(f"/jobs/{job}/download/cyclonedx").text)
    props = [(p["name"], p["value"]) for p in bom["components"][0]["properties"]]
    assert ("fda:mitigation", "Upgrade to 3.1 planned") in props
    assert ("fda:gap.justification", "missing_producer:producer: Pallets Projects") in props
    assert ("fda:gap", "missing_producer:producer") in props
    assert not any(n == "fda:unknown.mitigation" for n, _ in props)
