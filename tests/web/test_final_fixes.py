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
