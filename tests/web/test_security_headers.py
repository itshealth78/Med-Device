import logging
import re
from pathlib import Path

import pytest

from fda_sbom.jobs import JobStore
from fda_sbom.web.app import create_app
from fda_sbom.web.config import ConfigError, WebConfig
from web_helpers import new_client, signed_in

CANARY = "CANARY-customer-secret-text"
TEMPLATES = Path(__file__).parents[2] / "src/fda_sbom/web/templates"
REQUIRED = {
    "content-security-policy": "default-src 'none'; style-src 'self'; img-src 'self' data:; "
                               "form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "x-frame-options": "DENY",
    "cross-origin-opener-policy": "same-origin",
    "cross-origin-resource-policy": "same-origin",
    "strict-transport-security": "max-age=31536000; includeSubDomains",
}


def _assert_headers(r):
    for name, value in REQUIRED.items():
        assert r.headers.get(name) == value, (name, r.status_code)
    assert "camera=()" in r.headers["permissions-policy"]
    assert "microphone=()" in r.headers["permissions-policy"]
    assert "geolocation=()" in r.headers["permissions-policy"]
    assert "server" not in r.headers


def _responses(app, monkeypatch):
    client = signed_in(app)
    monkeypatch.setattr(JobStore, "list_jobs", lambda *a, **k: (_ for _ in ()).throw(RuntimeError(CANARY)))
    return {
        "html": client.get("/jobs/new"),
        "404": client.get("/nope"),
        "405": client.put("/login"),
        "403": client.post("/jobs", data={"device_name": "x"}),
        "413": client.post("/login", content=b"x", headers={"content-length": str(10**9)}),
        "500": client.get("/jobs"),
        "static": client.get("/static/app.css"),
        "bad-host": new_client(app, base_url="https://evil.example").get("/login"),
    }


def test_every_response_carries_the_full_header_set(app, monkeypatch):
    responses = _responses(app, monkeypatch)
    assert {k: v.status_code for k, v in responses.items()} == {
        "html": 200, "404": 404, "405": 405, "403": 403, "413": 413, "500": 500, "static": 200,
        "bad-host": 400}
    for r in responses.values():
        _assert_headers(r)


def test_pages_are_never_cached_but_static_assets_are(app, monkeypatch):
    responses = _responses(app, monkeypatch)
    assert responses["html"].headers["cache-control"] == "no-store"
    assert responses["500"].headers["cache-control"] == "no-store"
    assert responses["static"].headers["cache-control"] == "public, max-age=3600"
    assert "default-src" in responses["static"].headers["content-security-policy"]


def test_hsts_is_sent_only_with_secure_cookies(tmp_path, clock):
    app = create_app(WebConfig(data_dir=tmp_path / "d", secure_cookies=False), now=clock)
    r = new_client(app, base_url="http://testserver").get("/login")
    assert "strict-transport-security" not in r.headers
    assert r.headers["x-frame-options"] == "DENY"


def test_untrusted_host_header_is_a_400(client):
    r = client.get("/login", headers={"host": "evil.example"})
    assert r.status_code == 400


def test_no_cors_headers_and_options_is_not_answered(client):
    r = client.options("/login", headers={"Origin": "https://evil.example",
                                          "Access-Control-Request-Method": "POST"})
    assert r.status_code == 405
    assert not any(h.startswith("access-control-") for h in r.headers)


def test_unexpected_errors_give_a_constant_page_and_log_only_a_reference(app, monkeypatch, caplog):
    client = signed_in(app)
    monkeypatch.setattr(JobStore, "list_jobs", lambda *a, **k: (_ for _ in ()).throw(RuntimeError(CANARY)))
    with caplog.at_level(logging.DEBUG):
        r = client.get("/jobs")
    assert r.status_code == 500
    assert CANARY not in r.text and "Traceback" not in r.text and "RuntimeError" not in r.text
    ref = re.search(r"Reference: ([0-9a-f]{12})", r.text).group(1)
    logged = "\n".join(rec.getMessage() for rec in caplog.records)
    assert CANARY not in logged and "Traceback" not in logged
    assert ref in logged and "RuntimeError" in logged
    assert all(rec.exc_info is None for rec in caplog.records)


def test_unknown_routes_all_get_the_same_constant_page(client):
    a, b = client.get("/nope/one"), client.get("/other?q=<b>x</b>")
    assert a.status_code == b.status_code == 404
    assert a.text == b.text and "<b>x</b>" not in b.text


def test_templates_never_disable_escaping_or_load_active_content():
    files = list(TEMPLATES.glob("*.j2"))
    assert len(files) >= 8
    for f in files:
        text = f.read_text()
        assert "|safe" not in text and "| safe" not in text and "Markup" not in text, f.name
        assert "autoescape false" not in text.replace("  ", " "), f.name
        assert "<script" not in text and not re.search(r"\son[a-z]+\s*=", text), f.name
        assert not re.search(r"(src|href|action)=\"https?:", text), f.name


def test_access_log_has_method_template_status_and_no_raw_values(app, caplog):
    client = signed_in(app)
    with caplog.at_level(logging.INFO, logger="fda_sbom.web"):
        client.get("/jobs/0123456789abcdef0123456789abcdef?secret=" + CANARY)
    lines = [r.getMessage() for r in caplog.records if r.getMessage().startswith("access ")]
    assert lines and "method=GET" in lines[-1] and "path=/jobs/{job_id}" in lines[-1]
    assert "status=404" in lines[-1]
    assert CANARY not in "\n".join(r.getMessage() for r in caplog.records)


def test_startup_refuses_empty_trusted_hosts(tmp_path):
    with pytest.raises(ConfigError, match="^trusted hosts are required$"):
        create_app(WebConfig(data_dir=tmp_path / "d", trusted_hosts=()))
