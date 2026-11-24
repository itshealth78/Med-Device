import pytest

from fda_sbom.jobs import JobStore
from web_helpers import new_client, new_job, page_csrf, signed_in

XSS = ['<script>alert(1)</script>', '"><img src=x onerror=alert(1)>']
BAD_IDS = ["../x", "0" * 31, "A" * 32, "0" * 31 + "%00", "..%2f..%2fetc", "0" * 33]


def test_root_redirects_by_login_state(app, client):
    assert client.get("/").headers["location"] == "/login"
    signed = signed_in(app)
    r = signed.get("/")
    assert (r.status_code, r.headers["location"]) == (303, "/jobs")


def test_job_pages_require_a_session(client):
    assert client.get("/jobs").headers["location"] == "/login"
    assert client.post("/jobs", data={"device_name": "x"}).status_code == 401


def test_create_job_and_view_detail(app):
    client = signed_in(app)
    job = new_job(client, "Infusion Pump", "2.1.0")
    page = client.get(f"/jobs/{job}")
    assert page.status_code == 200
    for text in ("Infusion Pump", "2.1.0", "open", "No analysis yet"):
        assert text in page.text
    for kind in ("manifest", "existing_sbom", "container", "binary", "source_archive", "document"):
        assert f'<option value="{kind}">' in page.text
    assert "questionnaire" not in page.text.split('name="kind"')[1].split("</select>")[0]
    assert 'enctype="multipart/form-data"' in page.text


def test_job_creation_validates_names(app):
    client = signed_in(app)
    token = page_csrf(client, "/jobs/new")
    for data in ({"device_name": "  ", "build_version": "1"},
                 {"device_name": "x" * 201, "build_version": "1"},
                 {"device_name": "x", "build_version": "v" * 201},
                 {"build_version": "1"}):
        r = client.post("/jobs", data={"csrf": token, **data})
        assert r.status_code == 400, data
    assert client.get("/jobs").text.count("<li>") == 0


def test_list_shows_only_own_jobs(app):
    alice, bob = signed_in(app), signed_in(app, "bob@example.com")
    new_job(alice, "Alice Pump")
    new_job(bob, "Bob Ventilator")
    mine = alice.get("/jobs").text
    assert "Alice Pump" in mine and "Bob Ventilator" not in mine


def test_other_users_job_is_indistinguishable_from_an_unknown_one(app):
    alice, bob = signed_in(app), signed_in(app, "bob@example.com")
    job = new_job(alice)
    unknown = "f" * 32
    token = page_csrf(bob, "/jobs/new")
    for call in (lambda j: bob.get(f"/jobs/{j}"),
                 lambda j: bob.post(f"/jobs/{j}/delete", data={"csrf": token}),
                 lambda j: bob.delete(f"/jobs/{j}", headers={"X-CSRF-Token": token}),
                 lambda j: bob.post(f"/jobs/{j}/uploads", data={"csrf": token})):
        foreign, absent = call(job), call(unknown)
        assert foreign.status_code == absent.status_code == 404
        assert foreign.text == absent.text
    assert alice.get(f"/jobs/{job}").status_code == 200


@pytest.mark.parametrize("bad", BAD_IDS)
def test_malformed_job_ids_get_the_same_404(app, bad):
    client = signed_in(app)
    reference = client.get("/jobs/" + "e" * 32)
    r = client.get(f"/jobs/{bad}")
    assert r.status_code == 404 and r.text == reference.text


def test_delete_removes_the_data_directory(app):
    client = signed_in(app)
    job = new_job(client)
    directory = app.state.deps.store._root / job
    assert directory.is_dir()
    r = client.post(f"/jobs/{job}/delete", data={"csrf": page_csrf(client, "/jobs/new")})
    assert (r.status_code, r.headers["location"]) == (303, "/jobs")
    assert not directory.exists() and client.get(f"/jobs/{job}").status_code == 404


def test_api_delete_removes_the_job(app):
    client = signed_in(app)
    job = new_job(client)
    r = client.delete(f"/jobs/{job}", headers={"X-CSRF-Token": page_csrf(client, "/jobs/new")})
    assert r.status_code == 204 and not (app.state.deps.store._root / job).exists()


@pytest.mark.parametrize("payload", XSS)
def test_customer_text_is_escaped_on_every_page(app, payload):
    client = signed_in(app)
    job = new_job(client, payload, payload)
    pages = [client.get(p).text for p in ("/jobs", f"/jobs/{job}", "/jobs/new")]
    for html in pages:
        assert "<script" not in html and "<img" not in html
    assert "&lt;" in pages[0] and "&lt;" in pages[1]


def test_failed_login_page_and_error_pages_do_not_echo_input(app, client):
    r = client.get("/<script>alert(1)</script>")
    assert "<script" not in r.text


def test_long_values_are_truncated_for_display(app):
    client = signed_in(app)
    new_job(client, "N" * 200, "1")
    assert "N" * 200 not in client.get("/jobs").text
    assert "N" * 60 in client.get("/jobs").text


def test_registration_can_be_disabled(tmp_path, clock):
    from fda_sbom.web.app import create_app
    from fda_sbom.web.config import WebConfig
    app = create_app(WebConfig(data_dir=tmp_path / "d", allow_registration=False), now=clock)
    c = new_client(app)
    assert c.get("/register").status_code == 404
    assert c.post("/register", data={"email": "a@b.co"}).status_code == 404
    assert "/register" not in c.get("/login").text


def test_store_errors_map_to_constant_responses(app, monkeypatch):
    from fda_sbom.jobs import JobError
    client = signed_in(app)
    job = new_job(client)

    def boom(*a, **k):
        raise JobError("customer-secret.txt")

    monkeypatch.setattr(JobStore, "list_uploads", boom)
    r = client.get(f"/jobs/{job}")
    assert r.status_code == 500 and "customer-secret" not in r.text


def test_registration_is_off_by_default_and_looks_like_an_unknown_route(tmp_path, clock):
    from fda_sbom.web.app import create_app
    from fda_sbom.web.config import WebConfig
    app = create_app(WebConfig(data_dir=tmp_path / "d"), now=clock)
    c = new_client(app)
    unknown = c.get("/no-such-page")
    for r in (c.get("/register"), c.post("/register", data={"email": "a@b.co"})):
        assert (r.status_code, r.text) == (unknown.status_code, unknown.text)
    assert "/register" not in c.get("/login").text


def test_from_env_enables_registration_only_when_asked(tmp_path):
    from fda_sbom.web.config import WebConfig
    base = {"FDA_SBOM_DATA_DIR": str(tmp_path), "FDA_SBOM_TRUSTED_HOSTS": "example.org"}
    assert WebConfig.from_env(base).allow_registration is False
    assert WebConfig.from_env({**base, "FDA_SBOM_ALLOW_REGISTRATION": "1"}).allow_registration is True
    assert WebConfig.from_env({**base, "FDA_SBOM_ALLOW_REGISTRATION": "yes"}).allow_registration is False


def test_enabling_registration_logs_a_startup_warning(tmp_path, clock, caplog):
    from fda_sbom.web.app import create_app
    from fda_sbom.web.config import WebConfig
    create_app(WebConfig(data_dir=tmp_path / "d", allow_registration=True), now=clock)
    assert "registration enabled without email verification" in caplog.text


def test_job_quota_is_enforced_and_deleting_frees_it(tmp_path, clock):
    from fda_sbom.web.app import create_app
    from fda_sbom.web.config import WebConfig
    app = create_app(WebConfig(data_dir=tmp_path / "d", max_jobs_per_user=2), now=clock)
    client = signed_in(app)
    first = new_job(client)
    new_job(client)
    token = page_csrf(client, "/jobs/new")
    r = client.post("/jobs", data={"csrf": token, "device_name": "third", "build_version": "1"})
    assert r.status_code == 409 and "Job limit reached." in r.text
    client.post(f"/jobs/{first}/delete", data={"csrf": token})
    r = client.post("/jobs", data={"csrf": token, "device_name": "third", "build_version": "1"})
    assert r.status_code == 303


def test_job_quota_is_per_user(tmp_path, clock):
    from fda_sbom.web.app import create_app
    from fda_sbom.web.config import WebConfig
    app = create_app(WebConfig(data_dir=tmp_path / "d", max_jobs_per_user=1), now=clock)
    alice, bob = signed_in(app), signed_in(app, "bob@example.com")
    new_job(alice)
    assert new_job(bob)


def test_concurrent_job_creation_cannot_exceed_the_quota(tmp_path, clock):
    from fda_sbom.web.app import create_app
    from fda_sbom.web.config import WebConfig
    from web_helpers import more_clients, race
    app = create_app(WebConfig(data_dir=tmp_path / "d", max_jobs_per_user=3), now=clock)
    signed_in(app)
    clients = more_clients(app, "alice@example.com", 9)
    tokens = [page_csrf(c, "/jobs/new") for c in clients]
    codes = [r.status_code for r in race(9, lambda i: clients[i].post(
        "/jobs", data={"csrf": tokens[i], "device_name": "P", "build_version": "1"}))]
    assert sorted(codes) == [303] * 3 + [409] * 6
    uid = app.state.deps.users.id_for("alice@example.com")
    assert app.state.deps.store.owner_usage(uid)[0] == 3
