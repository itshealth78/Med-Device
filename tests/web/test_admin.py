import io
import os
import subprocess
import sys

import pytest

from fda_sbom.web import admin, serve
from fda_sbom.web.users import UserStore
from web_helpers import PASSWORD, Clock, login, new_client

EMAIL = "alice@example.com"


@pytest.fixture
def users(tmp_path):
    return UserStore(tmp_path / "d", now=Clock())


def _run(users, command, email=EMAIL, password=PASSWORD):
    return admin.run(users, command, email, lambda: password)


def test_create_user_prints_only_the_id_and_the_account_can_authenticate(users):
    code, line = _run(users, "create-user")
    assert code == 0 and line == users.id_for(EMAIL) and len(line) == 32
    assert users.authenticate(EMAIL, PASSWORD).id == line


def test_create_user_rules_match_registration(users):
    assert _run(users, "create-user", "not-an-email") == (2, admin.MESSAGES["email"])
    assert _run(users, "create-user", password="short") == (2, admin.MESSAGES["password"])
    assert _run(users, "create-user", password="Password1234") == (2, admin.MESSAGES["password"])
    assert _run(users, "create-user")[0] == 0
    assert _run(users, "create-user") == (1, admin.MESSAGES["exists"])


def test_disable_user_blocks_login_and_sessions(users):
    _, uid = _run(users, "create-user")
    token = users_sessions(users).create(uid)
    assert _run(users, "disable-user") == (0, "ok")
    assert users.authenticate(EMAIL, PASSWORD) is None
    assert users_sessions(users).lookup(token) is None
    assert _run(users, "disable-user", "nobody@example.com") == (1, admin.MESSAGES["missing"])


def users_sessions(users):
    from datetime import timedelta
    from fda_sbom.web.sessions import SessionStore
    return SessionStore(users, idle=timedelta(hours=1), absolute=timedelta(hours=12))


def test_reset_password_changes_it_and_drops_every_session(users):
    _, uid = _run(users, "create-user")
    sessions = users_sessions(users)
    tokens = [sessions.create(uid), sessions.create(uid)]
    assert _run(users, "reset-password", password="a brand new passphrase") == (0, "ok")
    assert users.authenticate(EMAIL, PASSWORD) is None
    assert users.authenticate(EMAIL, "a brand new passphrase").id == uid
    assert [sessions.lookup(t) for t in tokens] == [None, None]
    assert _run(users, "reset-password", "nobody@example.com") == (1, admin.MESSAGES["missing"])
    assert _run(users, "reset-password", password="short") == (2, admin.MESSAGES["password"])


def test_an_admin_created_account_logs_in_through_the_web_app(tmp_path, clock):
    from fda_sbom.web.app import create_app
    from fda_sbom.web.config import WebConfig
    app = create_app(WebConfig(data_dir=tmp_path / "d"), now=clock)  # registration off
    admin.run(app.state.deps.users, "create-user", EMAIL, lambda: PASSWORD)
    assert login(new_client(app), EMAIL).status_code == 303


def test_cli_reads_the_password_from_stdin_never_argv(tmp_path):
    env = {**os.environ, "FDA_SBOM_DATA_DIR": str(tmp_path / "d")}
    done = subprocess.run([sys.executable, "-m", "fda_sbom.web.admin", "create-user", EMAIL],
                          input=PASSWORD + "\n", capture_output=True, text=True, env=env, timeout=60)
    assert done.returncode == 0, done.stderr
    uid = done.stdout.strip()
    assert len(uid) == 32 and PASSWORD not in done.stdout + done.stderr
    assert UserStore(tmp_path / "d", now=Clock()).authenticate(EMAIL, PASSWORD).id == uid
    again = subprocess.run([sys.executable, "-m", "fda_sbom.web.admin", "create-user", EMAIL],
                           input=PASSWORD + "\n", capture_output=True, text=True, env=env, timeout=60)
    assert again.returncode == 1 and again.stderr.strip() == admin.MESSAGES["exists"]


def test_main_without_configuration_prints_a_constant_message(capsys):
    assert admin.main(["create-user", EMAIL], stdin=io.StringIO("x\n"), environ={}) == 2
    assert capsys.readouterr().err.strip() == admin.MESSAGES["config"]


def test_main_usage(capsys):
    assert admin.main(["create-user"], environ={}) == 2
    assert capsys.readouterr().err.strip() == admin.MESSAGES["usage"]


def test_serve_starts_uvicorn_single_process_without_server_header_or_access_log(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(serve.uvicorn, "run", lambda app, **kw: calls.append(kw))
    env = {"FDA_SBOM_DATA_DIR": str(tmp_path / "d"), "FDA_SBOM_TRUSTED_HOSTS": "example.org", "FDA_SBOM_PORT": "9000"}
    assert serve.main(env) == 0
    (kw,) = calls
    assert kw["server_header"] is False and kw["access_log"] is False and kw["workers"] == 1
    assert kw["proxy_headers"] is False and kw["timeout_keep_alive"] == 5 and kw["port"] == 9000
    assert kw["host"] == "127.0.0.1" and kw["limit_concurrency"]


def test_serve_refuses_to_start_without_trusted_hosts(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(serve.uvicorn, "run", lambda *a, **k: pytest.fail("must not start"))
    assert serve.main({"FDA_SBOM_DATA_DIR": str(tmp_path / "d")}) == 2
    assert capsys.readouterr().err.strip() == "invalid web configuration"


@pytest.mark.parametrize("exc", [EOFError, KeyboardInterrupt])
def test_a_closed_or_interrupted_password_prompt_prints_the_constant_message(tmp_path, monkeypatch, capsys, exc):
    class Tty(io.StringIO):
        def isatty(self):
            return True

    def prompt(_):
        raise exc

    monkeypatch.setattr(admin.getpass, "getpass", prompt)
    code = admin.main(["create-user", EMAIL], stdin=Tty(), environ={"FDA_SBOM_DATA_DIR": str(tmp_path / "d")})
    assert code == 2
    assert capsys.readouterr().err.strip() == admin.MESSAGES["password"]


def test_the_env_table_in_the_deployment_doc_matches_the_variables_the_code_reads():
    import re
    from pathlib import Path
    root = Path(__file__).parents[2]
    doc = (root / "docs/web-deployment.md").read_text()
    documented = set(re.findall(r"^\| `(FDA_[A-Z_]+)`", doc, re.M))
    code = "".join((root / f"src/fda_sbom/web/{n}.py").read_text() for n in ("config", "serve"))
    read = set(re.findall(r'env\.get\("(FDA_[A-Z_]+)"', code))
    assert documented == read and len(read) == 12


def test_the_old_registration_variable_is_ignored_with_a_warning(tmp_path, caplog):
    from fda_sbom.web.config import WebConfig
    env = {"FDA_SBOM_DATA_DIR": str(tmp_path), "FDA_ALLOW_REGISTRATION": "1"}
    assert WebConfig.from_env(env).allow_registration is False
    assert "FDA_ALLOW_REGISTRATION is ignored" in caplog.text


@pytest.fixture
def restore_logging():
    import logging
    names = ["", "fda_sbom.web", "uvicorn", "uvicorn.error", "uvicorn.access"]
    saved = [(n, list(logging.getLogger(n).handlers), logging.getLogger(n).level,
              logging.getLogger(n).propagate, logging.getLogger(n).disabled) for n in names]
    yield
    for n, handlers, level, propagate, disabled in saved:
        lg = logging.getLogger(n)
        for h in list(lg.handlers):
            if h not in handlers:
                lg.removeHandler(h)
                h.close()
        lg.handlers[:] = handlers
        lg.setLevel(level)
        lg.propagate = propagate
        lg.disabled = disabled


def test_serve_log_config_emits_the_apps_access_line_and_auth_events(tmp_path, clock, capsys, restore_logging):
    import logging.config
    from fda_sbom.web.app import create_app
    from fda_sbom.web.config import WebConfig
    from web_helpers import page_csrf
    logging.config.dictConfig(serve.log_config())
    app = create_app(WebConfig(data_dir=tmp_path / "d"), now=clock)
    client = new_client(app)
    client.post("/login", data={"csrf": page_csrf(client, "/login"), "email": EMAIL, "password": "wrong password!"})
    err = capsys.readouterr().err
    assert "access method=GET path=/login status=200" in err
    assert "auth event=login_failed email_hash=" in err
    assert err.count("auth event=login_failed") == 1  # no duplicate propagation to a root handler
    assert "wrong password" not in err and EMAIL not in err


def test_serve_passes_that_log_config_to_uvicorn(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(serve.uvicorn, "run", lambda app, **kw: calls.append(kw))
    serve.main({"FDA_SBOM_DATA_DIR": str(tmp_path / "d"), "FDA_SBOM_TRUSTED_HOSTS": "example.org"})
    assert calls[0]["log_config"]["loggers"]["fda_sbom.web"]["level"] == "INFO"


# ------------------------------------------------------------------ retention

def _jobs(tmp_path):
    from datetime import datetime, timezone
    from fda_sbom.jobs import JobStore
    from fda_sbom.jobs.store import utc_now
    data = tmp_path / "d"
    old = JobStore(data, now=lambda: datetime(2020, 1, 1, tzinfo=timezone.utc))
    stale = old.create_job("alice", "SecretDevice", "1")
    busy = old.create_job("alice", "BusyDevice", "1")
    live = JobStore(data, now=utc_now)
    live.begin_run(busy, "alice")  # a run heard from just now: never purged
    fresh = live.create_job("alice", "Fresh", "1")
    return live, stale, busy, fresh, {"FDA_SBOM_DATA_DIR": str(data)}


def test_purge_deletes_old_jobs_and_prints_only_counts(tmp_path, capsys):
    store, stale, busy, fresh, env = _jobs(tmp_path)
    assert admin.main(["purge", "--older-than", "30"], environ=env) == 0
    out = capsys.readouterr()
    assert out.out.strip() == "purged 1 jobs; 0 failed; 1 skipped" and out.err == ""
    assert "SecretDevice" not in out.out and stale not in out.out
    assert {j.id for j in store.list_jobs("alice")} == {fresh, busy}
    assert not (store._root / stale).exists()


@pytest.mark.parametrize("days", ["0", "-1", "abc", "", "1.5", "36501", "٣"])
def test_purge_refuses_a_bad_number_of_days(tmp_path, capsys, days):
    store, stale, busy, fresh, env = _jobs(tmp_path)
    assert admin.main(["purge", "--older-than", days], environ=env) == 2
    assert capsys.readouterr().err.strip() == admin.MESSAGES["days"]
    assert (store._root / stale).exists()


@pytest.mark.parametrize("argv", [["purge"], ["purge", "30"], ["purge", "--older", "30"],
                                  ["purge", "--older-than", "30", "x"]])
def test_purge_usage(tmp_path, capsys, argv):
    assert admin.main(argv, environ={"FDA_SBOM_DATA_DIR": str(tmp_path / "d")}) == 2
    assert capsys.readouterr().err.strip() == admin.MESSAGES["usage"]


def test_purge_without_configuration_is_a_constant_message(capsys):
    assert admin.main(["purge", "--older-than", "30"], environ={}) == 2
    assert capsys.readouterr().err.strip() == admin.MESSAGES["config"]
