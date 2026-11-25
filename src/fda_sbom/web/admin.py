"""Administration: `python -m fda_sbom.web.admin create-user|disable-user|reset-password <email>` and
`python -m fda_sbom.web.admin purge --older-than DAYS` (retention: deletes jobs at least that old, finalized or not).

The password is read from a hidden prompt (or stdin when it is not a terminal), never from argv,
and is never echoed. Output is constant: a created user's id, or one fixed message."""
import getpass
import sys
from collections.abc import Callable, Sequence

from ..jobs import JobError, JobStore
from ..jobs.store import MAX_AGE_DAYS, utc_now
from .config import ConfigError, WebConfig
from .users import UserStore, normalize_email, password_problem

MESSAGES = {
    "usage": "usage: python -m fda_sbom.web.admin create-user|disable-user|reset-password <email> "
             "| purge --older-than DAYS",
    "days": f"invalid number of days (1 to {MAX_AGE_DAYS})",
    "storage": "purge failed",
    "email": "invalid email address",
    "password": "invalid password (12 to 128 characters, not a common password)",
    "exists": "an account with this address already exists",
    "missing": "no such account",
    "config": "invalid web configuration",
    "ok": "ok",
}


def _password(stdin) -> str:
    if stdin.isatty():
        return getpass.getpass("Password: ")
    return stdin.readline().rstrip("\r\n")


def run(users: UserStore, command: str, email: str, read_password: Callable[[], str]) -> tuple[int, str]:
    """(exit code, the single line to print)."""
    normalized = normalize_email(email)
    if normalized is None:
        return 2, MESSAGES["email"]
    if command == "disable-user":
        user_id = users.id_for(email)
        if user_id is None:
            return 1, MESSAGES["missing"]
        users.set_disabled(user_id, True)
        return 0, MESSAGES["ok"]
    if command not in ("create-user", "reset-password"):
        return 2, MESSAGES["usage"]
    password = read_password()
    if password_problem(password, normalized):
        return 2, MESSAGES["password"]
    if command == "create-user":
        user_id = users.create_user(email, password)
        return (0, user_id) if user_id else (1, MESSAGES["exists"])
    user_id = users.id_for(email)
    if user_id is None:
        return 1, MESSAGES["missing"]
    users.set_password(user_id, password)  # also drops every session of the user
    return 0, MESSAGES["ok"]


def purge(store: JobStore, days: str) -> tuple[int, str]:
    """(exit code, one line of counts). Names, ids and paths are never printed. A job that cannot be removed
    is counted and retried by the next purge; one with a live run is skipped."""
    if not days.isascii() or not days.isdigit() or not 1 <= int(days) <= MAX_AGE_DAYS:
        return 2, MESSAGES["days"]
    try:
        result = store.purge_expired(int(days))
    except JobError:
        return 1, MESSAGES["storage"]
    code = 1 if result.failed else 0
    return code, f"purged {len(result.deleted)} jobs; {len(result.failed)} failed; {len(result.skipped)} skipped"


def _purge_main(args: list[str], environ) -> int:
    if len(args) != 3 or args[1] != "--older-than":
        print(MESSAGES["usage"], file=sys.stderr)
        return 2
    try:
        config = WebConfig.from_env(environ)
        store = JobStore(config.data_dir, now=utc_now, max_upload_bytes=config.max_upload_bytes)
    except (ConfigError, JobError):
        print(MESSAGES["config"], file=sys.stderr)
        return 2
    code, line = purge(store, args[2])
    print(line, file=sys.stdout if code == 0 else sys.stderr)
    return code


def main(argv: Sequence[str] | None = None, stdin=None, environ=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args[:1] == ["purge"]:
        return _purge_main(args, environ)
    if len(args) != 2:
        print(MESSAGES["usage"], file=sys.stderr)
        return 2
    try:
        config = WebConfig.from_env(environ)
        users = UserStore(config.data_dir, now=utc_now)
    except (ConfigError, RuntimeError):
        print(MESSAGES["config"], file=sys.stderr)
        return 2
    stdin = stdin or sys.stdin
    try:
        code, line = run(users, args[0], args[1], lambda: _password(stdin))
    except (EOFError, KeyboardInterrupt):  # prompt closed or interrupted: no traceback
        code, line = 2, MESSAGES["password"]
    print(line, file=sys.stdout if code == 0 else sys.stderr)
    return code


if __name__ == "__main__":
    sys.exit(main())
