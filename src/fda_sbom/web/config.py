import logging
import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

MIB = 1024 * 1024
DEFAULT_HOSTS = ("localhost", "127.0.0.1", "testserver")  # test-friendly; production sets FDA_SBOM_TRUSTED_HOSTS

LLM_PROVIDERS = {"anthropic": "Anthropic", "gemini": "Google Gemini"}  # provider id -> name shown to customers
NO_HOSTS = "trusted hosts are required"
BAD_CONFIG = "invalid web configuration"


class ConfigError(Exception):
    """Constant text only: a configuration value may be a secret path or host."""


def _provider(value: str | None) -> str:
    value = value or "anthropic"
    if value not in LLM_PROVIDERS:
        raise ConfigError(BAD_CONFIG)
    return value


def _flag(value: str | None) -> bool:
    """"1" on, unset/empty/"0" off; anything else is a typo that must not silently mean "off"."""
    if value in (None, "", "0"):
        return False
    if value == "1":
        return True
    raise ConfigError(BAD_CONFIG)


@dataclass(frozen=True)
class WebConfig:
    data_dir: Path
    secure_cookies: bool = True  # False (plain HTTP, unprefixed cookies, no HSTS) is a dev/test opt-in
    session_idle_minutes: int = 60
    session_absolute_hours: int = 12
    max_upload_bytes: int = 100 * MIB
    max_request_bytes: int | None = None  # default: max_upload_bytes + 1 MiB (form fields, multipart framing)
    # In-flight upload bodies are held in memory: worst case concurrent_uploads x max_upload_bytes
    # (2 x 100 MiB = 200 MiB), plus one parser chunk each.
    concurrent_uploads: int = 2
    # Analyses run in a bounded in-process pool; a request beyond it gets 503 (no queue). Each run holds one
    # job's parsed input and result in memory, so size this to the host.
    concurrent_runs: int = 2
    # Full result loads (job page, downloads) each parse a result of up to 32 MiB into memory (about 50x
    # that at peak); a request beyond this gets 503. Size to the host's memory.
    concurrent_result_loads: int = 2
    # Document extraction sends the text of `document` uploads to a third-party LLM provider. Off unless the
    # operator opts in (an API key in the environment alone never enables it).
    llm_extraction: bool = False
    llm_provider: str = "anthropic"
    upload_wait_seconds: float = 10.0  # a request waits this long for a slot, then gets 503
    upload_timeout_seconds: float = 900.0  # a slot is never held longer than this (slow-body attack)
    allow_registration: bool = False  # open registration has no email verification: opt in only
    max_jobs_per_user: int = 100
    max_bytes_per_user: int = 5 * 1024 * MIB  # unpurged upload bytes across a user's jobs
    trusted_hosts: tuple[str, ...] = DEFAULT_HOSTS
    behind_proxy: bool = False  # False: X-Forwarded-* is ignored and the client is the socket peer
    trusted_proxy_count: int = 1  # proxies appending to X-Forwarded-For when behind_proxy
    # Rate limits (in-process: a multi-process deployment needs a shared limiter, a known v1 limit).
    login_pair_failures: int = 5  # per (client IP, email) per login_pair_window_s
    login_pair_window_s: int = 15 * 60
    login_ip_failures: int = 20  # per client IP per login_ip_window_s
    login_ip_window_s: int = 3600
    register_attempts: int = 5  # per client IP, and per email, per register_window_s
    register_window_s: int = 3600
    rate_limit_max_keys: int = 100_000

    def __post_init__(self):
        object.__setattr__(self, "data_dir", Path(self.data_dir))
        if self.max_request_bytes is None:
            object.__setattr__(self, "max_request_bytes", self.max_upload_bytes + MIB)

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> "WebConfig":
        """Production configuration. Trusted hosts have no default here: starting without
        FDA_SBOM_TRUSTED_HOSTS is refused by create_app."""
        env = os.environ if environ is None else environ
        data_dir = env.get("FDA_SBOM_DATA_DIR")
        if not data_dir:
            raise ConfigError(BAD_CONFIG)
        if "FDA_ALLOW_REGISTRATION" in env:  # the old name is not an alias: say so rather than ignore silently
            logging.getLogger("fda_sbom.web").warning(
                "FDA_ALLOW_REGISTRATION is ignored; use FDA_SBOM_ALLOW_REGISTRATION")
        try:
            hosts = tuple(h.strip() for h in env.get("FDA_SBOM_TRUSTED_HOSTS", "").split(",") if h.strip())
            return cls(
                data_dir=Path(data_dir),
                secure_cookies=env.get("FDA_SBOM_INSECURE_COOKIES") != "1",
                allow_registration=env.get("FDA_SBOM_ALLOW_REGISTRATION") == "1",
                trusted_hosts=hosts,
                behind_proxy=env.get("FDA_SBOM_BEHIND_PROXY") == "1",
                trusted_proxy_count=int(env.get("FDA_SBOM_TRUSTED_PROXY_COUNT", "1")),
                max_upload_bytes=int(env.get("FDA_SBOM_MAX_UPLOAD_BYTES", str(100 * MIB))),
                llm_extraction=_flag(env.get("FDA_SBOM_LLM_EXTRACTION")),
                llm_provider=_provider(env.get("LLM_PROVIDER")),
                concurrent_runs=int(env.get("FDA_SBOM_CONCURRENT_RUNS", "2")),
                concurrent_result_loads=int(env.get("FDA_SBOM_CONCURRENT_RESULT_LOADS", "2")),
            )
        except ValueError:
            raise ConfigError(BAD_CONFIG) from None

    def validate(self) -> None:
        if not self.trusted_hosts:
            raise ConfigError(NO_HOSTS)
        if any(h == "*" or not h.strip() for h in self.trusted_hosts):
            raise ConfigError(BAD_CONFIG)
        if self.llm_provider not in LLM_PROVIDERS:
            raise ConfigError(BAD_CONFIG)
        if self.behind_proxy and self.trusted_proxy_count < 1:
            raise ConfigError(BAD_CONFIG)
        if min(self.max_upload_bytes, self.max_request_bytes, self.concurrent_uploads, self.concurrent_runs,
               self.concurrent_result_loads,
               self.session_idle_minutes, self.session_absolute_hours, self.max_jobs_per_user,
               self.max_bytes_per_user) < 1:
            raise ConfigError(BAD_CONFIG)
