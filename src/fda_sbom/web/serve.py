"""Production entrypoint: `python -m fda_sbom.web` (see docs/web-deployment.md)."""
import copy
import os
import sys

import uvicorn
from uvicorn.config import LOGGING_CONFIG

from .app import create_app
from .config import ConfigError, WebConfig


def log_config() -> dict:
    """uvicorn's default logging plus an INFO stderr handler for the app's own logger: without it the
    access line and the login/logout events (logged at INFO under `fda_sbom.web`) are dropped."""
    config = copy.deepcopy(LOGGING_CONFIG)
    config["formatters"]["app"] = {"format": "%(asctime)s %(levelname)s %(name)s %(message)s"}
    config["handlers"]["app"] = {"class": "logging.StreamHandler", "formatter": "app", "stream": "ext://sys.stderr"}
    config["loggers"]["fda_sbom.web"] = {"handlers": ["app"], "level": "INFO", "propagate": False}
    return config


def main(environ=None) -> int:
    env = os.environ if environ is None else environ
    try:
        config = WebConfig.from_env(env)
        app = create_app(config)
        port = int(env.get("FDA_SBOM_PORT", "8000"))
    except (ConfigError, ValueError):
        print("invalid web configuration", file=sys.stderr)
        return 2
    # one process: the rate limiter is in-process. No Server header and no uvicorn access log
    # (the app writes its own constant access line); X-Forwarded-* is handled by the app.
    uvicorn.run(app, host=env.get("FDA_SBOM_HOST", "127.0.0.1"), port=port, server_header=False,
                access_log=False, workers=1, proxy_headers=False, limit_concurrency=64,
                timeout_keep_alive=5, log_config=log_config())
    return 0
