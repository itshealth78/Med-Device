import pytest

from fda_sbom.web.app import create_app
from fda_sbom.web.config import WebConfig
from web_helpers import Clock, new_client


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def config(tmp_path):
    return WebConfig(data_dir=tmp_path / "data", allow_registration=True)


@pytest.fixture
def app(config, clock):
    return create_app(config, now=clock)


@pytest.fixture
def client(app):
    return new_client(app)
