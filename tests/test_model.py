import pytest
from pydantic import ValidationError

from fda_sbom.model import Component


def test_component_defaults_version_unknown():
    assert Component(name="x").version == "unknown"


def test_component_requires_name():
    with pytest.raises(ValidationError):
        Component(name="")


def test_lookup_status_defaults_not_run():
    c = Component(name="x")
    assert c.lookup_status == {"vuln": "not_run", "support": "not_run"}
