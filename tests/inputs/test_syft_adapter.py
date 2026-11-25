import json
import tempfile
import subprocess
from pathlib import Path

import pytest

from fda_sbom.inputs.syft_adapter import MAX_OUTPUT_BYTES, ScannerUnavailable, scan_with_syft
from fda_sbom.model import Confidence

CANNED = json.dumps({
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "components": [
        {"type": "library", "name": "busybox", "version": "1.36.1",
         "purl": "pkg:generic/busybox@1.36.1"},
    ],
})


class FakeRunner:
    def __init__(self, output=CANNED, error=None):
        self.output = output
        self.error = error
        self.calls = []

    def run(self, args, timeout):
        self.calls.append((args, timeout))
        if self.error is not None:
            raise self.error
        return self.output


def test_binary_scan_marked_low_confidence(tmp_path):
    comps = scan_with_syft(tmp_path / "fw.bin", "binary", FakeRunner())
    prov = comps[0].provenance[0]
    assert prov.confidence == Confidence.scanned_low
    assert prov.source == "binary_scan"
    assert prov.detail == "fw.bin"


def test_source_scan_marked_parsed(tmp_path):
    comps = scan_with_syft(tmp_path / "repo", "source", FakeRunner())
    prov = comps[0].provenance[0]
    assert prov.confidence == Confidence.parsed
    assert prov.source == "source_scan"
    assert prov.detail == "repo"


def test_container_scan_marked_parsed(tmp_path):
    comps = scan_with_syft(tmp_path / "image.tar", "container", FakeRunner())
    prov = comps[0].provenance[0]
    assert prov.confidence == Confidence.parsed
    assert prov.source == "container_scan"


def test_scanner_missing_raises_unavailable(tmp_path):
    runner = FakeRunner(error=FileNotFoundError("syft"))
    with pytest.raises(ScannerUnavailable, match="not installed"):
        scan_with_syft(tmp_path / "fw.bin", "binary", runner)


def test_timeout_raises_unavailable(tmp_path):
    runner = FakeRunner(error=subprocess.TimeoutExpired("syft", 300))
    with pytest.raises(ScannerUnavailable, match="timed out"):
        scan_with_syft(tmp_path / "fw.bin", "binary", runner)


def test_nonzero_exit_raises_unavailable(tmp_path):
    runner = FakeRunner(error=subprocess.CalledProcessError(2, "syft"))
    with pytest.raises(ScannerUnavailable, match="exit"):
        scan_with_syft(tmp_path / "fw.bin", "binary", runner)


def test_empty_output_raises_unavailable(tmp_path):
    with pytest.raises(ScannerUnavailable, match="no output"):
        scan_with_syft(tmp_path / "fw.bin", "binary", FakeRunner(output="  \n"))


def test_malformed_output_raises_unavailable(tmp_path):
    with pytest.raises(ScannerUnavailable, match="unusable"):
        scan_with_syft(tmp_path / "fw.bin", "binary", FakeRunner(output="{not json"))


def test_oversized_output_raises_unavailable(tmp_path):
    runner = FakeRunner(output=" " * (MAX_OUTPUT_BYTES + 1))
    with pytest.raises(ScannerUnavailable, match="too large"):
        scan_with_syft(tmp_path / "fw.bin", "binary", runner)


def test_target_path_is_passed_as_single_argument(tmp_path):
    target = tmp_path / "my fw; rm -rf x.bin"
    runner = FakeRunner()
    scan_with_syft(target, "binary", runner)
    args, _ = runner.calls[0]
    assert args.count(str(target)) == 1
    assert args == ["syft", "-o", "cyclonedx-json", str(target)]


def test_dash_leading_target_cannot_be_an_option(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    runner = FakeRunner()
    scan_with_syft(Path("-o"), "binary", runner)
    args, _ = runner.calls[0]
    assert args[-1] == str(tmp_path / "-o")
    assert not args[-1].startswith("-")


def test_default_timeout_is_300_seconds(tmp_path):
    runner = FakeRunner()
    scan_with_syft(tmp_path / "fw.bin", "binary", runner)
    assert runner.calls[0][1] == 300


def test_the_scanner_gets_only_path_a_temp_home_and_the_update_check_off(monkeypatch, tmp_path):
    import shutil
    from fda_sbom.inputs.syft_adapter import SubprocessRunner
    monkeypatch.setenv("ANTHROPIC_API_KEY", "CANARY-key")
    monkeypatch.setenv("HTTPS_PROXY", "http://user:CANARY-pass@proxy")
    monkeypatch.setenv("DOCKER_CONFIG", "/home/x/.docker")
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    out = SubprocessRunner().run([shutil.which("env") or "/usr/bin/env"], 10)
    env = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
    assert set(env) == {"PATH", "HOME", "SYFT_CHECK_FOR_APP_UPDATE"} and "CANARY" not in out
    assert env["PATH"] == "/usr/bin:/bin" and env["SYFT_CHECK_FOR_APP_UPDATE"] == "false"
    assert env["HOME"].startswith(tempfile.gettempdir()) and not Path(env["HOME"]).exists()  # removed afterwards
