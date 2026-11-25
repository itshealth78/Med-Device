import os
import subprocess
import tempfile
from pathlib import Path
from typing import Literal, Protocol

from fda_sbom.inputs.cyclonedx_in import parse_sbom
from fda_sbom.inputs.errors import ScannerUnavailable, UnsupportedFormat
from fda_sbom.model import Component, Confidence

MAX_OUTPUT_BYTES = 50 * 1024 * 1024
DEFAULT_TIMEOUT = 300

# kind -> (provenance source, confidence). Binary scans of stripped firmware
# are hints, not answers, so they enter as low confidence.
_KINDS = {
    "binary": ("binary_scan", Confidence.scanned_low),
    "source": ("source_scan", Confidence.parsed),
    "container": ("container_scan", Confidence.parsed),
}


class CommandRunner(Protocol):
    def run(self, args: list[str], timeout: int) -> str:
        """Run args and return stdout. Raises FileNotFoundError if the program
        is missing, subprocess.TimeoutExpired on timeout, and
        subprocess.CalledProcessError on a non-zero exit."""
        ...


class SubprocessRunner:
    """Runs the command without a shell. Output goes to a temp file so a
    runaway scanner cannot exhaust memory; it is read back only if within the cap."""

    def run(self, args: list[str], timeout: int) -> str:
        with tempfile.TemporaryDirectory() as home, tempfile.TemporaryFile() as out:
            # Nothing else is inherited: API keys, proxy and registry credentials stay out of the scanner, and
            # its update check (an outbound call nobody allow-listed) is off.
            env = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"), "HOME": home,
                   "SYFT_CHECK_FOR_APP_UPDATE": "false"}
            subprocess.run(args, shell=False, check=True, timeout=timeout, env=env,
                           stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.DEVNULL)
            if out.tell() > MAX_OUTPUT_BYTES:
                raise ScannerUnavailable("scanner output too large")
            out.seek(0)
            return out.read().decode("utf-8", errors="replace")


def scan_with_syft(target: Path, kind: Literal["container", "binary", "source"],
                   runner: CommandRunner | None = None,
                   timeout: int = DEFAULT_TIMEOUT, *, detail: str | None = None,
                   limit: int | None = None, unique: str = "") -> list[Component]:
    """Scan target with Syft and return its components. The target is never
    executed. Any failure raises ScannerUnavailable, never an empty result. More than `limit` components raise
    ComponentLimitExceeded before they are built."""
    source, confidence = _KINDS[kind]
    runner = runner or SubprocessRunner()
    # an absolute path cannot be mistaken for an option, and is one argv element
    resolved = Path(target).resolve()
    args = ["syft", "-o", "cyclonedx-json", str(resolved)]
    try:
        output = runner.run(args, timeout)
    except FileNotFoundError as e:
        raise ScannerUnavailable("syft is not installed or not on PATH") from e
    except subprocess.TimeoutExpired as e:
        raise ScannerUnavailable(f"syft timed out after {timeout}s") from e
    except subprocess.CalledProcessError as e:
        raise ScannerUnavailable(f"syft failed (exit {e.returncode})") from e
    except OSError as e:
        raise ScannerUnavailable(f"syft could not be run ({type(e).__name__})") from e
    if len(output) > MAX_OUTPUT_BYTES:
        raise ScannerUnavailable("syft output too large")
    if not output.strip():
        raise ScannerUnavailable("syft produced no output")
    detail = resolved.name if detail is None else detail  # provenance source: callers pass a scrubbed name
    with tempfile.TemporaryDirectory() as tmp:
        sbom = Path(tmp) / "syft.cdx.json"
        sbom.write_text(output, encoding="utf-8")
        try:
            components = parse_sbom(sbom, limit=limit, unique=unique)  # ComponentLimitExceeded passes through
        except UnsupportedFormat as e:
            raise ScannerUnavailable("syft output was unusable (not CycloneDX JSON)") from e
    for comp in components:
        comp.provenance = [p.model_copy(update={"source": source, "detail": detail,
                                                "confidence": confidence})
                           for p in comp.provenance]
    return components
