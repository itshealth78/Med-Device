"""Product-facing text never claims readiness, approval or clearance: the tool drafts, the customer owns the
submission. The one allowed use of those words is the disclaimer that denies them."""
import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).parents[1]
SRC = ROOT / "src" / "fda_sbom"
ALLOWED = ("not a guarantee of clearance", "does not guarantee clearance", "no guarantee of clearance")
FORBIDDEN = re.compile(r"FDA[- ]ready|FDA[- ]approved|\bcleared\b|\bguarantee[sd]?\b|guaranteeing", re.IGNORECASE)


def product_files() -> list[Path]:
    files = [*SRC.glob("templates/*.j2"), *SRC.glob("web/templates/*.j2"), SRC / "report.py", SRC / "web" / "static" / "app.css",
             *SRC.glob("export/*.py"), *(ROOT / "docs").glob("*.md"), ROOT / "README.md"]
    return [f for f in files if f.exists()]  # docs/superpowers (internal plan and spec) is a subdirectory: not scanned


def test_the_scan_covers_the_product_facing_files():
    names = {f.name for f in product_files()}
    assert {"report.html.j2", "job_analysis.html.j2", "report.py", "cyclonedx_out.py", "web-deployment.md",
            "README.md"} <= names


def test_no_product_text_claims_readiness_approval_or_clearance():
    offenders = []
    for path in product_files():
        text = path.read_text(encoding="utf-8").lower()
        for phrase in ALLOWED:
            text = text.replace(phrase, "")
        offenders += [f"{path.name}: {m.group(0)}" for m in FORBIDDEN.finditer(text)]
    assert offenders == []


def test_the_scan_catches_a_claim_and_passes_the_disclaimer():
    assert FORBIDDEN.search("An FDA-ready package") and FORBIDDEN.search("we guarantee it")
    assert FORBIDDEN.search("510(k) cleared")
    text = "a drafting aid, not a guarantee of clearance".lower()
    for phrase in ALLOWED:
        text = text.replace(phrase, "")
    assert FORBIDDEN.search(text) is None


def test_the_package_description_makes_no_readiness_claim():
    description = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["description"]
    assert description == ("Drafting aid for software bill of materials packages in FDA premarket "
                           "cybersecurity submissions")
    assert FORBIDDEN.search(description) is None


def test_direct_dependencies_are_declared_with_lower_bounds_only():
    deps = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["dependencies"]
    names = {re.split(r"[\[<>=]", d)[0] for d in deps}
    assert "license-expression" in names  # export/_common.py imports license_expression
    assert all(">=" in d and "<" not in d.replace("<=", "") and "==" not in d for d in deps), deps


def test_readme_has_the_quickstart_pieces():
    text = (ROOT / "README.md").read_text()
    for needle in ("pip install -e .", "python -m fda_sbom.web.admin create-user", "python -m fda_sbom.web",
                   "FDA_SBOM_DATA_DIR", "FDA_SBOM_TRUSTED_HOSTS", "FDA_SBOM_INSECURE_COOKIES=1",
                   "FDA_SBOM_LLM_EXTRACTION=1", "docs/local-scanner.md", "docs/web-deployment.md", "pytest",
                   "drafting aid"):
        assert needle in text, needle
