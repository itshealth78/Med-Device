from pathlib import Path

from fda_sbom.jobs.store import InputKind

DOC = Path(__file__).resolve().parent.parent / "docs" / "local-scanner.md"


def test_local_scanner_doc_has_command_and_privacy_statement():
    text = DOC.read_text(encoding="utf-8")
    assert "syft" in text
    assert "-o cyclonedx-json" in text
    assert ("No source code is uploaded: only the SBOM file you choose to upload "
            "leaves your machine.") in text


def test_local_scanner_doc_names_upload_kind_and_questionnaire():
    text = DOC.read_text(encoding="utf-8")
    assert InputKind.existing_sbom.value in text
    assert "questionnaire" in text.lower()
