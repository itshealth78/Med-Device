from dataclasses import dataclass

from pydantic import BaseModel

from fda_sbom.inputs.sanitize import MAX_INPUT, safe_text, scrub
from fda_sbom.model import Component, Confidence, Provenance, Reason, UnknownInfo

SOURCE = "questionnaire"
LOCAL_PATCHES = "local_patches"


@dataclass(frozen=True)
class Question:
    id: str
    prompt: str
    field: str  # what the answer describes


QUESTIONS = [
    Question("os", "Which operating system does the device run (for example embedded Linux)? "
             "Enter its name, the exact version, who supplies it, and whether you patched it.",
             "operating system"),
    Question("rtos", "Which real-time operating system (RTOS) does the firmware use "
             "(for example FreeRTOS, Zephyr)? Enter its name, the exact version, the vendor, "
             "and whether you patched it.", "RTOS"),
    Question("bootloader", "Which bootloader starts the device (for example U-Boot, MCUboot)? "
             "Enter its name, the exact version, the vendor, and whether you patched it.",
             "bootloader"),
    Question("tls_crypto", "Which TLS or cryptography library do you use (for example OpenSSL, "
             "mbedTLS, wolfSSL)? Enter its name, the exact version, the vendor, and whether "
             "you patched it.", "TLS/crypto library"),
    Question("vendor_sdks", "Which chip or module vendor SDKs, drivers, or binary blobs are in "
             "the firmware? Enter the name, the exact version, the vendor, and whether you "
             "patched it. Answer once per SDK.", "vendor SDK"),
    Question("cloud_services", "Which cloud services or client libraries does the device talk to "
             "(for example AWS IoT, Azure IoT Hub)? Enter the name, the version of any client "
             "library, and the provider.", "cloud service"),
    Question(LOCAL_PATCHES, "Describe any third-party components you have modified locally and "
             "what you changed. Free text; this is a note, not a component.",
             "local patches"),
]
_IDS = [q.id for q in QUESTIONS]


class Answer(BaseModel):
    name: str | None = None
    version: str | None = None
    producer: str | None = None
    patched: bool = False
    skipped: bool = False


def _clean(value: str | None) -> tuple[str | None, bool]:
    # (safe text or None when blank, whether it was altered beyond whitespace collapse)
    if value is None or not value.strip():
        return None, False
    text, altered = scrub(value, MAX_INPUT)
    # scrub reduces an overlong value to just the ellipsis: that is no usable text
    return (None if text in ("", "…") else text), altered


def _has_content(answer: object) -> bool:
    return (isinstance(answer, Answer) and not answer.skipped
            and any(v and v.strip() for v in (answer.name, answer.version, answer.producer)))


def _answers(answers: object) -> dict:
    return answers if isinstance(answers, dict) else {}


def answers_to_components(answers: dict[str, Answer]) -> list[Component]:
    """One component per answered component question, in QUESTIONS order. Skipped,
    empty, malformed and unknown-id answers yield nothing here; unanswered() and
    unknown_question_ids() report them so nothing disappears silently."""
    answers = _answers(answers)
    out = []
    for qid in _IDS:
        answer = answers.get(qid)
        if qid == LOCAL_PATCHES or not _has_content(answer):
            continue
        out.append(_component(qid, answer))
    return out


def _component(qid: str, answer: Answer) -> Component:
    name, name_altered = _clean(answer.name)
    version, version_altered = _clean(answer.version)
    producer, producer_altered = _clean(answer.producer)
    unknown: dict[str, UnknownInfo] = {}
    if name is None:
        unknown["name"] = UnknownInfo(
            reason=Reason.unknown, justification="component name not given in the answer")
    if version is None:
        unknown["version"] = UnknownInfo(
            reason=Reason.unknown, justification="version not given in the answer")
    if producer is None:
        unknown["producer"] = UnknownInfo(
            reason=Reason.unknown, justification="vendor not given in the answer")
    for field, altered in (("name", name_altered), ("version", version_altered),
                           ("producer", producer_altered)):
        if altered:
            unknown[f"{field}_redacted"] = UnknownInfo(
                reason=Reason.unknown,
                justification="contained credential-shaped text or exceeded the length limit; "
                              "value altered")
    unknown["origin"] = UnknownInfo(
        reason=Reason.unknown, justification="origin not asked in questionnaire")
    if answer.patched:
        unknown["upstream_match"] = UnknownInfo(
            reason=Reason.unknown, justification="locally patched; upstream match unreliable")
    return Component(
        name=name or f"unnamed-questionnaire-{qid}",
        version=version or "unknown",
        producer=producer,
        provenance=[Provenance(source=SOURCE, detail=qid,
                               confidence=Confidence.customer_entered)],
        unknown_fields=unknown,
    )


def unanswered(answers: dict[str, Answer]) -> list[str]:
    """Question ids with no usable answer (missing, skipped, empty or malformed), in
    QUESTIONS order. Task 9 turns these into gaps."""
    answers = _answers(answers)
    out = []
    for qid in _IDS:
        answer = answers.get(qid)
        if qid == LOCAL_PATCHES:
            has = isinstance(answer, Answer) and not answer.skipped and bool(
                answer.name and answer.name.strip())
        else:
            has = _has_content(answer)
        if not has:
            out.append(qid)
    return out


def unknown_question_ids(answers: dict[str, Answer]) -> list[str]:
    """Keys in answers that are not a known question id (their answers are ignored)."""
    return [str(k) for k in _answers(answers) if k not in _IDS]


def local_patch_notes(answers: dict[str, Answer]) -> list[str]:
    """The sanitized free-text answer to the local_patches question, if any."""
    answer = _answers(answers).get(LOCAL_PATCHES)
    if not isinstance(answer, Answer) or answer.skipped or not answer.name:
        return []
    text = safe_text(answer.name, MAX_INPUT)
    return [text] if text else []


def local_patch_notes_altered(answers: dict[str, Answer]) -> bool:
    """True when the local_patches note was altered by sanitizing (credential-shaped
    text removed or length limit hit), so a caller can flag it."""
    answer = _answers(answers).get(LOCAL_PATCHES)
    if not isinstance(answer, Answer) or answer.skipped or not answer.name:
        return False
    return scrub(answer.name, MAX_INPUT)[1]
