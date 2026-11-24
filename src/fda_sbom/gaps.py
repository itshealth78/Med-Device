from datetime import date
from typing import Literal

from pydantic import BaseModel

from fda_sbom.model import MAX_VULNS_PER_COMPONENT, Component, Confidence, Origin, Reason, SbomDocument, SupportLevel
from fda_sbom.normalize import Conflict

GapKind = Literal[
    "missing_version", "missing_identifier", "missing_support", "missing_producer",
    "version_conflict", "ai_unconfirmed", "lookup_failed", "low_confidence_scan",
    "unanswered_question", "legacy_no_mitigation",
    "build_mismatch",  # reserved, not produced in v1
    "unsupported_input",  # created when an upload can't be parsed
    "unknown_field",
    "missing_name", "missing_origin", "redacted_value", "identifier_dropped", "hash_dropped",
    "support_not_mapped", "vuln_lookup_unavailable", "vuln_ids_dropped", "patched_component",
    "vulns_truncated",
]

# Report order of kinds within one component.
KIND_ORDER: tuple[str, ...] = (
    "missing_version", "version_conflict", "missing_name", "missing_identifier",
    "identifier_dropped", "missing_producer", "missing_origin", "hash_dropped",
    "redacted_value", "missing_support", "support_not_mapped", "legacy_no_mitigation",
    "lookup_failed", "vuln_lookup_unavailable", "vuln_ids_dropped", "vulns_truncated", "patched_component",
    "ai_unconfirmed", "low_confidence_scan", "unanswered_question", "build_mismatch",
    "unsupported_input", "unknown_field",
)

# Every unknown_fields key the pipeline sets, and the gap kind it drives. The
# <field>_redacted keys all map to redacted_value. "mitigation" is customer
# supplied and suppresses legacy_no_mitigation.
KNOWN_UNKNOWN_FIELD_KINDS: dict[str, str] = {
    "name": "missing_name",
    "version": "missing_version",
    "producer": "missing_producer",
    "origin": "missing_origin",
    "identifiers": "identifier_dropped",
    "hashes": "hash_dropped",
    "upstream_match": "patched_component",
    "vuln_lookup": "vuln_lookup_unavailable",
    "support_lookup": "support_not_mapped",
    "vuln_ids_dropped": "vuln_ids_dropped",
    "vulns_truncated": "vulns_truncated",
    "mitigation": "legacy_no_mitigation",
}

# Keys whose gaps come from the component's own fields, not from the flag itself.
_FIELD_DRIVEN = {"version", "producer", "origin", "mitigation"}
# Flag-driven keys: the gap field they are reported under.
_FLAG_FIELDS = {
    "name": "name", "identifiers": "identifiers", "hashes": "hashes",
    "upstream_match": "upstream_match", "vuln_lookup": "vuln", "support_lookup": "support",
    "vuln_ids_dropped": "vulnerabilities", "vulns_truncated": "vulnerabilities",
}

_MESSAGES: dict[str, str] = {
    "missing_version": "Component version is unknown.",
    "version_conflict": "Sources disagree on the component version.",
    "missing_name": "Component name was not provided; a placeholder is used.",
    "missing_identifier": "Component has no unique identifier (purl or CPE).",
    "identifier_dropped": "A component identifier was dropped as unsafe or malformed.",
    "missing_producer": "Component supplier or manufacturer is unknown.",
    "missing_origin": "Component origin (commercial, open source, manufacturer) is unknown.",
    "hash_dropped": "A component hash was dropped as malformed.",
    "redacted_value": "A value was altered because it contained credential-shaped text "
                      "or exceeded the length limit.",
    "missing_support": "No support status or end-of-support date is known.",
    "support_not_mapped": "The component could not be mapped to a support-lifecycle "
                          "product; support status is unknown.",
    "legacy_no_mitigation": "Component is past end of support and no mitigation is documented.",
    "unknown_field": "An unrecognized unknown-value flag was set on this component.",
    "vuln_lookup_unavailable": "Component is NOT covered by the vulnerability assessment: "
                               "no matching lookup was performed for this component version.",
    "vulns_truncated": f"The component has more known vulnerabilities than the {MAX_VULNS_PER_COMPONENT} kept; "
                       "the vulnerability list is incomplete.",
    "vuln_ids_dropped": "Some vulnerability identifiers were dropped as malformed; "
                        "the vulnerability list may be incomplete.",
    "patched_component": "Component is locally patched; matches against upstream "
                         "vulnerability data may be unreliable.",
    "ai_unconfirmed": "Component came from AI extraction and is not confirmed.",
    "low_confidence_scan": "Component was found only by a low-confidence scan.",
    "unanswered_question": "Questionnaire question has no usable answer.",
    "build_mismatch": "Component does not match the built artifact.",
    "unsupported_input": "An uploaded input could not be parsed.",
}

_LOOKUP_FAILED_MESSAGES = {
    "vuln": "The vulnerability lookup failed: this component is NOT covered by the "
            "vulnerability assessment.",
    "support": "The support-status lookup failed: support status is unknown.",
}
_MESSAGES["lookup_failed"] = "A lookup failed; this result is missing, not clean."
_UNSUPPORTED_LEVELS = {SupportLevel.no_longer_maintained, SupportLevel.abandoned}

_CONFIRMING = {Confidence.verified, Confidence.parsed, Confidence.customer_entered}
CUSTOMER_CONFIRMATION = "customer_confirmation"  # provenance source the customer's confirmation leaves
CUSTOMER_EDIT = "customer_edit"  # provenance source an applied customer edit leaves (never confirms)


def _confidences(c: Component) -> set[Confidence]:
    """The confidence levels of a component's provenance, without the customer's own edits: an edit
    of some other field says nothing about whether an AI or scan finding is right, so only a
    customer_confirmation entry confirms it."""
    return {p.confidence for p in c.provenance if p.source != CUSTOMER_EDIT}


def is_confirmed(c: Component) -> bool:
    """The customer confirmed this component: the AI and scan entries stay in its provenance
    (the audit trail shows both) but no longer make it unconfirmed."""
    return any(p.source == CUSTOMER_CONFIRMATION for p in c.provenance)


class Gap(BaseModel, frozen=True):
    component_id: str | None
    field: str
    kind: GapKind
    reason: Reason = Reason.unknown
    justification: str = ""
    message: str

    @property
    def key(self) -> str:
        return f"{self.kind}:{self.component_id or '-'}:{self.field}"


class Completeness(BaseModel):
    total: int
    verified: int
    ai_unconfirmed: int
    with_gaps: int
    gap_count: int
    duplicate_ids: int = 0


def _gap(component_id: str | None, kind: GapKind, field: str,
         reason: Reason = Reason.unknown) -> Gap:
    message = _LOOKUP_FAILED_MESSAGES[field] if kind == "lookup_failed" else _MESSAGES[kind]
    return Gap(component_id=component_id, field=field, kind=kind, reason=reason,
               message=message)


def _component_gaps(c: Component, conflicted: set[str], today: date) -> list[Gap]:
    out: list[Gap] = []
    flags = c.unknown_fields

    def add(kind: GapKind, field: str, reason: Reason = Reason.unknown) -> None:
        out.append(_gap(c.id, kind, field, reason))

    if c.version == "unknown" and c.id not in conflicted:
        add("missing_version", "version")
    if not c.identifiers:
        add("missing_identifier", "identifiers")
    if c.producer is None:
        add("missing_producer", "producer")
    if c.origin == Origin.unknown:
        add("missing_origin", "origin")
    for key in sorted(flags):
        if key.endswith("_redacted"):
            add("redacted_value", key[: -len("_redacted")])
        elif key in _FIELD_DRIVEN:
            continue
        elif key in KNOWN_UNKNOWN_FIELD_KINDS:
            add(KNOWN_UNKNOWN_FIELD_KINDS[key], _FLAG_FIELDS[key])  # type: ignore[arg-type]
        else:
            add("unknown_field", key)

    support_failed = c.lookup_status.get("support") == "failed"
    if support_failed:
        add("lookup_failed", "support")
    if not support_failed and "support_lookup" not in flags:
        if c.support_level == SupportLevel.unknown:
            add("missing_support", "support_level")
        if c.end_of_support is None and c.support_level != SupportLevel.actively_maintained:
            add("missing_support", "end_of_support")
    past_eos = c.end_of_support is not None and c.end_of_support < today
    if past_eos or c.support_level in _UNSUPPORTED_LEVELS:
        mitigation = flags.get("mitigation")
        if mitigation is None or not mitigation.justification.strip():
            add("legacy_no_mitigation", "end_of_support")

    vuln_status = c.lookup_status.get("vuln", "not_run")
    if vuln_status == "failed":
        add("lookup_failed", "vuln")
    elif vuln_status != "ok" and "vuln_lookup" not in flags:
        add("vuln_lookup_unavailable", "vuln")

    confidences = _confidences(c)
    confirmed = is_confirmed(c)
    if Confidence.ai_unconfirmed in confidences and not confirmed:
        add("ai_unconfirmed", "confidence", Reason.ai_unconfirmed)
    elif Confidence.scanned_low in confidences and not confidences & _CONFIRMING and not confirmed:
        add("low_confidence_scan", "confidence")
    return out


def analyze(doc: SbomDocument, conflicts: list[Conflict], unanswered: list[str],
            today: date | None = None) -> list[Gap]:
    today = today or date.today()
    conflicted = {cf.component_id for cf in conflicts}
    gaps: list[Gap] = []
    for c in doc.components:
        gaps.extend(_component_gaps(c, conflicted, today))
    for cf in conflicts:
        gaps.append(_gap(cf.component_id, "version_conflict", "version"))
    for qid in unanswered:
        gaps.append(_gap(None, "unanswered_question", qid))

    order: dict[str, int] = {}
    for c in doc.components:
        order.setdefault(c.id, len(order))
    kind_rank = {k: i for i, k in enumerate(KIND_ORDER)}
    tail = len(order)

    def sort_key(g: Gap):
        return (order.get(g.component_id, tail) if g.component_id is not None else tail + 1,
                g.component_id or "", kind_rank[g.kind], g.field)

    unique: dict[str, Gap] = {}
    for g in sorted(gaps, key=sort_key):
        unique.setdefault(g.key, g)
    return list(unique.values())


def summarize(doc: SbomDocument, gaps: list[Gap]) -> Completeness:
    with_gap_ids = {g.component_id for g in gaps if g.component_id is not None}
    verified = ai = with_gaps = 0
    id_counts: dict[str, int] = {}
    for c in doc.components:
        id_counts[c.id] = id_counts.get(c.id, 0) + 1
    duplicates = sum(n for n in id_counts.values() if n > 1)
    for c in doc.components:
        confidences = _confidences(c)
        has_gap = c.id in with_gap_ids
        with_gaps += has_gap
        if Confidence.ai_unconfirmed in confidences and not is_confirmed(c):
            ai += 1
        elif not has_gap and confidences & _CONFIRMING:
            verified += 1
    return Completeness(total=len(doc.components), verified=verified, ai_unconfirmed=ai,
                        with_gaps=with_gaps, gap_count=len(gaps), duplicate_ids=duplicates)
