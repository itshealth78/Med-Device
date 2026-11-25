from jinja2 import Environment, PackageLoader, select_autoescape

from fda_sbom.gaps import KIND_ORDER, Completeness, Gap
from fda_sbom.inputs.sanitize import safe_identifier, safe_text
from fda_sbom.model import MAX_VULNS_PER_COMPONENT, Component, SbomDocument, SupportLevel

DRAFT_SENTENCE = "Draft prepared by software. The manufacturer reviews, owns, and submits this document."
ABSENCE = "Absence of vulnerability entries for them does not mean none exist."
PARTIAL_REASONS = {
    "vuln_lookup": "package identifier names a different version than the component",
    "vuln_ids_dropped": "some vulnerability identifiers were dropped as malformed",
    "vulns_truncated": f"more vulnerabilities were found than the {MAX_VULNS_PER_COMPONENT} kept per component",
}
PATCHED_NOTE = "(locally patched component: matching against upstream versions is unreliable)"
NAME_WITHHELD = "(name withheld: contained credentials or unusable text)"
UNNAMED = "(unnamed component)"
IDENTIFIER_WITHHELD = "(identifier withheld)"
LIST_LIMIT = 50
SOURCES = "OSV, CISA KEV"
SUPPORT_SOURCE = "endoflife.date"
OSV_NOTE = "OSV covers public package registries; private or internal packages are not covered."
CONFIG_MGMT = ("The manufacturer maintains this SBOM under its own configuration management process, updates it "
               "for each build and release and whenever new vulnerability information appears, and makes it "
               "available as required for labeling. This draft does not do any of this for you.")

# kind -> (what it means, what the customer should do). Every GapKind needs an entry.
KIND_HELP: dict[str, tuple[str, str]] = {
    "missing_version": ("The component version is not known.",
                        "Supply the exact version, or record why it cannot be known."),
    "version_conflict": ("Input sources name different versions for the same component.",
                         "Decide which version is in the built device and record it."),
    "missing_name": ("The component had no name, so a placeholder is shown.",
                     "Supply the real component name."),
    "missing_identifier": ("The component has no purl or CPE, so it cannot be matched reliably.",
                           "Supply a purl or CPE, or record why none exists."),
    "identifier_dropped": ("An identifier was removed because it was unsafe or malformed.",
                           "Check the source and supply a clean identifier."),
    "missing_producer": ("The supplier or manufacturer is not known.",
                         "Supply the producer, or record why it is unknown."),
    "missing_origin": ("It is not known whether the component is commercial, open source "
                       "or built by the manufacturer.",
                       "State the origin."),
    "hash_dropped": ("A hash was removed because it was malformed.",
                     "Supply a correct hash if you have one."),
    "redacted_value": ("A value was altered because it looked like a credential or was too long.",
                       "Review the source value and supply a safe replacement."),
    "missing_support": ("No support status or end-of-support date is known.",
                        "Supply the support level and end-of-support date."),
    "support_not_mapped": ("The component could not be matched to a product in the support "
                           "lifecycle source.",
                           "Supply the support status from the component supplier."),
    "legacy_no_mitigation": ("The component is past end of support and no mitigation is written down.",
                             "Record the mitigation or the reason for keeping it."),
    "lookup_failed": ("A lookup failed, so the result is missing. It is not a clean result.",
                      "Re-run the lookup later, or assess the component by other means."),
    "vuln_lookup_unavailable": ("No vulnerability lookup was performed for this component, so it "
                                "is not covered by the vulnerability assessment.",
                                "Assess the component by other means and record the result."),
    "vuln_ids_dropped": ("Some vulnerability identifiers were removed as malformed, so the list "
                         "may be incomplete.",
                         "Check the component against the vulnerability sources by hand."),
    "vulns_truncated": (f"The component has more known vulnerabilities than the {MAX_VULNS_PER_COMPONENT} listed, so the list "
                        "is incomplete.",
                        "Check the component against the vulnerability sources by hand."),
    "patched_component": ("The component is patched locally, so matches against upstream "
                          "vulnerability data may be unreliable.",
                          "Review the vulnerability list against your own patches."),
    "ai_unconfirmed": ("The component came from AI extraction and nobody has confirmed it.",
                       "Confirm that the component is in the device, or remove it."),
    "low_confidence_scan": ("The component was found only by a low-confidence scan.",
                            "Confirm that the component is in the device."),
    "unanswered_question": ("A questionnaire question has no usable answer.",
                            "Answer the question."),
    "build_mismatch": ("The component does not match the built artifact.",
                       "Reconcile the component list with the build."),
    "unsupported_input": ("An uploaded input could not be read.",
                          "Upload the input in a supported format."),
    "unknown_field": ("An unrecognized unknown-value flag is set on this component.",
                      "Review the component data."),
}

_env = Environment(loader=PackageLoader("fda_sbom", "templates"), autoescape=True,
                   trim_blocks=True, lstrip_blocks=True)


def _text(value: str, limit: int = 200) -> str:
    return safe_text(value, limit)


def _support_status(c: Component) -> str:
    status = c.lookup_status.get("support", "not_run")
    if status == "failed":
        return "lookup failed"
    if "support_lookup" in c.unknown_fields:
        return "not mapped"
    if status != "ok":
        return "not run"
    return "unknown" if c.support_level == SupportLevel.unknown else "known"


def _vuln_status(c: Component) -> str:
    status = c.lookup_status.get("vuln", "not_run")
    if status == "ok":
        # an unknown version cannot have been assessed, whatever an earlier run recorded
        return "not run (version unknown)" if c.version == "unknown" else "ok"
    if status == "failed":
        return "lookup failed"
    flag = c.unknown_fields.get("vuln_lookup")
    if flag is not None and flag.justification.strip():
        return f"not run ({_text(flag.justification, 300)})"
    return "not run (version unknown)" if c.version == "unknown" else "not run (lookup not performed)"


def _partial_reasons(c: Component) -> list[str]:
    if c.lookup_status.get("vuln") != "ok":
        return []
    return [PARTIAL_REASONS[k] for k in ("vuln_lookup", "vuln_ids_dropped", "vulns_truncated") if k in c.unknown_fields]


def _display(value: str, limit: int = 200) -> str:
    """A component name for display: always the scrubbed text (never the original),
    hard-cut so a long unbroken name stays identifiable."""
    text = safe_text(value, len(value) + 10).strip()
    if not text or text == "\u2026":
        usable = any(ch.isprintable() and not ch.isspace() for ch in value)
        return NAME_WITHHELD if usable else UNNAMED
    return text if len(text) <= limit else text[: limit - 1] + "\u2026"


def _identifier(value: str) -> str:
    clean = safe_identifier(value)
    if not clean:
        return IDENTIFIER_WITHHELD
    return clean if len(clean) <= 200 else clean[:199] + "\u2026"


def _plural(n: int, noun: str = "component") -> str:
    return f"{n} {noun} was" if n == 1 else f"{n} {noun}s were"


def render_report(doc: SbomDocument, gaps: list[Gap], completeness: Completeness) -> str:
    comps = doc.components
    first_index: dict[str, int] = {}
    for i, c in enumerate(comps):
        first_index.setdefault(c.id, i)

    rows = []
    for i, c in enumerate(comps):
        status = _vuln_status(c)
        mitigation = c.unknown_fields.get("mitigation")
        rows.append({
            "i": i,
            "name": _display(c.name),
            "version": _text(c.version),
            "producer": _text(c.producer) if c.producer else "unknown",
            "origin": c.origin.value,
            "identifiers": [_identifier(x) for x in c.identifiers],
            "sources": sorted({p.source for p in c.provenance}),
            "confidence": sorted({p.confidence.value for p in c.provenance}),
            "gap_count": 0,
            "vuln_status": status,
            "partial": _partial_reasons(c),
            "patched": "upstream_match" in c.unknown_fields,
            "support_from_input": c.lookup_status.get("support") == "failed"
            and c.support_level != SupportLevel.unknown,
            "vulns": [{"id": _text(v.id), "aliases": [_text(a) for a in v.aliases], "source": _text(v.source), "kev": v.in_kev,
                       "date": v.looked_up_on.isoformat(),
                       "rationale": _text(v.customer_rationale, 1000)}
                      for v in c.vulnerabilities],
            "support_level": c.support_level.value.replace("_", " "),
            "eos": c.end_of_support.isoformat() if c.end_of_support else "",
            "support_status": _support_status(c),
            "mitigation": _text(mitigation.justification, 1000)
            if mitigation and mitigation.justification.strip() else "",
        })

    by_kind: dict[str, list[dict]] = {}
    for g in gaps:
        idx = first_index.get(g.component_id) if g.component_id is not None else None
        if idx is not None:
            rows[idx]["gap_count"] += 1
        by_kind.setdefault(g.kind, []).append({
            "key": g.key,
            "anchor": f"c{idx}" if idx is not None else "",
            "name": _display(comps[idx].name) if idx is not None else "",
            "orphan": _text(g.component_id) if g.component_id is not None and idx is None else "",
            "doc_level": g.component_id is None,
            "version": _text(comps[idx].version) if idx is not None else "",
            "field": _text(g.field),
            "reason": g.reason.value,
            "message": g.message,
            "justification": _text(g.justification, 1000),
        })
    groups = [{"kind": k, "meaning": KIND_HELP[k][0], "action": KIND_HELP[k][1],
               "entries": by_kind[k]}
              for k in [*KIND_ORDER, *sorted(set(by_kind) - set(KIND_ORDER))] if k in by_kind]

    not_covered = [r for r in rows if r["vuln_status"] != "ok"]
    partly = [r for r in rows if r["vuln_status"] == "ok" and r["partial"]]
    if not_covered and partly:
        warning = (f"{_plural(len(not_covered))} NOT assessed for known vulnerabilities and "
                   f"{_plural(len(partly))} only partly assessed. {ABSENCE}")
    elif not_covered:
        warning = f"{_plural(len(not_covered))} NOT assessed for known vulnerabilities. {ABSENCE}"
    elif partly:
        warning = f"{_plural(len(partly))} only partly assessed for known vulnerabilities. {ABSENCE}"
    else:
        warning = ""
    ok_idx = [i for i, r in enumerate(rows) if r["vuln_status"] == "ok"]
    any_ok = bool(ok_idx)
    vuln_dates = [v.looked_up_on for i in ok_idx for v in comps[i].vulnerabilities]
    any_support_ok = any(c.lookup_status.get("support") == "ok" for c in comps)
    created = doc.created.date().isoformat()
    sources = []
    if any_ok:
        sources.append(SOURCES)
    if any_support_ok:
        sources.append(SUPPORT_SOURCE)

    return _env.get_template("report.html.j2").render(
        device=_text(doc.device_name), build=_text(doc.build_version, 1024), created=created,
        draft=DRAFT_SENTENCE, osv_note=OSV_NOTE, config_mgmt=CONFIG_MGMT, done=completeness, rows=rows, groups=groups,
        not_covered=not_covered, partly=partly, list_limit=LIST_LIMIT, warning=warning, any_ok=any_ok,
        sources=sources, vuln_sources=SOURCES, patched_note=PATCHED_NOTE,
        earliest=min(vuln_dates).isoformat() if vuln_dates else "",
        latest=max(vuln_dates).isoformat() if vuln_dates else "",
    )
