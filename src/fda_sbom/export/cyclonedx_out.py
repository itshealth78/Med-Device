import json

from fda_sbom.export._common import (
    TOOL_NAME,
    cdx_license_ids,
    classify_license,
    clean_build_version,
    content_uuid,
    doc_gap_value,
    entry_points,
    map_hash,
    slug,
    split_identifiers,
    utc_iso,
    vuln_coverage,
)
from fda_sbom.gaps import Gap, summarize
from fda_sbom.inputs.sanitize import scrub
from fda_sbom.model import MAX_VULNS_PER_COMPONENT, Component, SbomDocument

SPEC_VERSION = "1.6"
MAX_VERSION = 1024
ROOT_REF = "device-root"
REDACTED_NOTE = ("contained credential-shaped text or exceeded the length limit; "
                 "value altered")
VULN_NOTE = ("Components listed as not covered were NOT assessed for known vulnerabilities; "
             "absence of vulnerability entries for them does not mean none exist.")
VULN_PARTLY_NOTE = ("Components listed as partly covered were only partly assessed (the package "
                    "identifier named a different version than the component, some "
                    "vulnerability identifiers were dropped as malformed, or more vulnerabilities "
                    f"were found than the {MAX_VULNS_PER_COMPONENT} kept per component).")
DRAFT_NOTICE = "drafting aid: the manufacturer reviews, owns, and submits this document"

# Provenance source -> CycloneDX lifecycle phase (SBOM Generation Context).
_PHASES = {
    "manifest": "pre-build", "source_scan": "pre-build",
    "container_scan": "post-build", "binary_scan": "post-build",
    "existing_sbom": "discovery", "questionnaire": "discovery", "ai_extraction": "discovery",
}
_PHASE_ORDER = ["pre-build", "post-build", "discovery"]


def dumps(d: dict) -> str:
    return json.dumps(d, indent=2, ensure_ascii=False, sort_keys=False)


def _prop(name: str, value: object) -> dict:
    return {"name": name, "value": value if isinstance(value, str) else str(value)}


def _unique(items: list[dict]) -> list[dict]:
    # only exact duplicates are collapsed (the 1.6 schema does not require this for
    # properties, but it keeps lists such as vulnerabilities uniqueItems-safe)
    seen: set[str] = set()
    out = []
    for item in items:
        key = json.dumps(item, sort_keys=True)
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def _assign_refs(components: list[Component]) -> list[str]:
    """One unique, valid bom-ref per component: the id when it is usable and not yet
    taken, else c-<index>-<slug of name>."""
    refs: list[str] = []
    taken: set[str] = {ROOT_REF}
    for index, c in enumerate(components):
        ref = c.id if c.id and not c.id.startswith("urn:cdx:") and c.id not in taken else None
        if ref is None:
            ref = f"c-{index}-{slug(c.name)}"
            while ref in taken:
                ref += "-x"
        taken.add(ref)
        refs.append(ref)
    return refs


def _licenses(c: Component) -> list[dict]:
    classified = [(text, classify_license(text)) for text in c.licenses]
    if (len(classified) == 1 and classified[0][1]
            and classified[0][1][0] == "expression"):
        return [{"expression": classified[0][1][1]}]  # an expression cannot sit beside licenses
    out = []
    for text, kind in classified:
        if kind and kind[0] == "id" and kind[1] in cdx_license_ids():
            out.append({"license": {"id": kind[1]}})
        else:
            out.append({"license": {"name": text}})
    return out


def _gap_props(g: Gap, component_id: str | None = None) -> list[dict]:
    """`fda:gap` for every gap. A gap the customer resolved is STILL listed (a resolution never removes one);
    it additionally gets `fda:gap.resolved` (the same gap value) and `fda:gap.justification` ("<gap value>: text")."""
    value = doc_gap_value(g.kind, g.field, component_id)
    out = [_prop("fda:gap", value)]
    if g.justification.strip():
        out += [_prop("fda:gap.resolved", value), _prop("fda:gap.justification", f"{value}: {g.justification}")]
    return out


def _metadata(doc: SbomDocument, gaps: list[Gap], tool_version: str,
              orphan_gaps: list[Gap], refs: list[str]) -> dict:
    sources = sorted({p.source for c in doc.components for p in c.provenance})
    phases = {_PHASES[s] for s in sources if s in _PHASES}
    done = summarize(doc, gaps)
    device, device_altered = scrub(doc.device_name)
    author, author_altered = scrub(doc.author)
    build, build_altered = clean_build_version(doc)
    coverage = [vuln_coverage(c) for c in doc.components]
    not_covered = [r for r, k in zip(refs, coverage) if k == "not covered"]
    partly = [r for r, k in zip(refs, coverage) if k == "partly covered"]
    properties = [
        _prop("fda:generation_context", ",".join(sources)),
        _prop("fda:author_signature", "not signed"),
        _prop("fda:device", device),
        _prop("fda:build_version", build),
        _prop("fda:completeness.total", done.total),
        _prop("fda:completeness.verified", done.verified),
        _prop("fda:completeness.ai_unconfirmed", done.ai_unconfirmed),
        _prop("fda:completeness.with_gaps", done.with_gaps),
        _prop("fda:completeness.gap_count", done.gap_count),
        _prop("fda:completeness.duplicate_ids", done.duplicate_ids),
        _prop("fda:vuln_assessment.complete", "false" if not_covered or partly else "true"),
        _prop("fda:vuln_assessment.not_covered", len(not_covered)),
    ]
    properties.extend(_prop("fda:vuln_assessment.not_covered_ref", r) for r in not_covered)
    if partly:
        properties.append(_prop("fda:vuln_assessment.partly_covered", len(partly)))
        properties.extend(_prop("fda:vuln_assessment.partly_covered_ref", r) for r in partly)
    if not_covered or partly:
        note = [VULN_NOTE] if not_covered else []
        if partly:
            note.append(VULN_PARTLY_NOTE)
        properties.append(_prop("fda:vuln_assessment.note", " ".join(note)))
    properties.append(_prop("fda:draft", DRAFT_NOTICE))
    if device_altered:
        properties.append(_prop("fda:unknown.device_name_redacted", REDACTED_NOTE))
    if build_altered:
        properties.append(_prop("fda:unknown.build_version_redacted", REDACTED_NOTE))
    if author_altered:
        properties.append(_prop("fda:unknown.author_redacted", REDACTED_NOTE))
    if not author:
        properties.append(_prop("fda:unknown.author", "unknown: no SBOM author provided"))
    if doc.generation_context:
        properties.append(_prop("fda:generation_context.declared", doc.generation_context))
    for g in gaps:
        if g.component_id is None:
            properties.extend(_gap_props(g))
    for g in orphan_gaps:
        properties.extend(_gap_props(g, g.component_id))
    meta: dict = {
        "timestamp": utc_iso(doc.created),
        "tools": {"components": [{"type": "application", "name": TOOL_NAME,
                                  "version": tool_version}]},
    }
    if author:
        meta["authors"] = [{"name": author}]
    if phases:
        meta["lifecycles"] = [{"phase": p} for p in _PHASE_ORDER if p in phases]
    meta["component"] = {"type": "device", "bom-ref": ROOT_REF, "name": device or "device",
                         "version": build[:MAX_VERSION]}
    meta["properties"] = _unique(properties)
    return meta


def _component(c: Component, ref: str, id_to_ref: dict[str, str],
               gaps: list[Gap]) -> dict:
    coverage = vuln_coverage(c)
    out: dict = {"type": "library", "bom-ref": ref, "name": c.name}
    props: list[dict] = []
    has_producer = c.producer is not None and bool(c.producer.strip())
    if has_producer:
        out["supplier"] = {"name": c.producer}
    out["version"] = c.version[:MAX_VERSION]
    if len(c.version) > MAX_VERSION:  # the schema caps version at 1024 characters
        props.append(_prop("fda:version.full", c.version))
    purl, cpe, extra = split_identifiers(c)
    if purl:
        out["purl"] = purl
    if cpe:
        out["cpe"] = cpe
    props.extend(_prop("fda:identifier", e) for e in extra)

    hashes = []
    for h in c.hashes:
        mapped = map_hash(h)
        if mapped:
            hashes.append({"alg": mapped[0], "content": mapped[2]})
        else:
            props.append(_prop("fda:unknown.hashes",
                               f"not exportable: {h.algorithm}={h.value}"))
    if hashes:
        out["hashes"] = hashes
    licenses = _licenses(c)
    if licenses:
        out["licenses"] = licenses
    for field, present in (("hashes", c.hashes), ("licenses", c.licenses)):
        if not present and field not in c.unknown_fields:
            props.append(_prop(f"fda:unknown.{field}", "unknown: not provided by any input"))

    if not has_producer:
        props.append(_prop("fda:producer", "unknown"))
        if "producer" not in c.unknown_fields:
            props.append(_prop("fda:unknown.producer", "unknown: producer not provided"))
    props.append(_prop("fda:origin", c.origin.value))
    props.append(_prop("fda:support_level", c.support_level.value))
    if c.end_of_support is not None:
        props.append(_prop("fda:end_of_support", c.end_of_support.isoformat()))
    confidences = list(dict.fromkeys(p.confidence.value for p in c.provenance))
    props.extend(_prop("fda:confidence", v) for v in confidences)
    props.extend(_prop("fda:provenance", f"{p.source}|{p.detail}|{p.confidence.value}")
                 for p in c.provenance)
    for key in sorted(c.lookup_status):
        props.append(_prop(f"fda:lookup_status.{key}", c.lookup_status[key]))
    props.extend(_prop("fda:device_function", f) for f in c.device_functions)
    for key, info in c.unknown_fields.items():
        if key == "mitigation" and info.justification.strip():  # the customer's own text is not an unknown
            props.append(_prop("fda:mitigation", info.justification))
            continue
        props.append(_prop(f"fda:unknown.{key}", f"{info.reason.value}: {info.justification}"))
    props.extend(_prop("fda:unknown.depends_on", d) for d in c.depends_on
                 if d not in id_to_ref)
    for g in gaps:
        props.extend(_gap_props(g))
    if coverage != "covered":  # no marker for covered: nothing reads "assessed, none found"
        props.append(_prop("fda:vuln_assessment.state", coverage))
    out["properties"] = _unique(props)
    return out


def _vulnerabilities(components: list[Component], refs: list[str]) -> list[dict]:
    out: list[dict] = []
    for c, ref in zip(components, refs):
        for v in c.vulnerabilities:
            entry: dict = {"id": v.id, "source": {"name": v.source},
                           "affects": [{"ref": ref}]}
            if v.customer_rationale.strip():
                entry["analysis"] = {"detail": v.customer_rationale}
            if v.aliases:  # CVE ids of a GHSA/PYSEC entry: CycloneDX 1.6 vulnerability references
                entry["references"] = [{"id": a, "source": {"name": "NVD" if a.startswith("CVE-") else v.source}}
                                       for a in v.aliases]
            entry["properties"] = [_prop("fda:in_kev", "true" if v.in_kev else "false"),
                                   _prop("fda:looked_up_on", v.looked_up_on.isoformat())]
            out.append(entry)
    return _unique(out)


def to_cyclonedx(doc: SbomDocument, gaps: list[Gap], tool_version: str) -> dict:
    """CycloneDX 1.6 JSON as a dict. Every component field, unknown flag and gap is
    carried; nothing is dropped. All components are typed "library": the model does
    not record firmware, operating-system or application kinds."""
    refs = _assign_refs(doc.components)
    id_to_ref: dict[str, str] = {}
    for c, ref in zip(doc.components, refs):
        id_to_ref.setdefault(c.id, ref)  # a duplicated id resolves to its first component
    by_component: dict[str, list[Gap]] = {}
    for g in gaps:
        if g.component_id is not None:
            by_component.setdefault(g.component_id, []).append(g)
    known_ids = {c.id for c in doc.components}
    orphan_gaps = [g for g in gaps if g.component_id is not None
                   and g.component_id not in known_ids]

    components = [_component(c, ref, id_to_ref, by_component.get(c.id, []))
                  for c, ref in zip(doc.components, refs)]
    dependencies = []
    index_of = {ref: i for i, ref in enumerate(refs)}
    resolved: list[list[int]] = []
    unknown_graph: list[str] = []
    for c, ref in zip(doc.components, refs):
        targets = [id_to_ref[d] for d in dict.fromkeys(c.depends_on) if d in id_to_ref]
        dependencies.append({"ref": ref, "dependsOn": targets})
        resolved.append([index_of[t] for t in targets])
        if not targets:
            unknown_graph.append(ref)  # an empty dependsOn is not a claim of "none"
    top_level = [refs[i] for i in entry_points(resolved)]
    dependencies.insert(0, {"ref": ROOT_REF, "dependsOn": top_level})

    bom: dict = {
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": f"urn:uuid:{content_uuid(doc, gaps)}",
        "version": 1,
        "metadata": _metadata(doc, gaps, tool_version, orphan_gaps, refs),
        "components": components,
        "dependencies": dependencies,
    }
    if unknown_graph:
        bom["compositions"] = [{"aggregate": "unknown", "dependencies": unknown_graph}]
    vulns = _vulnerabilities(doc.components, refs)
    if vulns:  # no "none found" marker for any component, ever
        bom["vulnerabilities"] = vulns
    return bom
