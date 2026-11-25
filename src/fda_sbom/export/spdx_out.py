import re

from spdx_tools.spdx.validation.external_package_ref_validator import (
    CPE22TYPE_REGEX,
    CPE23TYPE_REGEX,
    PURL_REGEX,
)

from fda_sbom.export._common import (
    TOOL_NAME,
    classify_license,
    clean_build_version,
    content_uuid,
    entry_points,
    map_hash,
    one_line,
    short_digest,
    slug,
    split_identifiers,
    utc_iso,
    vuln_coverage,
)
from fda_sbom.gaps import Gap
from fda_sbom.inputs.sanitize import scrub
from fda_sbom.model import Component, SbomDocument

ROOT_ID = "SPDXRef-DeviceRoot"

_SPDX_ID_BAD = re.compile(r"[^A-Za-z0-9.-]+")


DRAFT_NOTICE = "Drafting aid: the manufacturer reviews, owns, and submits this document."


def _spdx_slug(text: str) -> str:
    return _SPDX_ID_BAD.sub("-", text).strip("-")[:40].strip("-") or "pkg"


def _license(c: Component) -> tuple[str, str | None]:
    """(licenseDeclared, licenseComments). A value is declared only when every
    license string is valid SPDX; otherwise NOASSERTION and the original text."""
    if not c.licenses:
        return "NOASSERTION", None
    parsed = [classify_license(t) for t in c.licenses]
    if all(parsed):
        texts = [p[1] for p in parsed if p]
        if len(texts) == 1:
            return texts[0], None
        return " AND ".join(t if " " not in t else f"({t})" for t in texts), None
    return "NOASSERTION", "License text as provided: " + "; ".join(one_line(t) for t in c.licenses)


def _external_refs(extra_source: list[str]) -> tuple[list[dict], list[str]]:
    refs, rest = [], []
    for ident in extra_source:
        if re.match(PURL_REGEX, ident):
            refs.append({"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                         "referenceLocator": ident})
        elif re.match(CPE23TYPE_REGEX, ident):
            refs.append({"referenceCategory": "SECURITY", "referenceType": "cpe23Type",
                         "referenceLocator": ident})
        elif re.match(CPE22TYPE_REGEX, ident):
            refs.append({"referenceCategory": "SECURITY", "referenceType": "cpe22Type",
                         "referenceLocator": ident})
        else:
            rest.append(ident)
    return refs, rest


def _package(c: Component, spdx_id: str, id_to_spdx: dict[str, str], resolved: list[Gap] | None = None) -> dict:
    notes: list[str] = []
    pkg: dict = {
        "SPDXID": spdx_id,
        "name": c.name,
    }
    if c.version != "unknown":
        pkg["versionInfo"] = c.version
    else:
        notes.append("version unknown")
    producer = one_line(c.producer) if c.producer else ""
    pkg["supplier"] = f"Organization: {producer}" if producer else "NOASSERTION"
    pkg.update(downloadLocation="NOASSERTION", filesAnalyzed=False,
               licenseConcluded="NOASSERTION")
    declared, license_note = _license(c)
    pkg["licenseDeclared"] = declared
    if license_note:
        pkg["licenseComments"] = license_note

    checksums = []
    for h in c.hashes:
        mapped = map_hash(h)
        if mapped and mapped[1] == "BLAKE3" and len(mapped[2]) < 256:
            notes.append(f"BLAKE3: {mapped[2]}")  # spdx-tools requires >= 256 hex digits
        elif mapped:
            checksums.append({"algorithm": mapped[1], "checksumValue": mapped[2].lower()})
        else:
            notes.append(f"hash not exportable: {one_line(h.algorithm)}={one_line(h.value)}")
    if checksums:
        pkg["checksums"] = checksums

    purl, cpe, extra = split_identifiers(c)
    refs, rest = _external_refs([i for i in (purl, cpe, *extra) if i])
    if refs:
        pkg["externalRefs"] = refs
    notes.extend(f"identifier not exportable: {one_line(i)}" for i in rest)

    notes.append(f"support_level={c.support_level.value}")
    if c.end_of_support is not None:
        notes.append(f"end_of_support={c.end_of_support.isoformat()}")
    notes.append(f"origin={c.origin.value}")
    for key, info in c.unknown_fields.items():
        if key == "mitigation" and info.justification.strip():  # the customer's own text is not an unknown
            notes.append(f"mitigation: {one_line(info.justification)}")
            continue
        notes.append(f"unknown {one_line(key)}: {info.reason.value}: {one_line(info.justification)}")
    notes.extend(f"depends_on unresolved: {one_line(d)}" for d in c.depends_on
                 if d not in id_to_spdx)
    notes.extend(f"gap resolved by the customer, {g.kind}:{g.field}: {one_line(g.justification)}"
                 for g in resolved or [])
    pkg["comment"] = "; ".join(notes)
    return pkg


def _root(doc: SbomDocument) -> dict:
    device = one_line(scrub(doc.device_name)[0]) or "device"
    pkg: dict = {"SPDXID": ROOT_ID, "name": device}
    version = clean_build_version(doc)[0]
    if version:
        pkg["versionInfo"] = version
    pkg.update(downloadLocation="NOASSERTION", filesAnalyzed=False,
               licenseConcluded="NOASSERTION", licenseDeclared="NOASSERTION",
               comment="The device this SBOM describes.")
    return pkg


def to_spdx(doc: SbomDocument, gaps: list[Gap] | None = None) -> dict:
    """SPDX 2.3 JSON as a dict. Customer text appears only in package fields and
    the creator line, sanitized; never in the document name or namespace."""
    ids: list[str] = []
    taken: set[str] = {ROOT_ID}
    for index, c in enumerate(doc.components):
        spdx_id = f"SPDXRef-{_spdx_slug(c.name)}-{index}"
        while spdx_id in taken:
            spdx_id += "-x"
        taken.add(spdx_id)
        ids.append(spdx_id)
    id_to_spdx: dict[str, str] = {}
    for c, spdx_id in zip(doc.components, ids):
        id_to_spdx.setdefault(c.id, spdx_id)

    resolved_gaps = [g for g in gaps or [] if g.justification.strip()]  # a resolution never removes the gap
    by_component: dict[str, list[Gap]] = {}
    for g in resolved_gaps:
        if g.component_id is not None:
            by_component.setdefault(g.component_id, []).append(g)
    packages = [_root(doc)] + [_package(c, i, id_to_spdx, by_component.get(c.id))
                               for c, i in zip(doc.components, ids)]
    relationships = [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
                      "relatedSpdxElement": ROOT_ID}]
    edges: list[dict] = []
    index_of = {spdx_id: i for i, spdx_id in enumerate(ids)}
    resolved: list[list[int]] = [[] for _ in ids]
    for c, spdx_id in zip(doc.components, ids):
        for dep in dict.fromkeys(c.depends_on):
            if dep in id_to_spdx:
                target = id_to_spdx[dep]
                edges.append({"spdxElementId": spdx_id, "relationshipType": "DEPENDS_ON",
                              "relatedSpdxElement": target})
                resolved[index_of[spdx_id]].append(index_of[target])
    relationships.extend({"spdxElementId": ROOT_ID, "relationshipType": "CONTAINS",
                          "relatedSpdxElement": ids[i]} for i in entry_points(resolved))
    relationships.extend(edges)
    creators = [f"Tool: {TOOL_NAME}"]
    author = one_line(scrub(doc.author)[0])
    if author:
        creators.append(f"Organization: {author}")
    incomplete = sum(vuln_coverage(c) != "covered" for c in doc.components)
    comment = DRAFT_NOTICE
    known = {c.id for c in doc.components}
    for g in resolved_gaps:  # document-level gaps and gaps of components not in the document
        if g.component_id is None or g.component_id not in known:
            where = "" if g.component_id is None else f"@{one_line(g.component_id)}"
            comment += f" Gap resolved by the customer, {g.kind}:{g.field}{where}: {one_line(g.justification)}"
    doc_out = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"{TOOL_NAME}-{short_digest(doc.device_name, doc.build_version)}",
        "documentNamespace": f"https://{TOOL_NAME}.invalid/spdx/{content_uuid(doc, gaps)}",
        "creationInfo": {"created": utc_iso(doc.created), "creators": creators},
        "packages": packages,
        "relationships": relationships,
    }
    if incomplete:
        comment += f" Vulnerability assessment is incomplete for {incomplete} component(s)."
    doc_out["comment"] = comment
    return doc_out
