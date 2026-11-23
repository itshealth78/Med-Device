import re

from spdx_tools.spdx.validation.external_package_ref_validator import (
    CPE22TYPE_REGEX,
    CPE23TYPE_REGEX,
    PURL_REGEX,
)

from fda_sbom.export._common import (
    TOOL_NAME,
    classify_license,
    content_uuid,
    map_hash,
    one_line,
    short_digest,
    slug,
    split_identifiers,
    utc_iso,
)
from fda_sbom.model import Component, SbomDocument

_SPDX_ID_BAD = re.compile(r"[^A-Za-z0-9.-]+")


def _spdx_slug(text: str) -> str:
    return _SPDX_ID_BAD.sub("-", text).strip("-")[:40].strip("-") or "pkg"


def _license(c: Component) -> tuple[str, str | None]:
    """(licenseDeclared, licenseComments). A value is declared only when every
    license string is valid SPDX; otherwise NOASSERTION and the original text."""
    if not c.licenses:
        return "NOASSERTION", None
    parsed = [classify_license(t) for t in c.licenses]
    if all(parsed):
        parts = [p[1] if p[0] == "id" else f"({p[1]})" for p in parsed if p]
        value = parts[0].strip("()") if len(parts) == 1 else " AND ".join(parts)
        return value, None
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


def _package(c: Component, spdx_id: str, id_to_spdx: dict[str, str]) -> dict:
    notes: list[str] = []
    pkg: dict = {
        "SPDXID": spdx_id,
        "name": c.name,
    }
    if c.version != "unknown":
        pkg["versionInfo"] = c.version
    else:
        notes.append("version unknown")
    pkg["supplier"] = (f"Organization: {one_line(c.producer)}" if c.producer
                       else "NOASSERTION")
    pkg.update(downloadLocation="NOASSERTION", filesAnalyzed=False,
               licenseConcluded="NOASSERTION")
    declared, license_note = _license(c)
    pkg["licenseDeclared"] = declared
    if license_note:
        pkg["licenseComments"] = license_note

    checksums = []
    for h in c.hashes:
        mapped = map_hash(h)
        if mapped:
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
        notes.append(f"unknown {one_line(key)}: {info.reason.value}: {one_line(info.justification)}")
    notes.extend(f"depends_on unresolved: {one_line(d)}" for d in c.depends_on
                 if d not in id_to_spdx)
    pkg["comment"] = "; ".join(notes)
    return pkg


def to_spdx(doc: SbomDocument) -> dict:
    """SPDX 2.3 JSON as a dict. Customer text appears only in package fields and
    the creator line, sanitized; never in the document name or namespace."""
    ids: list[str] = []
    taken: set[str] = set()
    for index, c in enumerate(doc.components):
        spdx_id = f"SPDXRef-{_spdx_slug(c.name)}-{index}"
        while spdx_id in taken:
            spdx_id += "-x"
        taken.add(spdx_id)
        ids.append(spdx_id)
    id_to_spdx: dict[str, str] = {}
    for c, spdx_id in zip(doc.components, ids):
        id_to_spdx.setdefault(c.id, spdx_id)

    packages = [_package(c, i, id_to_spdx) for c, i in zip(doc.components, ids)]
    relationships = [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
                      "relatedSpdxElement": i} for i in ids]
    for c, spdx_id in zip(doc.components, ids):
        for dep in dict.fromkeys(c.depends_on):
            if dep in id_to_spdx:
                relationships.append({"spdxElementId": spdx_id, "relationshipType": "DEPENDS_ON",
                                      "relatedSpdxElement": id_to_spdx[dep]})
    creators = [f"Tool: {TOOL_NAME}"]
    author = one_line(doc.author)
    if author:
        creators.append(f"Organization: {author}")
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"{TOOL_NAME}-{short_digest(doc.device_name, doc.build_version)}",
        "documentNamespace": f"https://{TOOL_NAME}.invalid/spdx/{content_uuid(doc)}",
        "creationInfo": {"created": utc_iso(doc.created), "creators": creators},
        "packages": packages,
        "relationships": relationships,
    }
