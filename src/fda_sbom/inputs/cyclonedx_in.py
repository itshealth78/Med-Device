import json
import re
from contextvars import ContextVar
from pathlib import Path

from pydantic import ValidationError

from fda_sbom.inputs.errors import ComponentLimitExceeded, UnsupportedFormat
from fda_sbom.inputs.sanitize import MAX_INPUT, is_url, safe_identifier, scrub
from fda_sbom.model import Component, Confidence, Hash, Provenance, Reason, UnknownInfo
from fda_sbom.normalize import identity_key

SOURCE = "existing_sbom"


_UNIQUE: ContextVar[str] = ContextVar("sbom_unique", default="")
_LIMIT: ContextVar[int | None] = ContextVar("sbom_limit", default=None)


def _require(count: int) -> None:
    """Refuse before any Component is built when `count` entries exceed the budget."""
    limit = _LIMIT.get()
    if limit is not None and count > limit:
        raise ComponentLimitExceeded


def load_sbom_json(text: str, name: str) -> object:
    """The decoded JSON of an SBOM file. UnsupportedFormat when it is not JSON."""
    try:
        return json.loads(text)
    except (ValueError, RecursionError) as e:
        raise UnsupportedFormat(f"{name}: not readable JSON ({type(e).__name__})") from e


def parse_sbom_text(text: str, name: str, *, unique: str = "", limit: int | None = None) -> list[Component]:
    """Parse already-read CycloneDX or SPDX JSON text; `name` is what provenance records as
    the source. `unique` is added to the placeholder names of nameless components so two files
    never produce the same one. `limit` is the most components the caller can take: more raise
    ComponentLimitExceeded before any is built. UnsupportedFormat unless it is a recognizable SBOM."""
    return parse_sbom_data(load_sbom_json(text, name), name, unique=unique, limit=limit)


def parse_sbom_data(doc: object, name: str, *, unique: str = "", limit: int | None = None) -> list[Component]:
    """parse_sbom_text for already-decoded JSON, so a caller can free the raw text first."""
    if not isinstance(doc, dict):
        raise UnsupportedFormat(f"{name}: not a CycloneDX or SPDX JSON document")
    token, limit_token = _UNIQUE.set(unique), _LIMIT.set(limit)
    try:
        if doc.get("bomFormat") == "CycloneDX":
            return _parse_cyclonedx(doc, name)
        if str(doc.get("spdxVersion", "")).startswith("SPDX-"):
            return _parse_spdx(doc, name)
    except (ValidationError, TypeError, AttributeError, ValueError) as e:
        raise UnsupportedFormat(f"{name}: malformed SBOM content ({type(e).__name__})") from e
    finally:
        _UNIQUE.reset(token)
        _LIMIT.reset(limit_token)
    raise UnsupportedFormat(f"{name}: not a CycloneDX or SPDX JSON document")


def parse_sbom(path: Path, *, limit: int | None = None, unique: str = "") -> list[Component]:
    """Parse a CycloneDX or SPDX JSON file. The file is untrusted: it is only
    read as data. Only a file that is not a recognizable SBOM raises
    UnsupportedFormat; a malformed item inside an SBOM becomes a flagged
    placeholder or an absent field, never a whole-file rejection."""
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:
        raise UnsupportedFormat(f"{path.name}: not readable JSON ({type(e).__name__})") from e
    return parse_sbom_text(text, path.name, unique=unique, limit=limit)


def _str(value: object) -> str | None:
    # wrong-shaped values are treated as absent
    return value.strip() or None if isinstance(value, str) else None


def _text(value: object, redacted: set[str], field: str) -> str | None:
    # free text from the source (supplier, license, version) may carry URLs with
    # credentials; an alteration beyond whitespace collapse is recorded in `redacted`
    s = _str(value)
    if not s:
        return None
    text, altered = scrub(s)
    if altered:
        redacted.add(field)
    return text or None


def _list(value: object) -> list:
    return value if isinstance(value, list) else []


def _dict(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def _version(value: object, redacted: set[str]) -> str | None:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        value = str(value)  # a bool or any other type falls through to absent
    version = _text(value, redacted, "version")
    if version is not None and version.upper() in ("NOASSERTION", "NONE"):
        return None
    return version


def _scrub(values: list[str | None]) -> tuple[list[str], bool]:
    """Scrubbed purl/CPE identifiers, and whether any source identifier was
    dropped or reduced."""
    out, changed = [], False
    for raw in values:
        if not raw:
            continue
        clean = safe_identifier(raw)
        changed = changed or clean != raw.strip()
        if clean:
            out.append(clean)
    return out, changed


def _build(name: object, version: object, producer: str | None, identifiers: list[str],
           hashes: list[Hash], licenses: list[str], detail: str,
           placeholder: str, malformed: bool = False,
           identifiers_dropped: bool = False, redacted: set[str] | None = None,
           hashes_skipped: bool = False) -> Component:
    redacted = set() if redacted is None else redacted
    version_s = _version(version, redacted)
    unknown: dict[str, UnknownInfo] = {}
    name_s = _str(name)
    justification = ("malformed entry in source" if malformed
                     else "name not stated in the source SBOM")
    if name_s is not None and is_url(name_s):
        name_s, justification = None, "name was a URL in the source and is not imported"
    elif name_s is not None and len(name_s) > MAX_INPUT:
        name_s, justification = None, "name exceeded the length limit and was not imported"
    elif name_s is not None:
        name_s, altered = scrub(name_s, MAX_INPUT)  # unchanged unless it embeds a URL or credentials
        if not name_s:
            name_s, justification = None, "name contained no usable text"
        elif altered:
            redacted.add("name")
    if name_s is None:
        name_s = placeholder
        unknown["name"] = UnknownInfo(reason=Reason.unknown, justification=justification)
    if version_s is None:
        unknown["version"] = UnknownInfo(
            reason=Reason.unknown, justification="version not stated in the source SBOM"
        )
    if producer is None:
        unknown["producer"] = UnknownInfo(
            reason=Reason.unknown, justification="supplier not stated in the source SBOM"
        )
    for field in sorted(redacted):
        unknown[f"{field}_redacted"] = UnknownInfo(
            reason=Reason.unknown,
            justification="contained credential-shaped text or exceeded the length limit; "
                          "value altered")
    if hashes_skipped:
        unknown["hashes"] = UnknownInfo(
            reason=Reason.unknown,
            justification="a hash had an unknown algorithm or an invalid value and was not imported")
    if identifiers_dropped:
        unknown["identifiers"] = UnknownInfo(
            reason=Reason.unknown,
            justification="identifier contained a URL or credentials and was not imported")
    return Component(
        name=name_s,
        producer=producer,
        version=version_s or "unknown",
        identifiers=identifiers,
        hashes=hashes,
        licenses=licenses,
        provenance=[Provenance(source=SOURCE, detail=detail, confidence=Confidence.parsed)],
        unknown_fields=unknown,
    )


def _placeholder(identifiers: list[str], detail: str, index: int) -> str:
    # a purl/CPE dedupes properly through identity_key; otherwise the file stem
    # keeps nameless components from different files from merging into one
    if identifiers:
        return identifiers[0]
    stem = re.sub(r"[^a-z0-9]+", "-", Path(detail).stem.lower()).strip("-")
    unique = _UNIQUE.get()
    return f"unnamed-{stem}-{unique}-{index}" if unique else f"unnamed-{stem}-{index}"


def _dedupe(items: list[str]) -> list[str]:
    return list(dict.fromkeys(items))


MAX_DEPTH = 20


def _count_components(items: object) -> int:
    """How many entries _flatten would return, counted iteratively and without building any
    list, stopping as soon as the count passes the caller's budget (the exact count is then
    unimportant). Same rules as _flatten: a non-object entry counts once, nesting is followed
    below MAX_DEPTH."""
    limit = _LIMIT.get()
    total = 0
    stack: list[tuple[object, int]] = [(items, 0)]
    while stack:
        level, depth = stack.pop()
        if level is not None and not isinstance(level, list):
            total += 1
        else:
            for raw in _list(level):
                total += 1
                if isinstance(raw, dict) and depth < MAX_DEPTH and raw.get("components") is not None:
                    stack.append((raw["components"], depth + 1))
        if limit is not None and total > limit:
            return total
    return total


def _flatten(items: object, depth: int = 0, seen: set[int] | None = None) -> list[dict | None]:
    """Components in document order with nested components following their parent.
    Depth is bounded and each object is visited once, so hostile nesting cannot
    hang or exhaust the stack; anything deeper than MAX_DEPTH is not imported.
    A non-object entry is returned as None (malformed)."""
    seen = set() if seen is None else seen
    out: list[dict | None] = []
    if items is not None and not isinstance(items, list):
        return [None]  # present but wrong-shaped container: keep the hole visible
    for raw in _list(items):
        if not isinstance(raw, dict):
            out.append(None)
            continue
        if id(raw) in seen:
            continue
        seen.add(id(raw))
        out.append(raw)
        if depth < MAX_DEPTH:
            out.extend(_flatten(raw.get("components"), depth + 1, seen))
    return out


_HASH_ALG = re.compile(
    r"(MD[2456]|SHA-?(1|224|256|384|512)|SHA3-(224|256|384|512)|BLAKE2[BS]?(-(256|384|512))?"
    r"|BLAKE3|ADLER32)", re.IGNORECASE)
_HASH_HEX = re.compile(r"[0-9a-fA-F]{8,256}")
_HASH_B64 = re.compile(r"[A-Za-z0-9+/_-]{8,350}={0,2}")


def _hashes(entries: list, alg_key: str, value_key: str) -> tuple[list[Hash], bool]:
    """Hashes with a known algorithm and a hex/base64 value; the flag reports any
    entry that was skipped. Values are validated, never passed through text scrubbing."""
    out, skipped = [], False
    for entry in entries:
        alg, value = _dict(entry).get(alg_key), _dict(entry).get(value_key)
        if (isinstance(alg, str) and isinstance(value, str)
                and _HASH_ALG.fullmatch(alg.strip())
                and (_HASH_HEX.fullmatch(value.strip()) or _HASH_B64.fullmatch(value.strip()))):
            out.append(Hash(algorithm=alg.strip(), value=value.strip()))
        else:
            skipped = True
    return out, skipped


def _parse_cyclonedx(doc: dict, detail: str) -> list[Component]:
    comps: list[Component] = []
    ref_to_id: dict[str, str] = {}
    by_ref: dict[str, Component] = {}
    _require(_count_components(doc.get("components")))  # before any list of entries is built
    entries = _flatten(doc.get("components"))
    for index, entry in enumerate(entries):
        raw = entry or {}
        redacted: set[str] = set()
        producer = None
        for key in ("supplier", "manufacturer"):
            producer = _text(_dict(raw.get(key)).get("name"), redacted, "producer")
            if producer:
                break
        if producer is None:
            producer = _text(raw.get("publisher"), redacted, "producer")
        identifiers, id_dropped = _scrub([_str(raw.get("purl")), _str(raw.get("cpe"))])
        hashes, hashes_skipped = _hashes(_list(raw.get("hashes")), "alg", "content")
        licenses: list[str] = []
        for lic_entry in _list(raw.get("licenses")):
            lic_entry = _dict(lic_entry)
            lic = lic_entry.get("license")
            value = (
                _text(_dict(lic).get("id"), redacted, "licenses")
                or _text(_dict(lic).get("name"), redacted, "licenses")
                if lic is not None
                else _text(lic_entry.get("expression"), redacted, "licenses")
            )
            if value:
                licenses.append(value)
        comp = _build(raw.get("name"), raw.get("version"), producer, identifiers,
                      hashes, _dedupe(licenses), detail,
                      _placeholder(identifiers, detail, index), entry is None, id_dropped,
                      redacted, hashes_skipped)
        ref = _str(raw.get("bom-ref"))
        if ref:
            ref_to_id[ref] = identity_key(comp.name, comp.producer, comp.identifiers)
            by_ref[ref] = comp
        comps.append(comp)

    for dep in _list(doc.get("dependencies")):
        dep = _dict(dep)
        owner = by_ref.get(_str(dep.get("ref")))
        if owner is None:
            continue
        targets = [ref_to_id[r] for r in map(_str, _list(dep.get("dependsOn"))) if r in ref_to_id]
        owner.depends_on = _dedupe(owner.depends_on + targets)
    return comps


def _spdx_supplier(value: object, redacted: set[str]) -> str | None:
    s = _text(value, redacted, "producer")
    if s is None or s.upper() == "NOASSERTION":
        return None
    for prefix in ("Organization:", "Person:"):
        if s.startswith(prefix):
            s = s[len(prefix):].strip()
    return s or None


def _parse_spdx(doc: dict, detail: str) -> list[Component]:
    comps: list[Component] = []
    spdx_to: dict[str, tuple[Component, str]] = {}
    packages = doc.get("packages")
    if packages is not None and not isinstance(packages, list):
        packages = [None]  # present but wrong-shaped: flagged placeholder
    _require(len(_list(packages)))
    for index, entry in enumerate(_list(packages)):
        raw = _dict(entry)
        locators = []
        for ref in _list(raw.get("externalRefs")):
            ref = _dict(ref)
            if ref.get("referenceType") in ("purl", "cpe22Type", "cpe23Type"):
                locators.append(_str(ref.get("referenceLocator")))
        identifiers, id_dropped = _scrub(locators)
        hashes, hashes_skipped = _hashes(_list(raw.get("checksums")), "algorithm", "checksumValue")
        redacted: set[str] = set()
        licenses = []
        for key in ("licenseConcluded", "licenseDeclared"):
            lic = _text(raw.get(key), redacted, "licenses")
            if lic and lic.upper() not in ("NOASSERTION", "NONE"):
                licenses.append(lic)
                break
        comp = _build(raw.get("name"), raw.get("versionInfo"),
                      _spdx_supplier(raw.get("supplier"), redacted),
                      _dedupe(identifiers), hashes, licenses, detail,
                      _placeholder(identifiers, detail, index), not isinstance(entry, dict),
                      id_dropped, redacted, hashes_skipped)
        comps.append(comp)
        spdx_id = _str(raw.get("SPDXID"))
        if spdx_id:
            spdx_to[spdx_id] = (comp, identity_key(comp.name, comp.producer, comp.identifiers))

    for rel in _list(doc.get("relationships")):
        rel = _dict(rel)
        a, b = _str(rel.get("spdxElementId")), _str(rel.get("relatedSpdxElement"))
        kind = _str(rel.get("relationshipType"))
        if kind == "DEPENDENCY_OF":
            a, b = b, a  # "X DEPENDENCY_OF Y" means Y depends on X
        elif kind != "DEPENDS_ON":
            continue
        if a in spdx_to and b in spdx_to:
            owner, target_id = spdx_to[a][0], spdx_to[b][1]
            if target_id not in owner.depends_on:
                owner.depends_on.append(target_id)
    return comps
