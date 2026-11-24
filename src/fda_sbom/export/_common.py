import base64
import binascii
import hashlib
import json
import re
import uuid
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

from cyclonedx.schema import _res
from license_expression import get_spdx_licensing

from fda_sbom.inputs.sanitize import scrub
from fda_sbom.model import Component, Hash, SbomDocument

TOOL_NAME = "fda-sbom-draft"

# Fixed namespace so the same content always yields the same uuid5.
_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "https://fda-sbom-draft.invalid/")

_CONTROL = re.compile(r"[\x00-\x1f\x7f]+")
_SLUG_BAD = re.compile(r"[^a-z0-9]+")


def one_line(text: str) -> str:
    """Control characters (newlines included) collapsed to a space."""
    return _CONTROL.sub(" ", text).strip()


def slug(text: str, limit: int = 40) -> str:
    return _SLUG_BAD.sub("-", text.lower()).strip("-")[:limit].strip("-") or "x"


def utc_iso(moment: datetime) -> str:
    """RFC 3339 UTC with a Z suffix, second precision; a naive datetime is taken as UTC."""
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def content_uuid(doc: SbomDocument, gaps: list | None = None) -> uuid.UUID:
    """uuid5 over a canonical JSON of the whole document (components, device, build,
    author, created, context) and the gap list: reproducible, not random, and two
    different SBOMs of the same components do not share an identity. The customer
    text only feeds the hash."""
    canonical = json.dumps(
        {"doc": doc.model_dump(mode="json"),
         "gaps": [g.model_dump(mode="json") for g in gaps or []]},
        sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    return uuid.uuid5(_NAMESPACE, canonical)


def short_digest(*parts: str) -> str:
    return hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()[:12]


def split_identifiers(c: Component) -> tuple[str | None, str | None, list[str]]:
    """First purl, first CPE, and every other identifier (in order)."""
    purl = cpe = None
    extra: list[str] = []
    for ident in c.identifiers:
        low = ident.lower()
        if purl is None and low.startswith("pkg:"):
            purl = ident
        elif cpe is None and low.startswith("cpe:"):
            cpe = ident
        else:
            extra.append(ident)
    return purl, cpe, extra


# normalized algorithm key -> (CycloneDX name, SPDX name, allowed hex lengths)
_HASHES: dict[str, tuple[str, str, tuple[int, ...]]] = {
    "MD5": ("MD5", "MD5", (32,)),
    "SHA1": ("SHA-1", "SHA1", (40,)),
    "SHA256": ("SHA-256", "SHA256", (64,)),
    "SHA384": ("SHA-384", "SHA384", (96,)),
    "SHA512": ("SHA-512", "SHA512", (128,)),
    "SHA3256": ("SHA3-256", "SHA3-256", (64,)),
    "SHA3384": ("SHA3-384", "SHA3-384", (96,)),
    "SHA3512": ("SHA3-512", "SHA3-512", (128,)),
    "BLAKE2B256": ("BLAKE2b-256", "BLAKE2b-256", (64,)),
    "BLAKE2B384": ("BLAKE2b-384", "BLAKE2b-384", (96,)),
    "BLAKE2B512": ("BLAKE2b-512", "BLAKE2b-512", (128,)),
    "BLAKE3": ("BLAKE3", "BLAKE3", (64, 96, 128)),
}
_HEX = re.compile(r"[0-9a-fA-F]+")


def _to_hex(value: str) -> str | None:
    """The value as hex: hex stays as is, base64 (standard or URL-safe) is converted
    losslessly; anything else is None."""
    if _HEX.fullmatch(value):
        return value
    bare = value.rstrip("=").replace("-", "+").replace("_", "/")
    try:
        raw = base64.b64decode(bare + "=" * (-len(bare) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None
    return raw.hex() if raw else None


def map_hash(h: Hash) -> tuple[str, str, str] | None:
    """(CycloneDX alg, SPDX alg, hex value) when the algorithm is known and the value
    is hex (or base64) of a length the schemas accept; None otherwise."""
    entry = _HASHES.get(re.sub(r"[-_ ]", "", h.algorithm).upper())
    value = _to_hex(h.value.strip())
    if entry is None or value is None or len(value) not in entry[2]:
        return None
    return entry[0], entry[1], value


@lru_cache(maxsize=1)
def _licensing():
    return get_spdx_licensing()


@lru_cache(maxsize=1)
def cdx_license_ids() -> frozenset[str]:
    """The license ids the CycloneDX 1.6 schema accepts in `license.id`."""
    schema = json.loads((Path(_res.__file__).parent / "spdx.SNAPSHOT.schema.json")
                        .read_text(encoding="utf-8"))
    return frozenset(schema["enum"])


def classify_license(text: str) -> tuple[str, str] | None:
    """("id" | "expression", canonical text) when `text` is a valid SPDX license id
    or expression per the installed license-expression list; None otherwise. A
    LicenseRef-* is never classified: it needs extracted license text to be valid."""
    text = text.strip()
    if not text or len(text) > 500 or "licenseref" in text.lower():
        return None
    try:
        lic = _licensing()
        if lic.validate(text).errors:
            return None
        parsed = lic.parse(text)
    except Exception:  # noqa: BLE001 - any parser failure just means "not SPDX"
        return None
    canonical = str(parsed)
    symbols = lic.license_symbols(parsed)
    if len(symbols) == 1 and canonical == symbols[0].key:
        return "id", canonical
    return "expression", canonical


def clean_build_version(doc: SbomDocument) -> tuple[str, bool]:
    """Scrubbed build version (control characters and URL credentials removed) and
    whether it was altered; the generous limit keeps long values whole."""
    text, altered = scrub(doc.build_version, 4096)
    return one_line(text), altered


def entry_points(targets: list[list[int]]) -> list[int]:
    """Indices the device root points at: every component no other component depends
    on, then (in document order) the first component of each part of the graph that
    cannot be reached from those, such as a cycle nothing points into."""
    depended = {t for i, ts in enumerate(targets) for t in ts if t != i}
    entries = [i for i in range(len(targets)) if i not in depended]
    reached: set[int] = set()

    def walk(start: int) -> None:
        stack = [start]
        while stack:
            node = stack.pop()
            if node not in reached:
                reached.add(node)
                stack.extend(targets[node])

    for i in entries:
        walk(i)
    for i in range(len(targets)):
        if i not in reached:
            entries.append(i)
            walk(i)
    return entries


def vuln_coverage(c: Component) -> str:
    """"not covered" | "partly covered" | "covered". The same rule as report.py
    (_vuln_status and _partial_reasons); tests/export asserts the two agree. A
    status other than ok, or an unknown version, is never covered; ok with a
    vuln_lookup, vuln_ids_dropped or vulns_truncated flag is only partly covered."""
    if c.lookup_status.get("vuln") != "ok" or c.version == "unknown":
        return "not covered"
    if any(k in c.unknown_fields for k in ("vuln_lookup", "vuln_ids_dropped", "vulns_truncated")):
        return "partly covered"
    return "covered"


def doc_gap_value(kind: str, field: str, component_id: str | None = None) -> str:
    base = f"{kind}:{field}"
    return base if component_id is None else f"{base}@{component_id}"
