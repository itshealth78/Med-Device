import json
import re
import tomllib
from contextvars import ContextVar
from pathlib import Path
from urllib.parse import quote

from fda_sbom.inputs.errors import ComponentLimitExceeded, UnsupportedFormat
from fda_sbom.inputs.sanitize import safe_text
from fda_sbom.model import Component, Confidence, Origin, Provenance, Reason, UnknownInfo
from fda_sbom.normalize import identity_key

SOURCE = "manifest"
MALFORMED = "malformed entry in source"

# a component with its declared dependency names, resolved once all are known
_Parsed = tuple[Component, list[str]]


_PARSERS = {
    "requirements.txt": lambda: _parse_requirements,
    "package-lock.json": lambda: _parse_package_lock,
    "Cargo.lock": lambda: _parse_cargo_lock,
}
# makes the placeholder name of a nameless entry unique across uploads (set per parse call)
_UNIQUE: ContextVar[str] = ContextVar("manifest_unique", default="")
# the caller's component budget for the current parse (None: unlimited)
_LIMIT: ContextVar[int | None] = ContextVar("manifest_limit", default=None)


def _require(count: int) -> None:
    """Refuse before any Component is built when `count` entries exceed the budget."""
    limit = _LIMIT.get()
    if limit is not None and count > limit:
        raise ComponentLimitExceeded


def parse_manifest_text(text: str, name: str, *, detail: str | None = None, unique: str = "",
                        limit: int | None = None) -> list[Component]:
    """Parse already-read manifest text. `name` selects the format (requirements.txt,
    package-lock.json or Cargo.lock); `detail` is what provenance records as the source
    (default: name); `unique` is added to placeholder names of nameless entries so two
    files never produce the same one. `limit` is the most components the caller can take: more
    raise ComponentLimitExceeded before any is built. UnsupportedFormat for an unknown name or bad content."""
    factory = _PARSERS.get(name)
    detail = name if detail is None else detail
    if factory is None:
        raise UnsupportedFormat(f"{detail}: not a supported manifest or lockfile name")
    parser = factory()
    if not text.strip():
        return []
    token, limit_token = _UNIQUE.set(unique), _LIMIT.set(limit)
    try:
        parsed = parser(text, detail)
    finally:
        _UNIQUE.reset(token)
        _LIMIT.reset(limit_token)
    keys = {identity_key(c.name, None, c.identifiers) for c, _ in parsed}
    for comp, dep_names in parsed:
        targets = [k for k in (_dep_key(parser, n) for n in dep_names) if k in keys]
        comp.depends_on = list(dict.fromkeys(targets))
    return [c for c, _ in parsed]


def parse_manifest(path: Path) -> list[Component]:
    """Parse a dependency manifest or lockfile, dispatching on the file name.
    The file is untrusted: it is only read as data. Only an unrecognized name or
    a file that is not that manifest type raises UnsupportedFormat; a malformed
    entry inside one becomes a flagged placeholder, never a whole-file rejection."""
    path = Path(path)
    if path.name not in _PARSERS:
        raise UnsupportedFormat(f"{path.name}: not a supported manifest or lockfile name")
    try:
        text = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as e:
        raise UnsupportedFormat(f"{path.name}: not readable text ({type(e).__name__})") from e
    return parse_manifest_text(text, path.name)


def _purl(ecosystem: str, name: str, version: str | None) -> str:
    if ecosystem == "pypi":
        name = re.sub(r"[-_.]+", "-", name.lower())
    purl = f"pkg:{ecosystem}/{quote(name, safe='/')}"
    return f"{purl}@{quote(version, safe='')}" if version else purl


def _dep_key(parser, name: str) -> str:
    ecosystem = "npm" if parser is _parse_package_lock else "cargo"
    return identity_key(name, None, [_purl(ecosystem, name, None)])


def _placeholder(detail: str, index: int) -> str:
    stem = re.sub(r"[^a-z0-9]+", "-", Path(detail).stem.lower()).strip("-")
    unique = _UNIQUE.get()
    return f"unnamed-{stem}-{unique}-{index}" if unique else f"unnamed-{stem}-{index}"


def _str(value: object) -> str | None:
    # wrong-shaped values are treated as absent
    return value.strip() or None if isinstance(value, str) else None


# registry names and versions only: anything else (a URL, userinfo) is never
# allowed to become a component name or purl
_NAME = re.compile(r"^@?[A-Za-z0-9][A-Za-z0-9._-]*(?:/[A-Za-z0-9][A-Za-z0-9._-]*)?$")
_VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+!~-]*$")


def _build(ecosystem: str, name: object, version: str | None, version_note: str,
           detail: str, index: int, name_note: str = MALFORMED) -> Component:
    unknown: dict[str, UnknownInfo] = {}
    name_s = _str(name)
    if name_s is not None and not _NAME.match(name_s):
        name_s = None
    if version is not None and not _VERSION.match(version):
        version_note = f"version not a plain version string ({safe_text(version)})"
        version = None
    if name_s is None:
        unknown["name"] = UnknownInfo(reason=Reason.unknown, justification=name_note)
    if version is None:
        unknown["version"] = UnknownInfo(reason=Reason.unknown, justification=version_note)
    unknown["producer"] = UnknownInfo(
        reason=Reason.unknown, justification="supplier not stated in the manifest")
    return Component(
        name=name_s or _placeholder(detail, index),
        version=version or "unknown",
        identifiers=[_purl(ecosystem, name_s, version)] if name_s else [],
        origin=Origin.open_source,
        provenance=[Provenance(source=SOURCE, detail=detail, confidence=Confidence.parsed)],
        unknown_fields=unknown,
    )


def _flagged(ecosystem: str, detail: str, index: int, version: str | None = None) -> Component:
    # an entry or container that could not be read as a package
    return _build(ecosystem, None, version, "version not stated in the source", detail, index)


# requirements.txt

_INCLUDE = re.compile(r"^(?:--(?:requirement|constraint)[=\s]|-[rc])\s*(.*)$")
_OPTION = re.compile(
    r"^(-i|-f|--(index-url|extra-index-url|find-links|"
    r"trusted-host|no-index|no-binary|only-binary|prefer-binary|pre|require-hashes|"
    r"use-feature))\b")
_REQUIREMENT = re.compile(
    r"^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*(.*)$")
_PIN = re.compile(r"^==\s*([A-Za-z0-9][^\s,*]*)$")


def _parse_requirements(text: str, detail: str) -> list[_Parsed]:
    if "\x00" in text:
        raise UnsupportedFormat(f"{detail}: binary content, not a requirements file")
    out: list[_Parsed] = []
    logical: list[str] = []
    buf = ""
    for raw in text.splitlines():
        if not buf and raw.lstrip().startswith("#"):
            continue  # a comment-only line never continues onto the next line
        if raw.endswith("\\"):
            buf += raw[:-1] + " "
            continue
        logical.append(buf + raw)
        buf = ""
    if buf:
        logical.append(buf)
    lines: list[str] = []
    for line in logical:
        line = re.sub(r"(^|\s)#.*$", "", line).strip()
        if line and not (not _INCLUDE.match(line) and _OPTION.match(line)):
            lines.append(line)
    _require(len(lines))  # every remaining line becomes exactly one component
    for line in lines:
        include = _INCLUDE.match(line)
        if include:
            # the included file's components are unknown unless it is uploaded too
            target = include.group(1) or "(unnamed)"
            if "://" not in target and "@" not in target:
                target = target.rsplit("/", 1)[-1] or target  # a local path reduces to its file name
            out.append((_build("pypi", None, None, "version not stated in the source", detail,
                               len(out), f"included file {safe_text(target)} not part of this upload"), []))
            continue
        line = re.split(r"\s+--|;", line, maxsplit=1)[0].strip()  # --hash options, markers
        match = _REQUIREMENT.match(line)
        rest = match.group(2) if match else ""
        if match is None or (rest and rest[0] not in "<>=!~@"):
            out.append((_flagged("pypi", detail, len(out)), []))
            continue
        pin = _PIN.match(rest)
        note = f"version not pinned in manifest (specifier: {safe_text(rest)})" if rest else (
            "version not pinned in manifest (no version specified)")
        out.append((_build("pypi", match.group(1), pin.group(1) if pin else None,
                           note, detail, len(out)), []))
    return out


# package-lock.json

def _npm_name(key: str, entry: dict) -> str | None:
    name = _str(entry.get("name"))
    if name:
        return name
    marker = "node_modules/"
    return key.rpartition(marker)[2] or None if marker in key else None


def _count_nested(dependencies: dict) -> int:
    """Entries of a v1 lockfile (nested "dependencies"), counted without building any."""
    total = 0
    stack = [dependencies]
    while stack:
        level = stack.pop()
        total += len(level)
        for entry in level.values():
            nested = entry.get("dependencies") if isinstance(entry, dict) else None
            if isinstance(nested, dict):
                stack.append(nested)
            elif nested is not None:
                total += 1
    return total


def _parse_package_lock(text: str, detail: str) -> list[_Parsed]:
    try:
        doc = json.loads(text)
    except (ValueError, RecursionError) as e:
        raise UnsupportedFormat(f"{detail}: not readable JSON ({type(e).__name__})") from e
    if not isinstance(doc, dict) or not ({"lockfileVersion", "packages", "dependencies"} & doc.keys()):
        raise UnsupportedFormat(f"{detail}: not an npm package-lock document")
    out: list[_Parsed] = []

    def add(name: object, entry: object, dep_names: object) -> None:
        if not isinstance(entry, dict):
            out.append((_flagged("npm", detail, len(out)), []))
            return
        version = entry.get("version")
        version = version.strip() or None if isinstance(version, str) else None
        names = list(dep_names) if isinstance(dep_names, dict) else []
        out.append((_build("npm", name, version, "version not stated in the lockfile",
                           detail, len(out)), names))

    if "packages" in doc:
        packages = doc["packages"]
        if not isinstance(packages, dict):
            _require(1)  # the placeholder counts too
            return [(_flagged("npm", detail, 0), [])]
        _require(len(packages) - ("" in packages))
        for key, entry in packages.items():
            if key == "":
                continue  # the project itself, not a dependency
            name = _npm_name(key, entry) if isinstance(entry, dict) else None
            add(name, entry, entry.get("dependencies") if isinstance(entry, dict) else None)
    elif "dependencies" in doc:
        # lockfile v1: packages nest under "dependencies"; "requires" lists the deps.
        # Iterative walk so nesting depth cannot exhaust the stack.
        if not isinstance(doc["dependencies"], dict):
            _require(1)  # the placeholder counts too
            return [(_flagged("npm", detail, 0), [])]
        _require(_count_nested(doc["dependencies"]))
        stack = list(reversed(doc["dependencies"].items()))
        while stack:
            name, entry = stack.pop()
            add(name, entry, entry.get("requires") if isinstance(entry, dict) else None)
            nested = entry.get("dependencies") if isinstance(entry, dict) else None
            if isinstance(nested, dict):
                stack.extend(reversed(nested.items()))
            elif nested is not None:
                out.append((_flagged("npm", detail, len(out)), []))
    return out


# Cargo.lock

def _parse_cargo_lock(text: str, detail: str) -> list[_Parsed]:
    try:
        doc = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, RecursionError) as e:
        raise UnsupportedFormat(f"{detail}: not readable TOML ({type(e).__name__})") from e
    if not ({"package", "version"} & doc.keys()):
        raise UnsupportedFormat(f"{detail}: not a Cargo.lock document")
    packages = doc.get("package", [])
    if not isinstance(packages, list):
        _require(1)
        return [(_flagged("cargo", detail, 0), [])]
    _require(len(packages))
    out: list[_Parsed] = []
    for entry in packages:
        if not isinstance(entry, dict):
            out.append((_flagged("cargo", detail, len(out)), []))
            continue
        version = _str(entry.get("version"))
        # entries read "name", "name version" or "name version (source)"
        raw_deps = entry.get("dependencies")
        deps = [d.split()[0] for d in raw_deps if isinstance(d, str) and d.strip()] \
            if isinstance(raw_deps, list) else []
        out.append((_build("cargo", entry.get("name"), version,
                           "version not stated in the lockfile", detail, len(out)), deps))
    return out
