import re
from dataclasses import dataclass

from fda_sbom.model import Component, Origin, SupportLevel, UnknownInfo, Reason

UNKNOWN = "unknown"


@dataclass
class Conflict:
    component_id: str
    versions: dict[str, str]  # version -> source detail


def _squash(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


def _name_from_identifier(value: str) -> str | None:
    """Product name from a purl or CPE string, None if value is neither."""
    v = value.strip()
    if v.lower().startswith("pkg:"):
        path = v[4:].split("?")[0].split("#")[0]
        path = path.split("@")[0]
        return path.rsplit("/", 1)[-1] or None
    if v.lower().startswith("cpe:2.3:"):
        parts = v.split(":")
        return parts[4] if len(parts) > 4 and parts[4] else None
    if v.lower().startswith("cpe:/"):
        parts = v[5:].split(":")
        return parts[1] if len(parts) > 1 and parts[1] else None
    return None


def identity_key(name: str, producer: str | None, identifiers: list[str]) -> str:
    # producer is accepted for the interface but not part of the key: sources
    # often omit it, and including it would split one component into two.
    for ident in identifiers:
        found = _name_from_identifier(ident)
        if found:
            return _squash(found)
    return _squash(_name_from_identifier(name) or name)


def _dedupe(items: list) -> list:
    out: list = []
    for item in items:
        if item not in out:
            out.append(item)
    return out


def _merge_status(statuses: list[str]) -> str:
    # a failure is never hidden by another source's success
    if "failed" in statuses:
        return "failed"
    if "ok" in statuses:
        return "ok"
    return "not_run"


def _merge_group(key: str, group: list[Component]) -> tuple[Component, Conflict | None]:
    first = group[0]
    out = first.model_copy(deep=True)
    out.id = key

    for c in group[1:]:
        if out.producer is None and c.producer is not None:
            out.producer = c.producer
        if out.origin == Origin.unknown:
            out.origin = c.origin
        if out.support_level == SupportLevel.unknown:
            out.support_level = c.support_level
        if out.end_of_support is None:
            out.end_of_support = c.end_of_support
    out.identifiers = _dedupe([i for c in group for i in c.identifiers])
    out.hashes = _dedupe([h for c in group for h in c.hashes])
    out.licenses = _dedupe([x for c in group for x in c.licenses])
    out.depends_on = _dedupe([d for c in group for d in c.depends_on])
    out.device_functions = _dedupe([f for c in group for f in c.device_functions])
    out.provenance = [p for c in group for p in c.provenance]

    seen_vulns: dict[str, object] = {}
    for c in group:
        for v in c.vulnerabilities:
            seen_vulns.setdefault(v.id, v)
    out.vulnerabilities = list(seen_vulns.values())  # type: ignore[arg-type]

    out.lookup_status = {
        k: _merge_status([c.lookup_status.get(k, "not_run") for c in group])
        for k in {k for c in group for k in c.lookup_status}
    }

    details: dict[str, list[str]] = {}
    for c in group:
        if c.version != UNKNOWN:
            details.setdefault(c.version, []).extend(p.detail for p in c.provenance)
    versions = {v: ", ".join(_dedupe(d)) for v, d in details.items()}
    conflict: Conflict | None = None
    if len(versions) == 1:
        out.version = next(iter(versions))
    elif len(versions) > 1:
        out.version = UNKNOWN
        conflict = Conflict(component_id=key, versions=versions)

    unknown_fields: dict[str, UnknownInfo] = {}
    for c in group:
        for field, info in c.unknown_fields.items():
            unknown_fields.setdefault(field, info)
    # drop reasons for fields another source filled in
    if out.version != UNKNOWN:
        unknown_fields.pop("version", None)
    if out.producer is not None:
        unknown_fields.pop("producer", None)
    if conflict:
        unknown_fields["version"] = UnknownInfo(
            reason=Reason.unknown,
            justification="conflicting versions: " + ", ".join(sorted(versions)),
        )
    out.unknown_fields = unknown_fields
    return out, conflict


def merge(components: list[Component]) -> tuple[list[Component], list[Conflict]]:
    groups: dict[str, list[Component]] = {}
    for c in components:
        groups.setdefault(identity_key(c.name, c.producer, c.identifiers), []).append(c)
    merged: list[Component] = []
    conflicts: list[Conflict] = []
    for key, group in groups.items():
        comp, conflict = _merge_group(key, group)
        merged.append(comp)
        if conflict:
            conflicts.append(conflict)
    return merged, conflicts
