from datetime import date

from fda_sbom.enrich.clients import (
    VULN_ID_PATTERN,
    KevClient,
    LookupFailed,
    SupportClient,
    VulnClient,
)
from fda_sbom.model import Component, Reason, UnknownInfo, Vulnerability

_NO_IDENTIFIER = "no package identifier available for vulnerability lookup"
_IDS_DROPPED = ("vulnerability identifier(s) from the lookup service did not match "
                "the expected format and were discarded")


def _purl(component: Component) -> str | None:
    # OSV needs an ecosystem, which only a purl carries; CPEs and names are never guessed into one.
    return next((i for i in component.identifiers if i.startswith("pkg:")), None)


def enrich(components: list[Component], vuln: VulnClient, kev: KevClient,
           support: SupportClient, today: date) -> list[Component]:
    """Return new components with vulnerabilities and support status attached.
    A failed lookup sets that status to "failed" and never looks like an empty
    success. Statuses already "ok" keep their data."""
    kev_failed = False  # one failed KEV fetch is not retried per component within a run

    def kev_lookup(ids: list[str]) -> bool | None:
        nonlocal kev_failed
        if kev_failed:
            return None
        try:
            return any(kev.is_known_exploited(i) for i in ids)
        except LookupFailed:
            kev_failed = True
            return None

    result = []
    for original in components:
        c = original.model_copy(deep=True)
        status = c.lookup_status
        if c.version == "unknown":
            for key in ("vuln", "support"):
                if status.get(key) != "ok":
                    status[key] = "not_run"
        else:
            if status.get("vuln") != "ok":
                _enrich_vulns(c, vuln, kev_lookup, today)
            if status.get("support") != "ok":
                try:
                    info = support.lookup(c.name, c.version)
                except LookupFailed:
                    status["support"] = "failed"
                else:
                    if info is not None:
                        c.support_level = info.level
                        c.end_of_support = info.end_of_support
                    status["support"] = "ok"
        result.append(c)
    return result


def _enrich_vulns(c: Component, vuln: VulnClient, kev_lookup, today: date) -> None:
    purl = _purl(c)
    if purl is None:
        c.lookup_status["vuln"] = "not_run"
        c.unknown_fields["vuln_lookup"] = UnknownInfo(reason=Reason.unknown,
                                                      justification=_NO_IDENTIFIER)
        return
    try:
        records = vuln.lookup(purl, c.version)
    except LookupFailed:
        c.lookup_status["vuln"] = "failed"
        return
    dropped = 0
    complete = True
    known = {v.id: i for i, v in enumerate(c.vulnerabilities)}
    for record in records:
        ids = [record.id, *record.aliases]
        valid = [i for i in ids if VULN_ID_PATTERN.match(i)]
        dropped += len(ids) - len(valid)
        if not VULN_ID_PATTERN.match(record.id):
            continue
        in_kev = kev_lookup(valid)
        if in_kev is None:
            complete = False
            in_kev = False
        new = Vulnerability(id=record.id, source=record.source, in_kev=in_kev, looked_up_on=today)
        if record.id in known:
            old = c.vulnerabilities[known[record.id]]
            c.vulnerabilities[known[record.id]] = new.model_copy(
                update={"customer_rationale": old.customer_rationale,
                        "in_kev": in_kev or old.in_kev})
        else:
            known[record.id] = len(c.vulnerabilities)
            c.vulnerabilities.append(new)
    c.unknown_fields.pop("vuln_lookup", None)
    if dropped:
        c.unknown_fields["vuln_ids_dropped"] = UnknownInfo(
            reason=Reason.unknown, justification=f"{dropped} {_IDS_DROPPED}")
    else:
        c.unknown_fields.pop("vuln_ids_dropped", None)
    # No vulnerabilities means KEV is never consulted; its failure only matters when something was found.
    c.lookup_status["vuln"] = "ok" if complete else "failed"
