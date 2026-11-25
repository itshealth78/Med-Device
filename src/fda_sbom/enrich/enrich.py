from datetime import date

from fda_sbom.enrich.clients import (
    VULN_ID_PATTERN,
    KevClient,
    SupportClient,
    VulnClient,
    split_purl_version,
    support_slug,
)
from fda_sbom.model import MAX_VULNS_PER_COMPONENT, Component, Reason, UnknownInfo, Vulnerability

_NO_IDENTIFIER = "no package identifier available for vulnerability lookup"
_IDS_DROPPED = ("vulnerability identifier(s) from the lookup service did not match "
                "the expected format and were discarded")
_VERSION_DIFFERS = "purl version differs from component version; results are for the component version"
_TRUNCATED = (f"more than {MAX_VULNS_PER_COMPONENT} vulnerabilities were found; "
              "the rest were not kept")
MAX_ALIASES = 20  # aliases kept per vulnerability
_NO_OSV_DATA = "OSV has no data for this package type"
_NO_PRODUCT = "no known product mapping for support status"

# purl types of language libraries: a name match against endoflife.date products would be a coincidence
_LIBRARY_PURL_TYPES = {"npm", "pypi", "cargo", "maven", "golang", "nuget", "gem", "composer",
                       "cocoapods", "hex", "pub"}


# purl types OSV answers for, from the ecosystems on https://google.github.io/osv.dev/data/ (PyPI, npm, Maven,
# crates.io, Go, NuGet, RubyGems, Packagist, Hex, Pub). OSV also lists distro ecosystems (Debian, Alpine, Red Hat):
# those purl types only count with a `distro` qualifier, since the distro release picks the advisory feed.
# Any other type (generic, github, ...) gets an empty answer from OSV that must never read as "no vulnerabilities".
_OSV_PURL_TYPES = frozenset({"pypi", "npm", "maven", "cargo", "golang", "nuget", "gem", "composer", "hex", "pub"})
_OSV_DISTRO_PURL_TYPES = frozenset({"deb", "apk", "rpm"})


def _is_purl(identifier: str) -> bool:
    return identifier[:4].lower() == "pkg:"  # scheme and type are case-insensitive per the purl spec


def _support_allowed(c: Component) -> bool:
    for i in c.identifiers:
        if _is_purl(i) and i[4:].split("/", 1)[0].lower() in _LIBRARY_PURL_TYPES:
            return False
    return support_slug(c.name) is not None


def _osv_covers(purl: str) -> bool:
    rest = purl[4:].split("#", 1)[0]
    kind = rest.split("/", 1)[0].lower()
    if kind in _OSV_PURL_TYPES:
        return True
    if kind in _OSV_DISTRO_PURL_TYPES:
        query = rest.partition("?")[2]
        return any(pair.partition("=")[0].lower() == "distro" and pair.partition("=")[2]
                   for pair in query.split("&"))
    return False


def _purls(component: Component) -> list[str]:
    return [i for i in component.identifiers if _is_purl(i)]


def _osv_purl(component: Component) -> str | None:
    # OSV needs an ecosystem, which only a purl of a covered type carries; CPEs and names are never guessed.
    return next((p for p in _purls(component) if _osv_covers(p)), None)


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
        except Exception:  # one component's failure must not stop the run; never echo str(exc)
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
                _enrich_support(c, support)
        result.append(c)
    return result


def _enrich_support(c: Component, support: SupportClient) -> None:
    if not _support_allowed(c):
        c.lookup_status["support"] = "not_run"
        c.unknown_fields["support_lookup"] = UnknownInfo(reason=Reason.unknown,
                                                         justification=_NO_PRODUCT)
        return
    try:
        info = support.lookup(c.name, c.version)
    except Exception:  # never echo str(exc)
        c.lookup_status["support"] = "failed"
        return
    c.unknown_fields.pop("support_lookup", None)
    if info is not None:
        c.support_level = info.level
        c.end_of_support = info.end_of_support
    c.lookup_status["support"] = "ok"


def _enrich_vulns(c: Component, vuln: VulnClient, kev_lookup, today: date) -> None:
    purl = _osv_purl(c)
    if purl is None:  # nothing OSV can answer for: not covered, and never an empty "clean" success
        c.lookup_status["vuln"] = "not_run"
        c.unknown_fields["vuln_lookup"] = UnknownInfo(
            reason=Reason.unknown, justification=_NO_OSV_DATA if _purls(c) else _NO_IDENTIFIER)
        return
    try:
        records = vuln.lookup(purl, c.version)
    except Exception:  # never echo str(exc)
        c.lookup_status["vuln"] = "failed"
        return
    dropped = 0
    fresh: list[Vulnerability] = []  # new to this component; bounded by the response size cap
    complete = True
    known = {v.id: i for i, v in enumerate(c.vulnerabilities)}
    fresh_at: dict[str, int] = {}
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
        aliases = [a for a in dict.fromkeys(valid) if a != record.id][:MAX_ALIASES]
        new = Vulnerability(id=record.id, source=record.source, in_kev=in_kev, looked_up_on=today,
                            aliases=aliases)
        if record.id in known:
            old = c.vulnerabilities[known[record.id]]
            c.vulnerabilities[known[record.id]] = new.model_copy(
                update={"customer_rationale": old.customer_rationale,
                        "in_kev": in_kev or old.in_kev})
        elif record.id in fresh_at:  # the same id twice in one feed: one entry, KEV if either is
            old_new = fresh[fresh_at[record.id]]
            fresh[fresh_at[record.id]] = new.model_copy(update={"in_kev": in_kev or old_new.in_kev})
        else:
            fresh_at[record.id] = len(fresh)
            fresh.append(new)
    # Memory and result size must not grow with a noisy or hostile feed: keep at most
    # MAX_VULNS_PER_COMPONENT, and when something must go, never a known-exploited entry
    # before a plain one (stable sort: feed order within each group).
    fresh.sort(key=lambda v: not v.in_kev)
    room = max(MAX_VULNS_PER_COMPONENT - len(c.vulnerabilities), 0)
    truncated = len(fresh) > room
    c.vulnerabilities += fresh[:room]
    purl_version = split_purl_version(purl)[1]
    if purl_version is not None and purl_version != c.version:
        c.unknown_fields["vuln_lookup"] = UnknownInfo(reason=Reason.unknown,
                                                      justification=_VERSION_DIFFERS)
    else:
        c.unknown_fields.pop("vuln_lookup", None)
    if truncated:
        c.unknown_fields["vulns_truncated"] = UnknownInfo(reason=Reason.unknown, justification=_TRUNCATED)
    else:
        c.unknown_fields.pop("vulns_truncated", None)
    if dropped:
        c.unknown_fields["vuln_ids_dropped"] = UnknownInfo(
            reason=Reason.unknown, justification=f"{dropped} {_IDS_DROPPED}")
    else:
        c.unknown_fields.pop("vuln_ids_dropped", None)
    # No vulnerabilities means KEV is never consulted; its failure only matters when something was found.
    c.lookup_status["vuln"] = "ok" if complete else "failed"
