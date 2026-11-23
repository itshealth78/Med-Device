"""Lookup clients for vulnerabilities (OSV), known-exploited status (CISA KEV)
and support status (endoflife.date).

Privacy: the component list is customer-confidential. OSV receives only the
package identifier (purl) and version, endoflife.date only a product slug, CISA
KEV nothing but a GET. Requests carry a generic User-Agent and never any device
or file information.

Failure rule: every network, status, size, redirect or shape problem raises
LookupFailed with a message that never contains a URL, response body or payload.
A failed lookup must never be mistaken for "nothing found".

The endpoint formats below were written from memory of the public docs and are
UNVERIFIED against the live services; parsing is defensive for that reason.
"""
import json
import re
from collections.abc import Callable
from datetime import date, datetime, timedelta, timezone
from typing import Any, Protocol

import httpx
from pydantic import BaseModel

from fda_sbom.model import SupportLevel

USER_AGENT = "fda-sbom-draft/0.1"
TIMEOUT_SECONDS = 10.0
MAX_RESPONSE_BYTES = 5 * 1024 * 1024
KEV_CACHE_TTL = timedelta(hours=24)

OSV_HOST = "api.osv.dev"
OSV_URL = "https://api.osv.dev/v1/query"
KEV_HOST = "www.cisa.gov"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EOL_HOST = "endoflife.date"
EOL_URL = "https://endoflife.date/api/{product}.json"

VULN_ID_PATTERN = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_PRODUCT_SLUG = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_ISO_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class LookupFailed(Exception):
    """A lookup could not be completed. Messages are constant: no URLs, bodies or payloads."""


class VulnRecord(BaseModel):
    id: str
    source: str
    aliases: list[str] = []  # OSV lists CVE ids here; KEV is keyed by CVE id


class SupportInfo(BaseModel):
    level: SupportLevel
    end_of_support: date | None = None


class VulnClient(Protocol):
    def lookup(self, identifier: str, version: str) -> list[VulnRecord]:
        """Raises LookupFailed."""
        ...


class KevClient(Protocol):
    def is_known_exploited(self, vuln_id: str) -> bool:
        """Raises LookupFailed when the feed cannot be obtained."""
        ...


class SupportClient(Protocol):
    def lookup(self, name: str, version: str) -> SupportInfo | None:
        """None when the product or version is not covered. Raises LookupFailed."""
        ...


def _make_http(transport: httpx.BaseTransport | None) -> httpx.Client:
    return httpx.Client(
        timeout=TIMEOUT_SECONDS,
        follow_redirects=False,
        trust_env=False,
        headers={"User-Agent": USER_AGENT},
        transport=transport,
    )


def _fetch_json(http: httpx.Client, method: str, url: str, host: str,
                payload: Any = None, not_found_ok: bool = False) -> Any:
    """Return parsed JSON, or None on a 404 when not_found_ok."""
    if httpx.URL(url).host != host:
        raise LookupFailed("host not allowed")
    try:
        with http.stream(method, url, json=payload) as response:
            if response.url.host != host:
                raise LookupFailed("host not allowed")
            if response.status_code == 404 and not_found_ok:
                return None
            if response.status_code != 200:
                raise LookupFailed("unexpected status")
            declared = response.headers.get("content-length", "")
            if declared.isdigit() and int(declared) > MAX_RESPONSE_BYTES:
                raise LookupFailed("response too large")
            body = bytearray()
            for chunk in response.iter_bytes():
                body.extend(chunk)
                if len(body) > MAX_RESPONSE_BYTES:
                    raise LookupFailed("response too large")
    except httpx.HTTPError as exc:
        raise LookupFailed(type(exc).__name__) from None
    try:
        return json.loads(bytes(body))
    except ValueError:  # includes UnicodeDecodeError and JSONDecodeError
        raise LookupFailed("invalid JSON") from None


def _purl_has_version(purl: str) -> bool:
    base = purl.split("#", 1)[0].split("?", 1)[0]
    return "@" in base.rsplit("/", 1)[-1]


class OsvClient:
    """OSV.dev: POST /v1/query with the purl (and version when the purl has none)."""

    def __init__(self, transport: httpx.BaseTransport | None = None):
        self._http = _make_http(transport)

    def lookup(self, identifier: str, version: str) -> list[VulnRecord]:
        body: dict[str, Any] = {"package": {"purl": identifier}}
        if not _purl_has_version(identifier):
            body["version"] = version
        data = _fetch_json(self._http, "POST", OSV_URL, OSV_HOST, payload=body)
        if not isinstance(data, dict):
            raise LookupFailed("unexpected response shape")
        if "next_page_token" in data:
            # More results exist than this response holds; never report a partial list as complete.
            raise LookupFailed("incomplete response")
        vulns = data.get("vulns", [])
        if not isinstance(vulns, list):
            raise LookupFailed("unexpected response shape")
        records = []
        for item in vulns:
            if not isinstance(item, dict) or not isinstance(item.get("id"), str):
                raise LookupFailed("unexpected response shape")
            aliases = item.get("aliases", [])
            if not isinstance(aliases, list) or not all(isinstance(a, str) for a in aliases):
                raise LookupFailed("unexpected response shape")
            records.append(VulnRecord(id=item["id"], source="OSV", aliases=aliases))
        return records


class CisaKevClient:
    """CISA KEV JSON feed, fetched once and cached for 24 hours. A failed fetch is
    not cached, so the next call retries."""

    def __init__(self, transport: httpx.BaseTransport | None = None,
                 clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)):
        self._http = _make_http(transport)
        self._clock = clock
        self._ids: frozenset[str] = frozenset()
        self._fetched_at: datetime | None = None

    def is_known_exploited(self, vuln_id: str) -> bool:
        now = self._clock()
        if self._fetched_at is None or now - self._fetched_at >= KEV_CACHE_TTL:
            self._ids = self._fetch()
            self._fetched_at = now
        return vuln_id.upper() in self._ids

    def _fetch(self) -> frozenset[str]:
        data = _fetch_json(self._http, "GET", KEV_URL, KEV_HOST)
        if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
            raise LookupFailed("unexpected response shape")
        ids = set()
        for entry in data["vulnerabilities"]:
            cve = entry.get("cveID") if isinstance(entry, dict) else None
            if isinstance(cve, str) and VULN_ID_PATTERN.match(cve):
                ids.add(cve.upper())
        return frozenset(ids)


def product_slug(name: str) -> str | None:
    slug = name.strip().lower().replace(" ", "-")
    return slug if _PRODUCT_SLUG.match(slug) else None


def _cycle_matches(version: str, cycle: str) -> bool:
    return version == cycle or version.startswith(cycle + ".")


def _parse_iso_date(text: str) -> date | None:
    if not _ISO_DATE.match(text):
        return None
    try:
        return date.fromisoformat(text)
    except ValueError:
        return None


class EndOfLifeClient:
    """endoflife.date: GET /api/<product>.json, a list of cycle objects. It covers
    mostly well-known products (operating systems, runtimes, major frameworks);
    most third-party libraries return 404, which is "not covered", not a failure."""

    def __init__(self, transport: httpx.BaseTransport | None = None,
                 clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)):
        self._http = _make_http(transport)
        self._clock = clock

    def lookup(self, name: str, version: str) -> SupportInfo | None:
        slug = product_slug(name)
        if slug is None:
            return None
        data = _fetch_json(self._http, "GET", EOL_URL.format(product=slug), EOL_HOST,
                           not_found_ok=True)
        if data is None:
            return None
        if not isinstance(data, list) or not all(isinstance(c, dict) for c in data):
            raise LookupFailed("unexpected response shape")
        wanted = version[1:] if re.match(r"^v\d", version) else version
        best: dict | None = None
        for cycle in data:
            text = cycle.get("cycle")
            if isinstance(text, str) and _cycle_matches(wanted, text):
                if best is None or len(text) > len(best["cycle"]):
                    best = cycle
        if best is None:
            return None
        return self._support_from(best.get("eol"))

    def _support_from(self, eol: Any) -> SupportInfo | None:
        if eol is False:
            return SupportInfo(level=SupportLevel.actively_maintained)
        if eol is True:
            return SupportInfo(level=SupportLevel.no_longer_maintained)
        if isinstance(eol, str):
            eol_date = _parse_iso_date(eol)
            if eol_date is not None:
                level = (SupportLevel.no_longer_maintained
                         if eol_date <= self._clock().date()
                         else SupportLevel.actively_maintained)
                return SupportInfo(level=level, end_of_support=eol_date)
        return None  # missing or unparseable eol: leave support unknown
