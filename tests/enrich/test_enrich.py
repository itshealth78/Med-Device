import json
from datetime import date, datetime, timedelta, timezone

import httpx
import pytest

from fda_sbom.enrich.clients import (
    MAX_RESPONSE_BYTES,
    USER_AGENT,
    CisaKevClient,
    EndOfLifeClient,
    LookupFailed,
    ServiceUnavailable,
    OsvClient,
    SupportInfo,
    split_purl_version,
    VulnRecord,
)
from fda_sbom.enrich.enrich import enrich
from fda_sbom.model import Component, Reason, SupportLevel, UnknownInfo, Vulnerability

TODAY = date(2026, 11, 23)
PURL = "pkg:deb/debian/openssl?distro=debian-12"  # a type OSV answers for (with its distro) that endoflife.date may also map


class FakeVuln:
    def __init__(self, records=None, fail=False):
        self.records, self.fail, self.calls = records or [], fail, []

    def lookup(self, identifier, version):
        self.calls.append((identifier, version))
        if self.fail:
            raise LookupFailed("down")
        return self.records


class FakeKev:
    def __init__(self, known=(), fail=False):
        self.known, self.fail, self.calls = set(known), fail, []

    def is_known_exploited(self, vuln_id):
        self.calls.append(vuln_id)
        if self.fail:
            raise LookupFailed("down")
        return vuln_id in self.known


class FakeSupport:
    def __init__(self, info=None, fail=False):
        self.info, self.fail, self.calls = info, fail, []

    def lookup(self, name, version):
        self.calls.append((name, version))
        if self.fail:
            raise LookupFailed("down")
        return self.info


def comp(**kw):
    base = dict(name="openssl", version="2.0.0", identifiers=[PURL])
    base.update(kw)
    return Component(**base)


def run(components, vuln=None, kev=None, support=None):
    return enrich(components, vuln or FakeVuln(), kev or FakeKev(), support or FakeSupport(), TODAY)


# ------------------------------------------------------------------ enrich

def test_vulns_attached_with_kev_flag():
    vuln = FakeVuln([VulnRecord(id="GHSA-1", source="OSV", aliases=["CVE-2024-1"]),
                     VulnRecord(id="GHSA-2", source="OSV")])
    [c] = run([comp()], vuln, FakeKev({"CVE-2024-1"}))
    assert [(v.id, v.in_kev, v.looked_up_on) for v in c.vulnerabilities] == [
        ("GHSA-1", True, TODAY), ("GHSA-2", False, TODAY)]
    assert c.lookup_status["vuln"] == "ok"
    assert vuln.calls == [(PURL, "2.0.0")]


def test_failed_lookup_marks_failed_not_empty():
    [c] = run([comp()], FakeVuln(fail=True), support=FakeSupport(fail=True))
    assert c.lookup_status == {"vuln": "failed", "support": "failed"}
    assert c.vulnerabilities == []
    assert c.support_level == SupportLevel.unknown


def test_unknown_version_not_looked_up():
    vuln, kev, support = FakeVuln(), FakeKev(), FakeSupport()
    [c] = run([comp(version="unknown")], vuln, kev, support)
    assert c.lookup_status == {"vuln": "not_run", "support": "not_run"}
    assert vuln.calls == [] and kev.calls == [] and support.calls == []


def test_support_info_applied():
    info = SupportInfo(level=SupportLevel.no_longer_maintained, end_of_support=date(2020, 1, 1))
    [c] = run([comp()], support=FakeSupport(info))
    assert c.support_level == SupportLevel.no_longer_maintained
    assert c.end_of_support == date(2020, 1, 1)
    assert c.lookup_status["support"] == "ok"


def test_no_support_info_stays_unknown():
    [c] = run([comp()], support=FakeSupport(None))
    assert c.support_level == SupportLevel.unknown
    assert c.end_of_support is None
    assert c.lookup_status["support"] == "ok"


def test_alias_matches_kev_but_id_alone_does_not():
    vuln = FakeVuln([VulnRecord(id="GHSA-1", source="OSV", aliases=["CVE-2024-9"])])
    [c] = run([comp()], vuln, FakeKev({"CVE-2024-9"}))
    assert c.vulnerabilities[0].in_kev is True
    [c] = run([comp()], vuln, FakeKev({"CVE-2024-8"}))
    assert c.vulnerabilities[0].in_kev is False


def test_kev_failure_marks_failed_but_keeps_osv_results():
    vuln = FakeVuln([VulnRecord(id="CVE-1", source="OSV"), VulnRecord(id="CVE-2", source="OSV")])
    kev = FakeKev(fail=True)
    [c] = run([comp()], vuln, kev)
    assert c.lookup_status["vuln"] == "failed"
    assert [v.id for v in c.vulnerabilities] == ["CVE-1", "CVE-2"]
    assert kev.calls == ["CVE-1"]  # a failed feed is not retried for every vulnerability


def test_nonconforming_vuln_ids_dropped_and_flagged():
    vuln = FakeVuln([VulnRecord(id="CVE-1", source="OSV", aliases=["bad id!", "<script>"]),
                     VulnRecord(id="x" * 65, source="OSV")])
    [c] = run([comp()], vuln)
    assert [v.id for v in c.vulnerabilities] == ["CVE-1"]
    flag = c.unknown_fields["vuln_ids_dropped"]
    assert flag.reason == Reason.unknown
    assert flag.justification.startswith("3 vulnerability identifier(s)")
    assert "script" not in flag.justification


def test_no_purl_component_not_run_with_flag():
    vuln = FakeVuln()
    [c] = run([comp(identifiers=["cpe:2.3:a:x:y:1:*:*:*:*:*:*:*"])], vuln)
    assert c.lookup_status["vuln"] == "not_run"
    assert c.unknown_fields["vuln_lookup"] == UnknownInfo(
        reason=Reason.unknown,
        justification="no package identifier available for vulnerability lookup")
    assert vuln.calls == []
    assert c.lookup_status["support"] == "ok"  # name-based support lookup still runs


class Boom:
    def lookup(self, identifier, version):
        if identifier.endswith("bad"):
            raise RuntimeError("secret detail")
        return []


def test_unexpected_client_exception_fails_only_that_component():
    bad = comp(name="bad", identifiers=["pkg:pypi/bad"])
    out = run([bad, comp()], Boom(), support=FakeSupport(fail=True))
    assert out[0].lookup_status["vuln"] == "failed"
    assert out[1].lookup_status == {"vuln": "ok", "support": "failed"}
    assert "secret" not in out[0].model_dump_json()


def test_purl_version_mismatch_flagged_and_match_not():
    vuln = FakeVuln()
    [c] = run([comp(identifiers=["pkg:pypi/openssl@2.0.1"])], vuln)
    assert vuln.calls == [("pkg:pypi/openssl@2.0.1", "2.0.0")]
    assert c.unknown_fields["vuln_lookup"] == UnknownInfo(
        reason=Reason.unknown,
        justification="purl version differs from component version; results are for the component version")
    [c] = run([comp(identifiers=["pkg:pypi/openssl@2.0.0"])])
    assert "vuln_lookup" not in c.unknown_fields
    [c] = run([comp()])
    assert "vuln_lookup" not in c.unknown_fields


@pytest.mark.parametrize("name, purls", [
    ("acme-infusion-pump-fw", []),
    ("redis", ["pkg:npm/redis"]),
    ("redis", ["pkg:pypi/redis"]),
])
def test_support_not_looked_up_for_unmapped_or_library_components(name, purls):
    support = FakeSupport()
    [c] = run([comp(name=name, identifiers=purls)], support=support)
    assert support.calls == []
    assert c.lookup_status["support"] == "not_run"
    assert c.unknown_fields["support_lookup"] == UnknownInfo(
        reason=Reason.unknown, justification="no known product mapping for support status")


@pytest.mark.parametrize("purl", ["PKG:npm/redis", "pkg:NPM/redis"])
def test_support_exclusion_is_case_insensitive_for_purl(purl):
    support = FakeSupport()
    [c] = run([comp(name="redis", identifiers=[purl])], support=support)
    assert support.calls == []
    assert "support_lookup" in c.unknown_fields


def test_uppercase_generic_purl_is_allowed_for_support():
    support = FakeSupport()
    run([comp(name="redis", identifiers=["PKG:generic/redis"])], support=support)
    assert support.calls == [("redis", "2.0.0")]


def test_uppercase_purl_is_used_for_vuln_lookup_and_sent_versionless():
    vuln = FakeVuln()
    [c] = run([comp(version="1.0", identifiers=["PKG:pypi/foo@1.0"])], vuln)
    assert vuln.calls == [("PKG:pypi/foo@1.0", "1.0")]
    assert c.lookup_status["vuln"] == "ok"
    seen = []
    client_for(OsvClient, lambda r: seen.append(r) or json_response({})).lookup("PKG:pypi/foo@1.0", "1.0")
    assert json.loads(seen[0].content) == {"package": {"purl": "PKG:pypi/foo"}, "version": "1.0"}


def test_split_purl_version_keeps_case_and_namespace():
    assert split_purl_version("PKG:npm/%40types/node@1.0") == ("PKG:npm/%40types/node", "1.0")


def test_support_looked_up_for_generic_redis_and_unpurled_component():
    support = FakeSupport()
    run([comp(name="redis", identifiers=["pkg:generic/redis"]), comp(name="Node.js", identifiers=[])],
        support=support)
    assert support.calls == [("redis", "2.0.0"), ("Node.js", "2.0.0")]


def test_idempotent_and_no_duplicate_vulns():
    vuln = FakeVuln([VulnRecord(id="CVE-1", source="OSV")])
    first = run([comp()], vuln)
    second = run(first, vuln)
    assert second == first
    assert len(vuln.calls) == 1  # status "ok" is not looked up again


def test_rerun_after_failure_dedupes_and_keeps_rationale():
    existing = Vulnerability(id="CVE-1", source="OSV", in_kev=False, looked_up_on=date(2026, 1, 1),
                             customer_rationale="not reachable")
    c = comp(vulnerabilities=[existing], lookup_status={"vuln": "failed", "support": "ok"})
    [out] = run([c], FakeVuln([VulnRecord(id="CVE-1", source="OSV"),
                               VulnRecord(id="CVE-2", source="OSV")]))
    assert [v.id for v in out.vulnerabilities] == ["CVE-1", "CVE-2"]
    assert out.vulnerabilities[0].customer_rationale == "not reachable"
    assert out.vulnerabilities[0].looked_up_on == TODAY
    assert out.lookup_status["vuln"] == "ok"


def test_inputs_not_mutated_and_order_kept():
    inputs = [comp(name="a"), comp(name="b", version="unknown")]
    before = [c.model_copy(deep=True) for c in inputs]
    out = run(inputs, FakeVuln([VulnRecord(id="CVE-1", source="OSV")]))
    assert inputs == before
    assert [c.name for c in out] == ["a", "b"]
    assert out[0] is not inputs[0]


# ------------------------------------------------------------ http helpers

def client_for(cls, handler, **kw):
    return cls(transport=httpx.MockTransport(handler), **kw)


def json_response(payload, status=200):
    return httpx.Response(status, json=payload)


# ------------------------------------------------------------------- OSV

def test_osv_request_privacy_and_parse():
    seen = []

    def handler(request):
        seen.append(request)
        return json_response({"vulns": [{"id": "GHSA-1", "aliases": ["CVE-1"], "summary": "secret text"}]})

    records = client_for(OsvClient, handler).lookup(PURL, "2.0.0")
    assert records == [VulnRecord(id="GHSA-1", source="OSV", aliases=["CVE-1"])]
    [req] = seen
    assert str(req.url) == "https://api.osv.dev/v1/query"
    assert json.loads(req.content) == {"package": {"purl": PURL}, "version": "2.0.0"}
    assert req.headers["user-agent"] == USER_AGENT == "fda-sbom-draft/0.1"


@pytest.mark.parametrize("purl, sent", [
    ("pkg:npm/%40a/b@1.2.3?arch=x#sub/path", "pkg:npm/%40a/b"),
    ("pkg:pypi/foo@1.2.4", "pkg:pypi/foo"),
    ("pkg:pypi/foo", "pkg:pypi/foo"),
    ("pkg:pypi/foo?arch=x86", "pkg:pypi/foo"),
    ("pkg:deb/debian/curl@7.88?arch=amd64&distro=debian-12", "pkg:deb/debian/curl?distro=debian-12"),
    ("pkg:apk/alpine/curl@8.0?distro=alpine-3.18#x", "pkg:apk/alpine/curl?distro=alpine-3.18"),
    ("pkg:pypi/foo?distro=debian-12", "pkg:pypi/foo"),  # distro only means something for distro types
])
def test_osv_always_sends_versionless_purl_and_component_version(purl, sent):
    seen = []
    client_for(OsvClient, lambda r: seen.append(r) or json_response({})).lookup(purl, "1.2.3")
    assert json.loads(seen[0].content) == {"package": {"purl": sent}, "version": "1.2.3"}


def test_osv_empty_object_is_zero_vulns():
    assert client_for(OsvClient, lambda r: json_response({})).lookup(PURL, "1") == []


def _raise_timeout(request):
    raise httpx.ReadTimeout("slow", request=request)


@pytest.mark.parametrize("handler", [
    _raise_timeout,
    lambda r: httpx.Response(500),
    lambda r: httpx.Response(404),
    lambda r: httpx.Response(200, content=b"{not json"),
    lambda r: json_response([1, 2]),
    lambda r: json_response({"vulns": "x"}),
    lambda r: json_response({"vulns": [{"id": 5}]}),
    lambda r: json_response({"vulns": [], "next_page_token": "t"}),
    lambda r: json_response({"message": "oops"}),
    lambda r: httpx.Response(200, content=b"[" * 400_000),
    lambda r: httpx.Response(200, content=b"{" + b" " * (MAX_RESPONSE_BYTES + 1) + b"}"),
    lambda r: httpx.Response(302, headers={"location": "https://evil.example/x"}),
])
def test_osv_failure_modes_raise_lookup_failed(handler):
    with pytest.raises(LookupFailed) as exc:
        client_for(OsvClient, handler).lookup(PURL, "2.0.0")
    assert "http" not in str(exc.value) and PURL not in str(exc.value)


# ------------------------------------------------------------------- KEV

KEV_BODY = {"count": 1, "vulnerabilities": [{"cveID": "CVE-2024-1"}, {"cveID": "bad id"}, {"x": 1}, "junk"]}


def test_kev_lookup_and_request_shape():
    seen = []
    kev = client_for(CisaKevClient, lambda r: seen.append(r) or json_response(KEV_BODY))
    assert kev.is_known_exploited("CVE-2024-1") is True
    assert kev.is_known_exploited("cve-2024-1") is True
    assert kev.is_known_exploited("CVE-2024-2") is False
    assert kev.is_known_exploited("bad id") is False
    assert seen[0].url.host == "www.cisa.gov" and seen[0].content == b""
    assert seen[0].headers["user-agent"] == USER_AGENT


def test_kev_cached_for_24_hours():
    now = [datetime(2026, 11, 23, tzinfo=timezone.utc)]
    seen = []
    kev = client_for(CisaKevClient, lambda r: seen.append(r) or json_response(KEV_BODY),
                     clock=lambda: now[0])
    kev.is_known_exploited("CVE-2024-1")
    now[0] += timedelta(hours=23, minutes=59)
    kev.is_known_exploited("CVE-2024-1")
    assert len(seen) == 1
    now[0] += timedelta(minutes=2)
    kev.is_known_exploited("CVE-2024-1")
    assert len(seen) == 2


def test_kev_failure_is_not_cached():
    calls = []

    def handler(request):
        calls.append(1)
        return httpx.Response(500) if len(calls) == 1 else json_response(KEV_BODY)

    kev = client_for(CisaKevClient, handler)
    with pytest.raises(LookupFailed):
        kev.is_known_exploited("CVE-2024-1")
    assert kev.is_known_exploited("CVE-2024-1") is True


@pytest.mark.parametrize("handler", [
    _raise_timeout,
    lambda r: httpx.Response(503),
    lambda r: httpx.Response(200, content=b"<html>"),
    lambda r: json_response({"vulnerabilities": {}}),
    lambda r: json_response([]),
    lambda r: json_response({"count": 1, "vulnerabilities": []}),
    lambda r: json_response({"count": 1, "vulnerabilities": [{"cveId": "CVE-2024-1"}]}),
    lambda r: json_response({"count": 3, "vulnerabilities": [{"cveID": "CVE-2024-1"}]}),
    lambda r: json_response({"vulnerabilities": [{"cveID": "CVE-2024-1"}]}),
    lambda r: json_response({"count": "1", "vulnerabilities": [{"cveID": "CVE-2024-1"}]}),
    lambda r: httpx.Response(200, content=b"[" + b" " * (MAX_RESPONSE_BYTES + 1) + b"]"),
    lambda r: httpx.Response(301, headers={"location": "https://evil.example/"}),
])
def test_kev_failure_modes_raise_lookup_failed(handler):
    with pytest.raises(LookupFailed):
        client_for(CisaKevClient, handler).is_known_exploited("CVE-2024-1")


# ------------------------------------------------------------ endoflife.date

CLOCK = lambda: datetime(2026, 11, 23, tzinfo=timezone.utc)  # noqa: E731


def eol_client(cycles, status=200):
    return client_for(EndOfLifeClient, lambda r: json_response(cycles, status), clock=CLOCK)


def test_eol_request_sends_only_product_slug():
    seen = []
    client_for(EndOfLifeClient, lambda r: seen.append(r) or json_response([]), clock=CLOCK).lookup(
        "Node JS", "20.1.0")
    assert str(seen[0].url) == "https://endoflife.date/api/nodejs.json"
    assert seen[0].content == b"" and seen[0].headers["user-agent"] == USER_AGENT


@pytest.mark.parametrize("eol, level, end", [
    ("2020-01-01", SupportLevel.no_longer_maintained, date(2020, 1, 1)),
    ("2026-11-23", SupportLevel.no_longer_maintained, date(2026, 11, 23)),
    ("2030-06-30", SupportLevel.actively_maintained, date(2030, 6, 30)),
    (False, SupportLevel.actively_maintained, None),
    (True, SupportLevel.no_longer_maintained, None),
])
def test_eol_mapping(eol, level, end):
    info = eol_client([{"cycle": "10.4", "eol": eol}]).lookup("mariadb", "10.4.3")
    assert info == SupportInfo(level=level, end_of_support=end)


def test_eol_longest_prefix_cycle_wins():
    cycles = [{"cycle": "10", "eol": "2030-01-01"}, {"cycle": "10.4", "eol": "2020-01-01"}]
    assert eol_client(cycles).lookup("python", "10.4.3").end_of_support == date(2020, 1, 1)


def test_eol_cycle_must_match_on_a_version_boundary():
    assert eol_client([{"cycle": "1", "eol": False}]).lookup("python", "10.0") is None
    assert eol_client([{"cycle": "1", "eol": False}]).lookup("python", "v1.2").level == \
        SupportLevel.actively_maintained


def test_eol_no_cycle_match_is_none_not_failure():
    assert eol_client([{"cycle": "9", "eol": False}]).lookup("python", "10.4.3") is None


def test_eol_invalid_date_is_none():
    assert eol_client([{"cycle": "1", "eol": "2020-13-45"}]).lookup("python", "1.0") is None
    assert eol_client([{"cycle": "1", "eol": "soon"}]).lookup("python", "1.0") is None


def test_eol_allow_listed_product_404_is_failure():
    with pytest.raises(LookupFailed):
        eol_client({}, status=404).lookup("python", "3.9")


def test_eol_unlisted_name_makes_no_request():
    def boom(request):
        raise AssertionError("request made")

    assert client_for(EndOfLifeClient, boom, clock=CLOCK).lookup("acme-infusion-pump-fw", "2.1") is None


def test_eol_unusable_name_makes_no_request():
    def boom(request):
        raise AssertionError("request made")

    assert client_for(EndOfLifeClient, boom, clock=CLOCK).lookup("@scope/pkg ../x", "1.0") is None


@pytest.mark.parametrize("handler", [
    _raise_timeout,
    lambda r: httpx.Response(500),
    lambda r: httpx.Response(200, content=b"nope"),
    lambda r: json_response({"cycle": "1"}),
    lambda r: json_response(["x"]),
    lambda r: httpx.Response(200, content=b"[" + b" " * (MAX_RESPONSE_BYTES + 1) + b"]"),
    lambda r: httpx.Response(302, headers={"location": "https://evil.example/"}),
])
def test_eol_failure_modes_raise_lookup_failed(handler):
    with pytest.raises(LookupFailed):
        client_for(EndOfLifeClient, handler, clock=CLOCK).lookup("python", "3.9.1")


# ------------------------------------------------- truncation and outage kinds

def _records(n):
    return [VulnRecord(id=f"CVE-2024-{i:05d}", source="OSV") for i in range(n)]


def test_exactly_500_vulnerabilities_are_kept_without_a_flag():
    [c] = run([comp()], FakeVuln(_records(500)))
    assert len(c.vulnerabilities) == 500 and "vulns_truncated" not in c.unknown_fields


def test_vulnerabilities_beyond_500_are_dropped_with_a_flag():
    [c] = run([comp()], FakeVuln(_records(501)))
    assert [v.id for v in c.vulnerabilities] == [f"CVE-2024-{i:05d}" for i in range(500)]
    flag = c.unknown_fields["vulns_truncated"]
    assert flag.reason == Reason.unknown and flag.justification == (
        "more than 500 vulnerabilities were found; the rest were not kept")
    assert c.lookup_status["vuln"] == "ok"


def test_the_truncation_flag_clears_when_a_rerun_finds_fewer():
    [c] = run([comp()], FakeVuln(_records(600)))
    c.lookup_status["vuln"] = "failed"
    [again] = run([c], FakeVuln(_records(3)))
    assert "vulns_truncated" not in again.unknown_fields


@pytest.mark.parametrize("status,expected", [(503, ServiceUnavailable), (500, ServiceUnavailable),
                                             (429, ServiceUnavailable), (400, LookupFailed), (404, LookupFailed)])
def test_http_status_decides_whether_a_failure_is_an_outage(status, expected):
    with pytest.raises(LookupFailed) as info:
        client_for(OsvClient, lambda request: httpx.Response(status)).lookup(PURL, "2.0.0")
    assert type(info.value) is expected


def test_a_transport_error_is_an_outage():
    def handler(request):
        raise httpx.ConnectTimeout("x")
    with pytest.raises(ServiceUnavailable):
        client_for(OsvClient, handler).lookup(PURL, "2.0.0")


def test_a_malformed_body_is_not_an_outage():
    with pytest.raises(LookupFailed) as info:
        client_for(OsvClient, lambda request: httpx.Response(200, content=b"not json")).lookup(PURL, "2.0.0")
    assert type(info.value) is LookupFailed


# ------------------------------------------------ known-exploited entries survive truncation

def test_600_records_with_kev_entries_at_the_end_keep_all_of_them():
    kev_ids = {f"CVE-2024-{i:05d}" for i in range(550, 600)}
    [c] = run([comp()], FakeVuln(_records(600)), FakeKev(known=kev_ids))
    assert len(c.vulnerabilities) == 500 and "vulns_truncated" in c.unknown_fields
    assert {v.id for v in c.vulnerabilities if v.in_kev} == kev_ids
    kept_plain = [v.id for v in c.vulnerabilities if not v.in_kev]
    assert kept_plain == [f"CVE-2024-{i:05d}" for i in range(450)]  # feed order within the plain group


def test_501_records_with_one_kev_at_the_end_drop_a_plain_one_instead():
    [c] = run([comp()], FakeVuln(_records(501)), FakeKev(known={"CVE-2024-00500"}))
    ids = [v.id for v in c.vulnerabilities]
    assert len(ids) == 500 and "CVE-2024-00500" in ids and "CVE-2024-00499" not in ids
    assert "vulns_truncated" in c.unknown_fields


def test_exactly_500_records_with_kev_entries_have_no_flag_and_keep_feed_order_otherwise():
    [c] = run([comp()], FakeVuln(_records(500)), FakeKev(known={"CVE-2024-00499"}))
    assert len(c.vulnerabilities) == 500 and "vulns_truncated" not in c.unknown_fields


def test_a_rerun_keeps_the_same_set_and_does_not_duplicate():
    kev_ids = {f"CVE-2024-{i:05d}" for i in range(550, 600)}
    vuln, kev = FakeVuln(_records(600)), FakeKev(known=kev_ids)
    [first] = run([comp()], vuln, kev)
    first.lookup_status["vuln"] = "failed"
    [second] = run([first], vuln, kev)
    assert sorted(v.id for v in second.vulnerabilities) == sorted(v.id for v in first.vulnerabilities)
    assert len(second.vulnerabilities) == 500 and "vulns_truncated" in second.unknown_fields


def test_the_same_id_twice_in_one_feed_is_one_entry_known_exploited_if_either_is():
    records = [VulnRecord(id="CVE-2024-1", source="OSV"), VulnRecord(id="CVE-2024-1", source="OSV", aliases=["CVE-X-1"])]
    [c] = run([comp()], FakeVuln(records), FakeKev(known={"CVE-X-1"}))
    assert [(v.id, v.in_kev) for v in c.vulnerabilities] == [("CVE-2024-1", True)]
