import json
from datetime import date

import pytest

from fda_sbom.enrich.clients import VulnRecord, split_purl_version
from fda_sbom.enrich.enrich import enrich
from fda_sbom.export._common import vuln_coverage
from fda_sbom.export.cyclonedx_out import to_cyclonedx
from fda_sbom.gaps import analyze, summarize
from fda_sbom.model import Component, Provenance, Confidence, SbomDocument
from fda_sbom.report import OSV_NOTE, render_report
from test_enrich import FakeKev, FakeSupport, FakeVuln

TODAY = date(2026, 11, 23)
NOT_COVERED_TYPES = ["pkg:generic/openssl@1.1.1k", "pkg:github/openssl/openssl@1.1.1k", "pkg:bitbucket/a/b@1",
                     "pkg:deb/debian/curl@7.88", "pkg:deb/debian/curl@7.88?distro=", "pkg:apk/alpine/curl@8",
                     "pkg:rpm/fedora/curl@8?arch=x86_64", "pkg:docker/library/nginx@1.25", "pkg:swid/x@1",
                     "PKG:GENERIC/openssl@1.1.1k"]
COVERED = ["pkg:pypi/flask@3.0.0", "pkg:npm/%40scope/pkg@1.0.0", "pkg:maven/org.x/y@1.0", "pkg:cargo/serde@1.0.0",
           "pkg:golang/github.com/x/y@v1.0.0", "pkg:nuget/Newtonsoft.Json@13.0.1", "pkg:gem/rails@7.0.0",
           "pkg:composer/a/b@1.0.0", "pkg:hex/plug@1.0.0", "pkg:pub/http@1.0.0", "PKG:PYPI/flask@3.0.0",
           "pkg:deb/debian/curl@7.88?distro=debian-12", "pkg:apk/alpine/curl@8?arch=x&distro=alpine-3.18",
           "pkg:rpm/redhat/curl@8?distro=rhel-9"]


def one(purl, vuln=None, version="1.1.1k"):
    vuln = vuln or FakeVuln()
    ids = [purl] if purl else []
    [c] = enrich([Component(id="c1", name="openssl", version=version, identifiers=ids)], vuln, FakeKev(),
                 FakeSupport(), TODAY)
    return c, vuln


@pytest.mark.parametrize("purl", NOT_COVERED_TYPES + [None])
def test_types_osv_does_not_cover_are_never_queried_and_never_clean(purl):
    c, vuln = one(purl)
    assert vuln.calls == []
    assert c.lookup_status["vuln"] == "not_run" and "vuln_lookup" in c.unknown_fields
    assert vuln_coverage(c) == "not covered"
    if purl:
        assert c.unknown_fields["vuln_lookup"].justification == "OSV has no data for this package type"


@pytest.mark.parametrize("purl", COVERED)
def test_covered_types_are_still_queried(purl):
    c, vuln = one(purl, version=split_purl_version(purl)[1])
    assert len(vuln.calls) == 1 and c.lookup_status["vuln"] == "ok" and "vuln_lookup" not in c.unknown_fields


def test_a_covered_purl_is_preferred_over_an_uncovered_one():
    vuln = FakeVuln()
    [c] = enrich([Component(id="c", name="x", version="1", identifiers=["pkg:generic/x@1", "pkg:pypi/x@1"])],
                 vuln, FakeKev(), FakeSupport(), TODAY)
    assert vuln.calls == [("pkg:pypi/x@1", "1")] and c.lookup_status["vuln"] == "ok"


def test_generic_purl_is_not_covered_in_completeness_report_and_cyclonedx():
    c, _ = one("pkg:generic/openssl@1.1.1k")
    c = c.model_copy(update={"provenance": [Provenance(source="existing_sbom", detail="x",
                                                       confidence=Confidence.parsed)]})
    doc = SbomDocument(device_name="d", build_version="1", components=[c], author="a", generation_context="x",
                       created=__import__("datetime").datetime(2026, 11, 23, tzinfo=__import__("datetime").timezone.utc))
    gaps = analyze(doc, [], [], TODAY)
    assert any(g.kind == "vuln_lookup_unavailable" for g in gaps)
    assert summarize(doc, gaps).with_gaps == 1
    html = render_report(doc, gaps, summarize(doc, gaps))
    assert "NOT assessed for known vulnerabilities" in html and OSV_NOTE in html
    assert "No known vulnerabilities found" not in html
    bom = to_cyclonedx(doc, gaps, "0.1.0")
    props = {p["name"]: p["value"] for p in bom["metadata"]["properties"]
             if p["name"].startswith("fda:vuln_assessment")}
    assert props["fda:vuln_assessment.not_covered_ref"] == "c1" and props["fda:vuln_assessment.complete"] == "false"
    assert "vulnerabilities" not in bom


def test_osv_aliases_are_kept_valid_deduplicated_and_bounded():
    aliases = ["CVE-2024-0001", "CVE-2024-0001", "bad alias!", "GHSA-xxxx-yyyy-zzzz"] + [f"CVE-2024-{i:04d}" for i in range(100, 140)]
    record = VulnRecord(id="GHSA-xxxx-yyyy-zzzz", source="OSV", aliases=aliases)
    c, _ = one("pkg:pypi/flask@3.0.0", FakeVuln([record]), version="3.0.0")
    [v] = c.vulnerabilities
    assert v.aliases[:2] == ["CVE-2024-0001", "CVE-2024-0100"] and len(v.aliases) == 20
    assert "GHSA-xxxx-yyyy-zzzz" not in v.aliases and "bad alias!" not in v.aliases
