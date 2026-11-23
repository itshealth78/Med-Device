import re
import time
from datetime import date, datetime, timezone
from html import escape
from pathlib import Path
from typing import get_args

import pytest

from fda_sbom import report as report_module
from fda_sbom.gaps import Completeness, Gap, GapKind, analyze, summarize
from fda_sbom.model import (
    Component,
    Confidence,
    Origin,
    Provenance,
    Reason,
    SbomDocument,
    SupportLevel,
    UnknownInfo,
    Vulnerability,
)
from fda_sbom.report import DRAFT_SENTENCE, render_report

TODAY = date(2026, 11, 23)
FORBIDDEN = re.compile(r"approved|cleared|clearance|guarantee|compliant|certified|validated",
                       re.IGNORECASE)


def comp(cid="c1", **kw) -> Component:
    base = dict(
        id=cid, name=cid, producer="Acme", version="1.0",
        identifiers=[f"pkg:generic/{cid}@1.0"], origin=Origin.open_source,
        support_level=SupportLevel.actively_maintained,
        provenance=[Provenance(source="manifest", detail="a.json", confidence=Confidence.parsed)],
        lookup_status={"vuln": "ok", "support": "ok"},
    )
    base.update(kw)
    return Component(**base)


def make_doc(components=None, **kw) -> SbomDocument:
    base = dict(device_name="Pump X", build_version="2.4.1", components=components or [],
                author="QA", generation_context="test",
                created=datetime(2026, 11, 23, 10, 0, tzinfo=timezone.utc))
    base.update(kw)
    return SbomDocument(**base)


def render(components=None, gaps=None, **kw) -> str:
    doc = make_doc(components, **kw)
    gaps = analyze(doc, [], [], today=TODAY) if gaps is None else gaps
    return render_report(doc, gaps, summarize(doc, gaps))


def body_without_sentence(html: str) -> str:
    return html.replace(DRAFT_SENTENCE, "")


def test_report_shows_completeness_summary():
    doc = make_doc([comp("a")])
    done = Completeness(total=212, verified=168, ai_unconfirmed=31, with_gaps=13, gap_count=57)
    html = render_report(doc, [], done)
    assert ("168 verified of 212 components; 31 AI-extracted, unconfirmed; "
            "13 with gaps; 57 open gaps") in html


def test_banner_first_in_body_and_closes_as_footer():
    html = render([comp()])
    body = html[html.index("<body>"):]
    assert f'<header>\n<p class="draft">{DRAFT_SENTENCE}</p>' in body
    assert body.index(DRAFT_SENTENCE) < body.index("<h1>")
    assert html.rstrip().endswith(f'<footer>\n<p class="draft">{DRAFT_SENTENCE}</p>\n</footer>\n</body>\n</html>')


def test_footer_states_drafting_aid():
    html = render([comp()])
    assert html.count(DRAFT_SENTENCE) == 2
    assert "drafting aid" in html
    assert "owns risk acceptance and the submission" in html


def test_header_shows_device_build_and_date():
    html = render([comp()])
    assert "Pump X" in html and "2.4.1" in html and "Generated: 2026-11-23" in html


def test_no_clearance_language():
    html = render([comp("a"), comp("b", lookup_status={"vuln": "failed", "support": "failed"})])
    assert not FORBIDDEN.search(body_without_sentence(html))


def test_failed_lookup_shown_as_lookup_failed():
    html = render([comp("a", lookup_status={"vuln": "failed", "support": "failed"})])
    assert "lookup failed" in html
    assert "No known vulnerabilities" not in html
    assert "no known vulnerabilities" not in html


def test_not_run_shown_as_not_run_never_none_found():
    html = render([comp("a", lookup_status={"vuln": "not_run", "support": "not_run"})])
    assert "not run: NOT assessed" in html
    assert "No known vulnerabilities" not in html


def test_missing_vuln_status_key_counts_as_not_covered():
    html = render([comp("a", lookup_status={"support": "ok"})])
    assert "1 components were NOT assessed for known vulnerabilities" in html


def test_coverage_warning_lists_every_uncovered_component():
    comps = [comp("a", name="Alpha", lookup_status={"vuln": "failed"}),
             comp("b", name="Beta", lookup_status={"vuln": "not_run"}),
             comp("c", name="Gamma")]
    html = render(comps)
    warn = html[html.index('class="warn"'):html.index('id="gaps"')]
    assert "2 components were NOT assessed for known vulnerabilities. Absence of " \
           "vulnerability entries for them does not mean none exist." in warn
    assert "Alpha" in warn and "lookup failed" in warn
    assert "Beta" in warn and "not run" in warn
    assert "Gamma" not in warn
    assert warn.index('class="warn"') < html.index('id="gaps"')


def test_coverage_warning_absent_when_all_ok():
    html = render([comp("a"), comp("b")])
    assert "NOT assessed" not in html
    assert 'class="warn"' not in html


def test_ok_without_vulns_says_none_found_in_sources_with_date():
    html = render([comp("a")])
    assert ("No known vulnerabilities found in the sources listed (OSV, CISA KEV), "
            "looked up 2026-11-23") in html


def test_vulnerability_row_shows_kev_and_rationale():
    v1 = Vulnerability(id="CVE-2024-0001", source="osv", in_kev=True,
                       looked_up_on=date(2026, 11, 20), customer_rationale="Not reachable")
    v2 = Vulnerability(id="CVE-2024-0002", source="osv", in_kev=False,
                       looked_up_on=date(2026, 11, 20))
    html = render([comp("a", vulnerabilities=[v1, v2])])
    assert "Known exploited (CISA KEV)" in html
    assert "not listed" in html
    assert "<td>Not reachable</td>" in html
    assert "<td>2026-11-20</td><td></td></tr>" in html  # empty cell for the customer


def test_support_table_statuses_and_mitigation():
    comps = [
        comp("a", lookup_status={"vuln": "ok", "support": "failed"}),
        comp("b", unknown_fields={"support_lookup": UnknownInfo(reason=Reason.unknown)}),
        comp("c", support_level=SupportLevel.unknown),
        comp("d", support_level=SupportLevel.abandoned, end_of_support=date(2020, 1, 1),
             unknown_fields={"mitigation": UnknownInfo(reason=Reason.unknown,
                                                       justification="Isolated network")}),
    ]
    html = render(comps)
    section = html[html.index('id="support"'):html.index('id="postmarket"')]
    assert "<td>lookup failed</td>" in section
    assert "<td>not mapped</td>" in section
    assert "<td>unknown</td><td>unknown</td>" in section
    assert "<td>2020-01-01</td><td>known</td><td>Isolated network</td>" in section


@pytest.mark.parametrize("kind", get_args(GapKind))
def test_every_gap_kind_has_explanation_and_renders_grouped(kind):
    assert kind in report_module.KIND_HELP
    meaning, action = report_module.KIND_HELP[kind]
    gap = Gap(component_id="c1", field="f", kind=kind, message="msg")
    html = render([comp("c1")], gaps=[gap])
    assert f"<h3>{kind} (1)</h3>" in html
    assert escape(meaning) in html and escape(action) in html


def test_gap_row_has_empty_justification_cell_and_shows_given_text():
    g1 = Gap(component_id="c1", field="version", kind="missing_version", message="m1")
    g2 = Gap(component_id="c1", field="origin", kind="missing_origin", message="m2",
             justification="Vendor confirmed", reason=Reason.withheld)
    html = render([comp("c1")], gaps=[g1, g2])
    assert "<td>m1</td><td></td></tr>" in html
    assert "<td>m2</td><td>Vendor confirmed</td></tr>" in html
    assert "<td>withheld</td>" in html


def test_every_gap_appears_exactly_once():
    comps = [comp("a", version="unknown", producer=None, identifiers=[],
                  lookup_status={"vuln": "failed", "support": "failed"}), comp("b")]
    doc = make_doc(comps)
    gaps = analyze(doc, [], ["q1"], today=TODAY)
    assert len(gaps) > 4
    html = render_report(doc, gaps, summarize(doc, gaps))
    for g in gaps:
        assert html.count(f'data-gap-key="{escape(g.key)}"') == 1


def test_postmarket_names_sources_only_when_a_lookup_succeeded():
    v = Vulnerability(id="CVE-1", source="osv", in_kev=False, looked_up_on=date(2026, 11, 1))
    v2 = Vulnerability(id="CVE-2", source="osv", in_kev=False, looked_up_on=date(2026, 11, 9))
    ok = render([comp("a", vulnerabilities=[v, v2])])
    section = ok[ok.index('id="postmarket"'):ok.index("</main>")]
    assert "OSV, CISA KEV, endoflife.date" in section
    assert "between 2026-11-01 and 2026-11-09" in section
    assert "Continuous monitoring after submission is not performed by this draft" in section
    bad = render([comp("a", lookup_status={"vuln": "failed", "support": "failed"})])
    section = bad[bad.index('id="postmarket"'):bad.index("</main>")]
    assert "OSV" not in section and "endoflife" not in section
    assert "Continuous monitoring after submission is not performed" in section


def test_clean_document_has_no_script_or_external_reference():
    html = render([comp("a"), comp("b")])
    assert "<script" not in html.lower()
    assert "http://" not in html and "https://" not in html
    assert "@media print" in html


def test_csp_and_viewport_meta_present():
    html = render([comp()])
    assert ('<meta http-equiv="Content-Security-Policy" '
            'content="default-src \'none\'; style-src \'unsafe-inline\'">') in html
    assert '<meta name="viewport"' in html


def test_url_in_customer_data_is_text_not_anchor():
    html = render([comp("a", name="https://evil.example/x")])
    assert 'href="https' not in html and "<a href=\"http" not in html


def test_html_escapes_component_names():
    html = render([comp("a", name="<script>alert(1)</script>")])
    assert "<script>alert(1)" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_ampersand_and_quote_escaped():
    html = render([comp("a", name='A&B "q" \'s\'')])
    assert "A&amp;B &#34;q&#34; &#39;s&#39;" in html


def test_bidi_controls_stripped_and_unicode_kept():
    html = render([comp("a", name="abc‮def é中")])
    assert "‮" not in html
    assert "abcdef é中" in html


def test_long_name_truncated_for_display():
    html = render([comp("a", name="word " * 500)])
    assert "word " * 100 not in html
    assert "…" in html


def test_template_has_no_safe_filter_or_markup():
    text = Path(report_module.__file__).with_name("templates").joinpath("report.html.j2").read_text()
    assert "|safe" not in text.replace(" ", "")
    assert "Markup" not in text
    assert "Markup" not in Path(report_module.__file__).read_text()


def test_credentials_in_device_name_absent():
    html = render([comp()], device_name="Pump https://user:s3cretpw@host.example/x")
    assert "s3cretpw" not in html


def test_duplicate_ids_get_unique_anchors():
    html = render([comp("dup"), comp("dup")])
    ids = re.findall(r'<tr id="(c\d+)"', html)
    assert ids == ["c0", "c1"]
    assert len(set(ids)) == 2


def test_empty_document_renders_no_components():
    html = render([])
    assert "No components" in html
    assert "0 verified of 0 components" in html
    assert DRAFT_SENTENCE in html


def test_large_document_fast_and_compact():
    comps = [comp(f"c{i}", name=f"lib-{i}", lookup_status={"vuln": "failed", "support": "ok"})
             for i in range(5000)]
    doc = make_doc(comps)
    gaps = analyze(doc, [], [], today=TODAY)
    start = time.perf_counter()
    html = render_report(doc, gaps, summarize(doc, gaps))
    assert time.perf_counter() - start < 5
    assert len(html) < 15_000_000


def test_render_is_deterministic():
    comps = [comp("a", lookup_status={"vuln": "failed", "support": "ok"}), comp("b")]
    assert render(comps) == render(comps)
