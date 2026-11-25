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
FORBIDDEN = ("approv", "certif", "validat", "complian", "guarant", "clearance", "cleared")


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
    flag = lambda k, j="x": {k: UnknownInfo(reason=Reason.unknown, justification=j)}  # noqa: E731
    comps = [
        comp("ok"),
        comp("failed", lookup_status={"vuln": "failed", "support": "failed"},
             vulnerabilities=[vuln()]),
        comp("notrun", lookup_status={"vuln": "not_run", "support": "not_run"},
             unknown_fields=flag("vuln_lookup", "no purl or CPE")),
        comp("partial", unknown_fields=flag("vuln_lookup")),
        comp("dropped", unknown_fields=flag("vuln_ids_dropped")),
        comp("patched", unknown_fields=flag("upstream_match")),
        comp("noversion", version="unknown"),
    ]
    doc = make_doc(comps)
    gaps = [*analyze(doc, [], ["q1"], today=TODAY),
            Gap(component_id="ghost", field="f", kind="missing_version", message="m")]
    html = render_report(doc, gaps, summarize(doc, gaps))
    text = body_without_sentence(html).lower()
    assert "partly assessed" in text and "component not in document" in text
    assert [w for w in FORBIDDEN if w in text] == []


def test_failed_lookup_shown_as_lookup_failed():
    html = render([comp("a", lookup_status={"vuln": "failed", "support": "failed"})])
    assert "lookup failed" in html
    assert "No known vulnerabilities" not in html
    assert "no known vulnerabilities" not in html


def test_not_run_shown_as_not_run_never_none_found():
    html = render([comp("a", lookup_status={"vuln": "not_run", "support": "not_run"})])
    assert "not run (lookup not performed): this component is NOT fully assessed" in html
    assert "No known vulnerabilities" not in html


def test_missing_vuln_status_key_counts_as_not_covered():
    html = render([comp("a", lookup_status={"support": "ok"})])
    assert "1 component was NOT assessed for known vulnerabilities" in html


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


def test_ok_without_vulns_says_none_found_in_sources_without_per_component_date():
    html = render([comp("a")])
    assert ("No known vulnerabilities found in the sources listed (OSV, CISA KEV) when the "
            "lookup ran. This draft does not record a per-component lookup date; "
            "report generated 2026-11-23.") in html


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
    html = render([comp("a", name="https://evil.example/x", version="1")])
    hrefs = re.findall(r'<a href="([^"]*)"', html)
    assert all(h.startswith("#c") for h in hrefs)
    assert "https://evil.example/.../x" in html  # scrubbed text, never an href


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


def vuln(i="CVE-2024-1111", on=date(2026, 11, 20), kev=False):
    return Vulnerability(id=i, source="osv", in_kev=kev, looked_up_on=on)


DIFFERENT = "package identifier names a different version than the component"
DROPPED = "some vulnerability identifiers were dropped as malformed"
CLEAN = "No known vulnerabilities found"


def test_ok_with_different_version_flag_is_partly_assessed_not_clean():
    flag = {"vuln_lookup": UnknownInfo(reason=Reason.unknown, justification="differs")}
    html = render([comp("a", name="Alpha", unknown_fields=flag), comp("b", name="Beta")])
    assert "1 component was only partly assessed for known vulnerabilities" in html
    assert f"partly assessed ({DIFFERENT})" in html
    assert html.count(CLEAN) == 1  # only Beta


def test_warning_counts_not_covered_and_partly_separately():
    flag = {"vuln_ids_dropped": UnknownInfo(reason=Reason.unknown, justification="2 dropped")}
    html = render([comp("a", lookup_status={"vuln": "failed"}), comp("b", unknown_fields=flag),
                   comp("c", unknown_fields=flag)])
    assert ("1 component was NOT assessed for known vulnerabilities and 2 components were "
            "only partly assessed. Absence of vulnerability entries for them does not mean "
            "none exist.") in html


def test_ok_with_dropped_ids_is_partly_assessed_with_reason():
    flag = {"vuln_ids_dropped": UnknownInfo(reason=Reason.unknown, justification="1 dropped")}
    html = render([comp("a", unknown_fields=flag)])
    assert f"partly assessed ({DROPPED})" in html
    assert CLEAN not in html


def test_ok_with_truncated_vulnerabilities_is_partly_assessed_with_reason():
    flag = {"vulns_truncated": UnknownInfo(reason=Reason.unknown, justification="600 found")}
    html = render([comp("a", unknown_fields=flag)])
    assert "partly assessed (more vulnerabilities were found than the 500 kept per component)" in html
    assert CLEAN not in html


def test_partly_assessed_component_still_lists_found_vulnerabilities():
    flag = {"vuln_lookup": UnknownInfo(reason=Reason.unknown, justification="differs")}
    html = render([comp("a", unknown_fields=flag, vulnerabilities=[vuln("CVE-2024-7777")])])
    table = html[html.index('id="vulnerabilities"'):html.index('id="support"')]
    assert "<td>CVE-2024-7777</td>" in table and "partly assessed" in table


def test_patched_component_clean_sentence_is_qualified():
    flag = {"upstream_match": UnknownInfo(reason=Reason.unknown)}
    html = render([comp("a", unknown_fields=flag)])
    assert ("(locally patched component: matching against upstream versions is "
            "unreliable)") in html


def test_failed_status_still_shows_found_vulnerabilities():
    html = render([comp("a", lookup_status={"vuln": "failed", "support": "ok"},
                        vulnerabilities=[vuln("CVE-2024-1111")])])
    assert "CVE-2024-1111" in html
    assert "lookup failed: this component is NOT fully assessed" in html
    assert "the entries above may be incomplete" in html


def test_identifiers_shown_verbatim():
    ids = ["pkg:generic/c1@1.0", "pkg:npm/%40types/node@18.0.0?arch=amd64"]
    html = render([comp("a", identifiers=ids)])
    assert ", ".join(escape(i) for i in ids) in html


def test_clean_line_does_not_borrow_date_from_failed_component():
    ok = comp("ok", name="OkLib")
    bad = comp("bad", lookup_status={"vuln": "failed", "support": "ok"},
               vulnerabilities=[vuln(on=date(2026, 10, 5))])
    html = render([ok, bad])
    line = html[html.index(CLEAN):]
    line = line[:line.index("</td>")]
    assert "2026-10-05" not in line
    assert "lookup date" in line and "2026-11-23" in line
    post = html[html.index('id="postmarket"'):]
    assert "2026-10-05" not in post


def test_postmarket_sources_each_named_only_when_its_lookup_succeeded():
    vuln_ok_support_failed = comp("a", lookup_status={"vuln": "ok", "support": "failed"})
    html = render([vuln_ok_support_failed])
    post = html[html.index('id="postmarket"'):html.index("</main>")]
    assert "OSV, CISA KEV" in post and "endoflife.date" not in post
    support_ok_only = comp("b", lookup_status={"vuln": "failed", "support": "ok"})
    html = render([support_ok_only])
    post = html[html.index('id="postmarket"'):html.index("</main>")]
    assert "endoflife.date" in post and "OSV" not in post


def test_not_run_shows_reason_from_flag():
    flag = {"vuln_lookup": UnknownInfo(reason=Reason.unknown, justification="no purl or CPE")}
    html = render([comp("a", lookup_status={"vuln": "not_run"}, unknown_fields=flag)])
    assert "not run (no purl or CPE)" in html


def test_long_unbroken_name_stays_identifiable():
    html = render([comp("a", name="x" * 300)])
    assert "x" * 199 + "\u2026" in html
    assert "x" * 200 not in html


def test_orphan_and_document_level_gaps_labelled():
    g1 = Gap(component_id="ghost", field="f", kind="missing_version", message="m")
    g2 = Gap(component_id=None, field="q1", kind="unanswered_question", message="m")
    html = render([comp("a")], gaps=[g1, g2])
    assert "ghost (component not in document)" in html
    assert "(document level)" in html


def test_support_level_next_to_failed_lookup_marked_from_input():
    html = render([comp("a", lookup_status={"vuln": "ok", "support": "failed"})])
    assert "actively maintained (from input)" in html


def names_leak_free(name, *secrets):
    html = render([comp("a", name=name)])
    for secret in secrets:
        assert secret not in html
    return html


def test_name_with_credential_in_middle_of_long_token_leaks_nothing():
    names_leak_free("x" * 150 + "user:pw@host" + "y" * 150, "user:pw", ":pw@", "pw@host")


def test_name_that_is_only_a_credential_shows_placeholder():
    names_leak_free("user:pw@host", "user:pw", ":pw@")
    html = names_leak_free("user:pw@", "user:pw", ":pw@")
    assert "(name withheld: contained credentials or unusable text)" in html


def test_long_repeated_credential_url_name_leaks_nothing():
    names_leak_free("https://u:pw@h/x" * 100, "u:pw", ":pw@")


def test_bidi_only_name_shows_unnamed_placeholder():
    html = render([comp("a", name="\u202e" * 300)])
    assert "(unnamed component)" in html
    assert "\u202e" not in html


def test_plain_long_name_keeps_199_chars_and_ellipsis():
    html = render([comp("a", name="x" * 300)])
    assert "x" * 199 + "\u2026" in html and "x" * 200 not in html


@pytest.mark.parametrize("bad,leak", [
    ("pkg:generic/x?token=abc", "token=abc"),
    ("https://u:pw@h/x", "u:pw"),
    ("pkg:generic/a\u202eb\x00c", "\u202e"),
])
def test_hostile_identifiers_withheld_or_cleaned(bad, leak):
    html = render([comp("a", identifiers=[bad])])
    assert leak not in html and "\x00" not in html


def test_realistic_identifiers_unchanged():
    ids = ["pkg:npm/%40types/node@18.0.0?arch=amd64",
           "cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*"]
    html = render([comp("a", identifiers=ids)])
    assert ", ".join(escape(i) for i in ids) in html


def test_unparseable_identifier_shows_withheld_marker():
    html = render([comp("a", identifiers=["https://u:pw@h/x"])])
    assert "(identifier withheld)" in html


def test_warning_list_capped_at_50_with_exact_count():
    comps = [comp(f"c{i}", name=f"lib{i:03d}", lookup_status={"vuln": "failed"})
             for i in range(120)]
    html = render(comps)
    warn = html[html.index('class="warn"'):html.index('id="gaps"')]
    assert "120 components were NOT assessed" in warn
    assert warn.count("<li><a ") == 50
    assert "and 70 more (see the vulnerability section for the full list)" in warn


def test_ok_with_unknown_version_is_not_covered_never_clean():
    html = render([comp("a", version="unknown")])
    assert "1 component was NOT assessed" in html
    assert "not run (version unknown)" in html
    assert CLEAN not in html


def test_not_run_known_version_no_flag_gets_reason():
    html = render([comp("a", lookup_status={"vuln": "not_run"})])
    assert "not run (lookup not performed)" in html


def test_vulnerability_aliases_are_shown_next_to_the_advisory_id():
    v = Vulnerability(id="GHSA-xxxx-yyyy-zzzz", source="OSV", in_kev=False, looked_up_on=date(2026, 11, 23),
                      aliases=["CVE-2024-0001", "<b>x</b>"])
    html = render([comp("a", vulnerabilities=[v])])
    assert "GHSA-xxxx-yyyy-zzzz (also CVE-2024-0001, &lt;b&gt;x&lt;/b&gt;)" in html


def test_report_has_a_configuration_management_and_labeling_paragraph():
    html = render([comp("a")])
    section = html[html.index('id="configuration-management"'):html.index("</main>")]
    assert "Configuration management and labeling" in section
    assert "configuration management process" in section and "labeling" in section
    assert "each build and release" in section and "new vulnerability information" in section
    text = body_without_sentence(html).lower()
    assert [w for w in FORBIDDEN if w in text] == []
