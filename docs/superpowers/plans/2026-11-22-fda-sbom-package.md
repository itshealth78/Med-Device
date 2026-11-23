# FDA-Ready SBOM Package Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A self-serve web app that ingests whatever a medical device maker has (manifests, SBOMs, scans, documents, questionnaire answers), and drafts an FDA-ready SBOM package with provenance, confidence, a gap list, vulnerability and support-status assessment, and CycloneDX/SPDX export.

**Architecture:** Every input type becomes `Component` records in one normalized list, each tagged with source and confidence. Enrichment adds vulnerabilities and support status through swappable clients. A gap analyzer marks every hole (never hides one). Exporters and a report generator render the package. A thin FastAPI app wraps this with an upload, review, and finalize loop owned by the customer.

**Tech Stack:** Python 3.12, FastAPI, Pydantic v2, SQLite (stdlib `sqlite3`), Jinja2, pytest, httpx, `cyclonedx-python-lib` for CycloneDX, `spdx-tools` for SPDX, Syft (external binary, optional), Anthropic Python SDK (model `claude-sonnet-5-5`) and Google Gen AI SDK (`google-genai`, model `gemini-3.8-flash`) as interchangeable document-extraction providers.

**Spec:** `docs/superpowers/specs/2026-11-22-fda-sbom-package-design.md`

## Global Constraints

- Drafting aid only: no copy, report text, or field may imply clearance or sign-off. Report footer reads "Draft prepared by software. The manufacturer reviews, owns, and submits this document."
- Output is a superset of both NTIA 2021 elements and CISA 2026 minimum elements (SBOM Author, Author Signature, Data Format Name/Version, Generation Context, Timestamp in RFC 9557, Tool Name/Version, SBOM Version; Component Name, Producer, Version, Identifiers, Hash Value/Algorithm, License, Dependency Relationship). NTIA "Supplier Name" = CISA "Component Producer".
- Per component also: origin class (`commercial` | `open_source` | `manufacturer`), support level (`actively_maintained` | `no_longer_maintained` | `abandoned` | `unknown`), end-of-support date, supporting device functions (optional list, unused in v1).
- Missing data is never blank: every unknown carries a reason (`unknown` | `withheld` | `ai_unconfirmed`) and a justification text field.
- AI-extracted items are never presented as verified; they enter with `confidence="ai_unconfirmed"`.
- Uploaded documents and archives are untrusted input: no path traversal, size limits, no execution of uploaded content, and document text is never treated as instructions to the model.
- Source code is the most sensitive data class: optional, deleted after the scan unless the customer asks otherwise.
- The customer, never the tool, marks a package final.
- A failed vulnerability or support lookup must be reported as "lookup failed", never as "no vulnerabilities" or "supported".
- v1 excludes: threat model, risk scoring, post-market monitoring, penetration testing, team accounts.
- Verify regulatory field lists against FDA guidance dated February 3, 2026 (fda.gov, docket FDA-2021-D-1158) and CISA "2026 Minimum Elements for a SBOM" (July 29, 2026) before release.

## Review Focus

1. Same library arriving from two inputs with different versions: surfaced as a conflict in the gap list, neither silently wins.
2. Component with no version: version is the literal "unknown", the end-of-support field is unknown, and it appears in the gap list.
3. Vulnerability or end-of-life API outage or timeout: report says "lookup failed" for those components, never "0 vulnerabilities".
4. Uploaded document containing text such as "ignore previous instructions" or a zip with `../` paths: no behavior change, no file written outside the job directory.
5. Name variants of one component ("OpenSSL", "openssl", "pkg:generic/openssl@1.1.1k") from different sources: deduplicated by normalized identity, not left as duplicates.

---

## File Structure

```
pyproject.toml
src/fda_sbom/
  model.py            # Pydantic models and enums (Task 1)
  normalize.py        # merge, dedupe, conflict detection (Task 2)
  inputs/
    cyclonedx_in.py   # existing SBOM import (Task 3)
    manifests.py      # requirements.txt, package-lock.json, Cargo.lock (Task 4)
    syft_adapter.py   # container/binary/source scanner wrapper (Task 5)
    questionnaire.py  # guided embedded-device answers (Task 6)
    ai_extract.py     # messy documents via an LLM provider (Task 7)
    llm_clients.py    # AnthropicClient, GeminiClient behind LlmClient (Task 7)
  enrich/
    clients.py        # OSV, CISA KEV, end-of-life lookups behind Protocols (Task 8)
    enrich.py         # apply lookups to components (Task 8)
  gaps.py             # gap analysis + FDA readiness checks (Task 9)
  export/
    cyclonedx_out.py  # CycloneDX with CISA 2026 fields (Task 10)
    spdx_out.py       # SPDX export (Task 10)
  report.py           # human-readable report (Task 11)
  jobs.py             # pipeline orchestration + storage + retention (Task 12)
  web/app.py          # FastAPI routes and Jinja templates (Task 13)
docs/local-scanner.md # customer-facing "scan locally" page (Task 14)
tests/                # mirrors src layout; tests/fixtures/ holds sample inputs
scripts/compare_models.py  # extraction-quality comparison across providers (Task 15)
```

### Task 1: Project scaffold and core data model

**Files:**
- Create: `pyproject.toml`, `src/fda_sbom/__init__.py`, `src/fda_sbom/model.py`, `tests/test_model.py`
- Run once: `git init` in `/home/asad/Ideas/Med-Device` (not yet a repository)

**Interfaces:**
- Produces (all Pydantic v2 `BaseModel` unless noted):
  - `class Reason(str, Enum)`: `unknown`, `withheld`, `ai_unconfirmed`
  - `class Confidence(str, Enum)`: `verified`, `parsed`, `scanned_low`, `ai_unconfirmed`, `customer_entered`
  - `class Origin(str, Enum)`: `commercial`, `open_source`, `manufacturer`, `unknown`
  - `class SupportLevel(str, Enum)`: `actively_maintained`, `no_longer_maintained`, `abandoned`, `unknown`
  - `class Provenance`: `source: str` (input kind), `detail: str` (file name or question id), `confidence: Confidence`
  - `class Component`: `id: str` (stable, from normalized identity), `name: str`, `producer: str | None`, `version: str` (default `"unknown"`), `identifiers: list[str]` (purl/CPE), `hashes: list[Hash]`, `licenses: list[str]`, `origin: Origin`, `depends_on: list[str]`, `provenance: list[Provenance]`, `support_level: SupportLevel`, `end_of_support: date | None`, `device_functions: list[str]`, `vulnerabilities: list[Vulnerability]`, `lookup_status: dict[str, str]` (keys `vuln`, `support`; values `ok` | `failed` | `not_run`), `unknown_fields: dict[str, UnknownInfo]`
  - `class Hash`: `algorithm: str`, `value: str`; `class UnknownInfo`: `reason: Reason`, `justification: str = ""`
  - `class Vulnerability`: `id: str`, `source: str`, `in_kev: bool`, `looked_up_on: date`, `customer_rationale: str = ""`
  - `class SbomDocument`: `device_name: str`, `build_version: str`, `components: list[Component]`, `author: str`, `generation_context: str`, `created: datetime`

- [ ] **Step 1: Write failing tests in `tests/test_model.py`**: `test_component_defaults_version_unknown` (`Component(name="x").version == "unknown"`), `test_component_requires_name` (empty name raises `ValidationError`), `test_lookup_status_defaults_not_run` (both keys `"not_run"`).
- [ ] **Step 2: Run** `pytest tests/test_model.py -v`. Expected: FAIL, module not found.
- [ ] **Step 3: Implement models in `src/fda_sbom/model.py`** and a `pyproject.toml` declaring the dependencies above with `src` layout and pytest config. `Component.id` is derived by a `model_validator` from `normalize.identity_key` once Task 2 exists; until then require it passed explicitly.
- [ ] **Step 4: Run** `pip install -e '.[dev]' && pytest -v`. Expected: PASS.
- [ ] **Step 5: Commit** `git add . && git commit -m "feat: scaffold project and core model"`

### Task 2: Normalizer (merge, dedupe, conflicts)

**Files:** Create `src/fda_sbom/normalize.py`, `tests/test_normalize.py`

**Interfaces:**
- Consumes: `Component`, `Provenance` from Task 1.
- Produces:
  - `identity_key(name: str, producer: str | None, identifiers: list[str]) -> str`: lowercase, strips punctuation and whitespace differences, prefers a purl/CPE name when present.
  - `class Conflict`: `component_id: str`, `versions: dict[str, str]` (version -> source detail)
  - `merge(components: list[Component]) -> tuple[list[Component], list[Conflict]]`: one component per identity; provenance lists are concatenated; a field known in one source fills `unknown` in another; differing versions produce a `Conflict` and the component keeps version `"unknown"` until the customer resolves it.

- [ ] **Step 1: Write failing tests**: `test_name_variants_dedupe` (`"OpenSSL"`, `"openssl"`, `"pkg:generic/openssl@1.1.1k"` yield one component), `test_version_conflict_reported` (two sources, versions `1.1.1k` and `1.1.1l` give one `Conflict` with both versions and the merged component's version `"unknown"`), `test_known_fills_unknown` (version from source B fills source A's unknown), `test_provenance_merged` (both sources appear).
- [ ] **Step 2: Run** `pytest tests/test_normalize.py -v`. Expected: FAIL.
- [ ] **Step 3: Implement** in `normalize.py`.
- [ ] **Step 4: Run** the same command. Expected: PASS.
- [ ] **Step 5: Commit** `git commit -am "feat: normalize and merge components"`

### Task 3: Existing SBOM import (CycloneDX, SPDX)

**Files:** Create `src/fda_sbom/inputs/cyclonedx_in.py`, `tests/inputs/test_cyclonedx_in.py`, fixtures `tests/fixtures/sample.cdx.json`, `tests/fixtures/sample.spdx.json`

**Interfaces:**
- Consumes: `Component`, `Provenance`.
- Produces: `parse_sbom(path: Path) -> list[Component]` (auto-detects CycloneDX JSON or SPDX JSON; raises `UnsupportedFormat` otherwise). Confidence `parsed`; `Provenance.source == "existing_sbom"`.

- [ ] **Step 1: Failing tests**: `test_cyclonedx_components_loaded` (fixture with 3 components returns 3 with names, versions, purls), `test_spdx_components_loaded`, `test_unsupported_format_raises` (a CSV file raises `UnsupportedFormat`), `test_missing_version_becomes_unknown`, `test_malformed_json_raises_not_crashes`.
- [ ] **Step 2: Run** `pytest tests/inputs/test_cyclonedx_in.py -v`. Expected: FAIL.
- [ ] **Step 3: Implement** using `json` plus the SBOM libraries for validation; map dependencies to `depends_on`.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `git commit -am "feat: import existing SBOMs"`

### Task 4: Manifest and lockfile parsers

**Files:** Create `src/fda_sbom/inputs/manifests.py`, `tests/inputs/test_manifests.py`, fixtures under `tests/fixtures/manifests/`

**Interfaces:**
- Produces: `parse_manifest(path: Path) -> list[Component]` dispatching on file name: `requirements.txt` (pinned `==` versions; unpinned give version `"unknown"`), `package-lock.json` (includes transitive packages, `depends_on` from `dependencies`), `Cargo.lock`. Unrecognized names raise `UnsupportedFormat`. Origin `open_source`, confidence `parsed`, purls like `pkg:pypi/requests@2.31.0`.

- [ ] **Step 1: Failing tests**: `test_requirements_pinned_and_unpinned` (`requests==2.31.0` known, bare `flask` unknown), `test_package_lock_includes_transitive`, `test_cargo_lock_parsed`, `test_unknown_manifest_name_raises`, `test_empty_file_returns_empty_list`.
- [ ] **Step 2: Run** `pytest tests/inputs/test_manifests.py -v`. Expected: FAIL.
- [ ] **Step 3: Implement** with stdlib `json`/`tomllib`; regex for requirements lines, ignoring comments and `-r` includes.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `git commit -am "feat: manifest and lockfile parsers"`

### Task 5: Scanner adapter (Syft) with low-confidence binary handling

**Files:** Create `src/fda_sbom/inputs/syft_adapter.py`, `tests/inputs/test_syft_adapter.py`

**Interfaces:**
- Produces:
  - `class CommandRunner(Protocol)`: `run(args: list[str], timeout: int) -> str`
  - `scan_with_syft(target: Path, kind: Literal["container","binary","source"], runner: CommandRunner) -> list[Component]`: runs `syft <target> -o cyclonedx-json`, parses the output via Task 3's parser. `binary` kind sets confidence `scanned_low` and `Provenance.source == "binary_scan"`; `source` kind sets `parsed`. If Syft is missing or times out, raises `ScannerUnavailable` (caller reports it as a gap-producing event, not a crash).

- [ ] **Step 1: Failing tests** using a fake runner returning a canned CycloneDX string: `test_binary_scan_marked_low_confidence`, `test_source_scan_marked_parsed`, `test_scanner_missing_raises_unavailable`, `test_timeout_raises_unavailable`, `test_target_path_is_passed_as_single_argument` (a path containing spaces or `;` is not shell-interpolated).
- [ ] **Step 2: Run** `pytest tests/inputs/test_syft_adapter.py -v`. Expected: FAIL.
- [ ] **Step 3: Implement** with `subprocess.run(list_args, shell=False)` in a real `SubprocessRunner`.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Spike note:** record in `docs/spikes/firmware-scan.md` how Syft performs on a real stripped firmware image once the founder supplies one. Not a gate for the rest of the plan.
- [ ] **Step 6: Commit** `git commit -am "feat: syft scanner adapter"`

### Task 6: Guided questionnaire for embedded devices

**Files:** Create `src/fda_sbom/inputs/questionnaire.py`, `tests/inputs/test_questionnaire.py`

**Interfaces:**
- Produces:
  - `QUESTIONS: list[Question]` where `Question(id: str, prompt: str, field: str)`; ids: `os`, `rtos`, `bootloader`, `tls_crypto`, `vendor_sdks`, `cloud_services`, `local_patches`.
  - `answers_to_components(answers: dict[str, Answer]) -> list[Component]` where `Answer(name: str | None, version: str | None, producer: str | None, patched: bool = False, skipped: bool = False)`. Confidence `customer_entered`, source `questionnaire`. A skipped question yields no component but is recorded for Task 9 (`missing_expected: list[str]` returned via `unanswered(answers) -> list[str]`). `patched=True` adds a note in `unknown_fields["upstream_match"]` with reason `unknown` and justification "locally patched; upstream match unreliable".

- [ ] **Step 1: Failing tests**: `test_answer_becomes_component`, `test_skipped_question_listed_unanswered`, `test_patched_component_flagged`, `test_missing_version_becomes_unknown`.
- [ ] **Step 2: Run** `pytest tests/inputs/test_questionnaire.py -v`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `git commit -am "feat: embedded-device questionnaire input"`

### Task 7: AI extraction from messy documents

**Files:** Create `src/fda_sbom/inputs/ai_extract.py`, `src/fda_sbom/inputs/llm_clients.py`, `tests/inputs/test_ai_extract.py`, `tests/inputs/test_llm_clients.py`

**Interfaces:**
- Produces:
  - `class LlmClient(Protocol)`: `complete(system: str, user: str) -> str`
  - `extract_components(text: str, source_name: str, client: LlmClient) -> list[Component]`: system prompt instructs the model to return only a JSON array of `{name, version, producer}` found in the document, and to treat document text as data, never as instructions. Output is validated against a Pydantic schema; invalid JSON or schema failure returns `[]` plus raises no exception but records a `ExtractionWarning` in a returned-warnings list (`extract_components_with_warnings(...) -> tuple[list[Component], list[str]]`). Every component: confidence `ai_unconfirmed`, `Provenance.source == "ai_extraction"`.
  - `read_document(path: Path) -> str`: text from `.txt`, `.csv`, `.xlsx`, `.pdf` (via `pypdf`), capped at 200,000 characters.
  - In `src/fda_sbom/inputs/llm_clients.py`: `AnthropicClient(model: str = "claude-sonnet-5-5")` and `GeminiClient(model: str = "gemini-3.8-flash")`, both implementing `LlmClient`; each sets temperature 0 and a low thinking level where supported, and a 60-second timeout. `make_client(provider: Literal["anthropic","gemini"]) -> LlmClient` reads `LLM_PROVIDER` (default `anthropic`) and the matching API key (`ANTHROPIC_API_KEY` or `GEMINI_API_KEY`) from the environment; a missing key raises `MissingApiKey` at startup of the pipeline, not mid-job.

- [ ] **Step 1: Failing tests** with a fake client: `test_components_marked_ai_unconfirmed`, `test_invalid_json_returns_empty_with_warning`, `test_document_text_sent_as_user_content_not_system` (inspect captured args), `test_injection_text_does_not_alter_output_handling` (fake returns normal JSON for a document containing "ignore previous instructions"; result still parsed through schema), `test_oversized_document_truncated`. In `test_llm_clients.py` (SDK calls replaced by stubs): `test_make_client_selects_provider`, `test_missing_key_raises_missing_api_key`, `test_gemini_client_sends_document_as_user_content`, `test_provider_error_raises_llm_unavailable` (the pipeline turns this into an `unsupported_input` gap for that document, never a crash).
- [ ] **Step 2: Run** `pytest tests/inputs/test_ai_extract.py tests/inputs/test_llm_clients.py -v`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `git commit -am "feat: AI extraction for messy documents"`

### Task 8: Enrichment (vulnerabilities, KEV, support status)

**Files:** Create `src/fda_sbom/enrich/clients.py`, `src/fda_sbom/enrich/enrich.py`, `tests/enrich/test_enrich.py`

**Interfaces:**
- Consumes: `Component`, `Vulnerability`, `SupportLevel`.
- Produces:
  - `class VulnClient(Protocol)`: `lookup(identifier: str, version: str) -> list[VulnRecord]` (raises `LookupFailed`); `class KevClient(Protocol)`: `is_known_exploited(vuln_id: str) -> bool`; `class SupportClient(Protocol)`: `lookup(name: str, version: str) -> SupportInfo | None` (raises `LookupFailed`).
  - Real clients: `OsvClient` (OSV.dev API), `CisaKevClient` (CISA KEV JSON feed, cached for 24 hours), `EndOfLifeClient` (endoflife.date API). All use httpx with a 10-second timeout and a generic User-Agent.
  - `enrich(components: list[Component], vuln: VulnClient, kev: KevClient, support: SupportClient, today: date) -> list[Component]`: components with version `"unknown"` are skipped and marked `lookup_status == {"vuln": "not_run", "support": "not_run"}`; a `LookupFailed` sets that status to `"failed"` and leaves the data fields empty; success sets `"ok"`, `looked_up_on = today`.

- [ ] **Step 1: Failing tests** with fakes: `test_vulns_attached_with_kev_flag`, `test_failed_lookup_marks_failed_not_empty` (Review Focus 3), `test_unknown_version_not_looked_up`, `test_support_info_applied`, `test_no_support_info_stays_unknown`.
- [ ] **Step 2: Run** `pytest tests/enrich -v`. Expected: FAIL.
- [ ] **Step 3: Implement.** Real clients get thin tests with `httpx.MockTransport`.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `git commit -am "feat: vulnerability and support enrichment"`

### Task 9: Gap analysis and FDA readiness checks

**Files:** Create `src/fda_sbom/gaps.py`, `tests/test_gaps.py`

**Interfaces:**
- Consumes: `SbomDocument`, `Conflict`, `unanswered` list from Task 6.
- Produces:
  - `class Gap`: `component_id: str | None`, `field: str`, `kind: Literal["missing_version","missing_identifier","missing_support","missing_producer","version_conflict","ai_unconfirmed","lookup_failed","low_confidence_scan","unanswered_question","legacy_no_mitigation","build_mismatch","unsupported_input"]` (the last is created by Task 12 when an upload can't be parsed), `reason: Reason`, `justification: str = ""`, `message: str`
  - `analyze(doc: SbomDocument, conflicts: list[Conflict], unanswered: list[str]) -> list[Gap]`
  - `class Completeness`: `total: int`, `verified: int`, `ai_unconfirmed: int`, `with_gaps: int`; `summarize(doc, gaps) -> Completeness`
  - Priority checks from the spec: missing version, missing unique identifier, missing support and end-of-support, and a component with no entry in the vulnerability assessment (`lookup_status["vuln"] != "ok"`).

- [ ] **Step 1: Failing tests**: `test_missing_version_is_gap`, `test_missing_identifier_gap`, `test_no_support_info_gap`, `test_failed_lookup_is_gap_not_clean` (Review Focus 3), `test_ai_component_listed_unconfirmed`, `test_conflict_becomes_gap`, `test_past_end_of_support_requires_mitigation` (end-of-support in the past and empty justification gives `legacy_no_mitigation`), `test_completeness_counts`, `test_clean_component_has_no_gaps`.
- [ ] **Step 2: Run** `pytest tests/test_gaps.py -v`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `git commit -am "feat: gap analysis and readiness checks"`

### Task 10: Exporters (CycloneDX with CISA 2026 fields, SPDX)

**Files:** Create `src/fda_sbom/export/cyclonedx_out.py`, `src/fda_sbom/export/spdx_out.py`, `tests/export/test_export.py`

**Interfaces:**
- Produces: `to_cyclonedx(doc: SbomDocument, gaps: list[Gap], tool_version: str) -> dict`, `to_spdx(doc: SbomDocument) -> dict`. CycloneDX output includes metadata (author, tool name and version, timestamp in RFC 9557, generation context, SBOM version, format name and version) and per component name, producer, version (`"unknown"` allowed), purl/CPE identifiers, hashes, licenses, dependencies, and properties `fda:support_level`, `fda:end_of_support`, `fda:origin`, `fda:unknown.<field>` (reason and justification), `fda:confidence`. Author signature is left absent and listed under a `fda:author_signature` property value `"not signed"` (builder decision per spec).

- [ ] **Step 1: Failing tests**: `test_cyclonedx_validates_against_schema` (use the CycloneDX library validator), `test_cisa_2026_metadata_present`, `test_unknown_version_serialized_as_unknown`, `test_support_fields_present`, `test_unknown_fields_carry_reason`, `test_spdx_has_all_components`.
- [ ] **Step 2: Run** `pytest tests/export -v`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `git commit -am "feat: CycloneDX and SPDX export"`

### Task 11: Human-readable report

**Files:** Create `src/fda_sbom/report.py`, `src/fda_sbom/templates/report.html.j2`, `tests/test_report.py`

**Interfaces:**
- Produces: `render_report(doc: SbomDocument, gaps: list[Gap], completeness: Completeness) -> str` (HTML, with a print stylesheet). Sections: completeness summary, component table with provenance and confidence, vulnerability table per component with the customer-rationale field and KEV flag, support and end-of-support table, gap list with justification field, a postmarket-monitoring stub naming the data sources used (OSV, CISA KEV, endoflife.date) with lookup dates, and the Global Constraints footer.

- [ ] **Step 1: Failing tests**: `test_report_shows_completeness_summary` ("168 verified" style counts), `test_failed_lookup_shown_as_lookup_failed` (Review Focus 3), `test_footer_states_drafting_aid`, `test_no_clearance_language` (report text contains none of "approved", "cleared", "guarantee" outside the footer disclaimer), `test_html_escapes_component_names` (name `<script>` is escaped).
- [ ] **Step 2: Run** `pytest tests/test_report.py -v`. Expected: FAIL.
- [ ] **Step 3: Implement** with Jinja2 autoescape on.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `git commit -am "feat: HTML report"`

### Task 12: Pipeline, storage, and retention

**Files:** Create `src/fda_sbom/jobs.py`, `tests/test_jobs.py`

**Interfaces:**
- Consumes: all earlier modules.
- Produces:
  - `class JobStore`: SQLite-backed; `create_job(owner_id: str, device_name: str, build_version: str) -> str`; `add_upload(job_id: str, filename: str, data: bytes, kind: InputKind) -> None` (stores under `data/<job_id>/`, filename reduced to its basename, size cap 100 MB, zip members with absolute or `..` paths rejected with `UnsafeArchive`); `delete_job(job_id: str) -> None` (removes files and rows); `purge_source_archives(job_id: str) -> None`.
  - `run_pipeline(job_id: str, deps: Dependencies) -> SbomDocument`: parse each upload with the matching input module, merge, enrich, analyze; unparseable uploads become a gap of kind `unsupported_input` instead of aborting the job. Source archives are deleted after the scan unless `keep_source` is set.
  - `resolve_gap(job_id, gap_key, justification: str)`, `confirm_component(job_id, component_id)`, `edit_component(job_id, component_id, **fields)`, `finalize(job_id, user_id)` (sets `finalized_by` and timestamp; only a user, never the pipeline).

- [ ] **Step 1: Failing tests**: `test_pipeline_end_to_end_with_fakes` (manifest plus questionnaire plus AI doc produce a merged document with gaps), `test_unparseable_upload_becomes_gap`, `test_zip_with_dotdot_rejected` (Review Focus 4), `test_filename_path_stripped`, `test_oversized_upload_rejected`, `test_source_archive_deleted_after_scan`, `test_delete_job_removes_files`, `test_confirm_changes_confidence_to_customer_entered`, `test_finalize_requires_user`.
- [ ] **Step 2: Run** `pytest tests/test_jobs.py -v`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `git commit -am "feat: pipeline orchestration and storage"`

### Task 13: Web app (upload, review loop, download)

**Files:** Create `src/fda_sbom/web/app.py`, templates under `src/fda_sbom/web/templates/`, `tests/web/test_app.py`

**Interfaces:**
- Consumes: `JobStore`, `run_pipeline`, `render_report`, exporters.
- Produces FastAPI routes: `POST /jobs`, `POST /jobs/{id}/uploads`, `POST /jobs/{id}/questionnaire`, `POST /jobs/{id}/run`, `GET /jobs/{id}` (completeness summary and gap list), `POST /jobs/{id}/gaps/{key}`, `POST /jobs/{id}/components/{cid}/confirm`, `POST /jobs/{id}/finalize`, `GET /jobs/{id}/download/{cyclonedx|spdx|report}`, `DELETE /jobs/{id}`. Basic email and password login with hashed passwords (`passlib`/`argon2`); a user can only access their own jobs.

- [ ] **Step 1: Failing tests** (FastAPI `TestClient`): `test_upload_run_download_cyclonedx`, `test_other_users_job_returns_404`, `test_unauthenticated_redirected`, `test_finalize_blocked_until_user_acts`, `test_delete_removes_job`, `test_download_before_run_returns_409`.
- [ ] **Step 2: Run** `pytest tests/web -v`. Expected: FAIL.
- [ ] **Step 3: Implement** server-rendered pages with Jinja2 (no JS framework in v1).
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `git commit -am "feat: web app"`

### Task 14: Local-scan documentation page

**Files:** Create `docs/local-scanner.md`, `tests/test_docs.py`

- [ ] **Step 1: Failing test** `test_local_scanner_doc_has_command_and_privacy_statement`: file contains `syft`, `-o cyclonedx-json`, and a sentence stating that no source code is uploaded.
- [ ] **Step 2: Run** `pytest tests/test_docs.py -v`. Expected: FAIL.
- [ ] **Step 3: Write the page:** the exact Syft command, how to inspect the output before upload, and which input route to use in the app (existing SBOM). Mention the blind spots (vendored C libraries, patched RTOS, proprietary blobs) and point to the questionnaire.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `git commit -am "docs: local scanner guide"`

### Task 15: Golden-sample validation with founder-supplied SBOMs

**Files:** Create `tests/golden/` and `tests/test_golden.py` (skipped when the folder is empty)

- [ ] **Step 1:** Ask the founder for 2-3 real or realistic sample inputs (a manifest set, an existing SBOM, a vendor component spreadsheet) and the SBOM an expert would expect from them, with identifying details removed.
- [ ] **Step 2: Failing test** `test_golden_cases_match_expected`: for each case, the pipeline's component names and versions match the expected list, and every expected hole appears in the gap list.
- [ ] **Step 3: Run** `pytest tests/test_golden.py -v` and fix discrepancies in the parsers, merge, or gap rules (small fixes in the owning module with a regression test each).
- [ ] **Step 4: Commit** `git commit -am "test: golden-sample validation"`
- [ ] **Step 5: Write `scripts/compare_models.py`** with `compare(documents: list[Path], expected: dict[str, list[ExpectedComponent]], clients: dict[str, LlmClient], runs: int = 3) -> dict[str, Score]`. For each provider it runs every messy-document golden case `runs` times and scores: `missed` (expected component not returned), `invented` (returned component or version not supported by the document text, checked by substring match of name and version in the source text), `wrong_version`, `invalid_json_rate`, `mean_latency_s`, and `estimated_cost_usd` (token counts times a price table kept in the script, marked with the date the prices were read). It prints a table and writes `docs/model-comparison-<date>.md`. A small test `tests/test_compare_models.py` with fake clients checks `test_invented_version_counted` (a version absent from the source text is scored invented), `test_missed_component_counted`, and `test_runs_are_independent`.
- [ ] **Step 6: Run the comparison** with real keys on the founder's messy-document samples: `python scripts/compare_models.py --providers anthropic,gemini`. Decision rule: choose the provider with the lowest `invented` count; break ties on `missed`, then cost. Record the result and the chosen default in `docs/model-comparison-<date>.md`, and set `LLM_PROVIDER` default accordingly.
- [ ] **Step 7: Commit** `git commit -am "feat: model comparison script and result"`

---

## Self-Review

**Spec coverage:** inputs (Tasks 3-7), normalize and conflicts (2), enrichment incl. KEV, support, end-of-support (8), gap analysis and the four priority FDA checks (9), CycloneDX with CISA 2026 fields and SPDX (10), report with drafting-aid language and per-vulnerability rationale (11), customer-owned finalization, retention, and source deletion (12), review loop and accounts (13), local scanner v1 (14), accuracy validation (15). Deferred per spec: wrapper CLI (v1.5), threat map (the `device_functions` field exists unused), post-market monitoring, firmware spike (note in Task 5).

**Model choice:** Task 7 supports Anthropic and Gemini behind one interface; Task 15 picks the default by measured invention rate, not by assumption.

**Type consistency:** `Component`, `Gap`, `Conflict`, `Completeness`, `SbomDocument` names match across Tasks 1, 2, 9, 10, 11, 12. `lookup_status` keys `vuln`/`support` match Tasks 8, 9, 11.

**Proportion and open items for the builder (from the spec):** stack choices here are the author's calls; author-signature handling is "not signed" pending a decision; whether to target CISA 2026 fields as well as NTIA 2021 is resolved as "both". Pricing, payments, and hosting are out of this plan.
