# FDA-Ready SBOM Package: Design (Phase 1 wedge)

Status: draft for founder approval. Nothing built. Context: `brainstorm-notes.md`.

## Intent and why
Small medical device startups filing a first premarket submission (510(k), De Novo, PMA) must include a software bill of materials (SBOM) and related cybersecurity documentation under FD&C Act section 524B. Consultants charge $30K+ for packages that include this; startups with 10-30 staff cannot afford that. This tool is a self-serve web product: the customer gives it whatever they have about their device software, and it drafts an FDA-ready SBOM package they can review and own.

SBOM is the first deliverable (the wedge) because its output is verifiable by a regulatory person, it is the input the later threat model needs, and the founder judged it among the hardest parts for startups. This judgment is secondhand and still to be validated with 3-5 startup regulatory leads.

## Goals
- Accept any input a customer has (see Inputs), never reject one outright.
- Produce a draft SBOM package: machine-readable SBOM, known-vulnerability assessment, support and end-of-support status per component, and a human-readable report for the submission.
- State, for every component and field, where it came from and how confident the tool is.
- Draft what it can and mark the holes: an explicit gap list the customer works through.
- Self-serve, no calls or consulting. Priced per submission or by subscription (roughly $3-6K per submission or ~$400/month, from earlier notes; unvalidated).

## Non-goals
- Threat model, risk assessment, eSTAR mapping, deficiency-letter responses (later deliverables).
- Post-market monitoring of new CVEs (possible later product; not v1).
- Penetration testing or any live testing of the device.
- Guaranteeing clearance, or being the party that signs off (Phase 2 adds founder sign-off).

## Anti-goals (failure even if it technically works)
- A confident-looking SBOM that is silently wrong or incomplete. A visible hole is acceptable; a hidden one is not.
- Positioning that implies a guarantee of clearance. Copy and report say "drafting aid"; the customer owns risk acceptance and the submission.
- Becoming a generic SBOM generator. Free tools (e.g. Syft) already do that and competitors bundle SBOM tooling; the value is the FDA-specific layer.

## Constraints
- Solo founder, built with agentic coding. Keep the first version small.
- Legal safety: drafting-aid framing; customer reviews and owns the result.
- Source code is the customer's core IP. Uploading it is optional, handled as the most sensitive data class, and deleted after the scan unless the customer asks otherwise.
- Customers' device documents are confidential; storage, retention, and deletion must be explicit (details left to builder, see below).
- Regulatory content must track current FDA premarket cybersecurity guidance (verified against the February 3, 2026 version; re-check before each release) and the SBOM minimum-element set (NTIA 2021 cited by FDA; CISA 2026 now replaces it).

## Inputs (the hybrid approach, decided by founder)
Deterministic parsers for structured inputs; AI extraction for messy ones. Everything lands in one normalized component list.

| Input | Handling |
|---|---|
| Package manifests and lockfiles (npm, pip, Maven, Cargo, Go, NuGet, etc.) | Deterministic parser |
| Existing SBOMs (CycloneDX, SPDX) | Deterministic import and validation |
| Container images, built binaries, firmware images | Existing scanner tooling where possible (e.g. Syft-class); low-confidence flag for stripped binaries |
| Source code archive (zip or repo link), optional | Scanned for manifests, build files (Make/CMake), and vendored or copied libraries (e.g. RTOS, TLS). Best source for embedded devices. Customers may refuse to upload source (see Constraints and Open risks); never required |
| Spreadsheets, vendor component lists, architecture docs, PDFs, emails | AI extraction; every item marked AI-extracted with a confidence level |
| Nothing / partial | Guided questionnaire for the main components (RTOS, bootloader, TLS library, cloud services) |

Rule: AI-extracted items are never presented as verified. They enter the list flagged "needs customer confirmation".

## Pipeline
1. **Ingest** all uploads, record source per item.
2. **Normalize** to one component list: name, version, supplier, unique identifier (purl/CPE), relationship, source, confidence. Deduplicate across sources and flag conflicts (e.g. two versions of one library).
3. **Enrich**: match each component to known vulnerabilities (public sources such as NVD, OSV, CISA KEV), and to support status (maintained / end-of-support date), with source and date for each fact.
4. **Gap analysis**: list every hole (missing version, unknown supplier, no support info, unmatched identifier, unresolved conflict, AI-extracted and unconfirmed).
5. **Draft package**: machine-readable SBOM (CycloneDX primary, SPDX export), vulnerability assessment table with a place for the customer's per-vulnerability exploitability rationale, support/end-of-support table, and a human-readable report. Gaps appear in the report and the SBOM completeness section.
6. **Customer review loop**: customer resolves gaps, confirms or edits AI-extracted items, regenerates. The tool never marks the package final on its own; the customer does.

## Draft behavior on holes (decided by founder)
The tool does not stop to ask mid-run. It drafts everything it can, marks each hole in place, and shows a completeness summary ("212 components, 168 verified, 31 AI-extracted unconfirmed, 13 with gaps"). The customer then works the gap list.

## Output contents (matches the verified February 2026 guidance below)
- Per component: supplier, component name, version, unique identifier, dependency relationship, SBOM author, timestamp (NTIA minimum elements), plus support level and end-of-support date, as FDA recommends.
- Known vulnerabilities per component with source and lookup date.
- Customer-authored rationale field for each vulnerability (the tool may suggest wording, never decides risk acceptance).
- Provenance and confidence per item; completeness summary.

## Next deliverable preview: patient-safety threat map (founder idea, not in v1)
Goal: show a threat landscape that highlights patient safety, built from the SBOM plus a device model. Not a live simulation or digital twin (too large, and a precise-looking wrong simulation destroys trust). Instead, a traceability map: vulnerable component -> device function it affects -> what could go wrong -> possible patient harm, with the harm end highlighted. Aligns with FDA's expectation that cybersecurity risk links to safety risk and with hazard-analysis practice (ISO 14971, AAMI TIR57; verify current references).
- The device model (functions, which components support each, data flows) comes from architecture documents and developer questions.
- The tool proposes hazard wording and flags paths that deserve attention. It does not compute severity or probability of patient harm; the customer's clinical and risk team decides severity and risk acceptance.
- v1 requirement: the component data model includes an optional "supports device function(s)" field so this can be added without rework. No UI or logic for it in v1.
- Natural Phase 2 hook: founder's judgment on whether a hazard path is realistic.

## Approaches considered
1. One parser per input type: accurate, but brittle and misses messy inputs.
2. AI reads everything: accepts anything, but silent errors destroy trust.
3. **Hybrid (founder picked):** deterministic where input is structured, AI where messy, with provenance, confidence, and a gap list. Chosen because it accepts anything while keeping the trust story honest.

## Calls made by the author (founder can override)
- Web app with a Python backend; CycloneDX as the canonical internal format. (Founder talks outcomes, not stack; this is my call.)
- Vulnerability and support data from public sources first; no paid data feeds in v1.
- Customer retains all documents only as long as needed; deletion on request. Exact policy is the builder's to propose.
- v1 has no accounts beyond basic login and no team features.

## Left to the builder
- Concrete stack, hosting, and data-retention mechanics.
- Which scanner tools to wrap for binaries and firmware, and how well they work on stripped firmware (needs a spike).
- Matching strategy for vulnerability identifiers (CPE/purl fuzzy matching) and acceptable false-positive rates.
- Confidence scoring scheme.
- Pricing mechanics and payment provider.

## Regulatory basis and known SBOM deficiencies (researched 2026-11-22)
Sources and their reliability: the guidance section below is **verified against FDA's own PDF** (fda.gov/media/119933/download, text extracted and read 2026-11-22). The deficiency examples are NOT FDA text: they come from two consultancies (Innolitics, from AINN letters with details removed; Blue Goat Cyber, partly "illustrative", not verbatim). FDA does not publish its actual letters.

**Current guidance (verified on fda.gov):** "Cybersecurity in Medical Devices: Quality Management System Considerations and Content of Premarket Submissions", document issued February 3, 2026, docket FDA-2021-D-1158, document number GUI00001825. Supersedes the June 2025 version. FDA's guidance history describes the change as Level 2 revisions (21 CFR 10.115(g)(4)) to align with the Quality Management System Regulation (QMSR, amendments to 21 CFR 820). No substantive SBOM change is described. Non-binding ("recommendations").

**What it asks of the SBOM (Section V.A.4, verified):**
- Section 524B(b)(3) of the FD&C Act requires an SBOM for cyber devices, including commercial, open-source, and off-the-shelf software components. FDA recommends SBOMs contain the information in Section V.A.4.b.
- A robust SBOM covers manufacturer-developed components, third-party components (purchased/licensed and open source), and upstream dependencies.
- Machine-readable, consistent with the minimum elements ("baseline attributes") in the October 2021 NTIA document "Framing Software Component Transparency: Establishing a Common Software Bill of Materials (SBOM)". Industry-accepted formats are encouraged. Also see FDA's "Off-The-Shelf (OTS) Software Use in Medical Devices" guidance.
- **CISA published "2026 Minimum Elements for a Software Bill of Materials (SBOM)" on July 29, 2026 (joint with NSA, FBI, and international partners), which updates and replaces the NTIA 2021 elements.** Verified from the CISA PDF. FDA's guidance (February 2026) predates it and still cites NTIA 2021. See the next subsection for the field list and the design call.
- Per component, in addition: level of support from the component's manufacturer (e.g. actively maintained, no longer maintained, abandoned) and the component's end-of-support date. These may be in the SBOM or in a separate addendum.
- If the manufacturer cannot provide SBOM information, it should provide a justification for why it cannot be included. (Matches our "mark the holes" design: each hole gets a justification field.)
- An SBOM or equivalent capability should be maintained as part of configuration management and regularly updated. SBOM information is also provided to users in labeling, machine-readable.
- Vulnerabilities: identify all known vulnerabilities associated with the device and its software components, including those in CISA's Known Exploited Vulnerabilities Catalog; describe how each vulnerability was discovered (to show the assessment methods were robust); for components with known vulnerabilities, provide a safety and security risk assessment of each (device and system impacts) and the applicable risk controls, including compensating controls.
- The security risk management report (per AAMI TIR57 / ANSI/AAMI SW96) should provide traceability between the threat model, cybersecurity risk assessment, SBOM, and testing documentation. Asset-to-SBOM-component traceability is recommended in the security architecture views.

**CISA 2026 minimum elements (verified from the CISA PDF, Appendix A and B):**
- SBOM-level fields: SBOM Author, SBOM Author Signature (new), SBOM Data Format Name (new), SBOM Data Format Version (new), SBOM Generation Context (new; lifecycle phase and data available when generated), SBOM Timestamp (RFC 9557), SBOM Tool Name (new), SBOM Tool Version (new), SBOM Version (new).
- Component-level fields: Component Name (multiple entries allowed), Component Producer (replaces "Supplier Name"; a fallback designation for unknown producer), Component Version (must state "unknown" if the producer gives none), Component Identifiers (at least one common identifier such as purl or CPE; may add commit hashes and others), Component Hash Value (new), Component Hash Algorithm (new), Component License (new), Component Dependency Relationship.
- Practices: Coverage (replaces "Depth": breadth as well as depth of component information), Frequency (a new SBOM per software version or release, and a revised SBOM when errors are corrected), Distribution and Delivery (absorbs the removed Access Controls element), Accommodation of Updates to SBOM Data, Machine-Processable Data (SWID tags dropped as a named format), and **Explicitly Identifying Unknown Information**: when required information is missing, state whether it is unknown to the author or withheld, instead of leaving it blank.
- Scope note: the elements apply to all software including firmware; AI and SaaS may need additional elements.

**Design calls from this:**
- Generate every CISA 2026 field. A 2026 SBOM is a superset of what FDA currently cites (NTIA 2021: supplier, name, version, other identifiers, dependency relationship, author, timestamp), so one output satisfies both. Mapping: NTIA "Supplier Name" = CISA "Component Producer".
- The CISA "Explicitly Identifying Unknown Information" practice is exactly our "mark the holes" behavior and our confidence model. Each gap carries one of: unknown to the author / withheld / AI-extracted unconfirmed, plus FDA's justification text.
- Tool and context fields come free from the pipeline (SBOM Tool Name/Version = our tool; Generation Context = source, build, or binary analysis depending on input type). Hash values come from binary or container scans; source-only inputs leave them as flagged unknowns.
- Author signature and "SBOM Author" need a decision: the customer, not us, is the SBOM author of record (they own the submission). Builder to decide whether we sign as tool or the customer signs.
- Open for the builder: whether FDA reviewers will start expecting CISA 2026 fields. Producing them costs little and protects against it.

**Deficiencies reviewers cite on SBOM and components, and how the product responds:**

| # | Deficiency | Source | Product response |
|---|---|---|---|
| 1 | No SBOM covering commercial, open-source, and off-the-shelf components; incomplete description of software functions including the operating system | Innolitics (AINN quotes) | Package always covers all three classes; completeness summary lists the classes found; OS is a mandatory questionnaire item |
| 2 | Component versions missing (e.g. "Windows" with no version, other control computers' OS not identified), so end-of-support can't be determined | Innolitics (AINN quote) | Version required per component; no-version items go in the gap list with the end-of-support field marked unknown |
| 3 | SBOM lists top-level components only, omits transitive dependencies, or doesn't separate commercial from open source | Blue Goat | Include transitive dependencies where the input allows; record origin class (commercial / open source / manufacturer-developed) per component |
| 4 | Missing required fields: supplier, name, version, unique identifier (purl/CPE), dependency relationship | Blue Goat | Field-level completeness check against the NTIA minimum elements; unique-identifier gaps flagged |
| 5 | Missing support status and end-of-support date per component | Blue Goat; guidance text | Both fields per component with source and date; unknown shown as a gap |
| 6 | SBOM not linked to the vulnerability assessment or risk assessment; reviewers follow the trail from component to residual risk | Blue Goat | Every component appears in the vulnerability table; component-to-risk link is a core data-model feature (also the hook for the patient-safety threat map) |
| 7 | Component versions don't match the build under review | Blue Goat | Record the build/firmware version the SBOM applies to; warn on mismatch between inputs |
| 8 | Third-party (SOUP) security not verified; supplier attestation alone rarely sufficient; no plan for when a supplier stops patching | Blue Goat | Merge supplier SBOMs into one list; prompt the customer to document the plan for unsupported components |
| 9 | Vulnerability monitoring plan names no sources or triage timeline | Blue Goat | Out of scope for the SBOM draft itself, but the report includes a postmarket-monitoring stub naming the data sources the tool used; full plan belongs to a later deliverable |
| 10 | Legacy or end-of-support components with no mitigation strategy | Innolitics | Components past or near end-of-support get a required "mitigation / justification" field |
| 11 | SBOM not machine-readable | Blue Goat (claims "single most common citation", but admits its list is not a measured ranking) | CycloneDX primary and SPDX export |

Treat the frequency claims as unverified. Takeaway for the build: items 2, 4, 5, and 6 are the ones to get right first, because they are field-level checks the tool can perform and display.

## Firmware and RTOS detection (why it is hard, and what we do about it)
Binary scanning of firmware is a hint, not an answer:
- No manifests: embedded C/C++ projects often copy dependencies into the tree or link them statically, so no file says "mbedTLS 2.16.4".
- Compilation strips evidence: names, versions, and paths are lost in the built image, and production builds often remove symbols.
- Identification is imperfect: string matching (version banners), function fingerprinting, and unpacking embedded filesystems catch common open-source libraries but miss modified or string-stripped ones.
- RTOS and vendor SDKs (FreeRTOS, Zephyr, ThreadX) are often vendored, patched, and renamed, so matching to an upstream version and its vulnerabilities is unreliable.
- Proprietary blobs (chipset vendor code, bootloaders, radio stacks) can have no version information at all.
- Vulnerability lookup is fragile: embedded component names rarely match CPE/purl entries cleanly, causing misses and false positives.

Consequences for the design:
- Firmware-derived items enter as low confidence and flagged for confirmation.
- The guided questionnaire (RTOS and version, bootloader, TLS/crypto library, vendor SDKs, cloud services, local patches) is a primary input for embedded devices, not just a fallback. A developer's answer ("FreeRTOS 10.4.3 with these patches") is more reliable than any scan.
- Many embedded components will legitimately end up in the gap list instead of being guessed.
- Builder question: for embedded customers, is questionnaire plus source scan better than firmware binary scanning, and is binary scanning worth building in v1 at all? Needs a spike on real firmware.

## Source code input: local scanning for customers who won't upload (founder asked for this)
If a customer is reluctant to upload source, they scan locally and upload only the result. Flow: run one command on their own machine, get a component-list file, inspect it, upload it. No source leaves their network.
- **v1 (almost no build):** documentation page with the exact command to run (wrapping existing open-source tools such as Syft or cdxgen, which output CycloneDX) plus upload of the resulting SBOM through the existing "existing SBOM" import path. Also gives data on how many customers prefer this route.
- **v1.5:** thin branded wrapper, open source so customer security teams can read it. Adds embedded-specific checks (vendored RTOS and TLS code in the source tree) and an "inspect before upload" step.
- Limits: same blind spots as any scanner (vendored C libraries, patched RTOS, proprietary blobs still need the questionnaire); sees code only, not architecture documents; supporting a tool on customers' machines is an ongoing cost, which is why v1 is documentation only.

## Open risks
- Customers may refuse to upload source code to a new solo-run service; v1 must stay useful without it.
- Accuracy bar: a regulatory person must trust the draft. Needs real sample SBOMs from the founder's experience to test against.
- Firmware and RTOS components are hard to detect automatically; much of this may land in the gap list.
- Competitor overlap (Medcrypt SBOM validation, Blue Goat bundled SBOM monitoring).
- Founder has not personally filed a submission; validate pain and required content with startup regulatory leads before heavy build.
