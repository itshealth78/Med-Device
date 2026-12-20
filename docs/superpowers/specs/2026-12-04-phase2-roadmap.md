# Phase 2 Roadmap: Threat Modeling and Risk Assessment

Status: **draft, not approved, nothing built.** To be picked up later. Written 2026-12-04.

This is a roadmap, not an implementation plan. Each milestone needs its own design approval and task plan before code is written. Targets and ordering are proposals until the founder accepts them.

Naming: earlier notes use "Phase 2" for paid expert sign-off. This roadmap widens Phase 2 to threat modeling and risk assessment, and keeps sign-off as one milestone in it (M7).

## Intent
Exceed what Aithra (BG Networks, resold by ICS) claims, for small medical device makers preparing an FDA premarket submission.

## What Aithra claims
Read 2026-12-04 from marketing pages only. The product was not tried.
Sources: https://bgnet.works/aithra, https://bgnetworks.com/, https://www.ics.com/services/aithra

- LLM-powered threat modeling and risk assessment.
- Asset identification, STRIDE threat modeling, damage scenarios, attack path enumeration, attack likelihood analysis, risk assessment, recommended controls.
- Inputs: PDFs, images, existing documentation, text or block-diagram description.
- Outputs: eSTAR information ("Threat Model", "Cybersecurity Risk Assessment", "Requirements"), spreadsheet-ready exports.
- Standards named: TIR57, ANSI/AAMI SW96, "ISO 800-30" (as written; probably NIST SP 800-30), IEC 81001-5-1.
- Markets named: FDA, EU MDR, EU CRA, UN R155. Device types: cloud, IoT, phone app, SaMD.
- QMS integration.
- Speed: "within 20 minutes"; "10x"; "90+% Time Savings".
- Dynamic risk updates: marked "(Coming soon)" on the BG page, stated in present tense on the ICS page.

Not found on those three pages: a private or self-hosted LLM, on-premise deployment, model training or data handling statements, SBOM import, human review, pricing. The founder reports that Aithra claims a private LLM; **record where that claim was made** and what it says. The privacy policy was not read.

## How we intend to exceed it
Matching their feature list is the entry ticket. The lead has to come from these:

| # | Differentiator | Proof we must be able to show |
|---|---|---|
| D1 | One traceable chain: SBOM component -> asset -> threat -> attack path -> damage scenario -> patient harm -> control -> test | Every row exports with both directions of the link; missing links appear as gaps |
| D2 | Evidence on every statement | Each AI-drafted item cites the input passage or data source, or is labeled as unsupported |
| D3 | Private model with a data boundary the customer can check | Written data-flow statement; a test that fails if the private mode makes an outbound model call |
| D4 | Measured quality, published | Scores on a fixed reference set, including what was missed and what was invented |
| D5 | Updates that work | A new known vulnerability produces a diff showing which threats and risks changed |
| D6 | Qualified human sign-off | Named reviewer, recorded changes, clear limits of what was reviewed |

Anti-goals: a confident threat model that is silently incomplete; any implied guarantee of clearance; claiming "private" for a setup that sends customer data to a third-party model provider.

## Private LLM

"Private" can mean different things. Training a model from scratch is not realistic for a solo founder and is not proposed.

| Option | What it means | Trade-off |
|---|---|---|
| A. Commercial model with contractual data limits (no training, limited retention) | Lowest effort, likely best quality | Data still reaches a provider; weak "private" claim |
| B. Commercial model inside a cloud account we control | Better data boundary, good quality | Still a vendor model; cost and availability depend on the cloud |
| C. Open-weight model that we host | Strong, checkable claim; no model vendor sees the data | GPU cost, operations work, quality must be proven |
| D. C packaged to run in the customer's environment | Strongest claim | Installs, support and updates are heavy for one person |

**Recommendation:** build the model layer so the backend can be swapped (extend `inputs/llm_clients.py`), then target C as the product claim, with B as the fallback if C misses the quality bar. Add retrieval over licensed or public reference material before considering fine-tuning. Treat D as a later paid tier, only on demand.

Checks before committing: each model's license for commercial use; licensing of any standard text used for retrieval (AAMI, IEC and ISO documents are copyrighted); GPU cost per assessment. Customer documents are never used for training without explicit written opt-in.

## Milestones

| M | Deliverable | Done when |
|---|---|---|
| M0 | Prerequisites | v1 merged; OSV, CISA KEV and endoflife.date lookups verified against live services; golden-sample validation (v1 Task 15) done; Aithra demo or sample report reviewed; 3-5 startup regulatory leads interviewed |
| M1 | Reference set and model evaluation | At least 5 reference devices with expert-written threat models; scoring for missed, invented and unsupported items; options B and C compared on it |
| M2 | Device model | Inputs (PDF, images, diagrams, text, questionnaire) become functions, assets, data flows and trust boundaries that the customer confirms; SBOM components link to functions through the existing `device_functions` field |
| M3 | Threat model | Asset identification and STRIDE per flow and boundary; architecture views; every item editable and cited |
| M4 | Risk chain | Attack paths, exploitability assessment, damage scenarios, patient harm, proposed controls, residual risk; SBOM vulnerabilities attached to paths (D1) |
| M5 | Submission outputs | eSTAR-aligned threat model, cybersecurity risk assessment and requirements; spreadsheet export; traceability matrix including test references; QMS-friendly export for the safety risk file |
| M6 | Private mode | Chosen backend in production; D3 test passing; data-handling statement published |
| M7 | Expert sign-off | Review queue, change record, scope-of-review statement, liability terms and insurance checked with a professional |
| M8 | Updates | Scheduled re-check of vulnerabilities, change diff, notification (D5) |
| M9 | More markets | IEC 81001-5-1 and EU MDR mapping, then EU CRA, chosen by customer demand |

Order: M0 and M1 first, because they decide whether the quality and privacy claims are possible. M2 to M5 are sequential. M6 can run alongside M3 to M5 once M1 picks a backend. M7 to M9 follow M5.

## Proposed quality targets
To be reset after M1 produces a baseline.

- Finds at least 90% of the threats in the expert reference models.
- 100% of AI-drafted items carry a citation or an "unsupported" label.
- Fewer than 5% of cited items are not supported by their citation.
- Full draft in under 20 minutes for a reference-size device.
- Measure customer editing time against doing it by hand before making any time-savings claim.

## Not in scope
- UN R155 (automotive).
- Penetration testing or live device testing.
- Training a foundation model.
- Deciding severity or accepting risk for the customer.

## Open decisions (founder)
1. Which private-model option (A to D) is the product claim?
2. The v1 design says the tool does not compute severity or probability of patient harm. Aithra claims likelihood analysis. Proposal: the tool drafts an exploitability rating with reasons, and the customer decides it and the severity. Verify the wording against current FDA premarket cybersecurity guidance.
3. Who writes and checks the reference threat models in M1?
4. Pricing, and whether sign-off is included or an add-on.

## Main risks
- A self-hosted model may fall short of commercial models on this task.
- Expert reference models are slow to produce, and without them no quality claim can be made.
- Medcrypt also advertises AI-drafted threat models (vendor page, from earlier research).
- Aithra may add SBOM linkage; recheck their pages and demo before M4.
- Solo-founder capacity: M2 to M6 is much larger than v1's SBOM package if every target is kept.
