# Med-Device Premarket Cybersecurity Tool: Brainstorm Notes

Started: 2026-11-22. Status: brainstorming, no design approved, nothing built.

## Goal
Solo-built tool for small businesses with a realistic path to $500K+/year. Novel, niche, low competition (or a clear gap despite competition).

## Founder advantage
- Healthcare technology business management experience
- Cybersecurity expertise, specifically medical devices
- Open to other sectors. Wants to use agentic coding, automation and data analysis.

## Pattern behind the idea
Regulation-driven compliance work that small firms cannot afford to hire consultants for. Deadlines and budgets are real, and per-submission pricing lets a few customers reach $500K.

## Chosen direction
FDA premarket cybersecurity (510(k), De Novo, PMA; FD&C Act 524B) for small medtech startups.

## Competitor research (vendor marketing pages only, unverified)
| Company | Offering | Price signal | Software or AI |
|---|---|---|---|
| CyberMed (cybermed.ai) | 30-day CyberSprint, 14 deliverables, fixed scope | From $30K ($18K docs + $12K testing) | None mentioned |
| Medcrypt (medcrypt.com) | Former-FDA-reviewer services plus platform (MSI, Helm) | Pen tests $15K–$25K; platform pricing not read (medcrypt.com/pricing) | Yes: threat models drafted from architecture, SBOM validation, free self-serve readiness check |
| Blue Goat Cyber (bluegoatcyber.com) | Fixed-fee premarket package | Not published | GoatWatch SBOM tool, bundled with engagements |
| MedSec (medsec.com) | Mock submission, early review, deficiency support | Not published | None mentioned |

Not yet read: Medcrypt pricing page, MedSec templates/BRIDGE, Blue Goat FAQ and deficiency-response pages, CyberMed /pricing.

## Findings
- Cheapest published entry is about $15K (pen test alone); full packages start at $30K. Gap: startups with 10–30 staff and a first 510(k).
- Competitors lean on trust claims ("zero rejections", "100% approval"). A solo founder can't match these, so compete on speed, price, transparency.
- Medcrypt's free readiness check makes a readiness checker a weak wedge.
- Blue Goat bundles SBOM monitoring free, so a standalone SBOM monitor faces price pressure.

## Approaches considered
1. **Self-serve documentation platform**: upload architecture docs, get drafted threat model, risk assessment, SBOM analysis, eSTAR mapping. About $3–6K per submission or ~$400/month; ~100–125 submissions/year at $4–5K reaches $500K. Biggest gap, highest trust and quality risk.
2. **Tooling for consultants and in-house regulatory teams**: about $500/month, ~85 customers. Easier distribution; lower ceiling; buyers are also potential competitors.
3. **Hybrid (recommended)**: #1 plus optional paid expert review by the founder ($2–4K). Review revenue funds early work and teaches where the drafting engine fails. Requires founder as named sign-off.

## Decision (2026-11-22)
Founder chose: **purely software first (approach #1), then add paid expert sign-off later (evolving into #3).** Phase 1 has no personal involvement in customer deliverables, so the tool must position itself as a drafting aid; the customer owns risk acceptance and the submission.

## Wedge decision (2026-11-22)
Founder said threat model and SBOM are both hardest (secondhand: they have not filed a submission themselves). Chose **SBOM first** as the MVP wedge, as an FDA-ready SBOM package (required fields, known-vulnerability assessment, support/end-of-support status), not a bare SBOM. Threat model is second. Still to validate with 3-5 startup regulatory leads.
Risk: Medcrypt already offers SBOM validation and Blue Goat bundles SBOM monitoring free, so a plain SBOM is a weak differentiator. The FDA-specific layer has to be the value.

## Open question
What does a small startup actually have in hand at the SBOM step (source repo, build files, firmware image, a vendor component list, nothing)? This decides what the tool takes as input.

## Other ideas shortlisted earlier (not pursued yet)
- Post-market SBOM/CVE monitoring for device makers
- CMMC compliance for small defense suppliers
- Denial-appeal automation for small medical practices
- Cross-sector "deadline-driven compliance" tools for newly regulated small niches

## Non-healthcare niche scan (2026-11-22, vendor/law-firm web results, unverified)
- **EU Cyber Resilience Act (small hardware/IoT/software makers):** reporting obligations live since 2026-09-11 (24h early warning, 72h notification, fines up to EUR 15M or 2.5% turnover); machine-readable SBOM mandatory 2027-12-11. Vendors found are enterprise-oriented (Sonatype, Mend, Black Duck, Keysight). Strong overlap with the SBOM wedge.
- **EU Deforestation Regulation (small importers):** large operators 2026-12-30; micro/small enterprises 2027-06-30. Vendors: osapiens, Assent. Risk: repeated delays and a simplification review.
- **FTC Safeguards Rule (small tax/CPA firms, auto dealers, mortgage brokers):** already in force; written security plan and breach reporting; under-5,000-consumer carve-out for some requirements. Competition and pricing not found.
- **European Accessibility Act (small EU-selling ecommerce):** live since 2025-06-28; crowded (accessiBe, AudioEye, UsableNet). Weak differentiation.
- **CMMC (small defense suppliers):** correction to earlier note: Phase 2 (planned 2026-11-10) was suspended 2026-07-13; restart options under review. SBA estimated 120,000+ small firms affected, about 100 approved assessors. Demand real, timing uncertain.

## Axios "AI 2027 / cyber becomes weather" article (pasted by founder, 2026-11-22; claims are the article's, not verified by us)
Key points: 50+ leaders expect constant, AI-driven attacks over the next 18 months; AI that builds software also finds/exploits bugs; defense is costly and top firms are booked; remediation itself causes outages (recent Microsoft, FAA, Chase incidents); open-source agentic attack tool "ARTEX" flagged by FBI; JPMorgan-led Alliance for Critical Infrastructure covers giants only.
Market gaps derived (our inference, unvalidated):
1. Vulnerability triage + safe remediation for small software/product makers (pairs with EU CRA 24h clock and SBOM engine) <- current favorite
2. Outage/continuity readiness for small businesses ("cyber weather"): dependency map, playbooks, auto-generated tabletop
3. Low-cost exposure assessment for small utilities and critical-infrastructure suppliers (slow gov sales, ICS expertise needed)
4. "Agentic-attack readiness" assessment sold through small MSPs

## ARTEX repo analysis (2026-11-22, high-level/defensive framing only)
GitHub BaaRai/ARTEX: self-hosted LLM-driven "autonomous pentesting" platform (planner + worker agents, asset/finding graphs, evidence capture, human-in-loop gates). AGPL-3.0, 16.1k stars / 6.1k forks, 1,343 commits -- substantial, not a toy repo. Confirms the article's framing: offensive automation tooling is now open-source and well-resourced.
Decision: did NOT build toward replicating/extending this tool (dual-use/offensive). Used it only to validate defensive market gaps.
Defensive controls it implies a market for: bot/agent-traffic detection (WAF, rate limiting, behavioral anomaly detection), EDR + egress monitoring for unauthorized tool execution, session/auth hardening (MFA, short-lived tokens) since it targets authenticated sessions via browser capture, continuous external attack-surface management, and authorized-testing governance/logging.
-> Reinforces gap #1 (vulnerability triage for small makers) and adds a new candidate: "small-business attack-surface + bot/agent-traffic monitoring" -- but this is detection/monitoring, a more crowded and infra-heavy space than compliance-driven software.

## ARTEX-as-backend / "AI pentest + remediation for small business" (2026-11-22, explored and rejected as primary idea)
Checked whether an authorized-pentest-plus-remediation product (using an agentic pentesting engine as the backend, run only against client-authorized assets under signed scope agreements) is a good niche. It is NOT low-competition:
- XBOW: web/API AI pentesting, enterprise-priced, quote-only since mid-2026 (was ~$4K-$8K/test).
- Horizon3.ai NodeZero: internal network/AD focus, $25K-$32.5K packages, just raised $250M (2026-07-29) -- well-funded.
- Pentera: enterprise validation platform, $100K+ (third-party estimate).
- Ridge Security PurpleRidge 3.0 (RSAC 2026): explicitly agentic AI pentesting FOR SMBs.
- Aikido: $350-$1,050/mo flat tiers, pentests from $4K -- already cheap and transparent for small biz.
- Ethiack: EUR 1,790/year -- very cheap, already serving this exact price-sensitive segment.
- Intruder, Escape, Invicti, Cobalt: all ship AI-driven remediation guidance already (prioritized by business impact, not just CVSS).
Verdict: crowded, well-funded (one competitor just raised $250M), and multiple players already target the small-business price point with remediation guidance built in. This fails the "low competition" screen the founder set at the start. Not pursuing as a standalone product.
Narrow angle not yet ruled out: pentest evidence auto-mapped to a SPECIFIC compliance deadline (CRA reporting, FTC Safeguards written security plan, FDA 524B) rather than generic pentesting -- differentiation would be the compliance mapping, not the testing engine itself. Revisit only if CRA/FTC deep dive wants a testing component.

## CRA deep dive (2026-11-22, unverified vendor/law/gov sources)
- Scope: "manufacturer" includes software vendors and connected-product makers, even if they don't see themselves that way (Pinsent Masons, Heuking). Free/non-commercial FOSS and non-commercial individuals are out of scope; paid or recurring-donation-funded open source likely in scope (Linux Foundation). No blanket small-business exemption found; CRA recitals reference the EU SME definition, no carve-out confirmed from these sources.
- Timeline: reporting obligations live since 2026-09-11; main CE-marking/SBOM obligations from 2026-12-11... correction: full application 2027-12-11 (sources conflict on exact framing, treat Dec 2027 as the main deadline).
- Existing small-vendor tools already in market: CRA-Ready ($49-99/mo, SBOM + vuln monitoring for small SaaS), CRA Manager, CRA Evidence, CVD Portal (contract-based pricing), Eclipse Foundation's free OCCTET toolkit (EU-funded, for SMEs/open source). Free SCA/SBOM tools: Anchore, Trivy, OSV-Scanner, OWASP depscan, Microsoft sbom-tool.
- KEY FINDING: ENISA's Single Reporting Platform (CRA SRP, v1.2.1 as of 2026-10-20) has NO API at launch -- all 24h/72h/14-day reports must be entered manually via web form. No committed API date published. This means no competitor has (or can yet build) a direct-submit integration; the differentiated product is monitoring + fast triage + pre-filled draft for the human to paste in, not the generic SBOM/vuln-scan already sold by CRA-Ready et al.
- Verdict: low-end SBOM/doc generation is already served at $49-99/mo. The recurring OPERATIONAL workflow (continuous monitoring -> "is this reportable under the 24h/72h clock" triage -> pre-drafted SRP submission) is NOT yet served and fits agentic-coding strengths better than static doc generation. This is the differentiator, not generic CRA compliance software.

## FTC Safeguards deep dive (2026-11-22, unverified vendor/gov sources)
- Coverage: non-bank financial institutions -- mortgage brokers/lenders, finance companies, check cashers, collection agencies, credit counselors, tax preparers, most auto dealers that finance/lease. No national count of covered entities found.
- Small-business relief: firms holding data on <5,000 consumers are exempt from written risk assessment, incident response plan, and annual board reporting, but still need a written security program.
- KEY FINDING: for the tax-preparer segment specifically, the IRS already publishes a FREE 28-page WISP template (Publication 5708) plus Publication 4557 (background) and 5709 (summary flyer) via the "Security Summit." This largely solves the "write us a WISP" product for tax preparers -- that specific pain is free today.
- Pricing found: VeriShield WISP-as-a-service at $999/year (vendor marketing, unverified) -- notably this is ABOVE the free IRS template, so it must be selling convenience/customization, not the document itself.
- Enforcement: no 2026 FTC Safeguards Rule fine against a SMALL business found in these searches. Found actions involve larger players (Illuminate Education ed-tech ~10M students, Ascension mortgage data, Illusory Systems/Nomad $186M breach) -- i.e., enforcement so far targets bigger or higher-harm cases, not small single-location businesses. This weakens the urgency/fear-of-fine driver for small buyers.
- Verdict: tax-preparer sub-segment is largely pre-solved for free; auto dealers and mortgage brokers (no free government template found for them) may still be underserved, but no enforcement evidence against small players reduces buying urgency. Weaker candidate than CRA.

## Recommendation (2026-11-22)
CRA direction preferred over FTC Safeguards: real fines (up to EUR 15M / 2.5% turnover), recurring legal deadlines (24h/72h/14-day clock) rather than one-time documentation, and a validated, currently-unserved operational wedge (monitor -> triage -> pre-drafted SRP submission) because ENISA's platform has no API. FTC Safeguards' core "write the WISP" pain is largely free already (IRS Pub 5708) for its biggest likely segment (tax preparers), and no small-business enforcement evidence was found to create urgency.
Next step candidates: (a) validate CRA SBOM/triage wedge with 3-5 small connected-product or software companies selling into EU; (b) explore FTC Safeguards only for auto dealers/mortgage brokers specifically (no free template found there), not tax preparers.

## CRA wedge sizing (2026-11-22) -- ENISA SME CRA Survey Report (June 2026, N=194, self-selected "more engaged" SMEs, 31 countries, NOT statistically representative per ENISA's own caveat) -- STRONGEST primary evidence found so far
Full text extracted from PDF via pdftotext (WebFetch couldn't decode it). Key numbers:
- 69.6% say they ARE in CRA scope; 20% "not sure"; only 10% confident they're not in scope. Even among AWARE respondents, understanding of documentation (13% good/very good) and conformity assessment (14%) is lowest of all topics.
- Roles: software developers 41%, service providers/integrators 27%, final product manufacturers 20%, importers/distributors 17%, hardware/connected-device manufacturers 14%.
- Size split: micro 27%, small 36%, medium 37%. 63% have <EUR10M turnover.
- Practice gaps that match our wedge: SBOM used by only 34.5%; threat modeling by only 24%; vulnerability management process by only 41%; 36% of microcompanies have NO incident response plan at all; incident response/lifecycle management is the lowest-scoring maturity domain overall (2.6/5).
- DIRECT DEMAND SIGNAL: "Technical tools that help assess compliance" requested by 68% (132/194) -- the single highest operational-support category. Templates (73%) and financial/cost support (142/194 = 73%, joint-highest overall) also top-ranked.
- Top anticipated challenges: understanding required documentation (66%) and conformity assessment (66%), resource/staff limits (61%), financial impact (56%).
- ENISA's own recommendation explicitly ties incident-response gap to "clear guidance on when and how to use ENISA's Single Reporting Platform" -- independent confirmation the reporting-workflow gap is real and currently unaddressed.
- Caution flagged by ENISA itself: guidance "should be easy to use, without requiring companies to rely on additional tools, external support or consultants, and should be freely accessible" -- reflects strong price sensitivity, especially at micro scale (1-9 employees, 57% have nobody responsible for cybersecurity).

## Competitive crowding update -- readiness-check layer is ALSO filling up fast
Found additional free/low-cost entrants at the "readiness check" layer since last pass: FOSSA (CRA readiness assessment/scanner, lead-magnet), TÜV (CRA Quick Check), CRACOWI (EU-funded quick-check tool), "Cyber Resilience Platform" (launching on Product Hunt), CertCore, Kunnus, UL's "CRA companion software". Combined with CRA-Ready ($49-99/mo SBOM+monitoring) and Eclipse OCCTET (free EU-funded toolkit), BOTH the SBOM-generation layer AND the one-time readiness-assessment layer are now crowded with free or near-free tools.
-> Reinforces: the wedge must stay strictly on the CONTINUOUS monitor -> triage -> pre-drafted-SRP-submission workflow (the no-API reporting gap), not slip into "yet another readiness checker" or "yet another SBOM generator" -- those are commoditizing.

## Market sizing (honest caveat: no authoritative EU-wide TAM count found)
No official count of EU companies in CRA scope exists in sources checked. StartupBlink: 13,000+ hardware/IoT startups worldwide (not EU-specific, not SaaS). EU has ~25M SMEs total (Eurofound) but that's all SMEs, not digital-product makers specifically. Recommend NOT relying on a top-down TAM estimate; instead validate bottom-up via direct outreach (see below) and treat the revenue math as "how many customers do we need," testing plausibility against known breadth (CRA covers most software developers + connected-product makers selling into a 450M-person single market) rather than a precise denominator.

## Revenue math at various price points (to reach ~$500K/year)
Given high price sensitivity among micro firms but real budget among small/medium (10-249 employees, which is 73% of the survey sample), target small/medium primarily:
- $249/month ($2,988/yr) flat: ~167 customers for $500K.
- $399/month ($4,788/yr) for multi-product companies: ~104 customers.
- Realistic blend: ~120-150 paying customers at $250-450/mo average reaches $500K-650K ARR.
- Starter tier for micro companies ($49-79/mo) mainly as a funnel/awareness play, not the revenue engine -- matches their stated price sensitivity and the free-tool competition already serving that tier.

## Validation plan (next step, not yet executed -- requires founder to run outreach; I cannot interview companies myself)
Interview script (5-7 qs): (1) Do you know if you're in CRA scope? (2) Do you have an SBOM / threat model / vulnerability process / incident response plan today? (3) How do you currently track new CVEs against your components? (4) Walk me through what you'd do today if a reportable vulnerability showed up -- how would you decide reportability and meet the 24h/72h clock? (5) What free or paid tools have you tried, and where did they fall short? (6) Would you pay $250-400/month for continuous monitoring + a pre-filled, ready-to-submit SRP draft? (7) Who in your org owns this today?
Concrete channels to recruit real interviewees (identified from research, not yet contacted):
- balena developer forum thread: "2026 Cyber Resilience Act (CRA) awareness and readiness report" (forums.balena.io) -- active edge/IoT developer community already discussing this.
- EEVblog electronics forum thread "Scope of EU Cyber Resilience Act" -- hardware/electronics makers, including small-supplier concerns.
- LinkedIn: search posts/comments mentioning "Cyber Resilience Act" + "SME"/"startup"; DM posters directly.
- Industry associations named in the ENISA survey as influential channels: national cybersecurity authorities, DIGITAL SME Alliance, ACT | The App Association (represents small app/connected-device companies).
- Adjacent competitor/maker contacts (for market intel, not as customers): makers of "CRA Readiness Check" (Product Hunt), "Cyber Resilience Platform" (Product Hunt), CertCore, Kunnus -- worth asking what demand/objections they're seeing, and whether a partnership (they handle one-time readiness, we handle ongoing monitoring/reporting) makes sense later.

## Outreach drafts (2026-11-22) -- for founder to send/post, not yet sent
Three drafts written: (1) forum post for balena/EEVblog-style technical communities, (2) LinkedIn DM for people posting about CRA, (3) LinkedIn public post to draw inbound replies. All deliberately avoid pitching a product or asking "would you pay" -- lead with curiosity about current workflow, ask for a 15-min call, offer to share findings back. Full text of all three drafts is in the conversation; copy from there when ready to send. Willingness-to-pay question comes later, after hearing how they handle it today, not in first outreach.
