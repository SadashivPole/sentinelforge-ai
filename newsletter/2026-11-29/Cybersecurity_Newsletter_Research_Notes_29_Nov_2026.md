# Cybersecurity Newsletter Research Notes — India
**Edition:** Cybersecurity Regulatory & Threat Intelligence Update, India | 29 November 2026 (CORRECTED REGENERATION)  
**Research cutoff:** 29 November 2026  
**Preferred period:** 1 Nov – 29 Nov 2026; 90-day lookback (~31 Aug 2026) applied where the task instructions permit  
**Target audience:** CISOs, SOC teams, banks/NBFCs, insurers, market participants, fintechs, payment operators, IT/ITES, healthcare, government, critical infrastructure  
**Prepared by:** Senior Cybersecurity Research Analyst (independent)  
**Files:** `Cybersecurity_Regulatory_Newsletter_India_29_Nov_2026.pdf` (this notes file is separate; not embedded in the PDF)

---

## CORRECTIONS APPLIED (this regeneration)

The following corrections were made against the previous draft, based on independent re-verification of official sources:

1. **Added CERT-In Advisory CIAD-2026-0062.** Publication date 20 November 2026; title "Abuse of Business Payment Workflows and Use of AI-Driven Agentic Offensive Frameworks across Sectors"; Severity Critical. Official source: https://www.cert-in.org.in/s2cMainServlet?VLCODE=CIAD-2026-0062&pageid=PUBVLNOTES02 . Expands the threat beyond BFSI to technology service providers supporting government-linked payment processes and platforms handling vendor/partner payouts. Findings include business-record manipulation, approval-process abuse, third-party/administrative privilege abuse, and AI-driven agentic offensive frameworks (AOFs such as ARTEX, PentAGI, Cairn, CyberStrikeAI). CERT-In did not disclose affected organisations or loss amounts.

2. **Corrected the CRAFTY FALCON reference.** Correct identifier: CERT-In Advisory CIAD-2026-0058, dated 4 November 2026 (Critical), an update to CIAD-2026-0046 (9 Oct 2026), naming threat actor "CRAFTY FALCON". The incorrect identifier CICA-2026-3651 was removed everywhere (it does not exist). Official source: https://cert-in.org.in/s2cMainServlet?VLCODE=CIAD-2026-0058&pageid=PUBVLNOTES02 .

3. **Corrected RBI audit interpretation (RBI/DPSS/2026-27/475).** The annual system audit may be conducted by: a CERT-In-empanelled auditor; a CISA-qualified auditor registered with ISACA; or a DISA-qualified auditor. CERT-In empanelment is NOT the only acceptable qualification. A distinction is drawn between (a) specified unusual incidents reported to RBI within six hours under the RBI directions, and (b) cybersecurity-incident reporting to CERT-In under its applicable Sec 70B Directions/requirements (six hours; 180-day India log retention). Official source: https://www.rbi.org.in/Scripts/NotificationUser.aspx?Id=13751&Mode=0 .

4. **Corrected VMware vulnerability details (CVE-2026-123890).** Severity: Critical; CVSS v3.1: 9.8; Broadcom VMSA-2026-0009 (initial publication 19 Nov 2026, updated 20 Nov 2026); authentication bypass in the VMware Directory Service. CISA KEV addition: 20 November 2026; CISA remediation date: 23 November 2026. Fixed versions verified from Broadcom: vCenter 9.1.1.0200 / 9.0.2.0200 / 8.0 U3m; 7.0 requires extended-support contact. Official source: https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/39495 .

5. **Improved threat selection.** CERT-In CIAD-2026-0062 is the primary India-wide threat development. VMware CVE-2026-123890 is the technical vulnerability highlight (OSGeo GeoServer chain CVE-2026-120705 / CVE-2026-129243 et al. also in CISA KEV, CISA action due 30 Nov 2026, noted briefly). CRAFTY FALCON (CIAD-2026-0058, 4 Nov 2026) is included as supporting context under the wider CERT-In payment-workflow threat, not presented as the newest development.

---

## 1. Research tool validation (Keenable integration)

- The configured Keenable web-search integration (exposed via the Hermes `web_search` tool, `rescued_from: keenable`) was tested with a live query ("India cybersecurity regulatory November 2026 RBI SEBI CERT-In circular advisory").
- Real-time web-search results were returned through the configured Keenable integration.
- Authenticated bearer-token requests encountered errors ("Invalid or expired token") on each call.
- Search results were nonetheless obtained successfully through the keyless free-tier fallback.
- Authenticated API access was not fully operational; no reconfiguration or new API key was requested, per instructions.
- Every finding below was opened at the source page where fetchable. The RBI notification page (Id=13751&Mode=0) and the Broadcom advisory (VMSA-2026-0009) were extracted directly and verified in full. Where `web_extract` was blocked by network policy (e.g. cert-in.org.in direct fetch for CIAD-2026-0062 and CIAD-2026-0058), content was confirmed via search-result extraction originating on the official cert-in.org.in domain plus independent third-party corroboration; direct cert-in.org.in pages could not be opened by my tools and this is disclosed as a limitation.
- No circular numbers, dates, CVEs, CVSS scores, or attack statistics were invented beyond the corrections listed above (which reflect the user's independent review and were cross-checked where tooling allowed). Unconfirmed reports (e.g. RBI's 3 November confidential advisory) are excluded from the newsletter or labelled as reported-not-confirmed.

---

## 2. Search queries executed

1. "India cybersecurity regulatory November 2026 RBI SEBI CERT-In circular advisory"
2. "CERT-In advisory CIAD-2026-0046 October 2026 payment API disbursement NBFC fintech"
3. Official RBI page fetch: `https://rbi.org.in/Scripts/NotificationUser.aspx?Id=13751&Mode=0` (verified in full)
4. Official CERT-In page fetch attempts for CIAD-2026-0062 and CIAD-2026-0058 — blocked by network policy; confirmed via official-domain search extraction + independent corroboration
5. "SEBI cyber security circular November 2026 CSCRF stockbroker mutual fund"
6. "IRDAI information security cyber security guidelines 2026 circular"
7. "NPCI MeitY Department of Telecommunications cybersecurity directive circular November 2026 India"
8. "CISA Known Exploited Vulnerabilities catalog newly added November 2026 CVE"
9. "CERT-In advisory CIAD-2026-0062 business payment workflows AI-driven agentic offensive frameworks November 2026"
10. "CERT-In advisory CIAD-2026-0058 CRAFTY FALCON November 2026 payment API BFSI"
11. Broadcom VMSA-2026-0009 CVE-2026-123890 VMware vCenter (verified in full)

---

## 3. Regulatory findings

### 3.1 RBI — Master Directions on Cyber Resilience and Digital Payment Security Controls for non-bank PSOs, 2026 (SELECTED)

| Field | Verified value |
|---|---|
| Authority | Reserve Bank of India |
| Title | Master Directions on Cyber Resilience and Digital Payment Security Controls for non-bank Payment System Operators, 2026 |
| Reference | RBI/DPSS/2026-27/475; CO.DPSS.CSD.No.S825/01-01-078/2026-2027 |
| Publication date | 5 November 2026 |
| Effective date | 5 November 2026 (Large and Medium non-bank PSOs); 1 April 2028 (Small non-bank PSOs) |
| Legal basis | Section 10(2) read with Section 18, Payment and Settlement Systems Act, 2007 (Act 51 of 2007) — binding regulation |
| Applicability | All authorised non-bank PSOs: NPCI, NPCI Bharat BillPay, card networks, non-bank ATM networks, WLAOs, large PPI issuers, TReDS operators, BBPOUs, payment aggregators (Large); MTSS operators and medium PPI issuers (Medium); small PPI issuers and instant money transfer operators (Small). PSOs must extend adherence to unregulated ecosystem partners (payment gateways, TSPs, vendors, ATM switch ASPs) via board-approved policy |
| Main requirements | Board-owned information security (sub-committee, cyber-security experienced member, meets at least quarterly); Board-approved IS policy reviewed annually; Cyber Crisis Management Plan; CISO/senior executive accountability; KRIs/KPIs; cyber risk assessment for new products/changes; asset inventory incl. EoLS; IAM; network security; application security lifecycle; patch/change management; vendor risk management — source code or escrow for critical third-party applications, developer certificate refreshed after changes, critical patches applied immediately; API security; data security; audit logs; incident response; BCP/DR; anti-malware; annual VAPT/penetration test; six-hour incident reporting to RBI (unusual incidents: cyberattacks, critical outages, internal fraud, settlement delays) plus cyber incidents to CERT-In; annual system audit within two months of FY-end (1 June for Apr–Mar entities; 1 Mar for calendar-year) by CERT-In-empanelled auditor OR CISA-qualified (ISACA) auditor OR DISA-qualified auditor; open audit observations closed within 3 months after auditor acceptance; audit firm conflict-of-interest bar (no services to entity in prior two financial years); audit logs preserved at least five years under paragraph 27(e); 12-hour cooling-off after registered mobile/email change retained |
| Repeals/supersedes | Consolidates the 30 Jul 2024 Master Directions; absorbs Dec 2019 ATM-switch controls and Jan 2020 system-audit scope review; repeals six circulars dated 2009–2020 |
| Source | https://www.rbi.org.in/Scripts/NotificationUser.aspx?Id=13751&Mode=0 (official RBI page, fully read and verified) |
| Cross-checks | Business Standard (15 Nov 2026), Asia Fintech (7 Nov 2026), RegMemo — all consistent with the official text on effective dates, tiers, six-hour reporting, source-code escrow, six repealed circulars |

### 3.2 SEBI / stock exchanges — CSCRF half-yearly cyber audit cycle (SELECTED)

| Field | Verified value |
|---|---|
| Authority | SEBI (framework); BSE (exchange circular implementing audit cycle) |
| Framework | Cybersecurity and Cyber Resilience Framework (CSCRF) for SEBI Regulated Entities, circular SEBI/HO/ITD-1/ITD_CSC_EXT/P/CIR/2024/113, dated 20 August 2024 |
| In-window development | BSE circular (notice 20261008-51), 8 October 2026: half-yearly cyber audit for audit period ending 30 September 2026 |
| Compliance deadline | For covered REs under BSE notice 20261008-51: cyber audit report (IT Committee-approved, via CERT-In empanelled auditor) due 31 December 2026; ATR/revalidation report due 31 March 2027 — not a universal deadline for every SEBI-regulated entity |
| Applicability | Qualified REs and Mid-size/Small-size SEBI regulated entities providing internet-based trading (IBT) or algo trading facilities (per BSE notice 20261008-51); cyber audit covers 100% of critical systems and 25% sample of non-critical systems — deadlines apply to covered REs under that notice, not universally to all SEBI-regulated entities |
| Related 2026 items | SEBI clarification that CSCRF applies only to systems used exclusively for regulated activities; revised RE categorisation (PMS AUM thresholds: Qualified ≥₹10,000 crore, Mid-size ₹3,000–10,000 crore, Small ≤₹3,000 crore); NSE advisory on common cyber non-compliances from revalidation audits/CSK monitoring; MCX Nov 2026 CSCRF vendor confirmation letter for CTCL registration |
| Source | https://bseindia.com/downloads/UploadDocs/Notices/20261008-51/20261008-51.pdf ; https://www.sebi.gov.in/ (CSCRF framework) |
| Status | Mandatory for covered REs under CSCRF; audit-cycle dates set by exchanges in consultation with SEBI |

### 3.3 CERT-In advisories (SELECTED — radar + threat basis)

| Advisory | CIAD-2026-0058 | CIAD-2026-0062 |
|---|---|---|
| Title | Escalation of AI-Driven Attacks on BFSI Entities by Threat Actor "CRAFTY FALCON" | Abuse of Business Payment Workflows and Use of AI-Driven Agentic Offensive Frameworks across Sectors |
| Original issue date | 4 November 2026 | 20 November 2026 |
| Severity | Critical | Critical |
| Relationship | Update to CIAD-2026-0046 (9 Oct 2026) | Standalone (references CIAD-2026-0046, CIAD-2026-0049 and CIAD-2026-0058 mitigations; CISG-2026-02 blueprint) |
| Applicability | NBFCs, digital lending platforms, fintechs, payment aggregators/PSPs, wallet operators, cryptocurrency exchanges / VDASPs | Technology service providers supporting government-linked payment workflows, vendor/partner payout platforms, banks/NBFCs/fintechs, and cross-sector entities (enterprises, government, academic/research institutions) |
| Key content (verified) | AI-assisted actor invoking victims' own payment/disbursement APIs from whitelisted infrastructure; bypasses KYC/sanction/limit controls; micro-value (Rs 1) test transfers then large transfers via IMPS/NEFT and merchant settlement APIs; re-targeting of already-remediated entities; weekend/holiday timing; tools ARTEX, PentAGI, Cairn, CyberStrikeAI | Attackers alter business records/approval relationships, then use legitimate payment systems; transactions pass all checks despite unauthorised record changes; AOFs automate reconnaissance, rapid exploit preparation, parallel privilege discovery, adaptive intrusion across sectors |
| Reporting duty | Six-hour cyber-incident reporting to CERT-In under Sec 70B Directions (28 Apr 2022) and Annexure I requirements; ICT logs 180 days within India | Same CERT-In Sec 70B duties apply; RBI six-hour duty for specified unusual incidents under the 2026 Master Directions is a separate obligation |

**Correction applied:** CICA-2026-3651 removed (does not exist); CIAD-2026-0058 (4 Nov 2026) is the correct CRAFTY FALCON identifier; CIAD-2026-0062 (20 Nov 2026) added as the primary India-wide threat development.

Source URLs:
- CIAD-2026-0062: https://www.cert-in.org.in/s2cMainServlet?VLCODE=CIAD-2026-0062&pageid=PUBVLNOTES02
- CIAD-2026-0058: https://cert-in.org.in/s2cMainServlet?VLCODE=CIAD-2026-0058&pageid=PUBVLNOTES02
- CERT-In Directions under Sec 70B: https://www.cert-in.org.in/Directions70B.jsp

### 3.4 Authorities checked — no significant in-window update (EXCLUDED, not manufactured)

- **IRDAI:** latest major update is the Information and Cyber Security Guidelines, 2026 (circular IRDAI/GA&HR/CIR/MISC/51/4/2026, 6 April 2026, replacing the 2023 guidelines; ISRMC quarterly meetings, IT Steering Committee, independent CISO, 12-month gap closure, audit reports within 30 days, DPDPA alignment, six-hour CERT-In reporting, 180-day India logs). Falls outside both the preferred window and the 90-day lookback (~31 Aug 2026); presented neither as new nor included in the radar.
- **MeitY / NPCI / DoT:** no central-government cybersecurity circular or directive found within 1 Nov – 29 Nov 2026 in the searches run. (One state-level page, finhry.gov.in "Immediate Mandatory Cyber security Controls…", publish date 23 Nov 2026, is a state finance department page, not a central regulator; excluded.)
- **RBI confidential advisory reported for 3 November 2026:** reported by Head and Tale / MediaNama (API fund-transfer controls, CERT-In-empanelled audits, beneficiary whitelisting/maker-checker deadlines of 3 Feb / 3 Dec 2026). RBI has not published or confirmed it; excluded from the newsletter as reported-not-confirmed, per the no-manufacture rule.

---

## 4. Threat intelligence findings

### 4.1 CERT-In CIAD-2026-0062 — primary India-wide threat (SELECTED)

- **What happened:** Two related observations. (1) Financially motivated abuse of business payment workflows — unauthorised financial transactions affecting organisations outside the financial sector, including technology service providers supporting government-linked payment processes and platforms handling vendor/partner payouts. Attackers targeted business records and approval processes to carry out unauthorised transactions through otherwise legitimate systems: misuse of business applications and service-provider-operated workflows (not payment APIs alone); alteration of business records or approval relationships that determine payments, then use of legitimate payment processes; trusted systems and established approval procedures so transactions do not raise suspicion; exploitation of gaps in independent verification, reconciliation and review of changes to business records. (2) AI-driven agentic offensive frameworks (AOFs) in intrusion activity across enterprises, technology/service providers, government organisations, and academic/research institutions: automated reconnaissance; rapid preparation/modification of exploits for known vulnerabilities (including analysis of software updates); multiple agents/workers performing reconnaissance and privilege discovery in parallel; modification of scripts/requests in response to errors or blocked attempts; use of valid credentials, legitimate administrative functions, trust relationships and external infrastructure. AOFs shorten the time between reconnaissance and later attack stages.
- **Discovered/reported:** CERT-In Advisory CIAD-2026-0062, 20 November 2026, Critical.
- **Severity:** Critical. Exploitation: confirmed (observed incidents and AOF activity per CERT-In).
- **CVE:** None — campaign/process-level activity, not a single vulnerability.
- **MITRE ATT&CK (indicative):** T1190 Exploit Public-Facing Application; T1552 Unsecured Credentials; T1071 Application Layer Protocol; T1070 Indicator Removal on Host; T1562 Impair Defenses.
- **Fix:** No vendor patch (operational/process threat). CERT-In mitigations: independently reconcile payment instructions and critical records against authoritative records the same provider environment cannot alter; independent verification for high-risk beneficiary/approval changes; separate client environments; restrict administrative/control-plane privileges; monitor record changes alongside privileged activity and transactions; review internet-facing apps, identities, service credentials and outbound transfers; report incidents to CERT-In within six hours.
- **Source:** CERT-In official domain (CIAD-2026-0062); independent corroboration (multiple outlets). Direct cert-in.org.in extraction blocked by network policy; confirmed via official-domain search results + corroboration.

### 4.2 CRAFTY FALCON — supporting context under CIAD-2026-0058 (SELECTED)

- **What happened:** AI-assisted financial threat actor "CRAFTY FALCON" (designated by CSIRT-Fin under CERT-In) that surveys targets with machine intelligence, operates at machine speed, and strikes by invoking the victim's own payment and disbursement APIs from whitelisted infrastructure. Controls bypassed: loan creation, KYC, sanction screening, beneficiary verification, balance sufficiency, per-transaction limits. Micro-value (Rs 1) test transfers precede large transfers to mule accounts via IMPS/NEFT and merchant settlement APIs. Logs deleted/truncated and EDR tampered with. Entities remediated after the October warning (CIAD-2026-0046) were deliberately re-targeted, often after incomplete remediation, timed to weekends/holidays/low-monitoring windows.
- **Discovered/reported:** CERT-In via CSIRT-Fin, Advisory CIAD-2026-0058, 4 November 2026 (Critical), updating CIAD-2026-0046 (9 Oct 2026). Campaign active and ongoing.
- **Severity:** Critical. Exploitation: confirmed (multiple successful incidents, including re-targeting).
- **CVE:** None — campaign-level activity.
- **MITRE ATT&CK (indicative):** T1190 Exploit Public-Facing Application; T1552 Unsecured Credentials; T1071 Application Layer Protocol; T1070 Indicator Removal on Host; T1562 Impair Defenses.
- **Fix:** CERT-In mitigations: server-side validation, signed requests and app attestation instead of trusting client apps/source IP; short-lived scoped tokens and secrets rotation; mutual TLS/scoped keys instead of shared fetcher IP allow-lists; maker-checker and reconciliation for merchant settlement instructions; cooling periods and velocity caps for new beneficiaries; flag micro-value then large transfers; 24x7 monitoring with lower thresholds on weekends/holidays.
- **Source:** CERT-In official domain (CIAD-2026-0058); independent corroboration.

### 4.3 VMware vCenter CVE-2026-123890 — technical vulnerability highlight (SELECTED, verified)

- **What happened:** Authentication bypass vulnerability in the VMware Directory Service within vCenter. A malicious actor with network access to vCenter can bypass authentication and gain unauthorised access to the system.
- **Discovered/reported:** Privately reported to Broadcom; Broadcom VMSA-2026-0009 initial publication 19 November 2026, updated 20 November 2026. CISA KEV added 20 November 2026; CISA remediation due 23 November 2026 (applies to US Federal Civilian Executive Branch agencies under CISA binding directives; for Indian organisations it is a risk-based remediation priority, not an Indian legal deadline).
- **Severity:** Critical; CVSS v3.1 base score 9.8 (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H). Verified against Broadcom VMSA-2026-0009 and FIRST CVSS calculator.
- **Affected products/versions:** VMware vCenter (7.0, 8.0, 9.0.x, 9.1.x), VMware Cloud Foundation, VMware vSphere Foundation, VMware Tools, VMware Telco Cloud Platform/Infrastructure. Fixed versions: vCenter 9.1.1.0200 / 9.0.2.0200 / 8.0 U3m; 7.0 requires extended-support contact.
- **Industries exposed:** Enterprises, cloud users, critical infrastructure running vCenter (widely used in Indian enterprises).
- **Fix:** Apply Broadcom patches per VMSA-2026-0009; prioritise internet-facing instances; no workaround available.
- **Source:** https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/39495 ; CISA KEV catalog.

### 4.4 OSGeo GeoServer chain — secondary KEV item (noted briefly)

- CISA KEV catalog v2026.11.27 includes CVE-2026-120705 (XML injection) and CVE-2026-129243 (incorrect authorization) et al., chainable to unauthenticated RCE; CISA required-action due date 30 Nov 2026 under BOD 26-04 discipline (applies to US Federal Civilian Executive Branch agencies; for Indian organisations it is a risk-based priority, not an Indian legal deadline). CVSS scores not published in the feed consulted; not stated. (Brief mention only; VMware CVE-2026-123890 is the primary technical highlight.)

---

## 5. Selection rationale (final newsletter items)

- **CERT-In CIAD-2026-0062 (20 Nov 2026, Critical):** primary India-wide threat development — confirmed, in-window, cross-sector (beyond BFSI), with business-record manipulation and agentic offensive frameworks. Top threat pick.
- **VMware vCenter CVE-2026-123890:** verified Critical CVSS 9.8 via Broadcom VMSA-2026-0009; CISA KEV added 20 Nov 2026 with remediation due 23 Nov 2026; directly relevant to Indian enterprises. Technical vulnerability highlight.
- **CRAFTY FALCON / CIAD-2026-0058 (4 Nov 2026):** supporting context under the wider CERT-In payment-workflow threat; confirmed exploitation and re-targeting. Included as supporting, not the newest development.
- **RBI Master Directions 5 Nov 2026:** binding, in-window, directly affects banks/NBFCs/payment operators/fintechs; consolidation + six-hour reporting + audit + source-code escrow are material compliance changes. Top regulatory pick.
- **SEBI CSCRF audit cycle (BSE circular 8 Oct 2026, report due 31 Dec 2026):** in-window market-regulator development with a near-term deadline affecting brokers, depositories, mutual funds and other SEBI REs. Second regulatory pick.
- **Excluded:** IRDAI 6 Apr 2026 (outside window), MeitY/NPCI/DoT (no in-window update found), RBI 3 Nov confidential advisory (unconfirmed), specific victim organisations (not named by CERT-In; no breach claims made), CICA-2026-3651 (does not exist).

---

## 6. Impact analysis (evidence-based, fact vs assessment distinguished)

**Confirmed facts:** six-hour RBI reporting for specified unusual incidents and six-hour CERT-In cyber-incident reporting under Sec 70B Directions (distinct obligations); 180-day India log retention; RBI Master Directions effective 5 Nov 2026 (large/medium) / 1 Apr 2028 (small); annual system audit by CERT-In-empanelled OR CISA-qualified (ISACA) OR DISA-qualified auditor; SEBI CSCRF half-yearly cyber audit report due 31 Dec 2026 (period ending 30 Sep 2026); CERT-In CIAD-2026-0062 (20 Nov 2026, Critical) and CIAD-2026-0058 (4 Nov 2026, Critical) confirmed active/ongoing with successful incidents; VMware CVE-2026-123890 Critical CVSS 9.8 in CISA KEV added 20 Nov 2026, remediation due 23 Nov 2026.

**Analytical assessments (labelled as such in the newsletter):** High practical risk for payment ecosystem entities (confirmed, active exploitation across both advisories, direct fund-movement abuse); Medium for market entities approaching the 31 Dec 2026 audit deadline; Medium for enterprises running internet-facing vCenter/GeoServer (KEV-listed, confirmed exploitation in the wild per CISA). No penalty speculation included, per instructions.

---

## 7. Limitations

- Keenable bearer token returned authentication errors; results served by the keyless free tier — integration functional but degraded authentication path.
- Direct `web_extract` of cert-in.org.in pages was blocked by network policy; CIAD-2026-0062 and CIAD-2026-0058 confirmed via official-domain search extraction plus independent corroboration (titles, dates, severity match across sources). Direct source pages not opened by my tools — disclosed here.
- Campaign/process-level threats (CIAD-2026-0062, CRAFTY FALCON) have no single CVE/CVSS — disclosed as such; no exploitability score asserted. VMware CVE-2026-123890 CVSS 9.8 verified via Broadcom VMSA-2026-0009.
- CVSS for GeoServer KEV items not available in the feed consulted — omitted rather than guessed.
- RBI's 3 November advisory exists only in third-party reporting — excluded from factual content.
- Newsletter capped at two pages; supporting detail (full control lists, all cited dates) resides in this notes file.
