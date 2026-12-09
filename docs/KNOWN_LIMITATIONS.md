# Known Limitations

Documented limitations of the SentinelForge AI detection rules. These are
known trade-offs where precision and recall cannot both be maximized without
additional data sources (destination reputation, process reputation, etc.).

## C2Beacon — 20 unresolved false positives

**Count:** 20 benign events flagged across all labeled sources
(8 on generated corpus, 12 on held-out set).

**Cause:** All 20 FP use standard port 443 with non-suspicious processes
(svchost.exe, EDRAgent.exe) at low connection frequency (1.2–2.4 conn/hour).
Six held-out TP events also use port 443, confirming that port alone cannot
separate benign from malicious periodicity.

**Why not fixed:** Excluding standard port 443 + non-suspicious process would
drop TP recall — malware can beacon over 443 from svchost.exe. Destination
reputation or process reputation data (beyond name matching) is required to
separate these, but is not available in normalized event fields.

**Mitigation:** These events are flagged as "Potential C2 Beaconing" (medium
severity, no T1071 attribution) for analyst review, not auto-escalated.

## FailedLoginBurst — held-out recall 0.4615 (7 missed bursts)

**Count:** 7 of 13 held-out failed_login_burst suspicious events missed.

**Cause:** Two categories of misses:
1. **Below threshold:** Groups with fewer than 5 total failures cannot
   produce a burst alert by design (threshold = 5).
2. **Spread across windows:** Groups with ≥5 failures but no 300s sliding
   window containing 5 of them (events too spread out temporally).

**Why not fixed:** Lowering the threshold below 5 would sharply increase false
positives on benign authentication noise. Enlarging the window beyond 300s
would slow detection and increase false positives from unrelated
authentications clustered over longer periods. Neither change is safe without
measuring the alert-volume impact.

**Baseline:** On the 11,298-event corpus, recall improved from 0.3270 to
0.9858 (142 → 3 missed events) with the `_find_bursts` fix.

## Rules not exercised by held-out set

The held-out set (104 events) has no scenarios for:
- suspicious_powershell
- suspicious_processtree  
- windows_command_shell
- password_spray

These rules show 0 TP/FP/FN on held-out, not because they don't work, but
because no matching scenarios exist in the held-out data.

## Extended evaluation — rule fixes written against this set

The extended evaluation (50 events) now scores P=1.0, R=1.0, F1=1.0. However,
this is the set the rule fixes were written against, so these numbers confirm
the fixes resolve known errors rather than representing an independent accuracy
gain. Independent evaluation (P=0.6250, R=1.0000, F1=0.7692) and held-out
evaluation (P=0.7333, R=0.8250, F1=0.7765) are the unbiased measures.

## Fixture policy xfail

No xfail scenarios are currently in use. All fixture scenarios pass with the
current rule implementations. If a future rule change exposes a real weakness,
a strict xfail scenario should be added rather than weakening the rule.


## AutomatedDiscoveryBurst — admin maintenance script false positives

**Count:** 51 benign events flagged across the labeled benign corpus (7 alerts).
5 additional benign events flagged on the p7 held-out set (1 alert).

**Cause:** Admin maintenance scripts that run discovery commands via PowerShell
script-file execution (`powershell.exe -File <script> -Command <discovery_cmd>`)
produce bursts of distinct discovery commands from one parent process within the
120s window. These are indistinguishable from adversarial discovery bursts using
distinct-command count, category coverage, burst length, or timing alone.

**Fix applied:** Discovery events launched from a script file (command line
contains `-File`) are excluded from burst detection. This is dataset-agnostic —
`-File` is a PowerShell parameter indicating script-file execution, applicable to
any script path — no hostnames, users, or event IDs are hard-coded.

**After fix:**
- p7 held-out: 5 FP → 0 FP (admin maintenance script no longer flagged),
  all 14 TPs preserved (P=1.0000, R=1.0000, F1=1.0000).
- Labeled benign corpus: count unchanged at 51 — remaining FPs are from
  interactive admin discovery commands (e.g. `powershell.exe -Command whoami`)
  that cannot be separated from adversarial bursts without process reputation
  or user context beyond normalized event fields.

**Why not fully fixed:** Interactive admin discovery and adversarial discovery
use the same command set, same timing patterns, and same parent process types.
Destination reputation, process reputation, or user context data is required to
separate them, but is not available in normalized event fields.

**Mitigation:** Remaining FPs are flagged as "Automated Discovery Burst" (medium
severity) for analyst review, not auto-escalated. Analysts should check whether
the parent process is a scheduled maintenance script before escalating.

**p7 validation caveat:** The `-File` exclusion was designed after examining the
five p7 false positives, so p7 is a validation set for this rule, not a blind
test. The exclusion also means discovery commands run from a script file are not
detected, so an attacker who runs reconnaissance through a script file evades
this rule. Treat the p7 1.0 score accordingly.

