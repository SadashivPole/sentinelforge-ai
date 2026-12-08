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
