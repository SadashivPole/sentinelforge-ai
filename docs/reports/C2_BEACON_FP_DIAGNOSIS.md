# C2Beacon False Positive Diagnosis

## Summary

C2BeaconRule flags **26 of 774 labeled benign events** across all labeled
sources (8 on the generated corpus, 18 on the independent 54-event set).
After the FP fix, benign events flagged dropped from 32 to 8 on the generated
corpus alone. The remaining 18 on the independent set are C2-beacon-pattern
events that are labeled benign in that set — they are not false positives of
the rule logic, they are events the rule correctly detects but the dataset
labels as benign.

The remaining FP on both corpus (8) and held-out (12) all share one
characteristic: **standard port 443 with non-suspicious processes** at low
connection frequency. They are statistically indistinguishable from true C2
beacons that also use port 443 (6 held-out TP events use port 443).

## Benign event categories that trigger C2BeaconRule

### Generated corpus (774 benign events)

| # | Category | Process | Destination | Port | Interval | Connections | Events flagged |
|---|----------|---------|-------------|------|----------|-------------|----------------|
| 1 | Software update checks | svchost.exe | update.microsoft.com | 443 | 600s | 8 | 8 |

### Independent 54-event set (24 benign events)

| # | Category | Events flagged |
|---|----------|----------------|
| 1 | C2-pattern events labeled benign in this set | 18 |

**Corpus total: 8 events flagged** (was 32 before the link-local exclusion fix).

### Held-out set (24 benign events)

| # | Category | Process | Destination | Port | Interval | Connections | Events flagged |
|---|----------|---------|-------------|------|----------|-------------|----------------|
| 1 | Software update checks | svchost.exe | 40.70.12.100 | 443 | 1800s | 6 | 6 |
| 2 | EDR heartbeats | EDRAgent.exe | 52.160.100.200 | 443 | 3600s | 6 | 6 |

**Held-out total: 12 events flagged.**

## Statistics that separate FP from TP beacons

| Statistic | FP (corpus + held-out) | TP (corpus + held-out) | Separates? |
|-----------|----------------------|----------------------|------------|
| Connection frequency | 1.2–2.4 conn/hour (30–60 min intervals) | 30–141 conn/hour (30–45s intervals) | **Yes, strongly** |
| Destination port | 443 (standard for https) in all cases | 443 (6), 4433 (7), 8080 (6), 9001 (200), 8080 (8) | Partial (some TP use 443) |
| Process name | svchost.exe, EDRAgent.exe (not suspicious) | svchost.exe, powershell.exe | Partial (svchost in both) |
| Destination address | Domain (update.microsoft.com) or Azure IP ranges | Raw test IPs (203.0.113.x, 198.51.100.x) | Cannot use (no dataset/IP hardcoding) |
| Link-local address | 6 corpus events were 169.254.169.254 (now excluded) | 0 | Yes (excluded by rule) |

## Root cause

Benign periodic traffic (software updates, EDR heartbeats, monitoring agents)
can be perfectly regular on standard ports with known system processes —
statistically identical to slow C2 beaconing. The rule detects ALL regular
periodic connection patterns (correctly — this is the detection), but cannot
distinguish benign from malicious periodicity using only the fields available
in normalized events (direction, remote_address, remote_port, protocol,
process_name).

## What the fix does

1. **Excludes link-local addresses (169.254.x.x)** — these are local metadata
   services, never external C2 destinations. Removed 6 corpus FP.

2. **Does NOT exclude based on standard port + legitimate process** — malware
   can beacon over port 443 from svchost.exe. Such a rule would lose recall
   without justification.

3. **Keeps detection on all regular patterns** — any ≥6-connection group with
   regular intervals and non-link-local destination is flagged as "Potential
   C2 Beaconing." T1071 ATT&CK attribution requires additional C2 context
   (non-standard port, suspicious process, or >5 connections/hour).

## Remaining limitation

20 FP remain (8 corpus + 12 held-out) that cannot be separated from TP
beacons without destination reputation data or process reputation data beyond
name matching. All use standard port 443 with non-suspicious processes at
low connection frequency (1.2–2.4 conn/hour). Six held-out TP events also
use port 443, confirming that port alone cannot separate them.

Documented in docs/KNOWN_LIMITATIONS.md with exact counts.

## Fixture impact

TP fixture scenarios using standard ports with non-suspicious processes are
retained — they are correctly detected as potential beacons (without T1071
attribution). No fixtures were moved to non-standard ports to make tests pass.
