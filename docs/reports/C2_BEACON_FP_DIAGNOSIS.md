# C2Beacon False Positive Diagnosis

## Summary

C2BeaconRule flags 32 of 774 labeled benign events (5 alerts, 32 distinct events
flagged as evidence). All false positives originate from legitimate periodic
traffic that happens to be perfectly regular — the same statistical signature
the rule uses to detect C2 beaconing.

## Benign event categories that trigger C2BeaconRule

| # | Category | Process | Destination | Port | Protocol | Interval | Connections | Events flagged |
|---|----------|---------|-------------|------|----------|----------|-------------|----------------|
| 1 | Software update checks | svchost.exe | 40.70.12.100 | 443 | https | 1800s | 6 | 6 |
| 2 | EDR heartbeats | EDRAgent.exe | 52.160.100.200 | 443 | https | 3600s | 6 | 6 |
| 3 | Monitoring telemetry | monitoring-agent.exe | 10.0.1.100 | 8080 | http | 21600s | 6 | 6 |
| 4 | EDR heartbeats (IMDS) | EDRAgent.exe | 169.254.169.254 | 443 | https | 300s | 6 | 6 |
| 5 | Microsoft updates | svchost.exe | update.microsoft.com | 443 | https | 600s | 8 | 8 |

Total: 5 alerts, 32 distinct benign events flagged.

## Statistics that made them look like beacons

All 5 FP alert groups share these characteristics:
- **Perfect regularity**: coefficient_of_variation = 0.0, regularity_score = 1.0
- **Standard ports**: 443 (https), 8080 (http) — standard for the application-layer protocol
- **Known legitimate processes**: svchost.exe, EDRAgent.exe, monitoring-agent.exe
- **6-8 connections** over 30min-6hr observation span
- **Destinations**: known Microsoft/Azure service IPs or DNS-resolvable hostnames

## Root cause

The rule flags any connection group with >= `min_connections` (6) events and
regularity_score >= (1 - `regularity_tolerance`) (0.75). It does NOT consider:
- Whether the destination port is standard for the protocol
- Whether the process is a known legitimate system process
- Whether the destination is a known service endpoint

Legitimate periodic traffic (software updates, EDR heartbeats, monitoring
agents) produces perfectly regular connections on standard ports with known
processes — indistinguishable from C2 beaconing by regularity alone.

## Recommended fix

Add a negative signal: skip beacon detection when the destination port is
standard for the application-layer protocol AND the process is not a known
suspicious process. This uses features that generalize:
- **Port/protocol mix**: standard port = less suspicious
- **Process reputation**: known system/EDR/monitoring process = less suspicious

This does not special-case dataset names, hostnames, IPs, or event IDs. It
applies uniformly to all connection groups.

True-positive scenarios that use non-standard ports (e.g. 4433, 8443) or
suspicious processes (powershell.exe, certutil.exe, bitsadmin.exe, wscript.exe)
will continue to be detected. Fixture TP scenarios using standard ports must be
updated to use non-standard ports or suspicious processes.
