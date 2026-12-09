# Noise Report

False-positive counts for each detection rule run over the labeled benign corpus. Counts are the number of distinct benign EVENTS flagged (event ids appearing as evidence in any alert), not the number of alerts. Alert counts are shown separately for reference.

## Corpus Composition

| Source | Benign Events |
|--------|---------------|
| data/generated (event_ground_truth.json, benign) | 657 |
| data/p5_2_dev/ground_truth.json (benign_scenarios) | 25 |
| evaluate_independent.py (54-event set, benign) | 24 |
| tests/fixtures/rules (benign_near_miss + edge) | 94 |
| **Total** | **800** |

| Rule | Benign Events Flagged | Alerts | Ceiling | Status |
|------|-----------------------|--------|---------|--------|
| sentinelforge.detection.automated_discovery_burst | 51 | 7 | 51 | OK |
| sentinelforge.detection.c2_beacon | 26 | 4 | 26 | OK |
| sentinelforge.detection.disable_defender | 0 | 0 | 0 | OK |
| sentinelforge.detection.event_log_clearing | 0 | 0 | 1 | OK |
| sentinelforge.detection.failed_login_burst | 9 | 1 | 9 | OK |
| sentinelforge.detection.local_account_creation | 0 | 0 | 0 | OK |
| sentinelforge.detection.lolbin_proxy_execution | 0 | 0 | 1 | OK |
| sentinelforge.detection.password_spray | 0 | 0 | 0 | OK |
| sentinelforge.detection.scheduled_task | 0 | 0 | 1 | OK |
| sentinelforge.detection.suspicious_powershell | 1 | 1 | 1 | OK |
| sentinelforge.detection.suspicious_processtree | 0 | 0 | 0 | OK |
| sentinelforge.detection.windows_command_shell | 0 | 0 | 0 | OK |

*Ceilings are set in tests/benign/allow.yml. Update only after reviewing whether new FPs are acceptable.*
