# Noise Report

False-positive counts for each detection rule run over the benign corpus (generated datasets + rule fixtures). Counts are the number of benign events that triggered each rule.

| Rule | Benign FP Count | Ceiling | Status |
|------|-----------------|---------|--------|
| sentinelforge.detection.c2_beacon | 0 | 3 | OK |
| sentinelforge.detection.disable_defender | 3 | 3 | OK |
| sentinelforge.detection.event_log_clearing | 3 | 4 | OK |
| sentinelforge.detection.failed_login_burst | 0 | 0 | OK |
| sentinelforge.detection.local_account_creation | 3 | 3 | OK |
| sentinelforge.detection.lolbin_proxy_execution | 4 | 4 | OK |
| sentinelforge.detection.password_spray | 0 | 0 | OK |
| sentinelforge.detection.scheduled_task | 1 | 2 | OK |
| sentinelforge.detection.suspicious_powershell | 165 | 165 | OK |
| sentinelforge.detection.suspicious_processtree | 4 | 4 | OK |
| sentinelforge.detection.windows_command_shell | 4 | 4 | OK |

*Ceilings are set in tests/benign/allow.yml. Update only after reviewing whether new FPs are acceptable.*
