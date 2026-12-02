# Sigma Export

SentinelForge can export detection rules to [Sigma](https://github.com/SigmaHQ/sigma) YAML format, enabling interoperability with SIEM platforms that consume Sigma rules (Splunk, Elastic, Azure Sentinel, etc.).

## Usage

```bash
# Export all exportable rules to sigma_export/
sentinelforge rules export-sigma

# Export to a custom directory
sentinelforge rules export-sigma --output ./my-sigma-rules

# Export only a specific rule
sentinelforge rules export-sigma --rule sentinelforge.detection.suspicious_powershell
```

## What is exported

Ten of eleven detection rules can be faithfully expressed in Sigma:

| Rule | ATT&CK technique | Sigma logsource |
|------|-----------------|-----------------|
| FailedLoginBurstRule | T1110.001 | authentication / windows / security |
| PasswordSprayRule | T1110.003 | authentication / windows / security |
| SuspiciousPowerShellRule | T1059.001 | process_creation / windows / sysmon |
| SuspiciousProcessTreeRule | T1204.002 | process_creation / windows / sysmon |
| WindowsCommandShellRule | T1059.003 | process_creation / windows / sysmon |
| ScheduledTaskRule | T1053.005 | process_creation / windows / sysmon |
| LocalAccountCreationRule | T1136.001 | process_creation / windows / sysmon |
| EventLogClearingRule | T1685.005 | process_creation / windows / sysmon |
| DisableDefenderRule | T1685 | process_creation / windows / sysmon |
| LolbinProxyExecutionRule | T1218 | process_creation / windows / sysmon |

Each exported Sigma file includes:

- `title`, `id` (UUIDv5, stable per rule), `status: experimental`
- `description`, `author: Sadashiv Pole`, `date`
- `tags` with `attack.tXXXX` ATT&CK technique tags
- `logsource` (category, product, service)
- `detection.selection` with fields the rule actually matches on
- `condition: selection`
- `falsepositives` from the rule's catalog entry
- `level` mapped from the rule's severity

## What is NOT exported

**C2BeaconRule (T1071)** is not exported. Its detection logic relies on
periodic beacon correlation over a time window, which Sigma cannot express in
a single detection selection without a correlation rule. It is listed as
"not exportable" with a reason when you run the export command.

No Sigma rules are vendored from the SigmaHQ project. Exported rules are
SentinelForge's own independent implementation, credited to Sadashiv Pole as
author with SentinelForge as the source.

## Validation

Exported Sigma YAML is validated with [sigma-cli / pySigma](https://github.com/SigmaHQ/pySigma)
when available. Validation runs as part of the test suite
(`tests/test_sigma_export.py`). All exported rules validate with 0 errors.

**ATT&CK tag note:** Sigma tags use sub-technique form (e.g. `attack.t1685.005`,
`attack.t1685`) per ATT&CK Enterprise v20.1. sigma-cli's own ATT&CK tag list
may be older and may emit `InvalidATTACKTagIssue` warnings for these IDs.
The correct tags are kept per the STIX data; rules are not downgraded to
revoked parent techniques.

## Licence notes

- The Sigma specification is public domain.
- The SigmaHQ rule set is licensed under the Detection Rule License (DRL) 1.1.
- SentinelForge's own detection rules and their Sigma exports are released
  under SentinelForge's MIT licence.
- No Sigma rule text, YAML, or data is copied from SigmaHQ or any other
  project.
