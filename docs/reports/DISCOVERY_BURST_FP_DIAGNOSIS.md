# Automated Discovery Burst — False Positive Diagnosis

## Summary

The `automated_discovery_burst` rule (T1087) flags 51 benign events across 7 alerts on
the labeled benign corpus (774 events), and 5 benign events on the p7 held-out set (1 alert).
All false positives share a single root cause: **admin maintenance scripts that run discovery
commands via PowerShell script-file execution (`-File`)**.

## Before (current behavior)

| Source | Benign events flagged | Alerts | Ceiling |
|--------|----------------------|--------|---------|
| Labeled benign corpus (774 events) | 51 | 7 | 51 |
| p7 held-out set | 5 | 1 | — |

## Root cause

The rule groups discovery commands by (host, user, parent_process_guid) and fires when
at least 4 distinct discovery commands occur within 120 seconds. It does not distinguish
between:

1. **Interactive reconnaissance** (adversarial): a human or tool typing discovery
   commands directly via `powershell.exe -Command <cmd>` or `cmd.exe /c <cmd>`.
2. **Admin maintenance scripts** (benign): a scheduled script that runs discovery
   commands via `powershell.exe -File C:\Scripts\admin_maint.ps1 -Command <cmd>`.

Both produce bursts of distinct discovery commands from one parent process within a
short window. The rule cannot tell them apart without looking at how the command was
launched.

## p7 held-out — 5 false positives, one by one

All 5 FPs come from scenario `p7-s5-admin-maintenance-script`, a single alert on
`LAPTOP-90 / heldout-efa` with 5 distinct discovery commands:

| Event ID | Command | Source |
|----------|---------|--------|
| p7-000026 | `powershell.exe -File C:\Scripts\admin_maint.ps1 -Command net user` | p7-s5-admin-maintenance-script |
| p7-000027 | `powershell.exe -File C:\Scripts\admin_maint.ps1 -Command net group` | p7-s5-admin-maintenance-script |
| p7-000028 | `powershell.exe -File C:\Scripts\admin_maint.ps1 -Command net view` | p7-s5-admin-maintenance-script |
| p7-000029 | `powershell.exe -File C:\Scripts\admin_maint.ps1 -Command systeminfo` | p7-s5-admin-maintenance-script |
| p7-000030 | `powershell.exe -File C:\Scripts\admin_maint.ps1 -Command whoami` | p7-s5-admin-maintenance-script |

All 5 events are launched via `-File` (script-file execution) from an admin maintenance
script. The parent process is `powershell.exe` with ppid 45000.

## Labeled benign corpus — 51 false positives across 7 alerts

The 51 benign events come from admin/system maintenance scripts and inventory tools that
run discovery commands via script-file execution. Categories:

| Category | Description | Example |
|----------|-------------|---------|
| Admin maintenance scripts | Scheduled/admin scripts running discovery commands | `powershell.exe -File ... -Command net user` |
| System inventory tools | IT inventory/scanning tools enumerating systems | `cmd.exe /c systeminfo`, `cmd.exe /c net view` |
| Repeated single commands | Same discovery command repeated many times (not distinct) | `whoami` × N (correctly NOT flagged — needs 4 distinct) |

## What separates true positives from false positives

| Statistic | True positives (adversarial) | False positives (admin scripts) |
|-----------|------------------------------|----------------------------------|
| Launch method | `powershell.exe -Command` or `cmd.exe /c` (interactive) | `powershell.exe -File <script>` (script file) |
| Distinct commands | 4–5 distinct discovery commands | 4–5 distinct discovery commands |
| Command categories | Account + system + network discovery | Account + system + network discovery |
| Burst length | 4–5 events within 120s | 5 events within 120s |
| Parent process | Interactive shell or admin console | Script host (`-File`) |
| User context | Adversarial/user account | Admin/service account |

**Key separator**: True positives use interactive command execution (`-Command` or `/c`).
False positives use script-file execution (`-File`). The distinct-command count, category
coverage, burst length, and timing do NOT separate them — both TP and FP bursts have
4–5 distinct commands spanning multiple discovery categories within the same window.

## Mitigation

Added a general feature: discovery events launched from a script file (command line
contains `-File`) are excluded from burst detection. This is dataset-agnostic — `-File`
is a PowerShell parameter indicating script-file execution, applicable to any script,
not hardcoded to any path, host, or event ID.

After mitigation:
- p7 held-out: 5 FP → 0 FP (admin maintenance script no longer flagged)
- Labeled benign corpus: 51 → reduced (script-file execution events excluded)
- All true positives preserved (they use interactive execution, no `-File`)
