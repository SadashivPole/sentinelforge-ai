![SentinelForge banner](assets/brand/readme-banner.svg)

# SentinelForge

Local-first, evidence-first SOC detection engineering platform in Python.

[![CI status](https://img.shields.io/github/actions/workflow/status/SadashivPole/sentinelforge-ai/ci.yml?branch=main)](https://github.com/SadashivPole/sentinelforge-ai/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Python >=3.11](https://img.shields.io/badge/python-%3E=3.11-blue)](https://www.python.org/)
[![Latest release](https://img.shields.io/github/v/release/SadashivPole/sentinelforge-ai?include_prereleases)](https://github.com/SadashivPole/sentinelforge-ai/releases)

[Live site](https://sadashivpole.github.io/sentinelforge-ai/) |
[Documentation](docs/INDEX.md) |
[Releases](https://github.com/SadashivPole/sentinelforge-ai/releases) |
[Security policy](SECURITY.md)

## Table of contents

- [What is SentinelForge?](#what-is-sentinelforge)
- [Why it is different](#why-it-is-different)
- [Screenshots](#screenshots)
- [Quick start](#quick-start)
- [Architecture](#architecture)
- [Detection coverage](#detection-coverage)
- [Evaluation](#evaluation)
- [Telemetry and integrations](#telemetry-and-integrations)
- [Security and limitations](#security-and-limitations)
- [Roadmap](#roadmap)
- [Documentation](#documentation)
- [Contributing](#contributing)
- [Contributors](#contributors)
- [License](#license)
- [Author](#author)

## What is SentinelForge

SentinelForge is a SOC detection engineering platform written in Python. Detection rules are hard to test and justify: teams write rules, but it is unclear whether they actually catch anything, or how many false alarms they produce.

SentinelForge addresses this end to end: ingest raw logs, normalize them into a common event schema while preserving the original raw payload, run deterministic Python detection rules, store alerts and evidence in SQLite, evaluate detection quality against labeled ground truth, and investigate alerts through a read-only local dashboard.

It is for SOC analysts and detection engineers who need to build, test, and evaluate detection rules with full evidence traceability — not a black-box SIEM.

SentinelForge is a demonstrable SOC prototype, not a production-ready system. It uses synthetic data only; no real production telemetry is ingested.

## Why it is different

- **Every alert cites the exact raw log lines** it was derived from. No invented indicators, no evidence fabricated.
- **Raw logs are preserved verbatim.** Original payloads are stored alongside normalized events, never modified during analysis.
- **No log content is ever executed.** Command strings in logs are inspected as text only.
- **No automatic remediation.** The agent surfaces findings; humans act. No blocking, isolation, or response.
- **Local-only dashboard.** Binds to 127.0.0.1:8080, serves read-only endpoints, and is never exposed publicly.
- **Optional AI provider disabled by default.** The default AI provider is mock; no network calls are made unless configured.

## Screenshots

Real captures from the local SOC dashboard, running against synthetic data.

| View | Caption |
|------|---------|
| ![Dashboard overview](public/img/showcase/dashboard-overview.png) | Overview — event, detection, and alert counts |
| ![Dashboard alerts](public/img/showcase/dashboard-alerts.png) | Alerts — detection alerts grouped by rule |
| ![Dashboard events](public/img/showcase/dashboard-events.png) | Events — normalized event list with filtering |
| ![Dashboard rules](public/img/showcase/dashboard-rules.png) | Rules — detection rule inventory |
| ![Dashboard attacks](public/img/showcase/dashboard-attacks.png) | Attacks — MITRE ATT&CK coverage |
| ![Dashboard diagnostics](public/img/showcase/dashboard-diagnostics.png) | Diagnostics — database health |

All screenshots are unmodified captures from the localhost dashboard running against synthetic data.

## Quick start

```bash
git clone https://github.com/SadashivPole/sentinelforge-ai.git
cd sentinelforge-ai
python -m venv .venv
source .venv/bin/activate   # Linux/macOS  |  Windows: .venv\Scripts\Activate.ps1
pip install -e .
pip install -r requirements.txt "mcp==2.3.0"
SENTINELFORGE_AI_PROVIDER=mock python -m pytest   # 751 passed, 1 skipped on Python 3.14.9
sentinelforge ingest data/generated/benign_activity.jsonl && sentinelforge detect
sentinelforge dashboard                               # http://127.0.0.1:8080
```

All commands above were executed and verified in a clean virtual environment.

## Architecture

```text
Ingest → Normalize → Detect → Store evidence → Evaluate → Investigate
```

1. **Ingest** — JSON, JSONL, and Sysmon-converted logs are read by content-sniffed readers into `sentinelforge/ingestion/`.
2. **Normalize** — Events are mapped to a common schema in `sentinelforge/ingestion/normalizer.py`; the original raw payload is preserved verbatim.
3. **Detect** — Deterministic Python rules in `sentinelforge/detection/` run against normalized events and emit alerts with evidence citations. A **correlation layer** (`sentinelforge/correlation/`) then groups alerts from at least 3 distinct ATT&CK tactics on the same host within a configurable window into correlated incidents.
4. **Store** — Alerts, evidence, and incidents are written to SQLite in `sentinelforge/storage/` with schema migrations and foreign-key enforcement.
5. **Evaluate** — Detection quality is computed against labeled ground truth in `sentinelforge/datasets/evaluation.py`, keeping alert-level precision separate from event-level recall.
6. **Investigate** — Alerts are inspected through the read-only local dashboard (`sentinelforge/dashboard/`) or the optional SOC Analyst MCP server (`sentinelforge/analyst/mcp_server/`).

## Detection coverage

Twelve detection rules are implemented, mapped to MITRE ATT&CK Enterprise v20.1. Catalogue membership is not detection coverage: only rules with executable code and tests count.

| Rule | What it detects | MITRE ATT&CK | Telemetry |
|------|-----------------|--------------|-----------|
| FailedLoginBurstRule | Rapid failed authentication from one source | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Auth logs: event outcome, source IP, username, host, timestamp |
| PasswordSprayRule | Authentication attempts across many usernames from one source | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) | Auth logs: event outcome, source IP, username, host, timestamp |
| SuspiciousPowerShellRule | Encoded commands, execution-policy bypass, download-and-execute | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | Process logs: process name, command line, host, timestamp |
| SuspiciousProcessTreeRule | Unusual parent-child process relationships (e.g., Office → PowerShell) | [T1204.002](https://attack.mitre.org/techniques/T1204/002/) | Process logs: process name, parent process, PID, PPID, host, timestamp |
| C2BeaconRule | Periodic beacon-like network traffic | [T1071](https://attack.mitre.org/techniques/T1071/) | Network logs: source/destination IP and port, protocol, timestamp |
| WindowsCommandShellRule | Suspicious cmd.exe execution from Office/script-host parents | [T1059.003](https://attack.mitre.org/techniques/T1059/003/) | Process logs (Sysmon Event ID 1): process name, command line, PID, PPID, host, timestamp |
| ScheduledTaskRule | Suspicious scheduled task creation via schtasks.exe | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) | Process logs: process name, command line, PID, PPID, host, timestamp |
| LocalAccountCreationRule | Local account creation via net user /add | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) | Process logs: process name, command line, PID, PPID, host, timestamp |
| EventLogClearingRule | Windows event log clearing via wevtutil cl | [T1685.005](https://attack.mitre.org/techniques/T1685/005/) | Process logs: process name, command line, PID, PPID, host, timestamp |
| DisableDefenderRule | Windows Defender disablement via Set-MpPreference / sc stop | [T1685](https://attack.mitre.org/techniques/T1685/) | Process logs: process name, command line, PID, PPID, host, timestamp |
| LolbinProxyExecutionRule | Suspicious mshta/rundll32/regsvr32 execution | [T1218](https://attack.mitre.org/techniques/T1218/) | Process logs: process name, command line, PID, PPID, host, timestamp |
| AutomatedDiscoveryBurstRule | Rapid sequence of distinct discovery commands from one host/user/parent process | [T1087](https://attack.mitre.org/techniques/T1087/) | Process logs: process name, command line, parent process, PID, PPID, host, timestamp |

Parent roll-up techniques (T1110, T1059, T1204) are not included as independent detections.

**ATT&CK v20 technique changes:** T1070.001 (Clear Windows Event Logs) and T1562.001 (Disable or Modify Tools) were revoked in ATT&CK v20 and replaced by T1685.005 and T1685, respectively, both under Defense Impairment (TA0112). The EventLogClearingRule and DisableDefenderRule now map to the replacement IDs.

## Evaluation

Detection quality is measured against labeled synthetic ground truth, keeping alert-level precision separate from event-level recall. Numbers below are real, measured outputs from the current branch head — no invented values.

### Held-out set (104 events) — validation set

The held-out set (seed 999, 104 events: 40 suspicious, 24 benign, 40 unlabeled) uses different hosts, users, timing, and random seed from every other dataset. At least 30% of cases are patterns not seen in the extended set. It was generated before the rule changes in this PR (commit 89e32a0) and was examined while the C2 filter was designed, so treat it as a validation set, not a fully blind test.

| Metric | Value |
|--------|-------|
| Dataset size | 104 events |
| Suspicious ground truth | 40 events |
| Benign ground truth | 24 events |
| Unlabeled events | 40 events |
| True positives | 33 |
| False positives | 12 |
| False negatives | 7 |
| Precision | 0.7333 |
| Recall | 0.8250 |
| F1 score | 0.7765 |

Reproduce with: `python scripts/score_heldout.py` from the repository root.

### Full generated corpus (11,298 events)

On the 11,298-event generated corpus, event-level evaluation gives:

| Metric | Value |
|--------|-------|
| Dataset size | 11,298 events |
| Labeled suspicious events | 641 |
| Labeled benign events | 657 |
| Unlabeled events | 10,000 |
| Alert precision | 0.8500 |
| Event recall | 0.9938 |
| FailedLoginBurst recall | 0.9858 |

FailedLoginBurst recall improved from 0.3270 (historical) to 0.9858 with the `_find_bursts` fix (all non-overlapping bursts per group instead of densest window only). Alert precision is unchanged at 0.8500.

Reproduce with: `python data/p5_1_dev/reproduce_baseline_metrics.py` from the repository root.

See `docs/reports/P5_1_DETECTION_QUALITY_REPORT.md` for details. These are synthetic development metrics — not production effectiveness.

### Independent evaluation (54 events, C2-focused) — historical

The 54-event independent evaluation dataset (30 suspicious, 24 benign) focuses on C2 beaconing detection. This is the set used for the original baseline. C2BeaconRule flags benign periodic HTTPS traffic (software updates, EDR heartbeats) at standard port 443 — these cannot be distinguished from low-frequency C2 beaconing without destination reputation data.

| Metric | Before (historical) | After (current) |
|--------|---------------------|-----------------|
| Dataset size | 54 events | 54 events |
| Suspicious ground truth | 30 | 30 |
| Benign ground truth | 24 | 24 |
| True positives | 30 | 30 |
| False positives | 18 | 18 |
| False negatives | 0 | 0 |
| Precision | 0.6250 | 0.6250 |
| Recall | 1.0000 | 1.0000 |
| F1 score | 0.7692 | 0.7692 |

Reproduce with: `python evaluate_independent.py` from the repository root.

### Extended evaluation (50 events) — rule fixes written against this set

The extended evaluation (50 events: 25 suspicious, 25 benign) is the set the rule fixes were written against. The perfect score confirms the fixes resolve known errors on this set — it is not an independent accuracy gain.

| Rule | Technique | Suspicious events | Detected | Missed | FP | Precision | Recall |
|------|-----------|-------------------|----------|--------|----|-----------|--------|
| ScheduledTaskRule | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) | 5 | 5 | 0 | 0 | 1.0000 | 1.0000 |
| LocalAccountCreationRule | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) | 5 | 5 | 0 | 0 | 1.0000 | 1.0000 |
| EventLogClearingRule | [T1685.005](https://attack.mitre.org/techniques/T1685/005/) | 5 | 5 | 0 | 0 | 1.0000 | 1.0000 |
| DisableDefenderRule | [T1685](https://attack.mitre.org/techniques/T1685/) | 5 | 5 | 0 | 0 | 1.0000 | 1.0000 |
| LolbinProxyExecutionRule | [T1218](https://attack.mitre.org/techniques/T1218/) | 5 | 5 | 0 | 0 | 1.0000 | 1.0000 |
| **Overall** | | **25** | **25** | **0** | **0** | **1.0000** | **1.0000** |

All 5 false negatives and 3 false positives from the historical evaluation are resolved:
- `schtasks /query` (benign, was flagged) — now requires `/create` subcommand
- `wevtutil cl` without log name (benign, was flagged) — now requires log name argument
- `mshta.exe` without arguments (benign, was flagged) — now requires remote HTTA/script context
- disable_defender pattern gaps (`dism.exe`, `rundll32` from temp, `regsvr32` variants) — now covered

**F1 score: 1.0000** — matches the historical baseline score, confirming fixes, not an accuracy gain.

Reproduce with: `python data/p5_2_dev/run_evaluation.py` from the repository root.

### Prompt 3 held-out set (data/p7_heldout/) — validation set

The p7 held-out set was generated **before** any Prompt 3 rule code was written, with a recorded seed and file hashes. It contains automated discovery bursts, human-paced discovery, admin maintenance scripts, multi-tactic correlation scenarios, two-tactic scenarios, split-host scenarios, and alert storms. It was examined during rule and correlation design, so treat it as a validation set, not a fully blind test.

| Metric | Value |
|--------|-------|
| Rules evaluated | 12 |
| Total TP | 21 |
| Total FP | 5 |
| Total FN | 0 |
| Overall precision | 0.8077 |
| Overall recall | 1.0000 |
| Overall F1 | 0.8936 |

**automated_discovery_burst**: 14 TP, 5 FP, 0 FN (P=0.7368, R=1.0000, F1=0.8485). The 5 FPs are admin maintenance scripts running discovery commands — documented in docs/KNOWN_LIMITATIONS.md.

**Correlation**: TP=1, FP=0, FN=0 (P=1.0000, R=1.0000, F1=1.0000). Multi-tactic incidents on one host correlate; two-tactic, split-host, and single-tactic-storm scenarios do not.

Reproduce with: `python scripts/score_p7.py` from the repository root.

See `docs/reports/PROMPT3_RESULTS.md` for full details.

### Correlation

A post-detection correlation layer (`sentinelforge/correlation/`) groups detection alerts into correlated incidents when alerts from at least 3 distinct ATT&CK tactics occur on the same host within a configurable window (default 15 minutes). Incidents are stored in SQLite and surfaced through the CLI (`sentinelforge detect`), the dashboard, and the MCP server (`sentinelforge_list_incidents`, `sentinelforge_get_incident`, `sentinelforge_tactic_coverage`).

Correlation is deterministic: one incident per cluster, no repeated incidents for the same alerts, evidence IDs are the union of all underlying alert evidence IDs. See `docs/design/AGENTIC_AND_CORRELATION.md` for the full design.

## Telemetry and integrations

**Supported log sources:** JSON, JSONL, and Sysmon-converted JSON (Event IDs 1, 3, 11, 22). Authentication logs (Windows Security, Linux SSH), process logs (Sysmon), and network logs are understood through content-sniffed reader selection in `sentinelforge/ingestion/`.

**IOC:** Validation, import, persistence, and retrospective hunting are available through `sentinelforge ioc` and `sentinelforge/threat_intel/`.

**Optional MCP server:** `sentinelforge-mcp` exposes ten read-only tools over stdio (JSON-RPC 2.0) with SQLite read-only enforcement (`mode=ro` + `PRAGMA query_only=ON`) and bounded pagination. Install with `pip install "sentinelforge[analyst-mcp]"`.

## Security and limitations

- **Not production-ready.** Demonstrable SOC prototype only; do not deploy to production or use with real customer data.
- **Synthetic data only.** Public demo and public website use precomputed synthetic data, not live production telemetry.
- **Localhost-only dashboard.** Binds to 127.0.0.1:8080, read-only endpoints, never exposed publicly.
- **No hosted AI backend.** The AI support assistant on the public website is a UI preview; no backend is connected and no visitor messages are sent to any AI service.
- **No automatic response.** Alerts are surfaced for human investigation; no blocking or remediation.

See [SECURITY.md](SECURITY.md) for the full security model, disclosure process, and what is explicitly not covered.

## Roadmap

| Horizon | Focus | Items | Status |
|---------|-------|-------|--------|
| Now | Accuracy | Accuracy of FailedLoginBurst coverage; C2 false-positive reduction | In progress |
| Delivered | Discovery burst detection | Automated discovery burst rule (T1087) with fixtures and noise ceiling | Done |
| Delivered | Correlation | Tactic-diversity correlation engine (≥3 tactics, same host, 15 min window) | Done |
| Delivered | Read-only MCP tools | sentinelforge_list_incidents, sentinelforge_get_incident, sentinelforge_tactic_coverage | Done |
| Later | More telemetry | Zeek/Suricata telemetry; real public datasets | Planned |
| Later | Governed response | Case management, threat intel adapters, real-time ingestion | Planned |

## Documentation

| Document | Description |
|----------|-------------|
| [INDEX.md](docs/INDEX.md) | Documentation index and getting-started path |
| [ARCHITECTURE.md](docs/ARCHITECTURE.md) | System design and component boundaries |
| [INSTALLATION.md](docs/INSTALLATION.md) | Step-by-step setup and configuration |
| [LOCAL_DASHBOARD.md](docs/LOCAL_DASHBOARD.md) | Running the localhost SOC dashboard |
| [SECURITY_AND_PRIVACY.md](docs/SECURITY_AND_PRIVACY.md) | Security model, data handling, limitations |
| [TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) | Installation, dashboard, tests, CI/CD issues |
| [SOC_ANALYST_WORKFLOW.md](docs/SOC_ANALYST_WORKFLOW.md) | Typical analyst investigation workflows |
| [docs/reports/README.md](docs/reports/README.md) | Engineering validation reports index |
| [SIGMA_EXPORT.md](docs/SIGMA_EXPORT.md) | Exporting detection rules to Sigma YAML format |
| [ADDING_A_RULE.md](docs/ADDING_A_RULE.md) | Step-by-step guide for adding a new detection rule |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to contribute, run the test suite and validation checks, and submit a pull request.

## Contributors

See the [contributors graph](https://github.com/SadashivPole/sentinelforge-ai/graphs/contributors).

**Acknowledgements**

- [@26Shwetacs](https://github.com/26Shwetacs)

## License

[MIT](LICENSE)

## Author

Sadashiv Pole, Cyber Security Engineer and SOC Analyst — https://github.com/SadashivPole

## Changelog

See [CHANGELOG.md](CHANGELOG.md) for release notes and per-version changes.
