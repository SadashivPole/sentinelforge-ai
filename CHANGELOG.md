# SentinelForge Changelog

## [Unreleased]

### Added

- **Automated discovery burst rule (T1087)** — detects rapid sequences of distinct discovery commands from one host/user/parent process, with configurable threshold and window. Includes fixtures, noise ceiling, and Sigma export documentation.
- **Correlation layer** — post-detection engine groups alerts from ≥3 distinct ATT&CK tactics on the same host within a configurable window (default 15 minutes) into correlated incidents stored in SQLite. Surfaced through CLI, dashboard, and MCP.
- **Read-only MCP tools** — `sentinelforge_list_incidents`, `sentinelforge_get_incident`, `sentinelforge_tactic_coverage` added to the SOC Analyst MCP server (10 read-only tools total).
- **Prompt 3 held-out dataset (data/p7_heldout/)** — generated before rule code, with recorded seed and file hashes. Scored by `scripts/score_p7.py`.
- **docs/reports/PROMPT3_RESULTS.md** — p7 held-out results with per-rule and correlation precision/recall/F1.

### Changed

- **Detection rule count**: 11 → 12 (added AutomatedDiscoveryBurstRule / T1087). Updated across README, docs, public site, and tests.
- **ATT&CK catalogue**: T1087 (Account Discovery) status changed from TELEMETRY_AVAILABLE_NO_DETECTION to IMPLEMENTED_AND_TESTED, associated with sentinelforge.detection.automated_discovery_burst.
- **MCP tool count**: 7 → 10 read-only tools. Updated SKILL.md and README.
- **CHANGELOG rule list**: Eleven → Twelve detection rules; seven → ten MCP tools.

## [v0.1.0] — SOC Detection Engineering Prototype

### Release notes

**Tag:** `v0.1.0`
**Release title:** SentinelForge v0.1.0 — SOC Detection Engineering Prototype
**Classification:** Demonstrable SOC prototype — not production-ready
**Python:** >=3.11

### What's new

- **Twelve detection rules implemented** covering MITRE ATT&CK Enterprise v20.1 techniques: T1110.001, T1110.003, T1059.001, T1204.002, T1071, T1059.003, T1053.005, T1136.001, T1685.005, T1685, T1218, T1087
- **Windows Command Shell detection (T1059.003)** — new rule detecting suspicious cmd.exe execution from Office/script-host parents with download/execution indicators (certutil, bitsadmin, PowerShell encoded commands, mshta, rundll32). Process GUID correlation safeguards: fail-closed on unmatched GUID, PID fallback only when unambiguous and timestamp-validated, cross-host correlation prohibited.
- **Sysmon normalization** — Event ID 1 → process.create, Event ID 3 → network.connection, Event ID 11 → file.create, Event ID 22 → dns.query. Raw payload preserved.
- **SOC Analyst MCP server** — ten read-only tools over stdio (JSON-RPC 2.0), SQLite read-only enforcement (`mode=ro` + `PRAGMA query_only=ON`), bounded pagination, 1 MiB response budget. MCP SDK v2.3.0 (optional `analyst-mcp` extra).
- **SQLite evidence storage** — schema v5, migrations, integrity check, foreign-key constraints, IOC repository, retrospective hunting.
- **Local SOC dashboard** — read-only HTTP on 127.0.0.1:8080, views for overview, alerts, events, rules, ATT&CK coverage, diagnostics.
- **CLI** — ingest, detect, evaluate, incidents, ioc, dashboard commands.
- **Synthetic dataset generation** — 11,298 events across 19 scenarios, deterministic seed 42, ground truth separate from raw events.
- **Evaluation** — alert-level precision and event-level recall computed separately; exact child event identity matching from evidence; no duplicate alert inflation; cross-host correlation prohibited.

### Validation status

| Rule | MITRE technique | Status |
|------|-----------------|--------|
| FailedLoginBurstRule | T1110 / T1110.001 | Implemented and tested |
| PasswordSprayRule | T1110.003 | Implemented and tested |
| SuspiciousPowerShellRule | T1059.001 | Implemented and tested |
| SuspiciousProcessTreeRule | T1204 / T1204.002 | Implemented and tested |
| C2BeaconRule | T1071 | Implemented and tested |
| WindowsCommandShellRule | T1059.003 | Implemented and tested, **unvalidated** (independent evaluation pending) |
| ScheduledTaskRule | T1053.005 | Implemented and tested |
| LocalAccountCreationRule | T1136.001 | Implemented and tested |
| EventLogClearingRule | T1685.005 | Implemented and tested |
| DisableDefenderRule | T1685 | Implemented and tested |
| LolbinProxyExecutionRule | T1218 | Implemented and tested |

T1059.003 is marked implemented and tested, but **unvalidated** until independent evaluation against a holdout dataset supports a stronger status.

### Test results

- **751 passed, 1 skipped** on Python 3.14.9 (Windows development host)
- Ruff lint: all checks passed
- Ruff format: clean
- Mypy: no issues in 60 source files
- Bandit: no issues identified
- pip-audit: no known vulnerabilities found

### Installation

```bash
# Core installation (no MCP dependency)
pip install sentinelforge-0.1.0-py3-none-any.whl

# Optional MCP installation
pip install "sentinelforge[analyst-mcp] @ file:///path/to/sentinelforge-0.1.0-py3-none-any.whl"

sentinelforge --help
```

### Artifacts

- `sentinelforge-0.1.0-py3-none-any.whl` — wheel distribution
- `sentinelforge-0.1.0.tar.gz` — source distribution
- `sentinelforge-0.1.0.sha256` — SHA-256 checksums

SHA-256:
- `sentinelforge-0.1.0.tar.gz`: af0be052a35823f4f09d5f76aeb4a4e39ac3e997bdb39340980bac687d8d46b4
- `sentinelforge-0.1.0-py3-none-any.whl`: 41300ec56d681a8c7d93ab0301026d09c8c44525b97f9ae9ce0819155876b2b4

### Limitations

SentinelForge is a demonstrable SOC prototype, not a production SIEM:

- No external IOC enrichment (VirusTotal, MISP, OpenCTI)
- No dashboard IOC view
- No full case management or autonomous response
- No production deployment or live telemetry ingestion
- The public demo uses synthetic, precomputed data, not live production telemetry
- SQLite has no encryption at rest — restrict database file access at the OS level

### Links

- **Public website:** https://sadashivpole.github.io/sentinelforge-ai/
- **Repository:** https://github.com/SadashivPole/sentinelforge-ai
