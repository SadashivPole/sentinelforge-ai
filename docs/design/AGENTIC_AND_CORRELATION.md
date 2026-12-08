# Agentic Attack Detection & Correlation Design

## Source credit
Ideas inspired by https://github.com/ThreatDefence/agentic-attack-detections (MIT licence):
- detecting automated "tool burst" behavior
- correlating several ATT&CK tactics on one host in a short window

This is an independent from-scratch implementation. No rules, text or code copied from the reference repo. Only the concepts above were taken as inspiration; nothing else was taken.

## a) Normalized event fields actually available

The following fields exist on `sentinelforge.ingestion.normalizer.NormalizedEvent` and its nested dataclasses. Only these fields are used in rule logic; no hostnames, IPs, usernames, event IDs or dataset names are hard-coded in rule logic.

**NormalizedEvent**
- `event_id: str`
- `source: str`  # json | jsonl | sysmon
- `raw: dict`  # original payload, preserved verbatim
- `timestamp: str | None`  # ISO-8601 UTC
- `event_type: str | None`  # e.g. process.create, network.connection, auth.login.failure
- `user: str | None`
- `host: str | None`
- `process: ProcessInfo | None`
- `network: NetworkInfo | None`
- `authentication: AuthenticationInfo | None`
- `ingested_at: str`

**ProcessInfo**
- `pid: int | None`
- `ppid: int | None`
- `process_guid: str | None`
- `parent_process_guid: str | None`
- `name: str | None`  # process name, e.g. powershell.exe
- `path: str | None`
- `command_line: str | None`
- `user: str | None`
- `hash_sha256: str | None`

**NetworkInfo**
- `direction: str | None`  # inbound | outbound | unknown
- `local_address: str | None`
- `remote_address: str | None`
- `local_port: int | None`
- `remote_port: int | None`
- `protocol: str | None`  # tcp | udp | ...

**AuthenticationInfo**
- `outcome: str | None`  # success | failure | ...
- `method: str | None`
- `username: str | None`
- `source_address: str | None`

## b) Rule A: automated discovery burst

### Concept
Detects when one host/user/parent-process group runs at least `N` distinct discovery commands within `T` seconds — faster than a human normally types. This is a detection of *automation* (scripted/tool-driven reconnaissance), not of any single command.

### Why one rule class
A single rule class `AutomatedDiscoveryBurstRule` is used. Splitting into per-tactic rules would fragment the burst signal across rules and make the "distinct commands within T seconds" window harder to evaluate consistently. One rule evaluates all discovery commands together.

### Configurable parameters (documented defaults)
| Parameter | Default | Reason |
|-----------|---------|--------|
| `min_distinct_commands` (N) | 4 | A human doing manual discovery rarely types 4+ distinct discovery commands within a short window. Scripts/tool bursts do. |
| `window_seconds` (T) | 300 | 5 minutes balances catching fast bursts while not merging unrelated admin activity spread over a long session. |

Both are constructor parameters with the defaults above, so operators can tune without editing code.

### Discovery command list (data-driven constant)
Defined as a module-level constant `DISCOVERY_COMMANDS` (a `frozenset` of lowercase command basenames). Not copied from the reference repo; derived from common discovery tooling observable via process creation command lines:

- whoami, net user, net group, net localgroup, net view, net share, net stat, net session
- quser, qwinsta, qprocess, tasklist
- systeminfo, hostname, ipconfig, arp, netstat, nbtstat
- dsquery, dsget, netdom, net accounts, net config
- powershell with discovery cmdlets (Get-LocalUser, Get-LocalGroup, Get-NetTCPConnection, Get-NetIPAddress, Get-ADUser, Get-ADComputer, Get-ADGroup, Get-ADGroupMember, Get-WmiObject, Get-CimInstance)
- reg query (registry enumeration)
- dir / gci (file system discovery)

A command matches when its process `name` (basename, lowercased, `.exe` stripped) equals one of the constant entries, OR when its `command_line` starts with `powershell`/`pwsh` and contains a discovery cmdlet from the constant set.

### Grouping
Events grouped by `(host, user, parent_process_guid)` so a single scripted parent spawning many discovery children is one burst candidate. Falls back to `(host, user, pid)` when no parent GUID.

### Detection logic
Within each group, sort by timestamp. Slide a window of `window_seconds`; count **distinct** discovery command basenames seen in the window. If distinct count >= `min_distinct_commands`, fire one alert citing **all events in that window** as evidence.

### Alert volume control
One alert per group per window; consecutive overlapping windows that share events are merged into a single alert to avoid alert storms from a long-running burst.

### ATT&CK technique
**T1087 — Account Discovery** (TA0007 Discovery). Non-revoked in v20.1 (verified against sentinelforge/attack/catalogue.json; `revoked` is null, `detection_status=TELEMETRY_AVAILABLE_NO_DETECTION`).

Justification: the rule's primary signal is enumeration of accounts/users/groups via `net user`, `net group`, `Get-LocalUser`, `Get-ADUser`, etc. T1082 (System Information Discovery) and T1046 (Network Service Scanning) are also detectable by the same mechanism but are mapped as secondary context in metadata, not the primary technique, because account enumeration is the most specific and highest-signal indicator.

### Sigma export
Not expressible as a Sigma rule because Sigma operates on single events / simple field matches and cannot express a cross-event sliding-window distinct-count burst. Documented in the catalogue entry and here; no Sigma file generated (consistent with how C2Beacon handles non-exportable rules).

### Evidence
Evidence IDs = every event in the detected window. Each event's `event_id` is cited.

## c) Correlation engine (post-detection layer)

### Concept
Takes SentinelForge's own detection alerts and raises a correlated **incident** when alerts from at least 3 distinct ATT&CK **tactics** occur on the same host within a configurable window. This is a layer on top of detection, not a normal detection rule.

### Design decisions
- **Grouping key:** `host` (the `host` field from alert evidence).
- **Sliding window:** default 15 minutes (configurable). Computed from earliest to latest alert timestamp within the candidate cluster.
- **Tactic source:** each alert's `metadata["mitre_attack_tactic_id"]`. Alerts without a tactic mapping do not contribute to the tactic count but can still be included as evidence if they fall in the window.
- **Threshold:** >= 3 distinct tactic IDs.
- **Deduplication:** one incident per cluster. Clusters are formed by greedily merging alerts whose timestamps are within the window of an existing cluster (transitive chaining within the window). An alert belongs to exactly one cluster, so the same alerts evaluated twice produce exactly one incident.
- **Severity:** high (multi-tactic activity on one host indicates coordinated intrusion rather than isolated tooling).
- **Evidence IDs:** union of all underlying alert evidence IDs, each still resolvable to an event in the database.
- **Output:** stored via the existing `IncidentRepository` (incidents table, incident_alerts, incident_events junction tables, SCHEMA_VERSION 5 already present). Exposed through `sentinelforge incidents` CLI and (new) dashboard page.

### Why 3 tactics
Two tactics on one host can be coincidence (e.g., Discovery + Credential Access from one admin script). Three distinct tactics is a stronger signal of coordinated, multi-stage activity and reduces false correlation. This threshold is configurable.

### What the engine does NOT do
- Does not alter detection rule behavior or thresholds.
- Does not claim causation (the `Incident` dataclass already states "correlation does not imply causation").
- Does not use hard-coded hostnames, IPs, usernames, or event IDs.

## d) MCP read-only tools

Three new read-only tools on the existing `sentinelforge-mcp` server:

1. **`sentinelforge_list_incidents`** — List correlated incidents with bounded pagination and optional host/severity filter. Returns incident ID, title, severity, status, hosts, alert/event counts, first/last seen, rationale. Inputs: `limit`, `offset`, `host`, `severity`. Error: invalid filter values rejected with a clean message.

2. **`sentinelforge_get_incident`** — Get one incident by ID with full detail including linked alert IDs and evidence event IDs. Inputs: `incident_id` (required). Errors: not-found returns a clean not-found result; malformed ID rejected.

3. **`sentinelforge_tactic_coverage`** — Show tactic coverage for a host: which ATT&CK tactics have fired on a host, the alert count per tactic, and the earliest/latest timestamp. Inputs: `host` (required), optional `limit`. Errors: unknown host returns empty coverage (not an error, since no data is a valid result).

All three use `read_only_hint=True`, `destructive_hint=False`, no shell, no network, no write paths. The database is opened read-only where the driver supports it; otherwise a read-only transaction is used.

## e) Known limits
- Rule A only sees process-creation events with a command line. Discovery performed without a new process (e.g., already-loaded DLLs, WMI queries without process spawn) is invisible.
- Distinct-command counting is by command basename; the same command run with different arguments counts once per command type, not once per invocation. This avoids inflating counts on argument-repeating loops but means subtle argument-based variation is not separately counted.
- Correlation requires alerts to carry a `mitre_attack_tactic_id`; rules without ATT&CK mapping cannot contribute to multi-tactic correlation.
- Correlation groups on `host` only; multi-host coordinated activity is not correlated (documented limitation).
- The 3-tactic threshold may miss two-tactic coordinated attacks; lowering it increases false correlation from coincidental admin activity.
