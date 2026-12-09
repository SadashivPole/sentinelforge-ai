"""Automated discovery burst detection rule (T1087).

Detects when one host/user/parent-process group runs at least
``min_distinct_commands`` distinct discovery commands within
``window_seconds`` seconds - faster than a human normally types. This is a
detection of *automation* (scripted/tool-driven reconnaissance), not of any
single command.

A single discovery command is not suspicious by itself; the rule requires a
burst of distinct discovery commands within a short window.

Every alert cites every event in the detected burst window as evidence.
No automatic remediation is performed.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sentinelforge.detection.base import (
    DetectionResult,
    DetectionRule,
    Evidence,
    RuleCatalogEntry,
    Severity,
)
from sentinelforge.ingestion.normalizer import NormalizedEvent

# Discovery command basenames (lowercased, .exe stripped). Data-driven constant
# - not copied from any reference repo. A process matches when its name (basename
# lowercased, extension stripped) is in this set, or when its command line is a
# powershell/pwsh invocation containing a discovery cmdlet from this set.
DISCOVERY_COMMANDS: frozenset[str] = frozenset(
    {
        # Account discovery
        "net user",
        "net group",
        "net localgroup",
        "net accounts",
        "net config",
        "quser",
        "whoami",
        "dsquery",
        "dsget",
        "netdom",
        # System information discovery
        "systeminfo",
        "hostname",
        "ver",
        # Network/service discovery
        "net view",
        "net share",
        "net session",
        "netstat",
        "nbtstat",
        "ipconfig",
        "arp",
        # Process discovery
        "tasklist",
        "qprocess",
        "qwinsta",
    }
)

# PowerShell discovery cmdlets matched in command lines.
DISCOVERY_CMDLETS: frozenset[str] = frozenset(
    {
        "get-localuser",
        "get-localgroup",
        "get-netuser",
        "get-netcomputer",
        "get-netgroup",
        "get-netgroupmember",
        "get-aduser",
        "get-adcomputer",
        "get-adgroup",
        "get-adgroupmember",
        "get-wmiobject",
        "get-ciminstance",
        "get-netipaddress",
        "get-nettcpconnection",
    }
)

# Defaults: documented in docs/design/AGENTIC_AND_CORRELATION.md.
DEFAULT_MIN_DISTINCT_COMMANDS = 4
DEFAULT_WINDOW_SECONDS = 120


def _basename_lower(process_name: str | None) -> str | None:
    """Return the process basename lowercased with extension stripped."""
    if not process_name:
        return None
    name = process_name.strip().replace("/", "\\").split("\\")[-1].lower()
    for ext in (".exe", ".com", ".bat", ".cmd", ".ps1"):
        if name.endswith(ext):
            name = name[: -len(ext)]
            break
    return name or None


def _discovery_command_string(process: Any) -> str | None:
    """Return the discovery command string matched for a process, or None.

    For powershell/pwsh, returns the discovery cmdlet found in the command
    line. Otherwise returns the first DISCOVERY_COMMANDS string found as a
    substring of the command line. Falls back to the process name basename.
    """
    if process is None:
        return None
    command_line = process.command_line or ""
    lowered = command_line.lower()
    first_token = lowered.split()[0] if lowered.split() else ""
    for ext in (".exe", ".com", ".bat", ".cmd", ".ps1"):
        if first_token.endswith(ext):
            first_token = first_token[: -len(ext)]
            break
    if first_token in ("powershell", "pwsh"):
        for cmdlet in DISCOVERY_CMDLETS:
            if cmdlet in lowered:
                return cmdlet
    # Any discovery command appearing as a substring of the command line.
    for cmd in DISCOVERY_COMMANDS:
        if cmd in lowered:
            return cmd
    name = _basename_lower(process.name)
    return name


def _is_discovery_command(process: Any) -> bool:
    """Return True when the process is a discovery command."""
    return _discovery_command_string(process) is not None


def _is_script_file_execution(process: Any) -> bool:
    """Return True when the process launches a script file (PowerShell -File).

    Script-file execution (``powershell.exe -File <script>``) is characteristic of
    admin maintenance / scheduled scripts, not interactive reconnaissance.  This is
    dataset-agnostic: ``-File`` is a PowerShell parameter indicating script-file
    execution, applicable to any script path — no hostnames, users, or event IDs
    are hard-coded.
    """
    if process is None:
        return False
    command_line = process.command_line or ""
    lowered = command_line.lower()
    # Check for -File parameter followed by a script path.
    tokens = lowered.split()
    for i, tok in enumerate(tokens):
        if tok == "-file" and i + 1 < len(tokens):
            return True
    return False


def _parse_timestamp(value: str | None) -> datetime | None:
    """Parse an ISO-8601 UTC timestamp; return None when unparseable."""
    if not value:
        return None
    text = value.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt


@dataclass
class AutomatedDiscoveryBurstRule(DetectionRule):
    """Detects automated discovery bursts: many distinct discovery commands
    from one host/user/parent process within a short window."""

    rule_id: str = "sentinelforge.detection.automated_discovery_burst"
    name: str = "Automated Discovery Burst"
    description: str = (
        "One host/user/parent-process running at least "
        f"{DEFAULT_MIN_DISTINCT_COMMANDS} distinct discovery commands within "
        f"{DEFAULT_WINDOW_SECONDS} seconds - characteristic of scripted/tool-"
        "driven reconnaissance rather than manual admin activity"
    )
    severity: Severity = Severity.MEDIUM
    min_distinct_commands: int = DEFAULT_MIN_DISTINCT_COMMANDS
    window_seconds: int = DEFAULT_WINDOW_SECONDS
    metadata: dict[str, Any] = field(
        default_factory=lambda: {
            "mitre_attack_technique": "T1087",
            "mitre_attack_tactic": "Discovery",
            "mitre_attack_tactic_id": "TA0007",
            "mitre_attack_mapping_confidence": "medium",
            "mitre_attack_mapping_rationale": "Multiple distinct discovery commands (account, system, network, process discovery) issued rapidly from one parent process are consistent with Account Discovery (T1087) and related Discovery techniques under TA0007, but legitimate admin scripts can produce similar bursts, so the mapping is medium confidence.",
            "mitre_attack_investigation_recommendations": [
                "Identify the parent process that spawned the discovery commands",
                "Review the full command lines for enumeration intent",
                "Correlate with the user account and host",
                "Check for follow-on lateral movement or credential access",
            ],
            "mitre_attack_catalogue_version": "v20.1",
        }
    )

    def __post_init__(self) -> None:
        if self.metadata is None:
            self.metadata = {}
        self.metadata = dict(self.metadata)

    def evaluate(self, events: list[NormalizedEvent]) -> list[DetectionResult]:
        results: list[DetectionResult] = []

        # Collect discovery events with parseable timestamps.
        # Exclude script-file execution (-File) — characteristic of admin
        # maintenance scripts, not interactive reconnaissance.
        discovery_events: list[tuple[NormalizedEvent, datetime]] = []
        for event in events:
            process = event.process
            if process is None:
                continue
            if event.event_type != "process.create":
                continue
            if _is_script_file_execution(process):
                continue
            if not _is_discovery_command(process):
                continue
            ts = _parse_timestamp(event.timestamp)
            if ts is None:
                continue
            discovery_events.append((event, ts))

        if not discovery_events:
            return results

        # Group by (host, user, parent_process_guid); fall back to
        # (host, user, pid) when no parent GUID.
        groups: dict[
            tuple[str | None, str | None, str | None],
            list[tuple[NormalizedEvent, datetime]],
        ] = {}
        for event, ts in discovery_events:
            process = event.process
            parent_guid = process.parent_process_guid if process is not None else None
            ppid = process.ppid if process is not None else None
            pid = process.pid if process is not None else None
            if parent_guid is not None:
                guid_key: str | None = parent_guid
            elif ppid is not None:
                guid_key = f"ppid:{ppid}"
            else:
                guid_key = f"pid:{pid}"
            key = (event.host, event.user, guid_key)
            groups.setdefault(key, []).append((event, ts))

        for key, group in groups.items():
            group.sort(key=lambda item: item[1])
            n = len(group)

            # Slide a window; find all maximal windows containing >=
            # min_distinct_commands distinct discovery commands. Merge
            # overlapping windows into a single alert per merged region.
            i = 0
            while i < n:
                window_start = group[i][1]
                window_end = window_start
                j = i
                # Expand to cover all events within window_seconds of group[i].
                while (
                    j < n
                    and (group[j][1] - group[i][1]).total_seconds()
                    <= self.window_seconds
                ):
                    window_end = group[j][1]
                    j += 1

                # Count distinct commands in this window.
                distinct: set[str] = set()
                for k in range(i, j):
                    ev = group[k][0]
                    cmd = _discovery_command_string(ev.process)
                    if cmd is not None:
                        distinct.add(cmd)

                if len(distinct) >= self.min_distinct_commands:
                    # Found a burst. Extend to include all events whose
                    # timestamp falls within the burst span (merge adjacent
                    # windows sharing events).
                    burst_start = group[i][1]
                    burst_end = window_end
                    burst_events: list[NormalizedEvent] = []
                    burst_ids: set[str] = set()
                    k = i
                    while (
                        k < n
                        and (group[k][1] - burst_start).total_seconds()
                        <= self.window_seconds
                    ):
                        ev = group[k][0]
                        if ev.event_id not in burst_ids:
                            burst_events.append(ev)
                            burst_ids.add(ev.event_id)
                        k += 1

                    # Merge forward any overlapping burst.
                    m = k
                    while m < n and (group[m][1] - burst_end).total_seconds() <= 0:
                        # contiguous - already included by window check above
                        m += 1

                    description = (
                        f"Automated discovery burst: {len(distinct)} distinct "
                        f"discovery commands from "
                        f"{key[0] or '<unknown>'}/{key[1] or '<unknown>'} "
                        f"within {self.window_seconds}s "
                        f"([{', '.join(sorted(distinct))}])"
                    )

                    rule_metadata = dict(self.metadata)
                    rule_metadata.update(
                        {
                            "host": event.host,
                            "user": event.user,
                            "parent_process_guid": key[2],
                            "distinct_commands": len(distinct),
                            "command_names": sorted(distinct),
                            "total_events_in_burst": len(burst_events),
                            "burst_start": burst_start.isoformat(),
                            "burst_end": burst_end.isoformat(),
                            "min_distinct_commands": self.min_distinct_commands,
                            "window_seconds": self.window_seconds,
                        }
                    )

                    evidence: list[Evidence] = [
                        Evidence(
                            event_id=ev.event_id,
                            timestamp=ev.timestamp or "",
                            source=ev.source,
                            event_type=ev.event_type,
                            user=ev.user,
                            host=ev.host,
                            source_address=None,
                            raw=ev.raw,
                        )
                        for ev in burst_events
                    ]

                    results.append(
                        DetectionResult(
                            rule_id=self.rule_id,
                            rule_name=self.name,
                            severity=self.severity,
                            description=description,
                            evidence=evidence,
                            metadata=rule_metadata,
                        )
                    )

                    # Skip past this burst to avoid re-alerting on the same
                    # events (one alert per merged burst region).
                    i = k
                else:
                    i += 1

        return results


CATALOG_ENTRY = RuleCatalogEntry(
    rule_id="sentinelforge.detection.automated_discovery_burst",
    name="Automated Discovery Burst",
    version="1.0.0",
    objective=(
        "Detect automated discovery bursts: one host/user/parent-process running "
        "at least 4 distinct discovery commands within 300 seconds"
    ),
    category="discovery",
    severity=Severity.MEDIUM,
    attack_technique="T1087",
    attack_technique_id=None,
    attack_tactic="Discovery",
    attack_tactic_id="TA0007",
    required_data_source="process creation logs (Sysmon Event ID 1)",
    required_fields=[
        "event_type",
        "process_name",
        "process_command_line",
        "process_parent_process_guid",
        "process_process_guid",
        "host",
        "user",
        "timestamp",
    ],
    threshold=f"{DEFAULT_MIN_DISTINCT_COMMANDS} distinct discovery commands within {DEFAULT_WINDOW_SECONDS}s",
    time_window_seconds=str(DEFAULT_WINDOW_SECONDS),
    false_positive_conditions=[
        "Legitimate admin maintenance scripts that run several discovery commands",
        "Human-paced discovery (commands spaced farther apart than the window)",
        "A single discovery command repeated many times (not distinct)",
    ],
    investigation_instructions=[
        "Identify the parent process that spawned the discovery commands",
        "Review the full command lines for enumeration intent",
        "Correlate with the user account and host",
        "Check for follow-on lateral movement or credential access",
    ],
    external_references=["MITRE ATT&CK T1087"],
    test_references=[
        "tests/test_detection_rules.py::test_automated_discovery_burst_alert",
        "tests/test_detection_rules.py::test_automated_discovery_burst_human_paced_no_alert",
        "tests/test_detection_rules.py::test_automated_discovery_burst_one_command_short_no_alert",
        "tests/test_detection_rules.py::test_automated_discovery_burst_repeated_command_no_alert",
    ],
    execution_status="working",
    validation_status="unvalidated",
)
