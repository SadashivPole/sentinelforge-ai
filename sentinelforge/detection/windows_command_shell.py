"""Suspicious Windows Command Shell detection rule.

Detects suspicious cmd.exe execution based on parent-child process
relationships and command-line behavior. A single cmd.exe invocation is
not suspicious by itself; the rule requires both a suspicious parent
context and suspicious command-line indicators.

Every alert cites the exact original parent and child process events as
evidence. No automatic remediation is performed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sentinelforge.detection.base import (
    DetectionResult,
    DetectionRule,
    Evidence,
    RuleCatalogEntry,
    Severity,
)
from sentinelforge.ingestion.normalizer import NormalizedEvent

# Parent processes that, when spawning cmd.exe, indicate suspicious behavior.
SUSPICIOUS_PARENTS = frozenset(
    {
        "winword",
        "excel",
        "powerpnt",
        "msaccess",
        "outlook",
        "wscript",
        "mshta",
        "chrome",
        "firefox",
        "iexplore",
        "edge",
        "acrord32",
        "acrord64",
        "notepad",
        "wordpad",
    }
)

# Command-line indicators of suspicious cmd.exe usage.
SUSPICIOUS_CMD_PATTERNS: dict[str, re.Pattern[str]] = {
    "certutil_download": re.compile(
        r"certutil\s.*-(?:urlcache|decode|-f)", re.IGNORECASE
    ),
    "bitsadmin_download": re.compile(
        r"bitsadmin\s.*/(?:transfer|upload|download)", re.IGNORECASE
    ),
    "curl_download": re.compile(r"curl\s.*(?:-o|-O|--output)", re.IGNORECASE),
    "wget_download": re.compile(r"wget\s.*(?:-O|--output-document)", re.IGNORECASE),
    "powershell_encoded": re.compile(
        r"(?:^|[\\\s])(?:powershell|pwsh)(?:\.exe)?\s.*(?:-enc|-encodedcommand|-ep|-executionpolicy\s+bypass)",
        re.IGNORECASE,
    ),
    "mshta": re.compile(r"mshta", re.IGNORECASE),
    "rundll32": re.compile(r"rundll32", re.IGNORECASE),
    "regsvr32": re.compile(r"regsvr32", re.IGNORECASE),
}


def _is_cmd_exe(process_name: str | None) -> bool:
    if not process_name:
        return False
    return _normalize_process_name(process_name) == "cmd"


def _normalize_process_name(name: str | None) -> str | None:
    if not name:
        return None
    text = name.strip()
    text = text.replace("/", "\\")
    parts = text.split("\\")
    name_only = parts[-1].lower() if parts else ""
    for ext in (".exe", ".com", ".bat", ".cmd"):
        if name_only.endswith(ext):
            name_only = name_only[: -len(ext)]
            break
    return name_only or None


def _match_command_indicators(command_line: str | None) -> list[str]:
    if not command_line:
        return []
    hits: list[str] = []
    for category, pattern in SUSPICIOUS_CMD_PATTERNS.items():
        if pattern.search(command_line):
            hits.append(category)
    return hits


@dataclass
class WindowsCommandShellRule(DetectionRule):
    """Detects suspicious cmd.exe execution based on parent process
    relationship and command-line behavior.

    A single cmd.exe invocation is not suspicious. The rule requires both
    a suspicious parent context and suspicious command-line indicators.
    """

    rule_id: str = "sentinelforge.detection.windows_command_shell"
    name: str = "Windows Command Shell"
    description: str = (
        "Suspicious cmd.exe execution based on suspicious parent process "
        "and command-line indicators"
    )
    severity: Severity = Severity.MEDIUM
    metadata: dict[str, Any] = field(
        default_factory=lambda: {
            "mitre_attack_technique": "T1059.003",
            "mitre_attack_tactic": "Execution",
            "mitre_attack_tactic_id": "TA0002",
            "mitre_attack_mapping_confidence": "medium",
            "mitre_attack_mapping_rationale": "cmd.exe spawned by a suspicious parent with suspicious command-line indicators is consistent with Windows Command Shell (T1059.003).",
            "mitre_attack_investigation_recommendations": [
                "Examine parent and child command lines",
                "Check for downloaded or executed files",
                "Correlate with network connections from the host",
                "Review user account activity",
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
        seen_ids: set[str] = set()

        # Build parent indexes: by (host, process_guid) and by (host, pid).
        # Only process creation events can be parents; network/file/DNS events
        # must not be indexed as parent process candidates.
        guid_index: dict[tuple[str | None, str | None], NormalizedEvent] = {}
        pid_index: dict[tuple[str | None, int], list[NormalizedEvent]] = {}
        for event in events:
            process = event.process
            if process is None:
                continue
            if event.event_type != "process.create":
                continue  # Only process.create events can be parents
            guid_key = (event.host, process.process_guid)
            if guid_key not in guid_index:
                guid_index[guid_key] = event
            if process.pid is not None:
                pid_key = (event.host, process.pid)
                pid_index.setdefault(pid_key, []).append(event)

        # Collect cmd.exe events.
        cmd_events: list[NormalizedEvent] = []
        for event in events:
            event_id = event.event_id
            if event_id in seen_ids:
                continue
            process = event.process
            if process is None:
                continue
            if event.event_type != "process.create":
                continue  # Only process.create events can be cmd.exe children
            if not _is_cmd_exe(process.name):
                continue
            seen_ids.add(event_id)
            cmd_events.append(event)

        for child_event in cmd_events:
            process = child_event.process
            if process is None:
                continue

            # Resolve parent: prefer GUID-based matching, fall back to PID
            # only when GUID data is unavailable and exactly one valid
            # parent candidate exists on the same host.
            parent_event: NormalizedEvent | None = None
            host = child_event.host

            # Missing host identity means we cannot safely correlate
            # across hosts — fail closed.
            if host is None:
                continue  # No resolvable parent context

            # Prefer GUID-based parent matching when available.
            # Empty or missing ParentProcessGuid means no GUID data —
            # fall through to PID fallback. A non-empty GUID that matches
            # no parent fails closed.
            if process.parent_process_guid:
                guid_key = (host, process.parent_process_guid)
                parent_event = guid_index.get(guid_key)
                if parent_event is None:
                    continue  # GUID present but no matching parent

            # Fall back to unambiguous host-scoped PID correlation only
            # when GUID data is unavailable.
            if parent_event is None and process.ppid is not None:
                if process.parent_process_guid:
                    # GUID was present but didn't match — already failed closed above.
                    continue
                pid_key = (host, process.ppid)
                candidates = pid_index.get(pid_key, [])
                if len(candidates) != 1:
                    # Ambiguous (PID reuse or missing) — do not silently pick one.
                    continue
                candidate = candidates[0]
                # Timestamp validation: both timestamps must be present,
                # parseable, and parent must not be later than child.
                child_ts = child_event.timestamp
                parent_ts = candidate.timestamp
                if child_ts is None or parent_ts is None:
                    continue  # Missing timestamp — cannot validate ordering
                try:
                    child_dt = datetime.fromisoformat(child_ts)
                    parent_dt = datetime.fromisoformat(parent_ts)
                except ValueError:
                    continue  # Malformed timestamp — cannot validate ordering
                if parent_dt > child_dt:
                    continue  # Parent after child — invalid correlation
                parent_event = candidate

            if parent_event is None:
                continue  # No resolvable parent context

            parent_process = parent_event.process
            if parent_process is None:
                continue

            parent_name = _normalize_process_name(
                parent_process.name or parent_process.path
            )
            if parent_name not in SUSPICIOUS_PARENTS:
                continue  # Parent is not suspicious

            command_line = process.command_line or ""
            indicators = _match_command_indicators(command_line)
            if not indicators:
                continue  # Command line is not suspicious

            # Confidence: high when both parent and command line are clearly
            # suspicious; medium otherwise.
            confidence = "high"

            description = (
                f"Suspicious cmd.exe execution: {parent_name} "
                f"(ppid={process.ppid}) -> {process.name} "
                f"(pid={process.pid}) [{confidence} confidence]"
            )

            rule_metadata = dict(self.metadata)
            rule_metadata.update(
                {
                    "process_name": process.name,
                    "process_path": process.path,
                    "command_line": command_line,
                    "indicators": indicators,
                    "parent_name": parent_name,
                    "parent_pid": parent_process.pid,
                    "child_pid": process.pid,
                    "child_host": host,
                    "parent_found": True,
                    "confidence": confidence,
                    "host": host,
                    "user": child_event.user,
                }
            )

            # Evidence from both parent and child events.
            evidence: list[Evidence] = [
                Evidence(
                    event_id=parent_event.event_id,
                    timestamp=parent_event.timestamp or "",
                    source=parent_event.source,
                    event_type=parent_event.event_type,
                    user=parent_event.user,
                    host=parent_event.host,
                    source_address=None,
                    raw=parent_event.raw,
                ),
                Evidence(
                    event_id=child_event.event_id,
                    timestamp=child_event.timestamp or "",
                    source=child_event.source,
                    event_type=child_event.event_type,
                    user=child_event.user,
                    host=child_event.host,
                    source_address=None,
                    raw=child_event.raw,
                ),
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

        return results


CATALOG_ENTRY = RuleCatalogEntry(
    rule_id="sentinelforge.detection.windows_command_shell",
    name="Windows Command Shell",
    version="1.0.0",
    objective=(
        "Detect suspicious cmd.exe execution based on parent-child process "
        "relationship and command-line indicators"
    ),
    category="execution",
    severity=Severity.MEDIUM,
    attack_technique="T1059.003",
    attack_technique_id=None,
    attack_tactic="Execution",
    attack_tactic_id="TA0002",
    required_data_source="process execution logs (Sysmon Event ID 1)",
    required_fields=[
        "event_type",
        "process_name",
        "process_command_line",
        "process_ppid",
        "process_pid",
        "host",
        "timestamp",
    ],
    threshold="suspicious parent + suspicious command line",
    time_window_seconds=None,
    false_positive_conditions=[
        "Legitimate administrative cmd.exe usage",
        "Developer toolchains launching cmd.exe",
        "cmd.exe /c or /k with ordinary commands",
        "explorer.exe spawning cmd.exe",
    ],
    investigation_instructions=[
        "Examine parent and child command lines",
        "Check for downloaded or executed files",
        "Correlate with network connections from the host",
        "Review user account activity",
    ],
    external_references=["MITRE ATT&CK T1059.003"],
    test_references=[
        "tests/test_detection_rules.py::test_cmd_exe_from_word_with_suspicious_command",
        "tests/test_detection_rules.py::test_cmd_exe_from_explorer_no_alert",
        "tests/test_detection_rules.py::test_cmd_exe_basic_command_no_alert",
        "tests/test_detection_rules.py::test_cmd_exe_missing_ppid_no_alert",
    ],
    execution_status="working",
    validation_status="unvalidated",
)
