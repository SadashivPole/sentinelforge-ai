"""Suspicious Scheduled Task detection rule (T1053.005).

Detects creation of scheduled tasks via schtasks.exe, a common persistence
mechanism. A single schtasks invocation is not suspicious by itself; the rule
requires suspicious indicators such as hidden tasks, SYSTEM context, or
execution from unusual paths.

Every alert cites the exact original process creation event as evidence.
No automatic remediation is performed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from sentinelforge.detection.base import (
    DetectionResult,
    DetectionRule,
    Evidence,
    RuleCatalogEntry,
    Severity,
)
from sentinelforge.ingestion.normalizer import NormalizedEvent

# schtasks command-line indicators of suspicious task creation.
SUSPICIOUS_SCHTASKS_PATTERNS: dict[str, re.Pattern[str]] = {
    "hidden_task": re.compile(r"/HIDESTART|/RL\s*HIGHEST", re.IGNORECASE),
    "system_context": re.compile(r"/RU\s+(?:SYSTEM|Administrator)", re.IGNORECASE),
    "unusual_trigger": re.compile(
        r"/SC\s+(?:ONSTART|ONLOGON|ONEVENT)", re.IGNORECASE
    ),
    "suspicious_action": re.compile(
        r"(?:powershell|cmd|mshta|rundll32|regsvr32|wscript|cscript)",
        re.IGNORECASE,
    ),
    # Task actions running from suspicious locations (temp dirs, UNC shares).
    "suspicious_task_action": re.compile(
        r"(?:\\temp\\|\\\\server|/tmp/)", re.IGNORECASE
    ),
}

# Process names that launch schtasks (suspicious when not a management tool).
SUSPICIOUS_SCHTASKS_PARENTS = frozenset(
    {
        "cmd",
        "powershell",
        "pwsh",
        "mshta",
        "wscript",
        "cscript",
        "regsvr32",
        "rundll32",
        "certutil",
        "bitsadmin",
    }
)


def _is_schtasks(process_name: str | None) -> bool:
    if not process_name:
        return False
    name = process_name.strip().replace("/", "\\").split("\\")[-1].lower()
    for ext in (".exe", ".com", ".bat", ".cmd"):
        if name.endswith(ext):
            name = name[: -len(ext)]
            break
    return name == "schtasks"


def _match_schtasks_indicators(command_line: str | None) -> list[str]:
    if not command_line:
        return []
    hits: list[str] = []
    for category, pattern in SUSPICIOUS_SCHTASKS_PATTERNS.items():
        if pattern.search(command_line):
            hits.append(category)
    return hits


@dataclass
class ScheduledTaskRule(DetectionRule):
    """Detects suspicious scheduled task creation via schtasks.exe."""

    rule_id: str = "sentinelforge.detection.scheduled_task"
    name: str = "Scheduled Task Persistence"
    description: str = (
        "Suspicious scheduled task creation via schtasks.exe with suspicious "
        "indicators (hidden task, SYSTEM context, logon/start trigger, or "
        "suspicious action)"
    )
    severity: Severity = Severity.HIGH
    metadata: dict[str, Any] = field(
        default_factory=lambda: {
            "mitre_attack_technique": "T1053.005",
            "mitre_attack_tactic": "Persistence",
            "mitre_attack_tactic_id": "TA0003",
            "mitre_attack_mapping_confidence": "medium",
            "mitre_attack_mapping_rationale": "schtasks.exe creating a scheduled task with hidden, SYSTEM, or logon/start-trigger indicators is consistent with Scheduled Task/Job (T1053.005) for persistence.",
            "mitre_attack_investigation_recommendations": [
                "Review the scheduled task definition and trigger",
                "Check the task action for suspicious executables",
                "Correlate with the user account that created the task",
                "Enumerate all scheduled tasks on the host",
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

        for event in events:
            event_id = event.event_id
            if event_id in seen_ids:
                continue
            process = event.process
            if process is None:
                continue
            if event.event_type != "process.create":
                continue
            if not _is_schtasks(process.name):
                continue
            seen_ids.add(event_id)

            command_line = process.command_line or ""
            # Only task creation (/create) is suspicious; /query, /change,
            # /end, /run, /delete are administrative operations.
            if "/create" not in command_line.lower():
                continue  # not a task creation operation
            indicators = _match_schtasks_indicators(command_line)
            if not indicators:
                continue  # schtasks without suspicious indicators

            parent_name = None
            if process.parent_process_guid or process.ppid is not None:
                # Try to find parent in the event list
                for other in events:
                    if other.event_id == event_id:
                        continue
                    other_proc = other.process
                    if other_proc is None:
                        continue
                    if other.event_type != "process.create":
                        continue
                    parent_match = (
                        process.parent_process_guid
                        and other_proc.process_guid
                        and process.parent_process_guid == other_proc.process_guid
                        and event.host == other.host
                    ) or (
                        process.ppid is not None
                        and other_proc.pid == process.ppid
                        and event.host == other.host
                    )
                    if parent_match:
                        parent_name = other_proc.name or other_proc.path
                        break

            description = (
                f"Suspicious scheduled task creation: schtasks.exe "
                f"(pid={process.pid}) [{', '.join(indicators)}]"
            )

            rule_metadata = dict(self.metadata)
            rule_metadata.update(
                {
                    "process_name": process.name,
                    "process_path": process.path,
                    "command_line": command_line,
                    "indicators": indicators,
                    "parent_name": parent_name,
                    "parent_pid": process.ppid,
                    "child_pid": process.pid,
                    "host": event.host,
                    "user": event.user,
                }
            )

            evidence: list[Evidence] = [
                Evidence(
                    event_id=event.event_id,
                    timestamp=event.timestamp or "",
                    source=event.source,
                    event_type=event.event_type,
                    user=event.user,
                    host=event.host,
                    source_address=None,
                    raw=event.raw,
                )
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
    rule_id="sentinelforge.detection.scheduled_task",
    name="Scheduled Task Persistence",
    version="1.0.0",
    objective=(
        "Detect suspicious scheduled task creation via schtasks.exe with "
        "indicators of persistence (hidden task, SYSTEM context, logon/start "
        "trigger, or suspicious action)"
    ),
    category="persistence",
    severity=Severity.HIGH,
    attack_technique="T1053.005",
    attack_technique_id=None,
    attack_tactic="Persistence",
    attack_tactic_id="TA0003",
    required_data_source="process creation logs (Sysmon Event ID 1)",
    required_fields=[
        "event_type",
        "process_name",
        "process_command_line",
        "process_pid",
        "process_ppid",
        "process_parent_process_guid",
        "process_process_guid",
        "host",
        "timestamp",
    ],
    threshold="schtasks.exe with suspicious indicators",
    time_window_seconds=None,
    false_positive_conditions=[
        "Legitimate administrative task creation by IT management tools",
        "Group Policy-created scheduled tasks",
        "schtasks /query (read-only, no creation)",
    ],
    investigation_instructions=[
        "Review the scheduled task definition and trigger",
        "Check the task action for suspicious executables",
        "Correlate with the user account that created the task",
        "Enumerate all scheduled tasks on the host",
    ],
    external_references=["MITRE ATT&CK T1053.005"],
    test_references=[
        "tests/test_detection_rules.py::test_schtasks_hidden_task_alert",
        "tests/test_detection_rules.py::test_schtasks_system_context_alert",
        "tests/test_detection_rules.py::test_schtasks_suspicious_action_alert",
        "tests/test_detection_rules.py::test_schtasks_benign_no_alert",
        "tests/test_detection_rules.py::test_schtasks_query_no_alert",
    ],
    execution_status="working",
    validation_status="unvalidated",
)
