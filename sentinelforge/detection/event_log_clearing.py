"""Suspicious Event Log Clearing detection rule (T1685.005).

Detects clearing of Windows event logs via wevtutil cl. In ATT&CK Enterprise
v20.1, this maps to Clear Windows Event Logs (T1685.005) under Defense
Impairment (TA0112). The previous sub-technique T1070.001 was revoked in v20
and replaced by T1685.005.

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

# wevtutil cl (clear log) command-line indicator.
WEVTUTIL_CLEAR_PATTERN = re.compile(r"\bwevtutil\s+cl\b", re.IGNORECASE)

# Log names that are security-relevant.
SECURITY_LOG_NAMES = frozenset({"security", "system", "application"})


def _is_wevtutil_clear(command_line: str | None) -> bool:
    if not command_line:
        return False
    return bool(WEVTUTIL_CLEAR_PATTERN.search(command_line))


def _extract_log_name(command_line: str | None) -> str | None:
    if not command_line:
        return None
    match = re.search(r"cl\s+(\S+)", command_line, re.IGNORECASE)
    if match:
        return match.group(1).lower()
    return None


def _is_security_log(log_name: str | None) -> bool:
    if not log_name:
        return False
    return log_name in SECURITY_LOG_NAMES


@dataclass
class EventLogClearingRule(DetectionRule):
    """Detects clearing of Windows event logs via wevtutil cl."""

    rule_id: str = "sentinelforge.detection.event_log_clearing"
    name: str = "Event Log Clearing"
    description: str = (
        "Windows event log clearing via wevtutil cl, flagged with elevated "
        "attention when the Security log is targeted"
    )
    severity: Severity = Severity.HIGH
    metadata: dict[str, Any] = field(
        default_factory=lambda: {
            "mitre_attack_technique": "T1685.005",
            "mitre_attack_tactic": "Defense Impairment",
            "mitre_attack_tactic_id": "TA0112",
            "mitre_attack_mapping_confidence": "medium",
            "mitre_attack_mapping_rationale": "wevtutil cl clearing Windows event logs maps to Disable or Modify Tools: Clear Windows Event Logs (T1685.005) under Defense Impairment (TA0112) in ATT&CK Enterprise v20.1. The previous sub-technique T1070.001 was revoked in v20 and replaced by T1685.005.",
            "mitre_attack_investigation_recommendations": [
                "Check which log was cleared and by which account",
                "Correlate with other suspicious activity before the log clear",
                "Review backup log copies if available",
                "Check for Event ID 1102 (Security log cleared) in remaining logs",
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
            command_line = process.command_line or ""
            if not _is_wevtutil_clear(command_line):
                continue
            # Require a log name argument: "wevtutil cl" without a log name
            # is malformed, not log clearing.
            log_name = _extract_log_name(command_line)
            if log_name is None:
                continue  # wevtutil cl without log name — not log clearing
            seen_ids.add(event_id)

            is_security_log = _is_security_log(log_name)

            description = (
                f"Event log clearing: wevtutil cl "
                f"(pid={process.pid})"
                + (f" log={log_name}" if log_name else "")
                + (" [security log]" if is_security_log else "")
            )

            rule_metadata = dict(self.metadata)
            rule_metadata.update(
                {
                    "process_name": process.name,
                    "process_path": process.path,
                    "command_line": command_line,
                    "log_name": log_name,
                    "is_security_log": is_security_log,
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
    rule_id="sentinelforge.detection.event_log_clearing",
    name="Event Log Clearing",
    version="1.0.0",
    objective=(
        "Detect Windows event log clearing via wevtutil cl, with elevated "
        "attention when the Security log is targeted"
    ),
    category="defense_impairment",
    severity=Severity.HIGH,
    attack_technique="T1685.005",
    attack_technique_id=None,
    attack_tactic="Defense Impairment",
    attack_tactic_id="TA0112",
    required_data_source="process creation logs (Sysmon Event ID 1)",
    required_fields=[
        "event_type",
        "process_name",
        "process_command_line",
        "process_pid",
        "process_ppid",
        "host",
        "timestamp",
    ],
    threshold="wevtutil cl command execution",
    time_window_seconds=None,
    false_positive_conditions=[
        "Legitimate log maintenance by administrators with change tickets",
        "Automated log rotation by backup or monitoring tools",
        "Test environment log resets",
    ],
    investigation_instructions=[
        "Check which log was cleared and by which account",
        "Correlate with other suspicious activity before the log clear",
        "Review backup log copies if available",
        "Check for Event ID 1102 (Security log cleared) in remaining logs",
    ],
    external_references=["MITRE ATT&CK T1685.005"],
    test_references=[
        "tests/test_detection_rules.py::test_wevtutil_clear_security_log_alert",
        "tests/test_detection_rules.py::test_wevtutil_clear_system_log_alert",
        "tests/test_detection_rules.py::test_wevtutil_clear_application_log_alert",
        "tests/test_detection_rules.py::test_wevtutil_clear_benign_no_alert",
    ],
    execution_status="working",
    validation_status="unvalidated",
)
