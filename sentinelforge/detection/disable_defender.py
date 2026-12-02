"""Suspicious Windows Defender Disablement detection rule (T1562.001).

Detects attempts to disable Windows Defender via Set-MpPreference,
sc stop, or similar commands. This maps to T1562.001 under Stealth (TA0005)
in ATT&CK Enterprise v20.1. T1562.001 is revoked in v20.1; its replacement
under T1685 is categorized under Defense Impairment (TA0112).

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

# Windows Defender disablement command-line indicators.
DEFENDER_DISABLE_PATTERNS: dict[str, re.Pattern[str]] = {
    "set_mppreference_disable": re.compile(
        r"Set-MpPreference\s.*-DisableRealtimeMonitoring\s*\$true",
        re.IGNORECASE,
    ),
    "sc_stop_defender": re.compile(r"\bsc\s+stop\s+WinDefend\b", re.IGNORECASE),
    "net_stop_defender": re.compile(r"\bnet\s+stop\s+WinDefend\b", re.IGNORECASE),
    "dism_remove_defender": re.compile(
        r"dism\s.*(?:Remove-ProvisionedAppxPackage|/Remove-Package).*Defender",
        re.IGNORECASE,
    ),
}


def _match_defender_indicators(command_line: str | None) -> list[str]:
    if not command_line:
        return []
    hits: list[str] = []
    for category, pattern in DEFENDER_DISABLE_PATTERNS.items():
        if pattern.search(command_line):
            hits.append(category)
    return hits


@dataclass
class DisableDefenderRule(DetectionRule):
    """Detects attempts to disable Windows Defender."""

    rule_id: str = "sentinelforge.detection.disable_defender"
    name: str = "Disable Windows Defender"
    description: str = (
        "Attempts to disable Windows Defender via Set-MpPreference, sc stop, "
        "net stop, or DISM removal"
    )
    severity: Severity = Severity.CRITICAL
    metadata: dict[str, Any] = field(
        default_factory=lambda: {
            "mitre_attack_technique": "T1562.001",
            "mitre_attack_tactic": "Stealth",
            "mitre_attack_tactic_id": "TA0005",
            "mitre_attack_mapping_confidence": "medium",
            "mitre_attack_mapping_rationale": "Disabling Windows Defender via Set-MpPreference -DisableRealtimeMonitoring or sc stop WinDefend maps to Impair Defenses: Disable or Modify Tools (T1562.001). In ATT&CK Enterprise v20.1, T1562.001 is revoked; its replacement is under T1685 (Disable or Modify Tools) under Defense Impairment (TA0112). The sub-technique's tactic in v20.1 is Stealth (TA0005).",
            "mitre_attack_investigation_recommendations": [
                "Check Windows Defender status on the host",
                "Review which account disabled Defender and when",
                "Correlate with other defense impairment activity",
                "Check for Defender operational event 5001",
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
            indicators = _match_defender_indicators(command_line)
            if not indicators:
                continue
            seen_ids.add(event_id)

            description = (
                f"Windows Defender disablement: "
                f"(pid={process.pid}) [{', '.join(indicators)}]"
            )

            rule_metadata = dict(self.metadata)
            rule_metadata.update(
                {
                    "process_name": process.name,
                    "process_path": process.path,
                    "command_line": command_line,
                    "indicators": indicators,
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
    rule_id="sentinelforge.detection.disable_defender",
    name="Disable Windows Defender",
    version="1.0.0",
    objective=(
        "Detect attempts to disable Windows Defender via Set-MpPreference, "
        "sc stop, net stop, or DISM removal"
    ),
    category="stealth",
    severity=Severity.CRITICAL,
    attack_technique="T1562.001",
    attack_technique_id=None,
    attack_tactic="Stealth",
    attack_tactic_id="TA0005",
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
    threshold="Windows Defender disablement command execution",
    time_window_seconds=None,
    false_positive_conditions=[
        "Legitimate Defender troubleshooting by administrators with change tickets",
        "Test environment Defender disablement",
        "Group Policy-managed Defender exclusions (not disablement)",
    ],
    investigation_instructions=[
        "Check Windows Defender status on the host",
        "Review which account disabled Defender and when",
        "Correlate with other defense impairment activity",
        "Check for Defender operational event 5001",
    ],
    external_references=["MITRE ATT&CK T1562.001"],
    test_references=[
        "tests/test_detection_rules.py::test_set_mppreference_disable_alert",
        "tests/test_detection_rules.py::test_sc_stop_defender_alert",
        "tests/test_detection_rules.py::test_dism_remove_defender_alert",
        "tests/test_detection_rules.py::test_defender_benign_no_alert",
    ],
    execution_status="working",
    validation_status="unvalidated",
)
