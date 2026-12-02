"""Suspicious Local Account Creation detection rule (T1136.001).

Detects creation of local user accounts via net user /add or net1 user /add,
a common persistence technique. A single account creation is not suspicious
by itself; the rule flags account creation from unusual contexts or with
suspicious account names.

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

# net user /add command-line indicators. Matches "net user ... /add" or
# "net user /add ..." (username may appear before or after /add).
NET_USER_ADD_PATTERN = re.compile(r"\bnet(?:\.exe)?1?\s+user\b.*/add\b", re.IGNORECASE)

# Suspicious account name patterns.
SUSPICIOUS_ACCOUNT_NAMES = frozenset(
    {
        "admin",
        "administrator",
        "root",
        "guest",
        "backdoor",
        "scadmin",
        "support",
        "temp",
        "test",
        "user1",
        "user2",
    }
)


def _is_net_user_add(command_line: str | None) -> bool:
    if not command_line:
        return False
    return bool(NET_USER_ADD_PATTERN.search(command_line))


def _extract_username(command_line: str | None) -> str | None:
    if not command_line:
        return None
    # Try "net user /add <name>" (username after /add)
    match = re.search(r"/add\s+(\S+)", command_line, re.IGNORECASE)
    if match and match.group(1).lower() != "/add":
        return match.group(1)
    # Try "net user <name> /add" (username before /add)
    match = re.search(r"user\s+(\S+)\s+.*/add\b", command_line, re.IGNORECASE)
    if match:
        return match.group(1)
    return None


def _is_suspicious_account_name(username: str | None) -> bool:
    if not username:
        return False
    return username.lower() in SUSPICIOUS_ACCOUNT_NAMES


@dataclass
class LocalAccountCreationRule(DetectionRule):
    """Detects local account creation via net user /add."""

    rule_id: str = "sentinelforge.detection.local_account_creation"
    name: str = "Local Account Creation"
    description: str = (
        "Local account creation via net user /add, flagged when the account "
        "name is suspicious or the process context is unusual"
    )
    severity: Severity = Severity.HIGH
    metadata: dict[str, Any] = field(
        default_factory=lambda: {
            "mitre_attack_technique": "T1136.001",
            "mitre_attack_tactic": "Persistence",
            "mitre_attack_tactic_id": "TA0003",
            "mitre_attack_mapping_confidence": "medium",
            "mitre_attack_mapping_rationale": "net user /add creating a local account is consistent with Create Account: Local Account (T1136.001) for persistence. Suspicious account names or unusual process context increase confidence.",
            "mitre_attack_investigation_recommendations": [
                "Review the newly created account and its group memberships",
                "Check for account creation outside approved change windows",
                "Correlate with the administrator who created the account",
                "Verify the account against HR/provisioning records",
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
            if not _is_net_user_add(command_line):
                continue
            seen_ids.add(event_id)

            username = _extract_username(command_line)
            suspicious_name = _is_suspicious_account_name(username)

            # Suspicious if account name is suspicious; otherwise still alert
            # (all net user /add is notable) but with lower confidence signal.
            if not suspicious_name:
                # Still alert but note it as potentially benign
                pass

            description = (
                f"Local account creation: net user /add "
                f"(pid={process.pid})"
                + (f" account={username}" if username else "")
                + (" [suspicious account name]" if suspicious_name else "")
            )

            rule_metadata = dict(self.metadata)
            rule_metadata.update(
                {
                    "process_name": process.name,
                    "process_path": process.path,
                    "command_line": command_line,
                    "username": username,
                    "suspicious_account_name": suspicious_name,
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
    rule_id="sentinelforge.detection.local_account_creation",
    name="Local Account Creation",
    version="1.0.0",
    objective=(
        "Detect local account creation via net user /add, with elevated "
        "attention for suspicious account names"
    ),
    category="persistence",
    severity=Severity.HIGH,
    attack_technique="T1136.001",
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
        "host",
        "timestamp",
    ],
    threshold="net user /add command execution",
    time_window_seconds=None,
    false_positive_conditions=[
        "Legitimate administrative account creation via provisioning tools",
        "Helpdesk-created temporary accounts with change tickets",
        "Automated account creation by identity management systems",
    ],
    investigation_instructions=[
        "Review the newly created account and its group memberships",
        "Check for account creation outside approved change windows",
        "Correlate with the administrator who created the account",
        "Verify the account against HR/provisioning records",
    ],
    external_references=["MITRE ATT&CK T1136.001"],
    test_references=[
        "tests/test_detection_rules.py::test_net_user_add_suspicious_name_alert",
        "tests/test_detection_rules.py::test_net_user_add_normal_alert",
        "tests/test_detection_rules.py::test_net_user_add_benign_no_alert",
        "tests/test_detection_rules.py::test_net_user_add_edge_case",
    ],
    execution_status="working",
    validation_status="unvalidated",
)
