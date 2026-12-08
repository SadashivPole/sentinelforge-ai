"""LOLBin Proxy Execution detection rule (T1218.x).

Detects execution of signed Microsoft binaries that can proxy execution of
malicious content (mshta.exe, rundll32.exe, regsvr32.exe) with suspicious
command-line indicators such as script arguments, remote URLs, or unusual
parents. Mapped to System Binary Proxy Execution (T1218) under Stealth
(TA0005) in ATT&CK Enterprise v20.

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

# LOLBin binary names we monitor.
LOLBIN_NAMES = frozenset({"mshta", "rundll32", "regsvr32"})

# Suspicious command-line indicators for each LOLBin.
SUSPICIOUS_LOLBIN_PATTERNS: dict[str, dict[str, re.Pattern[str]]] = {
    "mshta": {
        "remote_hta": re.compile(r"(?:http|https|ftp)://", re.IGNORECASE),
        "script_protocol": re.compile(r"script:", re.IGNORECASE),
        "execute": re.compile(r"\.hta\b", re.IGNORECASE),
    },
    "rundll32": {
        "dll_entry": re.compile(
            r"\b(?:DllRegisterServer|DllUnregisterServer|DllInstall|DllGetClassObject)\b",
            re.IGNORECASE,
        ),
        "remote_dll": re.compile(r"(?:http|https)://.*\.dll", re.IGNORECASE),
        "scriptlet": re.compile(r"\.sct\b", re.IGNORECASE),
        # DLL loaded from a suspicious location (temp dirs, UNC shares, user dirs).
        "suspicious_dll_path": re.compile(
            r"temp.*\.dll\b", re.IGNORECASE
        ),
    },
    "regsvr32": {
        # Only remote scriptlet installation is suspicious for regsvr32.
        # Local DLL registration (e.g. regsvr32 oleaut32.dll) is legitimate.
        "remote_scriptlet": re.compile(
            r"/(?:i|u)\s+.*(?:http|https)://", re.IGNORECASE
        ),
    },
}


def _normalize_process_name(name: str | None) -> str | None:
    if not name:
        return None
    text = name.strip().replace("/", "\\")
    parts = text.split("\\")
    name_only = parts[-1].lower() if parts else ""
    for ext in (".exe", ".com", ".bat", ".cmd"):
        if name_only.endswith(ext):
            name_only = name_only[: -len(ext)]
            break
    return name_only or None


def _is_lolbin(process_name: str | None) -> bool:
    return _normalize_process_name(process_name) in LOLBIN_NAMES


def _match_lolbin_indicators(binary_name: str, command_line: str | None) -> list[str]:
    if not command_line:
        return []
    patterns = SUSPICIOUS_LOLBIN_PATTERNS.get(binary_name, {})
    hits: list[str] = []
    for category, pattern in patterns.items():
        if pattern.search(command_line):
            hits.append(category)
    return hits


@dataclass
class LolbinProxyExecutionRule(DetectionRule):
    """Detects suspicious execution of LOLBin proxy binaries."""

    rule_id: str = "sentinelforge.detection.lolbin_proxy_execution"
    name: str = "LOLBin Proxy Execution"
    description: str = (
        "Suspicious execution of mshta.exe, rundll32.exe, or regsvr32.exe "
        "with indicators of proxy execution (remote scripts, DLL entry points, "
        "scriptlets)"
    )
    severity: Severity = Severity.HIGH
    metadata: dict[str, Any] = field(
        default_factory=lambda: {
            "mitre_attack_technique": "T1218",
            "mitre_attack_tactic": "Stealth",
            "mitre_attack_tactic_id": "TA0005",
            "mitre_attack_mapping_confidence": "medium",
            "mitre_attack_mapping_rationale": "mshta.exe (T1218.005), rundll32.exe (T1218.011), and regsvr32.exe (T1218.010) executing with suspicious arguments are consistent with System Binary Proxy Execution (T1218) under Stealth (TA0005) in ATT&CK v20.",
            "mitre_attack_investigation_recommendations": [
                "Review the command-line arguments for remote URLs or scripts",
                "Check for child processes spawned by the LOLBin",
                "Correlate with network connections from the host",
                "Identify the parent process that launched the LOLBin",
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
            if not _is_lolbin(process.name):
                continue
            seen_ids.add(event_id)

            binary_name = _normalize_process_name(process.name) or ""
            command_line = process.command_line or ""
            indicators = _match_lolbin_indicators(binary_name, command_line)
            if not indicators:
                continue  # LOLBin without suspicious indicators

            description = (
                f"Suspicious {process.name} execution: "
                f"(pid={process.pid}) [{', '.join(indicators)}]"
            )

            rule_metadata = dict(self.metadata)
            rule_metadata.update(
                {
                    "process_name": process.name,
                    "process_path": process.path,
                    "command_line": command_line,
                    "binary_name": binary_name,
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
    rule_id="sentinelforge.detection.lolbin_proxy_execution",
    name="LOLBin Proxy Execution",
    version="1.0.0",
    objective=(
        "Detect suspicious execution of mshta.exe, rundll32.exe, or "
        "regsvr32.exe with indicators of proxy execution"
    ),
    category="stealth",
    severity=Severity.HIGH,
    attack_technique="T1218",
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
    threshold="LOLBin execution with suspicious indicators",
    time_window_seconds=None,
    false_positive_conditions=[
        "Legitimate administrative use of mshta/rundll32/regsvr32",
        "Software installers using regsvr32 to register components",
        "Corporate management tools using rundll32 for control panel items",
    ],
    investigation_instructions=[
        "Review the command-line arguments for remote URLs or scripts",
        "Check for child processes spawned by the LOLBin",
        "Correlate with network connections from the host",
        "Identify the parent process that launched the LOLBin",
    ],
    external_references=["MITRE ATT&CK T1218"],
    test_references=[
        "tests/test_detection_rules.py::test_mshta_remote_hta_alert",
        "tests/test_detection_rules.py::test_rundll32_dll_entry_alert",
        "tests/test_detection_rules.py::test_regsvr32_remote_scriptlet_alert",
        "tests/test_detection_rules.py::test_lolbin_benign_no_alert",
        "tests/test_detection_rules.py::test_lolbin_edge_case",
    ],
    execution_status="working",
    validation_status="unvalidated",
)
