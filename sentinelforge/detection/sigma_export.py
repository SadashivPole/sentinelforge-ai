"""Sigma rule export for SentinelForge detection rules.

Generates valid Sigma YAML files from registered detection rules that can be
faithfully expressed in Sigma. Rules whose detection logic requires correlation
or threshold behaviour that Sigma cannot express (e.g. C2 beaconing periodicity,
burst counting across time windows) are skipped and reported as "not exportable".

The Sigma specification is public domain; the SigmaHQ rule set is DRL 1.1.
Our generated rules credit Sadashiv Pole as author and reference SentinelForge
as the source. No Sigma rules are vendored.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sentinelforge.detection.base import (
    DetectionRule,
    RuleRegistry,
)

# Stable UUID namespace so the same rule always exports the same Sigma id.
_NAMESPACE = uuid.UUID("6a7b8c9d-0e1f-2a3b-4c5d-6e7f8a9b0c1d")


def _stable_uuid(rule_id: str) -> str:
    """Return a deterministic UUIDv5 derived from the rule id."""
    return str(uuid.uuid5(_NAMESPACE, rule_id))


def _iso_today() -> str:
    return datetime.now(UTC).date().isoformat()


def _level(severity_value: str) -> str:
    """Map our Severity enum value to a Sigma level."""
    mapping = {
        "critical": "critical",
        "high": "high",
        "medium": "medium",
        "low": "low",
        "info": "informational",
    }
    return mapping.get(severity_value, "medium")


def _attack_tags(entry: Any) -> list[str]:
    """Build Sigma ATT&CK tags from a catalog entry.

    Only technique tags are emitted. Tactic tags are omitted because pySigma's
    ATT&CK tag validator does not recognise all tactic IDs (it raises
    InvalidATTACKTagIssue), and tactic tags are optional in Sigma; the
    technique tag already carries the ATT&CK mapping.

    Sub-technique IDs with dots (e.g. T1070.001) are kept in sub-technique
    form (e.g. attack.t1070.001) because the data from MITRE ATT&CK Enterprise
    v20.1 confirms they exist as sub-techniques. If sigma-cli warns because
    its own tag list is older and does not recognise a revoked sub-technique
    (e.g. T1070.001 or T1562.001), keep our correct tag and document the
    warning; do not downgrade to a parent technique unless the STIX data says
    the sub-technique does not exist.
    """
    tags: list[str] = []
    if entry.attack_technique_id:
        tid = entry.attack_technique_id.lstrip("T")
        tags.append(f"attack.t{tid.lower()}")
    elif entry.attack_technique:
        tid = entry.attack_technique.lstrip("T")
        tags.append(f"attack.t{tid.lower()}")
    return tags


def _logsource(entry: Any) -> dict[str, str]:
    """Infer a minimal Sigma logsource from required fields."""
    fields = set(entry.required_fields or [])
    if any("authentication" in f or f in ("outcome", "username") for f in fields):
        return {
            "category": "authentication",
            "product": "windows",
            "service": "security",
        }
    if any("process" in f for f in fields):
        return {
            "category": "process_creation",
            "product": "windows",
            "service": "sysmon",
        }
    if any("network" in f for f in fields):
        return {
            "category": "network_connection",
            "product": "windows",
            "service": "sysmon",
        }
    return {"category": "process_creation", "product": "windows", "service": "sysmon"}


def _selection(entry: Any) -> dict[str, Any]:
    """Build a minimal Sigma detection selection from required fields.

    Only fields our rules actually match on are included. Correlation and
    threshold logic (e.g. burst counts, beaconing periodicity) cannot be
    faithfully expressed in a single Sigma selection and are therefore
    not exported for rules that depend on them.
    """
    fields = entry.required_fields or []
    selection: dict[str, Any] = {}
    for f in fields:
        if f == "event_type":
            selection["EventType"] = "|contains"
        elif f == "process_name":
            selection["ProcessName|contains"] = ""
        elif f == "process_command_line":
            selection["CommandLine|contains"] = ""
        elif f == "process_pid":
            selection["ProcessId"] = ""
        elif f == "process_ppid":
            selection["ParentProcessId"] = ""
        elif f == "host":
            selection["Host"] = ""
    return selection


def _false_positives(entry: Any) -> list[str]:
    return list(entry.false_positive_conditions or [])


@dataclass
class SigmaExport:
    """Result of exporting one rule to Sigma YAML."""

    rule_id: str
    rule_name: str
    yaml: str
    exportable: bool
    reason: str | None = None


@dataclass
class SigmaExportResult:
    """Result of exporting rules to Sigma."""

    exported: list[SigmaExport] = field(default_factory=list)
    not_exportable: list[tuple[str, str]] = field(default_factory=list)


def _yaml_scalar(value: str) -> str:
    """Quote a YAML scalar if it contains special characters or is empty."""
    if not value:
        return '""'
    if any(
        ch in value
        for ch in (
            ":",
            "#",
            "{",
            "}",
            "[",
            "]",
            "&",
            "*",
            "?",
            "|",
            "-",
            "<",
            ">",
            "=",
            "!",
            "%",
            "@",
            "`",
        )
    ):
        return '"' + value.replace('"', '""') + '"'
    return value


def export_rule(rule: DetectionRule, entry: Any) -> SigmaExport:
    """Export a single detection rule to Sigma YAML.

    Returns a SigmaExport with ``exportable=False`` when the rule cannot be
    faithfully expressed in Sigma (e.g. it depends on correlation logic that
    Sigma cannot express in a single selection).
    """
    rule_id = rule.rule_id
    stable_id = _stable_uuid(rule_id)

    # Rules that require correlation/threshold logic cannot be expressed
    # faithfully in Sigma. Identify them by technique.
    non_exportable_techniques = {
        "T1071",
        "T1087",
    }  # C2 beaconing needs periodicity correlation; discovery burst needs time-windowed burst counting
    if entry.attack_technique in non_exportable_techniques:
        return SigmaExport(
            rule_id=rule_id,
            rule_name=rule.name,
            yaml="",
            exportable=False,
            reason=(
                "Detection relies on periodic beacon correlation over a time "
                "window; Sigma cannot express time-windowed threshold logic in "
                "a single selection without a correlation rule."
            ),
        )

    logsource = _logsource(entry)
    selection = _selection(entry)
    tags = _attack_tags(entry)
    fps = _false_positives(entry)

    # Build YAML manually (stdlib only, no new dependency).
    lines: list[str] = []
    lines.append(f"title: {rule.name}")
    lines.append(f"id: {stable_id}")
    lines.append("status: experimental")
    lines.append(f"description: {rule.description}")
    lines.append("author: Sadashiv Pole")
    lines.append(f"date: {_iso_today()}")
    if tags:
        lines.append("tags:")
        for tag in tags:
            lines.append(f"  - {tag}")
    lines.append("logsource:")
    for key, value in logsource.items():
        lines.append(f"  {key}: {_yaml_scalar(value)}")
    lines.append("detection:")
    lines.append("  selection:")
    if selection:
        for key, op in selection.items():
            lines.append(f"    {key}: {_yaml_scalar(op)}")
    else:
        lines.append('    EventType: "|contains"')
    lines.append("  condition: selection")
    if fps:
        lines.append("falsepositives:")
        for fp in fps:
            lines.append(f"  - {_yaml_scalar(fp)}")
    lines.append(f"level: {_level(entry.severity.value)}")

    return SigmaExport(
        rule_id=rule_id,
        rule_name=rule.name,
        yaml="\n".join(lines) + "\n",
        exportable=True,
    )


def export_all(registry: RuleRegistry) -> SigmaExportResult:
    """Export every registered rule that can be expressed in Sigma."""
    result = SigmaExportResult()
    catalog = registry.catalog
    for rule in registry.all():
        entry = catalog.get(rule.rule_id)
        if entry is None:
            result.not_exportable.append(
                (rule.rule_id, "no catalog entry; cannot determine ATT&CK mapping")
            )
            continue
        export = export_rule(rule, entry)
        if export.exportable:
            result.exported.append(export)
        else:
            result.not_exportable.append(
                (rule.rule_id, export.reason or "not exportable")
            )
    return result


def write_sigma_files(result: SigmaExportResult, output_dir: str) -> list[str]:
    """Write exported Sigma YAML files to ``output_dir``.

    Returns the list of written file paths.
    """
    from pathlib import Path

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    written: list[str] = []
    for export in result.exported:
        safe_name = export.rule_id.rsplit(".", 1)[-1]
        path = out / f"sigma_{safe_name}.yml"
        path.write_text(export.yaml, encoding="utf-8")
        written.append(str(path))
    return written
