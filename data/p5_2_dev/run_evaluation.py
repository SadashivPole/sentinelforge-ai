"""Extended evaluation for all five new detection rules.

Evaluates scheduled_task, local_account_creation, event_log_clearing,
disable_defender, and lolbin_proxy_execution rules against the extended
development dataset in data/p5_2_dev/ground_truth.json.

These are synthetic development metrics. They do not claim production
effectiveness or represent an improvement over a different holdout dataset.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from sentinelforge.detection.local_account_creation import LocalAccountCreationRule
from sentinelforge.detection.event_log_clearing import EventLogClearingRule
from sentinelforge.detection.disable_defender import DisableDefenderRule
from sentinelforge.detection.lolbin_proxy_execution import LolbinProxyExecutionRule
from sentinelforge.detection.scheduled_task import ScheduledTaskRule
from sentinelforge.ingestion.normalizer import ProcessInfo
from sentinelforge.detection.base import NormalizedEvent

# Rules to evaluate
RULES = [
    ("sentinelforge.detection.scheduled_task", ScheduledTaskRule()),
    ("sentinelforge.detection.local_account_creation", LocalAccountCreationRule()),
    ("sentinelforge.detection.event_log_clearing", EventLogClearingRule()),
    ("sentinelforge.detection.disable_defender", DisableDefenderRule()),
    ("sentinelforge.detection.lolbin_proxy_execution", LolbinProxyExecutionRule()),
]


def _event_from_scenario(proc: dict) -> NormalizedEvent:
    raw = {
        "event_id": proc["event_id"],
        "timestamp": "2024-01-01T00:00:00Z",
        "event_type": "process.create",
        "user": "user-1",
        "host": proc["host"],
        "process": {
            "name": proc["name"],
            "command_line": proc.get("command_line", ""),
            "ppid": proc.get("ppid"),
            "pid": proc["pid"],
        },
    }
    if proc.get("process_guid"):
        raw["process"]["ProcessGuid"] = proc["process_guid"]
    if proc.get("parent_process_guid"):
        raw["process"]["ParentProcessGuid"] = proc["parent_process_guid"]

    return NormalizedEvent(
        event_id=proc["event_id"],
        timestamp=raw["timestamp"],
        source="jsonl",
        raw=raw,
        event_type="process.create",
        user="user-1",
        host=proc["host"],
        process=ProcessInfo(
            name=proc["name"],
            command_line=proc.get("command_line", ""),
            ppid=proc.get("ppid"),
            pid=proc["pid"],
            user="user-1",
            process_guid=proc.get("process_guid"),
            parent_process_guid=proc.get("parent_process_guid"),
        ),
    )


def main() -> None:
    base = Path(__file__).resolve().parent
    with open(base / "ground_truth.json", "r", encoding="utf-8") as fh:
        gt = json.load(fh)

    # Build rule_id -> technique mapping from scenarios
    rule_to_technique: dict[str, str] = {}
    for sc in gt["suspicious_scenarios"]:
        rid = sc.get("rule_id", "")
        tech = sc.get("mitre_technique", "")
        if rid and tech:
            rule_to_technique[rid] = tech

    # Build all events from all scenarios
    all_scenarios = gt["suspicious_scenarios"] + gt["benign_scenarios"]
    events: list[NormalizedEvent] = []
    scenario_by_event_id: dict[str, dict] = {}
    expected_suspicious: dict[str, dict] = {}  # event_id -> scenario

    for sc in all_scenarios:
        child = _event_from_scenario(sc["child"])
        events.append(child)
        parent = sc.get("parent")
        if parent is not None:
            parent_event = _event_from_scenario(parent)
            events.append(parent_event)

        child_event_id = sc["child"]["event_id"]
        scenario_by_event_id[child_event_id] = sc
        if sc.get("expected_alert"):
            expected_suspicious[child_event_id] = sc

    print(f"Loaded {len(events)} events from {len(all_scenarios)} scenarios")
    print(f"  Suspicious (expected_alert): {len(expected_suspicious)}")
    print(f"  Benign: {len(all_scenarios) - len(expected_suspicious)}")
    print()

    # Per-rule results
    per_rule: list[dict] = []
    overall_tp = 0
    overall_fp = 0
    overall_unassessed = 0
    overall_total_alerts = 0
    detected_event_ids: set[str] = set()
    counted_alert_event_ids: set[str] = set()

    for rule_id, rule in RULES:
        results = rule.evaluate(events)
        rule_tp = 0
        rule_fp = 0
        rule_unassessed = 0

        for r in results:
            # Extract exact child event identity from evidence
            child_event_id = None
            for ev in r.evidence:
                if ev.event_id in scenario_by_event_id:
                    child_event_id = ev.event_id
                    break

            if child_event_id is None:
                rule_unassessed += 1
                continue

            # Deduplicate: skip if already counted this alert event
            if child_event_id in counted_alert_event_ids:
                continue
            counted_alert_event_ids.add(child_event_id)

            scenario = scenario_by_event_id.get(child_event_id)
            if scenario is None:
                rule_unassessed += 1
                continue

            if scenario.get("expected_alert"):
                rule_tp += 1
                detected_event_ids.add(child_event_id)
            else:
                rule_fp += 1

        overall_tp += rule_tp
        overall_fp += rule_fp
        overall_unassessed += rule_unassessed
        overall_total_alerts += len(results)

        assessed = rule_tp + rule_fp
        precision = rule_tp / assessed if assessed else 0.0

        # Rule-level recall: expected suspicious events detected by this rule
        rule_expected_suspicious = [
            eid
            for eid, sc in expected_suspicious.items()
            if sc.get("rule_id") == rule_id
        ]
        rule_detected = len(set(rule_expected_suspicious) & detected_event_ids)
        rule_recall = rule_detected / len(rule_expected_suspicious) if rule_expected_suspicious else 0.0

        per_rule.append(
            {
                "rule_id": rule_id,
                "rule_name": rule.name,
                "technique": rule_to_technique.get(rule_id, "N/A"),
                "total_alerts": len(results),
                "true_positives": rule_tp,
                "false_positives": rule_fp,
                "unassessed": rule_unassessed,
                "assessed": assessed,
                "precision": round(precision, 4),
                "expected_suspicious_events": len(rule_expected_suspicious),
                "detected_suspicious_events": rule_detected,
                "recall": round(rule_recall, 4),
            }
        )

    # Overall metrics
    overall_assessed = overall_tp + overall_fp
    overall_precision = overall_tp / overall_assessed if overall_assessed else 0.0
    overall_recall = (
        len(detected_event_ids) / len(expected_suspicious) if expected_suspicious else 0.0
    )
    overall_f1 = (
        2 * overall_precision * overall_recall / (overall_precision + overall_recall)
        if (overall_precision + overall_recall) > 0
        else 0.0
    )

    report = {
        "dataset_id": gt["dataset_id"],
        "attack_version": gt.get("attack_version", "v20.1"),
        "total_events": len(events),
        "total_scenarios": len(all_scenarios),
        "expected_suspicious_events": len(expected_suspicious),
        "benign_events": len(all_scenarios) - len(expected_suspicious),
        "total_alerts": overall_total_alerts,
        "true_positives": overall_tp,
        "false_positives": overall_fp,
        "unassessed_alerts": overall_unassessed,
        "assessed_alerts": overall_assessed,
        "detected_suspicious_events": len(detected_event_ids),
        "missed_suspicious_events": len(expected_suspicious)
        - len(detected_event_ids),
        "overall_precision": round(overall_precision, 4),
        "overall_recall": round(overall_recall, 4),
        "overall_f1": round(overall_f1, 4),
        "per_rule": per_rule,
        "evidence_quality": "full_raw_events_preserved",
        "metric_note": "Synthetic development metrics — not production effectiveness",
        "metric_definitions": {
            "precision": "true positive alerts / assessed alerts",
            "recall": "detected expected suspicious events / total expected suspicious events",
            "f1": "harmonic mean of precision and recall",
            "unassessed_alerts": "alerts that could not be matched to any ground truth scenario",
            "duplicate_handling": "duplicate alerts for the same event_id are counted once",
        },
    }

    out_path = base / "evaluation_report.json"
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)

    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
