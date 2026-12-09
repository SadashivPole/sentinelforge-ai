#!/usr/bin/env python3
"""Score the Prompt 3 held-out dataset (data/p7_heldout/).

Loads events + ground truth, builds the detection registry, evaluates every
registered rule, and reports per-rule precision/recall/F1 plus correlation
precision/recall/F1. Works whether or not the new automated_discovery_burst
rule exists yet (it simply reports zero detections for a missing rule).

Usage:
    python scripts/score_p7.py
"""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path

from sentinelforge.detection.base import RuleRegistry
from sentinelforge.ingestion.normalizer import normalize

BASE_DIR = Path(__file__).resolve().parents[1]
HELD_OUT = BASE_DIR / "data" / "p7_heldout"


def load_events() -> list:
    events: list = []
    with (HELD_OUT / "events.jsonl").open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                events.append(normalize(json.loads(line), source="json"))
    return events


def load_ground_truth() -> dict:
    with (HELD_OUT / "ground_truth.json").open("r", encoding="utf-8") as fh:
        return json.load(fh)


# Map rule_id -> expected detection category in ground truth.
RULE_CATEGORY: dict[str, str] = {
    "sentinelforge.detection.automated_discovery_burst": "automated_discovery_burst",
    "sentinelforge.detection.failed_login_burst": "failed_login_burst",
    "sentinelforge.detection.disable_defender": "disable_defender",
    "sentinelforge.detection.event_log_clearing": "event_log_clearing",
    "sentinelforge.detection.lolbin_proxy_execution": "lolbin_proxy_execution",
    "sentinelforge.detection.scheduled_task": "scheduled_task",
    "sentinelforge.detection.local_account_creation": "local_account_creation",
    "sentinelforge.detection.password_spray": "password_spray",
    "sentinelforge.detection.suspicious_powershell": "suspicious_powershell",
    "sentinelforge.detection.suspicious_processtree": "suspicious_processtree",
    "sentinelforge.detection.windows_command_shell": "windows_command_shell",
    "sentinelforge.detection.c2_beacon": "c2_beacon",
}


def main() -> int:
    events = load_events()
    gt_doc = load_ground_truth()

    # event_id -> ground truth entry
    gt_by_id: dict[str, dict] = {}
    for entry in gt_doc.get("entries", []):
        eid = entry.get("event_id")
        if eid:
            gt_by_id[eid] = entry

    classification: dict[str, str] = {
        eid: e.get("classification", "unlabeled") for eid, e in gt_by_id.items()
    }
    categories: dict[str, list[str]] = {
        eid: e.get("expected_detection_categories", []) or []
        for eid, e in gt_by_id.items()
    }

    registry = RuleRegistry()
    # Import rules so they are registered.
    import sentinelforge.detection.base  # noqa: F401  (ensures submodule loaded)
    from sentinelforge.cli.main import _build_registry  # noqa: PLC0415

    registry = _build_registry()

    print("Prompt 3 held-out scoring (data/p7_heldout/)")
    print("=" * 70)
    print(f"{'Rule':<52} {'TP':>4} {'FP':>4} {'FN':>4} {'Precision':>9} {'Recall':>7} {'F1':>7}")
    print("-" * 70)

    total_tp = 0
    total_fp = 0
    total_fn = 0

    # Suspicious events per category (for FN counting).
    suspicious_by_category: dict[str, set[str]] = defaultdict(set)
    for eid, cat_list in categories.items():
        if classification.get(eid) == "suspicious":
            for cat in cat_list:
                suspicious_by_category[cat].add(eid)

    # Per-rule scoring.
    rule_results: dict[str, dict] = {}
    for rule in registry.all():
        rule_id = rule.rule_id
        category = RULE_CATEGORY.get(rule_id)
        results = rule.evaluate(events)

        alert_event_ids: set[str] = set()
        for r in results:
            for ev in r.evidence:
                alert_event_ids.add(ev.event_id)

        # TP: suspicious events of this rule's category covered by an alert.
        tp_ids: set[str] = set()
        if category is not None:
            tp_ids = suspicious_by_category.get(category, set()) & alert_event_ids
        tp = len(tp_ids)

        # FP: alert evidence events that are benign (or not this rule's category
        # suspicious). Count distinct benign event IDs flagged by this rule.
        fp_ids: set[str] = set()
        for eid in alert_event_ids:
            if classification.get(eid) == "benign":
                fp_ids.add(eid)
        fp = len(fp_ids)

        # FN: suspicious events of this category not covered by any alert.
        if category is not None:
            fn_ids = suspicious_by_category.get(category, set()) - alert_event_ids
        else:
            fn_ids = set()
        fn = len(fn_ids)

        precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = (
            2 * precision * recall / (precision + recall)
            if (precision + recall) > 0
            else 0.0
        )

        rule_results[rule_id] = {
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "precision": precision,
            "recall": recall,
            "f1": f1,
            "category": category,
            "alert_count": len(results),
        }

        total_tp += tp
        total_fp += fp
        total_fn += fn

        print(
            f"{rule_id:<52} {tp:>4} {fp:>4} {fn:>4} "
            f"{precision:>9.4f} {recall:>7.4f} {f1:>7.4f}"
        )

    overall_p = total_tp / (total_tp + total_fp) if (total_tp + total_fp) > 0 else 0.0
    overall_r = total_tp / (total_tp + total_fn) if (total_tp + total_fn) > 0 else 0.0
    overall_f1 = (
        2 * overall_p * overall_r / (overall_p + overall_r)
        if (overall_p + overall_r) > 0
        else 0.0
    )
    print("-" * 70)
    print(
        f"{'OVERALL':<52} {total_tp:>4} {total_fp:>4} {total_fn:>4} "
        f"{overall_p:>9.4f} {overall_r:>7.4f} {overall_f1:>7.4f}"
    )

    # ------------------------------------------------------------------
    # Correlation scoring
    # ------------------------------------------------------------------
    print()
    print("Correlation scoring")
    print("-" * 70)

    try:
        from sentinelforge.correlation.engine import (  # noqa: PLC0415
            CorrelationEngine,
        )

        engine_available = True
    except ImportError:
        engine_available = False

    if engine_available:
        engine = CorrelationEngine()
        # Collect all alerts across rules for correlation.
        all_alerts: list = []
        for rule in registry.all():
            all_alerts.extend(rule.evaluate(events))

        incidents = engine.correlate(all_alerts)
    else:
        engine = None
        incidents = []

    # Expected correlation scenarios from ground truth.
    # S3 (multi-tactic host) SHOULD correlate -> 1 expected incident.
    # S6 (two-tactic), S7 (split hosts), S8 (one-tactic storm) -> 0 incidents.
    expected_incident_scenarios = {
        "p7-s3-multi-tactic-host": True,  # should correlate
    }
    must_not_correlate = {
        "p7-s6-two-tactic",
        "p7-s7-multi-tactic-split-hosts",
        "p7-s8-alert-storm-one-tactic",
    }

    scenario_incidents: dict[str, int] = defaultdict(int)
    if engine is not None:
        for entry in gt_doc.get("entries", []):
            sid = entry.get("scenario_id")
            if not sid:
                continue
            scenario_event_ids = {
                e["event_id"] for e in gt_doc["entries"]
                if e.get("scenario_id") == sid
            }
            scenario_events = [e for e in events if e.event_id in scenario_event_ids]
            scenario_alerts: list = []
            for rule in registry.all():
                scenario_alerts.extend(rule.evaluate(scenario_events))
            incs = engine.correlate(scenario_alerts)
            scenario_incidents[sid] = len(incs)

    corr_tp = 0
    corr_fp = 0
    corr_fn = 0
    for sid, should_correlate in expected_incident_scenarios.items():
        n = scenario_incidents.get(sid, 0)
        if should_correlate:
            if n >= 1:
                corr_tp += 1
            else:
                corr_fn += 1
        else:
            if n >= 1:
                corr_fp += 1

    for sid in must_not_correlate:
        n = scenario_incidents.get(sid, 0)
        if n >= 1:
            corr_fp += 1

    corr_p = corr_tp / (corr_tp + corr_fp) if (corr_tp + corr_fp) > 0 else 0.0
    corr_r = corr_tp / (corr_tp + corr_fn) if (corr_tp + corr_fn) > 0 else 0.0
    corr_f1 = (
        2 * corr_p * corr_r / (corr_p + corr_r)
        if (corr_p + corr_r) > 0
        else 0.0
    )

    print(f"{'Scenario (expect correlate)':<40} {'Incidents':>10} {'Match':>7}")
    print("-" * 70)
    for sid in sorted(set(list(expected_incident_scenarios) + list(must_not_correlate))):
        n = scenario_incidents.get(sid, 0)
        should = expected_incident_scenarios.get(sid, False)
        match = "yes" if (n >= 1) == should else "NO"
        print(f"{sid:<40} {n:>10} {match:>7}")

    print()
    print(
        f"Correlation: TP={corr_tp} FP={corr_fp} FN={corr_fn} "
        f"Precision={corr_p:.4f} Recall={corr_r:.4f} F1={corr_f1:.4f}"
    )
    print(f"Total incidents produced (all alerts): {len(incidents)}")
    if engine is None:
        print("  (correlation engine not yet implemented; zero incidents expected)")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
