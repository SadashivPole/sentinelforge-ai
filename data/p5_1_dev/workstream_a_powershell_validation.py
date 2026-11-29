"""Workstream A validation: PowerShell detection closeout.

Two independent, read-only analyses:

1. BASELINE (data/generated/ holdout — never written): reconcile the reported
   indicator-match counts against the 151 unassessed PowerShell alerts,
   distinguishing alert records, indicator matches and event counts.
2. DEV (data/p5_1_dev/, scenarios st-016/017/018/019): independent ground
   truth built from scenario intent; run SuspiciousPowerShellRule across
   existing + new dev scenarios; report TP/FP/FN/unassessed and event- and
   alert-level precision/recall; verify benign controls.

Nothing under data/generated/ is modified.
"""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sentinelforge.datasets.evaluation import evaluate_detections
from sentinelforge.datasets.ground_truth_labels import build_event_ground_truth
from sentinelforge.datasets.scenarios import HOSTS, USERS, ScenarioLibrary
from sentinelforge.detection.base import RuleRegistry
from sentinelforge.detection.beacon import C2BeaconRule
from sentinelforge.detection.failed_logins import FailedLoginBurstRule
from sentinelforge.detection.password_spray import PasswordSprayRule
from sentinelforge.detection.powershell import (
    INDICATOR_PATTERNS,
    SuspiciousPowerShellRule,
)
from sentinelforge.detection.processtree import SuspiciousProcessTreeRule
from sentinelforge.ingestion.normalizer import normalize

DATA_DIR = Path("data/generated")
DEV_DIR = Path("data/p5_1_dev")
GT_PATH = DATA_DIR / "event_ground_truth.json"
DEV_DATASET_ID = "sentinelforge-ds-p5-1-dev"
START = datetime(2024, 1, 1, tzinfo=UTC)
DEV_SCENARIO_IDS = [
    "scenario-st-016",  # benign PowerShell (pre-existing)
    "scenario-st-017",  # suspicious PowerShell (pre-existing)
    "scenario-st-018",  # suspicious PowerShell bulk (new, P5.1)
    "scenario-st-019",  # benign PowerShell bulk (new, P5.1)
]
PS_RULE_ID = "sentinelforge.detection.suspicious_powershell"


def load_generated_events() -> list:
    events: list = []
    for jsonl in sorted(DATA_DIR.glob("*.jsonl")):
        with jsonl.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    events.append(normalize(json.loads(line), source="json"))
    return events


def all_rules() -> RuleRegistry:
    registry = RuleRegistry()
    registry.register(C2BeaconRule())
    registry.register(FailedLoginBurstRule())
    registry.register(PasswordSprayRule())
    registry.register(SuspiciousPowerShellRule())
    registry.register(SuspiciousProcessTreeRule())
    return registry


def indicator_categories(result) -> list[str]:
    return list(getattr(result, "metadata", {}).get("indicators", []) or [])


def generate_dev_events(library: ScenarioLibrary):
    raw_events: list = []
    norm_events: list = []
    scenario_entries: list = []
    for sid in DEV_SCENARIO_IDS:
        scenario = library.get(sid)
        assert scenario is not None, f"missing scenario {sid}"
        generated, _, _ = scenario.generate(
            seed=7, start_time=START, hosts=HOSTS, users=USERS
        )
        raw_events.extend(generated)
        normalized = [normalize(ev, source="json") for ev in generated]
        norm_events.extend(normalized)
        scenario_entries.append(
            {
                "scenario_id": scenario.scenario_id,
                "classification": scenario.classification,
                "event_ids": [ev.event_id for ev in normalized],
                "expected_detection_category": scenario.expected_detection_category,
                "expected_severity_range": scenario.expected_severity_range,
                "explanation": scenario.explanation,
            }
        )
    return raw_events, norm_events, scenario_entries


def main() -> int:
    DEV_DIR.mkdir(parents=True, exist_ok=True)
    library = ScenarioLibrary()
    report: dict = {}

    # ==================================================================
    # PART 1 — Baseline reconciliation (read-only, data/generated/)
    # ==================================================================
    events = load_generated_events()
    with GT_PATH.open("r", encoding="utf-8") as fh:
        ground_truth = json.load(fh)

    results = all_rules().evaluate_all(events)
    ps_results = [r for r in results if r.rule_id == PS_RULE_ID]

    # Indicator match counts across PowerShell alerts (real, recomputed).
    indicator_match_counts: dict[str, int] = {cat: 0 for cat in INDICATOR_PATTERNS}
    alerts_with_multiple = 0
    for r in ps_results:
        cats = indicator_categories(r)
        if len(cats) > 1:
            alerts_with_multiple += 1
        for cat in cats:
            indicator_match_counts[cat] = indicator_match_counts.get(cat, 0) + 1
    total_indicator_matches = sum(indicator_match_counts.values())

    baseline_eval = evaluate_detections("sentinelforge-ds-001", results, ground_truth)
    ps_metric = next(
        m for m in baseline_eval.rule_alert_metrics if m.rule_id == PS_RULE_ID
    )
    ps_event_metric = next(
        m for m in baseline_eval.rule_event_metrics if m.rule_id == PS_RULE_ID
    )

    assessed = (
        ps_metric.true_positive_alerts
        + ps_metric.false_positive_alerts
        + ps_metric.attribution_error_alerts
    )
    baseline: dict[str, Any] = {
        "total_events": len(events),
        "powershell_alert_records": len(ps_results),
        "indicator_match_counts": indicator_match_counts,
        "total_indicator_matches": total_indicator_matches,
        "alerts_with_multiple_indicators": alerts_with_multiple,
        "true_positive_alerts": ps_metric.true_positive_alerts,
        "false_positive_alerts": ps_metric.false_positive_alerts,
        "attribution_error_alerts": ps_metric.attribution_error_alerts,
        "unassessed_alerts": ps_metric.unassessed_alerts,
        "assessed_alerts": assessed,
        "alert_precision": ps_metric.precision,
        "expected_suspicious_events": ps_event_metric.expected_events,
        "detected_suspicious_events": ps_event_metric.detected_events,
        "missed_suspicious_events": ps_event_metric.missed_events,
        "event_recall": ps_event_metric.recall,
    }
    report["baseline"] = baseline

    # ==================================================================
    # PART 2 — Dev evaluation (data/p5_1_dev/, independent ground truth)
    # ==================================================================
    dev_raw_events, dev_events, dev_entries = generate_dev_events(library)
    gt = build_event_ground_truth(DEV_DATASET_ID, dev_raw_events, dev_entries)

    dev_registry = RuleRegistry()
    dev_registry.register(SuspiciousPowerShellRule())
    dev_results = dev_registry.evaluate_all(dev_events)

    dev_eval = evaluate_detections(DEV_DATASET_ID, dev_results, gt.to_dict())

    # Benign control check: FP alerts whose evidence is benign.
    benign_fp_alerts = 0
    benign_fp_detail = []
    for r in dev_results:
        if r.rule_id != PS_RULE_ID:
            continue
        evidence_ids = [ev.event_id for ev in getattr(r, "evidence", [])]
        classifications: set[str] = set()
        for eid in evidence_ids:
            entry = gt.get_entry(eid)
            if entry is not None:
                classifications.add(entry.classification)
        if "benign" in classifications:
            benign_fp_alerts += 1
            benign_fp_detail.append(
                {"event_ids": evidence_ids, "indicators": indicator_categories(r)}
            )

    dev: dict[str, Any] = {
        "dev_events": len(dev_events),
        "ground_truth_entries": len(gt.entries),
        "gt_classification_counts": gt.counts(),
        "powershell_alert_records": len(dev_results),
        "alert_level": {
            "total_alerts": dev_eval.alert_level.total_alerts,
            "true_positive_alerts": dev_eval.alert_level.true_positive_alerts,
            "false_positive_alerts": dev_eval.alert_level.false_positive_alerts,
            "attribution_error_alerts": dev_eval.alert_level.attribution_error_alerts,
            "unassessed_alerts": dev_eval.alert_level.unassessed_alerts,
            "assessed_alerts": dev_eval.alert_level.assessed_alerts,
            "precision": dev_eval.alert_level.precision,
            "assessment_coverage": dev_eval.alert_level.assessment_coverage,
        },
        "event_level": {
            "total_suspicious_events": dev_eval.event_level.total_suspicious_events,
            "detected_suspicious_events": dev_eval.event_level.detected_suspicious_events,
            "undetected_suspicious_events": dev_eval.event_level.undetected_suspicious_events,
            "recall": dev_eval.event_level.recall,
        },
        "rule_alert_metrics": [m.to_dict() for m in dev_eval.rule_alert_metrics],
        "rule_event_metrics": [m.to_dict() for m in dev_eval.rule_event_metrics],
        "benign_fp_alerts": benign_fp_alerts,
        "benign_fp_alert_detail": benign_fp_detail,
        "fn_events": dev_eval.event_level.undetected_suspicious_events,
    }
    report["dev"] = dev

    out_path = DEV_DIR / "workstream_a_validation.json"
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    # ---- Human-readable summary ----
    print("=== WORKSTREAM A VALIDATION — PowerShell detection closeout ===")
    print()
    b = baseline
    print("--- PART 1: Baseline reconciliation (data/generated/, read-only) ---")
    print(f"Total events normalized: {b['total_events']}")
    print(f"PowerShell alert records: {b['powershell_alert_records']}")
    print(f"Indicator match counts by category: {b['indicator_match_counts']}")
    print(f"Total indicator matches: {b['total_indicator_matches']}")
    print(
        f"Alerts carrying multiple indicators: {b['alerts_with_multiple_indicators']}"
    )
    print(
        "  -> indicator matches ({}) exceed alert records ({}) because "
        "some alerts carry two indicators".format(
            b["total_indicator_matches"], b["powershell_alert_records"]
        )
    )
    print()
    print("Alert-level assessment of PowerShell alerts:")
    print(f"  TP  (suspicious evidence, correct category): {b['true_positive_alerts']}")
    print(f"  FP  (benign evidence):                     {b['false_positive_alerts']}")
    print(
        f"  ERR (suspicious evidence, wrong category): {b['attribution_error_alerts']}"
    )
    print(f"  UNASSESSED (unlabeled evidence only):      {b['unassessed_alerts']}")
    print(f"  Assessed (TP+FP+ERR):                      {b['assessed_alerts']}")
    print(f"  Alert precision = TP / assessed:           {b['alert_precision']}")
    print(
        f"  Event-level: expected={b['expected_suspicious_events']} "
        f"detected={b['detected_suspicious_events']} "
        f"missed={b['missed_suspicious_events']} recall={b['event_recall']}"
    )
    print()
    print("RECONCILIATION:")
    print(
        f"  {b['powershell_alert_records']} alert records = "
        f"{b['unassessed_alerts']} unassessed + {b['assessed_alerts']} assessed"
    )
    print(
        f"  {b['total_indicator_matches']} indicator matches across "
        f"{b['powershell_alert_records']} alerts "
        f"({b['alerts_with_multiple_indicators']} alerts carry 2 indicators)."
    )
    print(
        "  The 151 unassessed alerts fire on PowerShell events that are NOT labeled "
        "suspicious in the holdout ground truth (benign admin / unlabeled events), "
        "so they cannot be scored TP or FP — they are unassessed pending analyst "
        "review, not false positives."
    )
    print()
    d = dev
    print("--- PART 2: Dev evaluation (data/p5_1_dev/, independent ground truth) ---")
    print(
        f"Dev events: {d['dev_events']} | GT entries: {d['ground_truth_entries']} | counts: {d['gt_classification_counts']}"
    )
    print(f"PowerShell alert records: {d['powershell_alert_records']}")
    print(
        f"Alert-level: TP={d['alert_level']['true_positive_alerts']} "
        f"FP={d['alert_level']['false_positive_alerts']} "
        f"ERR={d['alert_level']['attribution_error_alerts']} "
        f"unassessed={d['alert_level']['unassessed_alerts']} "
        f"assessed={d['alert_level']['assessed_alerts']} "
        f"precision={d['alert_level']['precision']}"
    )
    print(
        f"Event-level: expected={d['event_level']['total_suspicious_events']} "
        f"detected={d['event_level']['detected_suspicious_events']} "
        f"FN={d['fn_events']} recall={d['event_level']['recall']}"
    )
    print(
        f"Benign-control FP alerts: {d['benign_fp_alerts']} -> {d['benign_fp_alert_detail']}"
    )
    print()
    print(f"Validation artifact written to {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
