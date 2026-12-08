"""Regression tests for Workstream C: failed-login per-event miss diagnosis.

Covers the diagnostic helper in ``data/p5_1_dev/failed_login_miss_diagnosis.py``
and the full end-to-end miss reconciliation against the protected holdout
(``data/generated/``, read-only).
"""

from __future__ import annotations

import importlib.util
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

SCRIPT = Path("data/p5_1_dev/failed_login_miss_diagnosis.py")
DIAGNOSTIC_OUT = Path("data/p5_1_dev/failed_login_miss_diagnosis.json")
DIAG_DETAIL = Path("data/p5_1_dev/detail/failed_login_miss_diagnosis_detail.json")


def _load_module():
    spec = importlib.util.spec_from_file_location("miss_diagnosis", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_max_window_count_sliding_window():
    mod = _load_module()
    base = datetime(2026, 1, 1, tzinfo=UTC)
    # 5 events within 100s: a 300s window holds all 5.
    ts = [base + timedelta(seconds=i * 10) for i in range(5)]
    assert mod.max_window_count(ts, 300) == 5
    # 61 events 10s apart over 600s: a 300s sliding window holds 31.
    ts2 = [base + timedelta(seconds=i * 10) for i in range(61)]
    assert mod.max_window_count(ts2, 300) == 31
    # Empty input -> 0.
    assert mod.max_window_count([], 300) == 0


def _run_diagnosis(mod, output_dir: Path | None = None):
    assert mod.main(output_dir) == 0
    out_path = (
        output_dir or Path("data/p5_1_dev")
    ) / "failed_login_miss_diagnosis.json"
    return json.loads(out_path.read_text(encoding="utf-8"))


def _run_diagnosis_detail(mod, output_dir: Path | None = None):
    assert mod.main(output_dir) == 0
    out_path = (
        (output_dir or Path("data/p5_1_dev"))
        / "detail"
        / "failed_login_miss_diagnosis_detail.json"
    )
    return json.loads(out_path.read_text(encoding="utf-8"))


def test_miss_diagnosis_accounts_for_all_misses(tmp_path):
    """Every expected failed_login_burst event is either detected or diagnosed;
    reason counts sum to the missed total."""
    mod = _load_module()
    out = _run_diagnosis(mod, tmp_path)
    assert out["missed_events"] == len(out["missed_event_ids"])
    assert sum(out["miss_reason_counts"].values()) == out["missed_events"]
    assert (
        out["detected_events"] + out["missed_events"]
        == out["expected_failed_login_burst_events"]
    )
    # Baseline expectations (frozen defaults, holdout unchanged).
    assert out["expected_failed_login_burst_events"] == 211
    assert out["detected_events"] == 208
    assert out["missed_events"] == 3


def test_diagnostic_records_have_required_fields(tmp_path):
    mod = _load_module()
    out = _run_diagnosis_detail(mod, tmp_path)
    required = {
        "event_id",
        "reason",
        "confidence",
        "explanation",
        "group_key",
        "group_size",
        "threshold",
        "max_window_count",
        "window_seconds",
        "evidence",
    }
    for d in out["diagnostics"]:
        assert required <= set(d.keys()), (
            f"missing fields in {d.get('event_id')}: {set(d.keys())}"
        )
        assert d["reason"] in {
            "threshold",
            "time-window",
            "missing-field",
            "window-slice",
            "category-attribution",
        }
        assert d["confidence"] in {"high", "medium", "low"}
        assert d["threshold"] == 5  # frozen default
        assert d["window_seconds"] == 300  # frozen default
        assert set(d["evidence"].keys()) >= {
            "timestamp",
            "source_address",
            "username",
            "host",
        }


def test_threshold_misses_have_groups_below_threshold(tmp_path):
    mod = _load_module()
    out = _run_diagnosis_detail(mod, tmp_path)
    for d in out["diagnostics"]:
        if d["reason"] == "threshold":
            assert d["group_size"] < d["threshold"], (
                f"{d['event_id']}: threshold miss but group_size={d['group_size']}"
            )


def test_window_slice_misses_belong_to_alerted_groups(tmp_path):
    mod = _load_module()
    out = _run_diagnosis_detail(mod, tmp_path)
    for d in out["diagnostics"]:
        if d["reason"] == "window-slice":
            # The group produced a burst (max window reaches threshold) but this
            # event fell outside the reported densest slice.
            assert d["max_window_count"] >= d["threshold"], (
                f"{d['event_id']}: window-slice miss but max_window_count="
                f"{d['max_window_count']} < threshold={d['threshold']}"
            )


# ---------------------------------------------------------------------------
# Workstream C: missed-event separation (workstream_c_validation.py)
# Separates group-level detection success from event-level evidence coverage.
# ---------------------------------------------------------------------------

SEP_SCRIPT = Path("data/p5_1_dev/workstream_c_validation.py")
SEP_OUT = Path("data/p5_1_dev/failed_login_miss_separation.json")
SEP_DETAIL = Path("data/p5_1_dev/detail/failed_login_miss_separation_detail.json")


def _load_separation_module():
    spec = importlib.util.spec_from_file_location("miss_separation", SEP_SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _run_separation(mod, output_dir: Path | None = None):
    """Run the script and return the compact committed summary."""
    assert mod.main(output_dir) == 0
    out_path = (
        output_dir or Path("data/p5_1_dev")
    ) / "failed_login_miss_separation.json"
    return json.loads(out_path.read_text(encoding="utf-8"))


def _run_separation_detail(mod, output_dir: Path | None = None):
    """Run the script and return the full per-event detail output."""
    assert mod.main(output_dir) == 0
    out_path = (
        (output_dir or Path("data/p5_1_dev"))
        / "detail"
        / "failed_login_miss_separation_detail.json"
    )
    return json.loads(out_path.read_text(encoding="utf-8"))


def test_separation_accounts_for_all_expected_events(tmp_path):
    """211 expected = 69 event-level detected + 139 window-slice + 3 threshold."""
    mod = _load_separation_module()
    out = _run_separation(mod, tmp_path)
    assert out["expected_events"] == 211
    assert (
        out["detected_at_event_level"]
        + out["group_detected_but_event_missed"]
        + out["threshold_misses_count"]
        + out["unclassified"]
        == out["check_sum"]
        == 211
    )
    assert out["detected_at_event_level"] == 69
    assert out["group_detected_but_event_missed"] == 139
    assert out["threshold_misses_count"] == 3
    assert out["unclassified"] == 0


def test_window_slice_events_are_not_event_level_detected(tmp_path):
    """Window-slice events are GROUP-detected but EVENT-level MISSED.

    They must NOT be counted as detected at event level: the evaluator's
    evidence cites only the densest-window events.
    """
    mod = _load_separation_module()
    out = _run_separation_detail(mod, tmp_path)
    detected_ids = {d["event_id"] for d in out["detected_event_level"]}
    for d in out["group_detected_event_missed"]:
        assert d["reason"] == "window-slice"
        assert d["event_id"] not in detected_ids, (
            f"{d['event_id']}: window-slice event incorrectly counted as "
            f"detected at event level"
        )
        # The group produced a burst reaching threshold.
        assert d["max_window_count"] >= d["threshold"], (
            f"{d['event_id']}: window-slice miss but group burst below threshold"
        )


def test_detected_events_are_in_selected_slice(tmp_path):
    """Every event-level detection lies inside the group's selected burst window."""
    mod = _load_separation_module()
    out = _run_separation_detail(mod, tmp_path)
    for d in out["detected_event_level"]:
        assert d["reason"] == "detected"
        assert d["slice_size"] >= d["threshold"], (
            f"{d['event_id']}: detected but slice below threshold"
        )


def test_threshold_misses_have_subthreshold_groups(tmp_path):
    mod = _load_separation_module()
    out = _run_separation_detail(mod, tmp_path)
    for d in out["threshold_misses"]:
        assert d["reason"] == "threshold"
        assert d["group_size"] < d["threshold"], (
            f"{d['event_id']}: threshold miss but group_size="
            f"{d['group_size']} >= threshold={d['threshold']}"
        )


# ---------------------------------------------------------------------------
# Workstream C: compact summary artifact validation
# Verifies the committed compact JSON files contain no raw payloads and that
# the summary counts reconcile (211 = 69 + 139 + 3).
# ---------------------------------------------------------------------------

DIAG_SUMMARY = Path("data/p5_1_dev/failed_login_miss_diagnosis.json")
SEP_SUMMARY = Path("data/p5_1_dev/failed_login_miss_separation.json")

COMPACT_SIZE_LIMIT = 50_000  # committed compact JSONs must stay under 50 KB


def _load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def test_compact_diagnosis_summary_counts() -> None:
    """Compact diagnosis summary: 211 expected = 208 detected + 3 missed."""
    out = _load_json(DIAG_SUMMARY)
    assert out["expected_failed_login_burst_events"] == 211
    assert out["detected_events"] == 208
    assert out["missed_events"] == 3
    assert out["miss_reason_counts"] == {"threshold": 3}
    assert out["threshold"] == 5  # frozen default
    assert out["window_seconds"] == 300  # frozen default
    # Reconciliation: detected + missed = expected
    assert (
        out["detected_events"] + out["missed_events"]
        == out["expected_failed_login_burst_events"]
    )


def test_compact_separation_summary_counts() -> None:
    """Compact separation summary: 211 = 69 + 139 + 3."""
    out = _load_json(SEP_SUMMARY)
    assert out["expected_events"] == 211
    assert out["detected_at_event_level"] == 69
    assert out["group_detected_but_event_missed"] == 139
    assert out["threshold_misses_count"] == 3
    assert out["unclassified"] == 0
    assert out["check_sum"] == 211
    # Reconciliation: all categories sum to expected
    assert (
        out["detected_at_event_level"]
        + out["group_detected_but_event_missed"]
        + out["threshold_misses_count"]
        + out["unclassified"]
        == out["check_sum"]
        == 211
    )


def test_compact_event_id_uniqueness() -> None:
    """Event IDs must not repeat across detected / window-slice / threshold categories."""
    sep = _load_json(SEP_SUMMARY)
    detected = sep["detected_event_ids"]
    window_slice = sep["window_slice_missed_ids"]
    threshold_misses = sep["threshold_miss_ids"]
    all_ids = detected + window_slice + threshold_misses
    assert len(all_ids) == len(set(all_ids)), "duplicate event ID across categories"
    # No ID appears in two categories
    detected_set = set(detected)
    window_set = set(window_slice)
    threshold_set = set(threshold_misses)
    assert not (detected_set & window_set)
    assert not (detected_set & threshold_set)
    assert not (window_set & threshold_set)


def test_compact_files_no_raw_payloads() -> None:
    """Committed compact JSONs must not contain raw event payloads."""
    for path in (DIAG_SUMMARY, SEP_SUMMARY):
        text = path.read_text(encoding="utf-8")
        assert '"raw"' not in text, f"{path.name} contains raw payload field"
        assert '"evidence"' not in text, f"{path.name} contains evidence object"


def test_compact_output_size() -> None:
    """Committed compact JSONs must stay under the size limit (regenerable detail lives elsewhere)."""
    for path in (DIAG_SUMMARY, SEP_SUMMARY):
        size = path.stat().st_size
        assert size < COMPACT_SIZE_LIMIT, (
            f"{path.name} is {size} bytes, exceeds {COMPACT_SIZE_LIMIT} byte compact limit"
        )
