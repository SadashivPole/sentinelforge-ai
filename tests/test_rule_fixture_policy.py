"""Policy tests: every registered detection rule must have fixture coverage.

Each fixture file contains scenarios (one per JSON line) with:
  - scenario_id: unique id
  - kind: "tp" | "benign_near_miss" | "edge"
  - expected_alert: bool
  - events: list of raw event dicts that belong together

Tests:
1. Every registered rule has a fixture file.
2. Each rule has >=3 tp, >=3 benign_near_miss, >=1 edge scenarios (by kind field).
3. Each scenario is evaluated separately (fresh rule evaluation):
   - If expected_alert: require >=1 alert, and every evidence event id is one
     of the scenario's event ids.
   - If not expected: require ZERO alerts.
   Scenarios that fail due to known rule weaknesses are marked xfail(strict=True)
   so they become hard failures when the rule is fixed.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sentinelforge.cli.main import _build_registry
from sentinelforge.detection.base import NormalizedEvent
from sentinelforge.ingestion.normalizer import (
    AuthenticationInfo,
    NetworkInfo,
    ProcessInfo,
)

FIXTURE_DIR = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "rules"

MIN_TP = 3
MIN_BENIGN = 3
MIN_EDGE = 1


def _load_scenarios(rule_id: str) -> list[dict]:
    path = FIXTURE_DIR / f"{rule_id}.jsonl"
    if not path.exists():
        return []
    scenarios: list[dict] = []
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if line:
                scenarios.append(json.loads(line))
    return scenarios


def _event_from_dict(raw: dict) -> NormalizedEvent:
    proc = raw.get("process", {})
    auth = raw.get("authentication")
    auth_info = None
    if auth is not None:
        auth_info = AuthenticationInfo(
            outcome=auth.get("outcome"),
            username=auth.get("username"),
            source_address=auth.get("source_address"),
        )
    net = raw.get("network")
    net_info = None
    if net is not None:
        net_info = NetworkInfo(
            direction=net.get("direction"),
            local_address=net.get("local_address"),
            remote_address=net.get("remote_address"),
            local_port=net.get("local_port"),
            remote_port=net.get("remote_port"),
            protocol=net.get("protocol"),
        )
    return NormalizedEvent(
        event_id=raw["event_id"],
        timestamp=raw.get("timestamp", ""),
        source="jsonl",
        raw=raw,
        event_type=raw.get("event_type", "process.create"),
        user=raw.get("user", "user-1"),
        host=raw.get("host", "host-1"),
        process=ProcessInfo(
            name=proc.get("name", ""),
            command_line=proc.get("command_line", ""),
            ppid=proc.get("ppid"),
            pid=proc.get("pid"),
            user=proc.get("user", "user-1"),
        ),
        authentication=auth_info,
        network=net_info,
    )


def _registry_rules() -> list[tuple[str, object]]:
    registry = _build_registry()
    rules = []
    for entry in registry.catalog.entries():
        rule = registry.get(entry.rule_id)
        if rule is not None:
            rules.append((entry.rule_id, rule))
    return rules


def _collect_scenario_ids() -> list[tuple[str, str, dict]]:
    """Return [(rule_id, scenario_id, scenario_dict)] for all scenarios."""
    items = []
    for rule_id, _rule in _registry_rules():
        for sc in _load_scenarios(rule_id):
            items.append((rule_id, sc["scenario_id"], sc))
    return items


def test_every_registered_rule_has_fixture_file() -> None:
    """Every rule in the registry must have a corresponding fixture file."""
    rules = _registry_rules()
    missing = []
    for rule_id, _rule in rules:
        if not (FIXTURE_DIR / f"{rule_id}.jsonl").exists():
            missing.append(rule_id)
    assert not missing, (
        f"Missing fixture files for rules: {missing}. "
        f"Create tests/fixtures/rules/<rule_id>.jsonl for each."
    )


def test_every_rule_has_minimum_scenario_counts() -> None:
    """Each rule must have >=3 tp, >=3 benign_near_miss, >=1 edge scenarios."""
    rules = _registry_rules()
    violations = []
    for rule_id, _rule in rules:
        scenarios = _load_scenarios(rule_id)
        tp = sum(1 for s in scenarios if s.get("kind") == "tp")
        benign = sum(1 for s in scenarios if s.get("kind") == "benign_near_miss")
        edge = sum(1 for s in scenarios if s.get("kind") == "edge")
        if tp < MIN_TP:
            violations.append(f"{rule_id}: only {tp} tp (need >= {MIN_TP})")
        if benign < MIN_BENIGN:
            violations.append(
                f"{rule_id}: only {benign} benign_near_miss (need >= {MIN_BENIGN})"
            )
        if edge < MIN_EDGE:
            violations.append(f"{rule_id}: only {edge} edge (need >= {MIN_EDGE})")
    assert not violations, "Fixture count violations:\n  " + "\n  ".join(violations)


def _scenario_fails(scenario: dict, results: list) -> str | None:
    """Check if a scenario result matches expected_alert. Return error msg or None."""
    expected = scenario.get("expected_alert", False)
    scenario_event_ids = {e["event_id"] for e in scenario.get("events", [])}

    if expected:
        if len(results) == 0:
            return "TP scenario produced 0 alerts"
        for r in results:
            for ev in r.evidence:
                if ev.event_id not in scenario_event_ids:
                    return f"Alert evidence event {ev.event_id} not in scenario's event ids"
    else:
        if len(results) > 0:
            return f"Benign scenario produced {len(results)} unexpected alert(s)"
    return None


# Known rule weaknesses: scenarios that fail because the rule has a real
# limitation, not because the fixture is wrong. These are tracked for the
# accuracy PR. If a rule is fixed so the scenario starts passing, the test
# will fail (strict=True) and the xfail marker should be removed.
_KNOWN_ISSUES: set[tuple[str, str]] = set()


@pytest.mark.parametrize(
    "rule_id,scenario_id,scenario",
    _collect_scenario_ids(),
    ids=[f"{rid.split('.')[-1]}::{sid}" for rid, sid, _ in _collect_scenario_ids()],
)
def test_each_scenario_matches_expectation(
    rule_id: str, scenario_id: str, scenario: dict
) -> None:
    """Evaluate each scenario separately; expected_alert must match."""
    registry = _build_registry()
    rule = registry.get(rule_id)
    assert rule is not None, f"Rule {rule_id} not found in registry"

    events = [_event_from_dict(e) for e in scenario.get("events", [])]
    results = rule.evaluate(events)

    error = _scenario_fails(scenario, results)
    if error is None:
        return

    if (rule_id, scenario_id) in _KNOWN_ISSUES:
        pytest.xfail(
            strict=True, reason=f"known issue: {error}, tracked for accuracy PR"
        )

    raise AssertionError(f"{rule_id} on scenario {scenario_id}: {error}")
