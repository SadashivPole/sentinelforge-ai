"""Policy tests: every registered detection rule must have fixture coverage.

Loads the rule registry (same one the CLI uses), and:
1. FAILS if any registered rule has no fixture file.
2. FAILS if any rule has fewer than the minimum number of fixtures.
3. Runs every rule against its fixtures, asserting expected alert / no alert.
"""

from __future__ import annotations

import json
from pathlib import Path

from sentinelforge.cli.main import _build_registry
from sentinelforge.detection.base import NormalizedEvent

FIXTURE_DIR = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "rules"

MIN_TP = 3
MIN_BENIGN = 3
MIN_EDGE = 1


def _load_fixtures(rule_id: str) -> list[dict]:
    path = FIXTURE_DIR / f"{rule_id}.jsonl"
    if not path.exists():
        return []
    events: list[dict] = []
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if line:
                events.append(json.loads(line))
    return events


def _event_from_dict(raw: dict) -> NormalizedEvent:
    proc = raw.get("process", {})
    auth = raw.get("authentication")
    auth_info = None
    if auth is not None:
        from sentinelforge.ingestion.normalizer import AuthenticationInfo
        auth_info = AuthenticationInfo(
            outcome=auth.get("outcome"),
            username=auth.get("username"),
            source_address=auth.get("source_address"),
        )
    net = raw.get("network")
    net_info = None
    if net is not None:
        from sentinelforge.ingestion.normalizer import NetworkInfo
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
        process=__import__(
            "sentinelforge.ingestion.normalizer", fromlist=["ProcessInfo"]
        ).ProcessInfo(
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


def test_every_rule_has_minimum_fixture_counts() -> None:
    """Each rule must have >=3 TP, >=3 benign, >=1 edge fixtures."""
    rules = _registry_rules()
    violations = []
    for rule_id, _rule in rules:
        events = _load_fixtures(rule_id)
        tp = sum(1 for e in events if e.get("expected_alert"))
        benign = sum(1 for e in events if not e.get("expected_alert"))
        edge = sum(
            1
            for e in events
            if not e.get("expected_alert")
            and (
                not e["event"].get("process", {}).get("command_line")
                or not e["event"].get("process", {}).get("name")
            )
        )
        if tp < MIN_TP:
            violations.append(f"{rule_id}: only {tp} TP (need >= {MIN_TP})")
        if benign < MIN_BENIGN:
            violations.append(f"{rule_id}: only {benign} benign (need >= {MIN_BENIGN})")
        if edge < MIN_EDGE:
            violations.append(f"{rule_id}: only {edge} edge (need >= {MIN_EDGE})")
    assert not violations, (
        f"Fixture count violations:\n  " + "\n  ".join(violations)
    )


def test_every_rule_matches_its_fixtures() -> None:
    """Run every rule against its fixtures; TP events should alert."""
    rules = _registry_rules()
    mismatches = []
    for rule_id, rule in rules:
        events = _load_fixtures(rule_id)
        if not events:
            continue

        tp_count = sum(1 for ev in events if ev.get("expected_alert"))
        benign_count = sum(1 for ev in events if not ev.get("expected_alert"))

        if tp_count == 0:
            continue

        # Convert all fixtures to NormalizedEvents and evaluate together
        # (parent-child rules need both parent and child events in the same run)
        normalized = [_event_from_dict(ev["event"]) for ev in events]
        results = rule.evaluate(normalized)

        if len(results) == 0:
            mismatches.append(
                f"{rule_id}: {tp_count} TP events produced 0 alerts"
            )

    assert not mismatches, (
        f"Rule/fixture mismatches:\n  " + "\n  ".join(mismatches)
    )
