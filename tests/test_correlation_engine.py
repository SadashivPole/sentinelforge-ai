"""Unit tests for the multi-tactic correlation engine
(sentinelforge.correlation.engine.CorrelationEngine).

Covers:
- 3 tactics on one host in window -> one incident
- 2 tactics -> none
- 3 tactics across 2 hosts -> none
- 3 tactics outside the window -> none
- same alerts evaluated twice -> one incident (deterministic)
- evidence IDs valid and a superset of underlying alert evidence
- alert storms of one tactic -> none
- deterministic ordering of results
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sentinelforge.correlation.engine import CorrelationEngine
from sentinelforge.detection.base import DetectionResult, Evidence, Severity

BASE = datetime(2025, 7, 1, 8, 0, 0, tzinfo=UTC)


def _dt(offset_seconds: int) -> datetime:
    return BASE + timedelta(seconds=offset_seconds)


def _iso(offset_seconds: int) -> str:
    return _dt(offset_seconds).isoformat()


def _make_alert(
    detection_id: str,
    rule_id: str,
    rule_name: str,
    tactic_id: str,
    tactic_name: str,
    technique_id: str,
    host: str,
    user: str,
    offset_seconds: int,
    event_ids: list[str],
    severity: Severity = Severity.HIGH,
) -> DetectionResult:
    """Build a DetectionResult with tactic metadata and evidence events."""
    evidence: list[Evidence] = []
    for i, event_id in enumerate(event_ids):
        evidence.append(
            Evidence(
                event_id=event_id,
                timestamp=_iso(offset_seconds + i * 5),
                source="test",
                event_type="process.create",
                user=user,
                host=host,
                source_address="10.0.0.99",
                raw={},
            )
        )
    metadata = {
        "mitre_attack_tactic_id": tactic_id,
        "mitre_attack_tactic": tactic_name,
        "mitre_attack_technique_id": technique_id,
        "mitre_attack_technique": "test technique",
        "host": host,
    }
    return DetectionResult(
        detection_id=detection_id,
        rule_id=rule_id,
        rule_name=rule_name,
        severity=severity,
        description="test detection",
        triggered_at=_iso(offset_seconds),
        evidence=evidence,
        metadata=metadata,
    )


def _engine() -> CorrelationEngine:
    return CorrelationEngine(window_seconds=900, min_tactics=3)


# ---------------------------------------------------------------------------
# 3 tactics on one host in window -> one incident
# ---------------------------------------------------------------------------
def test_three_tactics_one_host_in_window_one_incident() -> None:
    alerts = [
        _make_alert(
            "det-1",
            "rule-discovery",
            "Discovery Rule",
            "TA0007",
            "Discovery",
            "T1087",
            "WKSTN-1",
            "user-a",
            0,
            ["evt-1", "evt-2"],
        ),
        _make_alert(
            "det-2",
            "rule-cred",
            "Credential Access Rule",
            "TA0006",
            "Credential Access",
            "T1110.001",
            "WKSTN-1",
            "user-a",
            60,
            ["evt-3"],
        ),
        _make_alert(
            "det-3",
            "rule-defimp",
            "Defense Impairment Rule",
            "TA0112",
            "Defense Impairment",
            "T1685",
            "WKSTN-1",
            "user-a",
            120,
            ["evt-4", "evt-5"],
        ),
    ]
    incidents = _engine().correlate(alerts)
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc.severity == "high"
    assert inc.hosts == ["WKSTN-1"]
    assert inc.related_alert_count == 3
    assert set(inc.related_alert_ids) == {"det-1", "det-2", "det-3"}
    assert set(inc.related_event_ids) == {"evt-1", "evt-2", "evt-3", "evt-4", "evt-5"}
    assert "TA0007" in inc.correlation_rationale
    assert "TA0006" in inc.correlation_rationale
    assert "TA0112" in inc.correlation_rationale


# ---------------------------------------------------------------------------
# 2 tactics -> none
# ---------------------------------------------------------------------------
def test_two_tactics_one_host_no_incident() -> None:
    alerts = [
        _make_alert(
            "det-1",
            "rule-discovery",
            "Discovery Rule",
            "TA0007",
            "Discovery",
            "T1087",
            "WKSTN-1",
            "user-a",
            0,
            ["evt-1"],
        ),
        _make_alert(
            "det-2",
            "rule-cred",
            "Credential Access Rule",
            "TA0006",
            "Credential Access",
            "T1110.001",
            "WKSTN-1",
            "user-a",
            60,
            ["evt-2"],
        ),
    ]
    incidents = _engine().correlate(alerts)
    assert incidents == []


# ---------------------------------------------------------------------------
# 3 tactics across 2 hosts -> none
# ---------------------------------------------------------------------------
def test_three_tactics_two_hosts_no_incident() -> None:
    alerts = [
        _make_alert(
            "det-1",
            "rule-discovery",
            "Discovery Rule",
            "TA0007",
            "Discovery",
            "T1087",
            "WKSTN-1",
            "user-a",
            0,
            ["evt-1"],
        ),
        _make_alert(
            "det-2",
            "rule-cred",
            "Credential Access Rule",
            "TA0006",
            "Credential Access",
            "T1110.001",
            "WKSTN-1",
            "user-a",
            60,
            ["evt-2"],
        ),
        _make_alert(
            "det-3",
            "rule-defimp",
            "Defense Impairment Rule",
            "TA0112",
            "Defense Impairment",
            "T1685",
            "WKSTN-2",
            "user-b",
            120,
            ["evt-3"],
        ),
    ]
    incidents = _engine().correlate(alerts)
    assert incidents == []


# ---------------------------------------------------------------------------
# 3 tactics outside the window -> none
# ---------------------------------------------------------------------------
def test_three_tactics_outside_window_no_incident() -> None:
    # 900s window; span 1000s > window
    alerts = [
        _make_alert(
            "det-1",
            "rule-discovery",
            "Discovery Rule",
            "TA0007",
            "Discovery",
            "T1087",
            "WKSTN-1",
            "user-a",
            0,
            ["evt-1"],
        ),
        _make_alert(
            "det-2",
            "rule-cred",
            "Credential Access Rule",
            "TA0006",
            "Credential Access",
            "T1110.001",
            "WKSTN-1",
            "user-a",
            300,
            ["evt-2"],
        ),
        _make_alert(
            "det-3",
            "rule-defimp",
            "Defense Impairment Rule",
            "TA0112",
            "Defense Impairment",
            "T1685",
            "WKSTN-1",
            "user-a",
            1000,
            ["evt-3"],
        ),
    ]
    incidents = _engine().correlate(alerts)
    assert incidents == []


# ---------------------------------------------------------------------------
# Same alerts evaluated twice -> one incident (deterministic)
# ---------------------------------------------------------------------------
def test_same_alerts_twice_one_incident() -> None:
    alerts = [
        _make_alert(
            "det-1",
            "rule-discovery",
            "Discovery Rule",
            "TA0007",
            "Discovery",
            "T1087",
            "WKSTN-1",
            "user-a",
            0,
            ["evt-1"],
        ),
        _make_alert(
            "det-2",
            "rule-cred",
            "Credential Access Rule",
            "TA0006",
            "Credential Access",
            "T1110.001",
            "WKSTN-1",
            "user-a",
            60,
            ["evt-2"],
        ),
        _make_alert(
            "det-3",
            "rule-defimp",
            "Defense Impairment Rule",
            "TA0112",
            "Defense Impairment",
            "T1685",
            "WKSTN-1",
            "user-a",
            120,
            ["evt-3"],
        ),
    ]
    first = _engine().correlate(alerts)
    second = _engine().correlate(list(alerts))
    assert len(first) == 1
    assert len(second) == 1
    assert first[0].incident_id == second[0].incident_id
    assert first[0].related_alert_ids == second[0].related_alert_ids


# ---------------------------------------------------------------------------
# Alert storms of one tactic -> none
# ---------------------------------------------------------------------------
def test_alert_storm_one_tactic_no_incident() -> None:
    # 10 discovery alerts on one host, all TA0007 -> no incident (1 tactic)
    alerts = [
        _make_alert(
            f"det-{i}",
            "rule-discovery",
            "Discovery Rule",
            "TA0007",
            "Discovery",
            "T1087",
            "WKSTN-1",
            "user-a",
            i * 10,
            [f"evt-{i}"],
        )
        for i in range(10)
    ]
    incidents = _engine().correlate(alerts)
    assert incidents == []


# ---------------------------------------------------------------------------
# Deterministic ordering of results
# ---------------------------------------------------------------------------
def test_deterministic_ordering() -> None:
    # Out-of-order input should still produce sorted output.
    alerts = [
        _make_alert(
            "det-3",
            "rule-defimp",
            "Defense Impairment Rule",
            "TA0112",
            "Defense Impairment",
            "T1685",
            "WKSTN-1",
            "user-a",
            300,
            ["evt-3"],
        ),
        _make_alert(
            "det-1",
            "rule-discovery",
            "Discovery Rule",
            "TA0007",
            "Discovery",
            "T1087",
            "WKSTN-1",
            "user-a",
            0,
            ["evt-1"],
        ),
        _make_alert(
            "det-2",
            "rule-cred",
            "Credential Access Rule",
            "TA0006",
            "Credential Access",
            "T1110.001",
            "WKSTN-1",
            "user-a",
            150,
            ["evt-2"],
        ),
    ]
    incidents = _engine().correlate(alerts)
    assert len(incidents) == 1
    assert incidents[0].first_seen == _iso(0)
    assert incidents[0].last_seen == _iso(300)


# ---------------------------------------------------------------------------
# Evidence IDs are a superset of underlying alert evidence
# ---------------------------------------------------------------------------
def test_evidence_ids_superset_of_alerts() -> None:
    alerts = [
        _make_alert(
            "det-1",
            "rule-discovery",
            "Discovery Rule",
            "TA0007",
            "Discovery",
            "T1087",
            "WKSTN-1",
            "user-a",
            0,
            ["evt-a", "evt-b"],
        ),
        _make_alert(
            "det-2",
            "rule-cred",
            "Credential Access Rule",
            "TA0006",
            "Credential Access",
            "T1110.001",
            "WKSTN-1",
            "user-a",
            60,
            ["evt-c"],
        ),
        _make_alert(
            "det-3",
            "rule-defimp",
            "Defense Impairment Rule",
            "TA0112",
            "Defense Impairment",
            "T1685",
            "WKSTN-1",
            "user-a",
            120,
            ["evt-d", "evt-e", "evt-f"],
        ),
    ]
    incidents = _engine().correlate(alerts)
    assert len(incidents) == 1
    expected = {"evt-a", "evt-b", "evt-c", "evt-d", "evt-e", "evt-f"}
    assert set(incidents[0].related_event_ids) == expected
    assert incidents[0].related_event_count == 6


# ---------------------------------------------------------------------------
# Alerts without tactics do not contribute to tactic count
# ---------------------------------------------------------------------------
def test_alerts_without_tactic_ignored_for_tactic_count() -> None:
    # Two tactic alerts + one no-tactic alert -> only 2 tactics, no incident.
    no_tactic = DetectionResult(
        detection_id="det-0",
        rule_id="rule-no-tactic",
        rule_name="No Tactic Rule",
        severity=Severity.HIGH,
        description="no tactic",
        triggered_at=_iso(0),
        evidence=[
            Evidence(
                event_id="evt-0",
                timestamp=_iso(0),
                source="test",
                event_type="process.create",
                user="user-a",
                host="WKSTN-1",
                source_address=None,
                raw={},
            )
        ],
        metadata={"host": "WKSTN-1"},
    )
    alerts = [
        no_tactic,
        _make_alert(
            "det-1",
            "rule-discovery",
            "Discovery Rule",
            "TA0007",
            "Discovery",
            "T1087",
            "WKSTN-1",
            "user-a",
            60,
            ["evt-1"],
        ),
        _make_alert(
            "det-2",
            "rule-cred",
            "Credential Access Rule",
            "TA0006",
            "Credential Access",
            "T1110.001",
            "WKSTN-1",
            "user-a",
            120,
            ["evt-2"],
        ),
    ]
    incidents = _engine().correlate(alerts)
    assert incidents == []


# ---------------------------------------------------------------------------
# End-to-end: raw events -> detection -> correlation
# ---------------------------------------------------------------------------
def _make_raw_event(
    event_id: str,
    timestamp: str,
    event_type: str,
    host: str,
    user: str,
    process_name: str | None = None,
    command_line: str | None = None,
    ppid: int | None = None,
    parent_process_guid: str | None = None,
    authentication: dict | None = None,
) -> dict:
    raw: dict = {
        "event_id": event_id,
        "timestamp": timestamp,
        "event_type": event_type,
        "user": user,
        "host": host,
        "source": "test",
    }
    if authentication is not None:
        raw["authentication"] = authentication
    else:
        raw["process"] = {
            "name": process_name,
            "command_line": command_line,
            "ppid": ppid,
            "parent_process_guid": parent_process_guid,
        }
    return raw


def _end_to_end_alerts(events: list[dict]):
    from sentinelforge.cli.main import _build_registry  # noqa: PLC0415
    from sentinelforge.ingestion.normalizer import normalize  # noqa: PLC0415

    registry = _build_registry()
    normalized = [normalize(e, source="test") for e in events]
    alerts: list = []
    for rule in registry.all():
        alerts.extend(rule.evaluate(normalized))
    return alerts


def test_end_to_end_multi_tactic_host_produces_incident() -> None:
    """Three tactics on one host in 15 min -> one correlated incident."""
    _dt(0)
    events = [
        # T1087 discovery burst (Rule A): 4 distinct commands in 60s
        _make_raw_event(
            "evt-d1",
            _iso(0),
            "process.create",
            "WKSTN-1",
            "user-a",
            "powershell.exe",
            "powershell.exe -Command whoami",
            4000,
            "{pp-1}",
        ),
        _make_raw_event(
            "evt-d2",
            _iso(10),
            "process.create",
            "WKSTN-1",
            "user-a",
            "powershell.exe",
            "powershell.exe -Command net user",
            4000,
            "{pp-1}",
        ),
        _make_raw_event(
            "evt-d3",
            _iso(20),
            "process.create",
            "WKSTN-1",
            "user-a",
            "powershell.exe",
            "powershell.exe -Command systeminfo",
            4000,
            "{pp-1}",
        ),
        _make_raw_event(
            "evt-d4",
            _iso(30),
            "process.create",
            "WKSTN-1",
            "user-a",
            "cmd.exe",
            "cmd.exe /c netstat -ano",
            4000,
            "{pp-1}",
        ),
        # T1110.001 failed login burst
        _make_raw_event(
            "evt-f1",
            _iso(100),
            "auth.login.failure",
            "WKSTN-1",
            "admin",
            authentication={
                "outcome": "failure",
                "method": "ssh",
                "username": "admin",
                "source_address": "10.0.0.99",
            },
        ),
        _make_raw_event(
            "evt-f2",
            _iso(110),
            "auth.login.failure",
            "WKSTN-1",
            "admin",
            authentication={
                "outcome": "failure",
                "method": "ssh",
                "username": "admin",
                "source_address": "10.0.0.99",
            },
        ),
        _make_raw_event(
            "evt-f3",
            _iso(120),
            "auth.login.failure",
            "WKSTN-1",
            "admin",
            authentication={
                "outcome": "failure",
                "method": "ssh",
                "username": "admin",
                "source_address": "10.0.0.99",
            },
        ),
        _make_raw_event(
            "evt-f4",
            _iso(130),
            "auth.login.failure",
            "WKSTN-1",
            "admin",
            authentication={
                "outcome": "failure",
                "method": "ssh",
                "username": "admin",
                "source_address": "10.0.0.99",
            },
        ),
        _make_raw_event(
            "evt-f5",
            _iso(140),
            "auth.login.failure",
            "WKSTN-1",
            "admin",
            authentication={
                "outcome": "failure",
                "method": "ssh",
                "username": "admin",
                "source_address": "10.0.0.99",
            },
        ),
        _make_raw_event(
            "evt-f6",
            _iso(150),
            "auth.login.failure",
            "WKSTN-1",
            "admin",
            authentication={
                "outcome": "failure",
                "method": "ssh",
                "username": "admin",
                "source_address": "10.0.0.99",
            },
        ),
        # T1685 disable defender
        _make_raw_event(
            "evt-dd1",
            _iso(200),
            "process.create",
            "WKSTN-1",
            "user-a",
            "powershell.exe",
            "powershell.exe -Command Set-MpPreference -DisableRealtimeMonitoring $true",
            4004,
            "{pp-1}",
        ),
    ]
    alerts = _end_to_end_alerts(events)
    engine = CorrelationEngine()
    incidents = engine.correlate(alerts)
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc.hosts == ["WKSTN-1"]
    assert inc.related_alert_count >= 3
    tactic_ids = set()
    for a in alerts:
        t = a.metadata.get("mitre_attack_tactic_id") if a.metadata else None
        if t:
            tactic_ids.add(t)
    assert tactic_ids >= {"TA0007", "TA0006", "TA0112"}


def test_end_to_end_two_tactics_no_incident() -> None:
    """Two tactics on one host -> no incident."""
    events = [
        _make_raw_event(
            "evt-d1",
            _iso(0),
            "process.create",
            "WKSTN-1",
            "user-a",
            "powershell.exe",
            "powershell.exe -Command whoami",
            4000,
            "{pp-1}",
        ),
        _make_raw_event(
            "evt-d2",
            _iso(10),
            "process.create",
            "WKSTN-1",
            "user-a",
            "powershell.exe",
            "powershell.exe -Command net user",
            4000,
            "{pp-1}",
        ),
        _make_raw_event(
            "evt-f1",
            _iso(100),
            "auth.login.failure",
            "WKSTN-1",
            "admin",
            authentication={
                "outcome": "failure",
                "method": "ssh",
                "username": "admin",
                "source_address": "10.0.0.99",
            },
        ),
        _make_raw_event(
            "evt-f2",
            _iso(110),
            "auth.login.failure",
            "WKSTN-1",
            "admin",
            authentication={
                "outcome": "failure",
                "method": "ssh",
                "username": "admin",
                "source_address": "10.0.0.99",
            },
        ),
        _make_raw_event(
            "evt-f3",
            _iso(120),
            "auth.login.failure",
            "WKSTN-1",
            "admin",
            authentication={
                "outcome": "failure",
                "method": "ssh",
                "username": "admin",
                "source_address": "10.0.0.99",
            },
        ),
        _make_raw_event(
            "evt-f4",
            _iso(130),
            "auth.login.failure",
            "WKSTN-1",
            "admin",
            authentication={
                "outcome": "failure",
                "method": "ssh",
                "username": "admin",
                "source_address": "10.0.0.99",
            },
        ),
        _make_raw_event(
            "evt-f5",
            _iso(140),
            "auth.login.failure",
            "WKSTN-1",
            "admin",
            authentication={
                "outcome": "failure",
                "method": "ssh",
                "username": "admin",
                "source_address": "10.0.0.99",
            },
        ),
        _make_raw_event(
            "evt-f6",
            _iso(150),
            "auth.login.failure",
            "WKSTN-1",
            "admin",
            authentication={
                "outcome": "failure",
                "method": "ssh",
                "username": "admin",
                "source_address": "10.0.0.99",
            },
        ),
    ]
    alerts = _end_to_end_alerts(events)
    engine = CorrelationEngine()
    incidents = engine.correlate(alerts)
    # Only Discovery + Credential Access = 2 tactics -> no incident
    assert incidents == []


def test_end_to_end_single_tactic_storm_no_incident() -> None:
    """Many discovery alerts (one tactic) -> no incident."""
    events = []
    for i in range(12):
        events.append(
            _make_raw_event(
                f"evt-d{i}",
                _iso(i * 5),
                "process.create",
                "WKSTN-1",
                "user-a",
                "powershell.exe",
                "powershell.exe -Command whoami",
                4000,
                "{pp-1}",
            )
        )
    alerts = _end_to_end_alerts(events)
    engine = CorrelationEngine()
    incidents = engine.correlate(alerts)
    # All one tactic (TA0007) -> no incident regardless of volume
    assert incidents == []


# ---------------------------------------------------------------------------
# Additional correlation validation scenarios
# ---------------------------------------------------------------------------


def test_three_tactics_at_window_edge_in_window() -> None:
    """First and last alert exactly at window edge (900s) -> correlates."""
    alerts = [
        _make_alert(
            "det-1",
            "rule-discovery",
            "Discovery Rule",
            "TA0007",
            "Discovery",
            "T1087",
            "WKSTN-1",
            "user-a",
            0,
            ["evt-1"],
        ),
        _make_alert(
            "det-2",
            "rule-cred",
            "Credential Access Rule",
            "TA0006",
            "Credential Access",
            "T1110.001",
            "WKSTN-1",
            "user-a",
            450,
            ["evt-2"],
        ),
        _make_alert(
            "det-3",
            "rule-defimp",
            "Defense Impairment Rule",
            "TA0112",
            "Defense Impairment",
            "T1685",
            "WKSTN-1",
            "user-a",
            900,
            ["evt-3"],
        ),
    ]
    engine = _engine()
    incidents = engine.correlate(alerts)
    assert len(incidents) == 1, (
        f"Expected 1 incident at window edge, got {len(incidents)}"
    )


def test_three_tactics_just_outside_window() -> None:
    """First and last alert 901s apart (just outside 900s window) -> no incident."""
    alerts = [
        _make_alert(
            "det-1",
            "rule-discovery",
            "Discovery Rule",
            "TA0007",
            "Discovery",
            "T1087",
            "WKSTN-1",
            "user-a",
            0,
            ["evt-1"],
        ),
        _make_alert(
            "det-2",
            "rule-cred",
            "Credential Access Rule",
            "TA0006",
            "Credential Access",
            "T1110.001",
            "WKSTN-1",
            "user-a",
            450,
            ["evt-2"],
        ),
        _make_alert(
            "det-3",
            "rule-defimp",
            "Defense Impairment Rule",
            "TA0112",
            "Defense Impairment",
            "T1685",
            "WKSTN-1",
            "user-a",
            901,
            ["evt-3"],
        ),
    ]
    engine = _engine()
    incidents = engine.correlate(alerts)
    assert incidents == [], f"Expected 0 incidents outside window, got {len(incidents)}"


def test_tactic_repeated_many_times_plus_two_others() -> None:
    """One tactic repeated many times + 2 other tactics -> one incident (3 distinct)."""
    alerts = []
    for i in range(10):
        alerts.append(
            _make_alert(
                f"det-d{i}",
                "rule-discovery",
                "Discovery Rule",
                "TA0007",
                "Discovery",
                "T1087",
                "WKSTN-1",
                "user-a",
                i * 30,
                [f"evt-d{i}"],
            )
        )
    alerts.append(
        _make_alert(
            "det-cred",
            "rule-cred",
            "Credential Access Rule",
            "TA0006",
            "Credential Access",
            "T1110.001",
            "WKSTN-1",
            "user-a",
            100,
            ["evt-cred"],
        )
    )
    alerts.append(
        _make_alert(
            "det-defimp",
            "rule-defimp",
            "Defense Impairment Rule",
            "TA0112",
            "Defense Impairment",
            "T1685",
            "WKSTN-1",
            "user-a",
            200,
            ["evt-defimp"],
        )
    )
    engine = _engine()
    incidents = engine.correlate(alerts)
    assert len(incidents) == 1, f"Expected 1 incident, got {len(incidents)}"
    assert len(incidents[0].related_alert_ids) == 12


def test_same_tactics_different_hosts() -> None:
    """3 tactics on 2 different hosts -> no incident (split across hosts)."""
    alerts = [
        _make_alert(
            "det-1",
            "rule-discovery",
            "Discovery Rule",
            "TA0007",
            "Discovery",
            "T1087",
            "WKSTN-1",
            "user-a",
            0,
            ["evt-1"],
        ),
        _make_alert(
            "det-2",
            "rule-cred",
            "Credential Access Rule",
            "TA0006",
            "Credential Access",
            "T1110.001",
            "WKSTN-2",
            "user-b",
            60,
            ["evt-2"],
        ),
        _make_alert(
            "det-3",
            "rule-defimp",
            "Defense Impairment Rule",
            "TA0112",
            "Defense Impairment",
            "T1685",
            "WKSTN-2",
            "user-b",
            120,
            ["evt-3"],
        ),
    ]
    engine = _engine()
    incidents = engine.correlate(alerts)
    assert incidents == [], f"Expected 0 incidents (split hosts), got {len(incidents)}"


def test_alerts_out_of_order_still_correlate() -> None:
    """Alerts arriving out of timestamp order -> still one incident."""
    alerts = [
        _make_alert(
            "det-3",
            "rule-defimp",
            "Defense Impairment Rule",
            "TA0112",
            "Defense Impairment",
            "T1685",
            "WKSTN-1",
            "user-a",
            600,
            ["evt-3"],
        ),
        _make_alert(
            "det-1",
            "rule-discovery",
            "Discovery Rule",
            "TA0007",
            "Discovery",
            "T1087",
            "WKSTN-1",
            "user-a",
            0,
            ["evt-1"],
        ),
        _make_alert(
            "det-2",
            "rule-cred",
            "Credential Access Rule",
            "TA0006",
            "Credential Access",
            "T1110.001",
            "WKSTN-1",
            "user-a",
            300,
            ["evt-2"],
        ),
    ]
    engine = _engine()
    incidents = engine.correlate(alerts)
    assert len(incidents) == 1, (
        f"Expected 1 incident (out of order), got {len(incidents)}"
    )


def test_idempotent_re_run() -> None:
    """Same alerts evaluated twice -> same incidents (deterministic/idempotent)."""
    alerts = [
        _make_alert(
            "det-1",
            "rule-discovery",
            "Discovery Rule",
            "TA0007",
            "Discovery",
            "T1087",
            "WKSTN-1",
            "user-a",
            0,
            ["evt-1"],
        ),
        _make_alert(
            "det-2",
            "rule-cred",
            "Credential Access Rule",
            "TA0006",
            "Credential Access",
            "T1110.001",
            "WKSTN-1",
            "user-a",
            60,
            ["evt-2"],
        ),
        _make_alert(
            "det-3",
            "rule-defimp",
            "Defense Impairment Rule",
            "TA0112",
            "Defense Impairment",
            "T1685",
            "WKSTN-1",
            "user-a",
            120,
            ["evt-3"],
        ),
    ]
    engine = _engine()
    incidents1 = engine.correlate(alerts)
    incidents2 = engine.correlate(alerts)
    assert incidents1 == incidents2, (
        "Re-running correlation should produce identical results"
    )
    assert len(incidents1) == 1
