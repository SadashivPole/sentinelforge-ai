"""Tests for the new read-only MCP tools (incidents + tactic coverage).

Uses a synthetic temporary SQLite database so these tests never touch real
project data. Exercises the actual MCP handler methods directly.
"""

from __future__ import annotations

import json
import sqlite3
import tempfile
from pathlib import Path

import pytest

_TMPDIR_KWARGS = {"ignore_cleanup_errors": True}


def _create_synthetic_db(path: Path) -> None:
    """Create a minimal DB with incidents and alert metadata for MCP tests."""
    conn = sqlite3.connect(path)
    try:
        conn.execute(
            """
            CREATE TABLE schema_metadata (
                key   TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
            """
        )
        conn.execute(
            "INSERT INTO schema_metadata (key, value) VALUES ('schema_version', '3')"
        )
        conn.execute(
            """
            CREATE TABLE events (
                event_id TEXT PRIMARY KEY,
                timestamp TEXT,
                source TEXT NOT NULL,
                raw TEXT NOT NULL,
                event_type TEXT,
                user TEXT,
                host TEXT,
                ingested_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE detections (
                detection_id TEXT PRIMARY KEY,
                rule_id TEXT NOT NULL,
                rule_name TEXT NOT NULL,
                tactic TEXT,
                severity TEXT NOT NULL,
                triggered_at TEXT NOT NULL,
                evidence_count INTEGER NOT NULL DEFAULT 0,
                raw_payload TEXT NOT NULL,
                description TEXT,
                host TEXT,
                metadata TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE incidents (
                incident_id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                correlation_rationale TEXT NOT NULL,
                severity TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'open',
                hosts_json TEXT NOT NULL DEFAULT '[]',
                users_json TEXT NOT NULL DEFAULT '[]',
                source_addresses_json TEXT NOT NULL DEFAULT '[]',
                destination_addresses_json TEXT NOT NULL DEFAULT '[]',
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                evidence_complete INTEGER NOT NULL DEFAULT 0,
                related_alert_count INTEGER NOT NULL DEFAULT 0,
                related_event_count INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE incident_alerts (
                incident_id TEXT NOT NULL,
                detection_id TEXT NOT NULL,
                PRIMARY KEY (incident_id, detection_id)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE incident_events (
                incident_id TEXT NOT NULL,
                event_id TEXT NOT NULL,
                PRIMARY KEY (incident_id, event_id)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE alerts_metadata (
                alert_id TEXT PRIMARY KEY,
                metadata_json TEXT NOT NULL DEFAULT '{}'
            )
            """
        )
        # Insert one multi-tactic incident on HOST-1 with 3 tactic alerts.
        now = "2025-07-01T10:00:00Z"
        conn.execute(
            "INSERT INTO incidents VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "INC-001",
                "Multi-tactic incident on HOST-1",
                "Correlated TA0007, TA0011, TA0005 on HOST-1 within 15 minutes",
                "high",
                "open",
                json.dumps(["HOST-1"]),
                json.dumps(["user-a"]),
                json.dumps(["10.0.0.99"]),
                json.dumps(["10.0.0.1"]),
                now,
                now,
                1,
                3,
                4,
                now,
                now,
            ),
        )
        conn.execute(
            "INSERT INTO incident_alerts VALUES ('INC-001', 'DET-1')"
        )
        conn.execute(
            "INSERT INTO incident_alerts VALUES ('INC-001', 'DET-2')"
        )
        conn.execute(
            "INSERT INTO incident_alerts VALUES ('INC-001', 'DET-3')"
        )
        conn.execute(
            "INSERT INTO incident_events VALUES ('INC-001', 'EVT-1')"
        )
        conn.execute(
            "INSERT INTO incident_events VALUES ('INC-001', 'EVT-2')"
        )
        # Insert alert metadata with tactic info for tactic coverage.
        for aid, tactic, tactic_name, ts in [
            ("DET-1", "TA0007", "Discovery", "2025-07-01T09:50:00Z"),
            ("DET-2", "TA0011", "Command and Control", "2025-07-01T09:55:00Z"),
            ("DET-3", "TA0005", "Defense Evasion", "2025-07-01T10:00:00Z"),
        ]:
            conn.execute(
                "INSERT INTO detections VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    aid,
                    "rule-" + aid[-1],
                    "Rule " + aid[-1],
                    tactic,
                    "medium",
                    ts,
                    0,
                    json.dumps({}),
                    "desc",
                    "HOST-1",
                    json.dumps({
                        "mitre_attack_tactic_id": tactic,
                        "mitre_attack_tactic": tactic_name,
                        "mitre_attack_technique_id": "T1000",
                    }),
                ),
            )
        conn.commit()
    finally:
        conn.close()


def _parse_mcp_result(result) -> dict:
    import json as _json

    return _json.loads(result.content[0].text)


def test_mcp_list_incidents_returns_incidents() -> None:
    """sentinelforge_list_incidents returns the seeded incident."""
    with tempfile.TemporaryDirectory(**_TMPDIR_KWARGS) as tmp:
        db_path = Path(tmp) / "soc.db"
        _create_synthetic_db(db_path)
        from sentinelforge.analyst.mcp_server import AnalystMCPServer

        server = AnalystMCPServer(str(db_path))
        result = server._list_incidents({})
        data = _parse_mcp_result(result)
        assert data.get("tool") == "sentinelforge_list_incidents", data
        assert data["returned"] == 1, data
        inc = data["incidents"][0]
        assert inc["incident_id"] == "INC-001"
        assert inc["title"] == "Multi-tactic incident on HOST-1"
        assert inc["severity"] == "high"
        assert "HOST-1" in inc["hosts"]
        assert len(inc["related_alert_ids"]) == 3
        print("  MCP sentinelforge_list_incidents: OK")


def test_mcp_list_incidents_pagination() -> None:
    """sentinelforge_list_incidents respects limit/offset pagination."""
    with tempfile.TemporaryDirectory(**_TMPDIR_KWARGS) as tmp:
        db_path = Path(tmp) / "soc.db"
        _create_synthetic_db(db_path)
        from sentinelforge.analyst.mcp_server import AnalystMCPServer

        server = AnalystMCPServer(str(db_path))
        result = server._list_incidents({"limit": 1, "offset": 0})
        data = _parse_mcp_result(result)
        assert data["pagination"]["limit"] == 1
        assert data["returned"] == 1
        print("  MCP sentinelforge_list_incidents pagination: OK")


def test_mcp_get_incident_returns_detail() -> None:
    """sentinelforge_get_incident returns full incident detail by ID."""
    with tempfile.TemporaryDirectory(**_TMPDIR_KWARGS) as tmp:
        db_path = Path(tmp) / "soc.db"
        _create_synthetic_db(db_path)
        from sentinelforge.analyst.mcp_server import AnalystMCPServer

        server = AnalystMCPServer(str(db_path))
        result = server._get_incident({"incident_id": "INC-001"})
        data = _parse_mcp_result(result)
        assert data.get("tool") == "sentinelforge_get_incident", data
        inc = data["incident"]
        assert inc["incident_id"] == "INC-001"
        assert inc["severity"] == "high"
        assert inc["related_alert_ids"] == ["DET-1", "DET-2", "DET-3"]
        assert inc["related_event_ids"] == ["EVT-1", "EVT-2"]
        print("  MCP sentinelforge_get_incident: OK")


def test_mcp_get_incident_not_found() -> None:
    """sentinelforge_get_incident returns a clean not-found error."""
    with tempfile.TemporaryDirectory(**_TMPDIR_KWARGS) as tmp:
        db_path = Path(tmp) / "soc.db"
        _create_synthetic_db(db_path)
        from sentinelforge.analyst.mcp_server import AnalystMCPServer

        server = AnalystMCPServer(str(db_path))
        result = server._get_incident({"incident_id": "INC-NOPE"})
        data = _parse_mcp_result(result)
        assert "error" in data, data
        assert data["error"]["code"] == "not_found", data
        print("  MCP sentinelforge_get_incident not-found: OK")


def test_mcp_get_incident_missing_id() -> None:
    """sentinelforge_get_incident errors when incident_id is missing."""
    with tempfile.TemporaryDirectory(**_TMPDIR_KWARGS) as tmp:
        db_path = Path(tmp) / "soc.db"
        _create_synthetic_db(db_path)
        from sentinelforge.analyst.mcp_server import AnalystMCPServer

        server = AnalystMCPServer(str(db_path))
        result = server._get_incident({})
        data = _parse_mcp_result(result)
        assert "error" in data, data
        assert data["error"]["code"] == "bad_input", data
        print("  MCP sentinelforge_get_incident missing-id: OK")


def test_mcp_tactic_coverage_returns_tactics() -> None:
    """sentinelforge_tactic_coverage aggregates tactics per host."""
    with tempfile.TemporaryDirectory(**_TMPDIR_KWARGS) as tmp:
        db_path = Path(tmp) / "soc.db"
        _create_synthetic_db(db_path)
        from sentinelforge.analyst.mcp_server import AnalystMCPServer

        server = AnalystMCPServer(str(db_path))
        result = server._tactic_coverage({"host": "HOST-1"})
        data = _parse_mcp_result(result)
        assert data.get("tool") == "sentinelforge_tactic_coverage", data
        assert data["host"] == "HOST-1"
        assert data["tactic_count"] == 3, data
        tactic_ids = {t["tactic_id"] for t in data["tactics"]}
        assert tactic_ids == {"TA0007", "TA0011", "TA0005"}, tactic_ids
        print("  MCP sentinelforge_tactic_coverage: OK")


def test_mcp_tactic_coverage_empty_for_unknown_host() -> None:
    """sentinelforge_tactic_coverage returns empty (not error) for unknown host."""
    with tempfile.TemporaryDirectory(**_TMPDIR_KWARGS) as tmp:
        db_path = Path(tmp) / "soc.db"
        _create_synthetic_db(db_path)
        from sentinelforge.analyst.mcp_server import AnalystMCPServer

        server = AnalystMCPServer(str(db_path))
        result = server._tactic_coverage({"host": "NO-SUCH-HOST"})
        data = _parse_mcp_result(result)
        assert data.get("tool") == "sentinelforge_tactic_coverage", data
        assert data["tactic_count"] == 0, data
        assert data["tactics"] == [], data
        print("  MCP sentinelforge_tactic_coverage empty-host: OK")


def test_mcp_tactic_coverage_missing_host() -> None:
    """sentinelforge_tactic_coverage errors when host is missing."""
    with tempfile.TemporaryDirectory(**_TMPDIR_KWARGS) as tmp:
        db_path = Path(tmp) / "soc.db"
        _create_synthetic_db(db_path)
        from sentinelforge.analyst.mcp_server import AnalystMCPServer

        server = AnalystMCPServer(str(db_path))
        result = server._tactic_coverage({})
        data = _parse_mcp_result(result)
        assert "error" in data, data
        assert data["error"]["code"] == "bad_input", data
        print("  MCP sentinelforge_tactic_coverage missing-host: OK")
