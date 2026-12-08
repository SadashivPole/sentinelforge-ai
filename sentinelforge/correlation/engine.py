"""Correlation engine for SentinelForge AI.

Takes detection alerts (``DetectionResult`` objects) and raises correlated
incidents when alerts from at least ``min_tactics`` distinct ATT&CK tactics
occur on the same host within a configurable time window.

This is a post-detection layer: it does not alter detection rule behavior or
thresholds, and it never invents evidence. Every incident cites the exact
detection IDs and event IDs it is built from.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
import hashlib

from sentinelforge.detection.base import DetectionResult


def _parse_timestamp(value: str | None) -> datetime | None:
    """Parse an ISO-8601 UTC timestamp; return None when unparseable."""
    if not value:
        return None
    text = value.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt


def _alert_host(alert: DetectionResult) -> str | None:
    """Return the host for an alert, preferring metadata then evidence."""
    if alert.metadata and alert.metadata.get("host"):
        return alert.metadata["host"]
    for ev in alert.evidence:
        if ev.host:
            return ev.host
    return None


def _alert_timestamp(alert: DetectionResult) -> datetime | None:
    """Return the earliest evidence timestamp for an alert."""
    best: datetime | None = None
    for ev in alert.evidence:
        ts = _parse_timestamp(ev.timestamp)
        if ts is None:
            continue
        if best is None or ts < best:
            best = ts
    return best


def _alert_tactic(alert: DetectionResult) -> str | None:
    """Return the ATT&CK tactic ID for an alert, or None."""
    if not alert.metadata:
        return None
    return alert.metadata.get("mitre_attack_tactic_id")


def _incident_id(alert_ids: list[str]) -> str:
    """Deterministic incident ID from sorted alert IDs."""
    joined = "|".join(alert_ids)
    return "inc-" + hashlib.sha256(joined.encode("utf-8")).hexdigest()[:16]


@dataclass
class CorrelatedIncident:
    """A correlated grouping of related detection alerts."""

    incident_id: str
    title: str
    correlation_rationale: str
    severity: str = "high"
    hosts: list[str] = field(default_factory=list)
    users: list[str] = field(default_factory=list)
    source_addresses: list[str] = field(default_factory=list)
    destination_addresses: list[str] = field(default_factory=list)
    first_seen: str = ""
    last_seen: str = ""
    evidence_complete: bool = False
    related_alert_count: int = 0
    related_event_count: int = 0
    related_alert_ids: list[str] = field(default_factory=list)
    related_event_ids: list[str] = field(default_factory=list)


class CorrelationEngine:
    """Correlates detection alerts into multi-tactic incidents.

    Groups alerts by host, then applies a sliding time window: within each
    host group, consecutive alerts whose first-to-last span stays inside
    ``window_seconds`` form a cluster. A cluster becomes an incident when it
    contains alerts from at least ``min_tactics`` distinct ATT&CK tactics.

    Two-tactic clusters, single-tactic alert storms, and multi-tactic
    activity split across hosts do not produce incidents.
    """

    def __init__(
        self,
        window_seconds: int = 900,  # 15 minutes
        min_tactics: int = 3,
    ) -> None:
        self.window_seconds = window_seconds
        self.min_tactics = min_tactics

    def correlate(
        self, alerts: list[DetectionResult]
    ) -> list[CorrelatedIncident]:
        """Correlate alerts into incidents.

        Returns incidents sorted by first_seen (deterministic). Each alert
        belongs to at most one cluster, so the same alerts evaluated twice
        produce exactly the same incidents.
        """
        # Keep only alerts with a tactic mapping and a parseable timestamp.
        tactic_alerts: list[tuple[DetectionResult, datetime, str]] = []
        for alert in alerts:
            tactic = _alert_tactic(alert)
            ts = _alert_timestamp(alert)
            if tactic is None or ts is None:
                continue
            tactic_alerts.append((alert, ts, tactic))

        if not tactic_alerts:
            return []

        # Group by host.
        by_host: dict[str, list[tuple[DetectionResult, datetime, str]]] = {}
        for alert, ts, tactic in tactic_alerts:
            host = _alert_host(alert) or "<unknown>"
            by_host.setdefault(host, []).append((alert, ts, tactic))

        incidents: list[CorrelatedIncident] = []
        for host, group in by_host.items():
            group.sort(key=lambda item: item[1])
            incidents.extend(self._cluster_host(group, host))

        # Deterministic ordering.
        incidents.sort(key=lambda inc: (inc.first_seen, inc.incident_id))
        return incidents

    def _cluster_host(
        self,
        group: list[tuple[DetectionResult, datetime, str]],
        host: str,
    ) -> list[CorrelatedIncident]:
        """Split one host's alert group into time-window clusters and emit
        incidents for clusters with >= min_tactics distinct tactics."""
        incidents: list[CorrelatedIncident] = []
        n = len(group)
        i = 0
        while i < n:
            cluster_start = i
            cluster_start_ts = group[i][1]
            cluster_end_ts = group[i][1]
            j = i + 1
            # Extend while the cluster span stays within the window.
            while j < n and (
                group[j][1] - cluster_start_ts
            ).total_seconds() <= self.window_seconds:
                cluster_end_ts = group[j][1]
                j += 1

            cluster = group[i:j]
            distinct_tactics = {tactic for _, _, tactic in cluster}
            if len(distinct_tactics) >= self.min_tactics:
                incidents.append(
                    self._build_incident(cluster, host)
                )

            i = j  # advance past this cluster (no overlap)

        return incidents

    def _build_incident(
        self,
        cluster: list[tuple[DetectionResult, datetime, str]],
        host: str,
    ) -> CorrelatedIncident:
        """Build a CorrelatedIncident from one cluster."""
        alert_ids: list[str] = []
        event_ids: set[str] = set()
        users: set[str] = set()
        source_addresses: set[str] = set()
        tactics: set[str] = set()
        timestamps: list[datetime] = []

        for alert, ts, tactic in cluster:
            alert_ids.append(alert.detection_id)
            tactics.add(tactic)
            timestamps.append(ts)
            for ev in alert.evidence:
                event_ids.add(ev.event_id)
                if ev.user:
                    users.add(ev.user)
                if ev.source_address:
                    source_addresses.add(ev.source_address)

        first_seen = min(timestamps)
        last_seen = max(timestamps)

        tactic_list = sorted(tactics)
        title = (
            f"Multi-tactic activity on {host}: "
            f"{len(tactic_list)} tactics ({', '.join(tactic_list)})"
        )
        rationale = (
            f"{len(cluster)} detection alerts from "
            f"{len(tactic_list)} distinct ATT&CK tactics "
            f"({', '.join(tactic_list)}) occurred on host {host} "
            f"between {first_seen.isoformat()} and {last_seen.isoformat()}. "
            "Correlation does not imply causation."
        )

        return CorrelatedIncident(
            incident_id=_incident_id(sorted(alert_ids)),
            title=title,
            correlation_rationale=rationale,
            severity="high",
            hosts=[host],
            users=sorted(users),
            source_addresses=sorted(source_addresses),
            first_seen=first_seen.isoformat(),
            last_seen=last_seen.isoformat(),
            evidence_complete=True,
            related_alert_count=len(alert_ids),
            related_event_count=len(event_ids),
            related_alert_ids=sorted(alert_ids),
            related_event_ids=sorted(event_ids),
        )
