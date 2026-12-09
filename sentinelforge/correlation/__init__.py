"""Correlation package for SentinelForge AI.

Post-detection layer that groups detection alerts into multi-tactic
incidents without altering detection rule behavior or thresholds.
"""

from sentinelforge.correlation.engine import (
    CorrelatedIncident,
    CorrelationEngine,
    _alert_host,
    _alert_timestamp,
    _alert_tactic,
    _parse_timestamp,
)

__all__ = [
    "CorrelatedIncident",
    "CorrelationEngine",
    "_alert_host",
    "_alert_timestamp",
    "_alert_tactic",
    "_parse_timestamp",
]
