"""Workstream B — development-only detection parameter experiments.

Experiments (development-only datasets, never data/generated/):
1. Alternative thresholds — password_spray username_threshold / attempt_threshold,
   powershell indicator-weight threshold.
2. Alternative time windows — password_spray window_seconds,
   processtree file_activity_window_seconds.
3. Per-source fallback — rules' behavior when source_address / username / host
   are missing (None grouping keys).
4. Singleton handling — single events below threshold must not alert.

Defaults are NEVER changed. failed_login_threshold=5 and
failed_login_window_seconds=300 remain frozen. Any proposed default change
requires explicit approval.

All events are synthetic and live under data/p5_1_dev/.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from sentinelforge.detection.failed_logins import FailedLoginBurstRule
from sentinelforge.detection.password_spray import PasswordSprayRule
from sentinelforge.detection.powershell import SuspiciousPowerShellRule
from sentinelforge.detection.processtree import SuspiciousProcessTreeRule
from sentinelforge.ingestion.normalizer import NormalizedEvent, ProcessInfo

DEV_DIR = Path("data/p5_1_dev")
START = datetime(2026, 2, 1, tzinfo=UTC)


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _raw(
    event_id: str,
    ts: str,
    event_type: str,
    user: str,
    host: str,
    source: str,
    process: dict | None = None,
    authentication: dict | None = None,
    extra: dict | None = None,
) -> dict:
    ev: dict[str, Any] = {
        "event_id": event_id,
        "timestamp": ts,
        "event_type": event_type,
        "user": user,
        "host": host,
        "source": source,
    }
    if process is not None:
        ev["process"] = process
    if authentication is not None:
        ev["authentication"] = authentication
    if extra:
        ev.update(extra)
    return ev


def _norm(raw: dict) -> NormalizedEvent:
    auth = raw.get("authentication")
    proc = raw.get("process")
    return NormalizedEvent(
        event_id=raw["event_id"],
        timestamp=raw["timestamp"],
        source=raw["source"],
        raw=raw,
        event_type=raw["event_type"],
        user=raw["user"],
        host=raw["host"],
        process=ProcessInfo(
            name=(proc or {}).get("name"),
            command_line=(proc or {}).get("command_line"),
            ppid=(proc or {}).get("ppid"),
            pid=(proc or {}).get("pid"),
            user=raw["user"],
        )
        if proc
        else None,
        authentication=type(
            "Auth",
            (),
            {
                "outcome": (auth or {}).get("outcome"),
                "method": (auth or {}).get("method"),
                "username": (auth or {}).get("username"),
                "source_address": (auth or {}).get("source_address"),
            },
        )()
        if auth
        else None,
    )


# ---------------------------------------------------------------------------
# Synthetic dev-only event fixtures
# ---------------------------------------------------------------------------


def brute_furst_events() -> list[dict]:
    """5 rapid failures from one source to one user -> should alert at
    threshold=5, window=300 (frozen defaults)."""
    evs = []
    for i in range(5):
        evs.append(
            _raw(
                f"bf-{i:03d}",
                _iso(START + timedelta(seconds=i * 10)),
                "auth.login.failed",
                "alice",
                "WKSTN-01",
                "linux_auth",
                authentication={
                    "outcome": "failure",
                    "method": "ssh",
                    "username": "alice",
                    "source_address": "198.51.100.10",
                },
            )
        )
    return evs


def below_threshold_events(count: int) -> list[dict]:
    """`count` rapid failures (count < 5) -> singleton/below-threshold, no alert."""
    evs = []
    for i in range(count):
        evs.append(
            _raw(
                f"sub-{i:03d}",
                _iso(START + timedelta(seconds=i * 10)),
                "auth.login.failed",
                "bob",
                "WKSTN-02",
                "linux_auth",
                authentication={
                    "outcome": "failure",
                    "method": "ssh",
                    "username": "bob",
                    "source_address": "198.51.100.20",
                },
            )
        )
    return evs


def password_spray_events() -> list[dict]:
    """One source, 4 distinct usernames, 4 attempts within 3600s -> alerts at
    username_threshold=3, attempt_threshold=3."""
    users = ["alice", "bob", "carol", "dave"]
    evs = []
    for i, u in enumerate(users):
        evs.append(
            _raw(
                f"ps-{i:03d}",
                _iso(START + timedelta(seconds=i * 60)),
                "auth.login.failed",
                u,
                "WKSTN-03",
                "linux_auth",
                authentication={
                    "outcome": "failure",
                    "method": "ssh",
                    "username": u,
                    "source_address": "198.51.100.30",
                },
            )
        )
    return evs


def password_spray_sparse_events() -> list[dict]:
    """One source, 4 distinct usernames spaced 200s apart (span 600s) ->
    no 300s window contains 3+ users; alerts only at wide windows."""
    users = ["alice", "bob", "carol", "dave"]
    evs = []
    for i, u in enumerate(users):
        evs.append(
            _raw(
                f"pss-{i:03d}",
                _iso(START + timedelta(seconds=i * 200)),
                "auth.login.failed",
                u,
                "WKSTN-03",
                "linux_auth",
                authentication={
                    "outcome": "failure",
                    "method": "ssh",
                    "username": u,
                    "source_address": "198.51.100.30",
                },
            )
        )
    return evs


def missing_fields_events() -> list[dict]:
    """Failures with missing source_address / username / host (per-source
    fallback: None grouping keys must not crash or drop events)."""
    evs = []
    for i in range(5):
        evs.append(
            _raw(
                f"mf-{i:03d}",
                _iso(START + timedelta(seconds=i * 10)),
                "auth.login.failed",
                "eve",
                "WKSTN-04",
                "linux_auth",
                authentication={
                    "outcome": "failure",
                    "method": "ssh",
                    "username": None,
                    "source_address": None,
                },
            )
        )
    return evs


def suspicious_ps_events() -> list[dict]:
    """PowerShell with execution-policy bypass (weight 6) -> alerts at
    threshold=4."""
    return [
        _raw(
            "psh-001",
            _iso(START),
            "process.create",
            "alice",
            "WKSTN-01",
            "jsonl",
            process={
                "name": "powershell.exe",
                "path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "command_line": "powershell.exe -ExecutionPolicy Bypass -File payload.ps1",
            },
        )
    ]


def benign_ps_events() -> list[dict]:
    """Plain Get-Process -> no alert at any threshold."""
    return [
        _raw(
            "psh-benign",
            _iso(START),
            "process.create",
            "bob",
            "WKSTN-02",
            "jsonl",
            process={
                "name": "powershell.exe",
                "path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "command_line": "powershell.exe -Command Get-Process",
            },
        )
    ]


def word_ps_events() -> list[dict]:
    """Word spawning PowerShell -> processtree alert (base relationship)."""
    parent = _raw(
        "w-001",
        _iso(START),
        "process.create",
        "alice",
        "WKSTN-01",
        "jsonl",
        process={
            "name": "WINWORD.EXE",
            "command_line": "WINWORD.EXE /file x.docx",
            "ppid": 100,
            "pid": 100,
        },
    )
    child = _raw(
        "w-002",
        _iso(START + timedelta(seconds=10)),
        "process.create",
        "alice",
        "WKSTN-01",
        "jsonl",
        process={
            "name": "powershell.exe",
            "command_line": "powershell.exe -ExecutionPolicy Bypass -File payload.ps1",
            "ppid": 100,
            "pid": 200,
        },
    )
    return [parent, child]


def word_file_ps_events() -> list[dict]:
    """Word downloads payload.ps1 (file activity), then Word spawns
    PowerShell executing it -> T1204.002 attribution when within window."""
    file_event = _raw(
        "wf-001",
        _iso(START),
        "file.download",
        "alice",
        "WKSTN-01",
        "jsonl",
        process={
            "name": "WINWORD.EXE",
            "command_line": "WINWORD.EXE /file C:\\payload.ps1",
            "ppid": 100,
            "pid": 100,
        },
        extra={"FileName": "C:\\payload.ps1"},
    )
    parent = _raw(
        "wf-002",
        _iso(START + timedelta(seconds=10)),
        "process.create",
        "alice",
        "WKSTN-01",
        "jsonl",
        process={
            "name": "WINWORD.EXE",
            "command_line": "WINWORD.EXE /file C:\\payload.ps1",
            "ppid": 100,
            "pid": 100,
        },
    )
    child = _raw(
        "wf-003",
        _iso(START + timedelta(seconds=20)),
        "process.create",
        "alice",
        "WKSTN-01",
        "jsonl",
        process={
            "name": "powershell.exe",
            "command_line": "powershell.exe -ExecutionPolicy Bypass -File C:\\payload.ps1",
            "ppid": 100,
            "pid": 200,
        },
    )
    return [file_event, parent, child]


# ---------------------------------------------------------------------------
# Experiment runner
# ---------------------------------------------------------------------------


def count_alerts(rule, events: list[NormalizedEvent]) -> int:
    return len(rule.evaluate(events))


def _has_t1204(rule, events: list[NormalizedEvent]) -> bool:
    """True when any alert carries T1204 / T1204.002 attribution metadata."""
    for r in rule.evaluate(events):
        if r.metadata.get("mitre_attack_technique") == "T1204":
            return True
    return False


def main() -> int:
    DEV_DIR.mkdir(parents=True, exist_ok=True)

    bf = [_norm(e) for e in brute_furst_events()]
    sub = [_norm(e) for e in below_threshold_events(4)]
    ps_spray = [_norm(e) for e in password_spray_events()]
    ps_sparse = [_norm(e) for e in password_spray_sparse_events()]
    mf = [_norm(e) for e in missing_fields_events()]
    psh_susp = [_norm(e) for e in suspicious_ps_events()]
    psh_benign = [_norm(e) for e in benign_ps_events()]
    wps = [_norm(e) for e in word_ps_events()]
    wfp = [_norm(e) for e in word_file_ps_events()]

    findings: list[str] = []

    # 1. Alternative thresholds ---------------------------------------------
    # Frozen failed_login defaults: threshold=5, window=300 (never changed).
    fl_default = FailedLoginBurstRule()  # threshold=5, window=300
    findings.append(
        "FROZEN failed_login_burst (threshold=5, window=300): "
        f"5-failure burst -> {count_alerts(fl_default, bf)} alert "
        f"(expected 1); 4-failure sub-threshold -> {count_alerts(fl_default, sub)} alert "
        f"(expected 0)."
    )
    # Experiment: alternative threshold on a dev-only rule instance (not default).
    fl_alt = FailedLoginBurstRule(threshold=3, window_seconds=300)
    findings.append(
        "EXPERIMENT failed_login_burst threshold=3 (dev-only, default unchanged): "
        f"4-failure sub-threshold-at-5 -> {count_alerts(fl_alt, sub)} alert "
        f"(expected 1 at threshold 3)."
    )

    # 2. Alternative time windows -------------------------------------------
    ps_default = PasswordSprayRule()  # username_threshold=3, attempt=3, window=3600
    findings.append(
        "DEFAULT password_spray (user=3, attempt=3, window=3600): "
        f"4-user spray (1-min spaced) -> {count_alerts(ps_default, ps_spray)} alert "
        f"(expected 1)."
    )
    # Sparse spray: 4 users over 600s. A 300s window holds at most 2 users.
    ps_narrow = PasswordSprayRule(window_seconds=300)
    findings.append(
        "EXPERIMENT password_spray window=300s sparse (dev-only): "
        f"4-user spray over 600s -> {count_alerts(ps_narrow, ps_sparse)} alert "
        f"(expected 0; no 300s window reaches username_threshold=3)."
    )
    ps_wide = PasswordSprayRule(window_seconds=7200)
    findings.append(
        "EXPERIMENT password_spray window=7200s (dev-only): "
        f"4-user spray -> {count_alerts(ps_wide, ps_spray)} alert (expected 1)."
    )

    # Powershell threshold sweep (dev-only instances).
    for thr in (4, 6, 8):
        psh = SuspiciousPowerShellRule(threshold=thr)
        findings.append(
            f"EXPERIMENT powershell threshold={thr} (dev-only): "
            f"bypass(weight6) -> {count_alerts(psh, psh_susp)} alert, "
            f"benign Get-Process -> {count_alerts(psh, psh_benign)} alert "
            f"(expected benign=0 at all thresholds)."
        )

    # 3. Per-source fallback (missing fields) -------------------------------
    findings.append(
        "PER-SOURCE FALLBACK failed_login_burst (5 events, all fields None): "
        f"{count_alerts(fl_default, mf)} alert "
        f"(must not crash; groups on None keys)."
    )
    findings.append(
        "PER-SOURCE FALLBACK password_spray (missing fields): "
        f"{count_alerts(ps_default, mf)} alert (must not crash)."
    )

    # 4. Singleton handling -------------------------------------------------
    singleton = [bf[0]]  # one failure, below threshold
    findings.append(
        "SINGLETON failed_login_burst (1 failure): "
        f"{count_alerts(fl_default, singleton)} alert (expected 0)."
    )
    singleton_ps = [psh_susp[0]]  # single suspicious PS event
    findings.append(
        "SINGLETON powershell bypass (1 event, weight 6): "
        f"{count_alerts(SuspiciousPowerShellRule(threshold=4), singleton_ps)} alert "
        f"(expected 1 — one qualifying event still alerts)."
    )

    # 5. Processtree window -------------------------------------------------
    pt_default = SuspiciousProcessTreeRule()  # file_activity_window_seconds=300
    pt_narrow = SuspiciousProcessTreeRule(file_activity_window_seconds=5)
    findings.append(
        f"DEFAULT processtree (file_activity_window={pt_default.file_activity_window_seconds}s): "
        f"Word->PowerShell -> {count_alerts(pt_default, wps)} alert (expected 1)."
    )
    findings.append(
        f"EXPERIMENT processtree file_activity_window=5s (dev-only): "
        f"Word->PowerShell base alert -> {count_alerts(pt_narrow, wps)} alert "
        f"(expected 1; window only gates T1204 attribution, not base alert)."
    )
    findings.append(
        f"DEFAULT processtree file+proc within 300s -> T1204 metadata: "
        f"{_has_t1204(pt_default, wfp)} (expected True)."
    )
    findings.append(
        f"EXPERIMENT processtree file+proc 20s apart, window=5s -> T1204 metadata: "
        f"{_has_t1204(pt_narrow, wfp)} (expected False; outside 5s window)."
    )

    out_path = DEV_DIR / "workstream_b_experiments.json"
    out_path.write_text("\n".join(findings) + "\n", encoding="utf-8")

    print("=== WORKSTREAM B EXPERIMENTS (dev-only, defaults unchanged) ===")
    for f in findings:
        print(f"- {f}")
    print(f"\nArtifact written to {out_path}")
    print("failed_login_threshold=5 and failed_login_window_seconds=300 remain FROZEN.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
