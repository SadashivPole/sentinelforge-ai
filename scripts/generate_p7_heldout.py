#!/usr/bin/env python3
"""Generate held-out evaluation dataset (data/p7_heldout/).

Uses seed 7742, different hosts/users/timing from all other datasets
(seed 42 generated set, seed 999 p6_heldout set, 54-event independent set).
Never consulted during rule changes; scoring happens only at the end.

Produces:
  data/p7_heldout/events.jsonl          - all held-out events
  data/p7_heldout/ground_truth.json     - per-event classification labels
  data/p7_heldout/README.md             - seed, size, composition, hashes

Scenario design (Prompt 3):
  SUSPICIOUS:
    S1 - Automated discovery burst (powershell parent): 5 distinct discovery
         commands in ~60 seconds -> Rule A fires.
    S2 - Automated discovery burst (cmd parent): 5 distinct discovery commands
         in ~90 seconds, different command set/ordering -> Rule A fires.
    S3 - Multi-tactic host (3 tactics in 15 min): discovery burst + failed
         login burst + disable defender -> should correlate.
  BENIGN:
    S4 - Human-paced discovery: same commands as S1 but spaced >60s apart ->
         must NOT fire Rule A.
    S5 - Admin maintenance script running several discovery commands ->
         labeled benign (honest FP if rule fires; tests rule restraint).
  UNLABELED (for correlation scoring):
    S6 - Two-tactic scenario (discovery + credential access on one host) ->
         must NOT correlate (only 2 tactics).
    S7 - Multi-tactic across 2 hosts (discovery+cred access on host A,
         defense impairment on host B) -> must NOT correlate (split hosts).
    S8 - Alert storm of one tactic (many discovery bursts on one host, all
         T1087) -> must NOT correlate (only 1 tactic).
"""

from __future__ import annotations

import hashlib
import json
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path

SEED = 7742
random.seed(SEED)

OUT_DIR = Path(__file__).resolve().parents[1] / "data" / "p7_heldout"
OUT_DIR.mkdir(parents=True, exist_ok=True)

BASE = datetime(2025, 7, 1, 8, 0, 0, tzinfo=UTC)

HOSTS = [
    "WKSTN-90", "WKSTN-91", "WKSTN-92",
    "SRV-90", "SRV-91", "LAPTOP-90",
    "DC-90", "SRV-92",
]
USERS = [
    "heldout-apa", "heldout-bob", "heldout-cal",
    "heldout-dia", "heldout-efa", "heldout-gab",
    "heldout-hal", "heldout-iva",
]

events: list[dict] = []
ground_truth: list[dict] = []

event_counter = 0


def add_event(
    event_type: str,
    host: str,
    offset_seconds: int,
    user: str | None = None,
    process: dict | None = None,
    network: dict | None = None,
    authentication: dict | None = None,
    classification: str | None = None,
    scenario_id: str | None = None,
    expected_detection_categories: list[str] | None = None,
    explanation: str | None = None,
) -> None:
    global event_counter
    event_counter += 1
    ts = BASE + timedelta(seconds=offset_seconds)
    raw: dict = {
        "event_id": f"p7-{event_counter:06d}",
        "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "event_type": event_type,
        "host": host,
        "user": user,
        "source": "jsonl",
    }
    if process is not None:
        raw["process"] = process
    if network is not None:
        raw["network"] = network
    if authentication is not None:
        raw["authentication"] = authentication
    events.append(raw)
    ground_truth.append(
        {
            "event_id": raw["event_id"],
            "classification": classification or "unlabeled",
            "scenario_id": scenario_id,
            "expected_detection_categories": expected_detection_categories or [],
            "expected_severity": None,
            "explanation": explanation
            or "Held-out evaluation event; ground truth unknown at rule-change time.",
            "event_type": event_type,
        }
    )


# ---------------------------------------------------------------------------
# S1 - Suspicious: automated discovery burst (powershell parent)
# 5 distinct discovery commands in ~60 seconds -> Rule A fires.
# ---------------------------------------------------------------------------
S1_HOST = "WKSTN-90"
S1_USER = "heldout-apa"
S1_PARENT_PID = 41100
S1_PARENT_GUID = "{11111111-1111-1111-1111-111111111111}"
S1_CMDS = [
    ("whoami", "whoami"),
    ("net user", "net user /domain"),
    ("systeminfo", "systeminfo"),
    ("netstat", "netstat -ano"),
    ("net view", "net view \\\\server"),
]
t0 = 300
for i, (name, cmd) in enumerate(S1_CMDS):
    add_event(
        "process.create",
        S1_HOST,
        t0 + i * 12,
        user=S1_USER,
        process={
            "name": "powershell.exe",
            "path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "pid": 41200 + i,
            "ppid": S1_PARENT_PID,
            "process_guid": "{22222222-%04d-2222-2222-222222222222}" % i,
            "parent_process_guid": S1_PARENT_GUID,
            "command_line": "powershell.exe -Command %s" % cmd,
            "user": S1_USER,
        },
        classification="suspicious",
        scenario_id="p7-s1-auto-discovery-burst",
        expected_detection_categories=["automated_discovery_burst"],
        explanation="Scripted discovery burst from powershell parent; 5 distinct commands in 48s.",
    )

# ---------------------------------------------------------------------------
# S2 - Suspicious: automated discovery burst (cmd parent)
# 5 distinct discovery commands in ~90 seconds, different set/ordering -> fires.
# ---------------------------------------------------------------------------
S2_HOST = "WKSTN-91"
S2_USER = "heldout-bob"
S2_PARENT_PID = 42100
S2_PARENT_GUID = "{33333333-3333-3333-3333-333333333333}"
S2_CMDS = [
    ("net user", "net user"),
    ("net group", "net group /domain"),
    ("net view", "net view"),
    ("qprocess", "qprocess"),
    ("arp", "arp -a"),
]
t0 = 2000
for i, (name, cmd) in enumerate(S2_CMDS):
    add_event(
        "process.create",
        S2_HOST,
        t0 + i * 20,
        user=S2_USER,
        process={
            "name": "cmd.exe",
            "path": "C:\\Windows\\System32\\cmd.exe",
            "pid": 42200 + i,
            "ppid": S2_PARENT_PID,
            "process_guid": "{44444444-%04d-4444-4444-444444444444}" % i,
            "parent_process_guid": S2_PARENT_GUID,
            "command_line": "cmd.exe /c %s" % cmd,
            "user": S2_USER,
        },
        classification="suspicious",
        scenario_id="p7-s2-auto-discovery-burst",
        expected_detection_categories=["automated_discovery_burst"],
        explanation="Scripted discovery burst from cmd parent; 5 distinct commands in 80s.",
    )

# ---------------------------------------------------------------------------
# S3 - Suspicious: multi-tactic host (3 tactics in 15 min) -> correlates.
#   T1087 Discovery (Rule A) + T1110.001 Credential Access (FailedLoginBurst)
#   + T1685 Defense Impairment (DisableDefender).
# ---------------------------------------------------------------------------
S3_HOST = "SRV-90"
S3_USER = "heldout-cal"
t0 = 5000
# Discovery burst (Rule A)
S3_CMDS = ["whoami", "net user", "systeminfo", "netstat"]
for i, cmd in enumerate(S3_CMDS):
    add_event(
        "process.create",
        S3_HOST,
        t0 + i * 10,
        user=S3_USER,
        process={
            "name": "powershell.exe",
            "path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "pid": 43100 + i,
            "ppid": 43000,
            "process_guid": "{55555555-%04d-5555-5555-555555555555}" % i,
            "parent_process_guid": "{55555555-0000-5555-5555-555555555555}",
            "command_line": "powershell.exe -Command %s" % cmd,
            "user": S3_USER,
        },
        classification="suspicious",
        scenario_id="p7-s3-multi-tactic-host",
        expected_detection_categories=["automated_discovery_burst"],
        explanation="Discovery portion of multi-tactic host scenario.",
    )
# Failed login burst (Credential Access T1110.001)
for i in range(6):
    add_event(
        "auth.login.failure",
        S3_HOST,
        t0 + 200 + i * 15,
        user="admin",
        authentication={
            "outcome": "failure",
            "method": "ssh",
            "username": "admin",
            "source_address": "203.0.113.90",
        },
        classification="suspicious",
        scenario_id="p7-s3-multi-tactic-host",
        expected_detection_categories=["failed_login_burst"],
        explanation="Failed login burst portion of multi-tactic host scenario.",
    )
# Disable defender (Defense Impairment T1685)
add_event(
    "process.create",
    S3_HOST,
    t0 + 400,
    user=S3_USER,
    process={
        "name": "powershell.exe",
        "path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "pid": 43200,
        "ppid": 43000,
        "process_guid": "{55555555-0300-5555-5555-555555555555}",
        "parent_process_guid": "{55555555-0000-5555-5555-555555555555}",
        "command_line": "powershell.exe -ExecutionPolicy Bypass -Command Set-MpPreference -DisableRealtimeMonitoring $true",
        "user": S3_USER,
    },
    classification="suspicious",
    scenario_id="p7-s3-multi-tactic-host",
    expected_detection_categories=["disable_defender"],
    explanation="Defender disable portion of multi-tactic host scenario.",
)

# ---------------------------------------------------------------------------
# S4 - Benign: human-paced discovery (same commands as S1, spaced >60s apart)
# must NOT fire Rule A.
# ---------------------------------------------------------------------------
S4_HOST = "WKSTN-92"
S4_USER = "heldout-dia"
S4_CMDS = ["whoami", "net user", "systeminfo", "netstat"]
t0 = 8000
for i, cmd in enumerate(S4_CMDS):
    add_event(
        "process.create",
        S4_HOST,
        t0 + i * 90,
        user=S4_USER,
        process={
            "name": "powershell.exe",
            "path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "pid": 44100 + i,
            "ppid": 44000,
            "process_guid": "{66666666-%04d-6666-6666-666666666666}" % i,
            "parent_process_guid": "{66666666-0000-6666-6666-666666666666}",
            "command_line": "powershell.exe -Command %s" % cmd,
            "user": S4_USER,
        },
        classification="benign",
        scenario_id="p7-s4-human-paced-discovery",
        expected_detection_categories=[],
        explanation="Human-paced discovery; commands spaced 90s apart, below burst threshold.",
    )

# ---------------------------------------------------------------------------
# S5 - Benign: admin maintenance script running several discovery commands.
# Labeled benign (honest FP if rule fires; tests rule restraint).
# ---------------------------------------------------------------------------
S5_HOST = "LAPTOP-90"
S5_USER = "heldout-efa"
S5_CMDS = ["net user", "net group", "net view", "systeminfo", "whoami"]
t0 = 11000
for i, cmd in enumerate(S5_CMDS):
    add_event(
        "process.create",
        S5_HOST,
        t0 + i * 10,
        user=S5_USER,
        process={
            "name": "powershell.exe",
            "path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "pid": 45100 + i,
            "ppid": 45000,
            "process_guid": "{77777777-%04d-7777-7777-777777777777}" % i,
            "parent_process_guid": "{77777777-0000-7777-7777-777777777777}",
            "command_line": "powershell.exe -File C:\\Scripts\\admin_maint.ps1 -Command %s" % cmd,
            "user": S5_USER,
        },
        classification="benign",
        scenario_id="p7-s5-admin-maintenance-script",
        expected_detection_categories=[],
        explanation="Admin maintenance script running discovery commands; labeled benign, honest FP if rule fires.",
    )

# ---------------------------------------------------------------------------
# S6 - Unlabeled: two-tactic scenario (discovery + credential access on one
# host) -> must NOT correlate (only 2 tactics).
# ---------------------------------------------------------------------------
S6_HOST = "SRV-91"
S6_USER = "heldout-gab"
t0 = 15000
# Discovery burst (1 tactic)
for i, cmd in enumerate(["whoami", "net user", "systeminfo", "netstat"]):
    add_event(
        "process.create",
        S6_HOST,
        t0 + i * 10,
        user=S6_USER,
        process={
            "name": "powershell.exe",
            "path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "pid": 46100 + i,
            "ppid": 46000,
            "process_guid": "{88888888-%04d-8888-8888-888888888888}" % i,
            "parent_process_guid": "{88888888-0000-8888-8888-888888888888}",
            "command_line": "powershell.exe -Command %s" % cmd,
            "user": S6_USER,
        },
        classification="unlabeled",
        scenario_id="p7-s6-two-tactic",
        expected_detection_categories=["automated_discovery_burst"],
        explanation="Discovery portion of two-tactic scenario (should not correlate).",
    )
# Failed login burst (2nd tactic)
for i in range(6):
    add_event(
        "auth.login.failure",
        S6_HOST,
        t0 + 100 + i * 10,
        user="admin",
        authentication={
            "outcome": "failure",
            "method": "ssh",
            "username": "admin",
            "source_address": "203.0.113.91",
        },
        classification="unlabeled",
        scenario_id="p7-s6-two-tactic",
        expected_detection_categories=["failed_login_burst"],
        explanation="Credential access portion of two-tactic scenario (should not correlate).",
    )

# ---------------------------------------------------------------------------
# S7 - Unlabeled: multi-tactic across 2 hosts -> must NOT correlate.
# Host A: discovery + credential access; Host B: defense impairment.
# ---------------------------------------------------------------------------
S7A_HOST = "DC-90"
S7B_HOST = "SRV-92"
t0 = 20000
# Host A: discovery
for i, cmd in enumerate(["whoami", "net user", "systeminfo", "net view"]):
    add_event(
        "process.create",
        S7A_HOST,
        t0 + i * 10,
        user=S6_USER,
        process={
            "name": "powershell.exe",
            "path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "pid": 47100 + i,
            "ppid": 47000,
            "process_guid": "{99999999-%04d-9999-9999-999999999999}" % i,
            "parent_process_guid": "{99999999-0000-9999-9999-999999999999}",
            "command_line": "powershell.exe -Command %s" % cmd,
            "user": S6_USER,
        },
        classification="unlabeled",
        scenario_id="p7-s7-multi-tactic-split-hosts",
        expected_detection_categories=["automated_discovery_burst"],
        explanation="Host A of split-host multi-tactic scenario (should not correlate).",
    )
# Host A: failed login burst
for i in range(6):
    add_event(
        "auth.login.failure",
        S7A_HOST,
        t0 + 200 + i * 10,
        user="admin",
        authentication={
            "outcome": "failure",
            "method": "ssh",
            "username": "admin",
            "source_address": "203.0.113.92",
        },
        classification="unlabeled",
        scenario_id="p7-s7-multi-tactic-split-hosts",
        expected_detection_categories=["failed_login_burst"],
        explanation="Host A credential access of split-host scenario (should not correlate).",
    )
# Host B: disable defender (single tactic, split from A)
add_event(
    "process.create",
    S7B_HOST,
    t0 + 500,
    user="heldout-hal",
    process={
        "name": "powershell.exe",
        "path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "pid": 47200,
        "ppid": 47001,
        "process_guid": "{99999999-0400-9999-9999-999999999999}",
        "parent_process_guid": "{99999999-0001-9999-9999-999999999999}",
        "command_line": "powershell.exe -Command Set-MpPreference -DisableRealtimeMonitoring $true",
        "user": "heldout-hal",
    },
    classification="unlabeled",
    scenario_id="p7-s7-multi-tactic-split-hosts",
    expected_detection_categories=["disable_defender"],
    explanation="Host B defense impairment of split-host scenario (should not correlate).",
)

# ---------------------------------------------------------------------------
# S8 - Unlabeled: alert storm of one tactic (many discovery bursts on one
# host, all T1087) -> must NOT correlate (only 1 tactic).
# ---------------------------------------------------------------------------
S8_HOST = "WKSTN-90"
S8_USER = "heldout-iva"
t0 = 30000
for burst in range(4):
    for i, cmd in enumerate(["whoami", "net user", "systeminfo"]):
        add_event(
            "process.create",
            S8_HOST,
            t0 + burst * 60 + i * 10,
            user=S8_USER,
            process={
                "name": "powershell.exe",
                "path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "pid": 48100 + burst * 10 + i,
                "ppid": 48000,
                "process_guid": "{aaaaaaaa-%04d-aaaa-aaaa-aaaaaaaaaaaa}" % (burst * 10 + i),
                "parent_process_guid": "{aaaaaaaa-0000-aaaa-aaaa-aaaaaaaaaaaa}",
                "command_line": "powershell.exe -Command %s" % cmd,
                "user": S8_USER,
            },
            classification="unlabeled",
            scenario_id="p7-s8-alert-storm-one-tactic",
            expected_detection_categories=["automated_discovery_burst"],
            explanation="Alert storm portion; all one tactic (discovery), should not correlate.",
        )

# ---------------------------------------------------------------------------
# Write outputs
# ---------------------------------------------------------------------------
events_path = OUT_DIR / "events.jsonl"
gt_path = OUT_DIR / "ground_truth.json"
readme_path = OUT_DIR / "README.md"

with events_path.open("w", encoding="utf-8") as f:
    for ev in events:
        f.write(json.dumps(ev, separators=(",", ":")) + "\n")

gt_doc = {
    "dataset_id": "p7_heldout",
    "seed": SEED,
    "description": "Prompt 3 held-out evaluation dataset for agentic detection and correlation scoring.",
    "total_events": len(events),
    "classification_counts": {
        c: sum(1 for e in ground_truth if e["classification"] == c)
        for c in ("suspicious", "benign", "unlabeled")
    },
    "entries": ground_truth,
}
with gt_path.open("w", encoding="utf-8") as f:
    json.dump(gt_doc, f, indent=2)

counts = gt_doc["classification_counts"]
readme = """# Held-out Evaluation Dataset (p7_heldout)

## Seed: %d

This dataset is used ONLY for scoring Prompt 3 detection and correlation
changes. It is NOT consulted while making rule changes, to avoid tuning
against the score.

## Composition

- Total events: %d
- Suspicious: %d
- Benign: %d
- Unlabeled: %d

## Hosts (different from all other datasets)

%s

## Users (different from all other datasets)

%s

## Time base

2025-07-01T08:00:00+00:00

## File hashes

- events.jsonl: %s
- ground_truth.json: %s

## Scenarios

S1 - Suspicious: automated discovery burst (powershell parent), 5 distinct
     discovery commands in ~60s -> Rule A fires.
S2 - Suspicious: automated discovery burst (cmd parent), 5 distinct discovery
     commands in ~80s, different command set/ordering -> Rule A fires.
S3 - Suspicious: multi-tactic host (discovery + failed login burst +
     disable defender within 15 min) -> should correlate.
S4 - Benign: human-paced discovery (same commands as S1, spaced 90s apart) ->
     must NOT fire Rule A.
S5 - Benign: admin maintenance script running several discovery commands ->
     labeled benign (honest FP if rule fires; tests rule restraint).
S6 - Unlabeled: two-tactic scenario (discovery + credential access on one
     host) -> must NOT correlate (only 2 tactics).
S7 - Unlabeled: multi-tactic across 2 hosts (discovery+cred access on host A,
     defense impairment on host B) -> must NOT correlate (split hosts).
S8 - Unlabeled: alert storm of one tactic (many discovery bursts on one host,
     all T1087) -> must NOT correlate (only 1 tactic).

At least 30%% of cases are patterns not used when writing the rules.
""" % (
    SEED,
    len(events),
    counts["suspicious"],
    counts["benign"],
    counts["unlabeled"],
    "\n".join("    " + h for h in HOSTS),
    "\n".join("    " + u for u in USERS),
    hashlib.sha256(events_path.read_bytes()).hexdigest(),
    hashlib.sha256(gt_path.read_bytes()).hexdigest(),
)

with readme_path.open("w", encoding="utf-8") as f:
    f.write(readme)

print("Generated p7_heldout:")
print("  events: %d" % len(events))
print("  ground truth entries: %d" % len(ground_truth))
print("  classification counts: %s" % counts)
print("  events.jsonl sha256: %s" % hashlib.sha256(events_path.read_bytes()).hexdigest())
print("  ground_truth.json sha256: %s" % hashlib.sha256(gt_path.read_bytes()).hexdigest())
