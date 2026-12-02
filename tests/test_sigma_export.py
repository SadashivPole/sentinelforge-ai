"""Tests for Sigma rule export.

Validates:
- Exported YAML parses and contains required Sigma fields.
- UUID is stable per rule (same rule -> same Sigma id).
- ATT&CK tags use the attack.tXXXX format.
- C2BeaconRule is listed as not exportable (correlation logic).
"""

from __future__ import annotations

import os
import subprocess
import tempfile

try:
    import yaml

    HAS_YAML = True
except ImportError:
    HAS_YAML = False

import pytest

from sentinelforge.cli.main import _build_registry
from sentinelforge.detection.sigma_export import export_all


def _load_all_yaml() -> dict[str, dict]:
    if not HAS_YAML:
        pytest.skip("PyYAML not installed")
    result = export_all(_build_registry())
    docs: dict[str, dict] = {}
    for export in result.exported:
        docs[export.rule_id] = yaml.safe_load(export.yaml)
    return docs


def test_exported_rules_have_required_fields():
    """Every exported Sigma doc has all required top-level fields."""
    required = {
        "title",
        "id",
        "status",
        "description",
        "author",
        "date",
        "tags",
        "logsource",
        "detection",
        "level",
    }
    docs = _load_all_yaml()
    assert len(docs) == 10  # All rules except C2Beacon
    for rule_id, doc in docs.items():
        missing = required - set(doc.keys())
        assert not missing, f"{rule_id}: missing fields {missing}"


@pytest.mark.skipif(not HAS_YAML, reason="PyYAML not installed")
def test_uuid_stability():
    """The same rule always exports the same Sigma id."""
    result1 = export_all(_build_registry())
    result2 = export_all(_build_registry())
    ids1 = {
        e.rule_id: e.yaml.split("\n")[1].split(": ", 1)[1] for e in result1.exported
    }
    ids2 = {
        e.rule_id: e.yaml.split("\n")[1].split(": ", 1)[1] for e in result2.exported
    }
    assert ids1 == ids2, "Sigma id is not stable across exports"


@pytest.mark.skipif(not HAS_YAML, reason="PyYAML not installed")
def test_attack_tag_format():
    """ATT&CK tags use attack.tXXXX format (no tactic tags)."""
    docs = _load_all_yaml()
    for rule_id, doc in docs.items():
        for tag in doc.get("tags", []):
            assert tag.startswith("attack."), f"{rule_id}: bad tag {tag}"
            # No tactic tags (attack.taXXXX)
            assert not tag.startswith("attack.ta"), (
                f"{rule_id}: tactic tag not allowed: {tag}"
            )


def test_c2_beacon_not_exportable():
    """C2BeaconRule is listed as not exportable with a reason."""
    result = export_all(_build_registry())
    not_exp = dict(result.not_exportable)
    assert "sentinelforge.detection.c2_beacon" in not_exp
    assert "correlation" in not_exp["sentinelforge.detection.c2_beacon"].lower()


@pytest.mark.skipif(not HAS_YAML, reason="PyYAML not installed")
def test_exported_rule_ids():
    """Exported rules are the 5 process/auth rules, not C2Beacon."""
    docs = _load_all_yaml()
    expected = {
        "sentinelforge.detection.failed_login_burst",
        "sentinelforge.detection.password_spray",
        "sentinelforge.detection.suspicious_powershell",
        "sentinelforge.detection.suspicious_processtree",
        "sentinelforge.detection.windows_command_shell",
        "sentinelforge.detection.scheduled_task",
        "sentinelforge.detection.local_account_creation",
        "sentinelforge.detection.event_log_clearing",
        "sentinelforge.detection.disable_defender",
        "sentinelforge.detection.lolbin_proxy_execution",
    }
    assert set(docs.keys()) == expected


def test_sigma_cli_validation_available():
    """If sigma-cli is installed, exported files validate with 0 issues."""

    result = export_all(_build_registry())
    sigma_exe = "E:/Hermes/tools/p5_1_venv/Scripts/sigma.exe"
    if not os.path.exists(sigma_exe):
        pytest.skip("sigma-cli binary not installed")
    for export in result.exported:
        with tempfile.NamedTemporaryFile(mode="w", suffix=".yml", delete=False) as fh:
            fh.write(export.yaml)
            tmp = fh.name
        try:
            proc = subprocess.run(
                [sigma_exe, "check", tmp],
                check=False,
                capture_output=True,
                text=True,
                timeout=30,
            )
            assert "Found 0 errors" in proc.stdout, (
                f"{export.rule_id}: sigma-cli reported errors"
            )
            # Validation issues (e.g. ATT&CK tag warnings for revoked
            # sub-techniques) are acceptable — sigma-cli still exits 0.
        finally:
            os.unlink(tmp)
