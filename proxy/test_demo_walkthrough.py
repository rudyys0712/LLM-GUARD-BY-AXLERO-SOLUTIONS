"""Verification tests ensuring the 1-click live demo walkthrough stays green."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from demo_walkthrough import run_demo


def test_demo_walkthrough_all_six_stages_pass() -> None:
    res = run_demo(verbose=False)
    assert res["health_status"] == 200
    assert res["modules"] == {
        "ml_rules": "active",
        "dlp": "active",
        "rbac": "active",
        "siem": "active",
    }
    assert res["jailbreak_status"] == 403
    assert res["rt007_status"] == 200
    assert res["dlp_status"] == 200
    assert res["dlp_pii_detected"] is True
    assert res["rbac_viewer_reset_status"] == 403
    assert res["rbac_admin_config_status"] == 200


def test_demo_walkthrough_records_siem_events_and_exports_csv() -> None:
    res = run_demo(verbose=False)
    assert res["siem_total_events"] == 3
    assert res["siem_blocked_events"] == 1
    assert res["csv_export_status"] == 200
    assert res["csv_export_lines"] == 4
