import pandas as pd
import pytest

from governance_toolkit.data_quality import run_quality_checks
from governance_toolkit.privacy_reporting import minimize_telemetry


def test_minimized_telemetry_removes_raw_content_and_hashes_ids():
    telemetry = pd.DataFrame(
        {
            "event_id": ["e1"],
            "case_id": ["c1"],
            "event_ts": ["2026-04-01 00:00:00"],
            "event_date": ["2026-04-01"],
            "account_id": ["acct_raw"],
            "user_id": ["user_raw"],
            "policy_category": ["prompt_injection"],
            "detection_rule": ["rule_prompt_injection"],
            "risk_score": [88],
            "prompt_text": ["raw prompt should not be exported"],
            "completion_text": ["raw completion should not be exported"],
            "prompt_contains_sensitive_data": [True],
            "completion_contains_sensitive_data": [False],
            "mitigation_action": ["rate_limit"],
            "review_status": ["confirmed_violation"],
            "reviewer_id": ["analyst_1"],
        }
    )
    minimized = minimize_telemetry(telemetry, hash_salt="test-only-salt")
    assert "prompt_text" not in minimized.columns
    assert "completion_text" not in minimized.columns
    assert minimized.loc[0, "account_hash"] != "acct_raw"
    assert minimized.loc[0, "sensitive_data_indicator"]
    assert minimized.loc[0, "risk_band"] == "critical"


def test_quality_checks_flag_duplicates_and_incomplete_notes():
    telemetry = pd.DataFrame(
        {
            "event_id": ["e1", "e1"],
            "case_id": ["c1", "c1"],
            "event_ts": ["2026-04-01", "2026-04-02"],
            "account_id": ["a1", "a1"],
            "user_id": ["u1", "u1"],
            "policy_category": ["spam_automation", "spam_automation"],
            "detection_rule": ["rule_repeated_prompt", "rule_repeated_prompt"],
        }
    )
    account_signals = pd.DataFrame(
        {
            "account_id": ["a1"],
            "account_signal_updated_at": ["2026-01-01"],
        }
    )
    entitlements = pd.DataFrame(
        {
            "account_id": ["a1"],
            "valid_from": ["2026-01-01"],
            "valid_to": ["2025-12-31"],
        }
    )
    investigations = pd.DataFrame(
        {
            "case_id": ["c1"],
            "case_status": ["closed"],
            "decision_notes_complete": [False],
        }
    )
    checks = run_quality_checks(telemetry, account_signals, entitlements, investigations)
    failed = checks.set_index("check_name")
    assert failed.loc["duplicated_event_ids", "status"] == "fail"
    assert failed.loc["incomplete_investigation_metadata", "status"] == "fail"
    assert failed.loc["inconsistent_entitlement_dates", "status"] == "fail"


def test_minimization_requires_secret_salt():
    with pytest.raises(ValueError, match="salt"):
        minimize_telemetry(pd.DataFrame(), hash_salt="")
