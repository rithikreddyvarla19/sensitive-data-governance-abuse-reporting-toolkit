from __future__ import annotations

import pandas as pd


def _result(
    check_name: str, failing_rows: int, severity: str, description: str
) -> dict[str, object]:
    return {
        "check_name": check_name,
        "status": "pass" if failing_rows == 0 else "fail",
        "failing_rows": int(failing_rows),
        "severity": severity,
        "description": description,
    }


def run_quality_checks(
    telemetry: pd.DataFrame,
    account_signals: pd.DataFrame,
    entitlements: pd.DataFrame,
    investigations: pd.DataFrame,
    as_of: pd.Timestamp | None = None,
) -> pd.DataFrame:
    """Run report-facing data-quality checks."""
    as_of = as_of if as_of is not None else pd.Timestamp("2026-06-30")
    telemetry_ts = pd.to_datetime(telemetry["event_ts"], errors="coerce")
    account_signal_ts = pd.to_datetime(
        account_signals["account_signal_updated_at"], errors="coerce"
    )
    valid_from = pd.to_datetime(entitlements["valid_from"], errors="coerce")
    valid_to = pd.to_datetime(entitlements["valid_to"], errors="coerce")

    required_telemetry = [
        "event_id",
        "case_id",
        "event_ts",
        "account_id",
        "user_id",
        "policy_category",
        "detection_rule",
    ]
    missing_columns = sorted(set(required_telemetry) - set(telemetry.columns))
    if missing_columns:
        raise ValueError(f"telemetry missing columns: {', '.join(missing_columns)}")
    missing_required = telemetry[required_telemetry].isna().any(axis=1).sum()
    duplicate_events = telemetry["event_id"].duplicated().sum()
    invalid_timestamps = telemetry_ts.isna().sum()
    stale_account_signals = (as_of - account_signal_ts).dt.days.gt(90).sum()
    inconsistent_entitlements = (valid_to < valid_from).sum()
    missing_case_metadata = ~telemetry["case_id"].isin(investigations["case_id"])
    incomplete_investigation_notes = (
        investigations["case_status"].isin(["mitigated", "closed"])
        & ~investigations["decision_notes_complete"].fillna(False)
    ).sum()
    orphan_entitlements = ~entitlements["account_id"].isin(account_signals["account_id"])

    return pd.DataFrame(
        [
            _result(
                "missing_required_telemetry_fields",
                missing_required,
                "critical",
                "Required telemetry fields are null.",
            ),
            _result(
                "duplicated_event_ids", duplicate_events, "critical", "Event IDs should be unique."
            ),
            _result(
                "invalid_event_timestamps",
                invalid_timestamps,
                "critical",
                "Event timestamps must parse correctly.",
            ),
            _result(
                "stale_account_signals",
                stale_account_signals,
                "warning",
                "Account signals are older than 90 days.",
            ),
            _result(
                "inconsistent_entitlement_dates",
                inconsistent_entitlements,
                "critical",
                "Entitlement valid_to precedes valid_from.",
            ),
            _result(
                "missing_case_metadata",
                missing_case_metadata.sum(),
                "critical",
                "Telemetry case IDs do not exist in investigation metadata.",
            ),
            _result(
                "incomplete_investigation_metadata",
                incomplete_investigation_notes,
                "warning",
                "Closed or mitigated cases need decision notes.",
            ),
            _result(
                "orphan_entitlement_records",
                orphan_entitlements.sum(),
                "warning",
                "Entitlement records lack account signal rows.",
            ),
        ]
    )
