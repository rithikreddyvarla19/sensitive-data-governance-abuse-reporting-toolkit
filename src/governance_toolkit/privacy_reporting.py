from __future__ import annotations

import hashlib

import pandas as pd

SENSITIVE_COLUMNS = ["prompt_text", "completion_text"]
REQUIRED_COLUMNS = {
    "event_id",
    "case_id",
    "event_ts",
    "event_date",
    "account_id",
    "user_id",
    "policy_category",
    "detection_rule",
    "risk_score",
    "mitigation_action",
    "review_status",
    "reviewer_id",
}


def stable_hash(value: object, salt: str) -> str:
    if not salt:
        raise ValueError("hash salt must not be empty")
    return hashlib.sha256(f"{salt}:{value}".encode()).hexdigest()[:16]


def minimize_telemetry(telemetry: pd.DataFrame, hash_salt: str) -> pd.DataFrame:
    """Create a reporting-safe telemetry table without raw prompt or completion text."""
    if not hash_salt:
        raise ValueError("hash salt must not be empty")
    missing = sorted(REQUIRED_COLUMNS - set(telemetry.columns))
    if missing:
        raise ValueError(f"telemetry missing columns: {', '.join(missing)}")
    minimized = telemetry.copy()
    minimized["account_hash"] = minimized["account_id"].map(
        lambda value: stable_hash(value, hash_salt)
    )
    minimized["user_hash"] = minimized["user_id"].map(lambda value: stable_hash(value, hash_salt))
    minimized["prompt_hash"] = minimized.get(
        "prompt_text", pd.Series("", index=minimized.index)
    ).map(lambda value: stable_hash(value, hash_salt))
    minimized["completion_hash"] = minimized.get(
        "completion_text", pd.Series("", index=minimized.index)
    ).map(lambda value: stable_hash(value, hash_salt))
    minimized["sensitive_data_indicator"] = minimized["prompt_contains_sensitive_data"].fillna(
        False
    ) | minimized["completion_contains_sensitive_data"].fillna(False)
    event_ts = pd.to_datetime(minimized["event_ts"], errors="coerce", utc=True)
    if event_ts.isna().any():
        raise ValueError("event_ts contains invalid timestamps")
    if not minimized["risk_score"].between(0, 100).all():
        raise ValueError("risk_score must be between 0 and 100")
    minimized["reporting_week"] = event_ts.dt.tz_localize(None).dt.to_period("W").astype(str)
    minimized["risk_band"] = pd.cut(
        minimized["risk_score"],
        bins=[-1, 24, 49, 74, 100],
        labels=["low", "medium", "high", "critical"],
    ).astype(str)
    minimized = minimized.drop(
        columns=[col for col in SENSITIVE_COLUMNS if col in minimized.columns]
    )
    return minimized[
        [
            "event_id",
            "case_id",
            "event_date",
            "reporting_week",
            "account_hash",
            "user_hash",
            "policy_category",
            "detection_rule",
            "risk_score",
            "risk_band",
            "prompt_hash",
            "completion_hash",
            "sensitive_data_indicator",
            "mitigation_action",
            "review_status",
            "reviewer_id",
        ]
    ]


def build_weekly_trends(minimized: pd.DataFrame) -> pd.DataFrame:
    return (
        minimized.groupby(["reporting_week", "policy_category", "risk_band"], as_index=False)
        .agg(
            events=("event_id", "count"),
            cases=("case_id", "nunique"),
            accounts=("account_hash", "nunique"),
            users=("user_hash", "nunique"),
            sensitive_events=("sensitive_data_indicator", "sum"),
        )
        .sort_values(["reporting_week", "events"], ascending=[True, False])
    )


def build_investigation_queue(
    minimized: pd.DataFrame, investigations: pd.DataFrame
) -> pd.DataFrame:
    case_rollup = (
        minimized.groupby("case_id", as_index=False)
        .agg(
            events=("event_id", "count"),
            accounts=("account_hash", "nunique"),
            users=("user_hash", "nunique"),
            max_risk_score=("risk_score", "max"),
            sensitive_events=("sensitive_data_indicator", "sum"),
            top_policy_category=("policy_category", lambda s: s.value_counts().index[0]),
            top_detection_rule=("detection_rule", lambda s: s.value_counts().index[0]),
        )
        .sort_values("max_risk_score", ascending=False)
    )
    queue = case_rollup.merge(investigations, on="case_id", how="left")
    queue["queue_priority"] = pd.cut(
        queue["max_risk_score"],
        bins=[-1, 24, 49, 74, 100],
        labels=["p4", "p3", "p2", "p1"],
    ).astype(str)
    return queue.sort_values(["queue_priority", "max_risk_score"], ascending=[True, False])


def build_mitigation_impact(minimized: pd.DataFrame) -> pd.DataFrame:
    return (
        minimized.groupby(["reporting_week", "mitigation_action"], as_index=False)
        .agg(
            events=("event_id", "count"),
            confirmed_or_review=(
                "review_status",
                lambda s: int(s.isin(["confirmed_violation", "in_review"]).sum()),
            ),
            false_positives=("review_status", lambda s: int((s == "false_positive").sum())),
            avg_risk_score=("risk_score", "mean"),
        )
        .sort_values(["reporting_week", "events"], ascending=[True, False])
    )


def build_rule_performance(minimized: pd.DataFrame) -> pd.DataFrame:
    return (
        minimized.groupby("detection_rule", as_index=False)
        .agg(
            events=("event_id", "count"),
            confirmed_violations=(
                "review_status",
                lambda s: int((s == "confirmed_violation").sum()),
            ),
            false_positives=("review_status", lambda s: int((s == "false_positive").sum())),
            policy_reviews=("review_status", lambda s: int((s == "needs_policy_review").sum())),
            avg_risk_score=("risk_score", "mean"),
        )
        .assign(
            false_positive_rate=lambda df: df["false_positives"] / df["events"].replace(0, pd.NA),
            confirmed_rate=lambda df: df["confirmed_violations"] / df["events"].replace(0, pd.NA),
        )
        .sort_values("events", ascending=False)
    )
