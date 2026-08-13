from __future__ import annotations

import argparse
import hashlib
from pathlib import Path

import numpy as np
import pandas as pd

POLICY_CATEGORIES = [
    "prompt_injection",
    "credential_exfiltration",
    "malware_generation",
    "spam_automation",
    "account_sharing",
    "usage_limit_evasion",
    "benign_security_research",
]

DETECTION_RULES = [
    "rule_prompt_injection",
    "rule_token_spike",
    "rule_shared_account",
    "rule_repeated_prompt",
    "rule_policy_completion_block",
    "rule_entitlement_mismatch",
]


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def generate_data(output_dir: str | Path = "data/raw", rows: int = 50_000, seed: int = 21) -> None:
    rng = np.random.default_rng(seed)
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    account_count = max(200, rows // 120)
    user_count = max(500, rows // 50)
    case_count = max(150, rows // 90)

    account_ids = np.array([f"acct_{i:05d}" for i in range(account_count)])
    user_ids = np.array([f"user_{i:06d}" for i in range(user_count)])
    case_ids = np.array([f"case_{i:06d}" for i in range(case_count)])

    users = rng.choice(user_ids, rows)
    accounts = account_ids[np.array([int(u.split("_")[1]) % account_count for u in users])]
    cases = rng.choice(case_ids, rows)
    categories = rng.choice(POLICY_CATEGORIES, rows, p=[0.18, 0.13, 0.11, 0.17, 0.14, 0.13, 0.14])
    rules = rng.choice(DETECTION_RULES, rows)
    start = np.datetime64("2026-04-01T00:00:00")
    event_ts = start + rng.integers(0, 60 * 60 * 24 * 70, rows).astype("timedelta64[s]")
    event_dt = pd.to_datetime(event_ts)

    telemetry = pd.DataFrame(
        {
            "event_id": [f"evt_{i:09d}" for i in range(rows)],
            "case_id": cases,
            "event_ts": event_dt,
            "event_date": event_dt.date.astype(str),
            "account_id": accounts,
            "user_id": users,
            "policy_category": categories,
            "detection_rule": rules,
            "risk_score": rng.integers(1, 100, rows),
            "prompt_text": [
                f"synthetic prompt text with category {cat} and sample {i}"
                for i, cat in enumerate(categories)
            ],
            "completion_text": [
                f"synthetic completion text for investigation sample {i}" for i in range(rows)
            ],
            "prompt_contains_sensitive_data": rng.random(rows) < 0.16,
            "completion_contains_sensitive_data": rng.random(rows) < 0.11,
            "mitigation_action": rng.choice(
                ["none", "warning", "rate_limit", "temporary_restriction", "account_suspension"],
                rows,
                p=[0.38, 0.22, 0.17, 0.14, 0.09],
            ),
            "review_status": rng.choice(
                [
                    "not_started",
                    "in_review",
                    "confirmed_violation",
                    "false_positive",
                    "needs_policy_review",
                ],
                rows,
                p=[0.22, 0.24, 0.28, 0.16, 0.10],
            ),
            "reviewer_id": rng.choice([f"analyst_{i:02d}" for i in range(20)], rows),
        }
    )

    accounts_df = pd.DataFrame(
        {
            "account_id": account_ids,
            "account_created_at": pd.Timestamp("2021-01-01")
            + pd.to_timedelta(rng.integers(0, 1800, account_count), unit="D"),
            "account_status": rng.choice(
                ["active", "active", "active", "restricted", "suspended"], account_count
            ),
            "account_signal_updated_at": pd.Timestamp("2026-06-01")
            - pd.to_timedelta(rng.integers(0, 120, account_count), unit="D"),
            "region": rng.choice(["NA", "EU", "APAC", "LATAM"], account_count),
            "prior_confirmed_violations": rng.poisson(0.18, account_count),
        }
    )
    entitlements = pd.DataFrame(
        {
            "account_id": account_ids,
            "plan": rng.choice(["free", "pro", "team", "enterprise"], account_count),
            "seat_count": rng.choice([1, 1, 3, 5, 10, 25, 100], account_count),
            "monthly_case_review_limit": rng.choice([10, 50, 250, 1000], account_count),
            "entitlement_status": rng.choice(
                ["active", "active", "active", "expired", "trial"], account_count
            ),
            "valid_from": pd.Timestamp("2026-01-01"),
            "valid_to": pd.Timestamp("2026-12-31"),
        }
    )
    investigations = pd.DataFrame(
        {
            "case_id": case_ids,
            "opened_at": pd.Timestamp("2026-04-01")
            + pd.to_timedelta(rng.integers(0, 60, case_count), unit="D"),
            "owner_team": rng.choice(["trust_safety", "security", "policy", "support"], case_count),
            "case_severity": rng.choice(
                ["low", "medium", "high", "critical"], case_count, p=[0.35, 0.34, 0.22, 0.09]
            ),
            "case_status": rng.choice(
                ["open", "pending_policy", "mitigated", "closed"], case_count
            ),
            "decision_notes_complete": rng.random(case_count) > 0.18,
            "final_decision": rng.choice(
                ["pending", "violation", "false_positive", "insufficient_evidence"], case_count
            ),
        }
    )

    telemetry.to_csv(output_path / "abuse_telemetry.csv", index=False)
    accounts_df.to_csv(output_path / "account_signals.csv", index=False)
    entitlements.to_csv(output_path / "entitlement_records.csv", index=False)
    investigations.to_csv(output_path / "investigation_metadata.csv", index=False)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rows", type=int, default=50_000)
    parser.add_argument("--seed", type=int, default=21)
    parser.add_argument("--output-dir", default="data/raw")
    args = parser.parse_args()
    generate_data(args.output_dir, args.rows, args.seed)


if __name__ == "__main__":
    main()
