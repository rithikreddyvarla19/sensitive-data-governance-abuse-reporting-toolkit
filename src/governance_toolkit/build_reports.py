from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

import pandas as pd

from governance_toolkit.data_quality import run_quality_checks
from governance_toolkit.privacy_reporting import (
    build_investigation_queue,
    build_mitigation_impact,
    build_rule_performance,
    build_weekly_trends,
    minimize_telemetry,
)


def build_reports(input_dir: str | Path, output_dir: str | Path, hash_salt: str) -> None:
    input_path = Path(input_dir)
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    telemetry = pd.read_csv(input_path / "abuse_telemetry.csv")
    account_signals = pd.read_csv(input_path / "account_signals.csv")
    entitlements = pd.read_csv(input_path / "entitlement_records.csv")
    investigations = pd.read_csv(input_path / "investigation_metadata.csv")

    minimized = minimize_telemetry(telemetry, hash_salt=hash_salt)
    weekly = build_weekly_trends(minimized)
    queue = build_investigation_queue(minimized, investigations)
    mitigation = build_mitigation_impact(minimized)
    rule_performance = build_rule_performance(minimized)
    quality = run_quality_checks(telemetry, account_signals, entitlements, investigations)
    leadership_summary = pd.DataFrame(
        [
            {
                "reporting_period_start": minimized["event_date"].min(),
                "reporting_period_end": minimized["event_date"].max(),
                "events": len(minimized),
                "cases": minimized["case_id"].nunique(),
                "accounts": minimized["account_hash"].nunique(),
                "critical_events": int((minimized["risk_band"] == "critical").sum()),
                "sensitive_events": int(minimized["sensitive_data_indicator"].sum()),
                "confirmed_violations": int(
                    (minimized["review_status"] == "confirmed_violation").sum()
                ),
                "false_positives": int((minimized["review_status"] == "false_positive").sum()),
            }
        ]
    )

    minimized.to_csv(output_path / "privacy_safe_event_extract.csv", index=False)
    weekly.to_csv(output_path / "weekly_abuse_trends.csv", index=False)
    queue.to_csv(output_path / "investigation_queue.csv", index=False)
    mitigation.to_csv(output_path / "mitigation_impact.csv", index=False)
    rule_performance.to_csv(output_path / "detection_rule_performance.csv", index=False)
    quality.to_csv(output_path / "data_quality_report.csv", index=False)
    leadership_summary.to_csv(output_path / "leadership_summary.csv", index=False)

    workbook_path = output_path / "abuse_reporting_pack.xlsx"
    with pd.ExcelWriter(workbook_path, engine="openpyxl") as writer:
        leadership_summary.to_excel(writer, sheet_name="Leadership Summary", index=False)
        weekly.head(5000).to_excel(writer, sheet_name="Weekly Trends", index=False)
        queue.head(5000).to_excel(writer, sheet_name="Investigation Queue", index=False)
        mitigation.head(5000).to_excel(writer, sheet_name="Mitigation Impact", index=False)
        rule_performance.to_excel(writer, sheet_name="Rule Performance", index=False)
        quality.to_excel(writer, sheet_name="Data Quality", index=False)

    metadata = {
        "privacy_controls": [
            "raw_prompt_text_removed",
            "raw_completion_text_removed",
            "account_and_user_ids_hashed",
            "weekly_reporting_grain_available",
            "sensitive_data_indicator_retained_without_sensitive_content",
        ],
        "excel_workbook": str(workbook_path),
    }
    (output_path / "report_metadata.json").write_text(
        json.dumps(metadata, indent=2), encoding="utf-8"
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input-dir", default="data/raw")
    parser.add_argument("--output-dir", default="outputs/reporting_pack")
    parser.add_argument("--hash-salt", default=os.getenv("REPORT_HASH_SALT"))
    args = parser.parse_args()
    if not args.hash_salt:
        parser.error("--hash-salt or REPORT_HASH_SALT is required")
    build_reports(args.input_dir, args.output_dir, args.hash_salt)


if __name__ == "__main__":
    main()
