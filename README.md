# Sensitive Data Governance and Abuse Reporting Toolkit

Privacy-aware reporting toolkit for abuse investigations. The project simulates prompt, completion, account, entitlement, and investigation metadata, then produces minimized reporting extracts, Excel-ready templates, Power BI-ready tables, and data-quality checks.

## Business Problem

Abuse investigation reporting often needs enough detail for leadership, Trust & Safety, and Security stakeholders without exposing unnecessary prompt, completion, account, or user-activity data. This toolkit demonstrates how to summarize abuse investigations with privacy controls, repeatable templates, and telemetry quality checks.

## What This Builds

- Synthetic abuse investigation data with prompt/completion metadata, account signals, entitlement records, mitigation actions, and reviewer notes.
- Privacy-aware transforms that hash identifiers, remove raw prompts/completions from reporting outputs, bucket risky content, and retain only minimum reviewer context.
- Reusable report templates for weekly trends, investigation queues, mitigation impact, policy-violation categories, detection-rule performance, and leadership summaries.
- Data-quality checks for missing telemetry fields, duplicated events, stale account signals, inconsistent entitlement records, invalid timestamps, and incomplete investigation metadata.
- SQL and Power BI specs for warehouse and dashboard implementation.

## Repository Structure

```text
src/governance_toolkit/        Synthetic data, privacy controls, reports, quality checks
sql/                           Warehouse schema and reporting views
powerbi/                       Dashboard spec and DAX measures
docs/                          Governance notes and report catalog
tests/                         Unit tests
data/                          Local generated data, ignored by git
outputs/                       Local reporting outputs, ignored by git
```

## Quickstart

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
pip install -e .

python -m governance_toolkit.generate_investigation_data --rows 50000
python -m governance_toolkit.build_reports
```

Generated outputs land in `outputs/reporting_pack/`, including CSV extracts and an Excel workbook.

## Report Templates

- Weekly abuse trend summary
- Investigation queue
- Mitigation impact report
- Policy-violation category report
- Detection-rule performance report
- Leadership-ready summary
- Data-quality exception report

## Validation

```bash
pytest
python -m governance_toolkit.generate_investigation_data --rows 1000 --output-dir tmp/raw
python -m governance_toolkit.build_reports --input-dir tmp/raw --output-dir tmp/out
```

## Privacy Notes

The reporting layer excludes raw prompt and completion text. Identifiers are hashed, timestamps are bucketed to reporting grains where appropriate, and reviewer notes are separated from leadership summaries.
