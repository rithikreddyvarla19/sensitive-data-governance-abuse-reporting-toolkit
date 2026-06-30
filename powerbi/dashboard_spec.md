# Power BI Dashboard Specification

## Data Sources

Load these generated files from `outputs/reporting_pack/`:

- `leadership_summary.csv`
- `weekly_abuse_trends.csv`
- `investigation_queue.csv`
- `mitigation_impact.csv`
- `detection_rule_performance.csv`
- `data_quality_report.csv`
- `privacy_safe_event_extract.csv`

## Pages

### 1. Leadership Summary

- KPI cards: events, cases, accounts, critical events, sensitive events, confirmed violations, false positives.
- Trend chart: weekly cases by risk band.
- Bar chart: policy categories by confirmed violation count.

### 2. Investigation Queue

- Table: case ID, severity, owner team, top category, max risk score, sensitive events, queue priority.
- Slicers: owner team, case status, final decision, queue priority.
- Conditional formatting for `queue_priority` and `case_severity`.

### 3. Mitigation Impact

- Trend chart: mitigation actions by week.
- Matrix: mitigation action by review status.
- Cards: false-positive rate, confirmed rate, average risk score.

### 4. Detection-Rule Performance

- Bar chart: events by detection rule.
- Scatter: false-positive rate vs confirmed rate.
- Table: rules that need policy review.

### 5. Data Quality

- Cards: failed checks and critical failed checks.
- Table: check name, status, failing rows, severity, description.
- Slicer: severity.

### 6. Privacy Controls

- Table from privacy-safe extract with hashed identifiers only.
- Cards: sensitive events, prompt hashes, completion hashes.
- No raw prompt or completion text should be loaded to the report model.

