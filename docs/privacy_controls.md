# Privacy Controls

## Controls Implemented

- Raw prompt text is excluded from reporting extracts.
- Raw completion text is excluded from reporting extracts.
- Account and user identifiers are hashed for reporting.
- Prompt and completion hashes allow deduplication without content exposure.
- Sensitive-data indicators are retained without exposing the sensitive content.
- Weekly reporting grain is available for leadership views.
- Reviewer notes are kept in queue-level templates instead of leadership summaries.

## Recommended Operating Model

1. Store raw investigation evidence in a restricted evidence system.
2. Publish minimized extracts to analytics workspaces.
3. Keep leadership dashboards at aggregated grains.
4. Require reviewer justification for exporting case-level evidence.
5. Monitor data-quality exceptions before sending weekly reports.

## Reporting Boundaries

This toolkit is a portfolio simulation. In a production system, privacy controls should be reviewed with legal, security, policy, and data governance stakeholders before deployment.

