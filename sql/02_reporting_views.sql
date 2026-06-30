create or replace view abuse_governance.v_privacy_safe_event_extract as
select
    event_id,
    case_id,
    event_date,
    date_trunc('week', event_ts) as reporting_week,
    sha256(account_id) as account_hash,
    sha256(user_id) as user_hash,
    policy_category,
    detection_rule,
    risk_score,
    case
        when risk_score >= 75 then 'critical'
        when risk_score >= 50 then 'high'
        when risk_score >= 25 then 'medium'
        else 'low'
    end as risk_band,
    sha256(prompt_text) as prompt_hash,
    sha256(completion_text) as completion_hash,
    prompt_contains_sensitive_data or completion_contains_sensitive_data as sensitive_data_indicator,
    mitigation_action,
    review_status,
    reviewer_id
from abuse_governance.abuse_telemetry;

create or replace view abuse_governance.v_weekly_abuse_trends as
select
    reporting_week,
    policy_category,
    risk_band,
    count(*) as events,
    count(distinct case_id) as cases,
    count(distinct account_hash) as accounts,
    count(distinct user_hash) as users,
    sum(case when sensitive_data_indicator then 1 else 0 end) as sensitive_events
from abuse_governance.v_privacy_safe_event_extract
group by 1, 2, 3;

create or replace view abuse_governance.v_detection_rule_performance as
select
    detection_rule,
    count(*) as events,
    sum(case when review_status = 'confirmed_violation' then 1 else 0 end) as confirmed_violations,
    sum(case when review_status = 'false_positive' then 1 else 0 end) as false_positives,
    sum(case when review_status = 'needs_policy_review' then 1 else 0 end) as policy_reviews,
    avg(risk_score) as avg_risk_score
from abuse_governance.v_privacy_safe_event_extract
group by 1;

create or replace view abuse_governance.v_data_quality_exceptions as
select 'missing_required_telemetry_fields' as check_name, count(*) as failing_rows
from abuse_governance.abuse_telemetry
where event_id is null
   or case_id is null
   or event_ts is null
   or account_id is null
   or user_id is null
   or policy_category is null
   or detection_rule is null
union all
select 'duplicated_event_ids', count(*) - count(distinct event_id)
from abuse_governance.abuse_telemetry
union all
select 'stale_account_signals', count(*)
from abuse_governance.account_signals
where account_signal_updated_at < current_date - interval '90 days'
union all
select 'inconsistent_entitlement_dates', count(*)
from abuse_governance.entitlement_records
where valid_to < valid_from
union all
select 'incomplete_investigation_metadata', count(*)
from abuse_governance.investigation_metadata
where case_status in ('mitigated', 'closed')
  and coalesce(decision_notes_complete, false) = false;

