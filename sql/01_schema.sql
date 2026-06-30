create schema if not exists abuse_governance;

create table if not exists abuse_governance.abuse_telemetry (
    event_id varchar primary key,
    case_id varchar not null,
    event_ts timestamp not null,
    event_date date not null,
    account_id varchar not null,
    user_id varchar not null,
    policy_category varchar,
    detection_rule varchar,
    risk_score integer,
    prompt_text varchar,
    completion_text varchar,
    prompt_contains_sensitive_data boolean,
    completion_contains_sensitive_data boolean,
    mitigation_action varchar,
    review_status varchar,
    reviewer_id varchar
);

create table if not exists abuse_governance.account_signals (
    account_id varchar primary key,
    account_created_at timestamp,
    account_status varchar,
    account_signal_updated_at timestamp,
    region varchar,
    prior_confirmed_violations integer
);

create table if not exists abuse_governance.entitlement_records (
    account_id varchar primary key,
    plan varchar,
    seat_count integer,
    monthly_case_review_limit integer,
    entitlement_status varchar,
    valid_from date,
    valid_to date
);

create table if not exists abuse_governance.investigation_metadata (
    case_id varchar primary key,
    opened_at timestamp,
    owner_team varchar,
    case_severity varchar,
    case_status varchar,
    decision_notes_complete boolean,
    final_decision varchar
);

