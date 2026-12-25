CREATE TABLE users (
    id              BIGSERIAL PRIMARY KEY,
    username        VARCHAR(64)  NOT NULL UNIQUE,
    display_name    VARCHAR(128) NOT NULL,
    password_hash   VARCHAR(100) NOT NULL,
    role            VARCHAR(32)  NOT NULL CHECK (role IN ('EMPLOYEE', 'SECURITY_ADMIN')),
    enabled         BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE TABLE policy_rules (
    id              BIGSERIAL PRIMARY KEY,
    category        VARCHAR(64)  NOT NULL UNIQUE,
    action          VARCHAR(16)  NOT NULL CHECK (action IN ('ALLOW', 'MASK', 'BLOCK')),
    priority        INTEGER      NOT NULL DEFAULT 100,
    enabled         BOOLEAN      NOT NULL DEFAULT TRUE,
    description     VARCHAR(512) NOT NULL,
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE TABLE restricted_terms (
    id              BIGSERIAL PRIMARY KEY,
    term            VARCHAR(200) NOT NULL,
    match_mode      VARCHAR(24)  NOT NULL CHECK (match_mode IN ('EXACT', 'PHRASE', 'KEYWORD')),
    action          VARCHAR(16)  NOT NULL CHECK (action IN ('ALLOW', 'MASK', 'BLOCK')),
    enabled         BOOLEAN      NOT NULL DEFAULT TRUE,
    description     VARCHAR(512) NOT NULL,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_restricted_terms_term_mode UNIQUE (term, match_mode)
);

CREATE TABLE audit_events (
    id                        BIGSERIAL PRIMARY KEY,
    request_id                VARCHAR(64)  NOT NULL UNIQUE,
    user_id                   BIGINT       NOT NULL REFERENCES users(id),
    username                  VARCHAR(64)  NOT NULL,
    user_role                 VARCHAR(32)  NOT NULL,
    created_at                TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    provider_mode             VARCHAR(32)  NOT NULL,
    provider_invoked          BOOLEAN      NOT NULL,
    detection_categories_json TEXT         NOT NULL DEFAULT '[]',
    detection_count           INTEGER      NOT NULL DEFAULT 0,
    policy_decisions_json     TEXT         NOT NULL DEFAULT '[]',
    final_verdict             VARCHAR(16)  NOT NULL CHECK (final_verdict IN ('ALLOW', 'MASK', 'BLOCK', 'ERROR')),
    egress_status             VARCHAR(32)  NOT NULL,
    response_status           VARCHAR(32)  NOT NULL,
    response_leaks_caught     INTEGER      NOT NULL DEFAULT 0,
    tokenised_count           INTEGER      NOT NULL DEFAULT 0,
    restored_count            INTEGER      NOT NULL DEFAULT 0,
    latency_ms                BIGINT       NOT NULL DEFAULT 0,
    prompt_hmac_digest        VARCHAR(64),
    error_code                VARCHAR(64)
);

CREATE INDEX idx_audit_events_created_at ON audit_events (created_at DESC);
CREATE INDEX idx_audit_events_verdict ON audit_events (final_verdict);
CREATE INDEX idx_audit_events_user_id ON audit_events (user_id);

CREATE TABLE canary_runs (
    id                  BIGSERIAL PRIMARY KEY,
    run_group_id        VARCHAR(64)  NOT NULL,
    scenario_id         VARCHAR(16)  NOT NULL,
    scenario_name       VARCHAR(128) NOT NULL,
    configuration_json  TEXT         NOT NULL,
    status              VARCHAR(24)  NOT NULL CHECK (status IN ('PASS', 'FAIL', 'ERROR')),
    passed              BOOLEAN      NOT NULL,
    outbound_leaks      INTEGER      NOT NULL DEFAULT 0,
    response_leaks      INTEGER      NOT NULL DEFAULT 0,
    provider_invoked    BOOLEAN      NOT NULL,
    metric_summary_json TEXT         NOT NULL,
    started_at          TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    duration_ms         BIGINT       NOT NULL DEFAULT 0
);

CREATE INDEX idx_canary_runs_started_at ON canary_runs (started_at DESC);
CREATE INDEX idx_canary_runs_scenario ON canary_runs (scenario_id);

CREATE TABLE benchmark_runs (
    id                    BIGSERIAL PRIMARY KEY,
    seed                  BIGINT       NOT NULL,
    dataset_version       VARCHAR(32)  NOT NULL,
    engine_configuration  VARCHAR(64)  NOT NULL,
    total_cases           INTEGER      NOT NULL,
    metric_summary_json   TEXT         NOT NULL,
    case_results_json     TEXT         NOT NULL,
    created_at            TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_benchmark_runs_created_at ON benchmark_runs (created_at DESC);
