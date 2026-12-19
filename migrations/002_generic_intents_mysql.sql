-- Generic three-table Action Intent schema for MySQL 8.4 / InnoDB.
-- Safe on both an empty database and a pre-existing legacy database: any
-- legacy action_intents table is renamed to action_intents_legacy_001 without
-- dropping existing tables.
-- The application runs every transaction at READ COMMITTED.

SET @af_has_legacy_intents := (
    SELECT COUNT(*) FROM information_schema.columns
    WHERE table_schema = DATABASE()
      AND table_name = 'action_intents'
      AND column_name = 'approval_routes'
);
SET @af_rename_sql := IF(@af_has_legacy_intents > 0,
    'RENAME TABLE action_intents TO action_intents_legacy_001',
    'DO 0');
PREPARE af_rename_stmt FROM @af_rename_sql;
EXECUTE af_rename_stmt;
DEALLOCATE PREPARE af_rename_stmt;

CREATE TABLE IF NOT EXISTS idempotency_slots (
    tenant_id         VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    idempotency_key   CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    current_action_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NULL,
    generation        BIGINT UNSIGNED NOT NULL DEFAULT 0,
    created_at        DATETIME(6) NOT NULL,
    updated_at        DATETIME(6) NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
) ENGINE = InnoDB;

CREATE TABLE IF NOT EXISTS action_intents (
    tenant_id            VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    action_id            VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    actor_id             VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    subject_id           VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NULL,
    tool_name            VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    idempotency_key      CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    nonce_hash           CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,

    action_hash          CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    policy_version       VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,

    state                VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    failure_class        VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NULL,
    failure_reason       VARCHAR(128) NULL,

    action_payload       JSON NOT NULL,
    required_routes      JSON NOT NULL,
    result_payload       JSON NULL,

    fact_snapshot_hash   CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
    fact_source_version  VARCHAR(256) NULL,

    executor_id          VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NULL,
    execution_attempt_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NULL,

    approved_at          DATETIME(6) NULL,
    expires_at           DATETIME(6) NOT NULL,
    manual_resolved_by   VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NULL,
    manual_resolved_at   DATETIME(6) NULL,

    version              BIGINT UNSIGNED NOT NULL DEFAULT 0,
    created_at           DATETIME(6) NOT NULL,
    updated_at           DATETIME(6) NOT NULL,

    PRIMARY KEY (tenant_id, action_id),
    KEY ix_intents_idempotency (tenant_id, idempotency_key, created_at),
    KEY ix_intents_state (tenant_id, state, expires_at),
    KEY ix_intents_actor_tool_time (tenant_id, actor_id, tool_name, created_at),
    KEY ix_intents_subject_tool_time (tenant_id, subject_id, tool_name, created_at),
    UNIQUE KEY uq_intents_nonce (tenant_id, nonce_hash),

    CONSTRAINT chk_intents_state CHECK (
        state IN (
            'CREATED', 'PENDING_APPROVAL', 'APPROVED', 'RECHECKING',
            'EXECUTING', 'SUCCEEDED', 'FAILED', 'EXPIRED',
            'REJECTED', 'QUARANTINED', 'UNKNOWN'
        )
    ),
    CONSTRAINT chk_intents_failure_class CHECK (
        failure_class IS NULL OR failure_class IN (
            'PRE_EXECUTION', 'DOWNSTREAM_REJECTED', 'DOWNSTREAM_TIMEOUT', 'MANUAL_RECONCILED'
        )
    ),
    CONSTRAINT chk_intents_required_routes CHECK (JSON_TYPE(required_routes) = 'ARRAY')
) ENGINE = InnoDB;

CREATE TABLE IF NOT EXISTS approval_grants (
    tenant_id      VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    action_id      VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    route_id       VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    action_hash    CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    policy_version VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    approved_by    VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    token_id       VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NULL,
    token_hash     CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
    approved_at    DATETIME(6) NOT NULL,
    expires_at     DATETIME(6) NOT NULL,

    PRIMARY KEY (tenant_id, action_id, route_id),
    UNIQUE KEY uq_grant_token_id (tenant_id, token_id),
    UNIQUE KEY uq_grant_token_hash (tenant_id, token_hash),
    CONSTRAINT fk_grant_intent FOREIGN KEY (tenant_id, action_id)
        REFERENCES action_intents (tenant_id, action_id),
    CONSTRAINT chk_grant_token_reference CHECK (token_id IS NOT NULL OR token_hash IS NOT NULL)
) ENGINE = InnoDB;
