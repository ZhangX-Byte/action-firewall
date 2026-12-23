-- Leases, approval rounds, execution attempts, audit chain and outbox (v0.4).
-- Idempotent and safe to execute repeatedly on MySQL 8.4. Additive: a v0.3.x
-- binary keeps working on the result. Does not alter migrations 002 to 004.
-- Each guard below protects one ALTER statement, which MySQL applies completely
-- or not at all, so an interrupted run can simply be repeated.
-- Changing the check constraint copies action_intents and blocks writes to it
-- meanwhile. Plan a maintenance window for large tables.

-- 1. Columns of action_intents.
SET @af_has_lease_columns := (
    SELECT COUNT(*) FROM information_schema.columns
    WHERE table_schema = DATABASE()
      AND table_name = 'action_intents'
      AND column_name = 'approval_round'
);
SET @af_sql_lease_columns := IF(@af_has_lease_columns = 0,
    'ALTER TABLE action_intents
       ADD COLUMN approval_rules  JSON NULL,
       ADD COLUMN approval_round  INT UNSIGNED NOT NULL DEFAULT 1,
       ADD COLUMN reservations    JSON NULL,
       ADD COLUMN lease_owner     VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NULL,
       ADD COLUMN lease_until     DATETIME(6) NULL,
       ADD COLUMN next_run_at     DATETIME(6) NULL,
       ADD COLUMN claim_count     INT UNSIGNED NOT NULL DEFAULT 0,
       ADD COLUMN reconcile_count INT UNSIGNED NOT NULL DEFAULT 0',
    'DO 0');
PREPARE af_stmt_lease_columns FROM @af_sql_lease_columns;
EXECUTE af_stmt_lease_columns;
DEALLOCATE PREPARE af_stmt_lease_columns;

-- 2. Indexes for workers and sweepers, which look at every tenant.
SET @af_has_run_index := (
    SELECT COUNT(*) FROM information_schema.statistics
    WHERE table_schema = DATABASE()
      AND table_name = 'action_intents'
      AND index_name = 'ix_intents_next_run'
);
SET @af_sql_run_index := IF(@af_has_run_index = 0,
    'ALTER TABLE action_intents
       ADD KEY ix_intents_next_run (state, next_run_at),
       ADD KEY ix_intents_lease (state, lease_until)',
    'DO 0');
PREPARE af_stmt_run_index FROM @af_sql_run_index;
EXECUTE af_stmt_run_index;
DEALLOCATE PREPARE af_stmt_run_index;

-- 3. failure_class NOT_APPLIED. The clause keeps DOWNSTREAM_PENDING, by which
-- migration 004 recognizes that it has nothing left to do.
SET @af_has_not_applied_fc := (
    SELECT COUNT(*) FROM information_schema.check_constraints
    WHERE constraint_schema = DATABASE()
      AND constraint_name = 'chk_intents_failure_class'
      AND check_clause LIKE '%NOT_APPLIED%'
);
SET @af_has_fc := (
    SELECT COUNT(*) FROM information_schema.table_constraints
    WHERE table_schema = DATABASE()
      AND table_name = 'action_intents'
      AND constraint_name = 'chk_intents_failure_class'
);
SET @af_sql_not_applied_fc := IF(@af_has_not_applied_fc = 0,
    CONCAT('ALTER TABLE action_intents ',
        IF(@af_has_fc > 0, 'DROP CHECK chk_intents_failure_class, ', ''),
        'ADD CONSTRAINT chk_intents_failure_class CHECK (failure_class IS NULL OR failure_class IN (''PRE_EXECUTION'', ''DOWNSTREAM_REJECTED'', ''DOWNSTREAM_TIMEOUT'', ''DOWNSTREAM_PENDING'', ''MANUAL_RECONCILED'', ''NOT_APPLIED''))'),
    'DO 0');
PREPARE af_stmt_not_applied_fc FROM @af_sql_not_applied_fc;
EXECUTE af_stmt_not_applied_fc;
DEALLOCATE PREPARE af_stmt_not_applied_fc;

-- 4. One grant per route and approval round.
SET @af_has_grant_round := (
    SELECT COUNT(*) FROM information_schema.columns
    WHERE table_schema = DATABASE()
      AND table_name = 'approval_grants'
      AND column_name = 'round'
);
SET @af_sql_grant_round := IF(@af_has_grant_round = 0,
    'ALTER TABLE approval_grants
       ADD COLUMN round INT UNSIGNED NOT NULL DEFAULT 1,
       DROP PRIMARY KEY,
       ADD PRIMARY KEY (tenant_id, action_id, route_id, round)',
    'DO 0');
PREPARE af_stmt_grant_round FROM @af_sql_grant_round;
EXECUTE af_stmt_grant_round;
DEALLOCATE PREPARE af_stmt_grant_round;

-- 5. Which secret an idempotency key was derived with. NULL is the first one.
SET @af_has_slot_key_id := (
    SELECT COUNT(*) FROM information_schema.columns
    WHERE table_schema = DATABASE()
      AND table_name = 'idempotency_slots'
      AND column_name = 'key_id'
);
SET @af_sql_slot_key_id := IF(@af_has_slot_key_id = 0,
    'ALTER TABLE idempotency_slots ADD COLUMN key_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NULL',
    'DO 0');
PREPARE af_stmt_slot_key_id FROM @af_sql_slot_key_id;
EXECUTE af_stmt_slot_key_id;
DEALLOCATE PREPARE af_stmt_slot_key_id;

-- 6. One row per execution, written before the request is sent.
CREATE TABLE IF NOT EXISTS execution_attempts (
    tenant_id             VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    attempt_id            VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    action_id             VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    worker_id             VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    created_at            DATETIME(6) NOT NULL,
    sent_at               DATETIME(6) NULL,
    credential_expires_at DATETIME(6) NOT NULL,
    finished_at           DATETIME(6) NULL,
    outcome               VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NULL,
    outcome_detail        JSON NULL,
    late                  BOOLEAN NOT NULL DEFAULT FALSE,
    query_count           INT UNSIGNED NOT NULL DEFAULT 0,
    last_query_at         DATETIME(6) NULL,
    last_query_result     VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NULL,

    PRIMARY KEY (tenant_id, attempt_id),
    KEY ix_attempts_action (tenant_id, action_id, created_at),
    CONSTRAINT fk_attempt_intent FOREIGN KEY (tenant_id, action_id)
        REFERENCES action_intents (tenant_id, action_id)
) ENGINE = InnoDB;

-- 7. Hash chain per action. There is no foreign key, because refused submissions
-- are recorded without an intent. payload is text: the JSON type sorts keys,
-- which would break the hash. actor_id, tool, state and decision repeat the first
-- 128 characters of the payload fields, because a search must not parse payloads.
-- Their collation does not ignore trailing spaces. ix_audit_time contains them, so
-- a search reads the wide rows only of the events it returns.
CREATE TABLE IF NOT EXISTS audit_events (
    tenant_id      VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    action_id      VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    seq            BIGINT UNSIGNED NOT NULL,
    event_id       VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    event_type     VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    occurred_at    DATETIME(6) NOT NULL,
    actor_id       VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NULL,
    tool           VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NULL,
    state          VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NULL,
    decision       VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NULL,
    payload        MEDIUMTEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    prev_hash      CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    event_hash     CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    format_version SMALLINT UNSIGNED NOT NULL,

    PRIMARY KEY (tenant_id, action_id, seq),
    UNIQUE KEY uq_audit_event_id (event_id),
    KEY ix_audit_time (tenant_id, occurred_at, action_id, seq, event_type, actor_id, tool, state, decision)
) ENGINE = InnoDB;

-- 8. Messages to deliver after a commit. payload is text, so that receivers get
-- the stored bytes. Open messages have neither delivered_at nor dead_at.
CREATE TABLE IF NOT EXISTS outbox_events (
    event_id     VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    tenant_id    VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    action_id    VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    kind         VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    payload      MEDIUMTEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    next_at      DATETIME(6) NOT NULL,
    attempts     INT UNSIGNED NOT NULL DEFAULT 0,
    delivered_at DATETIME(6) NULL,
    dead_at      DATETIME(6) NULL,
    last_error   VARCHAR(512) NULL,
    created_at   DATETIME(6) NOT NULL,

    PRIMARY KEY (event_id),
    KEY ix_outbox_due (delivered_at, dead_at, next_at),
    KEY ix_outbox_action (tenant_id, action_id)
) ENGINE = InnoDB;
