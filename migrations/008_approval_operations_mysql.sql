-- People, reassignments, delegations, escalation and audit anchors (v0.6 part B).
-- Idempotent and safe to execute repeatedly on MySQL 8.4. Additive: v0.5 and part A of
-- v0.6 keep working on the result. They write ASCII names, ignore reassignments and
-- delegations, and escalate nothing, so nobody may use these before all processes run
-- part B. Does not alter migrations 002 to 007.
-- Steps 1 and 2 copy action_intents and approval_grants and block writes to them
-- meanwhile, because MySQL cannot convert a column to another character set in place. Plan
-- a maintenance window for large tables. The indexes are built online.

-- 1. Reviewers and resolvers, and what an escalation needs. The collation compares by
-- bytes and keeps trailing spaces. Whether two names mean one person is decided by the
-- program alone (staging.SamePrincipal). round_started_at is NULL in rows of older
-- versions, which count from created_at.
SET @af_has_escalation := (
    SELECT COUNT(*) FROM information_schema.columns
    WHERE table_schema = DATABASE()
      AND table_name = 'action_intents'
      AND column_name = 'escalated_at'
);
SET @af_sql_escalation := IF(@af_has_escalation = 0,
    'ALTER TABLE action_intents
       MODIFY COLUMN manual_resolved_by     VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NULL,
       MODIFY COLUMN quarantine_reviewed_by VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NULL,
       ADD COLUMN round_started_at DATETIME(6) NULL,
       ADD COLUMN escalated_at     DATETIME(6) NULL',
    'DO 0');
PREPARE af_stmt_escalation FROM @af_sql_escalation;
EXECUTE af_stmt_escalation;
DEALLOCATE PREPARE af_stmt_escalation;

-- 2. Approvers, and whose right they have used, if it is not their own.
SET @af_has_delegated_grants := (
    SELECT COUNT(*) FROM information_schema.columns
    WHERE table_schema = DATABASE()
      AND table_name = 'approval_grants'
      AND column_name = 'delegation_id'
);
SET @af_sql_delegated_grants := IF(@af_has_delegated_grants = 0,
    'ALTER TABLE approval_grants
       MODIFY COLUMN approved_by VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NOT NULL,
       ADD COLUMN on_behalf_of  VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NULL,
       ADD COLUMN delegation_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NULL,
       ADD CONSTRAINT chk_grant_delegation CHECK ((on_behalf_of IS NULL) = (delegation_id IS NULL))',
    'DO 0');
PREPARE af_stmt_delegated_grants FROM @af_sql_delegated_grants;
EXECUTE af_stmt_delegated_grants;
DEALLOCATE PREPARE af_stmt_delegated_grants;

-- 3. Rounds of a tool that nobody was reminded of, the oldest first.
SET @af_has_escalation_index := (
    SELECT COUNT(*) FROM information_schema.statistics
    WHERE table_schema = DATABASE()
      AND table_name = 'action_intents'
      AND index_name = 'ix_intents_escalation'
);
SET @af_sql_escalation_index := IF(@af_has_escalation_index = 0,
    'ALTER TABLE action_intents
       ADD KEY ix_intents_escalation (state, tool_name, escalated_at, round_started_at, created_at),
       ALGORITHM = INPLACE, LOCK = NONE',
    'DO 0');
PREPARE af_stmt_escalation_index FROM @af_sql_escalation_index;
EXECUTE af_stmt_escalation_index;
DEALLOCATE PREPARE af_stmt_escalation_index;

-- 4. Events of all tenants by time, for the anchors. The index ends with the primary key,
-- so it has everything they need to find the chains of an hour.
SET @af_has_occurred_index := (
    SELECT COUNT(*) FROM information_schema.statistics
    WHERE table_schema = DATABASE()
      AND table_name = 'audit_events'
      AND index_name = 'ix_audit_occurred'
);
SET @af_sql_occurred_index := IF(@af_has_occurred_index = 0,
    'ALTER TABLE audit_events ADD KEY ix_audit_occurred (occurred_at), ALGORITHM = INPLACE, LOCK = NONE',
    'DO 0');
PREPARE af_stmt_occurred_index FROM @af_sql_occurred_index;
EXECUTE af_stmt_occurred_index;
DEALLOCATE PREPARE af_stmt_occurred_index;

-- 5. Who alone decides a route in a round. A policy admin can replace the person, which
-- the audit chain of the action remembers.
CREATE TABLE IF NOT EXISTS approval_reassignments (
    tenant_id   VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    action_id   VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    route_id    VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    round       INT UNSIGNED NOT NULL,
    assigned_to VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NOT NULL,
    assigned_by VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NOT NULL,
    reason      VARCHAR(512) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    assigned_at DATETIME(6) NOT NULL,

    PRIMARY KEY (tenant_id, action_id, route_id, round),
    CONSTRAINT fk_reassignment_intent FOREIGN KEY (tenant_id, action_id)
        REFERENCES action_intents (tenant_id, action_id)
) ENGINE = InnoDB;

-- 6. Whose route somebody else may decide, and until when.
CREATE TABLE IF NOT EXISTS approval_delegations (
    tenant_id     VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    delegation_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    route_id      VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    delegator     VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NOT NULL,
    delegate      VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NOT NULL,
    reason        VARCHAR(512) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    created_at    DATETIME(6) NOT NULL,
    ends_at       DATETIME(6) NOT NULL,
    ended_at      DATETIME(6) NULL,
    ended_by      VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NULL,

    PRIMARY KEY (tenant_id, delegation_id),
    KEY ix_delegations_delegate (tenant_id, delegate, ends_at),
    KEY ix_delegations_delegator (tenant_id, delegator, ends_at),
    KEY ix_delegations_time (tenant_id, created_at),
    CONSTRAINT chk_delegation_people CHECK (delegator <> delegate),
    CONSTRAINT chk_delegation_time CHECK (ends_at > created_at AND ends_at <= created_at + INTERVAL 14 DAY),
    CONSTRAINT chk_delegation_end CHECK ((ended_at IS NULL) = (ended_by IS NULL))
) ENGINE = InnoDB;

-- 7. One row per full hour. root covers previous_root, the hour and the lines of
-- audit_anchor_chains, see ports.AnchorHash.
CREATE TABLE IF NOT EXISTS audit_anchors (
    hour          DATETIME NOT NULL,
    chains        BIGINT UNSIGNED NOT NULL,
    events        BIGINT UNSIGNED NOT NULL,
    root          CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    previous_root CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    closed_at     DATETIME(6) NOT NULL,

    PRIMARY KEY (hour)
) ENGINE = InnoDB;

-- 8. The lines of the anchors: how far each chain had come. Without them nobody could say
-- which chain is missing. The row with the largest last_seq of a chain says which of its
-- events an anchor has seen.
CREATE TABLE IF NOT EXISTS audit_anchor_chains (
    tenant_id VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    action_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    last_seq  BIGINT UNSIGNED NOT NULL,
    hour      DATETIME NOT NULL,
    last_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    events    BIGINT UNSIGNED NOT NULL,

    PRIMARY KEY (tenant_id, action_id, last_seq),
    UNIQUE KEY uq_anchor_line (hour, tenant_id, action_id)
) ENGINE = InnoDB;

-- 9. Work that one process does for all: 'anchors' is only a lock, 'verification' has a
-- lease and the last result.
CREATE TABLE IF NOT EXISTS audit_jobs (
    job         VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    owner       VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NULL,
    lease_until DATETIME(6) NULL,
    finished_at DATETIME(6) NULL,
    result      TEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NULL,

    PRIMARY KEY (job)
) ENGINE = InnoDB;
