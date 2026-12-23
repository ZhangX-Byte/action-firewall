-- Policy releases, their activation and the current policy version of a tool (v0.6).
-- Idempotent and safe to execute repeatedly on MySQL 8.4. Additive: a v0.5.x binary
-- keeps working on the result, but it knows no releases and always uses its files.
-- Does not alter migrations 002 to 006. The three indexes are built online, so
-- writes go on meanwhile.

-- 1. A policy text on its way to production. The states and what each of them needs
-- are in internal/release. policy_version, base and report describe the last
-- validation. report is text, because report_hash covers its bytes. single_state lets
-- the database refuse a second release of a tool in SHADOW or ACTIVE. Whoever wrote or
-- reviewed a release is stored as given, with a collation that keeps trailing spaces.
CREATE TABLE IF NOT EXISTS policy_releases (
    tool_name      VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    release_id     VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    revision       BIGINT UNSIGNED NOT NULL DEFAULT 0,
    state          VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    policy_text    MEDIUMTEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    policy_version VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NULL,
    base           CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
    report         MEDIUMTEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NULL,
    report_hash    CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
    author         VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NOT NULL,
    reviewer       VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NULL,
    review_reason  VARCHAR(512) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NULL,
    created_at     DATETIME(6) NOT NULL,
    validated_at   DATETIME(6) NULL,
    shadow_since   DATETIME(6) NULL,
    reviewed_at    DATETIME(6) NULL,
    updated_at     DATETIME(6) NOT NULL,
    single_state   VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin
        GENERATED ALWAYS AS (CASE WHEN state IN ('SHADOW', 'ACTIVE') THEN state END) VIRTUAL,

    PRIMARY KEY (tool_name, release_id),
    UNIQUE KEY uq_release_single_state (tool_name, single_state),
    KEY ix_releases_time (created_at),
    KEY ix_releases_tool_time (tool_name, created_at),
    CONSTRAINT chk_release_state CHECK (
        state IN ('DRAFT', 'VALIDATED', 'SHADOW', 'APPROVED', 'ACTIVE', 'RETIRED', 'REJECTED')
    ),
    CONSTRAINT chk_release_validated CHECK (
        state IN ('DRAFT', 'REJECTED') OR (policy_version IS NOT NULL AND base IS NOT NULL
            AND report IS NOT NULL AND report_hash IS NOT NULL AND validated_at IS NOT NULL)
    ),
    CONSTRAINT chk_release_reviewed CHECK (
        state NOT IN ('APPROVED', 'ACTIVE', 'RETIRED')
            OR (reviewer IS NOT NULL AND reviewed_at IS NOT NULL AND reviewer <> author)
    )
) ENGINE = InnoDB;

-- 2. Which policy a tool uses. seq grows with every activation, release_id NULL means
-- the policy file. Submissions and executions lock this row FOR SHARE before all others.
CREATE TABLE IF NOT EXISTS policy_heads (
    tool_name  VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    seq        BIGINT UNSIGNED NOT NULL DEFAULT 0,
    release_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NULL,
    updated_at DATETIME(6) NOT NULL,

    PRIMARY KEY (tool_name),
    CONSTRAINT fk_head_release FOREIGN KEY (tool_name, release_id)
        REFERENCES policy_releases (tool_name, release_id),
    CONSTRAINT chk_head_never_activated CHECK (seq > 0 OR release_id IS NULL)
) ENGINE = InnoDB;

-- 3. One row per activation. release_id NULL is a return to the policy file.
CREATE TABLE IF NOT EXISTS policy_activations (
    tool_name    VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    seq          BIGINT UNSIGNED NOT NULL,
    release_id   VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NULL,
    activated_by VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin NOT NULL,
    reason       VARCHAR(512) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    activated_at DATETIME(6) NOT NULL,

    PRIMARY KEY (tool_name, seq),
    CONSTRAINT fk_activation_release FOREIGN KEY (tool_name, release_id)
        REFERENCES policy_releases (tool_name, release_id),
    CONSTRAINT chk_activation CHECK (seq > 0 AND (release_id IS NOT NULL OR reason <> ''))
) ENGINE = InnoDB;

-- 4. The version with the latest current_since is the one that evaluates waiting
-- actions again. The unique key makes sure that there is only one. beats is its sign of life:
-- while processes with that version run, one of them counts it up. Nobody compares it
-- with a clock, so the clocks of the hosts may differ.
CREATE TABLE IF NOT EXISTS policy_versions (
    tool_name      VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    policy_version VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    current_since  DATETIME(6) NOT NULL,
    beats          BIGINT UNSIGNED NOT NULL DEFAULT 0,

    PRIMARY KEY (tool_name, policy_version),
    UNIQUE KEY uq_versions_current (tool_name, current_since)
) ENGINE = InnoDB;

-- 5. What a release in SHADOW would have decided, next to the active policy. There is
-- no foreign key, because each count would lock the row of the release.
CREATE TABLE IF NOT EXISTS policy_shadow_stats (
    tool_name       VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    release_id      VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    hour            DATETIME NOT NULL,
    active_decision VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    shadow_decision VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    evaluations     BIGINT UNSIGNED NOT NULL,

    PRIMARY KEY (tool_name, release_id, hour, active_decision, shadow_decision),
    CONSTRAINT chk_shadow_decisions CHECK (
        active_decision IN ('allow', 'approve', 'quarantine', 'deny')
        AND shadow_decision IN ('allow', 'approve', 'quarantine', 'deny')
    )
) ENGINE = InnoDB;

-- 6. Waiting actions of a tool by policy version, in the order in which a sweep takes
-- them. As long as nothing is outdated the sweep reads one entry per version.
SET @af_has_policy_index := (
    SELECT COUNT(*) FROM information_schema.statistics
    WHERE table_schema = DATABASE()
      AND table_name = 'action_intents'
      AND index_name = 'ix_intents_policy'
);
SET @af_sql_policy_index := IF(@af_has_policy_index = 0,
    'ALTER TABLE action_intents
       ADD KEY ix_intents_policy (state, tool_name, policy_version, next_run_at, created_at)',
    'DO 0');
PREPARE af_stmt_policy_index FROM @af_sql_policy_index;
EXECUTE af_stmt_policy_index;
DEALLOCATE PREPARE af_stmt_policy_index;

-- 7. The latest actions of a tool in all tenants, which a validation replays.
SET @af_has_tool_index := (
    SELECT COUNT(*) FROM information_schema.statistics
    WHERE table_schema = DATABASE()
      AND table_name = 'action_intents'
      AND index_name = 'ix_intents_tool_time'
);
SET @af_sql_tool_index := IF(@af_has_tool_index = 0,
    'ALTER TABLE action_intents ADD KEY ix_intents_tool_time (tool_name, created_at)',
    'DO 0');
PREPARE af_stmt_tool_index FROM @af_sql_tool_index;
EXECUTE af_stmt_tool_index;
DEALLOCATE PREPARE af_stmt_tool_index;

-- 8. Slots by the secret with which their holder can be found, for the rotation of the
-- idempotency secret.
SET @af_has_slot_key_index := (
    SELECT COUNT(*) FROM information_schema.statistics
    WHERE table_schema = DATABASE()
      AND table_name = 'idempotency_slots'
      AND index_name = 'ix_slots_key'
);
SET @af_sql_slot_key_index := IF(@af_has_slot_key_index = 0,
    'ALTER TABLE idempotency_slots ADD KEY ix_slots_key (key_id, updated_at)',
    'DO 0');
PREPARE af_stmt_slot_key_index FROM @af_sql_slot_key_index;
EXECUTE af_stmt_slot_key_index;
DEALLOCATE PREPARE af_stmt_slot_key_index;
