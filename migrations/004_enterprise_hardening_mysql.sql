-- Incremental enterprise hardening migration (v0.2.3).
-- Idempotent and safe to execute repeatedly on MySQL 8.0+ / 8.4.
-- Does not alter 002_generic_intents_mysql.sql or 003_quarantine_review_mysql.sql.

-- 1. Persist redacted authoritative fact snapshot alongside fact_snapshot_hash.
SET @af_has_fact_snapshot := (
    SELECT COUNT(*) FROM information_schema.columns
    WHERE table_schema = DATABASE()
      AND table_name = 'action_intents'
      AND column_name = 'fact_snapshot'
);
SET @af_sql_fact_snapshot := IF(@af_has_fact_snapshot = 0,
    'ALTER TABLE action_intents ADD COLUMN fact_snapshot JSON NULL AFTER fact_source_version',
    'DO 0');
PREPARE af_stmt_fact_snapshot FROM @af_sql_fact_snapshot;
EXECUTE af_stmt_fact_snapshot;
DEALLOCATE PREPARE af_stmt_fact_snapshot;

-- 2. Persist required external evidence reference when reconciling UNKNOWN intents.
SET @af_has_evidence_ref := (
    SELECT COUNT(*) FROM information_schema.columns
    WHERE table_schema = DATABASE()
      AND table_name = 'action_intents'
      AND column_name = 'manual_resolve_evidence_ref'
);
SET @af_sql_evidence_ref := IF(@af_has_evidence_ref = 0,
    'ALTER TABLE action_intents ADD COLUMN manual_resolve_evidence_ref VARCHAR(256) NULL AFTER manual_resolved_at',
    'DO 0');
PREPARE af_stmt_evidence_ref FROM @af_sql_evidence_ref;
EXECUTE af_stmt_evidence_ref;
DEALLOCATE PREPARE af_stmt_evidence_ref;

-- 3. Extend chk_intents_failure_class to include DOWNSTREAM_PENDING (HTTP 202 / async processing).
SET @af_has_pending_fc := (
    SELECT COUNT(*) FROM information_schema.check_constraints
    WHERE constraint_schema = DATABASE()
      AND constraint_name = 'chk_intents_failure_class'
      AND check_clause LIKE '%DOWNSTREAM_PENDING%'
);
SET @af_has_old_fc := (
    SELECT COUNT(*) FROM information_schema.table_constraints
    WHERE table_schema = DATABASE()
      AND table_name = 'action_intents'
      AND constraint_name = 'chk_intents_failure_class'
);
SET @af_sql_drop_fc := IF(@af_has_pending_fc = 0 AND @af_has_old_fc > 0,
    'ALTER TABLE action_intents DROP CHECK chk_intents_failure_class',
    'DO 0');
PREPARE af_stmt_drop_fc FROM @af_sql_drop_fc;
EXECUTE af_stmt_drop_fc;
DEALLOCATE PREPARE af_stmt_drop_fc;

SET @af_sql_add_fc := IF(@af_has_pending_fc = 0,
    'ALTER TABLE action_intents ADD CONSTRAINT chk_intents_failure_class CHECK (failure_class IS NULL OR failure_class IN (''PRE_EXECUTION'', ''DOWNSTREAM_REJECTED'', ''DOWNSTREAM_TIMEOUT'', ''DOWNSTREAM_PENDING'', ''MANUAL_RECONCILED''))',
    'DO 0');
PREPARE af_stmt_add_fc FROM @af_sql_add_fc;
EXECUTE af_stmt_add_fc;
DEALLOCATE PREPARE af_stmt_add_fc;
