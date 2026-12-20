-- Incremental migration for QUARANTINED manual review metadata (v0.2.0).
-- Idempotent and safe to execute repeatedly. Does not alter 002_generic_intents_mysql.sql.

SET @af_has_qr_by := (
    SELECT COUNT(*) FROM information_schema.columns
    WHERE table_schema = DATABASE()
      AND table_name = 'action_intents'
      AND column_name = 'quarantine_reviewed_by'
);
SET @af_sql_qr_by := IF(@af_has_qr_by = 0,
    'ALTER TABLE action_intents ADD COLUMN quarantine_reviewed_by VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NULL AFTER manual_resolved_at',
    'DO 0');
PREPARE af_stmt_qr_by FROM @af_sql_qr_by;
EXECUTE af_stmt_qr_by;
DEALLOCATE PREPARE af_stmt_qr_by;

SET @af_has_qr_reason := (
    SELECT COUNT(*) FROM information_schema.columns
    WHERE table_schema = DATABASE()
      AND table_name = 'action_intents'
      AND column_name = 'quarantine_review_reason'
);
SET @af_sql_qr_reason := IF(@af_has_qr_reason = 0,
    'ALTER TABLE action_intents ADD COLUMN quarantine_review_reason VARCHAR(256) NULL AFTER quarantine_reviewed_by',
    'DO 0');
PREPARE af_stmt_qr_reason FROM @af_sql_qr_reason;
EXECUTE af_stmt_qr_reason;
DEALLOCATE PREPARE af_stmt_qr_reason;

SET @af_has_qr_at := (
    SELECT COUNT(*) FROM information_schema.columns
    WHERE table_schema = DATABASE()
      AND table_name = 'action_intents'
      AND column_name = 'quarantine_reviewed_at'
);
SET @af_sql_qr_at := IF(@af_has_qr_at = 0,
    'ALTER TABLE action_intents ADD COLUMN quarantine_reviewed_at DATETIME(6) NULL AFTER quarantine_review_reason',
    'DO 0');
PREPARE af_stmt_qr_at FROM @af_sql_qr_at;
EXECUTE af_stmt_qr_at;
DEALLOCATE PREPARE af_stmt_qr_at;
