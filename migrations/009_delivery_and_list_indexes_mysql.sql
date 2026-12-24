-- Two indexes (v1.0). Idempotent and safe to execute repeatedly on MySQL 8.4. v0.6 keeps
-- working on the result, and MySQL builds both while others read and write. Does not alter
-- migrations 002 to 008.

-- 1. Due messages of one kind. The worker asks for each kind on its own, so that a receiver
-- that hangs holds up nothing but the messages of its kind. v0.6 uses ix_outbox_due, which
-- the removal of delivered messages needs as well.
SET @af_has_kind_index := (
    SELECT COUNT(*) FROM information_schema.statistics
    WHERE table_schema = DATABASE()
      AND table_name = 'outbox_events'
      AND index_name = 'ix_outbox_kind_due'
);
SET @af_sql_kind_index := IF(@af_has_kind_index = 0,
    'ALTER TABLE outbox_events
       ADD KEY ix_outbox_kind_due (kind, delivered_at, dead_at, next_at),
       ALGORITHM = INPLACE, LOCK = NONE',
    'DO 0');
PREPARE af_stmt_kind_index FROM @af_sql_kind_index;
EXECUTE af_stmt_kind_index;
DEALLOCATE PREPARE af_stmt_kind_index;

-- 2. The newest actions of a tenant, for the list in the console. action_id is the second key
-- of the order. It is part of the primary key and takes no more space here, but only if
-- it is named does MySQL 8.0 read the page from the index instead of sorting all actions.
SET @af_has_created_index := (
    SELECT COUNT(*) FROM information_schema.statistics
    WHERE table_schema = DATABASE()
      AND table_name = 'action_intents'
      AND index_name = 'ix_intents_created'
);
SET @af_sql_created_index := IF(@af_has_created_index = 0,
    'ALTER TABLE action_intents
       ADD KEY ix_intents_created (tenant_id, created_at, action_id),
       ALGORITHM = INPLACE, LOCK = NONE',
    'DO 0');
PREPARE af_stmt_created_index FROM @af_sql_created_index;
EXECUTE af_stmt_created_index;
DEALLOCATE PREPARE af_stmt_created_index;
