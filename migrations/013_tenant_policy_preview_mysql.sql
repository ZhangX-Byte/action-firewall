-- Bound interactive replay reads to one tenant and tool, even when other
-- tenants have many recent operations for the same shared tool.
SET @af_has_tenant_tool_time := (
    SELECT COUNT(*) FROM information_schema.statistics
    WHERE table_schema = DATABASE()
      AND table_name = 'action_intents'
      AND index_name = 'ix_intents_tenant_tool_time'
);
SET @af_sql_tenant_tool_time := IF(@af_has_tenant_tool_time = 0,
    'ALTER TABLE action_intents
       ADD KEY ix_intents_tenant_tool_time (tenant_id, tool_name, created_at, action_id),
       ALGORITHM = INPLACE, LOCK = NONE',
    'DO 0');
PREPARE af_stmt_tenant_tool_time FROM @af_sql_tenant_tool_time;
EXECUTE af_stmt_tenant_tool_time;
DEALLOCATE PREPARE af_stmt_tenant_tool_time;
