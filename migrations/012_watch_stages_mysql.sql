-- Preserve historical submitted alerts and their delivery IDs.
SET @af_watch_check := (
  SELECT COUNT(*) FROM information_schema.table_constraints
  WHERE table_schema=DATABASE() AND table_name='action_alerts'
    AND constraint_name='chk_alert_stage'
);
SET @af_watch_sql := IF(@af_watch_check=1,
  'ALTER TABLE action_alerts DROP CHECK chk_alert_stage,
     ADD CONSTRAINT chk_watch_stage CHECK(stage IN (''submitted'',''review'',''recheck'',''execution'',''resolution''))',
  'DO 0');
PREPARE af_watch_stmt FROM @af_watch_sql;
EXECUTE af_watch_stmt;
DEALLOCATE PREPARE af_watch_stmt;
