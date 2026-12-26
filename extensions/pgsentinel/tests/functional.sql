CREATE EXTENSION pg_stat_statements;
CREATE EXTENSION pgsentinel;
SELECT pg_sleep(5), 'pgextwin_sampled_query';
DO $$ BEGIN
 IF (SELECT extversion FROM pg_extension WHERE extname='pgsentinel') IS DISTINCT FROM '1.5.2' THEN RAISE EXCEPTION 'Unexpected SQL version'; END IF;
 IF NOT EXISTS (SELECT 1 FROM pg_active_session_history WHERE top_level_query LIKE 'SELECT pg_sleep(5), %pgextwin_sampled_query%') THEN
  RAISE EXCEPTION 'active session sampling missing';
 END IF;
END $$;
SELECT 'PGSENTINEL_ACTIVE_SESSION_OK' AS result;
