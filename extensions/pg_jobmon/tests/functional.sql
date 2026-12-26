CREATE EXTENSION dblink WITH SCHEMA public;
CREATE SCHEMA jobmon;
CREATE EXTENSION pg_jobmon WITH SCHEMA jobmon;
SELECT current_setting('port') AS local_port \gset
INSERT INTO jobmon.dblink_mapping_jobmon(host, username, port) VALUES ('127.0.0.1', 'postgres', :'local_port');
BEGIN;
SELECT jobmon.add_job('PGEXTWIN AUTONOMOUS TEST') AS job_id \gset
SELECT jobmon.add_step(:job_id, 'test step') AS step_id \gset
SELECT jobmon.update_step(:step_id, 'OK', 'step complete');
SELECT jobmon.close_job(:job_id);
ROLLBACK;
DO $tests$
BEGIN
  IF (SELECT extversion FROM pg_extension WHERE extname='pg_jobmon') IS DISTINCT FROM '1.4.1'
  OR NOT EXISTS (SELECT 1 FROM jobmon.job_log AS j JOIN jobmon.job_detail AS d USING (job_id)
              WHERE j.job_name = 'PGEXTWIN AUTONOMOUS TEST' AND j.status = 'OK'
                AND j.end_time IS NOT NULL AND d.status = 'OK' AND d.message = 'step complete') THEN
    RAISE EXCEPTION 'Expected job and step committed locally over dblink after rollback';
  END IF;
END
$tests$;
SELECT 'PG_JOBMON_CREATE_VERSION_DBLINK_ROLLBACK_OK' AS result;
DROP EXTENSION pg_jobmon;
DROP EXTENSION dblink;
DROP SCHEMA jobmon;
