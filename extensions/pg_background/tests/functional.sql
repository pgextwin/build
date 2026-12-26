CREATE EXTENSION pg_background;
DO $$
DECLARE h pg_background_handle; ans int;
BEGIN
 IF (SELECT extversion FROM pg_extension WHERE extname='pg_background') IS DISTINCT FROM '2.0' THEN RAISE EXCEPTION 'Unexpected SQL version'; END IF;
 h := pg_background_launch('SELECT 37::int');
 SELECT v INTO ans FROM pg_background_result(h.pid,h.cookie) AS t(v int);
 IF ans IS DISTINCT FROM 37 THEN RAISE EXCEPTION 'unexpected worker result %', ans; END IF;
END
$$;
SELECT 'PG_BACKGROUND_WORKER_RESULT_OK' AS result;
