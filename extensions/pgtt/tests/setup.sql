CREATE EXTENSION pgtt;
DO $$ BEGIN IF (SELECT extversion FROM pg_extension WHERE extname='pgtt') IS DISTINCT FROM '4.6.0' THEN RAISE EXCEPTION 'Unexpected SQL version'; END IF; END $$;
