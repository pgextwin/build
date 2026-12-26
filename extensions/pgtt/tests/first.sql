LOAD 'pgtt';
CREATE GLOBAL TEMPORARY TABLE pgextwin_gtt(id int NOT NULL CHECK (id > 0)) ON COMMIT PRESERVE ROWS;
INSERT INTO pgextwin_gtt VALUES (19);
DO $$ BEGIN IF (SELECT array_agg(id) FROM pgextwin_gtt) IS DISTINCT FROM ARRAY[19] THEN RAISE EXCEPTION 'session rows not preserved'; END IF; END $$;
