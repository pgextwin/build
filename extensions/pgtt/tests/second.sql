LOAD 'pgtt';
DO $$ BEGIN IF EXISTS (SELECT 1 FROM pgextwin_gtt) THEN RAISE EXCEPTION 'cross-session row observed'; END IF; END $$;
