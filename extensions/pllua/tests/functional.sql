CREATE EXTENSION pllua;
CREATE EXTENSION plluau;
CREATE FUNCTION lua37() RETURNS integer LANGUAGE pllua AS $$ return 37 $$;
CREATE FUNCTION luau38() RETURNS integer LANGUAGE plluau AS $$ return 38 $$;
DO $$ BEGIN
 IF lua37() IS DISTINCT FROM 37 OR luau38() IS DISTINCT FROM 38 THEN RAISE EXCEPTION 'Incorrect ordinary arithmetic results'; END IF;
 IF 2 <> (SELECT count(*) FROM pg_extension WHERE extname IN ('pllua','plluau') AND extversion='2.0') THEN RAISE EXCEPTION 'Incorrect language versions'; END IF;
END $$;
SELECT 'PL_LUA_PAIR_37_38_OK', lua37(), luau38();
