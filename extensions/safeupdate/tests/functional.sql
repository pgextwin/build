CREATE TEMP TABLE safeupdate_check(id int primary key, v int);
INSERT INTO safeupdate_check VALUES (1,10), (2,20), (3,30);
DO $tests$
BEGIN
  IF current_setting('safeupdate.enabled', true) IS DISTINCT FROM 'on' THEN
     RAISE EXCEPTION 'Expected active DML guard';
  END IF;
  BEGIN
    UPDATE safeupdate_check SET v = 0;
    RAISE EXCEPTION 'unguarded UPDATE';
  EXCEPTION WHEN cardinality_violation THEN
    IF SQLERRM <> 'UPDATE requires a WHERE clause' THEN RAISE; END IF;
  END;
  BEGIN
    DELETE FROM safeupdate_check;
    RAISE EXCEPTION 'unguarded DELETE';
  EXCEPTION WHEN cardinality_violation THEN
    IF SQLERRM <> 'DELETE requires a WHERE clause' THEN RAISE; END IF;
  END;
  BEGIN
    PERFORM 1 FROM (SELECT 1) s;
    EXECUTE 'WITH changed AS (UPDATE safeupdate_check SET v=0 RETURNING v) SELECT count(*) FROM changed';
    RAISE EXCEPTION 'unguarded modifying CTE';
  EXCEPTION WHEN cardinality_violation THEN
    IF SQLERRM <> 'UPDATE requires a WHERE clause' THEN RAISE; END IF;
  END;
  UPDATE safeupdate_check SET v = 11 WHERE id = 1;
  DELETE FROM safeupdate_check WHERE id = 3;
  IF (SELECT array_agg(v ORDER BY id) FROM safeupdate_check) IS DISTINCT FROM ARRAY[11,20] THEN
    RAISE EXCEPTION 'expected qualified DML to succeed';
  END IF;
END
$tests$;
SELECT 'SAFEUPDATE_UNQUALIFIED_DML_REJECTED_QUALIFIED_DML_OK' AS result;
