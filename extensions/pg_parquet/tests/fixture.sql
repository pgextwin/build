SET timezone = 'UTC';
CREATE TEMP TABLE pq_src (
  id integer, label text, flags integer[], amount numeric(12,2),
  payload bytea, day date, stamp timestamp
);
INSERT INTO pq_src VALUES
  (1,'alpha',ARRAY[1,2],12.34,decode('00ff','hex'),'2024-01-01','2024-01-01 12:34:56'),
  (2,NULL,ARRAY[3,NULL]::integer[],-0.01,decode('0a','hex'),'2024-02-29',NULL),
  (3,'',ARRAY[]::integer[],NULL,NULL,NULL,'2024-02-29 00:00:01'),
  (4,'delta',NULL,101.00,decode('','hex'),'2024-03-01','2024-03-01 12:00:00');
CREATE FUNCTION pg_temp.pq_assert(ok boolean, label text)
RETURNS text LANGUAGE plpgsql AS $$
BEGIN
  IF ok IS DISTINCT FROM true THEN RAISE EXCEPTION 'Parquet assertion failed: %', label; END IF;
  RETURN 'PQ_ASSERT:' || label;
END $$;
COPY pq_src TO '__LOCAL_FILE__' WITH (FORMAT parquet, COMPRESSION 'gzip', ROW_GROUP_SIZE 2, FIELD_IDS auto);
CREATE TEMP TABLE pq_local (LIKE pq_src);
COPY pq_local FROM '__LOCAL_FILE__' WITH (FORMAT parquet);
SELECT pg_temp.pq_assert(
  (SELECT count(*)=4 FROM pq_local)
  AND NOT EXISTS (SELECT * FROM pq_src EXCEPT ALL SELECT * FROM pq_local)
  AND NOT EXISTS (SELECT * FROM pq_local EXCEPT ALL SELECT * FROM pq_src),
  'local-mixed-types-null-roundtrip');
SELECT pg_temp.pq_assert(
  (SELECT count(*)=1 AND bool_and(num_rows=4 AND num_row_groups=2 AND created_by='pg_parquet')
     FROM parquet.file_metadata('__LOCAL_FILE__')), 'local-file-metadata');
SELECT pg_temp.pq_assert(
  (SELECT count(DISTINCT name)=7 FROM parquet.schema('__LOCAL_FILE__')
     WHERE name IN ('id','label','flags','amount','payload','day','stamp')), 'local-schema');
SELECT pg_temp.pq_assert(
  (SELECT count(DISTINCT row_group_id)=2 AND bool_and(compression LIKE 'GZIP%')
     FROM parquet.metadata('__LOCAL_FILE__')), 'local-row-groups-gzip');
SELECT pg_temp.pq_assert(
  (SELECT count(*)=2 AND sum(stats_null_count)=1 FROM parquet.metadata('__LOCAL_FILE__')
     WHERE path_in_schema='label'), 'local-null-statistics');
SELECT pg_temp.pq_assert(
  (SELECT count(*)=1 AND bool_and(stats_min='1' AND stats_max='4' AND stats_null_count=0)
    FROM parquet.column_stats('__LOCAL_FILE__') WHERE field_id=(
      SELECT field_id FROM parquet.schema('__LOCAL_FILE__') WHERE name='id')),
  'local-column-statistics');
SELECT pg_temp.pq_assert(
  (SELECT count(*)=1 AND bool_and(octet_length(value)>0)
     FROM parquet.kv_metadata('__LOCAL_FILE__') WHERE encode(key,'escape')='ARROW:schema'),
  'local-arrow-metadata');
COPY pq_src TO '__HTTP_URI__' WITH (FORMAT parquet, COMPRESSION 'snappy', ROW_GROUP_SIZE 2);
CREATE TEMP TABLE pq_http (LIKE pq_src);
COPY pq_http FROM '__HTTP_URI__' WITH (FORMAT parquet);
SELECT pg_temp.pq_assert(
  (SELECT count(*)=4 FROM pq_http)
  AND NOT EXISTS (SELECT * FROM pq_src EXCEPT ALL SELECT * FROM pq_http)
  AND NOT EXISTS (SELECT * FROM pq_http EXCEPT ALL SELECT * FROM pq_src),
  'http-mixed-types-null-roundtrip');
SELECT pg_temp.pq_assert(
  (SELECT count(*)=1 AND bool_and(num_rows=4 AND num_row_groups=2)
     FROM parquet.file_metadata('__HTTP_URI__')), 'http-file-metadata');
SELECT pg_temp.pq_assert(
  (SELECT count(DISTINCT row_group_id)=2 AND bool_and(compression='SNAPPY')
     FROM parquet.metadata('__HTTP_URI__')), 'http-row-groups-snappy');
