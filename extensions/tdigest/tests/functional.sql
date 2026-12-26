CREATE EXTENSION tdigest;
DO $$
DECLARE direct float8; merged float8;
BEGIN
  SELECT tdigest_percentile(i::float8, 100, 0.5) INTO direct FROM generate_series(1,1000) i;
  WITH digests AS (
    SELECT tdigest(i::float8, 100) AS val FROM generate_series(1,1000) i GROUP BY (i-1)/100
  )
  SELECT tdigest_percentile(val, 0.5) INTO merged FROM digests;
  IF (SELECT extversion FROM pg_extension WHERE extname='tdigest') IS DISTINCT FROM '1.4.7'
    OR (direct BETWEEN 495 AND 506) IS NOT TRUE
    OR (merged BETWEEN 495 AND 506) IS NOT TRUE
    OR (abs(direct - merged) <= 10) IS NOT TRUE THEN
    RAISE EXCEPTION 'tdigest default install or percentile mismatch (direct %, merged %)', direct, merged;
  END IF;
END
$$;
DROP EXTENSION tdigest;
CREATE SCHEMA digest_upgrade;
CREATE EXTENSION tdigest WITH SCHEMA digest_upgrade VERSION '1.0.0';
SET search_path = digest_upgrade, pg_catalog;
CREATE TABLE public.prior_sketch AS SELECT tdigest(i::float8, 100) s FROM generate_series(1,1000) i;
ALTER EXTENSION tdigest UPDATE TO '1.4.7';
DO $$
BEGIN
  IF (SELECT extversion FROM pg_extension WHERE extname='tdigest') IS DISTINCT FROM '1.4.7'
    OR ((SELECT tdigest_percentile(s, 0.5) FROM public.prior_sketch) BETWEEN 495 AND 506) IS NOT TRUE THEN
    RAISE EXCEPTION 'tdigest upgrade or pre-upgrade stored sketch mismatch';
  END IF;
END
$$;
