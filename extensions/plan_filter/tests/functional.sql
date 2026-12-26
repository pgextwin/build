LOAD 'plan_filter';
SET plan_filter.statement_cost_limit=1;
SELECT 37;
DO $$
BEGIN
 BEGIN
  PERFORM count(*) FROM generate_series(1,10000);
  RAISE EXCEPTION 'expected plan to be refused';
 EXCEPTION WHEN SQLSTATE '54001' THEN
  IF SQLERRM <> 'plan cost limit exceeded' THEN RAISE; END IF;
 END;
END;
$$;
RESET plan_filter.statement_cost_limit;
SELECT 'PLAN_FILTER_SIMPLE_ALLOWED_EXPENSIVE_REFUSED_OK' AS result;
