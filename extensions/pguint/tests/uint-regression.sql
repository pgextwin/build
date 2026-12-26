CREATE EXTENSION uint;
CREATE TEMP TABLE uint_check(n uint8);
INSERT INTO uint_check SELECT to_char(g, 'FM999999')::uint8 FROM generate_series(1, 128) g;
INSERT INTO uint_check VALUES ('18446744073709551615');
CREATE INDEX uint_check_n_btree ON uint_check (n);
ANALYZE uint_check;

DO $check$
DECLARE
    n_assert int := 0;
    spec text[];
    item text;
    sequential text[];
    indexed text[];
    plan json;
    signed_type text;
    unsigned_type text;
    signed_value text;
    unsigned_value text;
    cmp_expected int;
    mixed_ok boolean;
    mixed_cases int := 0;
BEGIN
    IF NOT EXISTS (SELECT FROM pg_extension WHERE extname='uint' AND extversion='0') THEN RAISE EXCEPTION 'wrong SQL extension'; END IF;
    n_assert := n_assert+1;
    IF ('-128'::int1)::text <> '-128' OR ('127'::int1)::text <> '127' THEN RAISE EXCEPTION 'int1 endpoints'; END IF;
    n_assert := n_assert+1;
    IF ('0'::uint1)::text <> '0' OR ('255'::uint1)::text <> '255' THEN RAISE EXCEPTION 'uint1 endpoints'; END IF;
    n_assert := n_assert+1;
    IF ('0'::uint2)::text <> '0' OR ('65535'::uint2)::text <> '65535' THEN RAISE EXCEPTION 'uint2 endpoints'; END IF;
    n_assert := n_assert+1;
    IF ('0'::uint4)::text <> '0' OR ('4294967295'::uint4)::text <> '4294967295' THEN RAISE EXCEPTION 'uint4 endpoints'; END IF;
    n_assert := n_assert+1;
    IF ('0'::uint8)::text <> '0' OR ('18446744073709551615'::uint8)::text <> '18446744073709551615' THEN RAISE EXCEPTION 'uint8 endpoints'; END IF;
    n_assert := n_assert+1;
    IF to_hex('4294967295'::uint4) <> 'ffffffff' THEN RAISE EXCEPTION 'uint4 hexadecimal'; END IF;
    n_assert := n_assert+1;
    IF to_hex('18446744073709551615'::uint8) <> 'ffffffffffffffff' THEN RAISE EXCEPTION 'uint8 hexadecimal'; END IF;
    n_assert := n_assert+1;
    IF (('9223372036854775808'::uint8 + '1'::uint8)::text <> '9223372036854775809') THEN RAISE EXCEPTION 'uint8 addition'; END IF;
    n_assert := n_assert+1;
    FOREACH spec SLICE 1 IN ARRAY ARRAY[['int1','-128','127'],['int2','-32768','32767'],['int4','-2147483648','2147483647'],['int8','-9223372036854775808','9223372036854775807']] LOOP
        signed_type := spec[1];
        FOREACH item IN ARRAY ARRAY['uint1','uint2','uint4','uint8'] LOOP
            unsigned_type := item;
            FOREACH signed_value IN ARRAY ARRAY[spec[2],'-1','0','1',spec[3]] LOOP
                FOREACH unsigned_value IN ARRAY ARRAY['0','1',CASE item WHEN 'uint1' THEN '255' WHEN 'uint2' THEN '65535' WHEN 'uint4' THEN '4294967295' ELSE '18446744073709551615' END] LOOP
                    cmp_expected := CASE WHEN signed_value::numeric < unsigned_value::numeric THEN -1 WHEN signed_value::numeric = unsigned_value::numeric THEN 0 ELSE 1 END;
                    EXECUTE format(
                      'SELECT (s < u)=($1<0) AND (s <= u)=($1<=0) AND (s = u)=($1=0) AND (s <> u)=($1<>0) AND (s >= u)=($1>=0) AND (s > u)=($1>0) AND (u < s)=($1>0) AND (u <= s)=($1>=0) AND (u = s)=($1=0) AND (u <> s)=($1<>0) AND (u >= s)=($1<=0) AND (u > s)=($1<0) AND %I(s,u)=$1 AND %I(u,s)=-$1 FROM (SELECT %L::%I s, %L::%I u) t',
                      'bt'||signed_type||unsigned_type||'cmp', 'bt'||unsigned_type||signed_type||'cmp',
                      signed_value,signed_type,unsigned_value,unsigned_type) INTO mixed_ok USING cmp_expected;
                    IF mixed_ok IS NOT TRUE THEN RAISE EXCEPTION 'mixed comparison or B-tree comparator incorrect for % % vs % %',signed_type,signed_value,unsigned_type,unsigned_value; END IF;
                    mixed_cases := mixed_cases + 1;
                END LOOP;
            END LOOP;
        END LOOP;
    END LOOP;
    IF mixed_cases<>240 THEN RAISE EXCEPTION 'incorrect mixed-comparison case count'; END IF;
    n_assert := n_assert+1;
    FOREACH item IN ARRAY ARRAY['uint1','uint2','uint4','uint8'] LOOP
        BEGIN
            EXECUTE format('SELECT %L::%I','-1',item);
            RAISE EXCEPTION 'negative unsigned input accepted for %',item;
        EXCEPTION WHEN invalid_text_representation OR numeric_value_out_of_range THEN NULL;
        END;
    END LOOP;
    n_assert := n_assert+1;
    FOREACH spec SLICE 1 IN ARRAY ARRAY[['uint1','256'],['uint2','65536'],['uint4','4294967296'],['uint8','18446744073709551616']] LOOP
        BEGIN
            EXECUTE format('SELECT %L::%I',spec[2],spec[1]);
            RAISE EXCEPTION 'overflow accepted for %',spec[1];
        EXCEPTION WHEN numeric_value_out_of_range THEN NULL;
        END;
    END LOOP;
    n_assert := n_assert+1;
    FOREACH item IN ARRAY ARRAY['-129','128'] LOOP
        BEGIN
            EXECUTE format('SELECT %L::int1',item);
            RAISE EXCEPTION 'int1 overflow accepted';
        EXCEPTION WHEN numeric_value_out_of_range THEN NULL;
        END;
    END LOOP;
    n_assert := n_assert+1;
    FOREACH item IN ARRAY ARRAY['int1','uint1','uint2','uint4','uint8'] LOOP
        BEGIN
            EXECUTE format('SELECT %L::%I','12x',item);
            RAISE EXCEPTION 'malformed input accepted for %',item;
        EXCEPTION WHEN invalid_text_representation THEN NULL;
        END;
    END LOOP;
    n_assert := n_assert+1;
    IF (SELECT sum(x)::text <> '4' OR avg(x) <> 2 FROM (VALUES ('1'::uint2),('3'::uint2)) t(x)) THEN RAISE EXCEPTION 'uint aggregates'; END IF;
    n_assert := n_assert+1;
    SET LOCAL enable_indexscan=off;
    SET LOCAL enable_indexonlyscan=off;
    SET LOCAL enable_bitmapscan=off;
    SELECT array_agg(n::text ORDER BY n) INTO sequential FROM uint_check WHERE n >= '18446744073709551615'::uint8;
    SET LOCAL enable_seqscan=off;
    SET LOCAL enable_indexscan=on;
    SET LOCAL enable_bitmapscan=on;
    EXECUTE 'SELECT array_agg(n::text ORDER BY n) FROM uint_check WHERE n >= ''18446744073709551615''::uint8' INTO indexed;
    IF sequential IS DISTINCT FROM ARRAY['18446744073709551615']::text[] OR indexed IS DISTINCT FROM sequential THEN RAISE EXCEPTION 'index/heap query mismatch'; END IF;
    n_assert := n_assert+1;
    EXECUTE 'EXPLAIN (FORMAT JSON) SELECT n FROM uint_check WHERE n >= ''18446744073709551615''::uint8' INTO plan;
    IF plan::text NOT LIKE '%"Index Name": "uint_check_n_btree"%' OR plan::text NOT LIKE '%"Index Cond":%' THEN RAISE EXCEPTION 'B-tree plan or index condition missing'; END IF;
    n_assert := n_assert+1;
    EXECUTE 'EXPLAIN (FORMAT JSON) SELECT n FROM uint_check WHERE n > -1::bigint' INTO plan;
    IF plan::text NOT LIKE '%"Index Name": "uint_check_n_btree"%' OR plan::text NOT LIKE '%"Index Cond":%' THEN RAISE EXCEPTION 'cross-type B-tree plan or index condition missing'; END IF;
    IF (SELECT count(*) FROM uint_check WHERE n > -1::bigint) <> 129 THEN RAISE EXCEPTION 'signed/unsigned index search mismatch'; END IF;
    n_assert := n_assert+1;
    IF n_assert<>18 THEN RAISE EXCEPTION 'incorrect assertion count'; END IF;
END
$check$;
\pset tuples_only on
\pset format unaligned
SELECT 'PGUINT_REGRESSION_OK assertions=18 mixed_cases=240';
