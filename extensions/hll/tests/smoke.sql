CREATE EXTENSION hll;
SELECT 'extversion=' || extversion FROM pg_extension WHERE extname = 'hll';
SELECT 'empty_cardinality=' || round((#hll_empty()))::bigint;
SELECT 'single_cardinality_near_1=' ||
       (abs(hll_cardinality(hll_empty() || hll_hash_integer(1, 0)) - 1) < 0.5);
SELECT 'agg_1000_in_range=' ||
       (SELECT hll_cardinality(hll_add_agg(hll_hash_integer(i, 0)))
               BETWEEN 900 AND 1100
        FROM generate_series(1, 1000) AS i);
SELECT 'union_cardinality_near_2=' ||
       (abs(hll_cardinality((hll_empty() || hll_hash_integer(1, 0)) ||
                             (hll_empty() || hll_hash_integer(2, 0))) - 2) < 0.5);
SELECT 'hash_deterministic=' ||
       (hll_hash_integer(42, 0) = hll_hash_integer(42, 0)
        AND hll_hash_integer(42, 0) <> hll_hash_integer(43, 0));
SELECT 'text_hash_cardinality_near_1=' ||
       (abs(hll_cardinality(hll_empty() || hll_hash_text('pgextwin', 0)) - 1) < 0.5);
SELECT 'sample_cardinality=' ||
       round((SELECT hll_cardinality(hll_add_agg(hll_hash_integer(i, 0)))
              FROM generate_series(1, 1000) AS i))::bigint;
