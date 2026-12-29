CREATE EXTENSION sqlite_fdw;
SELECT 'extversion=' || extversion FROM pg_extension WHERE extname = 'sqlite_fdw';
SELECT 'sqlite_fdw_version=' || sqlite_fdw_version();
CREATE SERVER sqlite_smoke_svr FOREIGN DATA WRAPPER sqlite_fdw
    OPTIONS (database :'dbpath');
CREATE FOREIGN TABLE smoke_items (id int OPTIONS (key 'true'), name text, val float8)
    SERVER sqlite_smoke_svr OPTIONS (table 'items');
SELECT 'seed_rows=' || count(*) FROM smoke_items;
SELECT 'seed_lookup=' || name FROM smoke_items WHERE id = 2;
INSERT INTO smoke_items VALUES (3, 'gamma', 3.5);
SELECT 'after_insert=' || count(*) FROM smoke_items;
UPDATE smoke_items SET val = 9.25 WHERE id = 3;
SELECT 'after_update=' || val FROM smoke_items WHERE id = 3;
DELETE FROM smoke_items WHERE id = 3;
SELECT 'after_delete=' || count(*) FROM smoke_items;
SELECT 'aggregate_sum=' || sum(val) FROM smoke_items;
