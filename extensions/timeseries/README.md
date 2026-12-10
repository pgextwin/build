# timeseries

[日本語](README_ja.md) | English

Central pgextwin Windows x64 declaration for [ChuckHend/pg_timeseries](https://github.com/ChuckHend/pg_timeseries) (`v0.2.1`, version `0.2.1`, SQL `default_version` `0.2.1`, pure SQL/PLpgSQL time-series convenience API extension).

- Target PostgreSQL majors: `15`, `16`, `17`, `18` (upstream CI tests PG 16–18 via `installcheck` and builds deb/rpm packages for PG 15–18; PG 19 is unverified upstream and excluded)
- Required PostgreSQL extensions: `pg_cron` (requires `shared_preload_libraries = 'pg_cron'`) and `pg_partman` (both distributed separately by pgextwin; install the matching `pg_cron` and `pg_partman` Windows packages before enabling `timeseries`)
- Optional extensions: `citus_columnar` (for `apply_compression_policy`) and `pg_ivm` (for `make_view_incremental`) are optional; core partitioning, retention, `first()`, `last()`, `locf()`, and `date_bin_table()` work with `pg_cron` and `pg_partman`
- Installation: install `pg_cron` (configure `shared_preload_libraries = 'pg_cron'`) and `pg_partman` first, copy `share/extension/*` to the PostgreSQL `share/extension` directory, and run `CREATE EXTENSION pg_partman; CREATE EXTENSION pg_cron; CREATE EXTENSION timeseries;`
- License: PostgreSQL License ([licenses/LICENSE](licenses/LICENSE))
