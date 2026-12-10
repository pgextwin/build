# pgfr_record

[日本語](README_ja.md) | English

Central pgextwin Windows x64 declaration for the `pgfr_record` core recorder extension from [neptunestation-com/pg_flight_recorder](https://github.com/neptunestation-com/pg_flight_recorder) (`v2.32.1`, version `2.32.1`, SQL `default_version` `2.32.1`, pure SQL/PLpgSQL).

- Target PostgreSQL majors: `15`, `16`, `17`, `18` (upstream README and `.github/workflows/test.yml` test PG 15–18; PG 19 is unverified upstream and excluded)
- Required PostgreSQL extension: `pg_cron` (distributed separately by pgextwin; configure `shared_preload_libraries = 'pg_cron'` and `cron.database_name` before enabling `pgfr_record`)
- Companion extension: `pgfr_analyze` (registered separately in this repository; requires `pgfr_record`)
- Installation: install the matching `pg_cron` Windows package first, copy `share/extension/*` to the PostgreSQL `share/extension` directory, and run `CREATE EXTENSION pg_cron; CREATE EXTENSION pgfr_record;`
- License: Apache License 2.0 ([licenses/LICENSE](licenses/LICENSE), [licenses/NOTICE](licenses/NOTICE))
