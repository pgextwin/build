# pgfr_analyze

[日本語](README_ja.md) | English

Central pgextwin Windows x64 declaration for the `pgfr_analyze` reporting and analysis extension from [neptunestation-com/pg_flight_recorder](https://github.com/neptunestation-com/pg_flight_recorder) (`v2.32.1`, version `2.32.1`, SQL `default_version` `2.32.1`, pure SQL/PLpgSQL).

- Target PostgreSQL majors: `15`, `16`, `17`, `18` (upstream README and `.github/workflows/test.yml` test PG 15–18; PG 19 is unverified upstream and excluded)
- Required PostgreSQL extensions: `pgfr_record` (and transitively `pg_cron` with `shared_preload_libraries = 'pg_cron'`, both distributed separately by pgextwin)
- Companion extension: `pgfr_record` (registered separately in this repository)
- Installation: install the matching `pg_cron` and `pgfr_record` Windows packages first, copy `share/extension/*` to the PostgreSQL `share/extension` directory, and run `CREATE EXTENSION pg_cron; CREATE EXTENSION pgfr_record; CREATE EXTENSION pgfr_analyze;`
- License: Apache License 2.0 ([licenses/LICENSE](licenses/LICENSE), [licenses/NOTICE](licenses/NOTICE))
