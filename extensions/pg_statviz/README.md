# pg_statviz

[日本語](README_ja.md) | English

Central pgextwin Windows x64 declaration for [vyruss/pg_statviz](https://github.com/vyruss/pg_statviz) (`v1.2.1`, version `1.2.1`, SQL `default_version` `1.2`, pure SQL/PLpgSQL statistics snapshot and time-series analysis extension).

- Target PostgreSQL majors: `15`, `16`, `17`, `18`, `19` (upstream CI tests PostgreSQL 13–19)
- Extension metadata: `schema = pgstatviz`, `relocatable = false`, `default_version = '1.2'`, pure SQL/PLpgSQL (no native DLL or `shared_preload_libraries` required)
- Packaging scope: bundles the PostgreSQL SQL extension (`pg_statviz.control`, `pg_statviz--1.2.sql`, and the `0.1`–`1.2` upgrade chain); the companion Python visualization/AI utility (`src/pg_statviz/`) is not bundled and can be installed separately with Python/pip
- Installation: copy `share/extension/*` to the PostgreSQL `share/extension` directory and run `CREATE EXTENSION pg_statviz;`, then take snapshots with `SELECT pgstatviz.snapshot();`
- License: PostgreSQL License ([licenses/LICENSE](licenses/LICENSE))
