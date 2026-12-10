# pgq

[日本語](README_ja.md) | English

Central pgextwin Windows x64 declaration for [pgq/pgq](https://github.com/pgq/pgq) (`v3.5.2`, version `3.5.2`, SQL `default_version` `3.5.2`, generic lockless queue extension for PostgreSQL).

- Target PostgreSQL majors: `15`, `16`, `17`, `18`, `19`
- Bundled binaries and SQL: `lib/pgq_lowlevel.dll`, `lib/pgq_triggers.dll`, `share/extension/pgq.control`, and generated `pgq--3.5.2.sql` plus upgrade scripts (`3.2`–`3.5.1` and `unpackaged` to `3.5.2`)
- Control settings: `schema = 'pg_catalog'`, `superuser = true`, `relocatable = false` (no `shared_preload_libraries` entry required)
- Ticker and maintenance separation: the external `pgqd` ticker daemon is **not** bundled in this package. Periodic ticking (`pgq.ticker()`) and queue maintenance (`pgq.maint_rotate_tables_step1()`, `pgq.maint_rotate_tables_step2()`, `pgq.maint_retry_events()`) must be scheduled externally (for example, with `pg_cron`, which is distributed separately by pgextwin)
- Installation: copy `lib/*.dll` to PostgreSQL `lib` and `share/extension/*` to PostgreSQL `share/extension`, then run `CREATE EXTENSION pgq;` as a superuser
- License: ISC ([licenses/LICENSE](licenses/LICENSE))
