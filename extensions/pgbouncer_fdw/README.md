# pgbouncer_fdw

[日本語](README_ja.md) | English

Central pgextwin Windows x64 declaration for [CrunchyData/pgbouncer_fdw](https://github.com/CrunchyData/pgbouncer_fdw) (`v1.4.0`, version `1.4.0`, SQL `default_version` `1.4.0`, pure SQL/PLpgSQL Foreign Data Wrapper interface for PgBouncer statistics and admin commands).

- Target PostgreSQL majors: `15`, `16`, `17`, `18`, `19`
- Required PostgreSQL extensions: `dblink` (bundled in PostgreSQL contrib; no separate package download required)
- Runtime notes: pure SQL/PLpgSQL extension (`relocatable = false`, no native DLL, no `shared_preload_libraries` required); querying live statistics requires a reachable PgBouncer instance configured via `CREATE SERVER ... FOREIGN DATA WRAPPER dblink_fdw`
- Installation: copy `share/extension/*` to the PostgreSQL `share/extension` directory, then run `CREATE EXTENSION dblink; CREATE EXTENSION pgbouncer_fdw;` (or `CREATE EXTENSION pgbouncer_fdw CASCADE;`)
- License: PostgreSQL License ([licenses/LICENSE](licenses/LICENSE))
