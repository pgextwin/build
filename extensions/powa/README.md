# powa

[日本語](README_ja.md) | English

Central pgextwin Windows x64 declaration for [powa-team/powa-archivist](https://github.com/powa-team/powa-archivist) (`REL_5_3_0`, version `5.3.0`, SQL `default_version` `5.3.0`, PostgreSQL Workload Analyzer core extension built via direct MSVC `cl`/`link` adapter).

- Target PostgreSQL majors: `15`, `16`, `17`, `18`, `19`
- Required PostgreSQL extensions: `plpgsql`, `pg_stat_statements`, `btree_gist` (all bundled with PostgreSQL core/contrib)
- Runtime requirement: add `pg_stat_statements` and `powa` to `shared_preload_libraries` in `postgresql.conf` (`shared_preload_libraries = 'pg_stat_statements,powa'`) and restart PostgreSQL so the PoWA background worker and `pg_stat_statements` are loaded
- Installation: copy `lib/powa.dll` and `share/extension/*` to the respective PostgreSQL directories, configure `shared_preload_libraries = 'pg_stat_statements,powa'` (and `powa.database` if not using the default `powa` database), restart PostgreSQL, and run `CREATE EXTENSION powa CASCADE;`
- License: PostgreSQL License ([licenses/LICENSE](licenses/LICENSE))
