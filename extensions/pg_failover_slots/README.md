# pg_failover_slots

[日本語](README_ja.md) | English

Central pgextwin Windows x64 declaration for [EnterpriseDB/pg_failover_slots](https://github.com/EnterpriseDB/pg_failover_slots) (`v1.2.1`, version `1.2.1`, DLL-only shared-preload library built via direct MSVC `cl`/`link` adapter).

- Target PostgreSQL majors: `15`, `16`, `17`, `18` (PostgreSQL 19 excluded pending upstream PR #68)
- Runtime requirement: `shared_preload_libraries = 'pg_failover_slots'` (no `CREATE EXTENSION`, no SQL files)
- License: PostgreSQL License; see [licenses/LICENSE](licenses/LICENSE)
