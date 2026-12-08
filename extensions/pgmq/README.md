# pgmq

[日本語](README_ja.md) | English

Central pgextwin Windows x64 declaration for [pgmq/pgmq](https://github.com/pgmq/pgmq) (`v1.13.2`, version `1.13.2`, pure SQL/PLpgSQL message queue extension).

- Target PostgreSQL majors: `15`, `16`, `17`, `18`, `19`
- Installation: copy `share/extension/*` to the PostgreSQL `share/extension` directory and run `CREATE EXTENSION pgmq;` (no native DLL or `shared_preload_libraries` required; install `pg_partman` separately if using partitioned queues via `pgmq.create_partitioned`)
- License: PostgreSQL License; see [licenses/LICENSE](licenses/LICENSE)
