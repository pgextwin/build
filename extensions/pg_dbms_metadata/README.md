# pg_dbms_metadata

[日本語](README_ja.md) | English

Central pgextwin Windows x64 declaration for [HexaCluster/pg_dbms_metadata](https://github.com/HexaCluster/pg_dbms_metadata) (`v1.1.0`, version `1.1.0`, pure SQL/PLpgSQL extension providing Oracle `DBMS_METADATA`-compatible DDL extraction).

- Target PostgreSQL majors: `15`, `16`, `17`, `18`, `19` (upstream CI tests PostgreSQL 12–19)
- Extension metadata: `schema = 'dbms_metadata'`, `relocatable = false`, `default_version = '1.1.0'`, pure SQL/PLpgSQL (no native DLL or `shared_preload_libraries` required; `module_pathname` in the upstream `.control` file is unused)
- Packaging scope: bundles `pg_dbms_metadata.control`, `pg_dbms_metadata--1.1.0.sql`, and the upgrade script `pg_dbms_metadata--1.0.0--1.1.0.sql`
- Installation: copy `share/extension/*` to the PostgreSQL `share/extension` directory and run `CREATE EXTENSION pg_dbms_metadata;`, then extract DDL with `SELECT dbms_metadata.get_ddl('TABLE', '<table_name>', '<schema_name>');`
- License: PostgreSQL License ([licenses/LICENSE](licenses/LICENSE))
