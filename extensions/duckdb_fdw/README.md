# duckdb_fdw

[日本語](README_ja.md) | English

Central pgextwin Windows x64 declaration for [alitrack/duckdb_fdw](https://github.com/alitrack/duckdb_fdw) (`v2.0.2`, version `2.0.2`, SQL `default_version` `2.0.2`, DuckDB Foreign Data Wrapper built via direct MSVC `cl`/`link` adapter against pinned `duckdb/duckdb` `v2.0.1` shared library).

- Target PostgreSQL majors: `15`, `16`, `17`, `18`, `19`
- Installation: copy `lib/duckdb_fdw.dll`, `lib/duckdb.dll`, and `share/extension/*` to the respective PostgreSQL directories and run `CREATE EXTENSION duckdb_fdw;` (no `shared_preload_libraries` required)
- License: MIT (`duckdb_fdw`: [licenses/LICENSE](licenses/LICENSE); DuckDB `v2.0.1` runtime: [licenses/LICENSE-duckdb](licenses/LICENSE-duckdb))
