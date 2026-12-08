# pg_textsearch

[日本語](README_ja.md) | English

Central pgextwin Windows x64 declaration for [timescale/pg_textsearch](https://github.com/timescale/pg_textsearch) (`v1.6.1`, version `1.6.1`, BM25 full-text search index DLL + SQL extension built via direct MSVC `cl`/`link` adapter).

- Target PostgreSQL majors: `17`, `18`, `19` only (PostgreSQL `15` and `16` are not supported upstream)
- Runtime prerequisite: add `pg_textsearch` to `shared_preload_libraries` in `postgresql.conf`, restart PostgreSQL, then run `CREATE EXTENSION pg_textsearch;`
- License: PostgreSQL License; see [licenses/LICENSE](licenses/LICENSE) and [licenses/NOTICE](licenses/NOTICE)
