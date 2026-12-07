# odbc_fdw

[日本語](README_ja.md) | English

Central pgextwin Windows x64 declaration for [CartoDB/odbc_fdw](https://github.com/CartoDB/odbc_fdw) (version `0.5.2.3`, pinned commit `dfb157dbf75c41381687608caf8fd35e2f973493` from unmerged upstream PR #143, SQL `default_version` `0.5.2`, DLL + SQL extension built via direct MSVC `cl`/`link` adapter with `odbc32.lib`).

- Target PostgreSQL majors: `15`, `16`, `17`, `18`, `19`
- Compatibility patch: [patches/pg18-compat.patch](patches/pg18-compat.patch) (PostgreSQL 18+ explain headers, `TupleDescAttr` guard, and `create_foreignscan_path()` disabled-nodes argument)
- Runtime requirement: 64-bit ODBC driver for the target database installed on the PostgreSQL host (no `shared_preload_libraries` required)
- License: PostgreSQL License; see [licenses/LICENSE](licenses/LICENSE)
