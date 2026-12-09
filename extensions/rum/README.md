# rum

[日本語](README_ja.md) | English

Central pgextwin Windows x64 declaration for [postgrespro/rum](https://github.com/postgrespro/rum) (`1.3.15`, version `1.3.15`, SQL `default_version` `1.3`, RUM index access method DLL + SQL extension built via direct MSVC `cl`/`link` adapter).

- Target PostgreSQL majors: `15`, `16`, `17`, `18`, `19`
- Installation: copy `lib/rum.dll` and `share/extension/*` to the respective PostgreSQL directories and run `CREATE EXTENSION rum;` (no `shared_preload_libraries` required)
- License: PostgreSQL License; see [licenses/LICENSE](licenses/LICENSE)
