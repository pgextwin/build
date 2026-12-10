# pgfaceting

[日本語](README_ja.md) | English

Central pgextwin Windows x64 declaration for [cybertec-postgresql/pgfaceting](https://github.com/cybertec-postgresql/pgfaceting) (`v0.2.0`, version `0.2.0`, pure SQL/PLpgSQL fast faceting queries extension using roaring bitmap inverted indexes).

- Target PostgreSQL majors: `15`, `16`, `17`, `18`, `19` (verified via pgextwin Windows CI; upstream has no CI matrix)
- Extension metadata: `schema = 'faceting'`, `relocatable = false`, `requires = 'roaringbitmap'`, `superuser = false`, `default_version = '0.2.0'`, pure SQL/PLpgSQL (no native DLL or `shared_preload_libraries` required)
- Runtime dependency: requires `roaringbitmap` (`ChenHuajun/pg_roaringbitmap`, not bundled); install the matching `roaringbitmap` package first
- Installation: copy `share/extension/*` to the PostgreSQL `share/extension` directory and run `CREATE EXTENSION roaringbitmap; CREATE EXTENSION pgfaceting;`
- License: BSD-3-Clause ([licenses/LICENSE](licenses/LICENSE))
