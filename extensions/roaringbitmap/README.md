# roaringbitmap

[日本語](README_ja.md) | English

Central pgextwin Windows x64 declaration for [ChenHuajun/pg_roaringbitmap](https://github.com/ChenHuajun/pg_roaringbitmap) (`v1.3.0`, version `1.3.0`, SQL `default_version` `1.3`, built via direct MSVC `cl`/`link` adapter with vendored CRoaring `5.2.2` and a minimal Win32 MSVC compatibility patch).

- Target PostgreSQL majors: `15`, `16`, `17`, `18`, `19`
- Runtime requirement: no `shared_preload_libraries` required; run `CREATE EXTENSION roaringbitmap;` directly (supports both 32-bit `roaringbitmap` and 64-bit `roaringbitmap64` types, aggregates, GIN/B-tree/Hash indexes, and `roaringbitmap.output_format` GUC)
- Windows notes: CRoaring `5.2.2` (`roaring.c` / `roaring.h`) is vendored in-tree with zero external runtime dependencies; a minimal Win32 MSVC compatibility patch (`patches/win32-msvc-compat.patch`) wraps `palloc` in `rb_memory_hook` and adds `PGDLLEXPORT` to `_PG_init`, and for PG16+ the adapter aligns the 135 `PG_FUNCTION_ARGS` prototypes with `extern PGDLLEXPORT` to match `PG_FUNCTION_INFO_V1` linkage under MSVC
- Installation: copy `lib/roaringbitmap.dll` and `share/extension/*` to the respective PostgreSQL directories and run `CREATE EXTENSION roaringbitmap;`
- License: Apache License 2.0 ([licenses/LICENSE](licenses/LICENSE)); vendored CRoaring `5.2.2` is dual-licensed under Apache-2.0 / MIT
