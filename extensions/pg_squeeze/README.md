# pg_squeeze

[日本語](README_ja.md) | English

Central pgextwin Windows x64 declaration for [cybertec-postgresql/pg_squeeze](https://github.com/cybertec-postgresql/pg_squeeze) (tag `REL1_9_6`, version `1.9.6`, pinned commit `778d170749988bdb00c1170d2dc5954540368e8b`, SQL `default_version` `1.9`, DLL + SQL extension built via direct MSVC `cl`/`link` adapter with `postgres.lib` and `libintl.lib`).

- Target PostgreSQL majors: `15`, `16`, `17`, `18`, `19` (`pgstatapprox.c` generated from `pgstatapprox.in.old.c` for PG <19 and `pgstatapprox.in.c` for PG >=19; `/std:c11` enabled for PG19)
- Compatibility patch: [patches/pg_squeeze-win32.patch](patches/pg_squeeze-win32.patch) (`PG_MODULE_MAGIC_EXT` version `1.9.6`, `WorkerConInitWin32` background worker IPC, `INT64_FORMAT` substitution, and `pgstatapprox.c` preprocessor fix)
- Runtime requirements: `shared_preload_libraries = 'pg_squeeze'`, `wal_level = logical`, `output_plugin_libraries = 'pg_squeeze'` (supports background worker scheduler)
- License: CYBERTEC PostgreSQL License; see [licenses/LICENSE](licenses/LICENSE)
