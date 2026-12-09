# pg_incremental

[日本語](README_ja.md) | English

Central pgextwin Windows x64 declaration for [CrunchyData/pg_incremental](https://github.com/CrunchyData/pg_incremental) (`v1.6.1`, version `1.6.1`, SQL `default_version` `1.6`, built via direct MSVC `cl`/`link` adapter with a minimal Win32 MSVC compatibility patch).

- Target PostgreSQL majors: `15`, `16`, `17`, `18`, `19`
- Runtime requirement: no `shared_preload_libraries` entry is required; run `CREATE EXTENSION pg_incremental;` directly. Periodic scheduling integrates with `pg_cron` when installed, or pass `schedule => NULL` to trigger pipelines manually via `CALL incremental.execute_pipeline(...)`
- Windows notes: a minimal Win32 MSVC compatibility patch (`patches/win32-msvc-compat.patch`) exports `_PG_init` with `PGDLLEXPORT`
- Installation: copy `lib/pg_incremental.dll` and `share/extension/*` to the respective PostgreSQL directories and run `CREATE EXTENSION pg_incremental;` (PostgreSQL resolves `1.6` from `pg_incremental--1.0.sql` through the bundled upgrade chain `1.0 -> 1.1 -> 1.2 -> 1.3 -> 1.4 -> 1.5 -> 1.6`)
- License: PostgreSQL License ([licenses/LICENSE](licenses/LICENSE))
