# pg_tle

[日本語](README_ja.md) | English

Central pgextwin Windows x64 declaration for [aws/pg_tle](https://github.com/aws/pg_tle) (`v1.5.3`, version `1.5.3`, SQL `default_version` `1.5.3`, built via direct MSVC `cl`/`link` adapter with `win_flex` scanner generation and a minimal Win32 MSVC compatibility patch).

- Target PostgreSQL majors: `15`, `16`, `17`, `18`, `19`
- Runtime requirement: add `pg_tle` to `shared_preload_libraries` in `postgresql.conf` (`shared_preload_libraries = 'pg_tle'`) and restart PostgreSQL before running `CREATE EXTENSION pg_tle;`. Optional GUCs include `pgtle.enable_password_check`, `pgtle.passcheck_db_name`, `pgtle.enable_clientauth`, `pgtle.clientauth_db_name`, `pgtle.clientauth_num_parallel_workers`, `pgtle.clientauth_users_to_skip`, and `pgtle.clientauth_databases_to_skip`
- Windows notes: `src/guc-file.c` is generated from `src/guc-file.l` via checksum-verified `win_flex.exe --wincompat`; `pg_tle.control` is rendered from `pg_tle.control.in` (`default_version = '1.5.3'`, `schema = 'pgtle'`, `relocatable = false`); a minimal Win32 MSVC compatibility patch (`patches/win32-msvc-compat.patch`) guards `#include <sys/file.h>`, exports `_PG_init`/`_PG_fini` with `PGDLLEXPORT`, removes redundant non-`PGDLLEXPORT` prototypes before `PG_FUNCTION_INFO_V1`, and replaces the PG19 GCC statement expression in `FUNCNAME_GET_CANDIDATES` with a `static inline` helper
- Installation: copy `lib/pg_tle.dll` and `share/extension/*` to the respective PostgreSQL directories, configure `shared_preload_libraries = 'pg_tle'` in `postgresql.conf`, restart PostgreSQL, and run `CREATE EXTENSION pg_tle;` (PostgreSQL resolves `1.5.3` from `pg_tle--1.1.1.sql` through the bundled upgrade chain `1.1.1 -> ... -> 1.5.3`)
- License: Apache License 2.0 ([licenses/LICENSE](licenses/LICENSE)) and [licenses/NOTICE](licenses/NOTICE)
