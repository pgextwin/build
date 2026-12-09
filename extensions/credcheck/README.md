# credcheck

[日本語](README_ja.md) | English

Central pgextwin Windows x64 declaration for [HexaCluster/credcheck](https://github.com/HexaCluster/credcheck) (`v6.0`, version `6.0`, SQL `default_version` `6.0.0`, built via direct MSVC `cl`/`link` adapter with cracklib disabled and a minimal Win32 compatibility patch).

- Target PostgreSQL majors: `15`, `16`, `17`, `18`, `19`
- Runtime requirement: add `credcheck` to `shared_preload_libraries` in `postgresql.conf` (`shared_preload_libraries = 'credcheck'`) and restart PostgreSQL so credential check hooks, password reuse history, authentication failure tracking, and optional `credcheck.lastlog` are initialized
- Windows notes: `cracklib` dictionary integration is disabled (zero external runtime dependencies); a minimal Win32 compatibility patch (`patches/win32-msvc-compat.patch`) guards POSIX headers/symbols and implements `CreateFileMapping`/`MapViewOfFile`/`FlushViewOfFile` for the password history (`pg_password_history`) and `credcheck.lastlog` stores
- Installation: copy `lib/credcheck.dll` and `share/extension/*` to the respective PostgreSQL directories, configure `shared_preload_libraries = 'credcheck'` in `postgresql.conf`, restart PostgreSQL, and run `CREATE EXTENSION credcheck;` (the upstream `event_trigger.sql` is an optional user-applied login warning example and is not installed into `share/extension/`)
- License: PostgreSQL License ([licenses/LICENSE](licenses/LICENSE))
