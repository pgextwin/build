# http

[日本語](README_ja.md) | English

Central pgextwin Windows x64 declaration for [pramsey/pgsql-http](https://github.com/pramsey/pgsql-http) (`v1.7.2`, version `1.7.2`, SQL `default_version` `1.7`, HTTP client DLL + SQL extension built via direct MSVC `cl`/`link` adapter with statically linked `curl/curl` `8.24.0` using Windows Schannel TLS).

- Target PostgreSQL majors: `15`, `16`, `17`, `18`, `19`
- Compatibility patch: [patches/win32-msvc-compat.patch](patches/win32-msvc-compat.patch) (replaces POSIX `<regex.h>` header line parsing with an equivalent C parser under `_MSC_VER`, defines `strcasecmp`/`strncasecmp` aliases for MSVC, and adds `PGDLLEXPORT` to forward declarations for PG 16–19 MSVC builds)
- Installation: copy `lib/http.dll` and `share/extension/*` to the respective PostgreSQL directories and run `CREATE EXTENSION http;` (no `shared_preload_libraries` or external `libcurl` DLL required)
- License: MIT (`pgsql-http`: [licenses/LICENSE](licenses/LICENSE); `libcurl` `8.24.0`: [licenses/LICENSE-curl](licenses/LICENSE-curl))
