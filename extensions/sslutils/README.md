# sslutils

[日本語](README_ja.md) | English

Central pgextwin Windows x64 declaration for [EnterpriseDB/sslutils](https://github.com/EnterpriseDB/sslutils) (`v1.4.2`, SQL `default_version` `1.4.2`, built via direct MSVC `cl`/`link` adapter against PostgreSQL-bundled OpenSSL).

- Target PostgreSQL majors: `15`, `16`, `17`, `18`, `19`
- Runtime requirements: run `CREATE EXTENSION sslutils;` as a superuser; installation creates the `sslutils_owner` role (granted `pg_read_server_files` and `pg_write_server_files`) and restricts certificate/CRL functions to `sslutils_owner` (and `pem_agent` if present)
- Windows notes: a minimal Win32 compatibility patch (`patches/win32-msvc-compat.patch`) guards `#include <sys/file.h>` with `#ifndef WIN32` (`flock()` is already guarded in upstream); links against PostgreSQL-bundled `libssl` and `libcrypto`
- Installation: copy `lib/sslutils.dll` and `share/extension/*` to the respective PostgreSQL directories and run `CREATE EXTENSION sslutils;`
- License: PostgreSQL License ([licenses/LICENSE](licenses/LICENSE))
