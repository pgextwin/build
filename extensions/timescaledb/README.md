# timescaledb

[日本語](README_ja.md) | English

Central pgextwin Windows x64 declaration for [timescale/timescaledb](https://github.com/timescale/timescaledb) (`2.32.2`, version `2.32.2`, SQL `default_version` `2.32.2`, Apache-2.0 edition built via CMake + MSVC with `-DAPACHE_ONLY=1`).

- Target PostgreSQL majors: `16`, `17`, `18` (upstream `2.32.2` `src/compat/compat.h` rejects PostgreSQL 15 with "Unsupported PostgreSQL version" and PostgreSQL 19 is not yet supported)
- Edition & license scope: **Apache-2.0 edition only** (`-DAPACHE_ONLY=1`). No Timescale License (TSL) source code or binaries (`timescaledb-tsl-*.dll`) are compiled or bundled; TSL-only features (such as compression and continuous aggregates) are disabled
- Runtime requirement: add `timescaledb` to `shared_preload_libraries` in `postgresql.conf` (`shared_preload_libraries = 'timescaledb'`) and restart PostgreSQL before running `CREATE EXTENSION timescaledb;`. Key GUCs include `timescaledb.license` (defaults to `'apache'`), `timescaledb.telemetry_level` (set to `'off'` to disable telemetry), `timescaledb.max_background_workers`, `timescaledb.restoring`, and `timescaledb.default_chunk_time_interval`
- Windows notes: CMake builds the loader library (`lib/timescaledb.dll`), versioned module (`lib/timescaledb-2.32.2.dll`), `share/extension/timescaledb.control` (`default_version = '2.32.2'`, `module_pathname = '$libdir/timescaledb-2.32.2'`, `relocatable = false`, `trusted = true`), and 79 generated SQL scripts (`timescaledb--2.32.2.sql` plus 78 upgrade paths from `2.9.0`–`2.32.1` to `2.32.2`)
- Installation: copy `lib/timescaledb.dll`, `lib/timescaledb-2.32.2.dll`, and `share/extension/*` to the respective PostgreSQL directories, configure `shared_preload_libraries = 'timescaledb'` in `postgresql.conf`, restart PostgreSQL, and run `CREATE EXTENSION timescaledb;`
- License: Apache License 2.0 ([licenses/LICENSE](licenses/LICENSE), upstream `LICENSE-APACHE`) and [licenses/NOTICE](licenses/NOTICE)
