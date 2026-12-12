# pgextwin — Windows PostgreSQL extensions

[日本語](README_ja.md) | English

pgextwin provides **unofficial Windows x64 binaries** for PostgreSQL extensions. It is an independent community project, not an official distribution from the upstream extension authors, PostgreSQL, or EDB.

## Find and download

Browse the [pgextwin catalog](https://pgextwin.github.io/catalog/en/) to find the **27 extensions** in the project, their published versions, PostgreSQL compatibility, and download links. Inclusion in the project does not mean a new upstream version has already been published.

The latest pgextwin native packages and release notes are published on the [central build Releases page](https://github.com/pgextwin/build/releases), with extension-qualified tags. The archived individual extension repositories retain historical releases. Use the catalog to find the correct package for your version and PostgreSQL major.

## Extensions

| Extension | README | Latest release | Description |
| --- | --- | --- | --- |
| `credcheck` | [README](extensions/credcheck/README.md) | [`v6.0-windows.1`](https://github.com/pgextwin/build/releases/tag/credcheck/v6.0-windows.1) | Username and password policy enforcement, password reuse history, authentication failure tracking, and optional login history (`HexaCluster/credcheck`; requires `shared_preload_libraries = 'credcheck'`). |
| `duckdb_fdw` | [README](extensions/duckdb_fdw/README.md) | [`v2.0.2-windows.1`](https://github.com/pgextwin/build/releases/tag/duckdb_fdw/v2.0.2-windows.1) | DuckDB Foreign Data Wrapper for PostgreSQL (`alitrack/duckdb_fdw`, bundled with pinned DuckDB `v2.0.1` runtime). |
| `h3` | [README](extensions/h3/README.md) | [`v4.2.3-windows.2`](https://github.com/pgextwin/build/releases/tag/h3/v4.2.3-windows.2) | Uber H3 hexagonal hierarchical geospatial indexing bindings for PostgreSQL (`zachasme/h3-pg`; `h3` only, excluding `h3_postgis`). |
| `http` | [README](extensions/http/README.md) | [`v1.7.2-windows.1`](https://github.com/pgextwin/build/releases/tag/http/v1.7.2-windows.1) | HTTP client for PostgreSQL allowing web page and API retrieval inside SQL (`pramsey/pgsql-http`, statically linked `libcurl` with Windows Schannel TLS). |
| `hypopg` | [README](extensions/hypopg/README.md) | [`v1.4.6-windows.1`](https://github.com/pgextwin/build/releases/tag/hypopg/v1.4.6-windows.1) | Hypothetical indexes for PostgreSQL (`HypoPG/hypopg`). |
| `index_advisor` | [README](extensions/index_advisor/README.md) | [`v0.2.1-windows.1`](https://github.com/pgextwin/build/releases/tag/index_advisor/v0.2.1-windows.1) | Query index recommendation extension using hypothetical indexes (`supabase/index_advisor`, SQL-only, requires `hypopg`). |
| `odbc_fdw` | [README](extensions/odbc_fdw/README.md) | [`v0.5.2.3-windows.1`](https://github.com/pgextwin/build/releases/tag/odbc_fdw/v0.5.2.3-windows.1) | Foreign data wrapper for accessing ODBC data sources (`CartoDB/odbc_fdw`). |
| `orafce` | [README](extensions/orafce/README.md) | [`v4.17.3-windows.1`](https://github.com/pgextwin/build/releases/tag/orafce/v4.17.3-windows.1) | Oracle compatibility functions and packages for PostgreSQL (`orafce/orafce`). |
| `pg_bigm` | [README](extensions/pg_bigm/README.md) | [`v1.2-20261118-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_bigm/v1.2-20261118-windows.1) | 2-gram (bigram) full-text search for PostgreSQL (`pgbigm/pg_bigm`). |
| `pg_cron` | [README](extensions/pg_cron/README.md) | [`v1.6.8-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_cron/v1.6.8-windows.1) | Cron-based job scheduler that runs SQL commands inside PostgreSQL (`citusdata/pg_cron`). |
| `pg_dbms_metadata` | [README](extensions/pg_dbms_metadata/README.md) | [`v1.1.0-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_dbms_metadata/v1.1.0-windows.1) | Oracle `DBMS_METADATA`-compatible DDL extraction extension (`HexaCluster/pg_dbms_metadata`, pure SQL). |
| `pg_failover_slots` | [README](extensions/pg_failover_slots/README.md) | [`v1.2.1-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_failover_slots/v1.2.1-windows.1) | Synchronizes logical replication slots across primary and standby servers (`EnterpriseDB/pg_failover_slots`, DLL-only shared-preload library). |
| `pg_hint_plan` | [README](extensions/pg_hint_plan/README.md) | [`v1.9.0-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_hint_plan/v1.9.0-windows.1) | Controls PostgreSQL query execution plans with SQL hint comments (`ossc-db/pg_hint_plan`). |
| `pg_incremental` | [README](extensions/pg_incremental/README.md) | [`v1.6.1-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_incremental/v1.6.1-windows.1) | Fast, reliable incremental batch processing pipelines for sequences, time intervals, and file lists (`CrunchyData/pg_incremental`). |
| `pg_ivm` | [README](extensions/pg_ivm/README.md) | [`v1.17-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_ivm/v1.17-windows.1) | Incremental View Maintenance (IMMV) for PostgreSQL (`sraoss/pg_ivm`). |
| `pg_partman` | [README](extensions/pg_partman/README.md) | [`v5.5.1-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_partman/v5.5.1-windows.1) | Partition management extension with an optional native background worker (`pgpartman/pg_partman`). |
| `pg_permissions` | [README](extensions/pg_permissions/README.md) | [`v1.6-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_permissions/v1.6-windows.1) | Views and functions to inspect and check database object permissions (`cybertec-postgresql/pg_permissions`, SQL-only). |
| `pg_profile` | [README](extensions/pg_profile/README.md) | [`v4.16-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_profile/v4.16-windows.1) | Generates workload and performance profile reports from PostgreSQL statistics (`zubkov-andrei/pg_profile`, SQL-only). |
| `pg_qualstats` | [README](extensions/pg_qualstats/README.md) | [`v2.1.4-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_qualstats/v2.1.4-windows.1) | Collects statistics on predicates (`WHERE` and `JOIN` clauses) for index analysis (`powa-team/pg_qualstats`). |
| `pg_repack` | [README](extensions/pg_repack/README.md) | [`v1.5.3-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_repack/v1.5.3-windows.1) | Reorganizes tables and indexes online with minimal locks; includes server DLL and `pg_repack.exe` client (`reorg/pg_repack`). |
| `pg_show_plans` | [README](extensions/pg_show_plans/README.md) | [`v2.1.8-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_show_plans/v2.1.8-windows.1) | Shows execution plans of currently running queries (`cybertec-postgresql/pg_show_plans`). |
| `pg_squeeze` | [README](extensions/pg_squeeze/README.md) | [`v1.9.6-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_squeeze/v1.9.6-windows.1) | Automatically removes table bloat online using logical decoding and a background worker (`cybertec-postgresql/pg_squeeze`). |
| `pg_stat_monitor` | [README](extensions/pg_stat_monitor/README.md) | [`v2.4.1-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_stat_monitor/v2.4.1-windows.1) | Bucket-based query statistics and histogram monitoring extension (`percona/pg_stat_monitor`). |
| `pg_statviz` | [README](extensions/pg_statviz/README.md) | [`v1.2.1-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_statviz/v1.2.1-windows.1) | Time-series internal statistics snapshot extension (`vyruss/pg_statviz`, pure SQL; Python visualization CLI not bundled). |
| `pg_store_plans` | [README](extensions/pg_store_plans/README.md) | [`v1.10-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_store_plans/v1.10-windows.1) | Collects and stores execution plans of executed queries for performance analysis (`ossc-db/pg_store_plans`). |
| `pg_textsearch` | [README](extensions/pg_textsearch/README.md) | [`v1.6.1-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_textsearch/v1.6.1-windows.1) | BM25 full-text search index for PostgreSQL (`timescale/pg_textsearch`, PostgreSQL 17–19 only). |
| `pg_tle` | [README](extensions/pg_tle/README.md) | [`v1.5.3-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_tle/v1.5.3-windows.1) | Trusted Language Extensions framework for PostgreSQL (`aws/pg_tle`, requires `shared_preload_libraries = 'pg_tle'`). |
| `pg_track_settings` | [README](extensions/pg_track_settings/README.md) | [`v2.1.2-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_track_settings/v2.1.2-windows.1) | Tracks PostgreSQL configuration parameter changes over time (`rjuju/pg_track_settings`, SQL-only). |
| `pg_variables` | [README](extensions/pg_variables/README.md) | [`v1.2.1-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_variables/v1.2.1-windows.1) | Provides session and package variables with optional transactional behavior (`postgrespro/pg_variables`). |
| `pg_wait_sampling` | [README](extensions/pg_wait_sampling/README.md) | [`v1.1.11-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_wait_sampling/v1.1.11-windows.1) | Collects sampling-based statistics on PostgreSQL wait events (`postgrespro/pg_wait_sampling`). |
| `pgaudit` | [README](extensions/pgaudit/README.md) | [`v19.0-windows.1`](https://github.com/pgextwin/build/releases/tag/pgaudit/v19.0-windows.1) | Provides detailed session and object audit logging (`pgaudit/pgaudit`). |
| `pgfr_analyze` | [README](extensions/pgfr_analyze/README.md) | [`v2.32.1-windows.1`](https://github.com/pgextwin/build/releases/tag/pgfr_analyze/v2.32.1-windows.1) | Reporting and analysis functions for `pgfr_record` (`neptunestation-com/pg_flight_recorder`, pure SQL; requires `pgfr_record`, PG 15–18). |
| `pgfr_record` | [README](extensions/pgfr_record/README.md) | [`v2.32.1-windows.1`](https://github.com/pgextwin/build/releases/tag/pgfr_record/v2.32.1-windows.1) | Server-side flight recorder for PostgreSQL performance monitoring (`neptunestation-com/pg_flight_recorder`, pure SQL; requires `pg_cron`, PG 15–18). |
| `pgfaceting` | [README](extensions/pgfaceting/README.md) | [`v0.2.0-windows.1`](https://github.com/pgextwin/build/releases/tag/pgfaceting/v0.2.0-windows.1) | Fast faceting queries using a roaring bitmap inverted index (`cybertec-postgresql/pgfaceting`, SQL-only, requires `roaringbitmap`). |
| `pgbouncer_fdw` | [README](extensions/pgbouncer_fdw/README.md) | [`v1.4.0-windows.1`](https://github.com/pgextwin/build/releases/tag/pgbouncer_fdw/v1.4.0-windows.1) | Pure SQL Foreign Data Wrapper interface for querying PgBouncer statistics views and running admin commands (`CrunchyData/pgbouncer_fdw`, requires `dblink`). |
| `pgmq` | [README](extensions/pgmq/README.md) | [`v1.13.2-windows.1`](https://github.com/pgextwin/build/releases/tag/pgmq/v1.13.2-windows.1) | Lightweight AWS SQS-style message queue for PostgreSQL (`pgmq/pgmq`, SQL-only). |
| `pgq` | [README](extensions/pgq/README.md) | [`v3.5.2-windows.1`](https://github.com/pgextwin/build/releases/tag/pgq/v3.5.2-windows.1) | Generic lockless queue extension for PostgreSQL (`pgq/pgq`; `pgqd` ticker daemon not bundled, schedule ticking/maintenance externally e.g. via `pg_cron`). |
| `pgtap` | [README](extensions/pgtap/README.md) | [`v1.3.4-windows.1`](https://github.com/pgextwin/build/releases/tag/pgtap/v1.3.4-windows.1) | Unit testing framework for PostgreSQL emitting TAP output (`theory/pgtap`, SQL-only). |
| `pldebugger` | [README](extensions/pldebugger/README.md) | [`v1.11-windows.1`](https://github.com/pgextwin/build/releases/tag/pldebugger/v1.11-windows.1) | Server-side debugger (`plugin_debugger` / `pldbgapi`) for PL/pgSQL functions (`EnterpriseDB/pldebugger`). |
| `plpgsql_check` | [README](extensions/plpgsql_check/README.md) | [`v2.12.1-windows.1`](https://github.com/pgextwin/build/releases/tag/plpgsql_check/v2.12.1-windows.1) | Static code linter, profiler, and tracer for PL/pgSQL functions (`okbob/plpgsql_check`). |
| `powa` | [README](extensions/powa/README.md) | [`v5.3.0-windows.1`](https://github.com/pgextwin/build/releases/tag/powa/v5.3.0-windows.1) | PostgreSQL Workload Analyzer core extension (`powa-team/powa-archivist`, requires `shared_preload_libraries = 'pg_stat_statements,powa'`). |
| `roaringbitmap` | [README](extensions/roaringbitmap/README.md) | [`v1.3.0-windows.1`](https://github.com/pgextwin/build/releases/tag/roaringbitmap/v1.3.0-windows.1) | Roaring Bitmap (`roaringbitmap` and `roaringbitmap64`) data types with fast set operations, aggregates, and GIN/B-tree/Hash indexes (`ChenHuajun/pg_roaringbitmap`, vendored CRoaring `5.2.2`). |
| `rum` | [README](extensions/rum/README.md) | [`v1.3.15-windows.1`](https://github.com/pgextwin/build/releases/tag/rum/v1.3.15-windows.1) | RUM index access method for fast full-text search with distance ordering (`postgrespro/rum`). |
| `set_user` | [README](extensions/set_user/README.md) | [`v4.3.0-windows.1`](https://github.com/pgextwin/build/releases/tag/set_user/v4.3.0-windows.1) | Controlled role switching (`SET ROLE`) with enhanced logging and restrictions (`pgaudit/set_user`). |
| `sslutils` | [README](extensions/sslutils/README.md) | [`v1.4.2-windows.1`](https://github.com/pgextwin/build/releases/tag/sslutils/v1.4.2-windows.1) | OpenSSL certificate, CSR, and CRL generation utilities for PostgreSQL (`EnterpriseDB/sslutils`). |
| `system_stats` | [README](extensions/system_stats/README.md) | [`v4.1-windows.1`](https://github.com/pgextwin/build/releases/tag/system_stats/v4.1-windows.1) | Provides OS-level CPU, memory, disk I/O, network, and process statistics via SQL (`EnterpriseDB/system_stats`). |
| `timeseries` | [README](extensions/timeseries/README.md) | [`v0.2.1-windows.1`](https://github.com/pgextwin/build/releases/tag/timeseries/v0.2.1-windows.1) | Convenience API for time-series partitioning, retention, and analytics (`ChuckHend/pg_timeseries`, pure SQL; requires `pg_cron` and `pg_partman`, PG 15–18). |
| `timescaledb` | [README](extensions/timescaledb/README.md) | [`v2.32.2-windows.1`](https://github.com/pgextwin/build/releases/tag/timescaledb/v2.32.2-windows.1) | Time-series database extension with hypertables and time_bucket (Apache-2.0 edition only, `-DAPACHE_ONLY=1`, no TSL; requires `shared_preload_libraries`, PG 16–18, `timescale/timescaledb`). |
| `vector` | [README](extensions/vector/README.md) | [`v1.0.0-windows.1`](https://github.com/pgextwin/build/releases/tag/vector/v1.0.0-windows.1) | Open-source vector similarity search for PostgreSQL with vector, halfvec, sparsevec, bit, HNSW, and IVFFlat (`pgvector/pgvector`). |
| `wal2json` | [README](extensions/wal2json/README.md) | [`v2.7-windows.1`](https://github.com/pgextwin/build/releases/tag/wal2json/v2.7-windows.1) | Logical decoding output plugin producing JSON from WAL (`eulerto/wal2json`, DLL-only). |

## Compatibility and installation

- Platform: **Windows x64**. Packages have been published for PostgreSQL **15–19**; availability varies by extension and Release.
- PostgreSQL 14 reached the end of community support on **November 12, 2026**. Existing files may remain available as historical downloads after that date.
- Download the ZIP for **your exact PostgreSQL major version**. Do not mix files compiled for different majors.
- Follow the extension's README and upstream documentation for file placement and setup. Some extensions require preload configuration and a restart; others use additional executables or different installation steps.
- Back up relevant data and test in a non-production environment first.

## Verify downloaded files

Each Release includes **SHA256SUMS.txt** for file integrity checks. Some Releases also provide SPDX SBOMs (software bills of materials), vulnerability reports, and signed attestations. Check the actual assets on the Release page; these materials do not guarantee that a package has no vulnerabilities.

## Upstream projects and licenses

Each upstream project documents its own SQL interface, configuration, and limitations. See the upstream links in the catalog and the license files included with each package. pgextwin does not claim upstream endorsement.

[Catalog](https://pgextwin.github.io/catalog/en/) · [Report a problem](https://github.com/pgextwin/build/issues)
