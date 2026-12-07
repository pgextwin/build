# pgextwin — Windows PostgreSQL extensions

[日本語](README_ja.md) | English

pgextwin provides **unofficial Windows x64 binaries** for PostgreSQL extensions. It is an independent community project, not an official distribution from the upstream extension authors, PostgreSQL, or EDB.

## Find and download

Browse the [pgextwin catalog](https://pgextwin.github.io/catalog/en/) to find the **26 extensions** in the project, their published versions, PostgreSQL compatibility, and download links. Inclusion in the project does not mean a new upstream version has already been published.

The latest pgextwin native packages and release notes are published on the [central build Releases page](https://github.com/pgextwin/build/releases), with extension-qualified tags. The archived individual extension repositories retain historical releases. Use the catalog to find the correct package for your version and PostgreSQL major.

## Extensions

| Extension | README | Latest release | Description |
| --- | --- | --- | --- |
| `hypopg` | [README](extensions/hypopg/README.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=hypopg/*)](https://github.com/pgextwin/build/releases?q=hypopg) | Hypothetical indexes for PostgreSQL (`HypoPG/hypopg`). |
| `odbc_fdw` | [README](extensions/odbc_fdw/README.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=odbc_fdw/*)](https://github.com/pgextwin/build/releases?q=odbc_fdw) | Foreign data wrapper for accessing ODBC data sources (`CartoDB/odbc_fdw`). |
| `orafce` | [README](extensions/orafce/README.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=orafce/*)](https://github.com/pgextwin/build/releases?q=orafce) | Oracle compatibility functions and packages for PostgreSQL (`orafce/orafce`). |
| `pg_bigm` | [README](extensions/pg_bigm/README.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=pg_bigm/*)](https://github.com/pgextwin/build/releases?q=pg_bigm) | 2-gram (bigram) full-text search for PostgreSQL (`pgbigm/pg_bigm`). |
| `pg_cron` | [README](extensions/pg_cron/README.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=pg_cron/*)](https://github.com/pgextwin/build/releases?q=pg_cron) | Cron-based job scheduler that runs SQL commands inside PostgreSQL (`citusdata/pg_cron`). |
| `pg_failover_slots` | [README](extensions/pg_failover_slots/README.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=pg_failover_slots/*)](https://github.com/pgextwin/build/releases?q=pg_failover_slots) | Synchronizes logical replication slots across primary and standby servers (`EnterpriseDB/pg_failover_slots`, DLL-only shared-preload library). |
| `pg_hint_plan` | [README](extensions/pg_hint_plan/README.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=pg_hint_plan/*)](https://github.com/pgextwin/build/releases?q=pg_hint_plan) | Controls PostgreSQL query execution plans with SQL hint comments (`ossc-db/pg_hint_plan`). |
| `pg_ivm` | [README](extensions/pg_ivm/README.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=pg_ivm/*)](https://github.com/pgextwin/build/releases?q=pg_ivm) | Incremental View Maintenance (IMMV) for PostgreSQL (`sraoss/pg_ivm`). |
| `pg_partman` | [README](extensions/pg_partman/README.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=pg_partman/*)](https://github.com/pgextwin/build/releases?q=pg_partman) | Partition management extension with an optional native background worker (`pgpartman/pg_partman`). |
| `pg_permissions` | [README](extensions/pg_permissions/README.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=pg_permissions/*)](https://github.com/pgextwin/build/releases?q=pg_permissions) | Views and functions to inspect and check database object permissions (`cybertec-postgresql/pg_permissions`, SQL-only). |
| `pg_profile` | [README](extensions/pg_profile/README.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=pg_profile/*)](https://github.com/pgextwin/build/releases?q=pg_profile) | Generates workload and performance profile reports from PostgreSQL statistics (`zubkov-andrei/pg_profile`, SQL-only). |
| `pg_qualstats` | [README](extensions/pg_qualstats/README.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=pg_qualstats/*)](https://github.com/pgextwin/build/releases?q=pg_qualstats) | Collects statistics on predicates (`WHERE` and `JOIN` clauses) for index analysis (`powa-team/pg_qualstats`). |
| `pg_repack` | [README](extensions/pg_repack/README.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=pg_repack/*)](https://github.com/pgextwin/build/releases?q=pg_repack) | Reorganizes tables and indexes online with minimal locks; includes server DLL and `pg_repack.exe` client (`reorg/pg_repack`). |
| `pg_show_plans` | [README](extensions/pg_show_plans/README.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=pg_show_plans/*)](https://github.com/pgextwin/build/releases?q=pg_show_plans) | Shows execution plans of currently running queries (`cybertec-postgresql/pg_show_plans`). |
| `pg_squeeze` | [README](extensions/pg_squeeze/README.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=pg_squeeze/*)](https://github.com/pgextwin/build/releases?q=pg_squeeze) | Automatically removes table bloat online using logical decoding and a background worker (`cybertec-postgresql/pg_squeeze`). |
| `pg_stat_monitor` | [README](extensions/pg_stat_monitor/README.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=pg_stat_monitor/*)](https://github.com/pgextwin/build/releases?q=pg_stat_monitor) | Bucket-based query statistics and histogram monitoring extension (`percona/pg_stat_monitor`). |
| `pg_store_plans` | [README](extensions/pg_store_plans/README.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=pg_store_plans/*)](https://github.com/pgextwin/build/releases?q=pg_store_plans) | Collects and stores execution plans of executed queries for performance analysis (`ossc-db/pg_store_plans`). |
| `pg_track_settings` | [README](extensions/pg_track_settings/README.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=pg_track_settings/*)](https://github.com/pgextwin/build/releases?q=pg_track_settings) | Tracks PostgreSQL configuration parameter changes over time (`rjuju/pg_track_settings`, SQL-only). |
| `pg_variables` | [README](extensions/pg_variables/README.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=pg_variables/*)](https://github.com/pgextwin/build/releases?q=pg_variables) | Provides session and package variables with optional transactional behavior (`postgrespro/pg_variables`). |
| `pg_wait_sampling` | [README](extensions/pg_wait_sampling/README.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=pg_wait_sampling/*)](https://github.com/pgextwin/build/releases?q=pg_wait_sampling) | Collects sampling-based statistics on PostgreSQL wait events (`postgrespro/pg_wait_sampling`). |
| `pgaudit` | [README](extensions/pgaudit/README.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=pgaudit/*)](https://github.com/pgextwin/build/releases?q=pgaudit) | Provides detailed session and object audit logging (`pgaudit/pgaudit`). |
| `pgtap` | [README](extensions/pgtap/README.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=pgtap/*)](https://github.com/pgextwin/build/releases?q=pgtap) | Unit testing framework for PostgreSQL emitting TAP output (`theory/pgtap`, SQL-only). |
| `pldebugger` | [README](extensions/pldebugger/README.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=pldebugger/*)](https://github.com/pgextwin/build/releases?q=pldebugger) | Server-side debugger (`plugin_debugger` / `pldbgapi`) for PL/pgSQL functions (`EnterpriseDB/pldebugger`). |
| `plpgsql_check` | [README](extensions/plpgsql_check/README.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=plpgsql_check/*)](https://github.com/pgextwin/build/releases?q=plpgsql_check) | Static code linter, profiler, and tracer for PL/pgSQL functions (`okbob/plpgsql_check`). |
| `set_user` | [README](extensions/set_user/README.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=set_user/*)](https://github.com/pgextwin/build/releases?q=set_user) | Controlled role switching (`SET ROLE`) with enhanced logging and restrictions (`pgaudit/set_user`). |
| `wal2json` | [README](extensions/wal2json/README.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=wal2json/*)](https://github.com/pgextwin/build/releases?q=wal2json) | Logical decoding output plugin producing JSON from WAL (`eulerto/wal2json`, DLL-only). |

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
