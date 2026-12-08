# pgextwin — Windows PostgreSQL extensions

[日本語](README_ja.md) | English

pgextwin provides **unofficial Windows x64 binaries** for PostgreSQL extensions. It is an independent community project, not an official distribution from the upstream extension authors, PostgreSQL, or EDB.

## Find and download

Browse the [pgextwin catalog](https://pgextwin.github.io/catalog/en/) to find the **26 extensions** in the project, their published versions, PostgreSQL compatibility, and download links. Inclusion in the project does not mean a new upstream version has already been published.

The latest pgextwin native packages and release notes are published on the [central build Releases page](https://github.com/pgextwin/build/releases), with extension-qualified tags. The archived individual extension repositories retain historical releases. Use the catalog to find the correct package for your version and PostgreSQL major.

## Extensions

| Extension | README | Latest release | Description |
| --- | --- | --- | --- |
| `hypopg` | [README](extensions/hypopg/README.md) | [![Latest release](https://img.shields.io/static/v1?label=release&message=v1.4.6-windows.1&color=blue)](https://github.com/pgextwin/build/releases/tag/hypopg/v1.4.6-windows.1) | Hypothetical indexes for PostgreSQL (`HypoPG/hypopg`). |
| `odbc_fdw` | [README](extensions/odbc_fdw/README.md) | [![Latest release](https://img.shields.io/static/v1?label=release&message=v0.5.2.3-windows.1&color=blue)](https://github.com/pgextwin/build/releases/tag/odbc_fdw/v0.5.2.3-windows.1) | Foreign data wrapper for accessing ODBC data sources (`CartoDB/odbc_fdw`). |
| `orafce` | [README](extensions/orafce/README.md) | [![Latest release](https://img.shields.io/static/v1?label=release&message=v4.17.3-windows.1&color=blue)](https://github.com/pgextwin/build/releases/tag/orafce/v4.17.3-windows.1) | Oracle compatibility functions and packages for PostgreSQL (`orafce/orafce`). |
| `pg_bigm` | [README](extensions/pg_bigm/README.md) | [![Latest release](https://img.shields.io/static/v1?label=release&message=v1.2-20261118-windows.1&color=blue)](https://github.com/pgextwin/build/releases/tag/pg_bigm/v1.2-20261118-windows.1) | 2-gram (bigram) full-text search for PostgreSQL (`pgbigm/pg_bigm`). |
| `pg_cron` | [README](extensions/pg_cron/README.md) | [![Latest release](https://img.shields.io/static/v1?label=release&message=v1.6.8-windows.1&color=blue)](https://github.com/pgextwin/build/releases/tag/pg_cron/v1.6.8-windows.1) | Cron-based job scheduler that runs SQL commands inside PostgreSQL (`citusdata/pg_cron`). |
| `pg_failover_slots` | [README](extensions/pg_failover_slots/README.md) | [![Latest release](https://img.shields.io/static/v1?label=release&message=v1.2.1-windows.1&color=blue)](https://github.com/pgextwin/build/releases/tag/pg_failover_slots/v1.2.1-windows.1) | Synchronizes logical replication slots across primary and standby servers (`EnterpriseDB/pg_failover_slots`, DLL-only shared-preload library). |
| `pg_hint_plan` | [README](extensions/pg_hint_plan/README.md) | [![Latest release](https://img.shields.io/static/v1?label=release&message=v1.9.0-windows.1&color=blue)](https://github.com/pgextwin/build/releases/tag/pg_hint_plan/v1.9.0-windows.1) | Controls PostgreSQL query execution plans with SQL hint comments (`ossc-db/pg_hint_plan`). |
| `pg_ivm` | [README](extensions/pg_ivm/README.md) | [![Latest release](https://img.shields.io/static/v1?label=release&message=v1.17-windows.1&color=blue)](https://github.com/pgextwin/build/releases/tag/pg_ivm/v1.17-windows.1) | Incremental View Maintenance (IMMV) for PostgreSQL (`sraoss/pg_ivm`). |
| `pg_partman` | [README](extensions/pg_partman/README.md) | [![Latest release](https://img.shields.io/static/v1?label=release&message=v5.5.1-windows.1&color=blue)](https://github.com/pgextwin/build/releases/tag/pg_partman/v5.5.1-windows.1) | Partition management extension with an optional native background worker (`pgpartman/pg_partman`). |
| `pg_permissions` | [README](extensions/pg_permissions/README.md) | [![Latest release](https://img.shields.io/static/v1?label=release&message=v1.6-windows.1&color=blue)](https://github.com/pgextwin/build/releases/tag/pg_permissions/v1.6-windows.1) | Views and functions to inspect and check database object permissions (`cybertec-postgresql/pg_permissions`, SQL-only). |
| `pg_profile` | [README](extensions/pg_profile/README.md) | [![Latest release](https://img.shields.io/static/v1?label=release&message=v4.16-windows.1&color=blue)](https://github.com/pgextwin/build/releases/tag/pg_profile/v4.16-windows.1) | Generates workload and performance profile reports from PostgreSQL statistics (`zubkov-andrei/pg_profile`, SQL-only). |
| `pg_qualstats` | [README](extensions/pg_qualstats/README.md) | [![Latest release](https://img.shields.io/static/v1?label=release&message=v2.1.4-windows.1&color=blue)](https://github.com/pgextwin/build/releases/tag/pg_qualstats/v2.1.4-windows.1) | Collects statistics on predicates (`WHERE` and `JOIN` clauses) for index analysis (`powa-team/pg_qualstats`). |
| `pg_repack` | [README](extensions/pg_repack/README.md) | [![Latest release](https://img.shields.io/static/v1?label=release&message=v1.5.3-windows.1&color=blue)](https://github.com/pgextwin/build/releases/tag/pg_repack/v1.5.3-windows.1) | Reorganizes tables and indexes online with minimal locks; includes server DLL and `pg_repack.exe` client (`reorg/pg_repack`). |
| `pg_show_plans` | [README](extensions/pg_show_plans/README.md) | [![Latest release](https://img.shields.io/static/v1?label=release&message=v2.1.8-windows.1&color=blue)](https://github.com/pgextwin/build/releases/tag/pg_show_plans/v2.1.8-windows.1) | Shows execution plans of currently running queries (`cybertec-postgresql/pg_show_plans`). |
| `pg_squeeze` | [README](extensions/pg_squeeze/README.md) | [![Latest release](https://img.shields.io/static/v1?label=release&message=v1.9.6-windows.1&color=blue)](https://github.com/pgextwin/build/releases/tag/pg_squeeze/v1.9.6-windows.1) | Automatically removes table bloat online using logical decoding and a background worker (`cybertec-postgresql/pg_squeeze`). |
| `pg_stat_monitor` | [README](extensions/pg_stat_monitor/README.md) | [![Latest release](https://img.shields.io/static/v1?label=release&message=v2.4.1-windows.1&color=blue)](https://github.com/pgextwin/build/releases/tag/pg_stat_monitor/v2.4.1-windows.1) | Bucket-based query statistics and histogram monitoring extension (`percona/pg_stat_monitor`). |
| `pg_store_plans` | [README](extensions/pg_store_plans/README.md) | [![Latest release](https://img.shields.io/static/v1?label=release&message=v1.10-windows.1&color=blue)](https://github.com/pgextwin/build/releases/tag/pg_store_plans/v1.10-windows.1) | Collects and stores execution plans of executed queries for performance analysis (`ossc-db/pg_store_plans`). |
| `pg_track_settings` | [README](extensions/pg_track_settings/README.md) | [![Latest release](https://img.shields.io/static/v1?label=release&message=v2.1.2-windows.1&color=blue)](https://github.com/pgextwin/build/releases/tag/pg_track_settings/v2.1.2-windows.1) | Tracks PostgreSQL configuration parameter changes over time (`rjuju/pg_track_settings`, SQL-only). |
| `pg_variables` | [README](extensions/pg_variables/README.md) | [![Latest release](https://img.shields.io/static/v1?label=release&message=v1.2.1-windows.1&color=blue)](https://github.com/pgextwin/build/releases/tag/pg_variables/v1.2.1-windows.1) | Provides session and package variables with optional transactional behavior (`postgrespro/pg_variables`). |
| `pg_wait_sampling` | [README](extensions/pg_wait_sampling/README.md) | [![Latest release](https://img.shields.io/static/v1?label=release&message=v1.1.11-windows.1&color=blue)](https://github.com/pgextwin/build/releases/tag/pg_wait_sampling/v1.1.11-windows.1) | Collects sampling-based statistics on PostgreSQL wait events (`postgrespro/pg_wait_sampling`). |
| `pgaudit` | [README](extensions/pgaudit/README.md) | [![Latest release](https://img.shields.io/static/v1?label=release&message=v19.0-windows.1&color=blue)](https://github.com/pgextwin/build/releases/tag/pgaudit/v19.0-windows.1) | Provides detailed session and object audit logging (`pgaudit/pgaudit`). |
| `pgtap` | [README](extensions/pgtap/README.md) | [![Latest release](https://img.shields.io/static/v1?label=release&message=v1.3.4-windows.1&color=blue)](https://github.com/pgextwin/build/releases/tag/pgtap/v1.3.4-windows.1) | Unit testing framework for PostgreSQL emitting TAP output (`theory/pgtap`, SQL-only). |
| `pldebugger` | [README](extensions/pldebugger/README.md) | [![Latest release](https://img.shields.io/static/v1?label=release&message=v1.11-windows.1&color=blue)](https://github.com/pgextwin/build/releases/tag/pldebugger/v1.11-windows.1) | Server-side debugger (`plugin_debugger` / `pldbgapi`) for PL/pgSQL functions (`EnterpriseDB/pldebugger`). |
| `plpgsql_check` | [README](extensions/plpgsql_check/README.md) | [![Latest release](https://img.shields.io/static/v1?label=release&message=v2.11.3-windows.1&color=blue)](https://github.com/pgextwin/build/releases/tag/plpgsql_check/v2.11.3-windows.1) | Static code linter, profiler, and tracer for PL/pgSQL functions (`okbob/plpgsql_check`). |
| `set_user` | [README](extensions/set_user/README.md) | [![Latest release](https://img.shields.io/static/v1?label=release&message=v4.3.0-windows.1&color=blue)](https://github.com/pgextwin/build/releases/tag/set_user/v4.3.0-windows.1) | Controlled role switching (`SET ROLE`) with enhanced logging and restrictions (`pgaudit/set_user`). |
| `wal2json` | [README](extensions/wal2json/README.md) | [![Latest release](https://img.shields.io/static/v1?label=release&message=v2.7-windows.1&color=blue)](https://github.com/pgextwin/build/releases/tag/wal2json/v2.7-windows.1) | Logical decoding output plugin producing JSON from WAL (`eulerto/wal2json`, DLL-only). |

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
