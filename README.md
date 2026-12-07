# pgextwin — Windows PostgreSQL extensions

[日本語](README_ja.md) | English

pgextwin provides **unofficial Windows x64 binaries** for PostgreSQL extensions. It is an independent community project, not an official distribution from the upstream extension authors, PostgreSQL, or EDB.

## Find and download

Browse the [pgextwin catalog](https://pgextwin.github.io/catalog/en/) to find the **26 extensions** in the project, their published versions, PostgreSQL compatibility, and download links. Inclusion in the project does not mean a new upstream version has already been published.

The latest pgextwin native packages and release notes are published on the [central build Releases page](https://github.com/pgextwin/build/releases), with extension-qualified tags. The archived individual extension repositories retain historical releases. Use the catalog to find the correct package for your version and PostgreSQL major.

## Extensions

| Extension | README | Description |
| --- | --- | --- |
| `hypopg` | [English](extensions/hypopg/README.md) · [日本語](extensions/hypopg/README_ja.md) | Hypothetical indexes for PostgreSQL (`HypoPG/hypopg`). |
| `odbc_fdw` | [English](extensions/odbc_fdw/README.md) · [日本語](extensions/odbc_fdw/README_ja.md) | Foreign data wrapper for accessing ODBC data sources (`CartoDB/odbc_fdw`). |
| `orafce` | [English](extensions/orafce/README.md) · [日本語](extensions/orafce/README_ja.md) | Oracle compatibility functions and packages for PostgreSQL (`orafce/orafce`). |
| `pg_bigm` | [English](extensions/pg_bigm/README.md) · [日本語](extensions/pg_bigm/README_ja.md) | 2-gram (bigram) full-text search for PostgreSQL (`pgbigm/pg_bigm`). |
| `pg_cron` | [English](extensions/pg_cron/README.md) · [日本語](extensions/pg_cron/README_ja.md) | Cron-based job scheduler that runs SQL commands inside PostgreSQL (`citusdata/pg_cron`). |
| `pg_failover_slots` | [English](extensions/pg_failover_slots/README.md) · [日本語](extensions/pg_failover_slots/README_ja.md) | Synchronizes logical replication slots across primary and standby servers (`EnterpriseDB/pg_failover_slots`, DLL-only shared-preload library). |
| `pg_hint_plan` | [English](extensions/pg_hint_plan/README.md) · [日本語](extensions/pg_hint_plan/README_ja.md) | Controls PostgreSQL query execution plans with SQL hint comments (`ossc-db/pg_hint_plan`). |
| `pg_ivm` | [English](extensions/pg_ivm/README.md) · [日本語](extensions/pg_ivm/README_ja.md) | Incremental View Maintenance (IMMV) for PostgreSQL (`sraoss/pg_ivm`). |
| `pg_partman` | [English](extensions/pg_partman/README.md) · [日本語](extensions/pg_partman/README_ja.md) | Partition management extension with an optional native background worker (`pgpartman/pg_partman`). |
| `pg_permissions` | [English](extensions/pg_permissions/README.md) · [日本語](extensions/pg_permissions/README_ja.md) | Views and functions to inspect and check database object permissions (`cybertec-postgresql/pg_permissions`, SQL-only). |
| `pg_profile` | [English](extensions/pg_profile/README.md) · [日本語](extensions/pg_profile/README_ja.md) | Generates workload and performance profile reports from PostgreSQL statistics (`zubkov-andrei/pg_profile`, SQL-only). |
| `pg_qualstats` | [English](extensions/pg_qualstats/README.md) · [日本語](extensions/pg_qualstats/README_ja.md) | Collects statistics on predicates (`WHERE` and `JOIN` clauses) for index analysis (`powa-team/pg_qualstats`). |
| `pg_repack` | [English](extensions/pg_repack/README.md) · [日本語](extensions/pg_repack/README_ja.md) | Reorganizes tables and indexes online with minimal locks; includes server DLL and `pg_repack.exe` client (`reorg/pg_repack`). |
| `pg_show_plans` | [English](extensions/pg_show_plans/README.md) · [日本語](extensions/pg_show_plans/README_ja.md) | Shows execution plans of currently running queries (`cybertec-postgresql/pg_show_plans`). |
| `pg_squeeze` | [English](extensions/pg_squeeze/README.md) · [日本語](extensions/pg_squeeze/README_ja.md) | Automatically removes table bloat online using logical decoding and a background worker (`cybertec-postgresql/pg_squeeze`). |
| `pg_stat_monitor` | [English](extensions/pg_stat_monitor/README.md) · [日本語](extensions/pg_stat_monitor/README_ja.md) | Bucket-based query statistics and histogram monitoring extension (`percona/pg_stat_monitor`). |
| `pg_store_plans` | [English](extensions/pg_store_plans/README.md) · [日本語](extensions/pg_store_plans/README_ja.md) | Collects and stores execution plans of executed queries for performance analysis (`ossc-db/pg_store_plans`). |
| `pg_track_settings` | [English](extensions/pg_track_settings/README.md) · [日本語](extensions/pg_track_settings/README_ja.md) | Tracks PostgreSQL configuration parameter changes over time (`rjuju/pg_track_settings`, SQL-only). |
| `pg_variables` | [English](extensions/pg_variables/README.md) · [日本語](extensions/pg_variables/README_ja.md) | Provides session and package variables with optional transactional behavior (`postgrespro/pg_variables`). |
| `pg_wait_sampling` | [English](extensions/pg_wait_sampling/README.md) · [日本語](extensions/pg_wait_sampling/README_ja.md) | Collects sampling-based statistics on PostgreSQL wait events (`postgrespro/pg_wait_sampling`). |
| `pgaudit` | [English](extensions/pgaudit/README.md) · [日本語](extensions/pgaudit/README_ja.md) | Provides detailed session and object audit logging (`pgaudit/pgaudit`). |
| `pgtap` | [English](extensions/pgtap/README.md) · [日本語](extensions/pgtap/README_ja.md) | Unit testing framework for PostgreSQL emitting TAP output (`theory/pgtap`, SQL-only). |
| `pldebugger` | [English](extensions/pldebugger/README.md) · [日本語](extensions/pldebugger/README_ja.md) | Server-side debugger (`plugin_debugger` / `pldbgapi`) for PL/pgSQL functions (`EnterpriseDB/pldebugger`). |
| `plpgsql_check` | [English](extensions/plpgsql_check/README.md) · [日本語](extensions/plpgsql_check/README_ja.md) | Static code linter, profiler, and tracer for PL/pgSQL functions (`okbob/plpgsql_check`). |
| `set_user` | [English](extensions/set_user/README.md) · [日本語](extensions/set_user/README_ja.md) | Controlled role switching (`SET ROLE`) with enhanced logging and restrictions (`pgaudit/set_user`). |
| `wal2json` | [English](extensions/wal2json/README.md) · [日本語](extensions/wal2json/README_ja.md) | Logical decoding output plugin producing JSON from WAL (`eulerto/wal2json`, DLL-only). |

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

[日本語カタログ](https://pgextwin.github.io/catalog/ja/) · [Report a problem](https://github.com/pgextwin/build/issues)
