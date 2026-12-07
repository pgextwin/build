# pg_cron

[日本語](README_ja.md) | English

pg_cron is a simple cron-based job scheduler for PostgreSQL that runs inside the database. It allows you to schedule SQL commands to run periodically, using the same syntax as a regular cron daemon.

The Windows binaries in this package are unofficial builds from the pinned upstream release, built from the `citusdata/pg_cron` repository (v1.6.8). See the upstream documentation for the full reference: https://github.com/citusdata/pg_cron

## Requirements

- Windows x64
- PostgreSQL 15, 16, 17, 18, or 19
- `shared_preload_libraries = 'pg_cron'` in `postgresql.conf`, followed by a server restart. pg_cron runs as a background worker, so no jobs run without it.

## Configuration

Add pg_cron to `shared_preload_libraries` and configure the database that holds the scheduler metadata:

```
shared_preload_libraries = 'pg_cron'
cron.database_name = 'postgres'
```

By default, `cron.database_name` is `postgres`. Scheduler metadata (the `cron.job` table and related tables) lives in that one database per cluster, so create the extension in that database:

```sql
CREATE EXTENSION pg_cron;
```

To run jobs in background workers instead of client connections, enable them and allow enough worker processes for the number of concurrent jobs:

```
cron.use_background_workers = on
max_worker_processes = 20
```

## Usage

```sql
SELECT cron.schedule('my-job', '0 3 * * *', 'VACUUM;');
SELECT cron.unschedule('my-job');
```

## Notes

- Scheduler metadata lives in one database per cluster (the `cron.database_name` database, `postgres` by default). Jobs in other databases are not run by this cluster's scheduler.
- pg_cron does not run any jobs while the server is in hot standby mode; it starts automatically when the server is promoted.
- This package is an unofficial Windows build; upstream does not publish Windows binaries.
- License: PostgreSQL-style permissive license; see `LICENSE` in the package (`licenses/LICENSE` in this repository).
