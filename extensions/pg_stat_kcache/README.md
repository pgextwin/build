# pg_stat_kcache 2.3.2 (pgextwin Windows Package)

## Overview

This is an **unofficial** Windows x64 (MSVC) binary package of `pg_stat_kcache` 2.3.2 provided by `pgextwin` for PostgreSQL 15–19.

- **Upstream:** `powa-team/pg_stat_kcache`
- **Version:** `2.3.2` (tag `REL2_3_2`, commit `1e39814453ab747a3817cfdf4f6f6bd5c0fb9507`)
- **Target:** PostgreSQL 15–19, Windows x64, MSVC build

### pgextwin Patches

Compared to upstream `REL2_3_2`, this build applies the following `pgextwin` patches:

- Measures planning and execution `reads`/`writes` on Windows via `GetProcessIoCounters` (`ReadTransferCount`/`WriteTransferCount`), addressing the upstream behavior where these values were always `NULL` on Windows.
- Fixes MSVC warning `C4273` (DLL linkage mismatch) for `pgsk_counters_hook` and exports it.

User and system CPU time (`user`/`system`) are collected as before.

## Installation and Activation

1. Install this package into your PostgreSQL 15–19 (Windows x64) environment.
2. Configure `shared_preload_libraries` to load both `pg_stat_statements` and `pg_stat_kcache`:

   ```ini
   shared_preload_libraries = 'pg_stat_statements,pg_stat_kcache'
   ```

3. Restart the PostgreSQL server.
4. Enable the extension in the target database (`pg_stat_statements` is a required dependency):

   ```sql
   CREATE EXTENSION pg_stat_kcache CASCADE;
   ```

To control planning-time measurement, use the `pg_stat_kcache.track_planning` parameter.

## Windows Limitations / Windows 版の制限事項

### English

- **I/O metric semantics (`reads` / `writes`):**
  On Windows, `reads` and `writes` are measured as process I/O transfer byte counts via `GetProcessIoCounters`, which include reads served from the OS cache. Their meaning differs from Linux physical block I/O (`ru_inblock`/`ru_oublock`) and cannot be directly compared. Even fully cached scans will record `reads`.
- **Process scope and PostgreSQL 18+ AIO (`io_method`):**
  Measurement covers only the backend process executing the query. Writes performed by `checkpointer` or `background writer` are not attributed to the query. On PostgreSQL 18 and later with `io_method=worker` (the default), heap reads are performed by AIO worker processes and are not attributed to the query backend, so `exec_reads` may be `0`. With `io_method=sync`, heap reads are attributed to the backend. The backend's own WAL writes are attributed under either setting.
- **Counters always `NULL` on Windows:**
  `minflts`, `majflts`, `nswaps`, `msgsnds`, `msgrcvs`, `nsignals`, `nvcsws`, and `nivcsws` are always `NULL` on Windows, as they are `getrusage`-specific counters with no equivalent breakdown on Windows.
- **CPU time:**
  User and system CPU time (`user`/`system`) remain available as before.

### 日本語

- **I/O 指標の意味の違い（`reads` / `writes`）：**
  Windows 版の `reads` / `writes` は `GetProcessIoCounters` によるプロセス I/O 転送バイト数であり、OS キャッシュからの読み取りを含みます。Linux の物理ブロック I/O（`ru_inblock` / `ru_oublock`）とは意味が異なり、直接比較できません。完全にキャッシュされたスキャンでも `reads` が計上されます。
- **計測対象プロセスと PostgreSQL 18 以降の AIO（`io_method`）：**
  測定対象はクエリを実行するバックエンドプロセスのみです。`checkpointer` や `background writer` の書き込みは帰属しません。PostgreSQL 18 以降で `io_method=worker`（既定）の場合、ヒープ読み取りは AIO ワーカープロセスが行うためクエリのバックエンドに帰属せず、`exec_reads` が `0` になり得ます。`io_method=sync` ではバックエンドに帰属します。なお、バックエンド自身の WAL 書き込みはいずれの設定でも帰属します。
- **Windows で `NULL` となるカウンタ：**
  `minflts`、`majflts`、`nswaps`、`msgsnds`、`msgrcvs`、`nsignals`、`nvcsws`、`nivcsws` は `getrusage` 専用カウンタであり等価な内訳が無いため、Windows では `NULL` になります。
- **CPU 時間：**
  CPU 時間（`user` / `system`）は従来どおり取得できます。

## License

`pg_stat_kcache` is licensed under a PostgreSQL License-style license:

- Copyright (c) 2014-2017, Dalibo
- Copyright (c) 2018-2023, The PoWA-team

See the bundled `LICENSE` file for the full license text and `NOTICE` for attribution and patch details.
