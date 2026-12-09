# pg_tle

[English](README.md) | 日本語

[aws/pg_tle](https://github.com/aws/pg_tle) の pgextwin Windows x64 向け central 宣言です（`v1.5.3`、バージョン `1.5.3`、SQL `default_version` `1.5.3`、`win_flex` スキャナー生成および最小 Win32 MSVC 互換パッチ適用で MSVC `cl`/`link` 直接ビルド）。

- 対象 PostgreSQL メジャーバージョン: `15`, `16`, `17`, `18`, `19`
- 実行時要件: `postgresql.conf` の `shared_preload_libraries` に `pg_tle` を追加し（`shared_preload_libraries = 'pg_tle'`）、PostgreSQL を再起動してから `CREATE EXTENSION pg_tle;` を実行してください。オプションの GUC として `pgtle.enable_password_check`、`pgtle.passcheck_db_name`、`pgtle.enable_clientauth`、`pgtle.clientauth_db_name`、`pgtle.clientauth_num_parallel_workers`、`pgtle.clientauth_users_to_skip`、`pgtle.clientauth_databases_to_skip` を提供します
- Windows 向け補足: `src/guc-file.c` はチェックサム検証済みの `win_flex.exe --wincompat` で `src/guc-file.l` から生成し、`pg_tle.control` は `pg_tle.control.in` から生成します（`default_version = '1.5.3'`、`schema = 'pgtle'`、`relocatable = false`）。最小の Win32 MSVC 互換パッチ（`patches/win32-msvc-compat.patch`）により `#include <sys/file.h>` の `#ifndef _MSC_VER` ガード、`_PG_init` / `_PG_fini` の `PGDLLEXPORT` 付与、`PG_FUNCTION_INFO_V1` 直前の冗長な非 `PGDLLEXPORT` プロトタイプ除去、および PG19 向け `FUNCNAME_GET_CANDIDATES` の GCC statement expression の `static inline` 化を行っています
- インストール手順: `lib/pg_tle.dll` と `share/extension/*` を PostgreSQL の該当ディレクトリに配置し、`postgresql.conf` に `shared_preload_libraries = 'pg_tle'` を設定して PostgreSQL を再起動した後、`CREATE EXTENSION pg_tle;` を実行してください（PostgreSQL は同梱の `pg_tle--1.1.1.sql` とアップグレード連鎖 `1.1.1 -> ... -> 1.5.3` から `1.5.3` を解決します）
- ライセンス: Apache License 2.0（[licenses/LICENSE](licenses/LICENSE)）および [licenses/NOTICE](licenses/NOTICE)
