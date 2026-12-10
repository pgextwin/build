# timescaledb

[English](README.md) | 日本語

[timescale/timescaledb](https://github.com/timescale/timescaledb) の pgextwin Windows x64 向け central 宣言です（`2.32.2`、バージョン `2.32.2`、SQL `default_version` `2.32.2`、`-DAPACHE_ONLY=1` を指定した CMake + MSVC による Apache-2.0 版ビルド）。

- 対象 PostgreSQL メジャーバージョン: `16`, `17`, `18`（上流 `2.32.2` の `src/compat/compat.h` は PostgreSQL 15 を "Unsupported PostgreSQL version" で拒否し、PostgreSQL 19 は未対応）
- エディションおよびライセンス範囲: **Apache-2.0 版のみ**（`-DAPACHE_ONLY=1`）。Timescale License（TSL）のソースコードおよびバイナリ（`timescaledb-tsl-*.dll`）は一切ビルド・同梱せず、圧縮や連続集計などの TSL 限定機能は無効です
- 実行時要件: `postgresql.conf` の `shared_preload_libraries` に `timescaledb` を追加し（`shared_preload_libraries = 'timescaledb'`）、PostgreSQL を再起動してから `CREATE EXTENSION timescaledb;` を実行してください。主な GUC として `timescaledb.license`（既定値 `'apache'`）、`timescaledb.telemetry_level`（テレメトリ無効化時は `'off'`）、`timescaledb.max_background_workers`、`timescaledb.restoring`、`timescaledb.default_chunk_time_interval` を提供します
- Windows 向け補足: CMake によりローダーライブラリ（`lib/timescaledb.dll`）、バージョン別モジュール（`lib/timescaledb-2.32.2.dll`）、`share/extension/timescaledb.control`（`default_version = '2.32.2'`、`module_pathname = '$libdir/timescaledb-2.32.2'`、`relocatable = false`、`trusted = true`）、および 79 本の生成 SQL スクリプト（`timescaledb--2.32.2.sql` および `2.9.0`〜`2.32.1` から `2.32.2` へのアップグレードパス 78 本）をビルドします
- インストール手順: `lib/timescaledb.dll`、`lib/timescaledb-2.32.2.dll`、および `share/extension/*` を PostgreSQL の該当ディレクトリに配置し、`postgresql.conf` に `shared_preload_libraries = 'timescaledb'` を設定して PostgreSQL を再起動した後、`CREATE EXTENSION timescaledb;` を実行してください
- ライセンス: Apache License 2.0（[licenses/LICENSE](licenses/LICENSE)、上流 `LICENSE-APACHE`）および [licenses/NOTICE](licenses/NOTICE)
