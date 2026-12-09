# pg_incremental

[English](README.md) | 日本語

[CrunchyData/pg_incremental](https://github.com/CrunchyData/pg_incremental) の pgextwin Windows x64 向け central 宣言です（`v1.6.1`、バージョン `1.6.1`、SQL `default_version` `1.6`、最小 Win32 MSVC 互換パッチ適用で MSVC `cl`/`link` 直接ビルド）。

- 対象 PostgreSQL メジャーバージョン: `15`, `16`, `17`, `18`, `19`
- 実行時要件: `shared_preload_libraries` の設定は不要で、そのまま `CREATE EXTENSION pg_incremental;` を実行できます。定期実行には `pg_cron` を使用しますが、`schedule => NULL` を指定すれば `pg_cron` なしでも `CALL incremental.execute_pipeline(...)` で手動実行できます
- Windows 向け補足: 最小の Win32 MSVC 互換パッチ（`patches/win32-msvc-compat.patch`）により `_PG_init` に `PGDLLEXPORT` を付与しています
- インストール手順: `lib/pg_incremental.dll` と `share/extension/*` を PostgreSQL の該当ディレクトリに配置した後、`CREATE EXTENSION pg_incremental;` を実行してください（PostgreSQL は同梱の `pg_incremental--1.0.sql` とアップグレード連鎖 `1.0 -> 1.1 -> 1.2 -> 1.3 -> 1.4 -> 1.5 -> 1.6` から `1.6` を解決します）
- ライセンス: PostgreSQL License（[licenses/LICENSE](licenses/LICENSE)）
