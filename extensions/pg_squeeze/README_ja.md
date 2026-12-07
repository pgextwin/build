# pg_squeeze

[English](README.md) | 日本語

[cybertec-postgresql/pg_squeeze](https://github.com/cybertec-postgresql/pg_squeeze)（タグ `REL1_9_6`、バージョン `1.9.6`、ピン留めコミット `778d170749988bdb00c1170d2dc5954540368e8b`、SQL `default_version` `1.9`、`postgres.lib` と `libintl.lib` を用いた直接 MSVC `cl`/`link` アダプターでビルドする DLL + SQL 拡張機能）の pgextwin 中央 Windows x64 定義です。

- 対象 PostgreSQL メジャーバージョン: `15`、`16`、`17`、`18`、`19`（`pgstatapprox.c` は PG <19 では `pgstatapprox.in.old.c` から、PG >=19 では `pgstatapprox.in.c` から生成。PG19 では `/std:c11` を有効化）
- 互換性パッチ: [patches/pg_squeeze-win32.patch](patches/pg_squeeze-win32.patch)（`PG_MODULE_MAGIC_EXT` バージョン `1.9.6`、`WorkerConInitWin32` バックグラウンドワーカー IPC、`INT64_FORMAT` 置換、および `pgstatapprox.c` プリプロセッサ修正）
- 実行時要件: `shared_preload_libraries = 'pg_squeeze'`、`wal_level = logical`、`output_plugin_libraries = 'pg_squeeze'`（バックグラウンドワーカースケジューラーに対応）
- ライセンス: CYBERTEC PostgreSQL License。詳細は [licenses/LICENSE](licenses/LICENSE) を参照してください。
