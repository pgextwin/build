# roaringbitmap

[English](README.md) | 日本語

[ChenHuajun/pg_roaringbitmap](https://github.com/ChenHuajun/pg_roaringbitmap) の pgextwin Windows x64 向け central 宣言です（`v1.3.0`、バージョン `1.3.0`、SQL `default_version` `1.3`、同梱 CRoaring `5.2.2` および最小 Win32 MSVC 互換パッチ適用で MSVC `cl`/`link` 直接ビルド）。

- 対象 PostgreSQL メジャーバージョン: `15`, `16`, `17`, `18`, `19`
- 実行時要件: `shared_preload_libraries` は不要で、そのまま `CREATE EXTENSION roaringbitmap;` で利用できます（32-bit `roaringbitmap` および 64-bit `roaringbitmap64` 型、集計関数、GIN/B-tree/Hash インデックス、`roaringbitmap.output_format` GUC に対応）
- Windows 向け補足: CRoaring `5.2.2`（`roaring.c` / `roaring.h`）をリポジトリ内に同梱しており外部ランタイム依存はありません。最小の Win32 MSVC 互換パッチ（`patches/win32-msvc-compat.patch`）により `rb_memory_hook` の `palloc` をラッパー化して `_PG_init` に `PGDLLEXPORT` を付与し、PG16+ ではアダプタ側で 135 個の `PG_FUNCTION_ARGS` プロトタイプ宣言に `extern PGDLLEXPORT` を補って MSVC での `PG_FUNCTION_INFO_V1` リンケージと整合させています
- インストール手順: `lib/roaringbitmap.dll` と `share/extension/*` を PostgreSQL の該当ディレクトリに配置し、`CREATE EXTENSION roaringbitmap;` を実行してください
- ライセンス: Apache License 2.0（[licenses/LICENSE](licenses/LICENSE)）、同梱 CRoaring `5.2.2` は Apache-2.0 / MIT デュアルライセンス
