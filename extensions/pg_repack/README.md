# pg_repack

[日本語](README_ja.md) | English

`reorg/pg_repack`（バージョン `1.5.3`、PostgreSQL 19 対応マージを含むピンコミット `ceda969343edc6884cb7e12af157b1e72eace3d5`）を Windows（x64）向けに中央収容したものです。PostgreSQL 15〜19 を対象とし、最小ロックでテーブル・インデックスを再編成する拡張 DLL（`pg_repack.dll`）とクライアント実行ファイル（`pg_repack.exe`）を提供します。

## 上流

- リポジトリ: `reorg/pg_repack`
- ref / コミット: `ceda969343edc6884cb7e12af157b1e72eace3d5`（2026-05-01、"Merge pull request #483 from Melkij/support_for_postgresql_19"）
  - 注: 上流の annotated tag `ver_1.5.3` は 14 コミット手前の `6902ab313aeb49227867087dca99cf107f7be23b`（PG19 対応前）を指しているため、`upstream.ref` / `upstream.commit` の双方にフル SHA `ceda969343edc6884cb7e12af157b1e72eace3d5` を固定しています。
- バージョン: `1.5.3`
- 制御ファイル（`pg_repack.control`）の `default_version`: `1.5.3`（`lib/pg_repack.control.in` からビルド時にレンダリング）

## 含まれるもの

- `bin/pg_repack.exe`（クライアント実行ファイル）
- `lib/pg_repack.dll`（PostgreSQL サーバー拡張 DLL）
- `share/extension/pg_repack.control`、`share/extension/pg_repack--1.5.3.sql`
- `COPYRIGHT`（上流 `COPYRIGHT` とバイト照合済み、1,662 B、SHA-256 `f9a17efcfc958fa7707aa2cdd541de3e98920358ccf41fded0566278e90dc38c`）
- `POSTGRESQL-COPYRIGHT`（ビルド時に導入済み PostgreSQL と同一 minor の公式ソース `postgres/postgres` タグ `REL_<major>_<minor>` から同梱）
- `UPSTREAM-README.rst`（上流 `README.rst`）
- `PACKAGE-INFO.txt`

## ビルド

`adapter.ps1` がカスタム MSVC（`cl.exe` / `link.exe` 直接呼び出し）でビルドします。

- 共通ヘルパー `scripts/msvc-direct-build.ps1` を dot-source し、`Initialize-MsvcEnvironment -RequiredTools @('cl.exe', 'link.exe', 'dumpbin.exe')` で MSVC x64 環境を初期化します（D-01）。
- 上流ソースを使い捨てディレクトリへ複製し、次のガード付き互換置換 2 件のみを適用します（`patches/` は追加しません。ピン更新時は両ガードの再検証が必要です）:
  1. `lib/repack.c`: PG18+ 拡張モジュールマジック（上流 `82120316e840773e4521314917a97c26b4b5f520` 由来）。`REPACK_VERSION` マクロブロック完全一致（1 件）と `PG_MODULE_MAGIC;` マーカー単一出現を検証して置換します。
  2. `bin/pgut/pgut.h`: WIN32 時に `#include "c.h"` を `#include "postgres_fe.h"` へ置換（冪等・不一致時 fail-closed ガード付き）。
- `lib/pg_repack.control.in` および `lib/pg_repack.sql.in` をレンダリングします（`REPACK_VERSION` → `1.5.3`、SQL 内の `relhasoids` → `false`）。
- `lib/repack.c` の `PG_FUNCTION_INFO_V1()` 10 件と `lib/exports.txt` の 21 シンボル（`Pg_magic_func` + `pg_finfo_*` 10 件 + `repack_*` 10 件）を相互照合し、`.def` 生成後に `dumpbin /EXPORTS` でビルド済み `pg_repack.dll` の全 21 シンボルを監査します。
- PG19 のみ `/std:c11` を付与します。
- **PostgreSQL ソースの shallow clone とフロントエンド補助アーカイブ**: 導入済み PostgreSQL の正確な `major.minor` に対応する `postgres/postgres` の `REL_<major>_<minor>` タグを depth-1 clone し、その `COPYRIGHT` を `POSTGRESQL-COPYRIGHT` として同梱します（クローンしたコミット SHA をビルドログへ出力）。EDB 導入物に `libpgport` / `libpgcommon` が無い PG16+ では、同ソース木からピン済み Meson `1.8.3` / Ninja `1.11.1.4`（および必要時 SHA-256 ピン済み WinFlexBison `2.5.24` フォールバック）を用いて `libpgport` / `libpgcommon` の 2 アーカイブのみをビルドし、`pg_repack.exe` へ静的リンクします。

## テスト

- `tests/test-contract.json` は Test Contract v2 で、`extensionCreation: required`、`preload: none`、`clientExecutable: {required: true, packagePaths: ["bin/pg_repack.exe"]}` およびシナリオ `table-repack-preserves-rows` を定義します。
- `tests/smoke-test.ps1` はメジャーごとに一時クラスタを初期化し、`CREATE EXTENSION pg_repack`、20,000 行プローブ表への更新・削除、`pg_repack.exe --table public.pgextwin_repack_probe --no-order` の実行、行数保存・`pg_relation_filenode` 変化・`repack.version() = 'pg_repack 1.5.3'` を検証します。

## リリース

想定中央タグ: `pg_repack/v1.5.3-windows.1`（資産 21 件: PG 15〜19 × 4 資産 + `SHA256SUMS.txt`）
