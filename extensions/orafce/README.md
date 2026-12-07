# orafce

[日本語](README_ja.md) | English

`orafce/orafce` `VERSION_4_17_3`（バージョン `4.17.3`）を Windows（x64）向けに中央収容したものです。PostgreSQL 15〜19 を対象とし、Oracle 互換関数・パッケージ群を提供します。

## 上流

- リポジトリ: `orafce/orafce`
- ref: `VERSION_4_17_3`（annotated タグオブジェクト `36736152b2e7d24cd2bae3f86643ec33e23048f7`）
- バージョン: `4.17.3`
- コミット: `c03eefe5fcfe59c4a5b564676be3ffb33e191e5d`
- 制御ファイルの `default_version`: `4.17`

## 含まれるもの

- `orafce.dll`（`lib/orafce.dll` へインストール）
- `orafce.control` と SQL ファイル 42 本（`share/extension/` へインストール）
  - インストールスクリプト `orafce--4.17.sql`（1 本）
  - アップグレードスクリプト `orafce--3.2--3.3.sql` 〜 `orafce--3.25--4.0.sql` 〜 `orafce--4.16--4.17.sql`（41 本）
- `licenses/LICENSE`（上流の canonical な `LICENSE` とバイト同一、713 バイト。アーカイブでは `LICENSE` として同梱。重複する `COPYRIGHT.orafce` は収容しません）
- 上流 `README.asciidoc`（アーカイブでは `UPSTREAM-README.asciidoc` として同梱）

## ビルド

`adapter.ps1` が次の手順でビルドします。

- SHA 検証済みの上流チェックアウトを使い捨てディレクトリへ複製し、MSVC x64 + Meson 1.8.3 + Ninja 1.11.1.4（pip ピン留め）でビルドします。
- PostgreSQL 19 のみ、PostgreSQL ヘッダーのために Meson へ `-Dc_std=c11` を渡します。
- ピン専用のレビュー済みエクスポート監査（`PG_FUNCTION_INFO_V1` 宣言 257 件：SQL 参照 254 件＋C 側宣言のみ 3 件）を C ソースおよび全 42 本の SQL と照合し、`magic.c`（`PG_MODULE_MAGIC_EXT` / `PG_MODULE_MAGIC`）および `orafce.c`（`_PG_init`）を確認したうえで `pgextwin.exports.def`（`LIBRARY orafce`）を生成します。
- 複製した `meson.build` の唯一の `module_lib = shared_module(...)` ブロック内、`dependencies: postgres_lib,` 行の直後に `vs_module_defs: 'pgextwin.exports.def',` を挿入します（アンカーが変化した場合は fail closed）。
- ビルド済み `orafce.dll` のエクスポート集合と依存関係（`postgres.exe` / `postgres.dll`、および ICU 依存がある場合は対象 PostgreSQL の `bin` 解決元）を検査します。
- PG14 専用の互換シムは中央収容の対象外（PG15〜19 のみ）のため適用しません。

## テスト

- `tests/smoke-test.ps1` はメジャーごとに分離クラスタを作成し、`CREATE EXTENSION orafce` を実行して `pg_extension.extversion = '4.17'` と `oracle.add_months(DATE '2024-01-31', 1) = DATE '2024-02-29'` を確認してから後片付けします。
- `tests/test-contract.json` は Test Contract v2 の契約で、上記 2 シナリオを `sql-result` エビデンスとして定義します。

## ライセンス

Zero-Clause BSD です。詳細は [licenses/LICENSE](licenses/LICENSE) を参照してください。

## リリース

想定中央タグ: `orafce/v4.17.3-windows.1`（資産 21 件）
