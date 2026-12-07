# pldebugger

[日本語](README_ja.md) | English

`EnterpriseDB/pldebugger` `v1.11`（バージョン `1.11`）を Windows（x64）向けに中央収容したものです。PostgreSQL 15〜19 を対象とし、PL/pgSQL 関数向けのサーバーサイドデバッガ（`plugin_debugger` / `pldbgapi`）を提供します。

## 上流

- リポジトリ: `EnterpriseDB/pldebugger`
- ref: `v1.11`（軽量タグ、対象コミットを直接参照）
- バージョン: `1.11`
- コミット: `03e01d79e2e96972f543a3209f75ee5aca66957e`
- 制御ファイル（`pldbgapi.control`）の `default_version`: `1.2`

## 含まれるもの

- `plugin_debugger.dll`（`lib/plugin_debugger.dll` へインストール。同梱 DLL は単体で、`pldbgapi.dll` の作成・別名コピーは行いません。上流の SQL はすべてリテラル `'$libdir/plugin_debugger'` を参照します）
- `pldbgapi.control` と SQL ファイル 4 本（`share/extension/` へインストール）
  - インストール基礎スクリプト: `pldbgapi--1.1.sql`
  - アップグレードスクリプト: `pldbgapi--1.0--1.1.sql`、`pldbgapi--1.1--1.2.sql`、`pldbgapi--unpackaged--1.1.sql`
  - `uninstall_pldbgapi.sql` は同梱しません。
- ライセンスおよび上流文書（アーカイブへ同梱）
  - `licenses/LICENSE`（アーカイブでは `LICENSE`）
  - `licenses/UPSTREAM-LICENSE-NOTICE`（アーカイブでは `UPSTREAM-LICENSE-NOTICE`）
  - 上流 `README-pldebugger.md`（アーカイブでは `UPSTREAM-README.md`）

## ビルド

`adapter.ps1` が次の手順で上流ソースを改変せず（Standard Version を維持して）ビルドします。

- 共通ヘルパー `scripts/msvc-direct-build.ps1` を dot-source し、`Initialize-MsvcEnvironment -RequiredTools @('cl.exe', 'link.exe', 'dumpbin.exe', 'msbuild.exe')` で MSVC x64 および MSBuild 環境を初期化します（解決できない場合は fail-closed）。
- SHA 検証済みの上流チェックアウトを使い捨てディレクトリへ複製し、一時ディレクトリ内に最小限の PostgreSQL ビルドツリーシム（`src/backend/postgres.lib`）を配置したうえで、上流 `pldebugger.proj` を MSBuild でビルドします（`msbuild.exe pldebugger.proj /nologo /t:all /p:ARCH=x64 /p:PGPATH=<shim> /p:PGBUILDPATH=<shim>`）。
- インストール済み PostgreSQL SDK のヘッダ（`include/server/port/win32_msvc`, `include/server/port/win32`, `include/server`, `include`）と `/DWIN32_NO_STATUS`、`libintl.lib` を `CL` / `LIB` / `_LINK_` 経由で渡します。上流 `pldebugger.proj` 82 行目の `CFLAGS` に `/std:c17` が含まれるため、アダプタ側では追加しません。
- ピン専用のエクスポート監査（`PG_FUNCTION_INFO_V1` 19 件：`pldbgapi.c` の 18 件 + `plugin_debugger.c` の 1 件）、`PG_MODULE_MAGIC`（`pldbgapi.c`）、`_PG_init`（`plugin_debugger.c`）、上流 `plugin_debugger.def`、および SQL の `'$libdir/plugin_debugger'` 参照を照合し、ビルド済み `plugin_debugger.dll` のエクスポート集合と依存関係（`postgres.exe` / `postgres.dll`、ICU 依存がある場合は対象 PostgreSQL の `bin` 解決元）を検査します。
- **パッチポリシー（Artistic License 2.0）**: 本収容では `patches/` を追加せず上流ソースを改変しません。将来やむを得ず `patches/` を追加する場合は、Artistic License 2.0 の Modified Version（Section 4 / Section 6）義務の遵守確認をレビュー必須ゲートとします。

## テスト

- `tests/smoke-test.ps1` はメジャー（PostgreSQL 15〜19）ごとに分離クラスタを作成し、`shared_preload_libraries=plugin_debugger` で起動して `CREATE EXTENSION pldbgapi` を実行し、`pg_extension.extversion = '1.2'` および `pldbg_get_proxy_info()` の応答を確認してから後片付けします。
- `tests/test-contract.json` は Test Contract v2 の契約で、preload `shared` および `CREATE EXTENSION pldbgapi`（required）を必須要件として定義します。

## ライセンスとソース取得

Artistic License 2.0 です。上流ツリーに `LICENSE` / `COPYING` ファイルが存在しないため、条件付き承認に基づく二層構成でライセンス証拠を管理しています。

- **上流実バイト証拠（主証拠）**:
  - `licenses/UPSTREAM-LICENSE-NOTICE` は pin コミットの `README-pldebugger.md`（3,486 B、SHA-256 `7f5b9ad7846c6b0134d1c5cb6160acab68eddd85909c94e15f454005e6d7b34a`、80 行目の `## Licence` 節以降）と上流直接照合（`verifyAgainstUpstream: true`）します。
  - 上流全 15 ファイル（`Makefile`, `dbgcomm.c`, `dbgcomm.h`, `globalbp.h`, `pldbgapi--1.0--1.1.sql`, `pldbgapi--1.1--1.2.sql`, `pldbgapi--1.1.sql`, `pldbgapi--unpackaged--1.1.sql`, `pldbgapi.c`, `pldebugger.h`, `pldebugger.proj`, `plpgsql_debugger.c`, `plugin_debugger.c`, `settings.projinc`, `uninstall_pldbgapi.sql`）について Artistic License v2.0 ヘッダを監査済みで、他ライセンスの混入がないことを 2026-12-04 に再確認済みです。
- **暫定証拠（パッケージ側全文）**:
  - [licenses/LICENSE](licenses/LICENSE) は上流ツリー外の**暫定証拠**（`origin: "packaging"`、legacy リポジトリ `pgextwin/pldebugger` 由来）であり、SPDX 公式正文 `Artistic-2.0.txt` とバイト完全一致します（8,764 B、SHA-256 `bae466ac8d7100c304fe76632ccc627203a3897d3f7166f3cce00fb9df8c2074`、SPDX 正文との照合日: **2026-12-04**）。
  - 上流への `LICENSE` 追加依頼 Issue: https://github.com/EnterpriseDB/pldebugger/issues/44 （open、追跡継続）。
- **上流が `LICENSE` を追加した際の差し替え手順**:
  1. `extension.json` の `license.files` から `origin: "packaging"` の `licenses/LICENSE` エントリを削除し、`licenses/LICENSE` を上流 `LICENSE` との直接照合（`upstreamPath: "LICENSE"`）へ切り替える。
  2. 上流 `LICENSE` の実バイトで `extensions/pldebugger/licenses/LICENSE` を更新し、本 README の暫定証拠に関する注記を除去する。
- **ソース取得手順（Artistic License 2.0 Section 5）**:

```sh
git clone https://github.com/EnterpriseDB/pldebugger.git
git -C pldebugger checkout --detach 03e01d79e2e96972f543a3209f75ee5aca66957e
```

## リリース

想定中央タグ: `pldebugger/v1.11-windows.1`（資産 21 件: PG 15〜19 × 4 資産 + `SHA256SUMS.txt`）
