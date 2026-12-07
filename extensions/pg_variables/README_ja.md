# pg_variables — Windows x64（pgextwin 中央収容）

[English](README.md) | 日本語

PostgreSQL 15〜18 向けの `pg_variables` 非公式 Windows x64 パッケージです。

- 上流: [postgrespro/pg_variables](https://github.com/postgrespro/pg_variables)、リリース `v1.2.1`（コミット `1d1bfe26a5e2eec6dda761565e1307d679b1072b`）
- 拡張バージョン（`extversion`）: `1.2`（上流 `default_version = '1.2'`）
- 対象 PostgreSQL メジャーバージョン: 15、16、17、18（Windows x64）
- 配布形態: `dll-sql` — `pg_variables.dll` + 生成済み `pg_variables--1.2.sql` + `pg_variables.control`
- ライセンス: PostgreSQL License（`licenses/LICENSE` を参照）

> **PostgreSQL 19 には対応していません。** 上流 PR #60（"Add support for PostgreSQL 19"）は 2026-12-04 に `master` へマージ済み（マージコミット `be3465c9`）ですが、`be3465c9` を含む正式 Release／タグはまだ公開されていません（最新 GitHub Release: `v1.2.1`、最新タグ: `v1.2.5`）。2026-12-03 のオーナー決定により、本収容は `be3465c9` を含む正式 Release／タグの出現まで `v1.2.1` を PG 15–18 で収容します。

## 概要

`pg_variables` は、PostgreSQL のセッション変数とパッケージ変数を提供する拡張機能です。値はバックエンドセッションの存続期間だけ保持され、トランザクション変数として使うこともできます。非トランザクション変数は `ROLLBACK` 後も残り、トランザクション変数はトランザクション／セーブポイントのロールバックに従います。

## パッケージ内容

| ファイル | 配置先 |
| --- | --- |
| `pg_variables.dll` | `lib/pg_variables.dll` |
| `pg_variables.control` | `share/extension/pg_variables.control` |
| `pg_variables--1.2.sql` | `share/extension/pg_variables--1.2.sql` |
| `licenses/LICENSE` | `LICENSE`（ZIP のみ） |
| 上流 `README.md` | `UPSTREAM-README.md`（ZIP のみ） |
| 本ファイル | `PGEXTWIN-README.md`（ZIP のみ） |

## インストール

1. ご利用の PostgreSQL メジャーバージョンに対応する ZIP（`pg_variables-v1.2.1-pg{15,16,17,18}-windows-x64.zip`）をリリース `pg_variables/v1.2.1-windows.1` からダウンロードします。
2. `pg_variables.dll` を PostgreSQL の `lib` ディレクトリにコピーします。
3. `pg_variables.control` と `pg_variables--1.2.sql` を PostgreSQL の `share/extension` ディレクトリにコピーします。
4. PostgreSQL が稼働中の場合は再起動し、拡張機能を作成します。

```sql
CREATE EXTENSION pg_variables;
SELECT extversion FROM pg_extension WHERE extname = 'pg_variables';
-- 1.2
```

## 使用方法

```sql
-- Set and get a non-transactional session variable.
SELECT pgv_set('my_package', 'value', 101);
SELECT pgv_get('my_package', 'value', 0);  -- 101

-- Non-transactional values survive ROLLBACK.
BEGIN;
SELECT pgv_set('my_package', 'value', 202);
ROLLBACK;
SELECT pgv_get('my_package', 'value', 0);  -- 202

-- Transactional variables follow savepoint rollback.
SELECT pgv_set('my_package', 'tx_value', 101, true);
BEGIN;
SAVEPOINT sp;
SELECT pgv_set('my_package', 'tx_value', 102, true);
ROLLBACK TO SAVEPOINT sp;
COMMIT;
SELECT pgv_get('my_package', 'tx_value', 0);  -- 101

-- List variables and packages.
SELECT * FROM pgv_list();
SELECT * FROM pgv_list() WHERE package = 'my_package';

-- Remove a variable or a whole package.
SELECT pgv_remove('my_package', 'value');
SELECT pgv_remove('my_package');
```

変数は設定したバックエンドセッション内でのみ有効で、他のセッションからは見えません。

## ビルド（中央）

中央ビルドは本ディレクトリの `adapter.ps1` を使用します。固定した上流ソースを MSVC x64 の `cl.exe` / `link.exe` で直接ビルドし、PostgreSQL 14–18 向けに 3 か所のソース適応（5 引数の `MemoryContextMethods::stats` 呼び出し、`AssertArg` から `Assert` へ、`access/tuptoaster.h` から `access/heaptoast.h` へ）を適用します。インストールスクリプト `pg_variables--1.2.sql` は上流の `pg_variables--1.0.sql`、`pg_variables--1.0--1.1.sql`、`pg_variables--1.1--1.2.sql` を連結して生成し、65 個の DLL エクスポートを `dumpbin /exports` で検証します。

## 検証

`tests/smoke-test.ps1` は一時的な PostgreSQL インスタンスを起動し、拡張機能の作成（`extversion = '1.2'` を確認）、上記の set/get・トランザクションロールバック・セーブポイントの検証、別バックエンドによるセッション分離の検証を行います。テスト契約は `tests/test-contract.json` に記述されています。

## 更新監視

上流リリースの監視は `github-releases` 戦略で行います（`extension.json` 参照）。上流は `v1.2.1` 以降 GitHub Release を出していないため、タグのみのリリースは自動検知されません。`be3465c9`（PR #60）を含む正式 Release／タグの公開を手動で追跡し、`v1.2.1` から更新する際に `metadata/automation-fleet.json` と合わせて監視戦略を `github-tags` へ切り替えます。

## ライセンス

PostgreSQL License です。詳細は `licenses/LICENSE`（上流 `LICENSE` の逐語コピー）を参照してください。

## リンク

- 上流リポジトリ: https://github.com/postgrespro/pg_variables
- 上流 PR #60（PostgreSQL 19 対応、2026-12-04 に `be3465c9` としてマージ済み、正式 Release／タグ待ち）: https://github.com/postgrespro/pg_variables/pull/60
- 旧 Windows リポジトリ: https://github.com/pgextwin/pg_variables
