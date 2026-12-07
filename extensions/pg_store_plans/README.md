# pg_store_plans (Windows x64)

[日本語](README_ja.md) | English

pg_store_plans 1.10 unofficial Windows x64 package, housed centrally in
pgextwin/build (`extensions/pg_store_plans/`).

- Upstream: [ossc-db/pg_store_plans](https://github.com/ossc-db/pg_store_plans), ref `1.10`, commit `e802804d4d2763ad3b32fc8fcf9f218c61cc475f`
- PostgreSQL: 15, 16, 17, 18 (x64). PostgreSQL 14 is no longer supported here.
- PostgreSQL 19 is **not** supported: upstream PR #58 (PostgreSQL 19 support) is
  unmerged, and no downstream PG19 patch is applied (owner decision 2026-12-03).
- Distribution: `dll-sql` — `pg_store_plans.dll` plus the prebuilt upstream
  `pg_store_plans--1.10.sql` and `pg_store_plans.control`.
- License: BSD-3-Clause, see `LICENSE` (upstream `LICENSE` verbatim).

## About pg_store_plans

pg_store_plans is a PostgreSQL extension that collects execution plans of
queries run in a database. It is similar to pg_stat_statements, but instead
of execution statistics it stores the query plans themselves, so you can
inspect which plans were actually chosen, how often each plan was used, and
whether a plan changed over time. It is useful for performance analysis,
regression detection and plan-stability checks.

## Requirements

`pg_store_plans` must be loaded through `shared_preload_libraries` —
`CREATE EXTENSION` alone is not enough. `compute_query_id` must also be `on`,
so that identical queries are recognised as the same query.

Add the following to `postgresql.conf` (or `ALTER SYSTEM`) and restart the server:

```ini
shared_preload_libraries = 'pg_store_plans'
compute_query_id = 'on'
```

## Installation

1. Copy `pg_store_plans.dll` to the PostgreSQL `lib` directory, and
   `pg_store_plans.control` / `pg_store_plans--1.10.sql` to the
   `share/extension` directory.
2. Set `shared_preload_libraries = 'pg_store_plans'` and
   `compute_query_id = 'on'`, then restart PostgreSQL.
3. In each database where you want plans recorded, run:

```sql
CREATE EXTENSION pg_store_plans;
```

Verify the setup:

```sql
SHOW shared_preload_libraries;  -- must contain pg_store_plans
SELECT extversion FROM pg_extension WHERE extname = 'pg_store_plans';  -- 1.10
```

## Usage

Run some queries, then inspect the recorded plans:

```sql
SELECT query, calls, plan FROM pg_store_plans ORDER BY calls DESC LIMIT 10;
```

Useful functions:

- `pg_store_plans_reset()` — discard all recorded plans.
- `pg_store_plans()` — recorded plans with statistics (the `pg_store_plans` view).
- `pg_store_plans_hash_query(text)` — hash of a query string.
- `pg_store_plans_normalize(text)` — normalised form of a query.
- `pg_store_plans_info()` — extension information.
- `pg_store_plans_jsonplan(text)`, `pg_store_plans_yamlplan(text)`,
  `pg_store_plans_xmlplan(text)`, `pg_store_plans_textplan(text)` —
  render a plan in the respective format.
- `pg_store_plans_shorten(text)` — shorten a plan representation.

Example — record a plan for a real statement:

```sql
SELECT pg_store_plans_reset();
SELECT count(*) FROM pg_store_plans WHERE calls > 0 AND plan IS NOT NULL;
```

## Notes

- Upstream PR #61 (keyword token numbers for PostgreSQL 18) is unmerged;
  this housing carries over the previously published legacy behaviour
  as-is and does not patch token numbers downstream.
- On PostgreSQL 15 the Windows developer headers omit the generated
  `parser/gram.h`; the build uses the bundled PG14–15 token compatibility
  header (`packaging/pg14-15-token-compat.h`). PostgreSQL 16–18 use the
  upstream token definitions directly.
- The full upstream documentation lives in the upstream repository
  (`docs/index.html`).

---

## pg_store_plans について

pg_store_plans は、データベースで実行されたクエリの実行計画を収集する
PostgreSQL 拡張です。pg_stat_statements が実行統計を集めるのに対し、
こちらは実行計画そのものを記録するため、実際に選択された計画やその
利用回数、計画の変化を確認できます。性能分析、性能劣化の検出、計画の
安定性確認に役立ちます。

## 必須設定

`pg_store_plans` は `shared_preload_libraries` 経由で読み込む必要があります
（`CREATE EXTENSION` だけでは不十分です）。同一クエリを同一と認識するため
`compute_query_id` も `on` にしてください。

`postgresql.conf`（または `ALTER SYSTEM`）に以下を設定し、サーバを再起動します。

```ini
shared_preload_libraries = 'pg_store_plans'
compute_query_id = 'on'
```

## インストール

1. `pg_store_plans.dll` を PostgreSQL の `lib` ディレクトリへ、
   `pg_store_plans.control` と `pg_store_plans--1.10.sql` を
   `share/extension` ディレクトリへ配置します。
2. `shared_preload_libraries = 'pg_store_plans'` と
   `compute_query_id = 'on'` を設定し、PostgreSQL を再起動します。
3. 計画を記録したい各データベースで以下を実行します。

```sql
CREATE EXTENSION pg_store_plans;
```

確認方法:

```sql
SHOW shared_preload_libraries;  -- pg_store_plans を含むこと
SELECT extversion FROM pg_extension WHERE extname = 'pg_store_plans';  -- 1.10
```

## 使い方

クエリを実行した後、記録された計画を確認します。

```sql
SELECT query, calls, plan FROM pg_store_plans ORDER BY calls DESC LIMIT 10;
```

主な関数:

- `pg_store_plans_reset()` — 記録した計画をすべて破棄します。
- `pg_store_plans()` — 統計付きの記録済み計画（`pg_store_plans` ビュー）。
- `pg_store_plans_hash_query(text)` — クエリ文字列のハッシュ。
- `pg_store_plans_normalize(text)` — クエリの正規化形。
- `pg_store_plans_info()` — 拡張の情報。
- `pg_store_plans_jsonplan(text)`、`pg_store_plans_yamlplan(text)`、
  `pg_store_plans_xmlplan(text)`、`pg_store_plans_textplan(text)` —
  計画を各形式で表示します。
- `pg_store_plans_shorten(text)` — 計画表現を短縮します。

## 注意事項

- PostgreSQL 19 には対応していません。上流 PR #58 は未マージのため、
  下流で PG19 対応パッチは当てていません（2026-12-03 のオーナー決定）。
- 上流 PR #61（PostgreSQL 18 のキーワードトークン番号）も未マージのため、
  下流でパッチせず、旧ルートで公開済みの挙動のまま収容しています。
- PostgreSQL 15 では Windows 用開発ヘッダに生成済み `parser/gram.h` が
  含まれないため、同梱の PG14–15 トークン互換ヘッダ
  （`packaging/pg14-15-token-compat.h`）を使います。
  PostgreSQL 16–18 は上流のトークン定義を直接使います。
- 上流の詳細なドキュメントは上流リポジトリ（`docs/index.html`）を参照してください。
