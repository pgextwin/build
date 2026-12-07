# pg_store_plans (Windows x64)

[English](README.md) | 日本語

pgextwin/build（`extensions/pg_store_plans/`）に中央収容された pg_store_plans 1.10 非公式 Windows x64 パッケージです。

- 上流: [ossc-db/pg_store_plans](https://github.com/ossc-db/pg_store_plans)、ref `1.10`、コミット `e802804d4d2763ad3b32fc8fcf9f218c61cc475f`
- PostgreSQL: 15、16、17、18（x64）。PostgreSQL 14 はここではサポート終了しています。
- PostgreSQL 19 には**対応していません**。上流 PR #58（PostgreSQL 19 対応）は未マージのため、下流で PG19 対応パッチは当てていません（2026-12-03 のオーナー決定）。
- 配布形態: `dll-sql` — `pg_store_plans.dll` および上流のビルド済み `pg_store_plans--1.10.sql` と `pg_store_plans.control`。
- ライセンス: BSD-3-Clause。詳細は `LICENSE`（上流 `LICENSE` の逐語コピー）を参照してください。

## pg_store_plans の概要

pg_store_plans は、データベースで実行されたクエリの実行計画を収集する PostgreSQL 拡張機能です。pg_stat_statements に似ていますが、実行統計ではなくクエリ実行計画そのものを保存するため、実際にどの計画が選択されたか、各計画が何回使用されたか、時間の経過とともに計画が変化したかどうかを確認できます。性能分析、リグレッション検出、および計画の安定性チェックに役立ちます。

## 要件

`pg_store_plans` は `shared_preload_libraries` を通じて読み込む必要があります — `CREATE EXTENSION` だけでは不十分です。同一クエリを同じクエリとして認識できるよう、`compute_query_id` も `on` にする必要があります。

以下を `postgresql.conf`（または `ALTER SYSTEM`）に追加し、サーバーを再起動してください。

```ini
shared_preload_libraries = 'pg_store_plans'
compute_query_id = 'on'
```

## インストール手順

1. `pg_store_plans.dll` を PostgreSQL の `lib` ディレクトリに、`pg_store_plans.control` / `pg_store_plans--1.10.sql` を `share/extension` ディレクトリにコピーします。
2. `shared_preload_libraries = 'pg_store_plans'` および `compute_query_id = 'on'` を設定し、PostgreSQL を再起動します。
3. 実行計画を記録したい各データベースで以下を実行します。

```sql
CREATE EXTENSION pg_store_plans;
```

設定を確認します。

```sql
SHOW shared_preload_libraries;  -- must contain pg_store_plans
SELECT extversion FROM pg_extension WHERE extname = 'pg_store_plans';  -- 1.10
```

## 使用方法

いくつかクエリを実行した後、記録された計画を確認します。

```sql
SELECT query, calls, plan FROM pg_store_plans ORDER BY calls DESC LIMIT 10;
```

便利な関数:

- `pg_store_plans_reset()` — 記録されたすべての計画を破棄します。
- `pg_store_plans()` — 統計付きの記録済み計画（`pg_store_plans` ビュー）。
- `pg_store_plans_hash_query(text)` — クエリ文字列のハッシュ。
- `pg_store_plans_normalize(text)` — クエリの正規化形式。
- `pg_store_plans_info()` — 拡張機能の情報。
- `pg_store_plans_jsonplan(text)`、`pg_store_plans_yamlplan(text)`、`pg_store_plans_xmlplan(text)`、`pg_store_plans_textplan(text)` — 計画をそれぞれの形式で描画します。
- `pg_store_plans_shorten(text)` — 計画表現を短縮します。

例 — 実際の文に対する計画を記録する:

```sql
SELECT pg_store_plans_reset();
SELECT count(*) FROM pg_store_plans WHERE calls > 0 AND plan IS NOT NULL;
```

## 補足事項

- 上流 PR #61（PostgreSQL 18 用のキーワードトークン番号）は未マージです。本収容は以前に公開されていた旧挙動をそのまま引き継いでおり、下流でのトークン番号パッチは適用していません。
- PostgreSQL 15 では Windows 向け開発ヘッダーに生成済み `parser/gram.h` が含まれないため、ビルドでは同梱の PG14–15 トークン互換ヘッダー（`packaging/pg14-15-token-compat.h`）を使用します。PostgreSQL 16–18 では上流のトークン定義を直接使用します。
- 完全な上流ドキュメントは上流リポジトリ（`docs/index.html`）にあります。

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
