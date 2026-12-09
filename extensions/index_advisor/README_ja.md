# index_advisor

[English](README.md) | 日本語

[supabase/index_advisor](https://github.com/supabase/index_advisor)（`v0.2.1`、バージョン `0.2.1`、SQL `default_version` `0.2.1`、純 SQL/PLpgSQL のクエリインデックス推奨拡張機能）の pgextwin 中央 Windows x64 定義です。

- 対象 PostgreSQL メジャーバージョン: `15`、`16`、`17`、`18`、`19`
- 依存 PostgreSQL 拡張機能: `hypopg`（pgextwin で別途配布済み。`index_advisor` を有効化する前に対応する `hypopg` Windows パッケージを導入してください）
- SQL インストール連鎖: `0.1.0` → `0.1.1` → `0.1.2` → `0.2.0` → `0.2.1`（バージョン未指定の `CREATE EXTENSION index_advisor CASCADE;` は、ベーススクリプト `index_advisor--0.1.0.sql` と各アップグレードスクリプトの連鎖で解決されます）
- 導入手順: 先に `hypopg` を導入し、`share/extension/*` を PostgreSQL の `share/extension` ディレクトリに配置したうえで、`CREATE EXTENSION index_advisor CASCADE;` を実行してください
- ライセンス: PostgreSQL License（[licenses/LICENSE](licenses/LICENSE)）。
