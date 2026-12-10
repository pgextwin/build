# pg_dbms_metadata

[English](README.md) | 日本語

[HexaCluster/pg_dbms_metadata](https://github.com/HexaCluster/pg_dbms_metadata)（`v1.1.0`、バージョン `1.1.0`、Oracle の `DBMS_METADATA` 互換の DDL 抽出機能を提供する純 SQL/PLpgSQL 拡張機能）の pgextwin 中央 Windows x64 定義です。

- 対象 PostgreSQL メジャーバージョン: `15`、`16`、`17`、`18`、`19`（上流 CI は PostgreSQL 12〜19 をテスト）
- 拡張機能メタデータ: `schema = 'dbms_metadata'`、`relocatable = false`、`default_version = '1.1.0'`、純 SQL/PLpgSQL（ネイティブ DLL や `shared_preload_libraries` は不要。上流 `.control` ファイルの `module_pathname` は残置であり実体 DLL はありません）
- 同梱範囲: `pg_dbms_metadata.control`、`pg_dbms_metadata--1.1.0.sql`、およびアップグレードスクリプト `pg_dbms_metadata--1.0.0--1.1.0.sql` を同梱します
- 導入手順: `share/extension/*` を PostgreSQL の `share/extension` ディレクトリに配置し、`CREATE EXTENSION pg_dbms_metadata;` を実行した後、`SELECT dbms_metadata.get_ddl('TABLE', '<table_name>', '<schema_name>');` で DDL を抽出します
- ライセンス: PostgreSQL License（[licenses/LICENSE](licenses/LICENSE)）。
