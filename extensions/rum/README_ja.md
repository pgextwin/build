# rum

[English](README.md) | 日本語

[postgrespro/rum](https://github.com/postgrespro/rum)（`1.3.15`、バージョン `1.3.15`、SQL `default_version` `1.3`、直接 MSVC `cl`/`link` アダプターでビルドする RUM インデックスアクセスメソッド DLL + SQL 拡張機能）の pgextwin 中央 Windows x64 定義です。

- 対象 PostgreSQL メジャーバージョン: `15`、`16`、`17`、`18`、`19`
- 導入手順: `lib/rum.dll` と `share/extension/*` を PostgreSQL の各ディレクトリに配置し、`CREATE EXTENSION rum;` を実行してください（`shared_preload_libraries` は不要です）
- ライセンス: PostgreSQL License。詳細は [licenses/LICENSE](licenses/LICENSE) を参照してください。
