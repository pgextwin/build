# odbc_fdw

[English](README.md) | 日本語

[CartoDB/odbc_fdw](https://github.com/CartoDB/odbc_fdw)（バージョン `0.5.2.3`、未マージの上流 PR #143 からのピン留めコミット `dfb157dbf75c41381687608caf8fd35e2f973493`、SQL `default_version` `0.5.2`、`odbc32.lib` を用いた直接 MSVC `cl`/`link` アダプターでビルドする DLL + SQL 拡張機能）の pgextwin 中央 Windows x64 定義です。

- 対象 PostgreSQL メジャーバージョン: `15`、`16`、`17`、`18`、`19`
- 互換性パッチ: [patches/pg18-compat.patch](patches/pg18-compat.patch)（PostgreSQL 18 以降の explain ヘッダー、`TupleDescAttr` ガード、および `create_foreignscan_path()` の disabled-nodes 引数対応）
- 実行時要件: PostgreSQL ホスト上に対象データベース用の 64 ビット ODBC ドライバーがインストールされていること（`shared_preload_libraries` は不要）
- ライセンス: PostgreSQL License。詳細は [licenses/LICENSE](licenses/LICENSE) を参照してください。
