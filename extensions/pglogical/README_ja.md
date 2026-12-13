# pglogical Windows 版

[2ndQuadrant/pglogical](https://github.com/2ndQuadrant/pglogical) の PostgreSQL 15–19 向け非公式 Windows x64 バイナリパッケージ（`pgextwin/build` 自前ビルド）です。

## 事前設定

`CREATE EXTENSION pglogical;` を実行する前に、`postgresql.conf` へ以下を追加して PostgreSQL を再起動してください。

```conf
shared_preload_libraries = 'pglogical'
wal_level = logical
```

`output_plugin_libraries` を持つ PostgreSQL マイナー（15.19+、16.15+、17.11+、18.6+、19+）では、`output_plugin_libraries` に `pglogical_output` を追加してください。

## ライセンス

`pglogical` は PostgreSQL License（`COPYRIGHT`）の下で配布されています。Windows 互換パッチおよびフロントエンドシムも PostgreSQL License です。
