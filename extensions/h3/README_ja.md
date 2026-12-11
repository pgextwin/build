# h3

[English](README.md) | 日本語

[zachasme/h3-pg](https://github.com/zachasme/h3-pg)（コミット `04227cb62a7338eb2a655fff875b125de2f043f4`、CMake プロジェクトバージョン `4.2.3`、SQL `default_version` `unreleased`、CMake/MSVC アダプターでビルドする Uber H3 六角形階層空間インデックス DLL + SQL 拡張機能。`h3_postgis` は PostGIS 依存のため対象外）の pgextwin 中央 Windows x64 定義です。

- 対象 PostgreSQL メジャーバージョン: `15`、`16`、`17`、`18`、`19`
- 導入手順: `lib/h3.dll` と `share/extension/*` を PostgreSQL の各ディレクトリに配置し、`CREATE EXTENSION h3;` を実行してください（`shared_preload_libraries` は不要です）
- ライセンス: Apache-2.0。詳細は [licenses/LICENSE](licenses/LICENSE)（`h3-pg`）を参照してください。Uber H3 core `v4.2.0` の NOTICE は [licenses/NOTICE-h3-core](licenses/NOTICE-h3-core) として同梱しています。
