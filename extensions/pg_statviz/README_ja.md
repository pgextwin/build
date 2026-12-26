# pg_statviz

[English](README.md)

[pg_statviz](https://github.com/vyruss/pg_statviz) は、PostgreSQL の統計情報をスナップショットとして記録し、時系列で分析する純 SQL/PL/pgSQL 拡張です。このディレクトリでは非公式の Windows x64 パッケージを定義します。上流リリース、ソースコミット、想定する SQL 拡張バージョンは[パッケージ定義](extension.json)で確認できます。

- 対応する PostgreSQL のメジャーバージョンはパッケージ定義に記載しています。ネイティブ DLL や事前ロードは不要です。
- ZIP には、固定した上流ソースの control ファイル、インストール SQL、アップグレードスクリプトを同梱します。別配布の Python 可視化ツールは同梱しません。
- `share/extension/` の中身を PostgreSQL の `share/extension/` に置き、`CREATE EXTENSION pg_statviz;` を実行します。スナップショットを取るには `SELECT pgstatviz.snapshot();` を実行します。
