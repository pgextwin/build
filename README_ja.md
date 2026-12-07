# pgextwin — Windows向けPostgreSQL拡張機能

[English](README.md) | 日本語

pgextwinはPostgreSQL拡張機能の**非公式Windows x64バイナリ**を配布するコミュニティプロジェクトです。PostgreSQL、EDB、各拡張機能の開発元による公式配布ではありません。

## 拡張機能を探す・ダウンロードする

[pgextwinの拡張機能カタログ](https://pgextwin.github.io/catalog/ja/)では、プロジェクトが扱う**26種類の拡張機能**について、公開済みバージョン、対応するPostgreSQLのバージョン、ダウンロード先を確認できます。カタログに掲載されている拡張機能でも、上流の新しいバージョンがpgextwinから配布済みとは限りません。

pgextwin独自ビルドの最新パッケージとリリースノートは、拡張機能名付きタグで[中央buildリポジトリのReleases](https://github.com/pgextwin/build/releases)に公開されます。アーカイブ済みの個別リポジトリには過去のReleaseが残っています。対象バージョンとPostgreSQLメジャーに合うパッケージはカタログから確認してください。

## 収録されている拡張機能

| 拡張機能 | README | 最新リリース | 概要 |
| --- | --- | --- | --- |
| `hypopg` | [README](extensions/hypopg/README_ja.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=hypopg/*)](https://github.com/pgextwin/build/releases?q=hypopg) | 仮想インデックス（仮説インデックス）を提供する拡張機能（`HypoPG/hypopg`）。 |
| `odbc_fdw` | [README](extensions/odbc_fdw/README_ja.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=odbc_fdw/*)](https://github.com/pgextwin/build/releases?q=odbc_fdw) | ODBC 経由で外部データソースへアクセスする外部データラッパー（`CartoDB/odbc_fdw`）。 |
| `orafce` | [README](extensions/orafce/README_ja.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=orafce/*)](https://github.com/pgextwin/build/releases?q=orafce) | Oracle 互換関数・パッケージ群を提供する拡張機能（`orafce/orafce`）。 |
| `pg_bigm` | [README](extensions/pg_bigm/README_ja.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=pg_bigm/*)](https://github.com/pgextwin/build/releases?q=pg_bigm) | 2-gram（バイグラム）方式の全文検索機能を提供する拡張機能（`pgbigm/pg_bigm`）。 |
| `pg_cron` | [README](extensions/pg_cron/README_ja.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=pg_cron/*)](https://github.com/pgextwin/build/releases?q=pg_cron) | データベース内で SQL コマンドを定期実行する cron ベースのジョブスケジューラー（`citusdata/pg_cron`）。 |
| `pg_failover_slots` | [README](extensions/pg_failover_slots/README_ja.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=pg_failover_slots/*)](https://github.com/pgextwin/build/releases?q=pg_failover_slots) | プライマリとスタンバイ間で論理レプリケーションスロットを同期する事前ロード共有ライブラリ（`EnterpriseDB/pg_failover_slots`、DLL のみ）。 |
| `pg_hint_plan` | [README](extensions/pg_hint_plan/README_ja.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=pg_hint_plan/*)](https://github.com/pgextwin/build/releases?q=pg_hint_plan) | SQL ヒント句によってクエリ実行計画を制御する拡張機能（`ossc-db/pg_hint_plan`）。 |
| `pg_ivm` | [README](extensions/pg_ivm/README_ja.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=pg_ivm/*)](https://github.com/pgextwin/build/releases?q=pg_ivm) | 増分マテリアライズドビュー（IMMV）を提供する拡張機能（`sraoss/pg_ivm`）。 |
| `pg_partman` | [README](extensions/pg_partman/README_ja.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=pg_partman/*)](https://github.com/pgextwin/build/releases?q=pg_partman) | テーブルパーティショニングを管理する拡張機能（任意のネイティブバックグラウンドワーカー同梱、`pgpartman/pg_partman`）。 |
| `pg_permissions` | [README](extensions/pg_permissions/README_ja.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=pg_permissions/*)](https://github.com/pgextwin/build/releases?q=pg_permissions) | データベース内のオブジェクト権限を一覧・検証する SQL 専用拡張機能（`cybertec-postgresql/pg_permissions`）。 |
| `pg_profile` | [README](extensions/pg_profile/README_ja.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=pg_profile/*)](https://github.com/pgextwin/build/releases?q=pg_profile) | PostgreSQL の統計情報から負荷・性能プロファイルレポートを生成する SQL 専用拡張機能（`zubkov-andrei/pg_profile`）。 |
| `pg_qualstats` | [README](extensions/pg_qualstats/README_ja.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=pg_qualstats/*)](https://github.com/pgextwin/build/releases?q=pg_qualstats) | クエリの述語（`WHERE`・`JOIN` 条件）の統計を収集する拡張機能（`powa-team/pg_qualstats`）。 |
| `pg_repack` | [README](extensions/pg_repack/README_ja.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=pg_repack/*)](https://github.com/pgextwin/build/releases?q=pg_repack) | 最小ロックでテーブル・インデックスを再編成する拡張機能およびクライアント実行ファイル（`reorg/pg_repack`）。 |
| `pg_show_plans` | [README](extensions/pg_show_plans/README_ja.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=pg_show_plans/*)](https://github.com/pgextwin/build/releases?q=pg_show_plans) | 実行中クエリの実行計画を表示する拡張機能（`cybertec-postgresql/pg_show_plans`）。 |
| `pg_squeeze` | [README](extensions/pg_squeeze/README_ja.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=pg_squeeze/*)](https://github.com/pgextwin/build/releases?q=pg_squeeze) | 論理デコーディングとバックグラウンドワーカーでテーブルの肥大化をオンライン解消する拡張機能（`cybertec-postgresql/pg_squeeze`）。 |
| `pg_stat_monitor` | [README](extensions/pg_stat_monitor/README_ja.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=pg_stat_monitor/*)](https://github.com/pgextwin/build/releases?q=pg_stat_monitor) | バケット単位のクエリ統計・ヒストグラム監視機能を提供する拡張機能（`percona/pg_stat_monitor`）。 |
| `pg_store_plans` | [README](extensions/pg_store_plans/README_ja.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=pg_store_plans/*)](https://github.com/pgextwin/build/releases?q=pg_store_plans) | 実行されたクエリの実行計画を収集・記録する拡張機能（`ossc-db/pg_store_plans`）。 |
| `pg_track_settings` | [README](extensions/pg_track_settings/README_ja.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=pg_track_settings/*)](https://github.com/pgextwin/build/releases?q=pg_track_settings) | PostgreSQL の設定パラメーターの変更履歴を追跡する SQL 専用拡張機能（`rjuju/pg_track_settings`）。 |
| `pg_variables` | [README](extensions/pg_variables/README_ja.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=pg_variables/*)](https://github.com/pgextwin/build/releases?q=pg_variables) | セッション変数とパッケージ変数（トランザクション対応可）を提供する拡張機能（`postgrespro/pg_variables`）。 |
| `pg_wait_sampling` | [README](extensions/pg_wait_sampling/README_ja.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=pg_wait_sampling/*)](https://github.com/pgextwin/build/releases?q=pg_wait_sampling) | PostgreSQL の待機イベントをサンプリング収集する拡張機能（`postgrespro/pg_wait_sampling`）。 |
| `pgaudit` | [README](extensions/pgaudit/README_ja.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=pgaudit/*)](https://github.com/pgextwin/build/releases?q=pgaudit) | 詳細なセッションおよびオブジェクト監査ログを提供する拡張機能（`pgaudit/pgaudit`）。 |
| `pgtap` | [README](extensions/pgtap/README_ja.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=pgtap/*)](https://github.com/pgextwin/build/releases?q=pgtap) | TAP 形式で出力する PostgreSQL 向けユニットテストフレームワーク（`theory/pgtap`、SQL 専用）。 |
| `pldebugger` | [README](extensions/pldebugger/README_ja.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=pldebugger/*)](https://github.com/pgextwin/build/releases?q=pldebugger) | PL/pgSQL 関数向けのサーバーサイドデバッガー（`plugin_debugger` / `pldbgapi`、`EnterpriseDB/pldebugger`）。 |
| `plpgsql_check` | [README](extensions/plpgsql_check/README_ja.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=plpgsql_check/*)](https://github.com/pgextwin/build/releases?q=plpgsql_check) | PL/pgSQL 関数の静的解析・プロファイラー・トレーサーを提供する拡張機能（`okbob/plpgsql_check`）。 |
| `set_user` | [README](extensions/set_user/README_ja.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=set_user/*)](https://github.com/pgextwin/build/releases?q=set_user) | ログ記録と制限を備えた安全なロール切り替え機能を提供する拡張機能（`pgaudit/set_user`）。 |
| `wal2json` | [README](extensions/wal2json/README_ja.md) | [![Latest release](https://img.shields.io/github/v/release/pgextwin/build?filter=wal2json/*)](https://github.com/pgextwin/build/releases?q=wal2json) | WAL から JSON 形式で変更を出力する論理デコーディング出力プラグイン（`eulerto/wal2json`、DLL のみ）。 |

## 対応環境とインストール

- 対応環境は**Windows x64**です。PostgreSQL **15〜19**向けのパッケージが公開されていますが、対応するバージョンは拡張機能とReleaseによって異なります。
- PostgreSQL 14のコミュニティサポートは**2026年11月12日**に終了しました。サポート終了後も過去の配布ファイルは残る場合があります。
- **利用中のPostgreSQLメジャーバージョンに一致するZIP**を選んでください。異なるメジャーバージョン向けのファイルを混在させないでください。
- ファイルの配置と設定は、各拡張機能のREADMEと上流ドキュメントに従ってください。事前ロードの設定や再起動が必要なもの、実行ファイルが付属するものなど、導入手順は拡張機能ごとに異なります。
- 本番導入前にバックアップを取り、検証環境で動作を確認してください。

## ダウンロードしたファイルを確認する

各Releaseには、ファイルの整合性を照合できる**SHA256SUMS.txt**が付属します。Releaseによっては、SPDX形式の構成部品表（SBOM）、脆弱性レポート、署名付き証明も提供しています。実際に付属するファイルはReleasesページで確認してください。これらの資料は、脆弱性が存在しないことを保証するものではありません。

## 上流プロジェクトとライセンス

拡張機能のSQL、設定方法、制限事項は各上流プロジェクトの説明を参照してください。ライセンスは各パッケージに付属するファイルで確認できます。pgextwinは上流プロジェクトからの承認・推奨を示すものではありません。

[カタログ](https://pgextwin.github.io/catalog/ja/) · [問題を報告する](https://github.com/pgextwin/build/issues)
