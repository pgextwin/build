# pgextwin — Windows向けPostgreSQL拡張機能

[English](README.md) | 日本語

pgextwinはPostgreSQL拡張機能の**非公式Windows x64バイナリ**を配布するコミュニティプロジェクトです。PostgreSQL、EDB、各拡張機能の開発元による公式配布ではありません。

## 拡張機能を探す・ダウンロードする

[pgextwinの拡張機能カタログ](https://pgextwin.github.io/catalog/ja/)では、プロジェクトが扱う**26種類の拡張機能**について、公開済みバージョン、対応するPostgreSQLのバージョン、ダウンロード先を確認できます。カタログに掲載されている拡張機能でも、上流の新しいバージョンがpgextwinから配布済みとは限りません。

pgextwin独自ビルドの最新パッケージとリリースノートは、拡張機能名付きタグで[中央buildリポジトリのReleases](https://github.com/pgextwin/build/releases)に公開されます。アーカイブ済みの個別リポジトリには過去のReleaseが残っています。対象バージョンとPostgreSQLメジャーに合うパッケージはカタログから確認してください。

## 収録されている拡張機能

| 拡張機能 | README | 概要 |
| --- | --- | --- |
| `hypopg` | [English](extensions/hypopg/README.md) · [日本語](extensions/hypopg/README_ja.md) | 仮想インデックス（仮説インデックス）を提供する拡張機能（`HypoPG/hypopg`）。 |
| `odbc_fdw` | [English](extensions/odbc_fdw/README.md) · [日本語](extensions/odbc_fdw/README_ja.md) | ODBC 経由で外部データソースへアクセスする外部データラッパー（`CartoDB/odbc_fdw`）。 |
| `orafce` | [English](extensions/orafce/README.md) · [日本語](extensions/orafce/README_ja.md) | Oracle 互換関数・パッケージ群を提供する拡張機能（`orafce/orafce`）。 |
| `pg_bigm` | [English](extensions/pg_bigm/README.md) · [日本語](extensions/pg_bigm/README_ja.md) | 2-gram（バイグラム）方式の全文検索機能を提供する拡張機能（`pgbigm/pg_bigm`）。 |
| `pg_cron` | [English](extensions/pg_cron/README.md) · [日本語](extensions/pg_cron/README_ja.md) | データベース内で SQL コマンドを定期実行する cron ベースのジョブスケジューラー（`citusdata/pg_cron`）。 |
| `pg_failover_slots` | [English](extensions/pg_failover_slots/README.md) · [日本語](extensions/pg_failover_slots/README_ja.md) | プライマリとスタンバイ間で論理レプリケーションスロットを同期する事前ロード共有ライブラリ（`EnterpriseDB/pg_failover_slots`、DLL のみ）。 |
| `pg_hint_plan` | [English](extensions/pg_hint_plan/README.md) · [日本語](extensions/pg_hint_plan/README_ja.md) | SQL ヒント句によってクエリ実行計画を制御する拡張機能（`ossc-db/pg_hint_plan`）。 |
| `pg_ivm` | [English](extensions/pg_ivm/README.md) · [日本語](extensions/pg_ivm/README_ja.md) | 増分マテリアライズドビュー（IMMV）を提供する拡張機能（`sraoss/pg_ivm`）。 |
| `pg_partman` | [English](extensions/pg_partman/README.md) · [日本語](extensions/pg_partman/README_ja.md) | テーブルパーティショニングを管理する拡張機能（任意のネイティブバックグラウンドワーカー同梱、`pgpartman/pg_partman`）。 |
| `pg_permissions` | [English](extensions/pg_permissions/README.md) · [日本語](extensions/pg_permissions/README_ja.md) | データベース内のオブジェクト権限を一覧・検証する SQL 専用拡張機能（`cybertec-postgresql/pg_permissions`）。 |
| `pg_profile` | [English](extensions/pg_profile/README.md) · [日本語](extensions/pg_profile/README_ja.md) | PostgreSQL の統計情報から負荷・性能プロファイルレポートを生成する SQL 専用拡張機能（`zubkov-andrei/pg_profile`）。 |
| `pg_qualstats` | [English](extensions/pg_qualstats/README.md) · [日本語](extensions/pg_qualstats/README_ja.md) | クエリの述語（`WHERE`・`JOIN` 条件）の統計を収集する拡張機能（`powa-team/pg_qualstats`）。 |
| `pg_repack` | [English](extensions/pg_repack/README.md) · [日本語](extensions/pg_repack/README_ja.md) | 最小ロックでテーブル・インデックスを再編成する拡張機能およびクライアント実行ファイル（`reorg/pg_repack`）。 |
| `pg_show_plans` | [English](extensions/pg_show_plans/README.md) · [日本語](extensions/pg_show_plans/README_ja.md) | 実行中クエリの実行計画を表示する拡張機能（`cybertec-postgresql/pg_show_plans`）。 |
| `pg_squeeze` | [English](extensions/pg_squeeze/README.md) · [日本語](extensions/pg_squeeze/README_ja.md) | 論理デコーディングとバックグラウンドワーカーでテーブルの肥大化をオンライン解消する拡張機能（`cybertec-postgresql/pg_squeeze`）。 |
| `pg_stat_monitor` | [English](extensions/pg_stat_monitor/README.md) · [日本語](extensions/pg_stat_monitor/README_ja.md) | バケット単位のクエリ統計・ヒストグラム監視機能を提供する拡張機能（`percona/pg_stat_monitor`）。 |
| `pg_store_plans` | [English](extensions/pg_store_plans/README.md) · [日本語](extensions/pg_store_plans/README_ja.md) | 実行されたクエリの実行計画を収集・記録する拡張機能（`ossc-db/pg_store_plans`）。 |
| `pg_track_settings` | [English](extensions/pg_track_settings/README.md) · [日本語](extensions/pg_track_settings/README_ja.md) | PostgreSQL の設定パラメーターの変更履歴を追跡する SQL 専用拡張機能（`rjuju/pg_track_settings`）。 |
| `pg_variables` | [English](extensions/pg_variables/README.md) · [日本語](extensions/pg_variables/README_ja.md) | セッション変数とパッケージ変数（トランザクション対応可）を提供する拡張機能（`postgrespro/pg_variables`）。 |
| `pg_wait_sampling` | [English](extensions/pg_wait_sampling/README.md) · [日本語](extensions/pg_wait_sampling/README_ja.md) | PostgreSQL の待機イベントをサンプリング収集する拡張機能（`postgrespro/pg_wait_sampling`）。 |
| `pgaudit` | [English](extensions/pgaudit/README.md) · [日本語](extensions/pgaudit/README_ja.md) | 詳細なセッションおよびオブジェクト監査ログを提供する拡張機能（`pgaudit/pgaudit`）。 |
| `pgtap` | [English](extensions/pgtap/README.md) · [日本語](extensions/pgtap/README_ja.md) | TAP 形式で出力する PostgreSQL 向けユニットテストフレームワーク（`theory/pgtap`、SQL 専用）。 |
| `pldebugger` | [English](extensions/pldebugger/README.md) · [日本語](extensions/pldebugger/README_ja.md) | PL/pgSQL 関数向けのサーバーサイドデバッガー（`plugin_debugger` / `pldbgapi`、`EnterpriseDB/pldebugger`）。 |
| `plpgsql_check` | [English](extensions/plpgsql_check/README.md) · [日本語](extensions/plpgsql_check/README_ja.md) | PL/pgSQL 関数の静的解析・プロファイラー・トレーサーを提供する拡張機能（`okbob/plpgsql_check`）。 |
| `set_user` | [English](extensions/set_user/README.md) · [日本語](extensions/set_user/README_ja.md) | ログ記録と制限を備えた安全なロール切り替え機能を提供する拡張機能（`pgaudit/set_user`）。 |
| `wal2json` | [English](extensions/wal2json/README.md) · [日本語](extensions/wal2json/README_ja.md) | WAL から JSON 形式で変更を出力する論理デコーディング出力プラグイン（`eulerto/wal2json`、DLL のみ）。 |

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

[English catalog](https://pgextwin.github.io/catalog/en/) · [問題を報告する](https://github.com/pgextwin/build/issues)
