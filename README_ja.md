# pgextwin — Windows向けPostgreSQL拡張機能

[English](README.md) | 日本語

pgextwinはPostgreSQL拡張機能の**非公式Windows x64バイナリ**を配布するコミュニティプロジェクトです。PostgreSQL、EDB、各拡張機能の開発元による公式配布ではありません。

## 拡張機能を探す・ダウンロードする

[pgextwinの拡張機能カタログ](https://pgextwin.github.io/catalog/ja/)では、プロジェクトが扱う**27種類の拡張機能**について、公開済みバージョン、対応するPostgreSQLのバージョン、ダウンロード先を確認できます。カタログに掲載されている拡張機能でも、上流の新しいバージョンがpgextwinから配布済みとは限りません。

pgextwin独自ビルドの最新パッケージとリリースノートは、拡張機能名付きタグで[中央buildリポジトリのReleases](https://github.com/pgextwin/build/releases)に公開されます。アーカイブ済みの個別リポジトリには過去のReleaseが残っています。対象バージョンとPostgreSQLメジャーに合うパッケージはカタログから確認してください。

## 収録されている拡張機能

| 拡張機能 | README | 最新リリース | 概要 |
| --- | --- | --- | --- |
| `credcheck` | [README](extensions/credcheck/README_ja.md) | [`v6.0-windows.1`](https://github.com/pgextwin/build/releases/tag/credcheck/v6.0-windows.1) | ユーザー名・パスワードポリシー強制、パスワード再利用履歴、認証失敗追跡、任意のログイン履歴を提供する拡張機能（`HexaCluster/credcheck`、`shared_preload_libraries = 'credcheck'` が必要）。 |
| `duckdb_fdw` | [README](extensions/duckdb_fdw/README_ja.md) | [`v2.0.2-windows.1`](https://github.com/pgextwin/build/releases/tag/duckdb_fdw/v2.0.2-windows.1) | DuckDB へアクセスする PostgreSQL 外部データラッパー（`alitrack/duckdb_fdw`、ピン留めした DuckDB `v2.0.1` ランタイムを同梱）。 |
| `h3` | [README](extensions/h3/README_ja.md) | [`v4.2.3-windows.2`](https://github.com/pgextwin/build/releases/tag/h3/v4.2.3-windows.2) | Uber H3 六角形階層空間インデックスの PostgreSQL バインディング（`zachasme/h3-pg`、`h3` のみ・`h3_postgis` 対象外）。 |
| `http` | [README](extensions/http/README_ja.md) | [`v1.7.2-windows.1`](https://github.com/pgextwin/build/releases/tag/http/v1.7.2-windows.1) | SQL 内から Web ページや API へアクセスできる PostgreSQL 向け HTTP クライアント拡張機能（`pramsey/pgsql-http`、Windows Schannel TLS 対応 `libcurl` を静的リンク）。 |
| `hypopg` | [README](extensions/hypopg/README_ja.md) | [`v1.4.6-windows.1`](https://github.com/pgextwin/build/releases/tag/hypopg/v1.4.6-windows.1) | 仮想インデックス（仮説インデックス）を提供する拡張機能（`HypoPG/hypopg`）。 |
| `index_advisor` | [README](extensions/index_advisor/README_ja.md) | [`v0.2.1-windows.1`](https://github.com/pgextwin/build/releases/tag/index_advisor/v0.2.1-windows.1) | 仮想インデックスを用いてクエリ向けインデックスを推奨する拡張機能（`supabase/index_advisor`、SQL 専用、`hypopg` が必要）。 |
| `odbc_fdw` | [README](extensions/odbc_fdw/README_ja.md) | [`v0.5.2.3-windows.1`](https://github.com/pgextwin/build/releases/tag/odbc_fdw/v0.5.2.3-windows.1) | ODBC 経由で外部データソースへアクセスする外部データラッパー（`CartoDB/odbc_fdw`）。 |
| `orafce` | [README](extensions/orafce/README_ja.md) | [`v4.17.3-windows.1`](https://github.com/pgextwin/build/releases/tag/orafce/v4.17.3-windows.1) | Oracle 互換関数・パッケージ群を提供する拡張機能（`orafce/orafce`）。 |
| `pg_bigm` | [README](extensions/pg_bigm/README_ja.md) | [`v1.2-20261118-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_bigm/v1.2-20261118-windows.1) | 2-gram（バイグラム）方式の全文検索機能を提供する拡張機能（`pgbigm/pg_bigm`）。 |
| `pg_cron` | [README](extensions/pg_cron/README_ja.md) | [`v1.6.8-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_cron/v1.6.8-windows.1) | データベース内で SQL コマンドを定期実行する cron ベースのジョブスケジューラー（`citusdata/pg_cron`）。 |
| `pg_dbms_metadata` | [README](extensions/pg_dbms_metadata/README_ja.md) | [`v1.1.0-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_dbms_metadata/v1.1.0-windows.1) | Oracle の `DBMS_METADATA` 互換の DDL 抽出機能を提供する純 SQL 拡張機能（`HexaCluster/pg_dbms_metadata`）。 |
| `pg_failover_slots` | [README](extensions/pg_failover_slots/README_ja.md) | [`v1.2.1-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_failover_slots/v1.2.1-windows.1) | プライマリとスタンバイ間で論理レプリケーションスロットを同期する事前ロード共有ライブラリ（`EnterpriseDB/pg_failover_slots`、DLL のみ）。 |
| `pg_hint_plan` | [README](extensions/pg_hint_plan/README_ja.md) | [`v1.9.0-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_hint_plan/v1.9.0-windows.1) | SQL ヒント句によってクエリ実行計画を制御する拡張機能（`ossc-db/pg_hint_plan`）。 |
| `pg_incremental` | [README](extensions/pg_incremental/README_ja.md) | [`v1.6.1-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_incremental/v1.6.1-windows.1) | シーケンス・時刻範囲・ファイル一覧による増分バッチ処理パイプラインを提供する拡張機能（`CrunchyData/pg_incremental`）。 |
| `pg_ivm` | [README](extensions/pg_ivm/README_ja.md) | [`v1.17-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_ivm/v1.17-windows.1) | 増分マテリアライズドビュー（IMMV）を提供する拡張機能（`sraoss/pg_ivm`）。 |
| `pg_partman` | [README](extensions/pg_partman/README_ja.md) | [`v5.5.1-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_partman/v5.5.1-windows.1) | テーブルパーティショニングを管理する拡張機能（任意のネイティブバックグラウンドワーカー同梱、`pgpartman/pg_partman`）。 |
| `pg_permissions` | [README](extensions/pg_permissions/README_ja.md) | [`v1.6-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_permissions/v1.6-windows.1) | データベース内のオブジェクト権限を一覧・検証する SQL 専用拡張機能（`cybertec-postgresql/pg_permissions`）。 |
| `pg_profile` | [README](extensions/pg_profile/README_ja.md) | [`v4.16-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_profile/v4.16-windows.1) | PostgreSQL の統計情報から負荷・性能プロファイルレポートを生成する SQL 専用拡張機能（`zubkov-andrei/pg_profile`）。 |
| `pg_qualstats` | [README](extensions/pg_qualstats/README_ja.md) | [`v2.1.4-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_qualstats/v2.1.4-windows.1) | クエリの述語（`WHERE`・`JOIN` 条件）の統計を収集する拡張機能（`powa-team/pg_qualstats`）。 |
| `pg_repack` | [README](extensions/pg_repack/README_ja.md) | [`v1.5.3-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_repack/v1.5.3-windows.1) | 最小ロックでテーブル・インデックスを再編成する拡張機能およびクライアント実行ファイル（`reorg/pg_repack`）。 |
| `pg_show_plans` | [README](extensions/pg_show_plans/README_ja.md) | [`v2.1.8-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_show_plans/v2.1.8-windows.1) | 実行中クエリの実行計画を表示する拡張機能（`cybertec-postgresql/pg_show_plans`）。 |
| `pg_squeeze` | [README](extensions/pg_squeeze/README_ja.md) | [`v1.9.6-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_squeeze/v1.9.6-windows.1) | 論理デコーディングとバックグラウンドワーカーでテーブルの肥大化をオンライン解消する拡張機能（`cybertec-postgresql/pg_squeeze`）。 |
| `pg_stat_monitor` | [README](extensions/pg_stat_monitor/README_ja.md) | [`v2.4.1-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_stat_monitor/v2.4.1-windows.1) | バケット単位のクエリ統計・ヒストグラム監視機能を提供する拡張機能（`percona/pg_stat_monitor`）。 |
| `pg_statviz` | [README](extensions/pg_statviz/README_ja.md) | [`v1.2.1-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_statviz/v1.2.1-windows.1) | PostgreSQL 内部統計の時系列スナップショットを記録する純 SQL 拡張機能（`vyruss/pg_statviz`、Python 可視化 CLI は非同梱）。 |
| `pg_store_plans` | [README](extensions/pg_store_plans/README_ja.md) | [`v1.10-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_store_plans/v1.10-windows.1) | 実行されたクエリの実行計画を収集・記録する拡張機能（`ossc-db/pg_store_plans`）。 |
| `pg_textsearch` | [README](extensions/pg_textsearch/README_ja.md) | [`v1.6.1-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_textsearch/v1.6.1-windows.1) | BM25 全文検索インデックスを提供する拡張機能（`timescale/pg_textsearch`、PostgreSQL 17〜19 のみ対応）。 |
| `pg_tle` | [README](extensions/pg_tle/README_ja.md) | [`v1.5.3-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_tle/v1.5.3-windows.1) | PostgreSQL 向け Trusted Language Extensions フレームワーク（`aws/pg_tle`、`shared_preload_libraries = 'pg_tle'` が必要）。 |
| `pg_track_settings` | [README](extensions/pg_track_settings/README_ja.md) | [`v2.1.2-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_track_settings/v2.1.2-windows.1) | PostgreSQL の設定パラメーターの変更履歴を追跡する SQL 専用拡張機能（`rjuju/pg_track_settings`）。 |
| `pg_variables` | [README](extensions/pg_variables/README_ja.md) | [`v1.2.1-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_variables/v1.2.1-windows.1) | セッション変数とパッケージ変数（トランザクション対応可）を提供する拡張機能（`postgrespro/pg_variables`）。 |
| `pg_wait_sampling` | [README](extensions/pg_wait_sampling/README_ja.md) | [`v1.1.11-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_wait_sampling/v1.1.11-windows.1) | PostgreSQL の待機イベントをサンプリング収集する拡張機能（`postgrespro/pg_wait_sampling`）。 |
| `pgaudit` | [README](extensions/pgaudit/README_ja.md) | [`v19.0-windows.1`](https://github.com/pgextwin/build/releases/tag/pgaudit/v19.0-windows.1) | 詳細なセッションおよびオブジェクト監査ログを提供する拡張機能（`pgaudit/pgaudit`）。 |
| `pgfr_analyze` | [README](extensions/pgfr_analyze/README_ja.md) | [`v2.32.1-windows.1`](https://github.com/pgextwin/build/releases/tag/pgfr_analyze/v2.32.1-windows.1) | `pgfr_record` 向けの分析・レポート関数を提供する純 SQL 拡張機能（`neptunestation-com/pg_flight_recorder`、`pgfr_record` 必須、PG 15〜18）。 |
| `pgfr_record` | [README](extensions/pgfr_record/README_ja.md) | [`v2.32.1-windows.1`](https://github.com/pgextwin/build/releases/tag/pgfr_record/v2.32.1-windows.1) | PostgreSQL のパフォーマンス監視用サーバーサイドフライトレコーダーを提供する純 SQL 拡張機能（`neptunestation-com/pg_flight_recorder`、`pg_cron` 必須、PG 15〜18）。 |
| `pgfaceting` | [README](extensions/pgfaceting/README_ja.md) | [`v0.2.0-windows.1`](https://github.com/pgextwin/build/releases/tag/pgfaceting/v0.2.0-windows.1) | Roaring Bitmap 転置インデックスによる高速ファセット集計を提供する純 SQL 拡張機能（`cybertec-postgresql/pgfaceting`、`roaringbitmap` が必要）。 |
| `pgbouncer_fdw` | [README](extensions/pgbouncer_fdw/README_ja.md) | [`v1.4.0-windows.1`](https://github.com/pgextwin/build/releases/tag/pgbouncer_fdw/v1.4.0-windows.1) | PgBouncer の統計ビュー照会と管理コマンド実行を SQL から行う純 SQL 拡張機能（`CrunchyData/pgbouncer_fdw`、`dblink` 必須）。 |
| `pgmq` | [README](extensions/pgmq/README_ja.md) | [`v1.13.2-windows.1`](https://github.com/pgextwin/build/releases/tag/pgmq/v1.13.2-windows.1) | AWS SQS 風の軽量メッセージキューを提供する SQL 専用拡張機能（`pgmq/pgmq`）。 |
| `pgq` | [README](extensions/pgq/README_ja.md) | [`v3.5.2-windows.1`](https://github.com/pgextwin/build/releases/tag/pgq/v3.5.2-windows.1) | PostgreSQL 向けの汎用ロックレスキュー拡張機能（`pgq/pgq`、`pgqd` デーモン非同梱・`pg_cron` 等の外部スケジューラ前提）。 |
| `pgtap` | [README](extensions/pgtap/README_ja.md) | [`v1.3.4-windows.1`](https://github.com/pgextwin/build/releases/tag/pgtap/v1.3.4-windows.1) | TAP 形式で出力する PostgreSQL 向けユニットテストフレームワーク（`theory/pgtap`、SQL 専用）。 |
| `pldebugger` | [README](extensions/pldebugger/README_ja.md) | [`v1.11-windows.1`](https://github.com/pgextwin/build/releases/tag/pldebugger/v1.11-windows.1) | PL/pgSQL 関数向けのサーバーサイドデバッガー（`plugin_debugger` / `pldbgapi`、`EnterpriseDB/pldebugger`）。 |
| `plpgsql_check` | [README](extensions/plpgsql_check/README_ja.md) | [`v2.12.1-windows.1`](https://github.com/pgextwin/build/releases/tag/plpgsql_check/v2.12.1-windows.1) | PL/pgSQL 関数の静的解析・プロファイラー・トレーサーを提供する拡張機能（`okbob/plpgsql_check`）。 |
| `powa` | [README](extensions/powa/README_ja.md) | [`v5.3.0-windows.1`](https://github.com/pgextwin/build/releases/tag/powa/v5.3.0-windows.1) | PostgreSQL のワークロード統計を収集・保持する PoWA コア拡張機能（`powa-team/powa-archivist`、`shared_preload_libraries = 'pg_stat_statements,powa'` が必要）。 |
| `roaringbitmap` | [README](extensions/roaringbitmap/README_ja.md) | [`v1.3.0-windows.1`](https://github.com/pgextwin/build/releases/tag/roaringbitmap/v1.3.0-windows.1) | 高速集合演算・集計・GIN/B-tree/Hash インデックスを備えた Roaring Bitmap 型（`roaringbitmap` / `roaringbitmap64`）を提供する拡張機能（`ChenHuajun/pg_roaringbitmap`、CRoaring `5.2.2` 同梱）。 |
| `rum` | [README](extensions/rum/README_ja.md) | [`v1.3.15-windows.1`](https://github.com/pgextwin/build/releases/tag/rum/v1.3.15-windows.1) | 距離順ソート対応の高速全文検索インデックスアクセスメソッド（`postgrespro/rum`）。 |
| `set_user` | [README](extensions/set_user/README_ja.md) | [`v4.3.0-windows.1`](https://github.com/pgextwin/build/releases/tag/set_user/v4.3.0-windows.1) | ログ記録と制限を備えた安全なロール切り替え機能を提供する拡張機能（`pgaudit/set_user`）。 |
| `sslutils` | [README](extensions/sslutils/README_ja.md) | [`v1.4.2-windows.1`](https://github.com/pgextwin/build/releases/tag/sslutils/v1.4.2-windows.1) | PostgreSQL 向け OpenSSL 証明書・CSR・CRL 生成ユーティリティ拡張機能（`EnterpriseDB/sslutils`）。 |
| `system_stats` | [README](extensions/system_stats/README_ja.md) | [`v4.1-windows.1`](https://github.com/pgextwin/build/releases/tag/system_stats/v4.1-windows.1) | SQL 経由で OS の CPU・メモリ・ディスク I/O・ネットワーク・プロセス統計を取得する監視系拡張機能（`EnterpriseDB/system_stats`）。 |
| `timeseries` | [README](extensions/timeseries/README_ja.md) | [`v0.2.1-windows.1`](https://github.com/pgextwin/build/releases/tag/timeseries/v0.2.1-windows.1) | 時系列パーティショニング・リテンション・分析用の便利 API を提供する純 SQL 拡張機能（`ChuckHend/pg_timeseries`、`pg_cron`・`pg_partman` 必須、PG 15〜18）。 |
| `timescaledb` | [README](extensions/timescaledb/README_ja.md) | [`v2.32.2-windows.1`](https://github.com/pgextwin/build/releases/tag/timescaledb/v2.32.2-windows.1) | ハイパーテーブルや time_bucket を提供する時系列データベース拡張機能（Apache-2.0 版のみ・`-DAPACHE_ONLY=1`・TSL 非同梱、`shared_preload_libraries` 必須、PG 16〜18、`timescale/timescaledb`）。 |
| `vector` | [README](extensions/vector/README_ja.md) | [`v1.0.0-windows.1`](https://github.com/pgextwin/build/releases/tag/vector/v1.0.0-windows.1) | PostgreSQL 向けのベクトル類似検索（vector・halfvec・sparsevec・bit・HNSW・IVFFlat）を提供する拡張機能（`pgvector/pgvector`）。 |
| `wal2json` | [README](extensions/wal2json/README_ja.md) | [`v2.7-windows.1`](https://github.com/pgextwin/build/releases/tag/wal2json/v2.7-windows.1) | WAL から JSON 形式で変更を出力する論理デコーディング出力プラグイン（`eulerto/wal2json`、DLL のみ）。 |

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
