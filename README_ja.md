# pgextwin — Windows向けPostgreSQL拡張機能

[English](README.md) | 日本語

pgextwinはPostgreSQL 15〜19対応の拡張機能の**非公式Windows x64バイナリ**を配布するコミュニティプロジェクトです。PostgreSQL、EDB、各拡張機能の開発元による公式配布ではありません。

## 拡張機能を探す・ダウンロードする

[pgextwinの拡張機能カタログ](https://pgextwin.github.io/catalog/ja/)では、pgextwinが独自ビルドで提供する**52種類の拡張機能**について、公開済みバージョン・対応するPostgreSQLのバージョン・ZIPダウンロード先とSHA-256チェックサムを確認できます。カタログに掲載されている拡張機能でも、上流の新しいバージョンがpgextwinから配布済みとは限りません。

拡張機能をまとめて取得したい場合や、**PostGIS／pgRouting**・**`oracle_fdw`**・**`pg_trickle`**・**PgBouncer**・**psqlODBC** などの外部提供元パッケージも一緒に揃えたい場合は、[pgextwin Windows CLI](https://pgextwin.github.io/catalog/ja/cli.html) をご利用ください（例: `pgextwin download-all --pg 18`、`pgextwin download postgis --pg 19`）。

pgextwin独自ビルドの最新パッケージとリリースノートは、拡張機能名付きタグで[中央buildリポジトリのReleases](https://github.com/pgextwin/build/releases)に公開されます。アーカイブ済みの個別リポジトリには過去のReleaseが残っています。対象バージョンとPostgreSQLメジャーに合うパッケージはカタログから確認してください。

## 収録されている拡張機能

pgextwin の拡張機能名は、上流リポジトリ名ではなく PostgreSQL の拡張機能名（`CREATE EXTENSION` 名・`.control` ファイル名）に合わせています（例: 上流 `pgsql-http` → `http`、`pgvector` → `vector`、`pg_roaringbitmap` → `roaringbitmap`、`pg_timeseries` → `timeseries`）。拡張機能名と上流リポジトリ名が異なるもののみ、`（上流: <名前>）` として上流名を併記しています。

| 拡張機能 | README | 最新リリース | 概要 |
| --- | --- | --- | --- |
| `anon` | [README](extensions/anon/README_ja.md) | [`v3.4.0-windows.2`](https://github.com/pgextwin/build/releases/tag/anon/v3.4.0-windows.2) | （上流: `postgresql_anonymizer`）PostgreSQL 向けデータ匿名化・マスキング拡張機能（GitLab `dalibo/postgresql_anonymizer`、Rust/`pgrx` 製、`shared_preload_libraries = 'anon'` または `session_preload_libraries = 'anon'` が必要）。 |
| `credcheck` | [README](extensions/credcheck/README_ja.md) | [`v6.0-windows.1`](https://github.com/pgextwin/build/releases/tag/credcheck/v6.0-windows.1) | ユーザー名・パスワードポリシー、パスワード再利用履歴、認証失敗によるロックアウト、任意のログイン監査を強制する拡張機能です。shared_preload_libraries = 'credcheck' の設定が必要です。 |
| `duckdb_fdw` | [README](extensions/duckdb_fdw/README_ja.md) | [`v2.0.2-windows.1`](https://github.com/pgextwin/build/releases/tag/duckdb_fdw/v2.0.2-windows.1) | PostgreSQL から DuckDB データベースや分析用ファイルへ直接アクセスできる外部データラッパーです。事前ロード不要で、ピン留めされた DuckDB v2.0.1 Windows x64 ランタイムを同梱します。 |
| `h3` | [README](extensions/h3/README_ja.md) | [`v4.2.3-windows.2`](https://github.com/pgextwin/build/releases/tag/h3/v4.2.3-windows.2) | （上流: `h3-pg`）Uber H3 の六角形階層空間インデックスを PostgreSQL で扱う拡張機能で、セル変換・近傍探索・階層操作関数を提供します。事前ロード不要で、h3 のみを収録しています（PostGIS 依存の h3_postgis は対象外）。 |
| `http` | [README](extensions/http/README_ja.md) | [`v1.7.2-windows.1`](https://github.com/pgextwin/build/releases/tag/http/v1.7.2-windows.1) | （上流: `pgsql-http`）SQL 内から Web ページの取得や REST API 呼び出し（GET・POST・PUT・DELETE）を実行できる HTTP クライアント拡張機能です。事前ロード不要で、Windows Schannel TLS 対応の libcurl を静的リンクしています。 |
| `hypopg` | [README](extensions/hypopg/README_ja.md) | [`v1.4.6-windows.1`](https://github.com/pgextwin/build/releases/tag/hypopg/v1.4.6-windows.1) | 実インデックスを作成せずに仮想インデックスを定義し、EXPLAIN でクエリ実行計画への影響を事前検証できる拡張機能です。事前ロードは任意で、ディスク領域を消費しません。 |
| `index_advisor` | [README](extensions/index_advisor/README_ja.md) | [`v0.2.1-windows.1`](https://github.com/pgextwin/build/releases/tag/index_advisor/v0.2.1-windows.1) | SQL クエリを解析し、仮想インデックスによるコスト評価を通じて効果的なインデックス候補を推奨する拡張機能です。SQL 専用拡張機能で、hypopg が必要です。 |
| `odbc_fdw` | [README](extensions/odbc_fdw/README_ja.md) | [`v0.5.2.3-windows.1`](https://github.com/pgextwin/build/releases/tag/odbc_fdw/v0.5.2.3-windows.1) | Windows の ODBC ドライバーマネージャー経由で外部データベース（SQL Server 等）を SQL から参照できる外部データラッパーです。事前ロードは不要ですが、接続先に応じた Windows ODBC ドライバーが必要です。 |
| `orafce` | [README](extensions/orafce/README_ja.md) | [`v4.17.3-windows.1`](https://github.com/pgextwin/build/releases/tag/orafce/v4.17.3-windows.1) | Oracle 互換の関数・データ型・パッケージ（DBMS_OUTPUT、DBMS_PIPE、UTL_FILE、NVL/DECODE 等）を提供し、Oracle からの移行を支援する拡張機能です。事前ロードは不要です。 |
| `pg_bigm` | [README](extensions/pg_bigm/README_ja.md) | [`v1.2-20261118-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_bigm/v1.2-20261118-windows.1) | 2-gram（バイグラム）方式と GIN インデックスにより、日本語を含むマルチバイト文字列の LIKE・部分一致検索を高速化する全文検索拡張機能です。shared_preload_libraries またはセッション単位の事前ロードが必要です。 |
| `pg_cron` | [README](extensions/pg_cron/README_ja.md) | [`v1.6.8-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_cron/v1.6.8-windows.1) | バックグラウンドワーカーにより、標準的な cron 構文で PostgreSQL 内の SQL コマンドや保守ジョブを定期実行するスケジューラーです。shared_preload_libraries = 'pg_cron' の設定が必要です。 |
| `pg_dbms_metadata` | [README](extensions/pg_dbms_metadata/README_ja.md) | [`v1.1.0-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_dbms_metadata/v1.1.0-windows.1) | 固定スキーマ dbms_metadata 上で Oracle の DBMS_METADATA 互換 DDL 抽出関数（get_ddl、get_dependent_ddl、get_granted_ddl 等）を提供する拡張機能です。純 SQL/PLpgSQL 拡張機能のため、ネイティブ DLL や事前ロードは不要です。 |
| `pg_failover_slots` | [README](extensions/pg_failover_slots/README_ja.md) | [`v1.2.1-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_failover_slots/v1.2.1-windows.1) | プライマリからスタンバイへ論理レプリケーションスロットを同期し、フェイルオーバー後も論理レプリケーションを継続できるようにするライブラリです。DLL のみの構成で shared_preload_libraries = 'pg_failover_slots' が必要です（CREATE EXTENSION 不要、PG 15〜18 対応）。 |
| `pg_hint_plan` | [README](extensions/pg_hint_plan/README_ja.md) | [`v1.9.0-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_hint_plan/v1.9.0-windows.1) | SQL コメント内のヒント句やヒントテーブルを用いて、スキャン方式・結合順序・結合アルゴリズムなどクエリ実行計画を制御する拡張機能です。事前ロードおよび CREATE EXTENSION は用途に応じて任意です。 |
| `pg_incremental` | [README](extensions/pg_incremental/README_ja.md) | [`v1.6.1-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_incremental/v1.6.1-windows.1) | シーケンス・時間間隔・ファイル一覧を対象に、自動進捗管理と任意の pg_cron 連携を備えた増分バッチ処理パイプラインを構築する拡張機能です。事前ロードは不要です。 |
| `pg_ivm` | [README](extensions/pg_ivm/README_ja.md) | [`v1.17-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_ivm/v1.17-windows.1) | ベーステーブルの変更時にマテリアライズドビューを自動で差分更新する増分ビュー保守（IMMV）機能を提供する拡張機能です。shared_preload_libraries またはセッション単位の事前ロードが必要です。 |
| `pg_partman` | [README](extensions/pg_partman/README_ja.md) | [`v5.5.1-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_partman/v5.5.1-windows.1) | 時刻ベースおよび ID ベースのテーブルパーティションの作成・保守・保持期間管理を自動化する拡張機能です。任意のバックグラウンドワーカー DLL を同梱しており、SQL 機能は事前ロード不要（自動実行時は pg_partman_bgw の事前ロードが必要）です。 |
| `pg_permissions` | [README](extensions/pg_permissions/README_ja.md) | [`v1.6-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_permissions/v1.6-windows.1) | ロールごとのデータベースオブジェクト権限を一覧表示し、期待する権限ポリシーとの差分を検証できるビュー・関数群を提供する拡張機能です。SQL 専用拡張機能で、事前ロードは不要です。 |
| `pg_profile` | [README](extensions/pg_profile/README_ja.md) | [`v4.16-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_profile/v4.16-windows.1) | PostgreSQL の統計スナップショットを蓄積し、期間比較や負荷分析を行う HTML 形式のパフォーマンスレポート（AWR 風）を生成する拡張機能です。SQL 専用拡張機能で事前ロード不要です（pg_stat_statements との併用推奨）。 |
| `pg_qualstats` | [README](extensions/pg_qualstats/README_ja.md) | [`v2.1.4-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_qualstats/v2.1.4-windows.1) | クエリの述語（WHERE 句・JOIN 条件）の出現頻度や選択率の統計を収集し、不足インデックスの発見や条件式最適化を支援する拡張機能です。全体収集には shared_preload_libraries = 'pg_qualstats' が必要です（事前ロードは任意）。 |
| `pg_repack` | [README](extensions/pg_repack/README_ja.md) | [`v1.5.3-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_repack/v1.5.3-windows.1) | テーブルやインデックスの肥大化を最小限のロックでオンライン解消し、必要に応じてクラスタ順も再構成する拡張機能です。事前ロード不要で、サーバー DLL と pg_repack.exe クライアント実行ファイルの両方を同梱します。 |
| `pg_show_plans` | [README](extensions/pg_show_plans/README_ja.md) | [`v2.1.8-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_show_plans/v2.1.8-windows.1) | 現在実行中のクエリの実行計画を SQL ビュー経由でテキストまたは JSON 形式でリアルタイム参照でき、遅延クエリ調査に役立つ拡張機能です。shared_preload_libraries = 'pg_show_plans' の設定が必要です。 |
| `pg_squeeze` | [README](extensions/pg_squeeze/README_ja.md) | [`v1.9.6-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_squeeze/v1.9.6-windows.1) | 論理デコーディングとバックグラウンドワーカーにより、テーブルの空き領域回収と任意のインデックス順並び替えをオンラインで自動実行する拡張機能です。shared_preload_libraries = 'pg_squeeze' および wal_level = logical が必要です。 |
| `pg_stat_monitor` | [README](extensions/pg_stat_monitor/README_ja.md) | [`v2.4.1-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_stat_monitor/v2.4.1-windows.1) | 時間バケット単位のクエリ性能統計、実行時間ヒストグラム、クライアント情報、実行計画を収集する pg_stat_statements 拡張型の監視機能です。shared_preload_libraries = 'pg_stat_monitor' の設定が必要です。 |
| `pg_statviz` | [README](extensions/pg_statviz/README_ja.md) | [`v1.2.1-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_statviz/v1.2.1-windows.1) | PostgreSQL 内部統計の時系列スナップショットを固定スキーマ pgstatviz へ記録し、長期的な性能推移を分析できる拡張機能です。純 SQL/PLpgSQL 拡張機能で事前ロード不要です（付属の Python 可視化 CLI は非同梱）。 |
| `pg_store_plans` | [README](extensions/pg_store_plans/README_ja.md) | [`v1.10-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_store_plans/v1.10-windows.1) | 実行された SQL の実行計画と統計情報を記録し、pg_stat_statements と組み合わせて計画変化や性能劣化を分析できる拡張機能です。shared_preload_libraries = 'pg_store_plans' の設定が必要です（PG 15〜18 対応）。 |
| `pg_textsearch` | [README](extensions/pg_textsearch/README_ja.md) | [`v1.6.1-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_textsearch/v1.6.1-windows.1) | BM25 アルゴリズムによる関連度スコア付き全文検索インデックスを提供する拡張機能です。shared_preload_libraries = 'pg_textsearch' の設定とサーバー再起動が必要です（PG 17〜19 のみ対応、PG 15〜16 は上流非対応）。 |
| `pg_tle` | [README](extensions/pg_tle/README_ja.md) | [`v1.5.3-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_tle/v1.5.3-windows.1) | SQL や PL/pgSQL などの信頼された手続き言語で記述された拡張機能を安全にインストール・管理できる Trusted Language Extensions フレームワークです。shared_preload_libraries = 'pg_tle' の設定が必要です。 |
| `pg_track_settings` | [README](extensions/pg_track_settings/README_ja.md) | [`v2.1.2-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_track_settings/v2.1.2-windows.1) | PostgreSQL のサーバー設定パラメーターおよびロール・データベース単位の設定変更履歴を時系列で記録・参照できる拡張機能です。SQL 専用拡張機能で、事前ロードは不要です。 |
| `pg_variables` | [README](extensions/pg_variables/README_ja.md) | [`v1.2.1-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_variables/v1.2.1-windows.1) | スカラー値やレコード集合を保持できる型付きセッション変数・パッケージ変数を提供し、トランザクション制御にも対応する拡張機能です。事前ロード不要です（PG 15〜18 対応）。 |
| `pg_wait_sampling` | [README](extensions/pg_wait_sampling/README_ja.md) | [`v1.1.11-windows.1`](https://github.com/pgextwin/build/releases/tag/pg_wait_sampling/v1.1.11-windows.1) | バックグラウンドワーカーで PostgreSQL の待機イベントをサンプリングし、待機履歴やクエリ別プロファイルからボトルネックを特定できる拡張機能です。shared_preload_libraries = 'pg_wait_sampling' の設定が必要です。 |
| `pgaudit` | [README](extensions/pgaudit/README_ja.md) | [`v19.0-windows.1`](https://github.com/pgextwin/build/releases/tag/pgaudit/v19.0-windows.1) | セキュリティやコンプライアンス要件に向けて、PostgreSQL 標準ログへ詳細なセッション監査・オブジェクト監査ログを出力する拡張機能です。shared_preload_libraries = 'pgaudit' の設定が必要です（CREATE EXTENSION は任意）。 |
| `pgbouncer_fdw` | [README](extensions/pgbouncer_fdw/README_ja.md) | [`v1.4.0-windows.1`](https://github.com/pgextwin/build/releases/tag/pgbouncer_fdw/v1.4.0-windows.1) | PgBouncer の統計ビュー照会や管理コマンド実行を PostgreSQL の SQL から直接行える外部データラッパー拡張機能です。純 SQL/PLpgSQL 拡張機能で事前ロード不要ですが、標準 contrib の dblink が必要です。 |
| `pgfaceting` | [README](extensions/pgfaceting/README_ja.md) | [`v0.2.0-windows.1`](https://github.com/pgextwin/build/releases/tag/pgfaceting/v0.2.0-windows.1) | 固定スキーマ faceting 上の Roaring Bitmap 転置インデックスにより、多次元の高速ファセット件数集計を実現する拡張機能です。純 SQL/PLpgSQL 拡張機能で事前ロード不要ですが、別途 roaringbitmap が必要です。 |
| `pgfr_analyze` | [README](extensions/pgfr_analyze/README_ja.md) | [`v2.32.1-windows.1`](https://github.com/pgextwin/build/releases/tag/pgfr_analyze/v2.32.1-windows.1) | （上流: `pg_flight_recorder`）pgfr_record が記録したスナップショットを読み取り、事前チェック・サマリーレポート・異常検知・性能診断を行う分析拡張機能です。純 SQL/PLpgSQL 拡張機能で、pgfr_record と pg_cron が必要です（PG 15〜18 対応、PG 19 は上流未対応）。 |
| `pgfr_record` | [README](extensions/pgfr_record/README_ja.md) | [`v2.32.1-windows.1`](https://github.com/pgextwin/build/releases/tag/pgfr_record/v2.32.1-windows.1) | （上流: `pg_flight_recorder`）待機イベント・アクティビティ・ロック・ステートメントのスナップショットを軽量なリングバッファテーブルへ定期記録するフライトレコーダー拡張機能です。純 SQL/PLpgSQL 拡張機能で、pg_cron が必要です（PG 15〜18 対応、PG 19 は上流未対応）。 |
| `pglogical` | [README](extensions/pglogical/README_ja.md) | [`v2.4.8-windows.1`](https://github.com/pgextwin/build/releases/tag/pglogical/v2.4.8-windows.1) | PostgreSQL 向け論理レプリケーション拡張機能（`2ndQuadrant/pglogical`、`pglogical.dll`・`pglogical_output.dll`・`pglogical_create_subscriber.exe` 同梱、`shared_preload_libraries = 'pglogical'` と `wal_level = logical` が必要）。 |
| `tdigest` | [README](extensions/tdigest/README.md) | [`v1.4.7-windows.1`](https://github.com/pgextwin/build/releases/tag/tdigest/v1.4.7-windows.1) | パーセンタイルの近似・集計（Windows候補。検証済みReleaseはまだありません）。 |
| `pgmq` | [README](extensions/pgmq/README_ja.md) | [`v1.13.2-windows.1`](https://github.com/pgextwin/build/releases/tag/pgmq/v1.13.2-windows.1) | 可視性タイムアウト、アーカイブ、トランザクション連携を備えた AWS SQS 風の軽量メッセージキューを PostgreSQL 内に構築する拡張機能です。純 SQL/PLpgSQL 拡張機能で事前ロード不要です（パーティションキュー利用時は別途 pg_partman が必要）。 |
| `pgq` | [README](extensions/pgq/README_ja.md) | [`v3.5.3-windows.1`](https://github.com/pgextwin/build/releases/tag/pgq/v3.5.3-windows.1) | C 実装の低レベル関数およびトリガー関数を備えた汎用・ロックレス・高性能イベントキュー拡張機能です。事前ロード不要ですが、外部デーモン pgqd は非同梱のため pgq.ticker() 等を pg_cron 等で外部スケジュールしてください。 |
| `pgtap` | [README](extensions/pgtap/README_ja.md) | [`v1.3.4-windows.1`](https://github.com/pgextwin/build/releases/tag/pgtap/v1.3.4-windows.1) | スキーマ・クエリ・トリガー向けのアサーション関数を備え、TAP（Test Anything Protocol）形式で結果を出力する単体テストフレームワークです。SQL 専用拡張機能で、事前ロードは不要です。 |
| `pldebugger` | [README](extensions/pldebugger/README_ja.md) | [`v1.11-windows.1`](https://github.com/pgextwin/build/releases/tag/pldebugger/v1.11-windows.1) | pgAdmin 等のクライアントから PL/pgSQL 関数のブレークポイント設定・ステップ実行・変数参照を行えるサーバーサイドデバッガー（plugin_debugger / pldbgapi）です。shared_preload_libraries = 'plugin_debugger' の設定が必要です。 |
| `plpgsql_check` | [README](extensions/plpgsql_check/README_ja.md) | [`v2.12.1-windows.1`](https://github.com/pgextwin/build/releases/tag/plpgsql_check/v2.12.1-windows.1) | PL/pgSQL 関数の静的解析・依存関係検証・プロファイリング・実行トレースを行い、実行前に SQL や型の不整合を検出できる拡張機能です。事前ロードは任意です。 |
| `powa` | [README](extensions/powa/README_ja.md) | [`v5.3.0-windows.1`](https://github.com/pgextwin/build/releases/tag/powa/v5.3.0-windows.1) | （上流: `powa-archivist`）PostgreSQL Workload Analyzer（PoWA）のコア拡張機能で、各種監視拡張のパフォーマンススナップショットを定期収集・蓄積します。shared_preload_libraries に pg_stat_statements と powa の設定が必要です。 |
| `roaringbitmap` | [README](extensions/roaringbitmap/README_ja.md) | [`v1.3.0-windows.1`](https://github.com/pgextwin/build/releases/tag/roaringbitmap/v1.3.0-windows.1) | （上流: `pg_roaringbitmap`）CRoaring 5.2.2 に基づく圧縮 32/64 ビット Roaring Bitmap データ型（roaringbitmap / roaringbitmap64）、高速集合演算・集約関数、B-tree/Hash/GIN インデックスを提供する拡張機能です。事前ロードは不要です。 |
| `rum` | [README](extensions/rum/README_ja.md) | [`v1.3.15-windows.1`](https://github.com/pgextwin/build/releases/tag/rum/v1.3.15-windows.1) | GIN を拡張して出現位置や追加メタデータを格納し、フレーズ検索や距離順ソートを高速化する RUM インデックスアクセスメソッドです。事前ロードは不要です。 |
| `set_user` | [README](extensions/set_user/README_ja.md) | [`v4.3.0-windows.1`](https://github.com/pgextwin/build/releases/tag/set_user/v4.3.0-windows.1) | 監査ログ記録、許可・拒否リスト、パラメーター保護機構を備え、安全なロール切り替えと特権昇格を実現する拡張機能です。shared_preload_libraries = 'set_user' の設定が必要です。 |
| `sslutils` | [README](extensions/sslutils/README_ja.md) | [`v1.4.2-windows.1`](https://github.com/pgextwin/build/releases/tag/sslutils/v1.4.2-windows.1) | PostgreSQL 内の SQL 関数から OpenSSL を用いて X.509 証明書・CSR・CRL を生成できるユーティリティ拡張機能です。事前ロード不要です（CREATE EXTENSION 時にサーバーファイル読み書き権限を持つ sslutils_owner ロールを作成します）。 |
| `system_stats` | [README](extensions/system_stats/README_ja.md) | [`v4.1-windows.2`](https://github.com/pgextwin/build/releases/tag/system_stats/v4.1-windows.2) | OS レベルの CPU・メモリ・ディスク I/O・ネットワーク・プロセス統計を SQL 関数経由で取得できるホスト監視向け拡張機能です。事前ロード不要で、非スーパーユーザーには monitor_system_stats ロールを付与して利用します。 |
| `timescaledb` | [README](extensions/timescaledb/README_ja.md) | [`v2.32.2-windows.1`](https://github.com/pgextwin/build/releases/tag/timescaledb/v2.32.2-windows.1) | ハイパーテーブルによる自動パーティショニングと time_bucket 分析を提供する PostgreSQL 16〜18 向け時系列データベース拡張機能です。Apache-2.0 版のみ（-DAPACHE_ONLY=1、TSL 非同梱）で、shared_preload_libraries = 'timescaledb' の設定が必要です。 |
| `timeseries` | [README](extensions/timeseries/README_ja.md) | [`v0.2.1-windows.1`](https://github.com/pgextwin/build/releases/tag/timeseries/v0.2.1-windows.1) | （上流: `pg_timeseries`）pg_partman と pg_cron を基盤に、時系列レンジパーティショニング・リテンション管理・分析補助関数を提供する便利 API 拡張機能です。純 SQL/PLpgSQL 拡張機能で、pg_partman と pg_cron が必要です（PG 15〜18 対応、PG 19 は上流未対応）。 |
| `vector` | [README](extensions/vector/README_ja.md) | [`v1.0.0-windows.1`](https://github.com/pgextwin/build/releases/tag/vector/v1.0.0-windows.1) | （上流: `pgvector`）単精度・半精度・疎・バイナリベクトル（vector・halfvec・sparsevec・bit）に対する厳密および近似最近傍探索（HNSW・IVFFlat）を提供するベクトル類似検索拡張機能です。事前ロードは不要です。 |
| `wal2json` | [README](extensions/wal2json/README_ja.md) | [`v2.7-windows.1`](https://github.com/pgextwin/build/releases/tag/wal2json/v2.7-windows.1) | PostgreSQL の WAL 変更履歴を JSON 形式で出力する論理デコーディング出力プラグインで、CDC やデータ連携に利用できます。DLL のみの構成で CREATE EXTENSION・事前ロードは不要です（wal_level = logical が必要）。 |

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

[カタログ](https://pgextwin.github.io/catalog/ja/) · [Windows CLI](https://pgextwin.github.io/catalog/ja/cli.html) · [catalogリポジトリ](https://github.com/pgextwin/catalog) · [問題を報告する](https://github.com/pgextwin/build/issues)
