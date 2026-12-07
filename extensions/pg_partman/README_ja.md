# pg_partman

[English](README.md) | 日本語

[pgpartman/pg_partman](https://github.com/pgpartman/pg_partman)（`v5.5.1`、バージョン `5.5.1`、直接 MSVC `cl`/`link` アダプターでビルドする SQL + 任意のネイティブ BGW DLL）の pgextwin 中央 Windows x64 定義および導入ガイドです。

- 対象 PostgreSQL メジャーバージョン: `15`、`16`、`17`、`18`、`19`
- パッケージモード: デフォルトは SQL のみ。任意のネイティブ BGW（`lib/pg_partman_bgw.dll`、`shared_preload_libraries` によるオプトイン）を同梱
- ライセンス: PostgreSQL License。詳細は `LICENSE` を参照してください。

## Windows x64 導入ガイド（英語版より翻訳）

### リリースと互換性

各 PostgreSQL メジャーバージョン（`15`–`19`）には、それぞれ一致するメジャーバージョン専用の ZIP が必要です。パッケージには組み立て済みの SQL インストールスクリプト（`share/extension/pg_partman--5.5.1.sql`）、アップグレードスクリプト（`share/extension/pg_partman--*.sql`）、制御ファイル（`share/extension/pg_partman.control`）、および任意のネイティブバックグラウンドワーカー（`lib/pg_partman_bgw.dll`）が含まれます。BGW が自動的に有効化されることはありません。

### SQL 専用インストール（事前ロード不要）

1. インストール前に `SHA256SUMS.txt`、ZIP の出自証明・アテステーション、および SBOM を検証します。
2. ZIP 内の `share/extension/*` ファイルを、対応する PostgreSQL インストール先の `share/extension` ディレクトリにコピーします。
3. `CREATE SCHEMA partman; CREATE EXTENSION pg_partman SCHEMA partman;` を実行し、パーティションの作成と行の振り分けを確認します。
4. BGW を使用せずにパーティションを保守するには、適切な権限を持つロールまたは外部スケジューラーから `CALL partman.run_maintenance_proc();` を呼び出します。ディスク上に任意の DLL が存在しても、SQL 専用での利用には影響しません。

### オプトイン BGW（`lib/pg_partman_bgw.dll`）

サーバーを停止した状態で、`lib/pg_partman_bgw.dll` を対応する PostgreSQL メジャーバージョン環境の `lib` ディレクトリにコピーし、`postgresql.conf` を設定します（既存の `shared_preload_libraries` エントリは保持してください）。

```conf
shared_preload_libraries = 'pg_partman_bgw'  # preserve any other existing preload libraries
pg_partman_bgw.dbname = 'postgres'
pg_partman_bgw.role = 'partman_maintainer'
pg_partman_bgw.interval = 3600
pg_partman_bgw.jobmon = off
```

対象データベースへの `CONNECT`、`partman` スキーマの `USAGE`/`EXECUTE` および必要な DML 権限、管理対象のパーティション親テーブルの所有権・DDL 権限、既存の子テーブルへの `SELECT` 権限、対象スキーマへの `CREATE` 権限を持つ専用の非スーパーユーザーロール（`partman_maintainer` など）を使用してください。PostgreSQL を起動し、ワーカーの登録、スケジューリング、保守、終了についてサーバーログを確認してください。外部の保守スケジュールと重複しないようにしてください。

### CI 検証と制限事項

Windows CI では PostgreSQL 15–19 上で 2 つの独立したクラスターを実行しています: (1) 事前ロードなしでの SQL 専用パーティション作成、保守、行の振り分け、および後片付け、(2) MSVC DLL エクスポート検証、非スーパーユーザーによる BGW 事前ロードと自動パーティション補充、拒否ロールの拒否確認、通常再起動、および即時停止からのクラッシュ復旧。Windows フェイルオーバー、高並列負荷、本番スケジュール、独自のセキュリティポリシー、およびアップグレード／ダウングレードは別途検証する必要があります。異なる PostgreSQL メジャーバージョンの DLL は絶対にインストールしないでください。

## Windows x64 導入手順 (日本語)

### リリースと互換性

PostgreSQL 15〜19 それぞれのメジャーバージョン専用 ZIP を使用してください。ZIP には SQL 定義・アップグレードスクリプト一式（`share/extension/`）と任意のネイティブ BGW（`lib/pg_partman_bgw.dll`）が含まれます。BGW は自動有効化されません。

### SQL 専用の導入（事前ロード不要）

1. `SHA256SUMS.txt`、出自証明、SBOM を検証します。
2. ZIP 内の `share/extension` を対象 PostgreSQL の同名フォルダーにコピーします。
3. `CREATE SCHEMA partman; CREATE EXTENSION pg_partman SCHEMA partman;` を実行し、子テーブルへの振り分けを確認します。
4. 定期保守は `CALL partman.run_maintenance_proc();` を適切な権限の外部スケジューラーから実行できます。BGW の事前ロードは不要です。

### BGW を任意で有効化

対象の PostgreSQL メジャーバージョン向け `lib/pg_partman_bgw.dll` を、停止中の PostgreSQL の `lib` フォルダーに配置し、以下を設定して再起動してください（既存の `shared_preload_libraries` に他の拡張機能がある場合は残して追加してください）。

```conf
shared_preload_libraries = 'pg_partman_bgw'
pg_partman_bgw.dbname = 'postgres'
pg_partman_bgw.role = 'partman_maintainer'
pg_partman_bgw.interval = 3600
pg_partman_bgw.jobmon = off
```

対象データベースへの `CONNECT`、`partman` スキーマの `USAGE`・`EXECUTE`・必要な DML 権限、対象親テーブルの所有権と DDL 権限、既存子テーブルの `SELECT` 権限、新規子テーブルの作成権限を、メンテナンス専用の非スーパーユーザーに限定して付与してください。サーバーログで BGW の起動・実行・終了を確認し、外部保守ジョブとの重複に注意してください。

### テストと制約

PostgreSQL 15〜19 の各 Windows CI で、ロードなしの SQL 動作テストと、MSVC 生成 DLL のエクスポート確認・非管理者 BGW 実行・欠落した子パーティションの自動補充・拒否ロール検証・通常再起動・即時停止からのクラッシュ復旧を実施しています。フェイルオーバー、高負荷、独自の権限ポリシー、アップグレード・ロールバックは別途検証してください。異なる PostgreSQL メジャーバージョンの DLL は使用しないでください。
