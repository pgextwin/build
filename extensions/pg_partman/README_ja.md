# pg_partman

[English](README.md) | 日本語

[pgpartman/pg_partman](https://github.com/pgpartman/pg_partman)（`v5.5.1`、バージョン `5.5.1`、直接 MSVC `cl`/`link` アダプターでビルドする SQL + 任意のネイティブ BGW DLL）の pgextwin 中央 Windows x64 定義および導入ガイドです。

- 対象 PostgreSQL メジャーバージョン: `15`、`16`、`17`、`18`、`19`
- パッケージモード: デフォルトは SQL のみ。任意のネイティブ BGW（`lib/pg_partman_bgw.dll`、`shared_preload_libraries` によるオプトイン）を同梱
- ライセンス: PostgreSQL License。詳細は `LICENSE` を参照してください。

## Windows x64 導入手順

### リリースと互換性

PostgreSQL 15〜19 それぞれのメジャーバージョン専用 ZIP を使用してください。ZIP には組み立て済みの SQL インストールスクリプト（`share/extension/pg_partman--5.5.1.sql`）、アップグレードスクリプト（`share/extension/pg_partman--*.sql`）、制御ファイル（`share/extension/pg_partman.control`）、および任意のネイティブバックグラウンドワーカー（`lib/pg_partman_bgw.dll`）が含まれます。BGW は自動有効化されません。

### SQL 専用の導入（事前ロード不要）

1. 導入前に `SHA256SUMS.txt`、ZIP の出自証明・アテステーション、SBOM を検証します。
2. ZIP 内の `share/extension/*` を対象 PostgreSQL の `share/extension` フォルダーにコピーします。
3. `CREATE SCHEMA partman; CREATE EXTENSION pg_partman SCHEMA partman;` を実行し、パーティション作成と子テーブルへの行の振り分けを確認します。
4. BGW を使わずに定期保守を行う場合は、適切な権限を持つロールまたは外部スケジューラーから `CALL partman.run_maintenance_proc();` を実行できます。ディスク上に任意の DLL が存在しても SQL 専用利用には影響しません。

### BGW を任意で有効化（`lib/pg_partman_bgw.dll`）

対象の PostgreSQL メジャーバージョン向け `lib/pg_partman_bgw.dll` を、停止中の PostgreSQL の `lib` フォルダーに配置し、`postgresql.conf` に以下を設定して再起動してください（既存の `shared_preload_libraries` に他の拡張機能がある場合は残して追加してください）。

```conf
shared_preload_libraries = 'pg_partman_bgw'  # 既存の事前ロード対象ライブラリは残してください
pg_partman_bgw.dbname = 'postgres'
pg_partman_bgw.role = 'partman_maintainer'
pg_partman_bgw.interval = 3600
pg_partman_bgw.jobmon = off
```

対象データベースへの `CONNECT`、`partman` スキーマの `USAGE`・`EXECUTE`・必要な DML 権限、管理対象のパーティション親テーブルの所有権と DDL 権限、既存子テーブルの `SELECT` 権限、対象スキーマへの `CREATE` 権限を、メンテナンス専用の非スーパーユーザー（`partman_maintainer` など）に限定して付与してください。PostgreSQL を起動し、サーバーログでワーカーの登録・スケジューリング・保守・終了を確認してください。外部保守スケジュールとの重複は避けてください。

### テストと制約

PostgreSQL 15〜19 の各 Windows CI では 2 つの独立したクラスターを実行しています: (1) 事前ロードなしでの SQL 専用パーティション作成・保守・行の振り分け・後片付けの検証、(2) MSVC 生成 DLL のエクスポート確認・非スーパーユーザーでの BGW 事前ロードと欠落した子パーティションの自動補充・拒否ロール検証・通常再起動・即時停止からのクラッシュ復旧。Windows フェイルオーバー、高並列負荷、本番スケジュール、独自のセキュリティポリシー、アップグレード・ダウングレードは別途検証してください。異なる PostgreSQL メジャーバージョンの DLL は絶対に使用しないでください。
