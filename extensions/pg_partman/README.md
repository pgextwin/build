# pg_partman

[日本語](README_ja.md) | English

Central pgextwin Windows x64 declaration and installation guide for [pgpartman/pg_partman](https://github.com/pgpartman/pg_partman) (`v5.5.1`, version `5.5.1`, SQL + optional native BGW DLL built via direct MSVC `cl`/`link` adapter).

- Target PostgreSQL majors: `15`, `16`, `17`, `18`, `19`
- Packaging mode: SQL-only by default; optional native BGW (`lib/pg_partman_bgw.dll`, opt-in via `shared_preload_libraries`)
- License: PostgreSQL License; see `LICENSE`

## Windows x64 Installation (English)

### Releases and compatibility

Each PostgreSQL major version (`15`–`19`) requires its matching major-specific ZIP. The package includes the assembled SQL installation script (`share/extension/pg_partman--5.5.1.sql`), upgrade scripts (`share/extension/pg_partman--*.sql`), control file (`share/extension/pg_partman.control`), and the optional native background worker (`lib/pg_partman_bgw.dll`). The BGW is never enabled automatically.

### SQL-only installation (no preload required)

1. Verify `SHA256SUMS.txt`, ZIP provenance/attestations, and SBOM before installation.
2. Copy the ZIP's `share/extension/*` files into the matching PostgreSQL installation's `share/extension` directory.
3. Run `CREATE SCHEMA partman; CREATE EXTENSION pg_partman SCHEMA partman;` and verify partition creation and row routing.
4. To maintain partitions without BGW, invoke `CALL partman.run_maintenance_proc();` with a properly privileged role or an external scheduler. An optional DLL present on disk does not affect SQL-only usage.

### Opt-in BGW (`lib/pg_partman_bgw.dll`)

Copy `lib/pg_partman_bgw.dll` into the matching PostgreSQL major installation's `lib` directory while the server is stopped, then configure `postgresql.conf` (preserving any existing `shared_preload_libraries` entries):

```conf
shared_preload_libraries = 'pg_partman_bgw'  # preserve any other existing preload libraries
pg_partman_bgw.dbname = 'postgres'
pg_partman_bgw.role = 'partman_maintainer'
pg_partman_bgw.interval = 3600
pg_partman_bgw.jobmon = off
```

Use a dedicated non-superuser role (such as `partman_maintainer`) with `CONNECT` on the target database, `USAGE`/`EXECUTE` and required DML permissions in the `partman` schema, ownership/DDL rights on managed partitioned parent tables, `SELECT` on existing children, and `CREATE` permission on the target schema. Start PostgreSQL and inspect server logs for worker registration, scheduling, maintenance, and shutdown. Avoid overlapping external maintenance schedules.

### CI verification and limitations

Windows CI runs two independent clusters on PostgreSQL 15–19: (1) SQL-only partition creation, maintenance, row routing, and cleanup without preload; (2) MSVC DLL export verification, non-superuser BGW preload and automatic partition replenishment, denied-role rejection check, clean restart, and immediate-stop crash recovery. Windows failover, high concurrency, production schedules, custom security policies, and upgrades/downgrades must be validated separately. Never install a DLL from a different PostgreSQL major version.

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
