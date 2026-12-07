# pg_cron

[English](README.md) | 日本語

pg_cron は、データベース内で動作する PostgreSQL 向けのシンプルな cron ベースのジョブスケジューラーです。通常の cron デーモンと同じ構文を使用して、SQL コマンドを定期実行するようにスケジュールできます。

このパッケージに含まれる Windows バイナリは、ピン留めされた上流リリースから `citusdata/pg_cron` リポジトリ（v1.6.8）をもとにビルドした非公式ビルドです。完全なリファレンスは上流ドキュメントを参照してください: https://github.com/citusdata/pg_cron

## 要件

- Windows x64
- PostgreSQL 15、16、17、18、または 19
- `postgresql.conf` への `shared_preload_libraries = 'pg_cron'` の設定と、その後のサーバー再起動。pg_cron はバックグラウンドワーカーとして動作するため、この設定がないとジョブは実行されません。

## 設定

`shared_preload_libraries` に pg_cron を追加し、スケジューラーのメタデータを保持するデータベースを設定します。

```
shared_preload_libraries = 'pg_cron'
cron.database_name = 'postgres'
```

デフォルトでは、`cron.database_name` は `postgres` です。スケジューラーのメタデータ（`cron.job` テーブルおよび関連テーブル）はクラスターごとにその 1 つのデータベースに格納されるため、そのデータベースで拡張機能を作成してください。

```sql
CREATE EXTENSION pg_cron;
```

クライアント接続の代わりにバックグラウンドワーカーでジョブを実行するには、バックグラウンドワーカーを有効にし、同時実行ジョブ数に対して十分なワーカープロセス数を確保してください。

```
cron.use_background_workers = on
max_worker_processes = 20
```

## 使用方法

```sql
SELECT cron.schedule('my-job', '0 3 * * *', 'VACUUM;');
SELECT cron.unschedule('my-job');
```

## 注意事項

- スケジューラーのメタデータはクラスターごとに 1 つのデータベース（`cron.database_name` で指定したデータベース、デフォルトは `postgres`）に格納されます。他のデータベースに登録されたジョブは、このクラスターのスケジューラーでは実行されません。
- サーバーがホットスタンバイモードの間、pg_cron はジョブを実行しません。サーバーが昇格されると自動的に開始されます。
- このパッケージは非公式の Windows ビルドであり、上流は Windows バイナリを公開していません。
- ライセンス: PostgreSQL 式の許容的ライセンス。詳細はパッケージ内の `LICENSE`（本リポジトリでは `licenses/LICENSE`）を参照してください。
