# system_stats

[English](README.md) | 日本語

[EnterpriseDB/system_stats](https://github.com/EnterpriseDB/system_stats)（`v4.1`、バージョン `4.1`、SQL `default_version` `4.0`、直接 MSVC `cl`/`link` アダプターでビルドする OS の CPU・メモリ・ディスク・ネットワーク・プロセス統計監視 DLL + SQL 拡張機能）の pgextwin 中央 Windows x64 定義です。

- 対象 PostgreSQL メジャーバージョン: `15`、`16`、`17`、`18`、`19`
- 導入手順: `lib/system_stats.dll` と `share/extension/*` を PostgreSQL の各ディレクトリに配置し、`CREATE EXTENSION system_stats;` を実行してください（`shared_preload_libraries` は不要です。非スーパーユーザーに実行権限を付与する場合は `monitor_system_stats` ロールを付与してください）
- ライセンス: PostgreSQL License。詳細は [licenses/LICENSE](licenses/LICENSE) を参照してください。
