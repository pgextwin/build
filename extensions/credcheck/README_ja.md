# credcheck

[English](README.md) | 日本語

[HexaCluster/credcheck](https://github.com/HexaCluster/credcheck) の pgextwin Windows x64 向け central 宣言です（`v6.0`、バージョン `6.0`、SQL `default_version` `6.0.0`、cracklib 無効・最小 Win32 互換パッチ適用で MSVC `cl`/`link` 直接ビルド）。

- 対象 PostgreSQL メジャーバージョン: `15`, `16`, `17`, `18`, `19`
- 実行時要件: `postgresql.conf` の `shared_preload_libraries` に `credcheck` を追加し（`shared_preload_libraries = 'credcheck'`）、PostgreSQL を再起動してください。これにより、認証情報チェックフック・パスワード再利用履歴・認証失敗追跡・オプションの `credcheck.lastlog` が有効になります
- Windows 向け補足: `cracklib` 辞書連携は無効（外部ランタイム依存なし）です。最小の Win32 互換パッチ（`patches/win32-msvc-compat.patch`）により POSIX ヘッダ/シンボルをガードし、パスワード履歴（`pg_password_history`）および `credcheck.lastlog` ストアを `CreateFileMapping`/`MapViewOfFile`/`FlushViewOfFile` で実装しています
- インストール手順: `lib/credcheck.dll` と `share/extension/*` を PostgreSQL の該当ディレクトリに配置し、`postgresql.conf` に `shared_preload_libraries = 'credcheck'` を設定して PostgreSQL を再起動した後、`CREATE EXTENSION credcheck;` を実行してください（上流の `event_trigger.sql` は任意のログイン時警告トリガー例であり、`share/extension/` には配置されません）
- ライセンス: PostgreSQL License（[licenses/LICENSE](licenses/LICENSE)）
