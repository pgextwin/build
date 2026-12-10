# sslutils

[English](README.md) | 日本語

[EnterpriseDB/sslutils](https://github.com/EnterpriseDB/sslutils) の pgextwin Windows x64 向け central 宣言です（`v1.4.2`、SQL `default_version` `1.4.2`、PostgreSQL 同梱 OpenSSL をリンクする MSVC `cl`/`link` 直接ビルド）。

- 対象 PostgreSQL メジャーバージョン: `15`, `16`, `17`, `18`, `19`
- 実行時要件: スーパーユーザーで `CREATE EXTENSION sslutils;` を実行してください。作成時に `sslutils_owner` ロール（`pg_read_server_files` および `pg_write_server_files` 権限付与）が作成され、証明書・CRL 生成関数の実行権限は `sslutils_owner`（および存在する場合は `pem_agent`）に制限されます
- Windows 向け補足: 最小の Win32 互換パッチ（`patches/win32-msvc-compat.patch`）により `#include <sys/file.h>` を `#ifndef WIN32` でガードしています（`flock()` 本体は上流で既にガード済み）。PostgreSQL 同梱の `libssl` および `libcrypto` に対してリンクします
- インストール手順: `lib/sslutils.dll` と `share/extension/*` を PostgreSQL の該当ディレクトリに配置し、`CREATE EXTENSION sslutils;` を実行してください
- ライセンス: PostgreSQL License（[licenses/LICENSE](licenses/LICENSE)）
