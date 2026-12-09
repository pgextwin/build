# http

[English](README.md) | 日本語

[pramsey/pgsql-http](https://github.com/pramsey/pgsql-http)（`v1.7.2`、バージョン `1.7.2`、SQL `default_version` `1.7`、Windows Schannel TLS 対応の `curl/curl` `8.24.0` を静的リンクし直接 MSVC `cl`/`link` アダプターでビルドする HTTP クライアント DLL + SQL 拡張機能）の pgextwin 中央 Windows x64 定義です。

- 対象 PostgreSQL メジャーバージョン: `15`、`16`、`17`、`18`、`19`
- 互換性パッチ: [patches/win32-msvc-compat.patch](patches/win32-msvc-compat.patch)（`_MSC_VER` 環境向けに POSIX `<regex.h>` 依存のヘッダー行パーサーを同等の C 実装へ置換し、`strcasecmp`/`strncasecmp` 定義と PG 16〜19 MSVC 向け `PGDLLEXPORT` 前方宣言を補完）
- 導入手順: `lib/http.dll` と `share/extension/*` を PostgreSQL の各ディレクトリに配置し、`CREATE EXTENSION http;` を実行してください（`shared_preload_libraries` や外部 `libcurl` DLL の追加配置は不要です）
- ライセンス: MIT（`pgsql-http`: [licenses/LICENSE](licenses/LICENSE)、`libcurl` `8.24.0`: [licenses/LICENSE-curl](licenses/LICENSE-curl)）
