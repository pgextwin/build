# plpgsql_check

[English](README.md) | 日本語

[okbob/plpgsql_check](https://github.com/okbob/plpgsql_check)（タグ `v2.12.2`、バージョン `2.12.2`、ピン留めコミット `fe945c992c945635c12f31920771ff27fcc39cae`、SQL `default_version` `2.12`、MSVC x64 を用いた Meson 1.8.3 / Ninja 1.11.1.4 でビルドする DLL + SQL 拡張機能）の pgextwin 中央 Windows x64 定義です。これは非公式の Windows ビルドであり、上流プロジェクトはこの拡張機能の Windows バイナリを公開していません。

- 対象 PostgreSQL メジャーバージョン: `15`、`16`、`17`、`18`、`19`
- ビルド: ピン留めコミット向けのチェックイン済みエクスポート監査（SQL 呼び出し可能な C 関数 25 件、それらの `pg_finfo_` 25 件、`Pg_magic_func`、`_PG_init`、監査済みプロファイラー共有メモリフック2件の計54エクスポート）を備えた Meson アダプター（`adapter.ps1`）を使用します。アダプターは `pgextwin.exports.def` を生成し、使い捨てのソース複製内の上流 Meson `shared_module(...)` ブロックに `vs_module_defs` を挿入します。PostgreSQL 19 は `-Dc_std=c11` を指定してビルドします。既存のプロファイラー共有メモリサイズ補正もその使い捨て複製内だけに適用します。永続的なソースパッチは適用しません。
- 実行時要件: `CREATE EXTENSION plpgsql_check` および `plpgsql_check_function` の利用には不要です。事前ロードが必要なプロファイラーおよびトレーサー機能については、上流ドキュメントを参照してください。
- 使用方法: `CREATE EXTENSION plpgsql_check;` を実行した後、たとえば `SELECT * FROM plpgsql_check_function('my_function()'::regprocedure);` を実行します。
- ライセンス: [licenses/LICENSE](licenses/LICENSE) を参照してください（ピン留めされた上流 `LICENSE` とバイト同一の MIT ライセンス文面。上流 `META.json` の `bsd` 表記とは一致しません）。
- 上流ドキュメント: [okbob/plpgsql_check](https://github.com/okbob/plpgsql_check)（上流の `README.md` はパッケージ内に `UPSTREAM-README.md` として同梱されます）
