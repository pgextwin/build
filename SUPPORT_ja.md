# サポート案内 — pgextwin build

> 対訳: [English (`SUPPORT.md`)](SUPPORT.md) | ドキュメントハブ: `https://github.com/pgextwin/catalog/blob/main/site/ja/docs/index.md`（`https://pgextwin.github.io/catalog`）

## 1. 問い合わせ先

- **ドキュメントハブ・FAQ・トラブルシューティング**: `https://github.com/pgextwin/catalog/blob/main/site/ja/docs/index.md`、`https://github.com/pgextwin/catalog/blob/main/site/ja/docs/faq.md`、`https://github.com/pgextwin/catalog/blob/main/site/ja/docs/troubleshooting.md`（`https://pgextwin.github.io/catalog`）
- **ビルド・Windows x64 パッケージ不具合**: `https://github.com/pgextwin/build/issues`
- **質問・コミュニティディスカッション**: `https://github.com/pgextwin/catalog/discussions`（GitHub Discussions・Phase B切替時に有効化、個人メールは非公開）
- **CLI・署名済みカタログフィード（`pgextwin.catalog.feed/v1`）の問題**: `https://github.com/pgextwin/catalog/issues`

## 2. 問い合わせ時に添えていただきたい情報

Windows 向けパッケージ・読み込みエラー・`pgextwin install` 復旧の調査を円滑に進めるため、以下をご記載ください:

1. Windows のバージョンおよびアーキテクチャ（`x64` / `x86`）
2. PostgreSQL のメジャー・マイナーバージョン（`15`–`19`）
3. 拡張機能名・パッケージバージョン・パッケージの SHA-256
4. CLI を使用した場合: `pgextwin --version`（`cli-v1.0.0` / `1.0.0`）、`pgextwin verify DIR --json`、および `install` 失敗時はドライラン `pgextwin install ... --json` の終了／エラーコード・`<PGROOT>\.pgextwin-install\JOURNAL.json` / `pending` の有無・秘密情報を含まない `OWNERS.json` 概要（切り戻し・再実行可否は [トラブルシューティング](https://github.com/pgextwin/catalog/blob/main/site/ja/docs/troubleshooting.md) 参照）
5. 発生したエラーメッセージまたは `CREATE EXTENSION` の出力全文

## 3. 対応範囲の境界

- **上流拡張機能本体の仕様・不具合**: SQL 機能に関する質問や上流コード固有の不具合は、各上流プロジェクトのリポジトリへお問い合わせください。
- **セキュリティ脆弱性**: 公開 Issue には投稿せず、[SECURITY_ja.md](SECURITY_ja.md) に従ってください。

## 4. 関連ドキュメント

- **セキュリティポリシー**: [SECURITY_ja.md](SECURITY_ja.md)
- **Web サイト紹介コピー**: `https://github.com/pgextwin/catalog/blob/main/docs/website/website-copy-ja.md`
- **リポジトリ README・貢献ガイド**: [README_ja.md](README_ja.md)、[CONTRIBUTING_ja.md](CONTRIBUTING_ja.md)
- **ドキュメントハブ**: `https://github.com/pgextwin/catalog/blob/main/site/ja/docs/index.md`
