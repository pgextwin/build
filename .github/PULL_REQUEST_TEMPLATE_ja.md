# Pull Request テンプレート — 日本語

> 対訳: [English (`PULL_REQUEST_TEMPLATE.md`)](PULL_REQUEST_TEMPLATE.md) | ドキュメントハブ: `https://github.com/pgextwin/catalog/blob/main/site/ja/docs/index.md`（`https://pgextwin.github.io/catalog`）

## 1. 変更概要

変更内容を簡潔に記述し、関連する Issue（[ISSUE_TEMPLATE/bug_report_ja.md](ISSUE_TEMPLATE/bug_report_ja.md)・[ISSUE_TEMPLATE/feature_request_ja.md](ISSUE_TEMPLATE/feature_request_ja.md) 参照）をリンクしてください。

## 2. 対象範囲

- [ ] `pgextwin/build`（拡張機能レシピ／Windows `x64` パッチ／ワークフロー／スモークテスト）
- [ ] `pgextwin/catalog`（CLI 1.0／署名済み `pgextwin.catalog.feed/v1` ツール／日英 Web サイト／ドキュメント）

## 3. 必須チェックリスト

- [ ] ライセンスファイルと第三者通知を確認・同梱している（`pgextwin` 独自ファイルは PostgreSQL License、上流条件を保持。詳細は `CONTRIBUTING_ja.md`）。
- [ ] 上流タグ／コミットピンおよび Windows `x64` 互換パッチを明示している。
- [ ] 影響する PostgreSQL メジャーバージョン（`15`–`19`）または CLI 1.0 コマンド（`pgextwin list` / `pgextwin download` / `pgextwin verify` / `pgextwin --version` / `pgextwin COMMAND --help`）のローカルテスト／スモークテストが通過している。
- [ ] 未確認の URL・SHA-256 ハッシュ・認証情報・ローカル固有パスを混入させていない。
- [ ] セキュリティ脆弱性を本 PR に含めていない（`SECURITY_ja.md` に従うこと）。
- [ ] [../CODE_OF_CONDUCT_ja.md](../CODE_OF_CONDUCT_ja.md) を遵守している。

## 4. 関連ドキュメント

- **行動規範・Issue テンプレート**: [../CODE_OF_CONDUCT_ja.md](../CODE_OF_CONDUCT_ja.md)、[ISSUE_TEMPLATE/bug_report_ja.md](ISSUE_TEMPLATE/bug_report_ja.md)、[ISSUE_TEMPLATE/feature_request_ja.md](ISSUE_TEMPLATE/feature_request_ja.md)
- **リポジトリ README・貢献ガイド**: `README_ja.md`、`CONTRIBUTING_ja.md`、`SECURITY_ja.md`
- **ドキュメントハブ**: `https://github.com/pgextwin/catalog/blob/main/site/ja/docs/index.md`（`https://pgextwin.github.io/catalog`）
