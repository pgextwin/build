# 変更履歴（Changelog）— pgextwin

> 対訳: [English (`CHANGELOG.md`)](CHANGELOG.md) | ドキュメントハブ: `https://pgextwin.github.io/catalog`（`site/ja/docs/index.md`）

## 1. 記載形式および対象範囲

`pgextwin` リポジトリ（`pgextwin/build` および `pgextwin/catalog`）における主な変更を本変更履歴に記録します。記載形式は Keep a Changelog 1.1.0 規約および [バージョニング方針](docs/VERSIONING_ja.md) に準拠し、非推奨化告知は [非推奨・サポート終了方針](docs/DEPRECATION_ja.md)（90日前告知・セキュリティ緊急時例外）に従います。

## 2. [Unreleased]

### Added
- `pgextwin/build`（Windows 向け PostgreSQL 15〜19 拡張レシピ・アダプタ・スモークテスト・上流ライセンスおよび第三者通知）および `pgextwin/catalog`（`pgextwin.catalog.feed/v1` 向け署名付きカタログツール・検証済み CLI 1.0 契約・日英ドキュメント）の 2 リポジトリ構成。
- 審査済み非収録 29 件の確認状況と公式参照先の別掲ドキュメント（詳細は `https://github.com/pgextwin/catalog/blob/main/docs/website/website-copy-ja.md` を参照）。
- 一括正式公開に合わせた運用・サポート方針の整備（廃止告知 90 日前・セキュリティ緊急時例外、個人メール非公開による GitHub Private Vulnerability Reporting への脆弱性報告集約と 7 日以内のベストエフォート初回応答、GitHub Discussions によるコミュニティ窓口、プライバシー方針上の Google Analytics 4（GA4）利用明記）。

## 3. [`v1.0.0`] — `2026-12-28`

### Added
- `pgextwin/build` および `pgextwin/catalog` リポジトリの一括初回公開リリース（正式切替日 `2026-12-28`）。
- 検証済み CLI 1.0 契約（`pgextwin list`、`pgextwin download`、`pgextwin verify`、`pgextwin --version`、`pgextwin COMMAND --help`）と署名付き `pgextwin.catalog.feed/v1` 証明・ローカル SHA-256 検証を備えた単体 Windows CLI `1.0.0`。
- 日英バイリンガルカタログ Web サイト（`https://pgextwin.github.io/catalog`）の公開、ならびに GitHub Discussions および GitHub Private Vulnerability Reporting の有効化。

## 4. 関連文書

- **関連ライフサイクル文書**: [docs/VERSIONING_ja.md](docs/VERSIONING_ja.md) | [docs/DEPRECATION_ja.md](docs/DEPRECATION_ja.md)
- **リポジトリ・ポリシー文書**: [README_ja.md](README_ja.md) | [docs/releases/release-notes-ja.md](docs/releases/release-notes-ja.md) | [CONTRIBUTING_ja.md](CONTRIBUTING_ja.md) | [SECURITY_ja.md](SECURITY_ja.md) | [SUPPORT_ja.md](SUPPORT_ja.md) | [CODE_OF_CONDUCT_ja.md](CODE_OF_CONDUCT_ja.md) | `https://github.com/pgextwin/catalog/blob/main/site/ja/docs/index.md` | `https://github.com/pgextwin/catalog/blob/main/site/ja/docs/privacy.md` | `https://github.com/pgextwin/catalog/blob/main/site/ja/docs/terms.md`
