# 非推奨・サポート終了方針（Deprecation Policy）— pgextwin

> 対訳: [English (`DEPRECATION.md`)](DEPRECATION.md) | ドキュメントハブ: `https://github.com/pgextwin/catalog/blob/main/site/ja/docs/index.md`（`https://pgextwin.github.io/catalog`）

## 1. PostgreSQL メジャーバージョンのライフサイクル

- `pgextwin` は `pgextwin.catalog.feed/v1` 契約のもと、対応中の PostgreSQL メジャーバージョン（`15` / `16` / `17` / `18` / `19`）向けに Windows 拡張パッケージをビルド・検証します。
- 上流 PostgreSQL Global Development Group のサポート終了（EOL）を迎えたメジャーバージョンについては、90日間の事前告知期間（セキュリティ緊急時を除く）を経て新規ビルドの提供を終了します。

## 2. 上流拡張機能の廃止・ライセンス変更時の扱い

- 上流プロジェクトが廃止・アーカイブされた場合や、ライセンス／再配布条件の変更によりクリーンな Windows バイナリ配布の根拠を維持できなくなった場合は、収録対象から外し、事実に基づく理由と公式参照先をカタログ内の「非収録」一覧（`https://github.com/pgextwin/catalog/blob/main/docs/website/website-copy-ja.md` 参照）へ明記します。

## 3. CLI オプション・フィード形式の非推奨化

- 非推奨となる CLI オプション（検証済みコマンド面 `pgextwin list` / `pgextwin download` / `pgextwin verify` / `pgextwin --version` / `pgextwin COMMAND --help` の範囲）やカタログフィードスキーマ版（`pgextwin.catalog.feed/v1`）は、[VERSIONING_ja.md](VERSIONING_ja.md) に従い次期メジャー版で削除する前に少なくとも90日前（セキュリティ緊急時を除く）に [../CHANGELOG_ja.md](../CHANGELOG_ja.md) および [releases/release-notes-ja.md](releases/release-notes-ja.md) で告知します。

## 4. 公開済みアーカイブの保全と緊急取り下げ

- 公開済みの SHA-256 ダイジェストやリリース記録を無断で書き換えることはしません。
- 確認済みのセキュリティ脆弱性（[../SECURITY_ja.md](../SECURITY_ja.md) に基づく対応）またはライセンス上の不備により緊急取り下げが必要な場合は、取り下げの事実と根拠を [../CHANGELOG_ja.md](../CHANGELOG_ja.md) およびカタログメタデータに明示的に記録します。

## 5. 関連文書

- **関連ライフサイクル文書**: [../CHANGELOG_ja.md](../CHANGELOG_ja.md) | [VERSIONING_ja.md](VERSIONING_ja.md)
- **リポジトリ・ポリシー文書**: [../README_ja.md](../README_ja.md) | [releases/release-notes-ja.md](releases/release-notes-ja.md) | [../SECURITY_ja.md](../SECURITY_ja.md) | [../SUPPORT_ja.md](../SUPPORT_ja.md) | `https://github.com/pgextwin/catalog/blob/main/site/ja/docs/index.md` | `https://github.com/pgextwin/catalog/blob/main/docs/website/website-copy-ja.md` | `https://github.com/pgextwin/catalog/blob/main/site/ja/docs/terms.md`
