# pgextwin build への貢献ガイド

> 対訳: [English (`CONTRIBUTING.md`)](CONTRIBUTING.md) | ドキュメントハブ: `https://github.com/pgextwin/catalog/blob/main/site/ja/docs/index.md`（`https://pgextwin.github.io/catalog`）

## 1. 概要

`pgextwin` への関心をお寄せいただきありがとうございます。本リポジトリは、署名済みカタログ（`pgextwin.catalog.feed/v1`）および非侵襲 CLI（`list` / `download` / `verify` / `--version` / `COMMAND --help`）を通じて配布する Windows `x64` 向け PostgreSQL `15`–`19` 拡張機能の再現可能なビルドとスモークテストを管理します。

## 2. すべての貢献における必須要件

1. **ライセンスおよび第三者通知の確認**:
   - `pgextwin` 独自のビルド用ツールおよび文書には PostgreSQL License（[LICENSE](LICENSE)）を適用します。
   - 第三者の拡張機能・同梱ライブラリ・上流由来パッチを追加・更新する場合は、`extensions/<name>/licenses/` に検証済みライセンスファイルを配置し、必要な表示を [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) に反映してください。
   - ライセンス条件や同梱依存物の通知を確認できないパッケージは収録できません。
2. **上流ピンの明示と差分の透明化**:
   - `extensions/<name>/extension.json` に対象となる上流タグまたはコミット SHA を明示してください。
   - Windows `x64` / MSVC 互換パッチは最小限にとどめ、`extensions/<name>/patches/` 配下に分離したうえで、変更理由と上流との差分を明記してください。
3. **再現可能な Windows x64 ビルドとスモークテスト**:
   - 対象 PostgreSQL メジャーバージョン（`15`–`19`）に対する `extensions/<name>/tests/smoke-test.ps1` および `test-contract.json` を整備してください。
   - 未固定の外部取得やローカル固有パスの混入がないことを確認してください。

## 3. プルリクエストの流れ

1. 新規拡張の追加やパッケージ規約の変更を行う前に、`https://github.com/pgextwin/build/issues`で Issue テンプレート（`bug_report_ja.md` / `feature_request_ja.md`）を用いて方針を相談してください。
2. `PULL_REQUEST_TEMPLATE_ja.md` に沿って、対象拡張・対応 PostgreSQL バージョン（`15`–`19`）・ライセンス確認状況・上流差分の概要を明記したプルリクエストを提出してください。
3. すべての Issue・レビュー・議論では `CODE_OF_CONDUCT_ja.md` を遵守してください。

## 4. セキュリティ報告とサポートの境界

- **セキュリティ脆弱性は公開 Issue やプルリクエストに投稿しないでください**: `SECURITY_ja.md` の非公開経路を利用してください。
- **一般的な利用相談・トラブルシューティング**: `SUPPORT_ja.md`、`https://github.com/pgextwin/catalog/blob/main/site/ja/docs/faq.md`、`https://github.com/pgextwin/catalog/blob/main/site/ja/docs/troubleshooting.md` を参照してください。

## 5. 関連ドキュメント

- **リポジトリ README**: [README_ja.md](README_ja.md)
- **リリースノート**: [docs/releases/release-notes-ja.md](docs/releases/release-notes-ja.md)
- **ドキュメントハブ**: `https://github.com/pgextwin/catalog/blob/main/site/ja/docs/index.md`（`https://pgextwin.github.io/catalog`）
