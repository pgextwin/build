# pgextwin リリースノート（`{{RELEASE_TAG}}` — `{{RELEASE_DATE}}`）

> 対訳: [English (`release-notes-en.md`)](release-notes-en.md) | ドキュメントハブ: `docs-hub-ja.md`（`https://pgextwin.github.io/catalog`）

## 1. 主なハイライト

- **PostgreSQL Windows x64 ビルド**: PostgreSQL `15` / `16` / `17` / `18` / `19` 向けの再現可能な Windows `x64` 拡張機能ビルドおよびスモークテストを提供。
- **CLI `{{CLI_RELEASE_TAG}}`（CLI 1.0 契約）**: 署名済みカタログ（`pgextwin.catalog.feed/v1`）に対して `pgextwin list`、`pgextwin download`、`pgextwin verify`、`pgextwin --version`、`pgextwin COMMAND --help` を実行できる非侵襲 Windows 単体 CLI。
- **公開パッケージ範囲（候補在庫値を仮適用済み・正式公開時に確定値へ差替）**: 63 拡張・296 組み合わせ（PR #1577 / PR #1578 の候補実測値 — 候補値であり正式公開時の最終確定数ではありません。一括切替時の署名済みフィード v1 確定値へ差し替えます）。

## 2. 検証メタデータ（正式公開時のみ記入）

- **カタログ Web サイト**: `https://pgextwin.github.io/catalog`
- **CLI バイナリ URL**: `{{CLI_EXE_URL}}`（CLI 1.0 確定時に投入）
- **CLI バイナリ SHA-256（候補値を仮適用済み・正式公開時に確定値へ差替）**: 候補ビルド SHA-256 `ff25d23ee9c50babd55fe0d0e7708d4ae5368eaf77bb98711e65914764dd0863`（HEAD `9db2ef3` / Run `52164260529` — 候補値であり正式 Release 値ではありません。正式 CLI 1.0 公開時に正式署名済み SHA-256 へ差し替えます）
- **署名済みカタログフィード（`pgextwin.catalog.feed/v1`）SHA-256**: `{{SIGNED_CATALOG_SHA256}}`（署名済みフィード v1 確定時に投入）

## 3. クイック検証コマンド

`pgextwin` を取得し、新規の `--output DIR`（ASCII 英数字、`-`、`_` のみ。Windows 予約デバイス名不可）へステージングしたうえで、オフライン整合性を確認します。

```powershell
pgextwin --version
pgextwin list --origin central --pg 17 --arch x64 --json
pgextwin download postgis --origin central --pg 17 --arch x64 --output C:\pgextwin-staging\pg17_x64_release --json
pgextwin verify C:\pgextwin-staging\pg17_x64_release --json
```

## 4. 関連ドキュメント

- **リポジトリ README**: [README_ja.md](../../README_ja.md)
- **コントリビューションガイド**: [CONTRIBUTING_ja.md](../../CONTRIBUTING_ja.md)
- **変更履歴・バージョニング・非推奨化方針**: `CHANGELOG_ja.md`、`VERSIONING_ja.md`、`DEPRECATION_ja.md`
- **オフライン検証ガイド**: `verify-ja.md`
- **ドキュメントハブ**: `docs-hub-ja.md`（`https://pgextwin.github.io/catalog`）

## 5. ライセンスと第三者通知

`pgextwin` 独自のツールおよび文書には PostgreSQL License（[LICENSE](../../LICENSE)）を適用します。収録拡張機能・同梱ライブラリ・上流パッチにはそれぞれのライセンスおよび第三者通知が適用されます（[THIRD-PARTY-NOTICES.md](../../THIRD-PARTY-NOTICES.md)）。
