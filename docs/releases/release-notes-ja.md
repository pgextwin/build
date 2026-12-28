# pgextwin リリースノート（`v1.0.0` — `2026-12-28`）

> 対訳: [English (`release-notes-en.md`)](release-notes-en.md) | ドキュメントハブ: `https://github.com/pgextwin/catalog/blob/main/site/ja/docs/index.md`（`https://pgextwin.github.io/catalog`）

## 1. 主なハイライト

- **PostgreSQL Windows x64 ビルド**: PostgreSQL `15` / `16` / `17` / `18` / `19` 向けの再現可能な Windows `x64` 拡張機能ビルドおよびスモークテストを提供。
- **CLI `cli-v1.0.0`（CLI 1.0 契約）**: 署名済みカタログ（`pgextwin.catalog.feed/v1`）に対して `pgextwin list`、`pgextwin download`、`pgextwin verify`、`pgextwin --version`、`pgextwin COMMAND --help` を実行できる非侵襲 Windows 単体 CLI。
- **公開パッケージ範囲**: 63 拡張・296 組み合わせ。

## 2. 検証メタデータ

- **カタログ Web サイト**: `https://pgextwin.github.io/catalog`
- **CLI バイナリ URL**: `https://github.com/pgextwin/catalog/releases/download/cli-v1.0.0/pgextwin.exe`
- **CLI バイナリ SHA-256**: `a86f8fc14f0ca887b039afe87c82d57ea523be8a0730d2d2a002eb36c878fbbe`
- **署名済みカタログフィード（`pgextwin.catalog.feed/v1`）SHA-256**: `dfafe08bd54ad2a9d782521d86d7ad0b3bbb094d83b6b2386874c40b05e89fda`（署名済みフィード v1 確定時に投入）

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
- **変更履歴・バージョニング・非推奨化方針**: `../../CHANGELOG_ja.md`、`../VERSIONING_ja.md`、`../DEPRECATION_ja.md`
- **オフライン検証ガイド**: `https://github.com/pgextwin/catalog/blob/main/site/ja/docs/verify.md`
- **ドキュメントハブ**: `https://github.com/pgextwin/catalog/blob/main/site/ja/docs/index.md`（`https://pgextwin.github.io/catalog`）

## 5. ライセンスと第三者通知

`pgextwin` 独自のツールおよび文書には PostgreSQL License（[LICENSE](../../LICENSE)）を適用します。収録拡張機能・同梱ライブラリ・上流パッチにはそれぞれのライセンスおよび第三者通知が適用されます（[THIRD-PARTY-NOTICES.md](../../THIRD-PARTY-NOTICES.md)）。
