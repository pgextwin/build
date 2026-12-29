# pgextwin リリースノート（`v1.0.0` — `2026-12-28`）

> 対訳: [English (`release-notes-en.md`)](release-notes-en.md) | ドキュメントハブ: `https://github.com/pgextwin/catalog/blob/main/site/ja/docs/index.md`（`https://pgextwin.github.io/catalog`）

## 1. 主なハイライト

- **PostgreSQL Windows x64 ビルド**: PostgreSQL `15` / `16` / `17` / `18` / `19` 向けの再現可能な Windows `x64` 拡張機能ビルドおよびスモークテストを提供。
- **CLI `cli-v1.0.0`（バージョン `1.0.0`）**: 署名済みカタログ（`pgextwin.catalog.feed/v1`）に対して `pgextwin list`、`pgextwin download`、`pgextwin verify`、`pgextwin install`、`pgextwin --version`、`pgextwin COMMAND --help` を実行できる Windows 単体 CLI。
- **公開パッケージ範囲**: 63 拡張・296 組み合わせ。

## 2. 検証メタデータ

- **カタログ Web サイト**: `https://pgextwin.github.io/catalog`
- **CLI バイナリ URL**: `https://github.com/pgextwin/catalog/releases/download/cli-v1.0.0/pgextwin.exe`
- **CLI バイナリ SHA-256**: `bdef87b82d668cbb14696a26a7af1b03e27113c10eb478e080a8f3f09a8d72e9`
- **署名済みカタログフィード（`pgextwin.catalog.feed/v1`）SHA-256**: `dfafe08bd54ad2a9d782521d86d7ad0b3bbb094d83b6b2386874c40b05e89fda`（既存署名済み feed v1 を差し替えず維持。install grant は `pgextwin/catalog@main` repo ID `1512723737` HEAD `597896707d40dbbb8a0fa9aaf6b3a48de8753e9f` で署名）

## 3. クイック検証コマンド

`pgextwin` を取得し、`central` パッケージ（例: PostgreSQL `18` `x64` 向け `hypopg`）を新規の `--output DIR`（ASCII 英数字、`-`、`_` のみ。Windows 予約デバイス名不可）へステージングしてオフライン整合性を確認したうえで、`pgextwin install`（既定はドライラン。`--proof-dir DIR` と明示的な `--apply` 指定時に `pgextwin/catalog` repo ID `1512723737` の署名済み grant と、既存 250 枠の凍結 legacy pin（`1405931353`）・46 枠の `production-evidence-46.json` `observed-production` 例外・今後の更新ビルドの `1512723678` タグ来歴を検証し、`OWNERS.json` 管理下で配置）を実行します。

```powershell
pgextwin --version
pgextwin list --origin central --pg 18 --arch x64 --json
pgextwin download hypopg --origin central --pg 18 --arch x64 --output C:\pgextwin-staging\pg18_x64_hypopg --json
pgextwin verify C:\pgextwin-staging\pg18_x64_hypopg --json
pgextwin install hypopg --version 1.4.6 --revision 1 --pg-config "C:\Program Files\PostgreSQL\18\bin\pg_config.exe" --proof-dir C:\pgextwin-proofs\hypopg --json
pgextwin install hypopg --version 1.4.6 --revision 1 --pg-config "C:\Program Files\PostgreSQL\18\bin\pg_config.exe" --proof-dir C:\pgextwin-proofs\hypopg --apply --json
```

## 4. 関連ドキュメント

- **リポジトリ README**: [README_ja.md](../../README_ja.md)
- **コントリビューションガイド**: [CONTRIBUTING_ja.md](../../CONTRIBUTING_ja.md)
- **変更履歴・バージョニング・非推奨化方針**: `../../CHANGELOG_ja.md`、`../VERSIONING_ja.md`、`../DEPRECATION_ja.md`
- **インストールガイド**: `https://github.com/pgextwin/catalog/blob/main/site/ja/docs/install.md`
- **オフライン検証ガイド**: `https://github.com/pgextwin/catalog/blob/main/site/ja/docs/verify.md`
- **ドキュメントハブ**: `https://github.com/pgextwin/catalog/blob/main/site/ja/docs/index.md`（`https://pgextwin.github.io/catalog`）

## 5. ライセンスと第三者通知

`pgextwin` 独自のツールおよび文書には PostgreSQL License（[LICENSE](../../LICENSE)）を適用します。収録拡張機能・同梱ライブラリ・上流パッチにはそれぞれのライセンスおよび第三者通知が適用されます（[THIRD-PARTY-NOTICES.md](../../THIRD-PARTY-NOTICES.md)）。
