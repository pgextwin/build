# pgextwin build

> 対訳: [English (`README.md`)](README.md) | ドキュメントハブ: `https://github.com/pgextwin/catalog/blob/main/site/ja/docs/index.md`（`https://pgextwin.github.io/catalog`）

## 1. 概要

`pgextwin` は、Windows `x64` 向けの PostgreSQL `15`–`19` 対応拡張機能をビルド・検証（既存 296 枠は再ビルド・再 Release を行わず、`pgextwin/catalog` repo ID `1512723737` 真正署名 grant と対になった 250 枠の凍結 legacy pin `1405931353` および 46 枠の `production-evidence-46.json` `observed-production` 例外で対応し、今後の更新ビルドから `pgextwin/build` repo ID `1512723678`・`refs/tags/<releaseTag>` タグ来歴へ移行）し、署名済みカタログ（`pgextwin.catalog.feed/v1`）と Windows CLI（`pgextwin` `1.0.0`、SHA-256 `a86f8fc14f0ca887b039afe87c82d57ea523be8a0730d2d2a002eb36c878fbbe`）を通じて配布するプロジェクトです。お使いの PostgreSQL メジャーバージョンに適合するパッケージを取得し、`pgextwin verify DIR` でオフライン検証した上で、明示指定の `pgextwin install --apply`（`--proof-dir DIR` 指定）または手動配置で導入してください。

## 2. クイック CLI 案内（CLI 1.0）

`pgextwin list`・`download`・`verify` および既定の `install`（ドライラン）は非侵襲であり、PostgreSQL 本体・Windows サービス・Windows レジストリ・外部設定ファイル・独自の `PGEXTWIN_*` 環境変数を変更しません。明示指定の `pgextwin install --apply` は、PostgreSQL 停止状態で中央ビルド ZIP 拡張の検証済み・ジャーナル付き Windows NTFS 適用を実行します。

```powershell
pgextwin --version
pgextwin list --origin central --pg 17 --arch x64
pgextwin download vector --origin central --pg 17 --arch x64 --output C:\pgextwin-staging\pg17_x64_run01
pgextwin verify C:\pgextwin-staging\pg17_x64_run01
```

コマンド仕様の詳細、`--all` 一括取得、`standalone` ツール、`--json` 出力については `https://github.com/pgextwin/catalog/blob/main/site/ja/docs/index.md`・`https://github.com/pgextwin/catalog/blob/main/site/ja/docs/quickstart.md`・`https://github.com/pgextwin/catalog/blob/main/site/ja/docs/cli-reference.md` または `pgextwin COMMAND --help` を参照してください。

## 3. 対象範囲と検証方針

- **中央ビルド対象**: Windows `x64`（PostgreSQL `15` / `16` / `17` / `18` / `19`。CLI のカタログ絞り込みは `--arch x64|x86|all` および数値 `--pg MAJOR` 未指定時の `standalone` ツールにも対応）。
- **自己完結型の検証証跡**: 完了した `pgextwin download` は完了レシートと署名済み `pgextwin.catalog.feed/v1` 証跡を `--output DIR` に書き出し、`pgextwin verify DIR` はアーキテクチャフィルタなしでディレクトリ全体をオフライン検証します。
- **上流プロジェクトとの関係**: 拡張機能本体の開発・保守は各上流プロジェクトが担い、`pgextwin` は上流ライセンスおよび第三者通知を保持したまま Windows 向けビルドと検証を提供します。

## 4. 関連ドキュメント

- **リリースノート**: [docs/releases/release-notes-ja.md](docs/releases/release-notes-ja.md)（公開リリースタグ・URL 未確定: `https://github.com/pgextwin/build/releases`）
- **コントリビューションガイド**: [CONTRIBUTING_ja.md](CONTRIBUTING_ja.md)
- **セキュリティ・サポート方針**: `SECURITY_ja.md`、`SUPPORT_ja.md`
- **ドキュメントハブ**: `https://github.com/pgextwin/catalog/blob/main/site/ja/docs/index.md`（`https://pgextwin.github.io/catalog`）
- **非収録一覧（29件）**: [カタログ非収録一覧](https://github.com/pgextwin/catalog/blob/main/README_ja.md#非収録)（[カタログサイト](https://pgextwin.github.io/catalog/ja/)）

## 5. ライセンスと第三者通知

`pgextwin` 独自のビルド用ツールおよび文書には PostgreSQL License（[LICENSE](LICENSE)）を適用します。第三者の拡張機能・同梱ライブラリ・上流由来パッチにはそれぞれのライセンス条件と表示が適用されます。詳細は [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) を参照してください。
