# pgextwin build

[English](README.md)

**pgextwin** は、Windows x64 版 PostgreSQL 15〜19 向けの拡張機能を 1 つの CLI で導入できるようにするプロジェクトです。**63 拡張機能・296 枠**（拡張機能 × PostgreSQL メジャーバージョン）を収録しており、上流から公式 Windows バイナリが公開されている場合はそれを取得し、ない場合は pgextwin がビルドして提供します。すべての収録バージョンで、バージョンごとのライセンス確認・署名検証・取得バイト列の整合性検証を行っています。このリポジトリ（`pgextwin/build`）では、pgextwin がビルドして提供する拡張のビルドレシピと Windows バイナリリリースを管理しています。

- **カタログサイト:** <https://pgextwin.github.io/catalog/ja/>
- **CLI v1.0.0 ダウンロード:** [pgextwin.exe](https://github.com/pgextwin/catalog/releases/download/cli-v1.0.0/pgextwin.exe)（同一リリースに `SHA256SUMS.txt` を掲載）
- **CLI ガイド:** <https://pgextwin.github.io/catalog/ja/cli.html>
- **ドキュメント一覧:** <https://pgextwin.github.io/catalog/ja/docs/index.html>

## PostgreSQL 利用者向け

通常の利用では、このリポジトリを取得したりビルドしたりする必要はありません。[カタログサイト](https://pgextwin.github.io/catalog/ja/) から始め、CLI を使って拡張機能のダウンロード・検証・インストールを行ってください。

### CLI の入手

GitHub Releases から `pgextwin.exe`（v1.0.0）を直接ダウンロードできます。

- バイナリ: <https://github.com/pgextwin/catalog/releases/download/cli-v1.0.0/pgextwin.exe>
- SHA-256: `a86f8fc14f0ca887b039afe87c82d57ea523be8a0730d2d2a002eb36c878fbbe`

### クイックスタート

```powershell
# PostgreSQL 17（Windows x64）向けの収録拡張機能を一覧表示
pgextwin list --origin central --pg 17 --arch x64

# 拡張機能パッケージを作業ディレクトリへダウンロード
pgextwin download vector --origin central --pg 17 --arch x64 --output C:\pgextwin-staging\pg17

# インストール前にダウンロード済みファイルをオフライン検証
pgextwin verify C:\pgextwin-staging\pg17
```

`pgextwin install` は既定で **dry-run** 動作となり、ファイルを書き換えずに適用内容を確認できます。PostgreSQL を停止したうえで `--apply`（`pgextwin install --apply`）を指定すると、検証済みインストールを実行します。詳しい使い方は [CLI ガイド](https://pgextwin.github.io/catalog/ja/cli.html) および [ドキュメント一覧](https://pgextwin.github.io/catalog/ja/docs/index.html) を参照してください。

### 拡張機能を探す

収録拡張 63 件・296 枠（PostgreSQL 15〜19）は [pgextwin カタログサイト](https://pgextwin.github.io/catalog/ja/) で検索・絞り込みできます。探している拡張機能が見当たらない場合は、[非収録一覧（29 件）](https://pgextwin.github.io/catalog/ja/not-included.html) で理由・最終確認日・公式リンクを確認してください。

### サポート

- **使い方の質問:** [カタログ Discussions](https://github.com/pgextwin/catalog/discussions)
- **不具合報告・機能要望:** [カタログ Issues](https://github.com/pgextwin/catalog/issues)
- **脆弱性報告:** リポジトリの **Security** タブにある GitHub Private Vulnerability Reporting から非公開で報告してください（[`SECURITY_ja.md`](SECURITY_ja.md) / [`SECURITY.md`](SECURITY.md)）。

## 拡張機能開発者・上流メンテナ向け

### ビルドレシピの構成とリリース

- [`extensions/`](extensions/): 拡張機能ごとのビルドレシピと設定
- [`variants/`](variants/): PostgreSQL バージョン固有のビルド設定
- [`metadata/`](metadata/): 共通の PostgreSQL バージョン定義
- [`schema/`](schema/): パッケージメタデータおよびテスト契約の JSON スキーマ
- [`scripts/`](scripts/): ビルド・パッケージング・SBOM 生成・検証用スクリプト

pgextwin がビルドして提供する拡張の Windows バイナリアーカイブは、拡張機能ごとに [GitHub Releases](https://github.com/pgextwin/build/releases) で公開しています。

### フィード・インストール許可情報・来歴証明

- **署名済みフィード（固定 URL）:** <https://pgextwin.github.io/catalog/feed/v1/current.json>
- **インストール許可情報（固定 URL）:** <https://pgextwin.github.io/catalog/grant/v1/current.json>

リリース成果物には SLSA/Sigstore による来歴証明（provenance attestation）を適用し、インストール前に署名済みインストール許可情報と照合して検証します。

- **既存 296 枠のうち 250 枠:** 凍結された旧ビルダー識別子（旧ビルドリポジトリ、現 `pgextwin/build-dev`・repo ID `1405931353`・ワークフロー `central-extension-attested.yml`・`refs/heads/main`）由来の来歴証明を保持しており、`pgextwin/catalog`（repo ID `1512723737`）の署名済みインストール許可情報と一致する場合にのみ受理されます。
- **既存 46 枠（11 拡張機能）:** アセット単位の来歴証明がない枠は、凍結された `production-evidence-46.json` に基づく `observed-production` 例外として受理されます。
- **今後の更新ビルド:** `pgextwin/build`（repo ID `1512723678`）のタグ ref（`refs/tags/<releaseTag>`）から来歴証明を発行し、上記例外から順次移行します。

### 互換性・収録方針・上流メンテナからの連絡窓口

- **非公式ビルドと上流との責務分担:** pgextwin の配布物は非公式ビルドです。拡張機能本体の保守は各上流プロジェクトが行っているため、Windows ビルド固有の問題は上流ではなく pgextwin 側へお寄せください。
- **収録・ライセンス方針:** 収録するすべてのバージョンについて、バージョン単位のライセンス確認・署名検証・取得バイト列の整合性検証を行います。公式 Windows バイナリが公開されている場合はそれを優先して取得し、ない場合に限り pgextwin でビルドします。
- **掲載内容の変更・掲載停止:** 上流メンテナの方で掲載内容の変更や削除をご希望の場合は、[カタログ Discussions](https://github.com/pgextwin/catalog/discussions) または [カタログ Issues](https://github.com/pgextwin/catalog/issues) よりご連絡ください。

### 関連ドキュメント

- [コントリビューションガイド](CONTRIBUTING_ja.md) · [セキュリティ方針](SECURITY_ja.md)（[`SECURITY.md`](SECURITY.md)） · [サポート方針](SUPPORT_ja.md)（[`SUPPORT.md`](SUPPORT.md)） · [リリースノート](docs/releases/release-notes-ja.md) · [第三者通知](THIRD-PARTY-NOTICES.md)

## ライセンス

- **pgextwin のビルドツール・ドキュメント:** [PostgreSQL License](LICENSE)
- **各拡張機能および同梱物:** 配布される各拡張機能には、それぞれの上流ライセンスと著作権表示が適用されます。詳細は [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md) を参照してください。
