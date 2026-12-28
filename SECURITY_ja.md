# セキュリティポリシー — pgextwin build

> 対訳: [English (`SECURITY.md`)](SECURITY.md) | ドキュメントハブ: `https://github.com/pgextwin/catalog/blob/main/site/ja/docs/index.md`（`https://pgextwin.github.io/catalog`）

## 1. 脆弱性の報告方法（非公開経路のみ）

**セキュリティ脆弱性を公開 GitHub Issue やプルリクエストで報告しないでください。**

本プロジェクトでは個人のメールアドレスを公開していません。脆弱性を発見した場合は、GitHub Private Vulnerability Reporting から非公開でご報告ください:

- **GitHub Private Vulnerability Reporting**: `https://github.com/pgextwin/catalog/security/advisories/new`
- **個人メール非公開方針**: 個人メールアドレスは公開せず、非公開の脆弱性報告はすべて GitHub Private Vulnerability Reporting へ集約します。

報告時は、対象の拡張機能またはワークフローファイル、PostgreSQL メジャーバージョン（`15`–`19`）、再現手順、関連する SHA-256 チェックサム、`pgextwin --version`、`pgextwin verify DIR --json` の検証結果を添えてください。

## 2. 対象範囲

- **`pgextwin/build` の対象**: Windows `x64` 向けビルドスクリプト、GitHub Actions ワークフロー、パッケージ化処理、Windows 互換パッチ、チェックサムおよび来歴生成処理。
- **カタログ・CLI の問題**: `pgextwin.exe`、署名済み `pgextwin.catalog.feed/v1` フィード、Web サイト資産に関する問題は `pgextwin/catalog` へご報告ください。
- **上流拡張機能本体の脆弱性**: 上流プロジェクト本体に起因する脆弱性は、各上流プロジェクトのメンテナーへも直接ご報告ください。

## 3. 対応方針

メンテナーは7日以内のベストエフォートを目安に初回受領確認を行い、修正と公開調整を進めます。一般的な廃止告知期間（90日・セキュリティ緊急時を除く）は `docs/DEPRECATION_ja.md` を参照してください。

## 4. 関連ドキュメント

- **サポート案内**: [SUPPORT_ja.md](SUPPORT_ja.md)
- **Web サイト紹介コピー**: `https://github.com/pgextwin/catalog/blob/main/docs/website/website-copy-ja.md`
- **リポジトリ README・貢献ガイド**: [README_ja.md](README_ja.md)、[CONTRIBUTING_ja.md](CONTRIBUTING_ja.md)
- **ドキュメントハブ**: `https://github.com/pgextwin/catalog/blob/main/site/ja/docs/index.md`（`https://pgextwin.github.io/catalog`）
