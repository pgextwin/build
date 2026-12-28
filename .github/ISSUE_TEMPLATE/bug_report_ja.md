# バグ報告 — pgextwin

> 対訳: [English (`bug_report_en.md`)](bug_report_en.md) | ドキュメントハブ: `https://github.com/pgextwin/catalog/blob/main/site/ja/docs/index.md`（`https://pgextwin.github.io/catalog`）  
> **セキュリティ注意**: セキュリティ脆弱性はここへ投稿せず、`SECURITY_ja.md` に従い GitHub Private Vulnerability Reporting からご報告ください（個人メールは非公開・初回応答は7日以内のベストエフォート）。起票前に `https://github.com/pgextwin/catalog/blob/main/site/ja/docs/troubleshooting.md`、`SUPPORT_ja.md`、および GitHub Discussions をご確認ください。

## 1. 概要

ビルド・パッケージ・CLI・`pgextwin.catalog.feed/v1` カタログに関する不具合の要約。

## 2. 環境

- Windows のバージョンおよびアーキテクチャ（`x64` / `x86`）
- PostgreSQL のメジャー・マイナーバージョン（`15` / `16` / `17` / `18` / `19`）
- `pgextwin --version`（`cli-v1.0.0`、該当する場合）
- 拡張機能名・バージョン・origin（`central` / `external` / `standalone`）

## 3. 再現手順・検証状況

1. 実行した正確なコマンド（`pgextwin list` / `pgextwin download` / `pgextwin verify` / `CREATE EXTENSION ...`）
2. 発生したエラー出力と終了コード
3. 期待した動作
4. `pgextwin verify DIR --json` は通過しましたか？（`はい` / `いいえ` / `該当なし`）

## 4. 関連ドキュメント

- **機能要望・PR テンプレート**: [feature_request_ja.md](feature_request_ja.md)、[../PULL_REQUEST_TEMPLATE_ja.md](../PULL_REQUEST_TEMPLATE_ja.md)
- **行動規範・サポート**: [../../CODE_OF_CONDUCT_ja.md](../../CODE_OF_CONDUCT_ja.md)、`SUPPORT_ja.md`、`SECURITY_ja.md`
