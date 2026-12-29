pg_similarity 1.0 - unofficial Windows x64 build by pgextwin
(not an official upstream release)

Upstream: eulerto/pg_similarity
Upstream ref: master (not the pg_similarity_1_0 tag)
Upstream commit: 3a3ac5f5aaadce22d0dc303475f73ba90dfcd7a6
Upstream tree: 2e25284cff67a53c7a5c3b475c715cc4f7353640
PostgreSQL: PostgreSQL 15.20 (major 15)
Architecture: Windows x64
License: BSD-3-Clause; see COPYRIGHT for the full text.

pgextwin patch applied on top of the upstream commit:
patches/0001-qgram-empty-short-and-gin-index-consistency.patch (also included in this ZIP). It fixes qgram on
empty/one-character strings and GIN index/sequential scan agreement;
see patches/0001-qgram-empty-short-and-gin-index-consistency.patch bundled in this package for full diff details.
Existing gin_similarity_ops indexes built with an unpatched build must
be REINDEXed.

Known limitation: Tokenization in this build is case-sensitive:
although the upstream README states that tokens are lowercase,
PGS_IGNORE_CASE never reaches tokenizer.c, so uppercase and lowercase
forms do not match each other (block('EULER', 'euler') = 0). By
upstream design, non-ASCII input is tokenized byte by byte (UTF-8),
where identical strings score 1 and qgram returns 0.4 for single
differing Japanese characters. This behavior is documented as a known
limitation of this package.

pg_similarity 1.0 - pgextwin による非公式 Windows x64 パッケージ
（上流の公式リリースではありません）

上流リポジトリ: eulerto/pg_similarity
上流参照: master（pg_similarity_1_0 タグではありません）
上流コミット: 3a3ac5f5aaadce22d0dc303475f73ba90dfcd7a6
上流ツリー: 2e25284cff67a53c7a5c3b475c715cc4f7353640
対象 PostgreSQL: PostgreSQL 15〜19（Windows x64、各メジャー別パッケージを提供）
アーキテクチャ: Windows x64
ライセンス: BSD-3-Clause（全文は同梱の COPYRIGHT を参照してください）

上流コミットに対して適用している pgextwin パッチ:
patches/0001-qgram-empty-short-and-gin-index-consistency.patch（本 ZIP に同梱）。
空文字および 1 文字入力時の qgram 処理と、GIN インデックススキャンおよびシーケンシャルスキャンの結果一致を修正しています。差分の詳細は同梱の patches/0001-qgram-empty-short-and-gin-index-consistency.patch を参照してください。
未パッチ版で作成した既存の gin_similarity_ops インデックスは REINDEX が必要です。

既知の制約: 本パッケージのトークン化は大文字・小文字を区別します。上流 README にはトークンが小文字化されると記載されていますが、PGS_IGNORE_CASE が tokenizer.c に到達しないため、大文字と小文字は一致しません（block('EULER', 'euler') = 0）。また上流設計により、非 ASCII 文字列は UTF-8 バイト単位でトークン化され、同一文字列のスコアは 1、異なる日本語 1 文字同士の qgram は 0.4 となります。本動作は本パッケージの既知の制約として明記します。