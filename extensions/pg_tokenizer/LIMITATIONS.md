# pg_tokenizer 0.1.1 Build Limitations / ビルドの制限事項

## Limitations (English)

- **PostgreSQL versions:** This Windows x64 build of `pg_tokenizer` 0.1.1 supports PostgreSQL 15–18. PostgreSQL 19 is not supported because upstream pins `pgrx =0.16.1` and defines no `pg19` Cargo feature.
- **Removed built-in models (`gemma2b`, `wiki_tocken`):** Upstream embeds four built-in models, but this build removes `gemma2b` (from `google/gemma-2b`, under the Gemma Terms of Use requiring downstream flow-down) and `wiki_tocken` (trained on WikiText-103, with unconfirmed provenance and license). These names are no longer reserved built-in names: you may register your own models under them, and referencing `model = "gemma2b"` or `model = "wiki_tocken"` fails with `"Model not found"` unless you do so.
- **Remaining built-in models and features:** `bert_base_uncased` (Apache-2.0) and `llmlingua2` (MIT, preloaded by default) remain built in. The English text analyzer, Jieba Chinese segmentation, ngram filter, custom stopwords/synonyms, and custom corpus models remain available.
- **Custom Hugging Face models:** `tokenizer_catalog.create_huggingface_model(name, config)` accepts the contents of `tokenizer.json` as text in `config` and performs no network downloads. You must obtain the file yourself and comply with its license and terms (for example, the Gemma Terms of Use apply to you directly if you obtain a Gemma tokenizer).
- **Lindera dictionaries:** Built-in Lindera dictionaries (e.g., `ipadic`) are not embedded; external Lindera dictionary paths remain supported.
- **Preloading and Windows behavior:** `shared_preload_libraries = 'pg_tokenizer'` is required. On Windows, preloaded models and Jieba load per backend process.

## 制限事項（日本語）

- **対応 PostgreSQL バージョン:** 本 `pg_tokenizer` 0.1.1 の Windows x64 向けビルドは PostgreSQL 15〜18 に対応します。上流が `pgrx =0.16.1` に固定しており `pg19` Cargo feature を定義していないため、PostgreSQL 19 は非対応です。
- **除外された組み込みモデル（`gemma2b`・`wiki_tocken`）:** 上流は 4 つの組み込みモデルを内蔵していますが、本ビルドでは `gemma2b`（`google/gemma-2b` 由来。下流への条件引き継ぎを求める Gemma Terms of Use の対象）および `wiki_tocken`（WikiText-103 で学習。来歴・ライセンス未確認）を除外しています。これらの名前は組み込み予約名ではなくなっているため、同じ名前で独自モデルを登録できます。独自にモデルを登録しない限り、`model = "gemma2b"` または `model = "wiki_tocken"` の参照は `"Model not found"` で失敗します。
- **引き続き利用可能な組み込みモデルと機能:** 組み込みモデルとして `bert_base_uncased`（Apache-2.0）および `llmlingua2`（MIT、既定でプリロード）が残ります。英語テキストアナライザー、Jieba 中国語分かち書き、ngram フィルター、カスタムストップワード／同義語、カスタムコーパスモデルも引き続き利用できます。
- **独自 Hugging Face モデル:** `tokenizer_catalog.create_huggingface_model(name, config)` は、`config` に `tokenizer.json` の内容をテキストとして受け取り、ネットワークからのダウンロードは行いません。ファイルは利用者自身で入手し、そのライセンスおよび利用規約を遵守する必要があります（例: Gemma トークナイザーを自身で入手した場合、Gemma Terms of Use が直接適用されます）。
- **Lindera 辞書:** Lindera の組み込み辞書（`ipadic` など）は内蔵していません。外部の Lindera 辞書パスの指定は引き続きサポートされます。
- **プリロードと Windows での動作:** `shared_preload_libraries = 'pg_tokenizer'` が必須です。Windows では、プリロードされたモデルと Jieba はバックエンドプロセスごとに読み込まれます。
