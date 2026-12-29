\encoding UTF8
CREATE EXTENSION pg_tokenizer;
SELECT 'extversion=' || extversion FROM pg_extension WHERE extname = 'pg_tokenizer';

-- 1. Text analyzer: Unicode segmentation + lowercase + NFKD + skip_non_alphanumeric + NLTK stopwords + Snowball Porter2 stemmer
SELECT tokenizer_catalog.create_text_analyzer('smoke_en_analyzer', $$
pre_tokenizer = "unicode_segmentation"
[[character_filters]]
to_lowercase = {}
[[character_filters]]
unicode_normalization = "nfkd"
[[token_filters]]
skip_non_alphanumeric = {}
[[token_filters]]
stopwords = "nltk_english"
[[token_filters]]
stemmer = "english_porter2"
$$);

SELECT 'analyzer_en=' || tokenizer_catalog.apply_text_analyzer(
    'PostgreSQL is a powerful, open-source object-relational database system. It has over 15 years of active development.',
    'smoke_en_analyzer'
)::text;

-- 2. Builtin pretrained tokenizers (Apache-2.0 bert_base_uncased, MIT llmlingua2; no Lindera dictionary needed)
SELECT tokenizer_catalog.create_tokenizer('smoke_bert', $$
model = "bert_base_uncased"
$$);
SELECT 'bert_tokens=' || tokenizer_catalog.tokenize(
    'PostgreSQL is a powerful, open-source object-relational database system. It has over 15 years of active development.',
    'smoke_bert'
)::text;

SELECT tokenizer_catalog.create_tokenizer('smoke_llmlingua2', $$
model = "llmlingua2"
$$);
SELECT 'llmlingua2_tokens=' || tokenizer_catalog.tokenize(
    'PostgreSQL is a powerful, open-source object-relational database system. It has over 15 years of active development.',
    'smoke_llmlingua2'
)::text;

-- 3. Jieba Chinese segmentation (embedded MIT dictionary from jieba-rs)
SELECT tokenizer_catalog.create_text_analyzer('smoke_jieba_full', $$
[pre_tokenizer.jieba]
mode = "full"
enable_hmm = false
$$);
SELECT 'jieba_full=' || tokenizer_catalog.apply_text_analyzer('我们中出了一个叛徒', 'smoke_jieba_full')::text;

-- 4. N-gram token filter
SELECT tokenizer_catalog.create_text_analyzer('smoke_ngram', $$
pre_tokenizer = "unicode_segmentation"
[[token_filters]]
[token_filters.ngram]
max_gram = 3
min_gram = 2
preserve_original = true
$$);
SELECT 'ngram_tokens=' || tokenizer_catalog.apply_text_analyzer('Quick fox', 'smoke_ngram')::text;

-- 5. Custom stopwords and synonym filters
SELECT tokenizer_catalog.create_stopwords('smoke_stop', $$
it
is
an
$$);
SELECT tokenizer_catalog.create_text_analyzer('smoke_stop_analyzer', $$
pre_tokenizer = "unicode_segmentation"
[[character_filters]]
to_lowercase = {}
[[token_filters]]
skip_non_alphanumeric = {}
[[token_filters]]
stopwords = "smoke_stop"
$$);
SELECT 'custom_stopwords=' || tokenizer_catalog.apply_text_analyzer('It is an apple.', 'smoke_stop_analyzer')::text;

SELECT tokenizer_catalog.create_synonym('smoke_syn', $$
pgsql postgres postgresql
index indices
$$);
SELECT tokenizer_catalog.create_text_analyzer('smoke_syn_analyzer', $$
pre_tokenizer = "unicode_segmentation"
[[token_filters]]
skip_non_alphanumeric = {}
[[token_filters]]
synonym = "smoke_syn"
$$);
SELECT 'custom_synonym=' || tokenizer_catalog.apply_text_analyzer('postgresql indices', 'smoke_syn_analyzer')::text;

-- 6. Custom corpus model (no pretrained model, no Lindera dictionary)
CREATE TABLE smoke_docs (
    id SERIAL PRIMARY KEY,
    passage TEXT
);
INSERT INTO smoke_docs (passage) VALUES
    ('PostgreSQL is a powerful, open-source object-relational database system.'),
    ('Full-text search indexes documents to allow fast text queries.');

SELECT tokenizer_catalog.create_custom_model('smoke_custom_model', $$
table = 'smoke_docs'
column = 'passage'
text_analyzer = 'smoke_en_analyzer'
$$);
SELECT tokenizer_catalog.create_tokenizer('smoke_custom_tok', $$
text_analyzer = 'smoke_en_analyzer'
model = 'smoke_custom_model'
$$);
SELECT 'custom_model_roundtrip=' || (
    array_length(tokenizer_catalog.tokenize('PostgreSQL database search', 'smoke_custom_tok'), 1) = 3
)::text;

-- 7. Removed builtin models must not be available (gemma2b: Gemma Terms of
-- Use flow-down; wiki_tocken: WikiText-103 provenance unconfirmed). Both are
-- stripped from the DLL by patches/drop-gemma2b-wiki-tocken-models.patch.
DO $do$
BEGIN
    BEGIN
        PERFORM tokenizer_catalog.create_tokenizer('smoke_gemma2b', $cfg$
model = "gemma2b"
$cfg$);
        RAISE EXCEPTION 'gemma2b unexpectedly available';
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM NOT LIKE '%Model not found: gemma2b%' THEN RAISE; END IF;
    END;
END
$do$;
SELECT 'removed_gemma2b=true';

DO $do$
BEGIN
    BEGIN
        PERFORM tokenizer_catalog.create_tokenizer('smoke_wiki_tocken', $cfg$
model = "wiki_tocken"
$cfg$);
        RAISE EXCEPTION 'wiki_tocken unexpectedly available';
    EXCEPTION WHEN OTHERS THEN
        IF SQLERRM NOT LIKE '%Model not found: wiki_tocken%' THEN RAISE; END IF;
    END;
END
$do$;
SELECT 'removed_wiki_tocken=true';

-- 8. User-supplied Hugging Face model: create_huggingface_model takes the
-- tokenizer.json CONTENTS as text (no network download in the function);
-- the user obtains the file and complies with its licence themselves.
-- Minimal WordLevel tokenizer.json supplied inline as the user would.
SELECT tokenizer_catalog.create_huggingface_model('smoke_hf_model', $json$
{"version":"1.0","truncation":null,"padding":null,"added_tokens":[],"normalizer":null,"pre_tokenizer":{"type":"Whitespace"},"post_processor":null,"decoder":null,"model":{"type":"WordLevel","unk_token":"[UNK]","vocab":{"hello":0,"world":1,"[UNK]":2}}}
$json$);
SELECT tokenizer_catalog.create_tokenizer('smoke_hf_tok', $$
model = "smoke_hf_model"
$$);
SELECT 'hf_model_tokens=' || tokenizer_catalog.tokenize('hello world unknownword', 'smoke_hf_tok')::text;
