# Third-party notices: pg_tokenizer

Windows x64 / pg_tokenizer 0.1.1 / PostgreSQL 15–18

---

## 1. pg_tokenizer 0.1.1

- **Upstream**: `supervc-stack/pg_tokenizer.rs` (formerly
  `tensorchord/pg_tokenizer.rs`), tag `0.1.1`, commit
  `2a3afc523353eff623b56aa8f911637476eabaf9`, tree
  `239a33dba4b77d432d29a61d8c8ad6dc78989fb4`.
- **License**: Apache License, Version 2.0 (`Apache-2.0`). The full license text
  is reproduced byte-identically in `LICENSE` at the root of this ZIP and in
  `extensions/pg_tokenizer/licenses/LICENSE` in the packaging repository (upstream
  blob `f49a4e16e68b128803cc2dcea614603632b04eac`).
- **Source modifications**: The pinned upstream checkout is kept unmodified;
  two patches are applied in CI to the temporary build copy: a minimal
  Windows compatibility patch (`patches/win32-exec-backend-pg-init.patch`;
  `src/lib.rs`: check `!process_shared_preload_libraries_in_progress` instead
  of `IsUnderPostmaster` for Windows `EXEC_BACKEND` compatibility) and
  `patches/drop-gemma2b-wiki-tocken-models.patch` (`src/model/builtin.rs`:
  remove the `gemma2b` and `wiki_tocken` builtin models; the build also
  deletes both asset files from the build copy and byte-scans the DLL for
  the model names). In addition, `@CARGO_VERSION@` in
  `pg_tokenizer.control` is substituted with `0.1.1` during packaging (matching
  upstream `tools/package.sh`).

---

## 2. Dictionary Data Decision (Lindera vs. Jieba)

### Lindera (`lindera` 0.42.4, Cargo.toml `0.42.2`) — Built WITHOUT embedded dictionaries
- **Crate**: `lindera` 0.42.4 / `lindera-dictionary` 0.42.4 (`https://github.com/lindera/lindera`), License:
  MIT (`Copyright (c) 2019 by the project authors`).
- **Decision**: This build is built with `--no-default-features --features pg15|pg16|pg17|pg18` (15-18),
  **excluding** `lindera-ipadic`, `lindera-ipadic-neologd`, `lindera-unidic`,
  `lindera-ko-dic`, and `lindera-cc-cedict` (matching upstream `tools/package.sh`
  and `release.yml`).
- **Rationale**: Enabling `lindera-ipadic` causes `lindera-ipadic` 0.42.2's
  `build.rs` to download `mecab-ipadic-2.7.0-20070801.tar.gz` at build time over
  the network (verified only by MD5) and embeds IPADIC binary data into the DLL.
  Per `lindera-ipadic/NOTICE.txt`, `mecab-ipadic` is governed by the custom
  **NAIST + ICOT Free Software** license (non-OSI, requires verbatim attachment
  of Section 3 "NO WARRANTY" and compliance with export/local-jurisdiction
  distribution terms). Excluding `lindera-*` keeps dictionary licensing clean
  and avoids network-fetched binary dictionary blobs at compile time.
- **Limitation**: Builtin Lindera models (`kind = "ipadic"`, etc.) are not
  available in this build; external Lindera dictionary paths remain supported by
  `lindera`.

### Jieba (`jieba-rs` 0.7.4, Cargo.toml `0.7.2`) — Embedded MIT dictionary
- **Crate**: `jieba-rs` 0.7.4 (`https://github.com/messense/jieba-rs`), License:
  MIT.
  - `Copyright (c) 2018 - 2019 messense`
  - `Copyright (c) 2019 Paul Meng`
  - Derived from `fxsjy/jieba` (MIT, `Copyright (c) 2012 - 2013 Sun Junyi`).
- **Embedded data**: `jieba-rs` enables feature `default = ["default-dict"]` by
  default and embeds `src/data/dict.txt` (5.07 MB raw, compressed via
  `include-flate`) into `pg_tokenizer.dll`. (`src/data/idf.txt` is gated behind
  the `tfidf` feature, which `pg_tokenizer` does not enable.)

---

## 3. Embedded Assets in Upstream `assets/` (IMPORTANT LICENSING AUDIT)

Upstream `src/model/builtin.rs` and `src/token_filter/stopwords.rs` embed
files from `assets/` into `pg_tokenizer.dll` via `include_bytes!` /
`include_str!`. In this build the `gemma2b` and `wiki_tocken`
models are removed by patch (items 3-4 below are **not** in the DLL):

### 3.1 Pretrained models (`assets/model/`)
1. **`assets/model/bert_base_uncased.json`** (456 KB)
   - Origin (per upstream `docs/06-model.md`):
     `https://huggingface.co/google-bert/bert-base-uncased`
   - License: `Apache-2.0`.
2. **`assets/model/llmlingua2.json`** (8.7 MB, default preloaded model)
   - Origin (per upstream `docs/06-model.md`):
     `https://huggingface.co/microsoft/llmlingua-2-xlm-roberta-large-meetingbank`
   - License: `MIT`.
3. **`assets/model/wiki_tocken.json`** (1.4 MB) - **REMOVED from this build**
   - Origin (per upstream `docs/06-model.md`): vocabulary trained on
     `https://huggingface.co/datasets/iohadrubin/wikitext-103-raw-v1`
     (WikiText-103, derived from Wikipedia); provenance/licence unconfirmed
     (WikiText-103 is ordinarily `CC-BY-SA-3.0`; the dataset card omits a
     `license` field). Removed by
     `patches/drop-gemma2b-wiki-tocken-models.patch`; not embedded in the DLL.
4. **`assets/model/gemma2b.json`** (11 MB) - **REMOVED from this build**
   - Origin (per upstream `docs/06-model.md`):
     `https://huggingface.co/google/gemma-2b` (`gated: manual`, `license: gemma`),
     governed by the non-OSI **Gemma Terms of Use**
     (`https://ai.google.dev/gemma/terms`) with a Prohibited Use Policy and
     mandatory downstream flow-down, which upstream does not reproduce.
     Removed by `patches/drop-gemma2b-wiki-tocken-models.patch`; not embedded
     in the DLL. Users who obtain a Gemma tokenizer themselves and register
     it via `create_huggingface_model` are bound by the Gemma Terms of Use
     directly (see `LIMITATIONS.md`).

### 3.2 Stopword lists (`assets/stopwords/`)
- `assets/stopwords/lucene_english` (33 words): Apache Lucene English stopwords
  (`Apache-2.0`).
- `assets/stopwords/nltk_english` (179 words): NLTK English stopwords
  (`Apache-2.0`).
- `assets/stopwords/iso_english` (1298 words): `stopwords-iso/stopwords-en`
  (`MIT`).

---

## 4. Bundled Direct & Notable Rust Dependencies

Upstream `Cargo.toml` does not commit a `Cargo.lock`; the exact resolved
versions for this CI run are recorded in `build-info.json`. Direct and notable
compiled components include:

- **`pgrx` =0.16.1** (`pgcentralfoundation/pgrx`) — License: `MIT`
  (Portions Copyright 2019-2021 ZomboDB, LLC; Portions Copyright 2021-2023
  Technology Concepts & Design, Inc.; Portions Copyright 2023-2025 PgCentral
  Foundation, Inc.).
- **`rust-stemmers` 1.2.0** (pinned git rev
  `51696378e352688b7ffd4fface615370ff5e8768` at
  `https://github.com/tensorchord/rust-stemmers.git`, fork of
  `CurrySoftware/rust-stemmers`) — License: `MIT` / `BSD-3-Clause`
  (`Copyright (c) 2017 Jakob Demler`; embeds generated Snowball stemming
  algorithms under `BSD-3-Clause`, `Copyright (c) 2001, Dr Martin Porter` and
  contributors).
- **`tokenizers` 0.21.4** (Cargo.toml `0.21.0`, `huggingface/tokenizers`) — License: `Apache-2.0`.
  Default features compile:
  - `onig` 6.5.3 / `onig_sys` 69.9.3 (Oniguruma C library) — License: `MIT` (Rust bindings) /
    `BSD-2-Clause` (Oniguruma, Copyright (c) 2002-2023 K.Kosako).
  - `esaxx-rs` 0.1.10 (with `cpp` feature, derived from `esaxx` C++ suffix array
    library) — License: `MIT OR Apache-2.0` (`esaxx` by Daisuke Okanohara,
    MIT).
  - `spm_precompiled` — License: `Apache-2.0`.
- **`tocken` 0.1.0** (`kemingy/tocken`) — License: `Apache-2.0`.
- **`regex` 1.13.2** (Cargo.toml `1.11.1`, `rust-lang/regex`) — License: `MIT OR Apache-2.0`
  (embeds Unicode character property tables under `Unicode-3.0`).
- **`unicode-normalization` 0.1.26** (Cargo.toml `0.1.24`, `unicode-rs/unicode-normalization`) —
  License: `MIT OR Apache-2.0` (embeds Unicode normalization tables under
  `Unicode-3.0`).
- **`unicode-segmentation` 1.14.0** (Cargo.toml `1.12.0`, `unicode-rs/unicode-segmentation`) —
  License: `MIT OR Apache-2.0` (embeds Unicode UAX #29 tables under
  `Unicode-3.0`).
- **`dashmap` 6.1.x** — License: `MIT`.
- **`validator` 0.20.x** — License: `MIT`.
- **`anyhow` 1.0.x**, **`serde` 1.0.x**, **`serde_json` 1.0.x**, **`toml` 0.8.x**
  — License: `MIT OR Apache-2.0`.

THIRD_PARTY_RUST_NOTICES.txt / Cargo.lock SHA256 24357ee0ba37ebbc6161f159dc21bebec31237c081a0352cdba23cf6f1ac116a

```json
[
  {
    "crate": "encoding-index-japanese",
    "version": "1.20141219.5",
    "archiveSha256": "04e8b2ff42e9a05335dbf8b5c6f7567e5591d0d916ccef4e0b1710d32a0d0c91",
    "scope": "normal",
    "declared": "CC0-1.0",
    "selected": "CC0-1.0",
    "textSha256": [
      "a2010f343487d3f7618affe54f789f5487602331c0a8d03f49e9a7c547cf0499"
    ],
    "sourceHeaders": [
      "b996c79cc93693349b3b716f03ccfa7c5cff7d7e146a2df595c80511472dc4f4",
      "c5861a918077e74bb930c9606b988b204c9f3e4be5f01511464e235d2f6bbf88",
      "9656f68b6ed0f09635b9dc731a135177944c63cb23cb731cb25afdbe914d4cba"
    ]
  },
  {
    "crate": "encoding-index-korean",
    "version": "1.20141219.5",
    "archiveSha256": "4dc33fb8e6bcba213fe2f14275f0963fd16f0a02c878e3095ecfdf5bee529d81",
    "scope": "normal",
    "declared": "CC0-1.0",
    "selected": "CC0-1.0",
    "textSha256": [
      "a2010f343487d3f7618affe54f789f5487602331c0a8d03f49e9a7c547cf0499"
    ],
    "sourceHeaders": [
      "b996c79cc93693349b3b716f03ccfa7c5cff7d7e146a2df595c80511472dc4f4",
      "c5861a918077e74bb930c9606b988b204c9f3e4be5f01511464e235d2f6bbf88",
      "9656f68b6ed0f09635b9dc731a135177944c63cb23cb731cb25afdbe914d4cba"
    ]
  },
  {
    "crate": "encoding-index-simpchinese",
    "version": "1.20141219.5",
    "archiveSha256": "d87a7194909b9118fc707194baa434a4e3b0fb6a5a757c73c3adb07aa25031f7",
    "scope": "normal",
    "declared": "CC0-1.0",
    "selected": "CC0-1.0",
    "textSha256": [
      "a2010f343487d3f7618affe54f789f5487602331c0a8d03f49e9a7c547cf0499"
    ],
    "sourceHeaders": [
      "b996c79cc93693349b3b716f03ccfa7c5cff7d7e146a2df595c80511472dc4f4",
      "c5861a918077e74bb930c9606b988b204c9f3e4be5f01511464e235d2f6bbf88",
      "9656f68b6ed0f09635b9dc731a135177944c63cb23cb731cb25afdbe914d4cba",
      "c5861a918077e74bb930c9606b988b204c9f3e4be5f01511464e235d2f6bbf88",
      "9656f68b6ed0f09635b9dc731a135177944c63cb23cb731cb25afdbe914d4cba"
    ]
  },
  {
    "crate": "encoding-index-singlebyte",
    "version": "1.20141219.5",
    "archiveSha256": "3351d5acffb224af9ca265f435b859c7c01537c0849754d3db3fdf2bfe2ae84a",
    "scope": "normal",
    "declared": "CC0-1.0",
    "selected": "CC0-1.0",
    "textSha256": [
      "a2010f343487d3f7618affe54f789f5487602331c0a8d03f49e9a7c547cf0499"
    ],
    "sourceHeaders": [
      "b996c79cc93693349b3b716f03ccfa7c5cff7d7e146a2df595c80511472dc4f4",
      "c5861a918077e74bb930c9606b988b204c9f3e4be5f01511464e235d2f6bbf88",
      "9656f68b6ed0f09635b9dc731a135177944c63cb23cb731cb25afdbe914d4cba",
      "c5861a918077e74bb930c9606b988b204c9f3e4be5f01511464e235d2f6bbf88",
      "9656f68b6ed0f09635b9dc731a135177944c63cb23cb731cb25afdbe914d4cba",
      "c5861a918077e74bb930c9606b988b204c9f3e4be5f01511464e235d2f6bbf88",
      "9656f68b6ed0f09635b9dc731a135177944c63cb23cb731cb25afdbe914d4cba",
      "c5861a918077e74bb930c9606b988b204c9f3e4be5f01511464e235d2f6bbf88",
      "9656f68b6ed0f09635b9dc731a135177944c63cb23cb731cb25afdbe914d4cba",
      "c5861a918077e74bb930c9606b988b204c9f3e4be5f01511464e235d2f6bbf88",
      "9656f68b6ed0f09635b9dc731a135177944c63cb23cb731cb25afdbe914d4cba",
      "c5861a918077e74bb930c9606b988b204c9f3e4be5f01511464e235d2f6bbf88",
      "9656f68b6ed0f09635b9dc731a135177944c63cb23cb731cb25afdbe914d4cba",
      "c5861a918077e74bb930c9606b988b204c9f3e4be5f01511464e235d2f6bbf88",
      "9656f68b6ed0f09635b9dc731a135177944c63cb23cb731cb25afdbe914d4cba",
      "c5861a918077e74bb930c9606b988b204c9f3e4be5f01511464e235d2f6bbf88",
      "9656f68b6ed0f09635b9dc731a135177944c63cb23cb731cb25afdbe914d4cba",
      "c5861a918077e74bb930c9606b988b204c9f3e4be5f01511464e235d2f6bbf88",
      "9656f68b6ed0f09635b9dc731a135177944c63cb23cb731cb25afdbe914d4cba",
      "c5861a918077e74bb930c9606b988b204c9f3e4be5f01511464e235d2f6bbf88",
      "9656f68b6ed0f09635b9dc731a135177944c63cb23cb731cb25afdbe914d4cba",
      "c5861a918077e74bb930c9606b988b204c9f3e4be5f01511464e235d2f6bbf88",
      "9656f68b6ed0f09635b9dc731a135177944c63cb23cb731cb25afdbe914d4cba",
      "c5861a918077e74bb930c9606b988b204c9f3e4be5f01511464e235d2f6bbf88",
      "9656f68b6ed0f09635b9dc731a135177944c63cb23cb731cb25afdbe914d4cba",
      "c5861a918077e74bb930c9606b988b204c9f3e4be5f01511464e235d2f6bbf88",
      "9656f68b6ed0f09635b9dc731a135177944c63cb23cb731cb25afdbe914d4cba",
      "c5861a918077e74bb930c9606b988b204c9f3e4be5f01511464e235d2f6bbf88",
      "9656f68b6ed0f09635b9dc731a135177944c63cb23cb731cb25afdbe914d4cba",
      "c5861a918077e74bb930c9606b988b204c9f3e4be5f01511464e235d2f6bbf88",
      "9656f68b6ed0f09635b9dc731a135177944c63cb23cb731cb25afdbe914d4cba",
      "c5861a918077e74bb930c9606b988b204c9f3e4be5f01511464e235d2f6bbf88",
      "9656f68b6ed0f09635b9dc731a135177944c63cb23cb731cb25afdbe914d4cba",
      "c5861a918077e74bb930c9606b988b204c9f3e4be5f01511464e235d2f6bbf88",
      "9656f68b6ed0f09635b9dc731a135177944c63cb23cb731cb25afdbe914d4cba",
      "c5861a918077e74bb930c9606b988b204c9f3e4be5f01511464e235d2f6bbf88",
      "9656f68b6ed0f09635b9dc731a135177944c63cb23cb731cb25afdbe914d4cba",
      "c5861a918077e74bb930c9606b988b204c9f3e4be5f01511464e235d2f6bbf88",
      "9656f68b6ed0f09635b9dc731a135177944c63cb23cb731cb25afdbe914d4cba",
      "c5861a918077e74bb930c9606b988b204c9f3e4be5f01511464e235d2f6bbf88",
      "9656f68b6ed0f09635b9dc731a135177944c63cb23cb731cb25afdbe914d4cba",
      "c5861a918077e74bb930c9606b988b204c9f3e4be5f01511464e235d2f6bbf88",
      "9656f68b6ed0f09635b9dc731a135177944c63cb23cb731cb25afdbe914d4cba",
      "c5861a918077e74bb930c9606b988b204c9f3e4be5f01511464e235d2f6bbf88",
      "9656f68b6ed0f09635b9dc731a135177944c63cb23cb731cb25afdbe914d4cba",
      "c5861a918077e74bb930c9606b988b204c9f3e4be5f01511464e235d2f6bbf88",
      "9656f68b6ed0f09635b9dc731a135177944c63cb23cb731cb25afdbe914d4cba",
      "c5861a918077e74bb930c9606b988b204c9f3e4be5f01511464e235d2f6bbf88",
      "9656f68b6ed0f09635b9dc731a135177944c63cb23cb731cb25afdbe914d4cba",
      "c5861a918077e74bb930c9606b988b204c9f3e4be5f01511464e235d2f6bbf88",
      "9656f68b6ed0f09635b9dc731a135177944c63cb23cb731cb25afdbe914d4cba",
      "c5861a918077e74bb930c9606b988b204c9f3e4be5f01511464e235d2f6bbf88",
      "9656f68b6ed0f09635b9dc731a135177944c63cb23cb731cb25afdbe914d4cba",
      "c5861a918077e74bb930c9606b988b204c9f3e4be5f01511464e235d2f6bbf88",
      "9656f68b6ed0f09635b9dc731a135177944c63cb23cb731cb25afdbe914d4cba",
      "c5861a918077e74bb930c9606b988b204c9f3e4be5f01511464e235d2f6bbf88",
      "9656f68b6ed0f09635b9dc731a135177944c63cb23cb731cb25afdbe914d4cba"
    ]
  },
  {
    "crate": "encoding-index-tradchinese",
    "version": "1.20141219.5",
    "archiveSha256": "fd0e20d5688ce3cab59eb3ef3a2083a5c77bf496cb798dc6fcdb75f323890c18",
    "scope": "normal",
    "declared": "CC0-1.0",
    "selected": "CC0-1.0",
    "textSha256": [
      "a2010f343487d3f7618affe54f789f5487602331c0a8d03f49e9a7c547cf0499"
    ],
    "sourceHeaders": [
      "b996c79cc93693349b3b716f03ccfa7c5cff7d7e146a2df595c80511472dc4f4",
      "c5861a918077e74bb930c9606b988b204c9f3e4be5f01511464e235d2f6bbf88",
      "9656f68b6ed0f09635b9dc731a135177944c63cb23cb731cb25afdbe914d4cba"
    ]
  },
  {
    "crate": "encoding_index_tests",
    "version": "0.1.4",
    "archiveSha256": "a246d82be1c9d791c5dfde9a2bd045fc3cbba3fa2b11ad558f27d01712f00569",
    "scope": "normal",
    "declared": "CC0-1.0",
    "selected": "CC0-1.0",
    "textSha256": [
      "a2010f343487d3f7618affe54f789f5487602331c0a8d03f49e9a7c547cf0499"
    ],
    "sourceHeaders": [
      "b996c79cc93693349b3b716f03ccfa7c5cff7d7e146a2df595c80511472dc4f4",
      "b41977f94932af9462b8a25a55f7a68e4740a1e0c2e6e70f1c4846c025422cb7"
    ]
  },
  {
    "crate": "enum-map-derive",
    "version": "0.17.0",
    "archiveSha256": "f282cfdfe92516eb26c2af8589c274c7c17681f5ecc03c18255fe741c6aa64eb",
    "scope": "normal",
    "declared": "MIT OR Apache-2.0",
    "selected": "Apache-2.0",
    "textSha256": [
      "074e6e32c86a4c0ef8b3ed25b721ca23aca83df277cd88106ef7177c354615ff"
    ],
    "sourceHeaders": [
      "fb98ff86c3d7348f1098d012a3fa569cbb1cd53dbdc16c72fc953dd7db6c4d66",
      "13f0dbd61a211989a7255a62fcf3fcb851dffb19c96c38114a9ab319ccf6e9ab",
      "d1e3cea43ce9eb43ee6523b349434b193451c75da2ea0f4f79490a478be3bfe7",
      "d5a1a3698384392a876ae6c83a6b98e56d6d278aafbd5ce380626708871d4aa8",
      "fb98ff86c3d7348f1098d012a3fa569cbb1cd53dbdc16c72fc953dd7db6c4d66",
      "f145202afd7863fac384d74ccbfe2cbbcf65eb785d64e21b40bf92e0de59a8cd",
      "e1011a8d249fe5463b86287ce92f141abc29f64b20e5fd9ca16e158385eb669e",
      "02e96b2b2b7b17704ee6fc52afcf3887a0064756dd005bdd14f245cb02865cc8",
      "5e3119890006901c4133fa40225f85529f9dfc8bba664291caee0b99af0011f7",
      "039bca050160e3114162ece74406acd7a33fd8b6ee8afe1a6e1c1f41d4e29162",
      "d4026d35ea1341b59073958f85723606fbf6e44f91bba21f6bc20ee55b217008",
      "5e3119890006901c4133fa40225f85529f9dfc8bba664291caee0b99af0011f7",
      "039bca050160e3114162ece74406acd7a33fd8b6ee8afe1a6e1c1f41d4e29162",
      "8b67442971d267b177da8f61f514ca1f207ab1d0767e9e12ec7d1cad56ea215a",
      "8ad37493e4a7ef008e56ea5e5c24888d7a23b469dfa281fd5857637f6c4e68a8",
      "c9d0b25a9180a273db7aeaa604d704206ecd7c69e9fd0cf1def4c63895a4f346",
      "5e3119890006901c4133fa40225f85529f9dfc8bba664291caee0b99af0011f7",
      "ba592d39f44c8a42f8de54ad195e541aebfc586f747f63c4b83f3593e8dc3c55",
      "039bca050160e3114162ece74406acd7a33fd8b6ee8afe1a6e1c1f41d4e29162"
    ]
  },
  {
    "crate": "enum-map",
    "version": "2.7.3",
    "archiveSha256": "6866f3bfdf8207509a033af1a75a7b08abda06bbaaeae6669323fd5a097df2e9",
    "scope": "normal",
    "declared": "MIT OR Apache-2.0",
    "selected": "Apache-2.0",
    "textSha256": [
      "074e6e32c86a4c0ef8b3ed25b721ca23aca83df277cd88106ef7177c354615ff"
    ],
    "sourceHeaders": [
      "fb98ff86c3d7348f1098d012a3fa569cbb1cd53dbdc16c72fc953dd7db6c4d66",
      "13f0dbd61a211989a7255a62fcf3fcb851dffb19c96c38114a9ab319ccf6e9ab",
      "f4d62d1ee97f75f8de3cdad459c3695674d76cf50b84b94b214210e3989ec463",
      "d5a1a3698384392a876ae6c83a6b98e56d6d278aafbd5ce380626708871d4aa8",
      "fb98ff86c3d7348f1098d012a3fa569cbb1cd53dbdc16c72fc953dd7db6c4d66",
      "1971963753de4aee6fb9045640a2e4ac4da29db3c6688da733886ef63f18e34c",
      "e1011a8d249fe5463b86287ce92f141abc29f64b20e5fd9ca16e158385eb669e",
      "5e3119890006901c4133fa40225f85529f9dfc8bba664291caee0b99af0011f7",
      "9d60aee000783f2d3c2408de8363e7a6e0863dffcf9f88ea7a9658f99f36917f",
      "039bca050160e3114162ece74406acd7a33fd8b6ee8afe1a6e1c1f41d4e29162",
      "28e05783b736a17f8408095f7538c9b3ebac7b3f1b65323c7079873406cbccbf",
      "5e3119890006901c4133fa40225f85529f9dfc8bba664291caee0b99af0011f7",
      "407210a2b6ec41cd01cc7d80f25c135e6d46a75a5634fb3fefe72aad2f0f73dc",
      "064f6945b1e8f0d6e2c11fcffe1c2a553810620dfc0cc00814d2050a427e72fb",
      "039bca050160e3114162ece74406acd7a33fd8b6ee8afe1a6e1c1f41d4e29162",
      "cbff2eed96851feb099defb46359f49fcef47a42b2f274f57fdba05d087867cc",
      "5e3119890006901c4133fa40225f85529f9dfc8bba664291caee0b99af0011f7",
      "84a699b24de896c3053a88e941eab3b6da015924512d6386c12df4d82f9d3dda",
      "039bca050160e3114162ece74406acd7a33fd8b6ee8afe1a6e1c1f41d4e29162",
      "8b67442971d267b177da8f61f514ca1f207ab1d0767e9e12ec7d1cad56ea215a",
      "061ddf18a314f1c1d17d01759d910a6e16c079bf69f1638c2fb9292e8672d91c",
      "5e3119890006901c4133fa40225f85529f9dfc8bba664291caee0b99af0011f7",
      "039bca050160e3114162ece74406acd7a33fd8b6ee8afe1a6e1c1f41d4e29162",
      "cbff2eed96851feb099defb46359f49fcef47a42b2f274f57fdba05d087867cc",
      "4237a3cc600c31c511b6149707b6369500dbe6aa85e792be0d801d9b32c477d6",
      "7898b752664f617dec923ec901d50348b7be2d5abd97e88d70bbc03e2b5727a3",
      "5e3119890006901c4133fa40225f85529f9dfc8bba664291caee0b99af0011f7",
      "4ce1c9a253175685cb56ba4f5d8a5616441b2596895c346369c64d64239c79d3",
      "0213fcab7cbc74add7ca2b27ccdeb3dd80b768e39a95b66772855b4db63c7678",
      "039bca050160e3114162ece74406acd7a33fd8b6ee8afe1a6e1c1f41d4e29162",
      "cbff2eed96851feb099defb46359f49fcef47a42b2f274f57fdba05d087867cc",
      "5e3119890006901c4133fa40225f85529f9dfc8bba664291caee0b99af0011f7",
      "039bca050160e3114162ece74406acd7a33fd8b6ee8afe1a6e1c1f41d4e29162",
      "8b67442971d267b177da8f61f514ca1f207ab1d0767e9e12ec7d1cad56ea215a",
      "4ce1c9a253175685cb56ba4f5d8a5616441b2596895c346369c64d64239c79d3",
      "039bca050160e3114162ece74406acd7a33fd8b6ee8afe1a6e1c1f41d4e29162",
      "5ff6953efcb012e0d79d939ff8aa69d8ba5018ab6f128a148ddbbf46c2629f73",
      "4237a3cc600c31c511b6149707b6369500dbe6aa85e792be0d801d9b32c477d6",
      "061ddf18a314f1c1d17d01759d910a6e16c079bf69f1638c2fb9292e8672d91c",
      "5e3119890006901c4133fa40225f85529f9dfc8bba664291caee0b99af0011f7",
      "407210a2b6ec41cd01cc7d80f25c135e6d46a75a5634fb3fefe72aad2f0f73dc",
      "4ce1c9a253175685cb56ba4f5d8a5616441b2596895c346369c64d64239c79d3",
      "039bca050160e3114162ece74406acd7a33fd8b6ee8afe1a6e1c1f41d4e29162"
    ]
  },
  {
    "crate": "fxhash",
    "version": "0.2.1",
    "archiveSha256": "c31b6d751ae2c7f11320402d34e41349dd1016f8d5d45e48c4312bc8625af50c",
    "scope": "normal",
    "declared": "Apache-2.0/MIT",
    "selected": "Apache-2.0",
    "textSha256": [
      "074e6e32c86a4c0ef8b3ed25b721ca23aca83df277cd88106ef7177c354615ff"
    ],
    "sourceHeaders": [
      "21b848896ce8e6edddf31d9c360b8ad0321c619c2355fc11fcdeb6cc0ab9cb86",
      "21b848896ce8e6edddf31d9c360b8ad0321c619c2355fc11fcdeb6cc0ab9cb86",
      "0f3ad54ff98d0022e35245d4218d04ada502d0587cfcdc4226b6442b048bbe55",
      "5abe19b9345610158f7464283b0a37e7d6b4f5287acb7f97805dc44799b481a5",
      "272d5550afe42daba65b4e5970c49519b2967a249fdbce91802e4821c4a83e23",
      "9cf5966d62662cd050feb4e2ab24924cccc3227b7a4d18c19df211f69252ae55"
    ]
  },
  {
    "crate": "jieba-macros",
    "version": "0.7.1",
    "archiveSha256": "7c676b32a471d3cfae8dac2ad2f8334cd52e53377733cca8c1fb0a5062fec192",
    "scope": "normal",
    "declared": "MIT",
    "selected": "MIT",
    "textSha256": [
      "92257c8d1c7a059fa02720b34fce017574a990bed14cee8f565597f4fbfb1f13"
    ],
    "sourceHeaders": [
      "07105b1bf0e058cc197f753adb6994ffe7eda7545d569559de731c5683334724",
      "07105b1bf0e058cc197f753adb6994ffe7eda7545d569559de731c5683334724"
    ],
    "manifest": "jieba-macros/Cargo.toml.orig:7",
    "repository": "messense/jieba-rs",
    "commit": "b33feb2e0e037761de41e0fbd22f05fcacf0fb18",
    "matchingRootLicense": [
      "jieba-rs@0.7.1",
      "jieba-rs@0.7.4"
    ]
  },
  {
    "crate": "precis-core",
    "version": "0.1.11",
    "archiveSha256": "9c2e7b31f132e0c6f8682cfb7bf4a5340dbe925b7986618d0826a56dfe0c8e56",
    "scope": "normal",
    "declared": "MIT/Apache-2.0",
    "selected": "Apache-2.0",
    "textSha256": [
      "074e6e32c86a4c0ef8b3ed25b721ca23aca83df277cd88106ef7177c354615ff"
    ],
    "sourceHeaders": [
      "15a1250eb8857240a80037aa4478b2969fd7dca398278cb1606ff35f58baa605",
      "15a1250eb8857240a80037aa4478b2969fd7dca398278cb1606ff35f58baa605",
      "11d192927f5296e87870076ccde80ef4554da00eb2967a375f9b6e9d2b12cc77",
      "45febf594df9a2974d96d6df736ba6a6d9a51b08927639216b5e328478a34936"
    ]
  },
  {
    "crate": "precis-profiles",
    "version": "0.1.13",
    "archiveSha256": "31e2768890a47af73a032af9f0cedbddce3c9d06cf8de201d5b8f2436ded7674",
    "scope": "normal",
    "declared": "MIT/Apache-2.0",
    "selected": "Apache-2.0",
    "textSha256": [
      "074e6e32c86a4c0ef8b3ed25b721ca23aca83df277cd88106ef7177c354615ff"
    ],
    "sourceHeaders": [
      "15a1250eb8857240a80037aa4478b2969fd7dca398278cb1606ff35f58baa605",
      "15a1250eb8857240a80037aa4478b2969fd7dca398278cb1606ff35f58baa605",
      "11d192927f5296e87870076ccde80ef4554da00eb2967a375f9b6e9d2b12cc77",
      "45febf594df9a2974d96d6df736ba6a6d9a51b08927639216b5e328478a34936"
    ]
  },
  {
    "crate": "seahash",
    "version": "4.1.0",
    "archiveSha256": "1c107b6f4780854c8b126e228ea8869f4d7b71260f962fefb57b996b8959ba6b",
    "scope": "normal",
    "declared": "MIT",
    "selected": "MIT",
    "textSha256": [
      "268296361f3ec03e3dfb8a893c35318226119c818f5e8b7866d209e24beda60f",
      "23f18e03dc49df91622fe2a76176497404e46ced8a715d9d2b67a7446571cca3"
    ],
    "sourceHeaders": [
      "07105b1bf0e058cc197f753adb6994ffe7eda7545d569559de731c5683334724",
      "07105b1bf0e058cc197f753adb6994ffe7eda7545d569559de731c5683334724"
    ],
    "manifest": "Cargo.toml.orig:8",
    "evidence": [
      {
        "path": "debian/copyright",
        "url": "https://sources.debian.org/data/main/r/rust-seahash/4.1.0-1/debian/copyright",
        "bytes": 1587,
        "sha256": "268296361f3ec03e3dfb8a893c35318226119c818f5e8b7866d209e24beda60f",
        "sourceType": "downstreamRedistributionNotice"
      },
      {
        "path": "LICENSE",
        "url": "https://raw.githubusercontent.com/redox-unofficial-mirrors/seahash/3088c5c912b70b586d27bf553fbe964e025a2c89/LICENSE",
        "sha256": "23f18e03dc49df91622fe2a76176497404e46ced8a715d9d2b67a7446571cca3",
        "bytes": 1023,
        "gitBlob": "31aa79387f27e730e33d871925e152e35e428031",
        "sourceType": "sameVcsDirectChildLicenseOnly",
        "sourceParent": "94b632aeac099031c373599313d5b5f0acbbaec0",
        "changedFiles": [
          "LICENSE"
        ]
      }
    ]
  }
]
```
