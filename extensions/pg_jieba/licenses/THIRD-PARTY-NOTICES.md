# Third-party notices: pg_jieba

This package is an unofficial pgextwin Windows x64 build (not an official
upstream release).

## pg_jieba v2.0.1 (control version 1.1.0)

- Upstream: jaiminpan/pg_jieba, tag v2.0.1,
  commit 8120aaf1f7ef70c0efbcdf22f0c9884141ad8b8b,
  tree ca729479bf113976ca9636dfc66fc3006b29b3cb
- Copyright (c) 2015, Jaimin Pan
- License: BSD-3-Clause. The full license text is in `LICENSE` at the root
  of this package, byte-identical to the upstream `LICENSE` file.
- Build additions and patch by pgextwin:
  - `windows-compat.h` (MSVC / PostgreSQL header compatibility) and a
    generated linker `.def` export list.
  - `patches/0001-fix-jieba_lextype-palloc-size.patch`: changes
    `palloc(sizeof(LexDescr) * size)` to `palloc(sizeof(LexDescr) * (size + 1))`
    in `jieba_lextype()` (`pg_jieba.cpp`) so the trailing sentinel write
    `descr[size].lexid = 0` does not overflow the Windows heap allocation.

## Bundled components and dictionaries

- `cppjieba` v5.0.0 (`yanyiwu/cppjieba`, commit
  45809955f5a345886ec3d49cbed3ec68ced70b1c): Copyright (c) 2013 Yanyi Wu,
  MIT License (reproduced in `licenses/cppjieba-LICENSE`).
- `limonp` (`yanyiwu/limonp`, vendored headers in `libjieba/deps/limonp/`):
  Copyright (c) 2013 Yanyi Wu, MIT License (reproduced in
  `licenses/limonp-LICENSE`).
- `jieba` standard UTF-8 dictionary files bundled under `share/tsearch_data/`:
  MIT License (reproduced in `licenses/jieba-LICENSE`).

# 第三者ライセンス表記: pg_jieba

本パッケージは pgextwin による非公式 Windows x64 ビルドです（上流の公式リリースではありません）。

## pg_jieba v2.0.1（control バージョン 1.1.0）

- 上流リポジトリ: jaiminpan/pg_jieba、タグ v2.0.1、コミット 8120aaf1f7ef70c0efbcdf22f0c9884141ad8b8b、ツリー ca729479bf113976ca9636dfc66fc3006b29b3cb
- 著作権: Copyright (c) 2015, Jaimin Pan
- ライセンス: BSD-3-Clause。上流の `LICENSE` とバイト一致する全文を本パッケージ直下の `LICENSE` に同梱しています。
- pgextwin によるビルド追加物およびパッチ:
  - `windows-compat.h`（MSVC / PostgreSQL ヘッダ互換シム）および生成リンカ `.def` エクスポート一覧。
  - `patches/0001-fix-jieba_lextype-palloc-size.patch`: `jieba_lextype()`（`pg_jieba.cpp`）の `palloc(sizeof(LexDescr) * size)` を `palloc(sizeof(LexDescr) * (size + 1))` へ修正し、終端センチネル `descr[size].lexid = 0` 書き込みによる Windows ヒープ破損を防止しています。

## 同梱コンポーネントおよび辞書ファイル

- `cppjieba` v5.0.0（`yanyiwu/cppjieba`、コミット 45809955f5a345886ec3d49cbed3ec68ced70b1c）: Copyright (c) 2013 Yanyi Wu、MIT ライセンス（`licenses/cppjieba-LICENSE` に同梱）。
- `limonp`（`yanyiwu/limonp`、`libjieba/deps/limonp/` 内ヘッダ）: Copyright (c) 2013 Yanyi Wu、MIT ライセンス（`licenses/limonp-LICENSE` に同梱）。
- `jieba` 標準 UTF-8 辞書ファイル（`share/tsearch_data/` 配下に同梱）: MIT ライセンス（`licenses/jieba-LICENSE` に同梱）。
