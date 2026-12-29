# Third-party notices: hll

This package is an unofficial pgextwin Windows x64 build (not an official
upstream release).

## hll (postgresql-hll) 2.21

- Upstream: citusdata/postgresql-hll, tag v2.21,
  commit 2ea763a879b129101eccd7a48639f8da7fbe2354
- Copyright 2013 Aggregate Knowledge, Inc. (per-file notices in the
  upstream source)
- License: Apache License, Version 2.0 (Apache-2.0). The full license text
  is in `LICENSE` at the root of this ZIP, byte-identical to the upstream
  `LICENSE` file.
- The upstream distribution contains no `NOTICE` file, so Apache-2.0
  section 4(d) attribution reproduction does not apply.
- No upstream source file was modified. Windows build additions by
  pgextwin (not part of upstream): `windows-shim/byteswap.h`,
  `windows-shim/MurmurHash3.h` (declaration restatement for MSVC/stdint),
  `windows-shim/windows-compat.h` (__builtin_ctzll/__builtin_offsetof
  mappings), a generated linker .def export list, and the mechanical
  IFPARALLEL expansion of `hll--2.14--2.15.sql` for PostgreSQL >= 10
  (the same expansion the upstream Makefile's cpp step performs).

## MurmurHash3 (bundled in upstream)

- Files: `src/MurmurHash3.cpp`, `include/MurmurHash3.h` in the upstream tree
- MurmurHash3 was written by Austin Appleby and is placed in the public
  domain; the author disclaims copyright to that source code (notice in the
  upstream files themselves).

# 第三者ライセンス表記: hll

本パッケージは pgextwin による非公式 Windows x64 ビルドです（上流の公式リリースではありません）。

## hll (postgresql-hll) 2.21

- 上流リポジトリ: citusdata/postgresql-hll、タグ v2.21、コミット 2ea763a879b129101eccd7a48639f8da7fbe2354
- 著作権: Copyright 2013 Aggregate Knowledge, Inc.（上流ソース各ファイルの表記に準拠）
- ライセンス: Apache License, Version 2.0（Apache-2.0）。上流の `LICENSE` とバイト一致する全文を本 ZIP 直下の `LICENSE` に同梱しています。
- 上流配布物に `NOTICE` ファイルは存在しないため、Apache-2.0 第 4(d) 項の NOTICE 複製義務は該当しません。
- 上流ソースファイルは改変していません。pgextwin による Windows ビルド用追加物（上流外）は、`windows-shim/byteswap.h`、`windows-shim/MurmurHash3.h`（MSVC/stdint 向け宣言再記述）、`windows-shim/windows-compat.h`（__builtin_ctzll/__builtin_offsetof マッピング）、生成リンカ `.def` エクスポート一覧、および PostgreSQL 10 以降向けの `hll--2.14--2.15.sql` IFPARALLEL 機械展開（上流 Makefile の cpp 処理と同一）です。

## MurmurHash3（上流に同梱）

- 対象ファイル: 上流ツリー内の `src/MurmurHash3.cpp`、`include/MurmurHash3.h`
- MurmurHash3 は Austin Appleby によりパブリックドメインに置かれており、著作者が著作権を放棄しています（上流ソース内表記に準拠）。
