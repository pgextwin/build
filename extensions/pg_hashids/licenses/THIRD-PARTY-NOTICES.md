# Third-party notices: pg_hashids

This package is an unofficial pgextwin Windows x64 build (not an official
upstream release).

## pg_hashids 1.2.1

- Upstream: iCyberon/pg_hashids, tag v1.2.1,
  commit 16907249ccbc300b31c89c3eccd6042c5674505f
- Copyright (c) 2013 Magnus Persson
- License: MIT. The full license text is in `LICENSE` at the root of this
  ZIP, byte-identical to the upstream `LICENSE` file. The MIT condition is
  to include the copyright notice and permission notice in all copies or
  substantial portions of the software; both are reproduced in that
  `LICENSE` file.
- Modification by pgextwin (disclosed): the build applies one patch to a
  copy of upstream `pg_hashids.c` -- `palloc(bytes_encoded)` becomes
  `palloc(bytes_encoded + VARHDRSZ)` at both encode sites, fixing an
  under-allocation by VARHDRSZ that corrupts the heap on Windows. The
  upstream source tree itself is not modified. Other build additions:
  `windows-compat.h`/`hashids-compat.h` (force-included PGDLLEXPORT
  declarations and ssize_t typedef) and a generated linker .def export
  list.

## hashids.c 1.1.3 (bundled in upstream)

- Files: `hashids.c`, `hashids.h` in the upstream pg_hashids tree
  (HASHIDS_VERSION "1.1.3"); upstream README states it uses
  tzvetkoff/hashids.c.
- Copyright (C) 2014 Latchezar Tzvetkoff
- License: MIT. The bundled copies carry no copyright header and the
  upstream pg_hashids `LICENSE` does not mention hashids.c, so the
  hashids.c MIT license text (from tzvetkoff/hashids.c) is reproduced in
  `licenses/hashids.c-LICENSE` in this ZIP to satisfy the MIT
  notice-inclusion condition for the bundled component.

# 第三者ライセンス表記: pg_hashids

本パッケージは pgextwin による非公式 Windows x64 ビルドです（上流の公式リリースではありません）。

## pg_hashids 1.2.1

- 上流リポジトリ: iCyberon/pg_hashids、タグ v1.2.1、コミット 16907249ccbc300b31c89c3eccd6042c5674505f
- 著作権: Copyright (c) 2013 Magnus Persson
- ライセンス: MIT。上流の `LICENSE` とバイト一致する全文を本 ZIP 直下の `LICENSE` に同梱しています。MIT ライセンスの著作権表示および許諾表示の添付条件を満たしています。
- pgextwin による修正（開示）: ビルド時に上流 `pg_hashids.c` のコピーへ 1 件のパッチを適用し、2箇所のエンコード処理で `palloc(bytes_encoded)` を `palloc(bytes_encoded + VARHDRSZ)` へ修正しています（Windows でヒープ破損の原因となる VARHDRSZ 分の確保不足を修正）。上流ソースツリー自体は変更していません。その他のビルド追加物は `windows-compat.h`/`hashids-compat.h`（PGDLLEXPORT 宣言および ssize_t 型定義の強制インクルード）と生成リンカ `.def` エクスポート一覧です。

## hashids.c 1.1.3（上流に同梱）

- 対象ファイル: 上流 pg_hashids ツリー内の `hashids.c`、`hashids.h`（HASHIDS_VERSION "1.1.3"）。上流 README によれば tzvetkoff/hashids.c を使用しています。
- 著作権: Copyright (C) 2014 Latchezar Tzvetkoff
- ライセンス: MIT。同梱コピーに著作権ヘッダがなく上流 pg_hashids の `LICENSE` にも hashids.c の記載がないため、同梱コンポーネントの MIT 表示条件を満たす目的で tzvetkoff/hashids.c 由来の MIT ライセンス全文を本 ZIP 内の `licenses/hashids.c-LICENSE` に同梱しています。
