# Third-party notices: zhparser

This package is an unofficial pgextwin Windows x64 build (not an official
upstream release).

## zhparser v2.3

- Upstream: amutu/zhparser, tag v2.3,
  commit dd292fd591edbcb7ebee79d3c3cdc969e9cddced,
  tree 6219ed2b63cde58fea4c5ef800f72f2d8ef4bd81
- Copyright: Portions Copyright (c) 2012-2013, Jov (README.md lists 2012-2017)
- License: PostgreSQL License. The full license text is in `LICENSE` at the
  root of this package, byte-identical to the upstream `COPYRIGHT` file.
- No upstream source file was modified. Build additions by pgextwin:
  `compat/windows-compat.h` and a generated linker `.def` export list.

## SCWS 1.2.3 (statically linked into `zhparser.dll`)

- Upstream: hightman/scws, tag 1.2.3,
  commit a04ef5e655213eb6b07fb57761d0eac72c281ad4,
  tree 668fac3b12492fb0bfae5f432c856e4c6fa6565e
- Copyright: Copyright (C) 2007-2013, hightman (`COPYING`; `configure.ac`
  lists 2007-2016)
- License: BSD-3-Clause. The full upstream `COPYING` text is reproduced
  byte-identically in `licenses/scws-COPYING` in this package.
- This package builds `libscws` from unmodified upstream source files and
  statically links it into `zhparser.dll` using separate build shims only
  (`compat/scws-compat.h`, `compat/scws/unistd.h`, and generated `version.h`).

### Sub-components within SCWS 1.2.3 (`libscws`)

- `libscws/lock.c` and `libscws/lock.h`: PHP License v3.01 (Copyright (c)
  1997-2007 The PHP Group, Author: Sascha Schumann) and University of
  Washington notice in the `#elif defined(WIN32)` section.
- Required PHP License v3.01 acknowledgment:
  This product includes PHP software, freely available from
  <http://www.php.net/software/>.

## Bundled dictionary and rules (`share/tsearch_data/`)

- `dict.utf8.xdb` (SHA-256: `fd76a689f996c4e68ce53325a6a24dc652a678b1e7f676e4c5ca76265609a3e2`)
- `rules.utf8.ini` (SHA-256: `45395f794226581fb1cc02b44ae1481804152511fc59fa677e2f7b755440479c`)

# 第三者ライセンス表記: zhparser

本パッケージは pgextwin による非公式 Windows x64 ビルドです（上流の公式リリースではありません）。

## zhparser v2.3

- 上流リポジトリ: amutu/zhparser、タグ v2.3、コミット dd292fd591edbcb7ebee79d3c3cdc969e9cddced、ツリー 6219ed2b63cde58fea4c5ef800f72f2d8ef4bd81
- 著作権: Portions Copyright (c) 2012-2013, Jov（README.md 記載は 2012-2017）
- ライセンス: PostgreSQL License。上流の `COPYRIGHT` とバイト一致する全文を本パッケージ直下の `LICENSE` に同梱しています。
- 上流ソースファイルは変更していません。pgextwin のビルド追加物は `compat/windows-compat.h` と生成リンカ `.def` エクスポート一覧のみです。

## SCWS 1.2.3（`zhparser.dll` へ静的リンク）

- 上流リポジトリ: hightman/scws、タグ 1.2.3、コミット a04ef5e655213eb6b07fb57761d0eac72c281ad4、ツリー 668fac3b12492fb0bfae5f432c856e4c6fa6565e
- 著作権: Copyright (C) 2007-2013, hightman（`COPYING`、`configure.ac` 記載は 2007-2016）
- ライセンス: BSD-3-Clause。上流の `COPYING` とバイト一致する全文を本パッケージ内の `licenses/scws-COPYING` に同梱しています。
- 本パッケージは未改変の上流ソースから `libscws` をビルドし、個別のビルドシム（`compat/scws-compat.h`、`compat/scws/unistd.h`、生成 `version.h`）のみを用いて `zhparser.dll` へ静的リンクしています。

### SCWS 1.2.3（`libscws`）内のサブコンポーネント

- `libscws/lock.c` および `libscws/lock.h`: PHP License v3.01（Copyright (c) 1997-2007 The PHP Group、Author: Sascha Schumann）および `#elif defined(WIN32)` 節内の University of Washington 表記を含みます。
- PHP License v3.01 必須表示:
  This product includes PHP software, freely available from <http://www.php.net/software/>.

## 同梱辞書・ルール（`share/tsearch_data/`）

- `dict.utf8.xdb`（SHA-256: `fd76a689f996c4e68ce53325a6a24dc652a678b1e7f676e4c5ca76265609a3e2`）
- `rules.utf8.ini`（SHA-256: `45395f794226581fb1cc02b44ae1481804152511fc59fa677e2f7b755440479c`）
