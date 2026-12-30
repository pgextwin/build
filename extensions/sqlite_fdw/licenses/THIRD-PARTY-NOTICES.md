sqlite_fdw 2.5.0 - unofficial Windows x64 build by pgextwin
(not an official upstream release)

Upstream: pgspider/sqlite_fdw, tag v2.5.0
Upstream commit: 8c98f1e556cadb43eac994de5db23ce8f14eba80
Upstream tree: 5ab764539ea71cf154040e892a8f6e2d1b22b1ad
PostgreSQL: PostgreSQL 18.7 (major 18), Windows x64
License: PostgreSQL-style license; see License (Copyright (c) 2018
TOSHIBA CORPORATION; Copyright (c) 2011-2016 EnterpriseDB Corporation).
Upstream v2.5.0 lists PG13-17 in its Makefile PGXS gate. The only
source modification is patches/pg18-api.patch (PostgreSQL 18 API
adaptation: PathKey pk_cmptype/CompareType, disabled_nodes argument (0) of
create_foreignscan/join/upper_path, MSVC list_make4 hoist), applied
at build time to a copy and included in the embedded source ZIP
under pgextwin/patches/.

Bundled component: SQLite 3.46.0 amalgamation, statically
linked into sqlite_fdw.dll (no runtime sqlite3.dll dependency).
SQLite is in the public domain; see licenses/SQLite-PUBLIC-DOMAIN.txt.
Amalgamation source: https://www.sqlite.org/2024/sqlite-amalgamation-3460000.zip
Amalgamation zip SHA-256: 712a7d09d2a22652fb06a49af516e051979a3984adb067da86760e60ed51a7f5
The SQLite 3.46.0 amalgamation zip is embedded under source/ in this ZIP.
Corresponding sqlite_fdw source: source/sqlite_fdw-2.5.0-source.zip.
Install: copy lib/sqlite_fdw.dll to the PostgreSQL lib directory and
share/extension files to share/extension, then CREATE EXTENSION sqlite_fdw.

sqlite_fdw 2.5.0 - pgextwin による非公式 Windows x64 パッケージ
（上流の公式リリースではありません）

上流リポジトリ: pgspider/sqlite_fdw、タグ v2.5.0
上流コミット: 8c98f1e556cadb43eac994de5db23ce8f14eba80
上流ツリー: 5ab764539ea71cf154040e892a8f6e2d1b22b1ad
対象 PostgreSQL: PostgreSQL 18.7（メジャー 18）、Windows x64
ライセンス: PostgreSQL 互換ライセンス（同梱の License を参照。Copyright (c) 2018 TOSHIBA CORPORATION; Copyright (c) 2011-2016 EnterpriseDB Corporation）
上流 v2.5.0 の Makefile PGXS 判定は PG13〜17 を記載しています。ソース変更は patches/pg18-api.patch（PostgreSQL 18 API 対応: PathKey の pk_cmptype/CompareType、create_foreignscan/join/upper_path の disabled_nodes 引数（0）、MSVC 向け list_make4 引き上げ）のみで、ビルド時にコピーへ適用し、同梱ソース ZIP 内の pgextwin/patches/ にも収録しています。

同梱コンポーネント: SQLite 3.46.0 アマルガメーションを sqlite_fdw.dll へ静的リンクしています（実行時の sqlite3.dll 依存なし）。SQLite はパブリックドメインです（licenses/SQLite-PUBLIC-DOMAIN.txt を参照）。
アマルガメーション取得元: https://www.sqlite.org/2024/sqlite-amalgamation-3460000.zip
アマルガメーション ZIP SHA-256: 712a7d09d2a22652fb06a49af516e051979a3984adb067da86760e60ed51a7f5
SQLite 3.46.0 アマルガメーション ZIP は本 ZIP 内の source/ に同梱しています。
対応する sqlite_fdw ソース: source/sqlite_fdw-2.5.0-source.zip。
導入手順: lib/sqlite_fdw.dll を PostgreSQL の lib ディレクトリへ、share/extension 配下を share/extension へ配置したうえで CREATE EXTENSION sqlite_fdw を実行してください。
