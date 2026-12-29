vectorscale 0.9.1 - unofficial Windows x64 build by pgextwin
(not an official Tiger Data / Timescale release)

Upstream: timescale/pgvectorscale
Upstream tag: 0.9.1
Upstream commit: 9d9851ce9966f01cdbbdc80e510d4938e3cd26bf
Supported PostgreSQL majors: 15, 16, 17, 18 (PostgreSQL 19 is not supported upstream while pgrx 0.16.1 is pinned)
Architecture: Windows x64 (MSVC / pgrx 0.16.1, Rust 1.96.0)
License: PostgreSQL License; see LICENSE, upstream NOTICE, and THIRD_PARTY_NOTICES.txt.

Runtime prerequisite: requires pgvector (extension 'vector') installed on
the target PostgreSQL instance; run CREATE EXTENSION vectorscale CASCADE.
No shared_preload_libraries entry is required.

vectorscale 0.9.1 - pgextwin による非公式 Windows x64 パッケージ
（Tiger Data / Timescale による公式リリースではありません）

上流リポジトリ: timescale/pgvectorscale
上流タグ: 0.9.1
上流コミット: 9d9851ce9966f01cdbbdc80e510d4938e3cd26bf
対応 PostgreSQL メジャー: 15, 16, 17, 18（上流が pgrx 0.16.1 固定のため PostgreSQL 19 は非対応）
アーキテクチャ: Windows x64（MSVC / pgrx 0.16.1、Rust 1.96.0）
ライセンス: PostgreSQL License（同梱の LICENSE、上流 NOTICE、および THIRD_PARTY_NOTICES.txt を参照してください）

実行時前提: 対象 PostgreSQL インスタンスに pgvector（vector 拡張）が導入されている必要があります。shared_preload_libraries は不要で、CREATE EXTENSION vectorscale CASCADE; で有効化できます。

