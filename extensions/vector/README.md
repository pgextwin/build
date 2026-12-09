# vector (pgvector)

[日本語](README_ja.md) | English

Central pgextwin Windows x64 declaration for [pgvector/pgvector](https://github.com/pgvector/pgvector) (`v1.0.0`, version `1.0.0`, SQL `default_version` `1.0.0`, built directly from unpatched upstream source via MSVC `cl`/`link` with `/O2 /fp:fast`).

- Target PostgreSQL majors: `15`, `16`, `17`, `18`, `19`
- Runtime requirement: no `shared_preload_libraries` entry is required; run `CREATE EXTENSION vector;` directly
- Windows notes: built directly from the 21 upstream C sources listed in `Makefile.win` with MSVC `/O2 /fp:fast` auto-vectorization and zero compatibility patches; `vector--1.0.0.sql` is generated from `sql/vector.sql` alongside all 42 upstream upgrade scripts (`0.1.0` through `1.0.0`)
- Installation: copy `lib/vector.dll` and `share/extension/*` to the respective PostgreSQL directories and run `CREATE EXTENSION vector;`
- License: PostgreSQL License ([licenses/LICENSE](licenses/LICENSE))
