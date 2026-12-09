# index_advisor

[日本語](README_ja.md) | English

Central pgextwin Windows x64 declaration for [supabase/index_advisor](https://github.com/supabase/index_advisor) (`v0.2.1`, version `0.2.1`, SQL `default_version` `0.2.1`, pure SQL/PLpgSQL query index recommendation extension).

- Target PostgreSQL majors: `15`, `16`, `17`, `18`, `19`
- Required PostgreSQL extensions: `hypopg` (distributed separately by pgextwin; install the matching `hypopg` Windows package before enabling `index_advisor`)
- SQL install chain: `0.1.0` → `0.1.1` → `0.1.2` → `0.2.0` → `0.2.1` (PostgreSQL resolves unversioned `CREATE EXTENSION index_advisor CASCADE;` through the base script `index_advisor--0.1.0.sql` and incremental upgrade scripts)
- Installation: install `hypopg` first, copy `share/extension/*` to the PostgreSQL `share/extension` directory, and run `CREATE EXTENSION index_advisor CASCADE;`
- License: PostgreSQL License ([licenses/LICENSE](licenses/LICENSE))
