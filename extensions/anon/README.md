# anon

[日本語](README_ja.md) | English

Central pgextwin Windows x64 declaration for [dalibo/postgresql_anonymizer](https://gitlab.com/dalibo/postgresql_anonymizer) (`3.4.0`, version `3.4.0`, SQL `default_version` `3.4.0`, Rust / `cargo-pgrx` extension).

- Target PostgreSQL majors: `15`, `16`, `17`, `18`, `19`
- Runtime requirement: add `anon` to `shared_preload_libraries` (or `session_preload_libraries`), then run `CREATE EXTENSION anon;` and `SELECT anon.init();`
- Build notes: `anon` is a Rust / `pgrx` extension (`Cargo.toml` specifies `pgrx = "0.19.3"`, `Cargo.lock` locks `pgrx = "0.19.5"`). `cargo pgrx package` substitutes `@CARGO_VERSION@` in `anon.control` with `3.4.0` and generates `anon--3.4.0.sql` from the embedded `sql/` files (including `sql/catalog_PG17_plus.sql` on PG17+)
- Installation: copy `lib/anon.dll`, `share/extension/anon.control`, `share/extension/anon--3.4.0.sql`, and `share/extension/anon/*.csv` to the respective PostgreSQL directories, configure `shared_preload_libraries = 'anon'`, restart PostgreSQL, and run `CREATE EXTENSION anon; SELECT anon.init();`
- License: PostgreSQL License ([licenses/LICENSE](licenses/LICENSE))
