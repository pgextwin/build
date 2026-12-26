# plpgsql_check

[日本語](README_ja.md) | English

Central pgextwin Windows x64 declaration for [okbob/plpgsql_check](https://github.com/okbob/plpgsql_check) (tag `v2.12.2`, version `2.12.2`, pinned commit `fe945c992c945635c12f31920771ff27fcc39cae`, SQL `default_version` `2.12`, DLL + SQL extension built via Meson 1.8.3 / Ninja 1.11.1.4 with MSVC x64). This is an unofficial Windows build; the upstream project does not publish Windows binaries for this extension.

- Target PostgreSQL majors: `15`, `16`, `17`, `18`, `19`
- Build: Meson adapter (`adapter.ps1`) with a checked-in export audit for the pinned commit (25 SQL-callable C functions, their 25 `pg_finfo_` entries, `Pg_magic_func`, `_PG_init`, and two audited profiler shared-memory hooks (54 exports)); the adapter generates `pgextwin.exports.def` and inserts `vs_module_defs` into the upstream Meson `shared_module(...)` block in a disposable source copy. PostgreSQL 19 is built with `-Dc_std=c11`. The existing profiler shared-memory sizing repair is applied only to that disposable copy. No persistent source patch is applied.
- Runtime requirements: none for `CREATE EXTENSION plpgsql_check` and `plpgsql_check_function`; see the upstream documentation for the profiler and tracer features, which need the module preloaded.
- Usage: `CREATE EXTENSION plpgsql_check;` then, for example, `SELECT * FROM plpgsql_check_function('my_function()'::regprocedure);`
- License: see [licenses/LICENSE](licenses/LICENSE) (the MIT license text, byte-identical to the pinned upstream `LICENSE`; upstream `META.json` labels its license `bsd`, which does not describe that text)
- Upstream documentation: [okbob/plpgsql_check](https://github.com/okbob/plpgsql_check) (its `README.md` is shipped in the package as `UPSTREAM-README.md`)
