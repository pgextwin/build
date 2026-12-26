# pg_statviz

[日本語](README_ja.md)

[pg_statviz](https://github.com/vyruss/pg_statviz) is a pure SQL/PL/pgSQL extension for taking PostgreSQL statistics snapshots and analyzing changes over time. This directory defines its unofficial Windows x64 package. The [packaging definition](extension.json) records the upstream release, source commit and expected SQL extension version.

- Supported PostgreSQL majors are listed in the packaging definition. No native DLL or preloading is required.
- The ZIP contains the extension control file, installation SQL and upgrade scripts included in the pinned upstream source. It does not include the separate Python visualization utility.
- Copy the contents of `share/extension/` into the PostgreSQL installation’s `share/extension/` directory. Run `CREATE EXTENSION pg_statviz;`, then take a snapshot with `SELECT pgstatviz.snapshot();`.
