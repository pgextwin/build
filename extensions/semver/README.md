# semver Windows x64 build

Pinned to upstream [pg-semver 0.43.0](https://github.com/theory/pg-semver/releases/tag/v0.43.0).
The adapter compiles the original PostgreSQL C module and reproduces the
Makefile's generated version header and install SQL. The package carries the
unaltered upstream PostgreSQL license and release history. It requires no
additional runtime library beyond the PostgreSQL and MSVC runtime installations. For PG15–17, the
adapter uses the MSVC CRT tokenization alias already provided by upstream
PostgreSQL 18+ source headers; it does not change the semver source.

## Before an upgrade

Upstream 0.43.0 tightens prerelease and build metadata validation. Check and
repair old values rejected by the new parser **before** replacing the DLL or
updating the extension. Follow the upstream release instructions for the
affected columns. Upstream 0.42.0 changed semver hashing: if upgrading from
before 0.42.0, plan to rebuild semver hash indexes after the upgrade. Test the
procedure with a copy of the database. Do not copy the DLL across PG majors.
