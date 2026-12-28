# pgextwin build

> Bilingual pair: [日本語 (`README_ja.md`)](README_ja.md) | Docs Hub: `https://github.com/pgextwin/catalog/blob/main/site/en/docs/index.md` (`https://pgextwin.github.io/catalog`)

## 1. Overview

`pgextwin` builds and verifies selected PostgreSQL `15`–`19` extensions for Windows `x64` (existing 296 central slots are covered without rebuild/re-Release via frozen legacy pin `1405931353`/`central-extension-attested.yml`/`refs/heads/main` for 250 slots and `production-evidence-46.json` `observed-production` exception for 46 slots, paired with `pgextwin/catalog` repo ID `1512723737` signed grants; future update builds emit tag-scoped provenance on `pgextwin/build` repo ID `1512723678` `refs/tags/<releaseTag>`), distributed alongside a signed `pgextwin.catalog.feed/v1` catalog and the Windows CLI (`pgextwin` `1.0.0`, SHA-256 `a86f8fc14f0ca887b039afe87c82d57ea523be8a0730d2d2a002eb36c878fbbe`). Choose packages matching your PostgreSQL major version, verify every staged directory offline with `pgextwin verify DIR`, and deploy via opt-in `pgextwin install --apply` (with `--proof-dir DIR`) or manual placement.

## 2. Quick CLI Orientation (CLI 1.0)

`pgextwin list`, `download`, `verify`, and default `install` (dry-run) are non-invasive and never modify PostgreSQL installations, Windows services, the Windows Registry, external configuration files, or custom `PGEXTWIN_*` environment variables; opt-in `pgextwin install --apply` performs verified, journaled Windows NTFS installation for central ZIP extensions when PostgreSQL is stopped.

```powershell
pgextwin --version
pgextwin list --origin central --pg 17 --arch x64
pgextwin download vector --origin central --pg 17 --arch x64 --output C:\pgextwin-staging\pg17_x64_run01
pgextwin verify C:\pgextwin-staging\pg17_x64_run01
```

For full command syntax, `--all` bulk flags, `standalone` tools, and `--json` usage, see `https://github.com/pgextwin/catalog/blob/main/site/en/docs/index.md`, `https://github.com/pgextwin/catalog/blob/main/site/en/docs/quickstart.md`, and `https://github.com/pgextwin/catalog/blob/main/site/en/docs/cli-reference.md`, or run `pgextwin COMMAND --help`.

## 3. Scope and Verification Boundary

- **Central build target**: Windows `x64` for PostgreSQL `15`, `16`, `17`, `18`, and `19` (CLI catalog filtering also supports `--arch x64|x86|all` and `standalone` tools when no numeric `--pg MAJOR` is selected).
- **Atomic staging proof**: Each completed `pgextwin download` writes a completion receipt and signed `pgextwin.catalog.feed/v1` proof into `--output DIR`; `pgextwin verify DIR` validates the entire directory offline with no architecture filter.
- **Upstream stewardship**: Upstream projects maintain the extensions themselves; `pgextwin` packages and tests Windows builds while preserving upstream licenses and third-party notices.

## 4. Related Documentation

- **Release Notes**: [docs/releases/release-notes-en.md](docs/releases/release-notes-en.md) (published release tag/URL undetermined: `https://github.com/pgextwin/build/releases`)
- **Contributing Guide**: [CONTRIBUTING.md](CONTRIBUTING.md)
- **Security & Support Policies**: `SECURITY.md`, `SUPPORT.md`
- **Documentation Hub**: `https://github.com/pgextwin/catalog/blob/main/site/en/docs/index.md` (`https://pgextwin.github.io/catalog`)
- **Non-included Extensions (29 items)**: [Catalog Non-included List](https://github.com/pgextwin/catalog/blob/main/README.md#non-included) ([Catalog Site](https://pgextwin.github.io/catalog/en/))

## 5. License and Third-Party Notices

Original `pgextwin` build tooling and documentation are licensed under the PostgreSQL License ([LICENSE](LICENSE)). Third-party extensions, bundled libraries, and upstream-derived patches retain their own license terms and required notices; see [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
