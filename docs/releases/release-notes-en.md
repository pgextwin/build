# pgextwin Release Notes (`v1.0.0` — `2026-12-28`)

> Bilingual pair: [日本語 (`release-notes-ja.md`)](release-notes-ja.md) | Docs Hub: `https://github.com/pgextwin/catalog/blob/main/site/en/docs/index.md` (`https://pgextwin.github.io/catalog`)

## 1. Release Highlights

- **PostgreSQL Windows x64 builds**: Reproducible Windows `x64` extension builds and smoke tests targeting PostgreSQL `15`, `16`, `17`, `18`, and `19`.
- **CLI `cli-v1.0.0` (version `1.0.0`)**: Standalone Windows CLI supporting `pgextwin list`, `pgextwin download`, `pgextwin verify`, `pgextwin install`, `pgextwin --version`, and `pgextwin COMMAND --help` against the signed `pgextwin.catalog.feed/v1` catalog.
- **Published package coverage**: 296 verified extension/PostgreSQL combinations across 63 extensions.

## 2. Verification Metadata

- **Catalog Website**: `https://pgextwin.github.io/catalog`
- **CLI Binary URL**: `https://github.com/pgextwin/catalog/releases/download/cli-v1.0.0/pgextwin.exe`
- **CLI Binary SHA-256**: `c1b65e4d64a79d239ade514089bc342b88c9577daf6935807606f1cfbf4c6a34`
- **Signed Catalog Feed (`pgextwin.catalog.feed/v1`) SHA-256**: `dfafe08bd54ad2a9d782521d86d7ad0b3bbb094d83b6b2386874c40b05e89fda` (existing signed feed v1 retained without replacement; install grants signed at `pgextwin/catalog@main` repo ID `1512723737` HEAD `597896707d40dbbb8a0fa9aaf6b3a48de8753e9f`)

## 3. Quick Verification Command

After downloading `pgextwin` and staging a `central` package (e.g., `hypopg` for PostgreSQL `18` `x64`) into a brand-new `--output DIR` (ASCII letters, digits, `-`, `_`; no Windows reserved device names), confirm directory integrity offline and run `pgextwin install` (dry-run by default; opt-in `--apply` with `--proof-dir DIR` verifying `pgextwin/catalog` repo ID `1512723737` signed grants with frozen legacy pin `1405931353` (250 slots) / `production-evidence-46.json` `observed-production` exception (46 slots) / future `1512723678` tag provenance, and tracking files in `OWNERS.json`):

```powershell
pgextwin --version
pgextwin list --origin central --pg 18 --arch x64 --json
pgextwin download hypopg --origin central --pg 18 --arch x64 --output C:\pgextwin-staging\pg18_x64_hypopg --json
pgextwin verify C:\pgextwin-staging\pg18_x64_hypopg --json
pgextwin install hypopg --version 1.4.6 --revision 1 --pg-config "C:\Program Files\PostgreSQL\18\bin\pg_config.exe" --proof-dir C:\pgextwin-proofs\hypopg --json
pgextwin install hypopg --version 1.4.6 --revision 1 --pg-config "C:\Program Files\PostgreSQL\18\bin\pg_config.exe" --proof-dir C:\pgextwin-proofs\hypopg --apply --json
```

## 4. Related Documentation

- **Repository README**: [README.md](../../README.md)
- **Contributing Guide**: [CONTRIBUTING.md](../../CONTRIBUTING.md)
- **Changelog, Versioning & Deprecation**: `../../CHANGELOG.md`, `../VERSIONING.md`, `../DEPRECATION.md`
- **Install Guide**: `https://github.com/pgextwin/catalog/blob/main/site/en/docs/install.md`
- **Offline Verification Guide**: `https://github.com/pgextwin/catalog/blob/main/site/en/docs/verify.md`
- **Documentation Hub**: `https://github.com/pgextwin/catalog/blob/main/site/en/docs/index.md` (`https://pgextwin.github.io/catalog`)

## 5. Licensing and Third-Party Notices

Original `pgextwin` tooling and documentation are licensed under the PostgreSQL License ([LICENSE](../../LICENSE)). Packaged extensions, bundled libraries, and upstream patches retain their respective licenses and notices ([THIRD-PARTY-NOTICES.md](../../THIRD-PARTY-NOTICES.md)).
