# pgextwin Release Notes (`{{RELEASE_TAG}}` — `{{RELEASE_DATE}}`)

> Bilingual pair: [日本語 (`release-notes-ja.md`)](release-notes-ja.md) | Docs Hub: `docs-hub-en.md` (`https://pgextwin.github.io/catalog`)

## 1. Release Highlights

- **PostgreSQL Windows x64 builds**: Reproducible Windows `x64` extension builds and smoke tests targeting PostgreSQL `15`, `16`, `17`, `18`, and `19`.
- **CLI `{{CLI_RELEASE_TAG}}` (CLI 1.0 contract)**: Standalone non-invasive Windows CLI supporting `pgextwin list`, `pgextwin download`, `pgextwin verify`, `pgextwin --version`, and `pgextwin COMMAND --help` against the signed `pgextwin.catalog.feed/v1` catalog.
- **Published package coverage (candidate inventory pre-applied; replace at official release)**: 296 verified extension/PostgreSQL combinations across 63 extensions (candidate inventory value from PR #1577 / PR #1578 — candidate count only, NOT the final official release count; replace with the formal signed feed v1 count at single-shot cutover).

## 2. Verification Metadata (Populate at Release Time Only)

- **Catalog Website**: `https://pgextwin.github.io/catalog`
- **CLI Binary URL**: `{{CLI_EXE_URL}}` (populated from CLI 1.0 release artifact)
- **CLI Binary SHA-256 (candidate pre-applied; replace at official release)**: candidate build SHA-256 `ff25d23ee9c50babd55fe0d0e7708d4ae5368eaf77bb98711e65914764dd0863` (HEAD `9db2ef3` / Run `52164260529` — candidate value only, NOT the official Release SHA-256; replace with the official signed CLI 1.0 release artifact SHA-256 at release time)
- **Signed Catalog Feed (`pgextwin.catalog.feed/v1`) SHA-256**: `{{SIGNED_CATALOG_SHA256}}` (populated from signed feed v1)

## 3. Quick Verification Command

After downloading `pgextwin` and staging packages into a brand-new `--output DIR` (ASCII letters, digits, `-`, `_`; no Windows reserved device names), confirm directory integrity offline:

```powershell
pgextwin --version
pgextwin list --origin central --pg 17 --arch x64 --json
pgextwin download postgis --origin central --pg 17 --arch x64 --output C:\pgextwin-staging\pg17_x64_release --json
pgextwin verify C:\pgextwin-staging\pg17_x64_release --json
```

## 4. Related Documentation

- **Repository README**: [README.md](../../README.md)
- **Contributing Guide**: [CONTRIBUTING.md](../../CONTRIBUTING.md)
- **Changelog, Versioning & Deprecation**: `CHANGELOG_en.md`, `VERSIONING_en.md`, `DEPRECATION_en.md`
- **Offline Verification Guide**: `verify-en.md`
- **Documentation Hub**: `docs-hub-en.md` (`https://pgextwin.github.io/catalog`)

## 5. Licensing and Third-Party Notices

Original `pgextwin` tooling and documentation are licensed under the PostgreSQL License ([LICENSE](../../LICENSE)). Packaged extensions, bundled libraries, and upstream patches retain their respective licenses and notices ([THIRD-PARTY-NOTICES.md](../../THIRD-PARTY-NOTICES.md)).
