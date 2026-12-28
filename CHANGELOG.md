# Changelog — pgextwin

> Bilingual pair: [日本語 (`CHANGELOG_ja.md`)](CHANGELOG_ja.md) | Docs Hub: `https://pgextwin.github.io/catalog` (`site/en/docs/index.md`)

## 1. Format & Scope

All notable changes to the `pgextwin` repositories (`pgextwin/build` and `pgextwin/catalog`) are recorded in this changelog. Entries follow the Keep a Changelog 1.1.0 convention and the [Versioning Policy](docs/VERSIONING.md); deprecation announcements follow the [Deprecation & End-of-Life Policy](docs/DEPRECATION.md) (90-day advance notice, with exceptions for urgent security issues).

## 2. [Unreleased]

### Added
- Clean 2-repository structure for `pgextwin/build` (Windows PostgreSQL 15–19 extension recipes, adapters, smoke tests, and upstream license/third-party notices) and `pgextwin/catalog` (signed catalog tooling for `pgextwin.catalog.feed/v1`, verified CLI 1.0 contract, and bilingual documentation).
- Transparent documentation of 29 reviewed non-included items with factual status notes and official upstream references (see `https://github.com/pgextwin/catalog/blob/main/docs/website/website-copy-en.md`).
- Governance and support policies aligned with single-shot public cutover: 90-day deprecation advance notice (urgent security exceptions), GitHub Private Vulnerability Reporting for security reports (initial response within 7 days, best-effort; no personal email published), GitHub Discussions for community support, and Google Analytics 4 (GA4) disclosure in the Privacy Policy.

## 3. [`v1.0.0`] — `2026-12-28`

### Added
- Single-shot initial public release of the `pgextwin/build` and `pgextwin/catalog` repositories (unified cutover date `2026-12-28`).
- Standalone Windows CLI `1.0.0` implementing the verified CLI 1.0 contract (`pgextwin list`, `pgextwin download`, `pgextwin verify`, `pgextwin --version`, `pgextwin COMMAND --help`) with signed `pgextwin.catalog.feed/v1` proof and local SHA-256 verification.
- Bilingual English/Japanese Catalog Website published at `https://pgextwin.github.io/catalog` alongside GitHub Discussions and GitHub Private Vulnerability Reporting.

## 4. Related Documents

- **Companion lifecycle documents**: [docs/VERSIONING.md](docs/VERSIONING.md) | [docs/DEPRECATION.md](docs/DEPRECATION.md)
- **Repository & policy docs**: [README.md](README.md) | [docs/releases/release-notes-en.md](docs/releases/release-notes-en.md) | [CONTRIBUTING.md](CONTRIBUTING.md) | [SECURITY.md](SECURITY.md) | [SUPPORT.md](SUPPORT.md) | [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) | `https://github.com/pgextwin/catalog/blob/main/site/en/docs/index.md` | `https://github.com/pgextwin/catalog/blob/main/site/en/docs/privacy.md` | `https://github.com/pgextwin/catalog/blob/main/site/en/docs/terms.md`
