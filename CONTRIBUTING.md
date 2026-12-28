# Contributing to pgextwin build

> Bilingual pair: [日本語 (`CONTRIBUTING_ja.md`)](CONTRIBUTING_ja.md) | Docs Hub: `https://github.com/pgextwin/catalog/blob/main/site/en/docs/index.md` (`https://pgextwin.github.io/catalog`)

## 1. Overview

Thank you for your interest in contributing to `pgextwin`. This repository maintains reproducible Windows `x64` builds and smoke tests for PostgreSQL `15`–`19` extensions distributed through the signed `pgextwin.catalog.feed/v1` catalog and non-invasive `pgextwin` CLI (`list`, `download`, `verify`, `--version`, `COMMAND --help`).

## 2. Mandatory Requirements for Every Contribution

1. **License & Third-Party Notice Verification**:
   - Original `pgextwin` build tooling and documentation are licensed under the PostgreSQL License ([LICENSE](LICENSE)).
   - Every third-party extension, bundled library, or upstream-derived patch must include verified license files under `extensions/<name>/licenses/` and reflect required notices in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
   - Packages whose upstream license terms or bundled dependency notices cannot be verified cannot be included.
2. **Explicit Upstream Pinning & Patch Transparency**:
   - Pin exact upstream tags or commit SHAs in `extensions/<name>/extension.json`.
   - Keep Windows `x64` / MSVC compatibility patches minimal, isolated under `extensions/<name>/patches/`, and clearly documented with their purpose and upstream relation.
3. **Reproducible Windows x64 Build & Smoke Tests**:
   - Provide or update `extensions/<name>/tests/smoke-test.ps1` and `test-contract.json` covering the target PostgreSQL major versions (`15`–`19`).
   - Confirm build outputs introduce no unpinned external downloads or local/private path leakage.

## 3. Pull Request Workflow

1. Open an issue at `https://github.com/pgextwin/build/issues` before adding a new extension or changing packaging conventions, using the Issue templates (`bug_report_en.md`, `feature_request_en.md`).
2. Submit a focused pull request following `.github/PULL_REQUEST_TEMPLATE.md`, describing the target extension, PostgreSQL major versions (`15`–`19`), license review status, and any upstream patches.
3. Follow `CODE_OF_CONDUCT.md` in all issue, review, and discussion threads.

## 4. Security and Support Boundaries

- **Do not report security vulnerabilities in public issues or pull requests**: follow the private reporting instructions in `SECURITY.md`.
- **General usage and troubleshooting questions**: see `SUPPORT.md`, `https://github.com/pgextwin/catalog/blob/main/site/en/docs/faq.md`, and `https://github.com/pgextwin/catalog/blob/main/site/en/docs/troubleshooting.md`.

## 5. Related Documentation

- **Repository README**: [README.md](README.md)
- **Release Notes**: [docs/releases/release-notes-en.md](docs/releases/release-notes-en.md)
- **Documentation Hub**: `https://github.com/pgextwin/catalog/blob/main/site/en/docs/index.md` (`https://pgextwin.github.io/catalog`)
