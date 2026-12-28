# Deprecation & End-of-Life Policy — pgextwin

> Bilingual pair: [日本語 (`DEPRECATION_ja.md`)](DEPRECATION_ja.md) | Docs Hub: `https://github.com/pgextwin/catalog/blob/main/site/en/docs/index.md` (`https://pgextwin.github.io/catalog`)

## 1. PostgreSQL Major Version Lifecycle

- `pgextwin` builds and verifies Windows extension packages for supported PostgreSQL major versions (`15`, `16`, `17`, `18`, `19`) under the `pgextwin.catalog.feed/v1` contract.
- When a PostgreSQL major version reaches upstream PostgreSQL Global Development Group End-of-Life (EOL), new builds for that major version will be deprecated and discontinued after an advance notice period of 90 days (with exceptions for urgent security issues).

## 2. Upstream Extension Discontinuation or License Changes

- If an upstream extension is discontinued, archived, or changes its license or redistribution terms so that clean Windows binary distribution can no longer be verified, it is removed from active inclusion and documented transparently in the catalog's **Non-included** list (see `https://github.com/pgextwin/catalog/blob/main/docs/website/website-copy-en.md`) with factual reasons and official upstream references.

## 3. CLI Flag & Feed Format Deprecation

- Deprecated CLI flags (within the verified `pgextwin list` / `pgextwin download` / `pgextwin verify` / `pgextwin --version` / `pgextwin COMMAND --help` surface) or catalog feed schema versions (`pgextwin.catalog.feed/v1`) are announced in [../CHANGELOG.md](../CHANGELOG.md) and [releases/release-notes-en.md](releases/release-notes-en.md) at least 90 days before removal in a subsequent major release per [VERSIONING.md](VERSIONING.md) (with exceptions for urgent security issues).

## 4. Published Archive Integrity & Emergency Withdrawal

- Previously published SHA-256 digests and release records are never silently altered.
- If an emergency withdrawal is required due to a verified security vulnerability (handled under [../SECURITY.md](../SECURITY.md)) or licensing defect, the withdrawal and its factual rationale are recorded explicitly in [../CHANGELOG.md](../CHANGELOG.md) and catalog metadata.

## 5. Related Documents

- **Companion lifecycle documents**: [../CHANGELOG.md](../CHANGELOG.md) | [VERSIONING.md](VERSIONING.md)
- **Repository & policy docs**: [../README.md](../README.md) | [releases/release-notes-en.md](releases/release-notes-en.md) | [../SECURITY.md](../SECURITY.md) | [../SUPPORT.md](../SUPPORT.md) | `https://github.com/pgextwin/catalog/blob/main/site/en/docs/index.md` | `https://github.com/pgextwin/catalog/blob/main/docs/website/website-copy-en.md` | `https://github.com/pgextwin/catalog/blob/main/site/en/docs/terms.md`
