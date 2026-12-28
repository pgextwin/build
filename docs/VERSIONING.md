# Versioning Policy — pgextwin

> Bilingual pair: [日本語 (`VERSIONING_ja.md`)](VERSIONING_ja.md) | Docs Hub: `https://github.com/pgextwin/catalog/blob/main/site/en/docs/index.md` (`https://pgextwin.github.io/catalog`)

## 1. CLI Versioning (`pgextwin.exe`)

- The standalone Windows CLI follows Semantic Versioning (`MAJOR.MINOR.PATCH`) and is tagged as `cli-v<MAJOR>.<MINOR>.<PATCH>` (initial public tag `cli-v1.0.0`).
- **MAJOR**: Breaking changes to CLI subcommands (`pgextwin list`, `pgextwin download`, `pgextwin verify`, `pgextwin --version`, `pgextwin COMMAND --help`), flags, `--json` output schema, or exit codes defined under the CLI 1.0 contract.
- **MINOR**: Backward-compatible additions such as new filters, options, or optional `--json` fields that preserve existing CLI 1.0 behavior.
- **PATCH**: Bug fixes, verification hardening, and documentation updates without altering the CLI contract.

## 2. Extension Packages (`pgextwin/build`)

- Each extension package preserves the exact upstream version/tag and binds explicitly to a single PostgreSQL major version (`15`, `16`, `17`, `18`, or `19`) and target architecture (`x64` or `x86` per CLI 1.0 contract, with current build focus on Windows x64).
- Rebuild revisions for the same upstream version and PostgreSQL major are distinguished through package metadata, SHA-256 digests, and release provenance rather than mutating previously published archives in place.

## 3. Signed Catalog Feed Schema (`pgextwin.catalog.feed/v1`)

- The current verified catalog feed format is `pgextwin.catalog.feed/v1` covering origins (`central`, `external`, `standalone`) and categories (`extensions`, `spatial`, `tools`, `drivers`).
- Feed schema versions are incremented only when required fields or signature verification proofs change in a non-backward-compatible manner, allowing existing CLI versions to detect incompatible feeds cleanly.

## 4. Related Documents

- **Companion lifecycle documents**: [../CHANGELOG.md](../CHANGELOG.md) | [DEPRECATION.md](DEPRECATION.md) (90-day advance notice, with exceptions for urgent security issues)
- **Repository & policy docs**: [../README.md](../README.md) | [releases/release-notes-en.md](releases/release-notes-en.md) | [../CONTRIBUTING.md](../CONTRIBUTING.md) | [../SECURITY.md](../SECURITY.md) | [../SUPPORT.md](../SUPPORT.md) | `https://github.com/pgextwin/catalog/blob/main/site/en/docs/index.md` | `https://github.com/pgextwin/catalog/blob/main/site/en/docs/terms.md`
