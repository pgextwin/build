# Security Policy — pgextwin build

> Bilingual pair: [日本語 (`SECURITY_ja.md`)](SECURITY_ja.md) | Docs Hub: `https://github.com/pgextwin/catalog/blob/main/site/en/docs/index.md` (`https://pgextwin.github.io/catalog`)

## 1. Reporting a Vulnerability (Private Channel Only)

**Please do not report security vulnerabilities through public GitHub Issues or pull requests.**

The project does not publish a personal email address. Submit vulnerability reports privately through GitHub Private Vulnerability Reporting:

- **GitHub Private Vulnerability Reporting**: `https://github.com/pgextwin/catalog/security/advisories/new`
- **Personal Email Policy**: No personal email address is published; all private vulnerability reports are consolidated into GitHub Private Vulnerability Reporting.

Include the affected extension or workflow file, PostgreSQL major version (`15`–`19`), reproduction steps, and any relevant SHA-256 checksums, `pgextwin --version`, or `pgextwin verify DIR --json` verification evidence.

## 2. Scope

- **In scope for `pgextwin/build`**: Windows `x64` build scripts, GitHub Actions build workflows, packaging logic, Windows compatibility patches, and checksum/provenance generation.
- **Catalog & CLI issues**: Report issues affecting `pgextwin.exe`, the signed `pgextwin.catalog.feed/v1` feed, or website assets to `pgextwin/catalog`.
- **Upstream extension vulnerabilities**: Vulnerabilities originating in an upstream PostgreSQL extension should also be reported directly to the upstream project maintainers.

## 3. Response Process

Maintainers aim to acknowledge private reports within 7 days (best-effort) and coordinate fixes and disclosure responsibly. For general lifecycle deprecation rules (90-day advance notice, with exceptions for urgent security issues), see `docs/DEPRECATION.md`.

## 4. Related Documentation

- **Support Guide**: [SUPPORT.md](SUPPORT.md)
- **Website Overview Copy**: `https://github.com/pgextwin/catalog/blob/main/docs/website/website-copy-en.md`
- **Repository README & Contributing**: [README.md](README.md), [CONTRIBUTING.md](CONTRIBUTING.md)
- **Documentation Hub**: `https://github.com/pgextwin/catalog/blob/main/site/en/docs/index.md` (`https://pgextwin.github.io/catalog`)
