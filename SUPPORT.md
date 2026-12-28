# Support — pgextwin build

> Bilingual pair: [日本語 (`SUPPORT_ja.md`)](SUPPORT_ja.md) | Docs Hub: `https://github.com/pgextwin/catalog/blob/main/site/en/docs/index.md` (`https://pgextwin.github.io/catalog`)

## 1. Where to Get Help

- **Documentation Hub, FAQ & Troubleshooting**: `https://github.com/pgextwin/catalog/blob/main/site/en/docs/index.md`, `https://github.com/pgextwin/catalog/blob/main/site/en/docs/faq.md`, `https://github.com/pgextwin/catalog/blob/main/site/en/docs/troubleshooting.md` (`https://pgextwin.github.io/catalog`)
- **Build & Windows x64 packaging issues**: `https://github.com/pgextwin/build/issues`
- **Questions & community discussions**: `https://github.com/pgextwin/catalog/discussions` (GitHub Discussions; activated at Phase B cutover — no personal email address is published)
- **CLI & signed catalog feed (`pgextwin.catalog.feed/v1`) issues**: `https://github.com/pgextwin/catalog/issues`

## 2. What to Include in a Support Request

To help diagnose Windows packaging or extension loading issues quickly, include:

1. Windows version and architecture (`x64` or `x86`)
2. PostgreSQL major and minor version (`15`–`19`)
3. Extension name, package version, and package SHA-256
4. If staged via CLI: `pgextwin --version` (`cli-v1.0.0`) and `pgextwin verify DIR --json` output (run `pgextwin COMMAND --help` to confirm flags)
5. Exact error message or `CREATE EXTENSION` output

## 3. Scope Boundaries

- **Upstream extension behavior**: SQL feature questions or upstream logic bugs belong in the respective upstream extension repository.
- **Security vulnerabilities**: Do not open a public issue; follow [SECURITY.md](SECURITY.md).

## 4. Related Documentation

- **Security Policy**: [SECURITY.md](SECURITY.md)
- **Website Overview Copy**: `https://github.com/pgextwin/catalog/blob/main/docs/website/website-copy-en.md`
- **Repository README & Contributing**: [README.md](README.md), [CONTRIBUTING.md](CONTRIBUTING.md)
- **Documentation Hub**: `https://github.com/pgextwin/catalog/blob/main/site/en/docs/index.md`
