# Pull Request Template — English

> Bilingual pair: [日本語 (`PULL_REQUEST_TEMPLATE_ja.md`)](PULL_REQUEST_TEMPLATE_ja.md) | Docs Hub: `https://github.com/pgextwin/catalog/blob/main/site/en/docs/index.md` (`https://pgextwin.github.io/catalog`)

## 1. Summary

Briefly describe the change and link any related issue (see [ISSUE_TEMPLATE/bug_report_en.md](ISSUE_TEMPLATE/bug_report_en.md) and [ISSUE_TEMPLATE/feature_request_en.md](ISSUE_TEMPLATE/feature_request_en.md)).

## 2. Target Scope

- [ ] `pgextwin/build` (extension recipe / Windows `x64` patch / workflow / smoke test)
- [ ] `pgextwin/catalog` (CLI 1.0 / signed `pgextwin.catalog.feed/v1` tooling / bilingual website / docs)

## 3. Mandatory Checklist

- [ ] License files and third-party notices are verified and included (PostgreSQL License for original `pgextwin` files; upstream terms preserved per `CONTRIBUTING.md`).
- [ ] Upstream tag or commit pins and Windows `x64` compatibility patches are explicitly documented.
- [ ] Local unit tests or smoke tests pass for the affected PostgreSQL major versions (`15`–`19`) or CLI 1.0 commands (`pgextwin list` / `pgextwin download` / `pgextwin verify` / `pgextwin --version` / `pgextwin COMMAND --help`).
- [ ] No fabricated URLs, SHA-256 hashes, credentials, or private local paths are introduced.
- [ ] Security vulnerabilities are NOT disclosed in this PR (follow `SECURITY.md`).
- [ ] Participation follows [../CODE_OF_CONDUCT.md](../CODE_OF_CONDUCT.md).

## 4. Related Documentation

- **Code of Conduct & Issue Templates**: [../CODE_OF_CONDUCT.md](../CODE_OF_CONDUCT.md), [ISSUE_TEMPLATE/bug_report_en.md](ISSUE_TEMPLATE/bug_report_en.md), [ISSUE_TEMPLATE/feature_request_en.md](ISSUE_TEMPLATE/feature_request_en.md)
- **Repository README & Contributing**: `README.md`, `CONTRIBUTING.md`, `SECURITY.md`
- **Documentation Hub**: `https://github.com/pgextwin/catalog/blob/main/site/en/docs/index.md` (`https://pgextwin.github.io/catalog`)
