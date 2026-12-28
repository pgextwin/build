# pgextwin build

[日本語](README_ja.md)

**pgextwin** provides PostgreSQL 15–19 extensions for Windows x64 through a single CLI, covering **63 extensions across 296 slots** (extension × PostgreSQL major version). Where an upstream project publishes official Windows binaries, pgextwin fetches them; otherwise pgextwin builds them itself. Every release undergoes per-version licence checks, signature verification, and fetched-byte integrity verification. This repository (`pgextwin/build`) holds the build recipes and the Windows binary releases that pgextwin itself builds.

- **Catalog website:** <https://pgextwin.github.io/catalog/en/>
- **CLI v1.0.0 download:** [pgextwin.exe](https://github.com/pgextwin/catalog/releases/download/cli-v1.0.0/pgextwin.exe) (`SHA256SUMS.txt` is published in the same release)
- **CLI guide:** <https://pgextwin.github.io/catalog/en/cli.html>
- **Docs hub:** <https://pgextwin.github.io/catalog/en/docs/index.html>

## For PostgreSQL users

Most users do not need to clone or build this repository. Start at the [catalog website](https://pgextwin.github.io/catalog/en/) and use the CLI to download, verify, and install extensions.

### Get the CLI

Download `pgextwin.exe` (v1.0.0) directly from GitHub Releases:

- Binary: <https://github.com/pgextwin/catalog/releases/download/cli-v1.0.0/pgextwin.exe>
- SHA-256: `a86f8fc14f0ca887b039afe87c82d57ea523be8a0730d2d2a002eb36c878fbbe`

### Quickstart

```powershell
# List included extensions for PostgreSQL 17 (Windows x64)
pgextwin list --origin central --pg 17 --arch x64

# Download an extension into a staging directory
pgextwin download vector --origin central --pg 17 --arch x64 --output C:\pgextwin-staging\pg17

# Verify downloaded files offline before installation
pgextwin verify C:\pgextwin-staging\pg17
```

`pgextwin install` runs in **dry-run** mode by default so you can review planned changes first. Stop PostgreSQL and pass `--apply` (`pgextwin install --apply`) to perform a verified installation. See the [CLI guide](https://pgextwin.github.io/catalog/en/cli.html) and [Docs hub](https://pgextwin.github.io/catalog/en/docs/index.html) for full usage details.

### Find extensions

Browse and filter all 63 included extensions and 296 PostgreSQL 15–19 slots on the [pgextwin website](https://pgextwin.github.io/catalog/en/). Looking for an extension that is not listed? See the [Non-included (29 items)](https://pgextwin.github.io/catalog/en/not-included.html) page for exclusion reasons, last-checked dates, and official upstream links.

### Support

- **Usage questions:** [Catalog Discussions](https://github.com/pgextwin/catalog/discussions)
- **Bug reports and feature requests:** [Catalog Issues](https://github.com/pgextwin/catalog/issues)
- **Security vulnerabilities:** Report privately through GitHub Private Vulnerability Reporting in the repository's **Security** tab (see [`SECURITY.md`](SECURITY.md)).

## For extension developers and upstream maintainers

### Build recipes and releases

- [`extensions/`](extensions/): per-extension build recipes and configuration
- [`variants/`](variants/): PostgreSQL-version-specific build variants
- [`metadata/`](metadata/): shared PostgreSQL version metadata
- [`schema/`](schema/): JSON schemas for package metadata and test contracts
- [`scripts/`](scripts/): build, packaging, SBOM, and verification scripts

Per-extension Windows binary archives for extensions pgextwin builds itself are published in [GitHub Releases](https://github.com/pgextwin/build/releases).

### Feed, install grant, and provenance

- **Signed feed (fixed URL):** <https://pgextwin.github.io/catalog/feed/v1/current.json>
- **Install grant (fixed URL):** <https://pgextwin.github.io/catalog/grant/v1/current.json>

Releases use SLSA/Sigstore provenance attestation verified against the signed install grant before installation:

- **Existing 250 of 296 slots:** Carry provenance from the frozen legacy builder identity (the former build repository, now `pgextwin/build-dev`, repo ID `1405931353`, workflow `central-extension-attested.yml`, `refs/heads/main`), accepted only when matching the signed install grant from `pgextwin/catalog` (repo ID `1512723737`).
- **Existing 46 slots (11 extensions):** Slots without per-asset attestation are accepted via the frozen `production-evidence-46.json` `observed-production` exception.
- **Future update builds:** Emit provenance from `pgextwin/build` (repo ID `1512723678`) tag refs (`refs/tags/<releaseTag>`) and leave the exception.

### Compatibility notes, policy, and upstream contact

- **Unofficial builds and upstream differences:** pgextwin distributes unofficial builds. Upstream projects maintain the extensions themselves; Windows-build-specific issues belong to pgextwin rather than upstream.
- **Inclusion and licence policy:** Every listed version undergoes per-version licence checks, signature verification, and fetched-byte integrity verification. Official Windows binaries are fetched where published; pgextwin builds its own binaries only when none exist.
- **Listing changes or removal:** Upstream maintainers can request listing changes or removal via [Catalog Discussions](https://github.com/pgextwin/catalog/discussions) or [Catalog Issues](https://github.com/pgextwin/catalog/issues).

### Related documentation

- [Contributing Guide](CONTRIBUTING.md) · [Security Policy](SECURITY.md) · [Support](SUPPORT.md) · [Release Notes](docs/releases/release-notes-en.md) · [Third-Party Notices](THIRD-PARTY-NOTICES.md)

## License

- **pgextwin build tooling and documentation:** [PostgreSQL License](LICENSE)
- **Extensions and bundled components:** Each distributed extension retains its own upstream licence and notices. See [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md).
