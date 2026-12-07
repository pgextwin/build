# pgextwin architecture — central Windows extension fleet

> Current operating contract: [Chat-first publication](chat-first-publication.md), [Fleet policy](automation-fleet.md), [Test Contract v2](test-contract-v2.md), [central Publisher arming](central-publisher-arming.md), [Issue #510](https://github.com/pgextwin/build/issues/510).
> The live protected repositories, versioned policies and genuine GitHub Runs remain authoritative. This document grants no release authorization.

## Single sources of truth

| Scope | Authoritative location | Responsibility |
| --- | --- | --- |
| Registered native extension identities and policy | `pgextwin/build/metadata/automation-fleet.json` on protected `main` | Membership, update strategy, candidate mode and release policy. Do not duplicate the roster. |
| Extension declarations and adapter | `extensions/<name>/extension.json` and its referenced files in `pgextwin/build` | Source identity and immutable pins, target PG majors, Windows x64, build/packaging, watch, license and test contracts. |
| Shared implementation and validation | `schema/central-extension.schema.json`, shared scripts and central workflows in `pgextwin/build` | Common manifest validation, native Windows build, package, test and source-bound evidence. |
| Signed source and formal native releases | Protected `pgextwin/build` and applicable Publisher/issuer policies | Authentic signing and independent verification; central Release tags are extension-qualified. |
| Public versions and website delivery | `pgextwin/catalog`, original Release assets and the [catalog website](https://pgextwin.github.io/catalog/en/) | Version-specific download links, hashes and evidence; catalog serves the current website. |

The individual native extension repositories and the old website repository are archived. Their identities, historical releases, fixed-commit capability sources and immutable evidence remain valid references where the corresponding contract requires them. They are not the destination for new native builds or releases. Do not bulk rewrite those references. The two external PG18 test sources from [#112](https://github.com/pgextwin/build/issues/112) remain under their separate policy; they are not native Fleet members.

## Established shared execution paths

1. **Watch/prepare:** The central [Fleet watch](automation-fleet.md) reads protected Fleet policy and extension declarations. Only an eligible genuine scheduled event can authorize its scheduled candidate route. Preserve the event, actor, run attempt and pinned candidate identity; do not relabel a read-only or dispatched run as a genuine schedule or original PR run.
2. **Build/test:** The central manifest, its referenced adapter and tests drive the Windows PG matrix. Resolve supported majors against protected [PostgreSQL lifecycle](postgresql-lifecycle.md). Require applicable native functional and package checks; retain source-specific installation and test semantics.
3. **Source/sign:** The central signed-main workflow (`.github/workflows/central-signed-main.yml`) and its applicable authentic authorization are separate from unsigned candidate CI. Verify the original event, actor, attempt, protected main SHA, completed successful signing and required independent evidence before using that source.
4. **Publish:** Follow the [central Publisher procedure](central-publisher-arming.md) and applicable versioned policies, including the dedicated App/Environment, issuer, independent verification, original Run and create-only Release. Owner intent does not replace technical authorization. Never publish from a candidate PR or a `PUBLISH_DENY` path.
5. **Postpublish:** Update the catalog through its applicable protected, verified route. The legacy signed-release sync verifier is not a substitute for central release verification; do not force a central tag through a legacy repository/tag contract. Confirm Catalog, Website JA/EN and required actual public ZIP/hash checks before claiming `PUBLIC_COMPLETE`.

Keep shared code and source identities pinned as their contracts require. Do not rewrite archived callers or immutable evidence to claim uniformity.

## Smallest safe path to an additional native extension (Issue #510)

1. **Choose a real upstream:** Verify stable ref, immutable source commit, license/NOTICE, runtime dependencies, Windows/MSVC feasibility, supported PostgreSQL majors and source-specific build/SQL behavior. Use an existing registered regression fixture for a pilot; do not fabricate an upstream release.
2. **Reuse the central declaration:** Use an existing successful `extensions/<name>/extension.json` and `schema/central-extension.schema.json` as the basis. Add only necessary adapter, package, license and test files. Preserve per-major source mappings when upstream genuinely differs.
3. **Register centrally once:** Add the matching unique identity and policy in `metadata/automation-fleet.json` through a protected PR. Confirm the real central candidate and Publisher policy separately; Fleet membership alone is not publication authorization.
4. **Validate nonpublishing:** Exercise common manifest/schema checks, source-pinned native Windows PG matrix, package and functional proof. Do not substitute Linux-only schema validation for native functional acceptance.
5. **Promote through protected gates:** Check required CI on the exact PR head, protected merge and original postmerge event/results. Follow only the permitted source-bound reuse contract; do not rerun successful Runs to manufacture evidence. [Windows CI evidence and exceptions](issue311-r06-original-child-join.md#windows-ci-の代替証拠)
6. **Publish separately if eligible:** For a real stable update, use a fresh authorized signed source tied to protected main, required independent verification, formal Publisher and create-only Release, followed by Catalog and Website verification. An onboarding dry run does not imply formal publication.

## Source-specific adapters

- **`pg_hint_plan` and `pgaudit`:** Preserve per-PostgreSQL upstream refs/commits.
- **`pg_bigm`:** Preserve dated upstream tag resolution and packaging adapter.
- **`set_user`:** Preserve shared preload and actual role transition/reset behavior.
- **`plpgsql_check`:** Preserve tested SQL/C exports and distinct signing and Publisher authorization.
- **`pg_repack`, `wal2json` and other special packages:** Respect executable, logical decoding, preload, SQL and installation requirements.

This is a reuse-first contract. Keep accepted public artifacts and protected policies intact; use [#510](https://github.com/pgextwin/build/issues/510) for independent onboarding/commonization acceptance. Resolve maintained PostgreSQL majors dynamically against lifecycle policy; do not silently include EOL majors in new packages.
