# Central Publisher (`publish-central`) Arming Procedure

This document defines the exact, code-verified arming requirements and operational sequence for publishing a central signed release via `/pgextwin publish-central ...` on `pgextwin/build` Issue #311.

## 1. Design Conclusion: How K3 Re-verification Binds to M1 Signing Runs

In `scripts/central-publisher-contract.py`, `admit()` runs `check_main()`, `check_policy()`, `signing_run()`, `verify_tag()`, `verify_packages()`, `issuer_evidence()`, and `rerun_k3()` (`scripts/verify-central-k3-admission.py::verify_central_k3_admission()`).

### Required ticket and issuance policy
- **Issuer workflow**: `pgextwin/local-auth-issuer/.github/workflows/issue-ticket.yml` (`workflowId: 421122469`, `ref: main`, `use_test_fixture: false`).
- **Ticket type**: Production `LOCAL_AUTH_REQUEST_V1` ticket signed with `local-auth-prod-1` (Ed25519 key matching `metadata/local-candidate-authority.json` epoch 3) and durably claimed at `refs/claims/<requestId>` (`claim.json`).
- **Artifact**: `local-auth-production-ticket` uploaded by the issuer run, containing exactly three files: `ticket.json`, `inputs.json`, and `claim-result.json`.
- **Binding to M1 signing run (`central-signed-main.yml`)**:
  - `verify_central_k3_admission()` does **not** bind the ticket's `consumerRunId` (Path A), `initialAnchor.commentId` (Path B), or `mergedAnchor.commentId` (Path A v2 `merged-candidate`) directly to the M1 `signing_run_id`.
  - Instead, K3 binds the ticket and M1 signing run through:
    1. **Extension identity**: `ticket["repository"] == "pgextwin/build"`, extension name (`inputs["plan"]["extension"]` in Path A, `inputs["extension"]` in Path B and Path A v2), and `inputs["centralScope"]` (`central_scope()` in Path A, `central_initial_scope()` in Path B, `central_merged_candidate_scope()` in Path A v2).
    2. **Maintained PG series & upstream pins**: `inputs["sources"]` must match every maintained major (`15..19`) and exact `(ref, version, commit)` declared in `extensions/<ext>/extension.json` at `central_main_sha` (which in turn must match `PACKAGE-INFO.json` inside every signed ZIP).
    3. **Protected `main` SHA & base SHA**: `request["sha"]` must equal live protected `pgextwin/build` `refs/heads/main`. `ticket_base_sha` (`ticket["targetMainSha"]`) may equal `central_main_sha` or an earlier protected `main` SHA whose `extensions/<ext>/extension.json` blob SHA equals `ticket["manifestBlob"]`.
    4. **Authentic signing event**: `live_run["event"]` must be in `CENTRAL_AUTHENTIC_EVENTS` (`"schedule"` or `"issue_comment"`).

### Critical operational constraints discovered from code
1. **10-minute effective ticket TTL (`sign_ticket.py`) / 15-minute verifier upper bound (`verify-local-authorized-candidate.py`)**:
   - The issuer (`sign_ticket.py`) signs tickets with a **10-minute (600s) effective TTL**; the verifier (`verify-local-authorized-candidate.py`) enforces `expiresAt - issuedAt <= 15 minutes` as an upper bound and `now < expiresAt`.
   - Every `publish-central` phase (`central_publisher_intake_request`, `isolated_central_formal_publisher` `prepare` and `publish`) must complete **within the 10-minute effective ticket TTL**. Expired tickets always fail with `K3_TICKET_EXPIRED_OR_INVALID_WINDOW`.
2. **Protected `main` HEAD alignment (`check_main` / `verify_main`)**:
   - Merging an arming PR advances `pgextwin/build` `main`. Any M1 signing run produced on an older SHA will fail with `CPUB_PROTECTED_SHA_MISMATCH`. A fresh M1 signing run on the post-merge `main` HEAD is required.
3. **Three production issuance paths (`scripts/local-auth-candidate.py`)**:
   - **Path A (`issuance_mode: fleet-candidate`, default — unchanged)**:
     - Used by the scheduled fleet writer (`fleet-upstream-watch.yml` -> `fleet-candidate.yml`) to open draft candidate PRs.
     - Accepts an **`in_progress`** `schedule` run (attempt `1`) or a successfully completed run from the last 30 minutes of `.github/workflows/fleet-upstream-watch.yml` on `pgextwin/build` `main` (`consumer_run_id`), and requires a **new upstream stable update** relative to `target_main_sha`'s `extensions/<ext>/extension.json` (`STABLE_UPDATE_REQUIRED`).
   - **Path A v2 (`issuance_mode: merged-candidate`)**:
     - Post-signing issuance contract for second and subsequent central releases whose exact upstream update was proposed by the pinned fleet candidate App (`pgextwin-fleet-candidate[bot]`) and merged onto protected `pgextwin/build:main` by owner `ShutenOishi`.
     - Moves candidate PR review, merge, and M1 signing (`central-signed-main.yml`) **before** minting the 10-minute ticket, keeping the 10-minute `sign_ticket.py` TTL and 15-minute LA1 verifier upper bound unchanged.
     - Enforces the conjunction of:
       1. **Owner Issue #311 command anchor**: An unedited (`created_at == updated_at`) comment on open non-PR `pgextwin/build` Issue #311 by owner `ShutenOishi` (`id == 27071164`, `type == "User"`), posted within the 15-minute freshness window (`-60s <= age <= 900s`), with exact single-line body `/pgextwin authorize-merged-candidate ext=<ext> pr=<PR> sha=<target_main_sha>`.
       2. **Tag-stem non-existence guard**: `git/matching-refs/tags/<ext>/<tag_stem>- == []` on `pgextwin/build` for the target version declared at `target_main_sha`.
       3. **Bot-origin & merge-lineage verification (`fleet_candidate_origin.verify_central_merged_candidate`)**: Merged PR authored by `pgextwin-fleet-candidate[bot]` (`id == 360130318`, `appId == 5883832`) and merged by `ShutenOishi`, exact central branch and unique `<!-- pgextwin-candidate:v1:<candidateId> -->` marker, canonical `<!-- pgextwin-fleet-origin:v1:... -->` marker verified against the original `fleet-upstream-watch.yml` attempt-1 `schedule` Run / `readonly-fleet` + writer jobs / `Preserve exact App candidate origin` step / unexpired `candidate-decision-<ext>` and exact SHA-256-named `candidate-origin-build-<sha256>` artifacts / monotonic timestamps, recomputed `candidateId` (including full regeneration chain if regenerated from a closed unmerged App PR), original bot commit (`originHeadSha`) strictly a manifest-only child of `originBaseSha` matching `originManifestBlob` and decision pins, any follow-up PR commits authored strictly by `ShutenOishi` without touching P5 paths or other extensions and unforgeably verified via an unedited, non-App `ShutenOishi` PR comment `/pgextwin attest-followup ext=<ext> pr=<PR> head=<prHeadSha> tree=<extTreeSha>` binding the exact PR head and `extensions/<ext>` tree SHA (required for all follow-up commits, signed or unsigned; and if `manifestBlob != originManifestBlob`, strictly limited to adjusting existing positive-integer `packaging.*.expectedCount` and non-empty unique `packaging.*.requiredMatches` fields on non-license, non-optional counted-glob rows while keeping all upstream pins, licenses, and other manifest fields identical; unmodified bot PRs require `originManifestBlob == manifestBlob`), GitHub merge commit preserving `prHeadSha` (either a 2-parent merge commit whose second parent is `prHeadSha` or a 1-parent squash-merge commit whose changed files and blob SHAs exactly match `pr_files`), identical `extensions/<ext>` Git tree entry (`mode == "040000"`, `type == "tree"`, and 40-hex tree SHA), any cross-extension build/smoke-test dependency tree (`extensions/roaringbitmap` for `pgfaceting`), checkout/build metadata and case-insensitive parent-directory tool config inputs (`.gitattributes`, `metadata/postgresql.json`, and any root or `extensions/` `.cargo`, `.gitattributes`, `Directory.Build.{props,targets,rsp}`, `Directory.Packages.props`, `Directory.Solution.{props,targets}`, `MSBuild.rsp`, `NuGet.Config`, `global.json`, `rust-toolchain*`), and shared build helpers (`scripts/central-signing-auth.py`, `scripts/msvc-direct-build.ps1`, `scripts/resolve-matrix.ps1`, plus `scripts/pgrx-build.ps1` for `anon`, blob `mode` + 40-hex SHA) with case-colliding path components rejected across `prHeadSha`, `mergeCommitSha`, and `target_main_sha`, and `mergeCommitSha` equal to or an ancestor of `target_main_sha` with identical `manifestBlob`. (`scripts/candidate-update.py::apply()` also recomputes `source == "upstream"` `expectedCount` values from the pinned upstream Git tree when generating new candidates so future upstream file-count changes land cleanly on the bot commit itself.)
       4. **Pre-signing create-only issuer anchor claim**: Before signing with `LOCAL_AUTH_SIGNING_KEY`, `pgextwin/local-auth-issuer` atomically creates `refs/merged-candidate-anchors/<owner_comment_id>` (`anchor.json`, binding both `originManifestBlob` and `manifestBlob`) via `scripts/claim_merged_candidate_anchor.py`. Replay fails closed with `ANCHOR_CONFLICT` (exit 3) before signing.
       5. **Full source/license & K3 re-verification**: `versioned_sources()` per-major license byte checks at `target_main_sha`, Ed25519 production signing, create-only `refs/claims/<requestId>`, and independent K3 re-verification of the issuer anchor ref/file, live Issue #311 comment, and live PR/origin/merge lineage at intake, prepare, and publish.
   - **Path B (`issuance_mode: initial-central`)**:
     - Dedicated, explicit issuance contract for initial central publication of already-latest extensions on `pgextwin/build` (applies generally to `pg_permissions`, `pg_bigm`, `pgaudit`, and all F3a migrations).
     - Replaces `STABLE_UPDATE_REQUIRED` + `consumer_run_id` with a two-layer freshness and anti-replay anchor:
       1. **Owner Issue #311 command anchor**: An unedited (`created_at == updated_at`) comment on open non-PR `pgextwin/build` Issue #311 by owner `ShutenOishi` (`id == 27071164`, `type == "User"`), posted within the 15-minute owner-comment freshness window (`INITIAL_ANCHOR_MAX_AGE`, `-60s <= age <= 900s`), with exact body `/pgextwin authorize-initial ext=<ext> sha=<target_main_sha>`, combined with an initial-publication guard requiring `git/matching-refs/tags/<ext>/ == []` on `pgextwin/build`.
       2. **Pre-signing create-only issuer anchor claim**: Before signing with `LOCAL_AUTH_SIGNING_KEY`, `pgextwin/local-auth-issuer` atomically creates `refs/initial-anchors/<owner_comment_id>` (`anchor.json`) via `scripts/claim_initial_anchor.py`. Replaying a comment ID fails closed with `ANCHOR_CONFLICT` (exit 3) before signing.
     - Preserves every existing verification unchanged: LA1 Ed25519 signature, `refs/claims/<requestId>` (`claim.json`), epoch 3 / revocation checks, 10-minute effective ticket TTL (15-minute verifier upper bound), `resolve_target_set`, `versioned_sources` byte-for-byte license verification, and ZIP/attestation byte integrity. K3 independently verifies `refs/initial-anchors/<owner_comment_id>` and `anchor.json`.

---

## 2. (a) Fleet & Central Publisher Arming Changes

### Why `pgextwin/build` must NOT be added to `metadata/automation-fleet.json`
PR-B9 (`#722`) established that `metadata/automation-fleet.json` is strictly a 26-extension registry. Adding a `pgextwin/build` row breaks consumers regardless of `mode`:
- **`mode: "BUILD"` (`candidateEnabled: true`)**: Breaks 21 existing test suites (`fleet-policy.central_policy` exact-set match against `metadata/release-promotion.json`, `automatic-postmerge-audit-bridge` / `bind-native-candidate-audit-live` exact-set match against `UPSTREAMS`, `fleet-upstream-watch` fetching `pgextwin/build/config/extension.json` -> 404 `INDETERMINATE` halting all 26-extension candidate generation, `fleet-candidate`, `ci-router`, `test-central-k3-admission.py` TC-19b).
- **`mode: "OFF"` (`candidateEnabled: false`)**: Breaks 25 existing test suites **and** causes `publisher-scoped-token.py::valid_fleet()` (`fleet_policy.members(fleet, require_build=True)`) to fail with `"complete BUILD opt-in is required"`, preventing `publish-central` itself from passing `check_policy()`.

### Exact arming changes in this repository
1. **`metadata/automation-fleet.json`**:
   - Keep the 26-extension entries unchanged (no `pgextwin/build` row).
   - Update the target extension's entry `"reason"` to `"Central publication enabled"` (currently armed: `pgextwin/pg_permissions`, `pgextwin/pg_bigm`, `pgextwin/pgaudit`, `pgextwin/pg_track_settings`, `pgextwin/pgtap`, `pgextwin/pg_profile`, `pgextwin/hypopg`, `pgextwin/pg_wait_sampling`, `pgextwin/pg_failover_slots`, `pgextwin/wal2json`, `pgextwin/set_user`, `pgextwin/pg_qualstats`, `pgextwin/pg_show_plans`, `pgextwin/odbc_fdw`, `pgextwin/pg_squeeze`, `pgextwin/pg_partman`, `pgextwin/pg_variables`, `pgextwin/pg_store_plans`, `pgextwin/pg_cron`, `pgextwin/plpgsql_check`, `pgextwin/pg_ivm`, `pgextwin/orafce`, `pgextwin/pg_hint_plan`, `pgextwin/pg_repack`, `pgextwin/pg_textsearch`, `pgextwin/pgmq`, `pgextwin/system_stats`, `pgextwin/h3`, `pgextwin/duckdb_fdw`, `pgextwin/powa`, `pgextwin/index_advisor`, `pgextwin/rum`, `pgextwin/http`, `pgextwin/credcheck`, `pgextwin/roaringbitmap`, `pgextwin/pg_tle`, `pgextwin/pg_incremental`, `pgextwin/vector`, `pgextwin/timeseries`, `pgextwin/pg_dbms_metadata`, `pgextwin/pgfr_record`, `pgextwin/pgfr_analyze`, `pgextwin/pg_statviz`, `pgextwin/pgfaceting`, `pgextwin/pgbouncer_fdw`, `pgextwin/pgq`, `pgextwin/sslutils`, `pgextwin/timescaledb`, `pgextwin/anon`, `pgextwin/pglogical`).
2. **`metadata/central-publisher.json`** (P5-protected policy under `metadata/`):
   ```json
   {
     "schemaVersion": 1,
     "repository": "pgextwin/build",
     "enabled": true,
     "reason": "Central Publisher enabled"
   }
   ```
   - `scripts/central-publisher-contract.py::check_policy()` strictly validates both `metadata/automation-fleet.json` (extension opt-in `reason == "Central publication enabled"`) and `metadata/central-publisher.json` (`schemaVersion == 1`, `repository == "pgextwin/build"`, `enabled is True`, `reason == "Central Publisher enabled"`), then validates the combined target via `publisher-scoped-token.py::valid_fleet()`.
   - Setting `"enabled": false` in `metadata/central-publisher.json` immediately re-engages fail-closed (`CPUB_POLICY_NOT_ENABLED`).

The existing **Nonpublishing Publisher App proof** is an operational check, not
release admission. Overall success requires scope, the expected Git blob SHA
and verified revocation. A same-token HTTP 401 after revocation can appear in a
denied run if another step failed. Inspect the fixed `failureStage` in its report:
`SCOPED_TOKEN_ADMISSION`, `REPOSITORY_ARCHIVED`, `GIT_BLOB_WRITE`,
`GIT_BLOB_PROOF` or `TOKEN_REVOCATION`. Read `revocationStatus` separately:
`verified`, `not_verified`, or `not_attempted`. This observation does not
override an earlier failure or grant release authority. A known archive cannot prove WRITE;
do not unarchive it or treat the denial as a completed proof just to enable a
release. Have the maintainers review a proof aimed at the current, already
authorized central publication repository. Keep scopes, real WRITE validation
and the revocation check unchanged.

---

## 3. (b) Issuance Policy Generation Procedure

### Path A: Standard upstream update (`issuance_mode: fleet-candidate`)
1. Trigger `pgextwin/local-auth-issuer/.github/workflows/issue-ticket.yml` (`workflowId: 421122469`) with:
   - `operation`: `candidate`
   - `issuance_mode`: `fleet-candidate` (default)
   - `repository`: `pgextwin/build`
   - `target_main_sha`: `<40-hex protected main SHA of pgextwin/build>`
   - `consumer_run_id`: `<in-progress or successfully completed within the last 30 minutes fleet-upstream-watch.yml schedule Run ID>`
   - `extension`: `<extension>`
   - `use_test_fixture`: `false`

### Path A v2: Merged bot candidate (`issuance_mode: merged-candidate`)
1. **Complete PR review, merge, and M1 signing FIRST** on the post-merge protected `pgextwin/build:main` SHA (`<H1>`). Wait for `central-signed-main.yml` (`attempt=1`, `head_sha=<H1>`, `conclusion=success`) and record `<SIGNING_RUN_ID>`.
2. **Post the owner anchor comment on `pgextwin/build` Issue #311** (must not be edited; 15-minute freshness window and single-use):
   ```text
   /pgextwin authorize-merged-candidate ext=<extension> pr=<CANDIDATE_PR_NUMBER> sha=<H1>
   ```
   Record the numeric comment ID (`<OWNER_COMMENT_ID>`).
3. **Immediately dispatch `pgextwin/local-auth-issuer/.github/workflows/issue-ticket.yml` (`workflowId: 421122469`) on `main`** (must be dispatched by `ShutenOishi`):
   ```bash
   gh workflow run issue-ticket.yml -R pgextwin/local-auth-issuer --ref main \
     -f operation=candidate \
     -f issuance_mode=merged-candidate \
     -f repository=pgextwin/build \
     -f target_main_sha=<H1> \
     -f extension=<extension> \
     -f owner_comment_id=<OWNER_COMMENT_ID> \
     -f candidate_pr_number=<CANDIDATE_PR_NUMBER> \
     -f use_test_fixture=false
   ```
   *(Leave `consumer_run_id`, `inputs_json`, and `repository_id` empty; the workflow fails closed if any of them are set.)*
   Confirm both `local-auth-production-ticket` and `local-auth-merged-candidate-anchor` artifacts succeed.

### Path B: Initial central publication (`issuance_mode: initial-central`)
1. **Post the owner anchor comment on `pgextwin/build` Issue #311** (must not be edited; 15-minute owner-comment freshness window via `INITIAL_ANCHOR_MAX_AGE` and single-use):
   ```text
   /pgextwin authorize-initial ext=<extension> sha=<40-hex protected main SHA>
   ```
   Record the numeric comment ID (`<OWNER_COMMENT_ID>`).
2. **Immediately dispatch `pgextwin/local-auth-issuer/.github/workflows/issue-ticket.yml` (`workflowId: 421122469`) on `main`**:
   ```bash
   gh workflow run issue-ticket.yml -R pgextwin/local-auth-issuer --ref main \
     -f operation=candidate \
     -f issuance_mode=initial-central \
     -f repository=pgextwin/build \
     -f target_main_sha=<NEW_MAIN_SHA> \
     -f extension=<extension> \
     -f owner_comment_id=<OWNER_COMMENT_ID> \
     -f use_test_fixture=false
   ```
   *(Leave `consumer_run_id`, `inputs_json`, and `repository_id` empty; the workflow fails closed if any of them are set.)*

### Assemble the 8-field `CENTRAL_PUBLISHER_K3_ISSUANCE_POLICY` JSON (common to Path A, Path A v2, and Path B)
From the completed issuer run (`<ISSUER_RUN_ID>`):
```bash
ISSUER_RUN_ID=<run_id>
ISSUER_MAIN_SHA=$(gh api "repos/pgextwin/local-auth-issuer/actions/runs/${ISSUER_RUN_ID}" --jq '.head_sha')
gh run download "${ISSUER_RUN_ID}" -R pgextwin/local-auth-issuer -n local-auth-production-ticket -D /tmp/issuer-ticket
# Extract fields from /tmp/issuer-ticket/claim-result.json:
# requestId, commit (as claimCommitSha), ticketSha256
```
Construct compact JSON with the exact 8 keys required by `scripts/local-auth-live.py::_validate_issuance_policy()`:
```json
{
  "repository": "pgextwin/local-auth-issuer",
  "mainSha": "<ISSUER_MAIN_SHA>",
  "workflowPath": ".github/workflows/issue-ticket.yml",
  "workflowId": 421122469,
  "runId": 12345678901,
  "claimCommitSha": "<claim-result.json .commit>",
  "requestId": "<claim-result.json .requestId>",
  "ticketSha256": "<claim-result.json .ticketSha256>"
}
```
Verify that `sha256sum /tmp/issuer-ticket/ticket.json` matches `ticketSha256` and that `expiresAt` in `ticket.json` has enough remaining time within the 10-minute effective ticket TTL (defined by `sign_ticket.py`; verifier upper bound is 15 minutes).

---

## 4. (c) Repository Variable and Secret Configuration

Configure both items on `pgextwin/build` (at repository level, because `central_publisher_intake_request` runs outside the `publisher` environment while `isolated_central_formal_publisher` runs inside `environment: publisher` and inherits repository-level vars/secrets):

| Name | Kind | Purpose | How to generate / obtain |
| --- | --- | --- | --- |
| `CENTRAL_PUBLISHER_ISSUER_READ_TOKEN` | Repository Secret | Read-only token for `pgextwin/local-auth-issuer` (private repo) used by `issuer_evidence()`, `verify_claim()`, `verify_initial_anchor_claim()`, and `verify_merged_candidate_anchor_claim()` | Create a fine-grained PAT (or read-only GitHub App token) scoped **exclusively** to `pgextwin/local-auth-issuer` with `Actions: Read-only` (runs, workflows, artifacts) and `Contents: Read-only` (git refs, `claim.json`, and `anchor.json`). No write permissions. |
| `CENTRAL_PUBLISHER_K3_ISSUANCE_POLICY` | Repository Variable | Trusted 8-field JSON pinning the exact issuer run, main SHA, claim commit, request ID, and ticket SHA-256 | Generated per publication attempt from the fresh `issue-ticket.yml` run per Section 3 above. Must be refreshed whenever a new ticket is issued (within the ticket TTL). |

*(Existing `publisher` environment variables/secrets `PGEXTWIN_PUBLISHER_APP_ID`, `PGEXTWIN_PUBLISHER_INSTALLATION_ID`, and `PGEXTWIN_PUBLISHER_APP_PRIVATE_KEY` remain unchanged.)*

---

## 5. (d) End-to-End Live Sequence (Path B, Fitting Inside the 10-Minute Effective Ticket TTL)

Because M1 signing (`central-signed-main.yml`) takes several minutes and does **not** require a ticket, always complete M1 signing **before** issuing the short-lived Path B ticket:

1. **Merge the Path B PRs** (`pgextwin/build` and `pgextwin/local-auth-issuer`) into `main`. Record the new protected `pgextwin/build` `main` HEAD SHA (`<NEW_MAIN_SHA>`).
2. **Ensure `CENTRAL_PUBLISHER_ISSUER_READ_TOKEN` is set** as a repository secret on `pgextwin/build`.
3. **Run M1 central signing FIRST on `<NEW_MAIN_SHA>`**:
   - Post `/pgextwin sign-main <extension>` on `pgextwin/build` Issue #311 (or wait for the scheduled run) and wait until `central-signed-main.yml` finishes with `conclusion=success`, `attempt=1`, `head_sha=<NEW_MAIN_SHA>`. Record `<NEW_SIGNING_RUN_ID>`.
4. **Start the 15-minute owner-comment freshness window (`INITIAL_ANCHOR_MAX_AGE`) — post the Path B owner anchor comment on Issue #311**:
   ```text
   /pgextwin authorize-initial ext=<extension> sha=<NEW_MAIN_SHA>
   ```
   Record `<OWNER_COMMENT_ID>`.
5. **Immediately dispatch `issue-ticket.yml` (`issuance_mode=initial-central`)** per Section 3 Path B (~1 minute runtime). Confirm both artifacts (`local-auth-production-ticket` and `local-auth-initial-anchor`) succeed.
6. **Immediately set `CENTRAL_PUBLISHER_K3_ISSUANCE_POLICY`** repository variable on `pgextwin/build` with the 8-field JSON from Step 5:
   ```bash
   gh variable set CENTRAL_PUBLISHER_K3_ISSUANCE_POLICY -R pgextwin/build --body '<8-field-compact-json>'
   ```
7. **Immediately post the owner publish command on `pgextwin/build` Issue #311** (Steps 5–7 together take ~3–5 minutes, well within the 10-minute effective ticket TTL defined by `sign_ticket.py`; the 15-minute window is `INITIAL_ANCHOR_MAX_AGE` for the owner comment and the LA1 verifier upper bound):
   ```text
   /pgextwin publish-central ext=<extension> pg=19 sha=<NEW_MAIN_SHA> run=<NEW_SIGNING_RUN_ID> attempt=1 tag=<extension>/v<version>-windows.1
   ```
   *(Example for Pilot 1: `/pgextwin publish-central ext=pg_permissions pg=19 sha=<NEW_MAIN_SHA> run=<NEW_SIGNING_RUN_ID> attempt=1 tag=pg_permissions/v1.6-windows.1`)*
8. **Verify completion**:
   - Confirm `central_publisher_intake_request` and `isolated_central_formal_publisher` both succeed.
   - Confirm the `central-zip-t0-t3-manifest-<extension>` artifact and the created GitHub Release `<extension>/v<version>-windows.1` on `pgextwin/build`.
   - Confirm `refs/initial-anchors/<OWNER_COMMENT_ID>` (`anchor.json`) and `refs/claims/<requestId>` (`claim.json`) exist durably in `pgextwin/local-auth-issuer`.

---

## 6. Path B Gate Contract (Pass Criteria, Named Evidence Artifacts, Evaluation Path)

1. **Concrete Pass Criteria**:
   - `issuance_mode == "initial-central"`, `operation == "candidate"`, `use_test_fixture == false`, `repository == "pgextwin/build"`, `extension` registered in `metadata/automation-fleet.json` and declared in `extensions/<ext>/extension.json` with `license.verifyAgainstUpstream == true`, and `consumer_run_id` / `inputs_json` / `repository_id` empty.
   - Protected `pgextwin/build` `main` SHA equals `target_main_sha` before and after `versioned_sources` (zero drift).
   - `metadata/local-candidate-authority.json` at `central_main_sha` is `mode == "ENFORCE"`, `publication == false`, `policyEpoch == 3`, `issuerKeyId == "local-auth-prod-1"`, within `[delegationStartsAt, delegationEndsAt)`, with exact `rateLimits`.
   - No existing central release tag for `<ext>` on `pgextwin/build` (`git/matching-refs/tags/<ext>/ == []`).
   - Owner Issue #311 comment is on open non-PR Issue #311, authored by `ShutenOishi` (`id == 27071164`, `type == "User"`), unedited (`created_at == updated_at`), fresh (`-60s <= now - created_at <= 900s`), with exact body `/pgextwin authorize-initial ext=<ext> sha=<target_main_sha>`.
   - All maintained PG majors (`15..19` or active lifecycle majors) and versioned upstream/packaging/build licenses verify byte-for-byte against `target_main_sha` and pinned upstream commits.
   - Pre-signing create-only ref `refs/initial-anchors/<owner_comment_id>` (`anchor.json`) succeeds in `pgextwin/local-auth-issuer` (replay exits `3` `ANCHOR_CONFLICT` before signing), followed by Ed25519 production signing and post-signing create-only `refs/claims/<requestId>` (`claim.json`).
   - K3 re-verification (`scripts/verify-central-k3-admission.py`) returns `status == "K3_ADMISSION_VERIFIED_NONPUBLISHING"`, `verified == true`, `admission.issuanceMode == "initial-central"`, and validates against `schema/central-k3-admission-result.schema.json`.
2. **Named Evidence Artifacts**:
   - `pgextwin/local-auth-issuer`: durable ref `refs/initial-anchors/<owner_comment_id>` (`anchor.json`), durable ref `refs/claims/<requestId>` (`claim.json`), workflow artifact `local-auth-production-ticket` (`ticket.json`, `inputs.json`, `claim-result.json`), and workflow artifact `local-auth-initial-anchor` (`initial-anchor-result.json`).
   - `pgextwin/build`: schema-validated K3 admission result JSON (`central-k3-admission-result.json` matching `schema/central-k3-admission-result.schema.json`) containing `admission.issuanceMode == "initial-central"`, `admission.initialAnchor`, `canonicalReferences.issuerInitialAnchorRef`, and `canonicalReferences.issuerInitialAnchorFile`.
3. **Executable Evaluation Path**:
   - In `pgextwin/build` (runs in `.github/workflows/validate.yml`):
     ```bash
     python3 -m unittest tests/test-verify-local-authorized-candidate.py \
       tests/test-local-auth-central.py \
       tests/test-local-auth-live.py \
       tests/test-central-k3-admission.py \
       tests/test-central-publisher-boundary.py
     ```
   - In `pgextwin/local-auth-issuer` (runs in `.github/workflows/test.yml`):
     ```bash
     LOCAL_AUTH_VERIFIER_PATH=../build/scripts/verify-local-authorized-candidate.py \
       python3 -m unittest discover -s tests -v
     ```
