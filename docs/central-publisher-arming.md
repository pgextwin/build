# Central Publisher (`publish-central`) Arming Procedure

This document defines the exact, code-verified arming requirements and operational sequence for publishing a central signed release via `/pgextwin publish-central ...` on `pgextwin/build` Issue #311.

## 1. Design Conclusion: How K3 Re-verification Binds to M1 Signing Runs

In `scripts/central-publisher-contract.py`, `admit()` runs `check_main()`, `check_policy()`, `signing_run()`, `verify_tag()`, `verify_packages()`, `issuer_evidence()`, and `rerun_k3()` (`scripts/verify-central-k3-admission.py::verify_central_k3_admission()`).

### Required ticket and issuance policy
- **Issuer workflow**: `pgextwin/local-auth-issuer/.github/workflows/issue-ticket.yml` (`workflowId: 421122469`, `ref: main`, `use_test_fixture: false`).
- **Ticket type**: Production `LOCAL_AUTH_REQUEST_V1` ticket signed with `local-auth-prod-1` (Ed25519 key matching `metadata/local-candidate-authority.json` epoch 2) and durably claimed at `refs/claims/<requestId>` (`claim.json`).
- **Artifact**: `local-auth-production-ticket` uploaded by the issuer run, containing exactly three files: `ticket.json`, `inputs.json`, and `claim-result.json`.
- **Binding to M1 signing run (`central-signed-main.yml`)**:
  - `verify_central_k3_admission()` does **not** bind the ticket's `consumerRunId` directly to the M1 `signing_run_id` (they are distinct runs: `fleet-upstream-watch.yml` vs. `central-signed-main.yml`).
  - Instead, K3 binds the ticket and M1 signing run through:
    1. **Extension identity**: `ticket["repository"] == "pgextwin/build"`, `inputs["plan"]["extension"] == <ext>`, `inputs["centralScope"] == central_scope(<ext>, branch)`.
    2. **Maintained PG series & upstream pins**: `inputs["sources"]` must match every maintained major (`15..19`) and exact `(ref, version, commit)` declared in `extensions/<ext>/extension.json` at `central_main_sha` (which in turn must match `PACKAGE-INFO.json` inside every signed ZIP).
    3. **Protected `main` SHA & base SHA**: `request["sha"]` must equal live protected `pgextwin/build` `refs/heads/main`. `ticket_base_sha` (`ticket["targetMainSha"]`) may equal `central_main_sha` or an earlier protected `main` SHA whose `extensions/<ext>/extension.json` blob SHA equals `ticket["manifestBlob"]`.
    4. **Authentic signing event**: `live_run["event"]` must be in `CENTRAL_AUTHENTIC_EVENTS` (`"schedule"` or `"issue_comment"`).

### Critical operational constraints discovered from code
1. **15-minute ticket TTL (`verify-local-authorized-candidate.py`)**:
   - `expiresAt - issuedAt <= 15 minutes` and `now < expiresAt`.
   - Every `publish-central` phase (`central_publisher_intake_request`, `isolated_central_formal_publisher` `prepare` and `publish`) must complete **within 15 minutes** of ticket issuance. Expired tickets always fail with `K3_TICKET_EXPIRED_OR_INVALID_WINDOW`.
2. **Protected `main` HEAD alignment (`check_main` / `verify_main`)**:
   - Merging an arming PR advances `pgextwin/build` `main`. Any M1 signing run produced on an older SHA (e.g., Run `46320144365` at `6942813f2f656e815ab73529c78131c3a1823f8b`) will fail with `CPUB_PROTECTED_SHA_MISMATCH`. A fresh M1 signing run on the post-merge `main` HEAD is required.
3. **Production issuer prerequisites (`scripts/local-auth-candidate.py::prepare()`)**:
   - When `issue-ticket.yml` runs with `use_test_fixture: false`, it invokes `scripts/local-auth-candidate.py`:
     - `consumer_run_id` must be an **`in_progress`** `schedule` run (attempt `1`) of `.github/workflows/fleet-upstream-watch.yml` on `pgextwin/build` `main` (`INVALID_CONSUMER_RUN` otherwise).
     - `candidate.plan()` must detect a **new upstream stable update** relative to `target_main_sha`'s `extensions/<ext>/extension.json` (`plan["status"] == "candidate"`, `not pinOnly`, `not initialOnly`; `STABLE_UPDATE_REQUIRED` otherwise).
   - **Implication for initial pilot publication (`pg_permissions 1.6`)**: Because `extensions/pg_permissions/extension.json` on `main` already declares the latest upstream stable release (`REL_1_6` / `1.6`), `local-auth-candidate.py` rejects production ticket issuance with `STABLE_UPDATE_REQUIRED` (`use_test_fixture: true` is also unusable because it signs with `LOCAL_AUTH_TEST_SIGNING_KEY` and uploads `local-auth-test-ticket`).
   - **Non-weakening resolution paths**:
     - **Path A (standard upstream update cycle)**: Publish on the first genuine upstream stable update detected by `fleet-upstream-watch.yml` -> `local-authorized-candidate.yml` (which emits `central-auth-evidence-<ext>` and a production `issue-ticket.yml` run).
     - **Path B (dedicated initial-publication issuance contract)**: Design and audit a separate, P5-protected owner-authorized issuance path for already-latest initial central extensions (out of scope for this arming PR; no K3 verification bypass is permitted).

---

## 2. (a) Fleet & Central Publisher Arming Changes

### Why `pgextwin/build` must NOT be added to `metadata/automation-fleet.json`
PR-B9 (`#722`) established that `metadata/automation-fleet.json` is strictly a 26-extension registry. Adding a `pgextwin/build` row breaks consumers regardless of `mode`:
- **`mode: "BUILD"` (`candidateEnabled: true`)**: Breaks 21 existing test suites (`fleet-policy.central_policy` exact-set match against `metadata/release-promotion.json`, `automatic-postmerge-audit-bridge` / `bind-native-candidate-audit-live` exact-set match against `UPSTREAMS`, `fleet-upstream-watch` fetching `pgextwin/build/config/extension.json` -> 404 `INDETERMINATE` halting all 26-extension candidate generation, `fleet-candidate`, `ci-router`, `test-central-k3-admission.py` TC-19b).
- **`mode: "OFF"` (`candidateEnabled: false`)**: Breaks 25 existing test suites **and** causes `publisher-scoped-token.py::valid_fleet()` (`fleet_policy.members(fleet, require_build=True)`) to fail with `"complete BUILD opt-in is required"`, preventing `publish-central` itself from passing `check_policy()`.

### Exact arming changes in this repository
1. **`metadata/automation-fleet.json`**:
   - Keep the 26-extension entries unchanged (no `pgextwin/build` row).
   - Update the `pgextwin/pg_permissions` entry's `"reason"` to `"Central publication enabled"`.
2. **`metadata/central-publisher.json`** (new P5-protected policy under `metadata/`):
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

---

## 3. (b) Issuance Policy Generation Procedure

When an eligible central candidate update is detected (or once an audited initial-publication issuer path exists):

1. **Trigger `pgextwin/local-auth-issuer/.github/workflows/issue-ticket.yml` (`workflowId: 421122469`)** (automatically dispatched by `local-authorized-candidate.yml` during a scheduled `fleet-upstream-watch.yml` run, or via `workflow_dispatch` on `main` while a scheduled `fleet-upstream-watch.yml` run is `in_progress`):
   - `operation`: `candidate`
   - `repository`: `pgextwin/build`
   - `target_main_sha`: `<40-hex protected main SHA of pgextwin/build>`
   - `consumer_run_id`: `<in-progress fleet-upstream-watch.yml schedule Run ID>`
   - `extension`: `pg_permissions`
   - `use_test_fixture`: `false`
2. **Outputs produced by the issuer run**:
   - Durable claim ref: `refs/claims/<requestId>` in `pgextwin/local-auth-issuer` containing canonical `claim.json`.
   - Artifact `local-auth-production-ticket` (1-day retention) containing `ticket.json`, `inputs.json`, and `claim-result.json`.
   - When dispatched via `local-authorized-candidate.yml`, `central-auth-evidence-<ext>` also records the exact `issuance` object (`repository`, `mainSha`, `workflowPath`, `workflowId`, `runId`, `claimCommitSha`, `requestId`, `ticketSha256`).
3. **Assemble the 8-field `CENTRAL_PUBLISHER_K3_ISSUANCE_POLICY` JSON** from the completed issuer run (`<ISSUER_RUN_ID>`):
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
   Verify that `sha256sum /tmp/issuer-ticket/ticket.json` matches `ticketSha256` and that `expiresAt` in `ticket.json` has enough remaining time within the 15-minute TTL window.

---

## 4. (c) Repository Variable and Secret Configuration

Configure both items on `pgextwin/build` (at repository level, because `central_publisher_intake_request` runs outside the `publisher` environment while `isolated_central_formal_publisher` runs inside `environment: publisher` and inherits repository-level vars/secrets):

| Name | Kind | Purpose | How to generate / obtain |
| --- | --- | --- | --- |
| `CENTRAL_PUBLISHER_ISSUER_READ_TOKEN` | Repository Secret | Read-only token for `pgextwin/local-auth-issuer` (private repo) used by `issuer_evidence()` and `verify_claim()` | Create a fine-grained PAT (or read-only GitHub App token) scoped **exclusively** to `pgextwin/local-auth-issuer` with `Actions: Read-only` (runs, workflows, artifacts) and `Contents: Read-only` (git refs and `claim.json`). No write permissions. |
| `CENTRAL_PUBLISHER_K3_ISSUANCE_POLICY` | Repository Variable | Trusted 8-field JSON pinning the exact issuer run, main SHA, claim commit, request ID, and ticket SHA-256 | Generated per publication attempt from the fresh `issue-ticket.yml` run per Section 3 above. Must be refreshed whenever a new ticket is issued (within the 15-minute ticket TTL). |

*(Existing `publisher` environment variables/secrets `PGEXTWIN_PUBLISHER_APP_ID`, `PGEXTWIN_PUBLISHER_INSTALLATION_ID`, and `PGEXTWIN_PUBLISHER_APP_PRIVATE_KEY` remain unchanged.)*

---

## 5. (d) End-to-End Sequence to Re-post `/pgextwin publish-central`

1. **Merge the arming PR** (`metadata/automation-fleet.json`, `metadata/central-publisher.json`, `scripts/central-publisher-contract.py`, `scripts/central-publisher-run.py`, tests, docs) into `pgextwin/build` `main`. Record the new protected `main` HEAD SHA (`<NEW_MAIN_SHA>`).
2. **Run a fresh M1 central signing run on `<NEW_MAIN_SHA>`**:
   - Post the owner signing command on Issue #311 (or wait for the scheduled run) so `central-signed-main.yml` completes with `conclusion=success`, `attempt=1`, `head_sha=<NEW_MAIN_SHA>`. Record `<NEW_SIGNING_RUN_ID>`.
3. **Ensure `CENTRAL_PUBLISHER_ISSUER_READ_TOKEN` is set** as a repository secret on `pgextwin/build`.
4. **Obtain a fresh production ticket (TTL 15 min) matching `<NEW_MAIN_SHA>`'s `extensions/pg_permissions/extension.json` sources**:
   - Note: For `pg_permissions 1.6` (already latest on `main`), complete Path A or Path B from Section 1 first so a valid production ticket exists.
5. **Immediately set `CENTRAL_PUBLISHER_K3_ISSUANCE_POLICY`** repository variable on `pgextwin/build` to the 8-field JSON from Step 4.
6. **Immediately post the owner publish command on `pgextwin/build` Issue #311** (must complete intake + prepare + publish within the 15-minute ticket TTL):
   ```text
   /pgextwin publish-central ext=pg_permissions pg=19 sha=<NEW_MAIN_SHA> run=<NEW_SIGNING_RUN_ID> attempt=1 tag=pg_permissions/v1.6-windows.1
   ```
7. **Verify completion**:
   - Confirm `central_publisher_intake_request` and `isolated_central_formal_publisher` both succeed.
   - Confirm the `central-zip-t0-t3-manifest-pg_permissions` artifact and the created GitHub Release `pg_permissions/v1.6-windows.1` on `pgextwin/build`.
