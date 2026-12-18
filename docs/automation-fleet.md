# Central automation Fleet — operating contract

The single authoritative mutable Fleet is `pgextwin/build/metadata/automation-fleet.json` on protected `main`. The native extension declarations are `extensions/<name>/extension.json` in the same repository. Membership, mode, strategy, schedule and release policy are data; do not maintain a second roster. The archived extension repositories preserve historical identities and evidence, not active build destinations. See [current architecture and onboarding](architecture.md), [Chat-first publication](chat-first-publication.md) and [Issue #510](https://github.com/pgextwin/build/issues/510).

## Nonpublishing candidate control

- `OFF`: no upstream discovery or candidate for that member.
- `WATCH`: stable upstream discovery and reconciliation only.
- `BUILD`: permits eligible source-pinned candidate preparation and nonpublishing Windows validation under the applicable central manifest, Fleet and candidate contracts.

Consult `metadata/automation-fleet.json`, `metadata/candidate-build.json`, `scripts/fleet-control.py`, `scripts/fleet-candidate.py` and the actual workflow/validators for exact mode and authorization requirements. At the 2026-12-07 source-bound read, all 26 native entries were BUILD with `automatic-signed-schedule` policy. That policy does not substitute for a formal Publisher receipt, authentic signed source, issuer, App/Environment, independent verification or create-only tag.

The policy's `scheduleUtc` is `0 * * * *`; the actual central `.github/workflows/fleet-upstream-watch.yml` uses the off-peak hourly cron `7 * * * *`. Push and manual-dispatch scans are read-only, not genuine schedule events. Candidate selection and preparation require the genuine eligible schedule on main, attempt 1 and matching scan evidence. GitHub scheduling is best effort; actual Run and source evidence are authoritative. Do not re-enable archived local schedules for this route.

## Distinguish the four results

| Observation | What it establishes | What it **does not** establish |
| --- | --- | --- |
| Authenticated read-only Fleet scan | Stable upstream and public version observations | PR, signed source or permission to publish |
| Pinned candidate PR and Windows CI | A proposed update and observed supported-major unsigned tests | Protected merge, original signing or formal Release |
| Original protected-main signing and independent verification | A specific trusted signed nonpublic source when required checks succeed | A new Release without Publisher authorization |
| Independently verified formal Release + Catalog/Website | The respective completed public scope after actual gates | Unrelated extensions, later upstream versions or unverified external ZIPs |

One authenticated Chat instruction may drive eligible actual updates through independent gates, but it cannot turn `action_required` or `SKIPPED` into SUCCESS. Original event type, actor and run attempt must remain exact. Existing published tags/assets are immutable; successful Runs are never repeated merely for extra evidence.

## Read the update-watch summary

In GitHub Actions, open **PostgreSQL Update Watch** and read the
**pgextwin update watch** section. Changes to configured PostgreSQL versions and
newly detected stable majors are separate lines and can appear together. A new
major is not onboarded by detection alone. Pre-releases are informational only.
**Indeterminate** means the check did not establish whether an update exists:
inspect the detection step before treating the metadata as current.

The scheduled **Fleet Upstream Watch** uses its own
**pgextwin registered-fleet stable upstream watch** summary. It does not use
the PostgreSQL Update Watch summary above.

## Read the Fleet status report offline

Download the `fleet-status` artifact from **Aggregate fleet automation status**
and render its JSON without contacting GitHub:

```text
python scripts/fleet-status.py --from-status fleet-status.json --markdown fleet-status.md
```

The timestamp and evidence are retained from the snapshot, not refreshed.
`NOT_RUN` means no run was observed; `INDETERMINATE` and the
**Observation errors** section show which observation was unavailable without
printing raw error messages. Follow links to the specific attempt when available.
A historical candidate CI result is not evidence about an active PR. A candidate
Issue can be stale, and the last
verified packaging SHA may belong to an earlier candidate. Neither one grants
permission to merge, download, or release anything.

## Safe operation and onboarding

Use `schema/central-extension.schema.json`, `schema/test-contract.schema.json`, `scripts/fleet-control.py`, `scripts/fleet-upstream-watch.py` and the central Windows manifest and adapters. For an additional extension, first prove the regression fixture, then submit a narrow protected Fleet/declaration/adapter PR; require exact-head CI, postmerge and functional proof before treating that slice of [#510](https://github.com/pgextwin/build/issues/510) as complete. Avoid bulk identity rewrites, new per-extension secrets, dummy releases, fake `schedule`/`push` events and disabled safety gates. For eligible central publication, follow [central Publisher arming](central-publisher-arming.md) and the applicable live policies.

PostgreSQL support is resolved against `metadata/postgresql.json`. Historical public binaries remain visible after EOL; new default matrices must not silently include EOL majors.
