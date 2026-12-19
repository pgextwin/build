#!/usr/bin/env python3
"""Read-only operational snapshot for the configured protected extension fleet."""
from __future__ import annotations
import argparse
from datetime import datetime, timezone
from html import escape
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from urllib.parse import quote
import candidate_branch
import fleet_candidate_origin as origin
from update_watch_lib import WatchError, github_get_json
from importlib.util import spec_from_file_location,module_from_spec

BASE="https://api.github.com/repos/"
MARKER="<!-- pgextwin-update-watch:v1:upstream:"
def request(url):
    return github_get_json(url,os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN"))

def most_recent(payload, key):
    if not isinstance(payload,dict) or not isinstance(payload.get(key),list):
        raise WatchError("unexpected GitHub API response for "+key)
    return payload[key]

def scheduled_watch_state(runs):
    """Observe only the true scheduled update scan, never an unrelated event.

    The update-watch workflow also receives workflow_run from Windows CI.
    GitHub legitimately marks those unrelated invocations skipped. Treating
    the latest skipped workflow_run as a failed daily scan created false
    INVESTIGATE_EVIDENCE work across otherwise healthy extensions.

    This is observational ONLY: even a successful schedule is historical
    and never proves current protected-main / source SHA authorization.
    """
    if type(runs) is not list or not all(type(r) is dict for r in runs):
        raise WatchError("malformed scheduled watch run list")
    if any(r.get("event") != "schedule" for r in runs):
        raise WatchError("non-scheduled run in filtered watch response")
    if not runs:
        return None, "UNKNOWN"
    run = runs[0]  # GitHub runs API newest-first, filtered event=schedule
    if run.get("status") == "completed":
        return run, ("SUCCESS" if run.get("conclusion") == "success" else "FAILED")
    if run.get("status") in ("queued", "in_progress", "pending", "waiting", "requested"):
        return run, "RUNNING"
    raise WatchError("unexpected original scheduled watch run status")


def current_main_schedule_state(run, watch_status, branch):
    """Observe an original successful schedule on *today's protected main*.

    A historic SUCCESS after subsequent source changes is not evidence of a
    post-repair schedule. This pure GET-only check neither verifies candidate
    creation nor grants Release authorization.
    """
    sha = (branch.get("commit") or {}).get("sha") if type(branch) is dict else None
    if (type(branch) is not dict or branch.get("protected") is not True
            or type(sha) is not str or re.fullmatch(r"[0-9a-f]{40}", sha) is None):
        raise WatchError("protected current main SHA unavailable")
    if run is None:
        return "NOT_YET_OBSERVED", sha
    if (type(run) is not dict or run.get("event") != "schedule"
            or run.get("head_branch") != "main"):
        raise WatchError("latest watch is not a genuine main/schedule event")
    if run.get("head_sha") != sha:
        return "PREVIOUS_MAIN_ONLY", sha
    if run.get("run_attempt") != 1:
        return "UNVERIFIED_ATTEMPT", sha
    if watch_status == "SUCCESS" and run.get("status") == "completed":
        return "CURRENT_MAIN_SCHEDULE_SUCCESS", sha
    if watch_status == "RUNNING":
        return "CURRENT_MAIN_SCHEDULE_RUNNING", sha
    if watch_status == "FAILED":
        return "CURRENT_MAIN_SCHEDULE_FAILED", sha
    return "INDETERMINATE", sha


def compact_run(run):
    if not run:
        return None
    return {"runId":run.get("id"),"url":run.get("html_url"),"startedAt":run.get("run_started_at") or run.get("created_at"),
            "updatedAt":run.get("updated_at"),"status":run.get("status"),"conclusion":run.get("conclusion"),
            "event":run.get("event"),"branch":run.get("head_branch"),"headSha":run.get("head_sha"),"runAttempt":run.get("run_attempt")}

def fetch_audit(repo,run,extension=None):
    expected_extension=extension
    if expected_extension is None:
        if repo == candidate_branch.CENTRAL_REPOSITORY:
            raise WatchError("central candidate audit requires explicit extension")
        expected_extension=repo.split("/")[-1]
    else:
        try:
            candidate_branch.validate_extension_name(expected_extension)
        except ValueError as exc:
            raise WatchError("invalid candidate audit extension") from exc
    artifacts=most_recent(request(BASE+repo+"/actions/runs/"+str(run["id"])+"/artifacts?per_page=100"),"artifacts")
    matches=[a for a in artifacts if a.get("name")=="candidate-audit" and not a.get("expired")]
    if len(matches)!=1:
        return None
    with tempfile.TemporaryDirectory() as temp:
        process=subprocess.run(["gh","run","download",str(run["id"]),"--repo",repo,"--name","candidate-audit",
                                "--dir",temp],text=True,capture_output=True)
        if process.returncode:
            raise WatchError("cannot fetch candidate-audit: "+process.stderr[:160])
        target=Path(temp)/"candidate-audit.json"
        if not target.is_file():
            raise WatchError("downloaded candidate audit JSON missing")
        data=json.loads(target.read_text(encoding="utf-8"))
    if (data.get("schemaVersion")!=1 or data.get("runId")!=run.get("id") or
        data.get("extension")!=expected_extension or data.get("status") not in {"VERIFIED","FAILED"}):
        raise WatchError("candidate audit has inconsistent identity")
    return data

def observed_candidate_branch(repo, branch, extension=None):
    if type(repo) is not str or not re.fullmatch(r"pgextwin/[a-z][a-z0-9_]*", repo):
        raise WatchError("invalid candidate repository")
    is_central = repo == candidate_branch.CENTRAL_REPOSITORY
    if is_central:
        if extension is None:
            raise WatchError("central candidate branch requires explicit extension")
    else:
        extension = repo.removeprefix("pgextwin/")
    try:
        return candidate_branch.parse_branch(
            branch, expected_extension=extension, allow_legacy=not is_central)
    except ValueError as exc:
        raise WatchError("invalid candidate branch for " + repo) from exc


def candidate_run_url(repo, branch, event, *, extension=None):
    """Fetch only the active immutable candidate branch; never scan fleet-wide CI."""
    if event not in ("pull_request", "workflow_dispatch"):
        raise WatchError("invalid scoped candidate Windows run query")
    observed_candidate_branch(repo, branch, extension)
    return (BASE + repo + "/actions/workflows/windows.yml/runs?event=" + event
            + "&branch=" + quote(branch, safe="") + "&per_page=100")


def native_candidate_ci(page, pr, repo, event="pull_request", *, verify_origin=origin.verify, extension=None):
    """Observe exact active bot PR Windows CI; NEVER authorize merge or Release.

    Native pull_request CI does not necessarily include a legacy candidate-audit
    artifact. A green root run remains UNVERIFIED until separate exact-HEAD
    App15368 and signed-byte audits independently succeed.
    """
    if event not in ("pull_request", "workflow_dispatch"):
        raise WatchError("unknown original Windows candidate CI event")
    if type(page) is not dict or type(page.get("workflow_runs")) is not list:
        raise WatchError("native PR Windows CI page missing")
    runs = page["workflow_runs"]
    if (type(page.get("total_count")) is not int
            or page["total_count"] != len(runs) or len(runs) > 100):
        raise WatchError("native PR CI response paginated or incomplete")
    head = (pr.get("head") or {}) if type(pr) is dict else {}
    branch, sha = head.get("ref"), head.get("sha")
    if (type(pr) is not dict or (head.get("repo") or {}).get("full_name") != repo
            or type(sha) is not str or re.fullmatch(r"[0-9a-f]{40}", sha) is None):
        raise WatchError("active PR is not an authentic same-repository bot candidate")
    observed_candidate_branch(repo, branch, extension)
    origin.author(repo, pr, verify_origin=verify_origin, denied=WatchError)
    if not all(type(r) is dict and r.get("event") == event for r in runs):
        raise WatchError("unfiltered native PR run list")
    if any(r.get("head_branch") != branch for r in runs):
        raise WatchError("GitHub returned CI outside the requested candidate branch")
    if not runs:
        return None, "NOT_RUN"
    run = runs[0]
    if (run.get("path") != ".github/workflows/windows.yml"
            or run.get("name") != "Windows CI/CD"
            or (run.get("head_repository") or {}).get("full_name") != repo):
        raise WatchError("active native Windows CI identity mismatch")
    if run.get("head_sha") != sha:
        return run, "STALE_HEAD_CI"
    if type(run.get("run_attempt")) is not int or run["run_attempt"] != 1:
        raise WatchError("candidate PR CI attempt is not original")
    if run.get("status") in ("queued", "waiting", "pending", "in_progress", "requested"):
        return run, "RUNNING"
    if run.get("status") != "completed":
        raise WatchError("unknown native PR Windows status")
    if run.get("conclusion") == "success":
        return run, ("NATIVE_CI_SUCCESS_UNVERIFIED" if event == "pull_request"
                     else "DISPATCH_CI_SUCCESS_UNVERIFIED")
    return run, "FAILED_OR_UNVERIFIED"


def one(entry,lifecycle,schedule_utc=None):
    repo=entry["repository"]
    extension = entry.get("extension") if repo == candidate_branch.CENTRAL_REPOSITORY else repo.split("/")[-1]
    if repo == candidate_branch.CENTRAL_REPOSITORY:
        candidate_branch.validate_extension_name(extension)
    row={"extension":extension,"repository":repo,"mode":entry["mode"],
         "scheduleUtc":entry.get("scheduleUtc",schedule_utc),"lastWatch":None,"watchResult":"UNKNOWN",
         "currentMainScheduleStatus":"INDETERMINATE","currentProtectedMainSha":None,
         "detectedCandidate":None,"candidatePrUrl":None,"lastWindowsCi":None,"candidateCiMode":"NONE",
         "lastCandidateStatus":"NOT_RUN","perMajor":[],"lastSuccessfulCandidate":None,
         "lastSuccessfulUpstreamShas":{},"errors":[]}
    original_schedule=None
    try:
        runs=most_recent(request(BASE+repo+
            "/actions/workflows/update-watch.yml/runs?event=schedule&per_page=10"),"workflow_runs")
        original_schedule, row["watchResult"]=scheduled_watch_state(runs)
        row["lastWatch"]=compact_run(original_schedule)
    except (WatchError,ValueError,KeyError,OSError) as e:
        row["errors"].append("watch: "+str(e))
    try:
        branch=request(BASE+repo+"/branches/main")
        row["currentMainScheduleStatus"],row["currentProtectedMainSha"] = (
            current_main_schedule_state(original_schedule, row["watchResult"], branch))
    except (WatchError,ValueError,KeyError,OSError,TypeError) as e:
        row["errors"].append("protected-main schedule: "+str(e))
    try:
        issues=request(BASE+repo+"/issues?state=open&per_page=100")
        if not isinstance(issues,list):
            raise WatchError("unexpected Issues payload")
        owned=[i for i in issues if isinstance(i,dict) and MARKER+row["extension"]+" -->" in (i.get("body") or "")]
        if len(owned)>1:
            raise WatchError("duplicate owned update Issues")
        if owned:
            i=owned[0]
            row["detectedCandidate"]={"url":i.get("html_url"),"title":i.get("title"),
                                      "updatedAt":i.get("updated_at"),
                                      "mayBeStale":True}  # Watch success alone does not prove an older Issue is a new update.
    except (WatchError,ValueError,KeyError,OSError) as e:
        row["errors"].append("upstream issue: "+str(e))
    owned_pr=None
    try:
        prs=request(BASE+repo+"/pulls?state=open&per_page=100")
        if not isinstance(prs,list):
            raise WatchError("unexpected PR payload")
        owned=[]
        for pr in prs:
            try:
                parsed = observed_candidate_branch(repo, (pr.get("head") or {}).get("ref"), extension)
            except WatchError:
                continue
            if "<!-- pgextwin-candidate:v1:"+parsed.candidate_id+" -->" in (pr.get("body") or ""):
                owned.append(pr)
        row["candidatePrUrl"]=owned[0].get("html_url") if len(owned)==1 else None
        owned_pr=owned[0] if len(owned)==1 else None
        if len(owned)>1:
            row["errors"].append("multiple active owned candidate PRs; inspect separately")
    except (WatchError,ValueError,KeyError,OSError) as e:
        row["errors"].append("candidate PR: "+str(e))
    try:
        if owned_pr is not None:
            if origin.is_app(owned_pr):
                number = owned_pr.get("number")
                if not origin.positive(number):
                    raise WatchError("invalid active App candidate PR number")
                live_pr = request(BASE + repo + "/pulls/" + str(number))
                if (not origin.is_app(live_pr) or live_pr.get("number") != number
                        or live_pr.get("head", {}).get("sha") != owned_pr["head"].get("sha")):
                    raise WatchError("active App candidate moved")
                owned_pr = live_pr
            # Active native pull_request CI ALWAYS takes precedence over stale
            # legacy workflow_dispatch runs. Do not assume green means audited.
            page=request(candidate_run_url(repo,owned_pr["head"]["ref"],"pull_request",extension=extension))
            active_run,native_status=native_candidate_ci(page,owned_pr,repo,extension=extension)
            if active_run is not None:
                row["candidateCiMode"]="NATIVE_PULL_REQUEST"
                row["lastWindowsCi"]=compact_run(active_run)
                row["lastCandidateStatus"]=native_status
                return row
            # The existing GITHUB_TOKEN candidate proposer creates a Draft PR
            # and explicitly dispatches windows.yml: PR event suppression may
            # prevent ANY native pull_request Windows run. The exact branch
            # and HEAD of the active PR still MUST match; no old green dispatch.
            dispatched=request(candidate_run_url(repo,owned_pr["head"]["ref"],"workflow_dispatch",extension=extension))
            run,status=native_candidate_ci(dispatched,owned_pr,repo,
                                           event="workflow_dispatch",extension=extension)
            row["candidateCiMode"]="ACTIVE_DISPATCH" if run is not None else "NONE"
            row["lastWindowsCi"]=compact_run(run)
            row["lastCandidateStatus"]=status
            return row

        # Legacy read-only telemetry retained if there is no active candidate.
        runs=most_recent(request(BASE+repo+"/actions/workflows/windows.yml/runs?event=workflow_dispatch&per_page=100"),"workflow_runs")
        row["candidateCiMode"]="LEGACY_DISPATCH"
        candidates=[]
        for run in runs:
            try:
                observed_candidate_branch(repo, run.get("head_branch"), extension)
            except WatchError:
                continue
            candidates.append(run)
        row["lastWindowsCi"]=compact_run(candidates[0]) if candidates else None
        if candidates:
            latest=candidates[0]
            row["lastCandidateStatus"]="RUNNING" if latest.get("status")!="completed" else "FAILED_OR_UNVERIFIED"
            audit=fetch_audit(repo,latest,extension=extension) if latest.get("status")=="completed" else None
            if audit:
                row["lastCandidateStatus"]=audit["status"] if latest.get("conclusion")=="success" else "FAILED"
                row["perMajor"]=audit.get("majors",[])
            for run in candidates:
                if run.get("conclusion")!="success":
                    continue
                older=fetch_audit(repo,run,extension=extension)
                if older and older.get("status")=="VERIFIED":
                    row["lastSuccessfulCandidate"]={"runId":run["id"],"url":run.get("html_url"),
                        "packagingCommit":older.get("branchSha")}
                    row["lastSuccessfulUpstreamShas"]={str(m["major"]):m["sourceSha"] for m in older["majors"]
                                                       if m.get("status")=="SUCCESS" and m.get("sourceSha")}
                    break
    except (WatchError,ValueError,KeyError,OSError) as e:
        row["errors"].append("candidate CI: "+str(e))
        row["lastCandidateStatus"]="INDETERMINATE"
    return row

def inline(value):
    """Keep observed names and notes on one readable Markdown line."""
    escaped = escape(" ".join(str(value).split()), quote=False)
    return escaped.replace("|", "&#124;").replace("[", "&#91;").replace("]", "&#93;")


def report_repo(repo):
    return isinstance(repo, str) and re.fullmatch(r"pgextwin/[A-Za-z0-9_-]+", repo) is not None


def candidate_run_link(repo, run, label):
    if not isinstance(run, dict):
        return label
    run_id, attempt = run.get("runId"), run.get("runAttempt")
    href = f"https://github.com/{repo}/actions/runs/{run_id}"
    if (report_repo(repo)
            and type(run_id) is int and run_id > 0 and run.get("url") == href):
        if type(attempt) is int and attempt > 0:
            href += f"/attempts/{attempt}"
        return f"[{label}]({href})"
    return label


OBSERVATION_LABELS = {
    "watch": "Watch observation unavailable",
    "main": "Protected-main schedule observation unavailable",
    "issue": "Update Issue observation unavailable",
    "pr": "Candidate PR observation unavailable",
    "ci": "Candidate CI observation unavailable",
    "other": "Other observation unavailable",
}


def observation_codes(errors):
    # Publish fixed categories only: underlying exceptions and subprocess output
    # may contain local paths, request details, or other sensitive diagnostics.
    prefixes = (("watch: ", "watch"), ("protected-main schedule: ", "main"),
                ("upstream issue: ", "issue"), ("candidate PR: ", "pr"),
                ("multiple active owned candidate PRs", "pr"), ("candidate CI: ", "ci"))
    return tuple(dict.fromkeys(
        next((code for prefix, code in prefixes if error.startswith(prefix)), "other")
        for error in errors
    ))


def render(state):
    lines = [
        "# pgextwin Fleet Automation Status", "",
        f"Snapshot observed at {inline(state['generatedAt'])}; mode and run results reflect that observation.",
        "Status is **not** a claim of strict 09:00 execution. Unknown/stale data is not success.", "",
        "## Manual candidate queue (not release approval)", "",
        "A draft PR link means **manual inspection is required**, even if its latest CI is green.",
        "Never infer that a candidate is release-ready without checking the matching SHA, run, artifacts, audit and source diff.", "",
        "Current-main schedule SUCCESS proves only an authentic completed first-attempt schedule on the protected main observed in this snapshot, not an update, signature, or Release.", "",
        "| Extension | Mode | Last watch | Current-main schedule | Update Issue (may be stale) | Candidate PR (manual queue) | Candidate CI | Last verified packaging SHA |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    diagnostics = []
    for s in state["extensions"]:
        repo = s["repository"]
        name = inline(s["extension"])
        errors = observation_codes(s.get("errors", []))
        failed_to_read_watch = "watch" in errors
        w = s["lastWatch"]
        watch = "INDETERMINATE" if failed_to_read_watch else (
            inline(w.get("conclusion") or w.get("status") or "INDETERMINATE") if w else "NOT_RUN")
        watch = candidate_run_link(repo, w, watch)
        current = ("INDETERMINATE" if failed_to_read_watch else
                   inline(s.get("currentMainScheduleStatus", "INDETERMINATE")))
        title = (s["detectedCandidate"] or {}).get("title")
        candidate = ("INDETERMINATE" if "issue" in errors else inline(title[:70]) if title else "—")
        candidate_pr = s.get("candidatePrUrl")
        expected = "https://github.com/" + repo + "/pull/"
        if "pr" in errors:
            queue = "INDETERMINATE (candidate PR unavailable)"
        elif report_repo(repo) and candidate_pr and candidate_pr.startswith(expected) and re.fullmatch(
            r"[1-9][0-9]*", candidate_pr[len(expected):]
        ):
            queue = "[Review candidate PR](" + candidate_pr + ")"
        elif candidate_pr:
            queue = "INDETERMINATE (unexpected PR URL)"
        else:
            queue = "—"
        run = s.get("lastWindowsCi")
        ci = candidate_run_link(repo, run, inline(s["lastCandidateStatus"]))
        historical = s.get("candidateCiMode") == "LEGACY_DISPATCH" and run
        if "pr" in errors:
            ci = "INDETERMINATE" + (f"; historical: {ci}" if historical else "")
        elif historical:
            ci = f"Historical: {ci}"
        success = (s["lastSuccessfulCandidate"] or {}).get("packagingCommit") or "—"
        lines.append(f"| {name} | {inline(s['mode'])} | {watch} | {current} | "
                     f"{candidate} | {queue} | {ci} | {inline(success)} |")
        if errors:
            diagnostics.append((name, errors))
    if diagnostics:
        lines.extend(["", f"## Observation errors ({len(diagnostics)} affected extensions)", ""])
        for name, errors in diagnostics:
            for code in errors:
                lines.append(f"- **{name}**: {OBSERVATION_LABELS[code]}")
    queue = state.get("hourlyChatQueue")
    if queue is not None:
        lines.extend(["", "## Hourly Chat task queue (nonpublishing)", "",
                      "This queue is observational; every PR or CI action needs fresh GitHub GET."])
        for task in queue["actions"]:
            lines.append(f"- {inline(task['repository'])}: {inline(task['action'])} — {inline(task['reason'])}")
        if not queue["actions"]:
            lines.append("- No pending nonpublishing action detected.")
        lines.append("Formal Release authorization: **DENY**. A schedule is never PUBLISH.")
    lines.extend(["", "Latest run failures and missing artifacts remain visible even if an older candidate passed.",
                  "No item in this report authorizes merging a PR or publishing binaries.",
                  "The Actions workflow attaches the machine-readable snapshot and never publishes binaries."])
    return "\n".join(lines) + "\n"

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--policy")
    p.add_argument("--lifecycle")
    p.add_argument("--json")
    p.add_argument("--markdown", required=True, type=Path)
    p.add_argument("--from-status", type=Path, help="render an existing fleet-status.json offline")
    args = p.parse_args()
    if args.from_status is not None:
        if any(arg is not None for arg in (args.policy, args.lifecycle, args.json)):
            p.error("--from-status cannot be combined with live observation arguments")
        try:
            if args.from_status.resolve() == args.markdown.resolve() or (
                args.markdown.exists() and args.from_status.samefile(args.markdown)
            ):
                p.error("--from-status and --markdown must be different files")
            snapshot = json.loads(args.from_status.read_text(encoding="utf-8"))
            if (not isinstance(snapshot, dict) or type(snapshot.get("schemaVersion")) is not int
                    or snapshot["schemaVersion"] != 1
                    or not isinstance(snapshot.get("extensions"), list)):
                raise ValueError("expected a schemaVersion 1 fleet snapshot")
            report = render(snapshot)
        except (OSError, ValueError, KeyError, AttributeError, TypeError) as exc:
            p.error(f"cannot render fleet snapshot: {exc}")
        try:
            args.markdown.write_text(report, encoding="utf-8")
        except OSError as exc:
            p.error(f"cannot write fleet report: {exc}")
        return 0
    if not all((args.policy, args.lifecycle, args.json)):
        p.error("live observation requires --policy, --lifecycle and --json")
    policy = json.loads(Path(args.policy).read_text(encoding="utf-8"))
    f = Path(__file__).with_name("fleet-control.py")
    spec = spec_from_file_location("fleet_control", f)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    module.validate(policy)
    lifecycle = json.loads(Path(args.lifecycle).read_text(encoding="utf-8"))
    results = [one(entry, lifecycle, policy["scheduleUtc"]) for entry in policy["entries"]]
    status = {"schemaVersion": 1, "generatedAt": datetime.now(timezone.utc).isoformat(),
              "policyRelease": policy["releasePolicy"], "extensions": results}
    task_spec = spec_from_file_location("hourly_chat_task", Path(__file__).with_name("chat-task-queue.py"))
    task_module = module_from_spec(task_spec)
    task_spec.loader.exec_module(task_module)
    status["hourlyChatQueue"] = task_module.plan(policy, status)
    Path(args.json).write_text(json.dumps(status, indent=2) + "\n", encoding="utf-8")
    report = render(status)
    args.markdown.write_text(report, encoding="utf-8")
    errors = [s["extension"] for s in results if s["errors"]]
    if errors:
        print("WARN: indeterminate fleet rows: " + ", ".join(errors))
    print(report)
    return 0

if __name__=="__main__":
    raise SystemExit(main())
