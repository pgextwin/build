from __future__ import annotations
import base64
from contextlib import chdir
import copy
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
import tempfile
from unittest.mock import Mock, patch
import importlib.util
from pathlib import Path
import sys
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/"scripts"))
import update_watch_lib
from candidate_branch import format_branch, parse_branch
from update_watch_lib import WatchError
import fleet_candidate_origin as origin_module
spec = importlib.util.spec_from_file_location("candidate_update", ROOT/"scripts/candidate-update.py")
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)
SHA = "1"*40
TAG_SHA = "2"*40
EXT={"schemaVersion":1,"name":"plpgsql_check","upstream":{"repository":"test/ext","ref":"v2.10.13","version":"2.10.13"},"postgresql":{"majors":[15,16,17,18]}}
WATCH={"schemaVersion":1,"source":"github","repository":"test/ext","strategy":"github-releases","prereleases":False,"stableTagPattern":r"^v(?P<version>[0-9]+\.[0-9]+\.[0-9]+)$"}
POLICY={"schemaVersion":1,"enabled":True,"releasePolicy":"manual-only","workflow":"windows.yml"}

APP_META = c.central_writer_metadata(ROOT)
APP_ID = APP_META["appId"]
BUILD_REPO_ID = APP_META["buildRepositoryId"]
APP_WRITER = c.central_writer(ROOT)
LOCAL_REPO = "pgextwin/plpgsql_check"
CENTRAL_REPO = "pgextwin/build"
CENTRAL_MANIFEST = Path("extensions/plpgsql_check/extension.json")
CENTRAL_TIME = datetime(2026, 12, 7, tzinfo=timezone.utc)
CENTRAL_AUTHORITY = c.local_auth_central.load_policy(ROOT)
PR_HEAD = "b" * 40
INVALID_FETCHED_HEADS = {"fetched-head-mismatch": "0" * 40, "fetched-head-malformed": "not-a-sha"}
REGISTRY_RESPONSE = {"encoding": "base64", "content": base64.b64encode(
    (ROOT / "metadata/automation-fleet.json").read_bytes()).decode()}


def central_auth_binding(record, *, policy=CENTRAL_AUTHORITY):
    central = c.local_auth_central
    run_id = 100
    inputs = {"operation": "candidate", "repository": CENTRAL_REPO, "consumerRunId": run_id,
              "centralScope": central.central_scope(record["extension"], record["branch"])}
    ticket = {"operation": "candidate", "repository": CENTRAL_REPO, "requestId": "b" * 32,
              "policyEpoch": policy["policyEpoch"], "issuerKeyId": policy["issuerKeyId"],
              "inputsSha256": hashlib.sha256(central.canonical_json(inputs)).hexdigest()}
    live = {"authorized": False, "publication": False, "requestId": ticket["requestId"],
            "issuerRepository": central.live_verifier.ISSUER_REPOSITORY, "issuerRunId": 120,
            "issuerRunAttempt": 1, "claimCommitSha": "c" * 40, "ticketSha256": "d" * 64}
    return {"ticket": ticket, "inputs_obj": inputs, "live_evidence": live, "consumer_run_id": run_id}


def fixture(url):
    if url.endswith("/releases?per_page=100"):
        return [{"tag_name":"v2.10.13","prerelease":False,"draft":False},
                {"tag_name":"v2.10.14-rc1","prerelease":True,"draft":False},
                {"tag_name":"v2.10.14","prerelease":False,"draft":False,"html_url":"https://github.com/test/ext/releases/tag/v2.10.14"}]
    if url.endswith("/git/ref/tags/v2.10.14"): return {"object":{"type":"tag","sha":TAG_SHA}}
    if url.endswith("/git/tags/"+TAG_SHA): return {"tag":"v2.10.14","object":{"type":"commit","sha":SHA}}
    raise WatchError("unexpected fixture URL "+url)

def expect_fail(f, message=None):
    try: f()
    except WatchError as exc:
        if message is not None:
            assert str(exc) == message, str(exc)
        return
    raise AssertionError("expected fail-closed WatchError")

def candidate_marker(branch):
    return "<!-- " + c.MARKER_PREFIX + ":" + parse_branch(branch).candidate_id + " -->"


def list_pr(repo, branch, number=114, state="OPEN"):
    return {"number": number, "body": candidate_marker(branch), "state": state,
            "url": f"https://github.com/{repo}/pull/{number}", "headRefOid": PR_HEAD,
            "headRefName": branch, "baseRefName": "main", "isCrossRepository": False}


def rest_pr(repo, listed, writer):
    return {"number": listed["number"], "body": listed["body"],
            "html_url": f"https://github.com/{repo}/pull/{listed['number']}",
            "state": "open" if listed["state"] == "OPEN" else "closed",
            "merged": listed["state"] == "MERGED", "draft": True,
            "user": {"type": "Bot", "login": writer[0], "id": writer[1]},
            "head": {"ref": listed["headRefName"], "sha": listed["headRefOid"],
                     "repo": {"full_name": repo, "id": BUILD_REPO_ID if repo == CENTRAL_REPO else 101}},
            "base": {"ref": "main", "sha": "a" * 40,
                     "repo": {"full_name": repo, "id": BUILD_REPO_ID if repo == CENTRAL_REPO else 101}}}


def assert_no_writes_or_dispatch(calls):
    writes = {("git", "checkout"), ("git", "add"), ("git", "commit"), ("git", "push"),
              ("git", "config"), ("gh", "release")}
    assert not any(args[:2] in writes or args[:3] in {("gh", "pr", "create"), ("gh", "workflow", "run")}
                   for args in calls), calls


def assert_fetch_sha_rejected(calls, repair, branch, manifest, original):
    assert calls[-2][:2] == ("git", "fetch"), calls
    assert calls[-1] == ("git", "rev-parse", "refs/remotes/origin/" + branch), calls
    assert not any(args[:2] in {("git", "log"), ("git", "show"), ("git", "diff")} for args in calls)
    repair.assert_not_called()
    assert_no_writes_or_dispatch(calls)
    assert manifest.read_bytes() == original


def exercise_proposer_safety():
    """Simulate existing branches/PRs and GitHub API failures; never make network writes."""
    record=c.plan(EXT,WATCH,POLICY,fixture)
    marker="<!-- "+c.MARKER_PREFIX+":"+record["candidateId"]+" -->"
    central=json.loads((ROOT/"metadata/automation-fleet.json").read_text(encoding="utf-8"))
    response={"encoding":"base64","content":base64.b64encode(json.dumps(central).encode()).decode()}
    with tempfile.TemporaryDirectory() as temp:
        root=Path(temp)
        manifest = root / "extension.json"
        manifest.write_text(json.dumps(EXT))
        original_manifest = manifest.read_bytes()
        (root/"watch.json").write_text(json.dumps(WATCH))
        (root/"policy.json").write_text(json.dumps(POLICY))
        scenarios=[
            ("duplicate", [{"number":1,"body":marker,"state":"OPEN","url":"https://example/1"},
                           {"number":2,"body":marker,"state":"OPEN","url":"https://example/2"}], [], True),
            ("human", [{"number":1,"body":"not owned","state":"OPEN","url":"https://example/1"}], [], True),
            ("prior-run", [{"number":1,"body":marker,"state":"OPEN","url":"https://example/1"}],
                          [{"databaseId":100,"event":"workflow_dispatch","status":"completed","conclusion":"success"}], False),
            ("merged", [{"number":1,"body":marker,"state":"MERGED","url":"https://example/1"}], [], False),
            ("unknown-state", [{"number":1,"body":marker,"state":"UNKNOWN","url":"https://example/1"}], [], True),
            ("unowned-closed", [{"number":1,"body":"not owned","state":"CLOSED","url":"https://example/1"}], [], True),
        ]
        scenarios.extend((name, [list_pr(LOCAL_REPO, record["branch"], 1)], [], True)
                         for name in INVALID_FETCHED_HEADS)
        for name,prs,runs,must_fail in scenarios:
            calls=[]
            def execute(*args):
                calls.append(args)
                if args[:2]==("git","ls-remote"): return "ab refs/heads/"+record["branch"]
                if args[:2]==("git","fetch"): return ""
                if args == ("git", "rev-parse", "refs/remotes/origin/" + record["branch"]):
                    return INVALID_FETCHED_HEADS.get(name, PR_HEAD)
                if args[:2]==("git","log"): return "candidate branch\n"+marker
                if args[:2]==("git","show"): return json.dumps(c.apply(EXT,record))
                if args[:3]==("gh","pr","list"):
                    return json.dumps([dict(pr, headRefName=record["branch"], baseRefName="main",
                                            isCrossRepository=False, headRefOid=PR_HEAD) for pr in prs])
                if args == ("gh", "api", f"repos/{LOCAL_REPO}/pulls/1"):
                    listed = list_pr(LOCAL_REPO, record["branch"], 1, prs[0]["state"])
                    return json.dumps(rest_pr(LOCAL_REPO, listed, ("github-actions[bot]", 41898282)))
                if args[:3]==("gh","run","list"): return json.dumps(runs)
                raise AssertionError("unexpected or mutating command: "+repr(args))
            with patch.dict(os.environ,{"GITHUB_REPOSITORY":"pgextwin/plpgsql_check",
                                      "GITHUB_REF":"refs/heads/main","GH_TOKEN":"fixture-token"}), \
                 patch.object(update_watch_lib,"github_get_json",lambda url,token:response), \
                 patch.object(c, "repair_exact_bot_candidate_base_sync") as repair, \
                 patch.object(c,"execute",execute),patch.object(c,"peel_tag",lambda *args,**kwargs:SHA):
                task=lambda:c.propose(record,str(root/"extension.json"),"pgextwin/plpgsql_check",
                                      str(root/"watch.json"),str(root/"policy.json"))
                if name in INVALID_FETCHED_HEADS:
                    expect_fail(task, "fetched candidate branch head differs from candidate PR")
                elif must_fail:
                    expect_fail(task)
                else:
                    assert task() is None
            if name in INVALID_FETCHED_HEADS:
                assert_fetch_sha_rejected(calls, repair, record["branch"], manifest, original_manifest)
            else:
                assert_no_writes_or_dispatch(calls)
            if name in ("prior-run", "merged"):
                assert calls[0][:3] == ("gh", "pr", "list")
                assert calls[0][calls[0].index("--state") + 1] == "all"
                assert calls[1] == ("gh", "api", f"repos/{LOCAL_REPO}/pulls/1")
            if name == "merged":
                assert len(calls) == 2
        calls = []
        with patch.dict(os.environ, {"GITHUB_REPOSITORY": LOCAL_REPO,
                                     "GITHUB_REF": "refs/heads/main", "GH_TOKEN": "fixture-token"}), \
             patch.object(update_watch_lib, "github_get_json", side_effect=WatchError("API outage")), \
             patch.object(c, "execute", side_effect=lambda *args: calls.append(args)):
            expect_fail(lambda: c.propose(record, str(manifest), LOCAL_REPO,
                                          str(root / "watch.json"), str(root / "policy.json")))
        assert calls == []
        assert_no_writes_or_dispatch(calls)
        assert manifest.read_bytes() == original_manifest


def exercise_upstream_and_pr_lookup_outages():
    """TC-07 covers the local entry point and central/App writer."""
    with tempfile.TemporaryDirectory() as temp, chdir(temp):
        root = Path(temp)
        watch = root / "watch.json"
        watch.write_text(json.dumps(WATCH), encoding="utf-8")
        CENTRAL_MANIFEST.parent.mkdir(parents=True)
        original = json.dumps(EXT).encode("utf-8")
        for repo, style, writer in ((LOCAL_REPO, "legacy", None), (CENTRAL_REPO, "central", APP_WRITER)):
            manifest = CENTRAL_MANIFEST if style == "central" else root / "extension.json"
            manifest.write_bytes(original)
            record = c.plan(EXT, WATCH, POLICY, fixture, branch_style=style)
            branch = record["branch"]
            parent = "a" * 40
            outages = {"tag": "tag API outage", "list": "listing API outage", "rest": "REST PR API outage"}
            scenarios = [("initial", outage) for outage in outages]
            scenarios.extend((phase, outage) for phase in ("pre-write", "post-push") for outage in ("list", "rest"))
            for phase, outage in scenarios:
                reads, calls = [], []
                lookup_phase = "initial"
                pushed_manifest = None
                api_available = False

                def fetch(url):
                    reads.append(url)
                    if url.endswith("/contents/metadata/automation-fleet.json?ref=main"):
                        return REGISTRY_RESPONSE
                    if outage == "tag" and "/git/ref/tags/" in url:
                        raise WatchError(outages["tag"])
                    if style == "central" and "/pulls?state=all&sort=created&direction=asc&per_page=100&page=1" in url:
                        if not api_available and lookup_phase == phase and outage == "list":
                            raise WatchError(outages["list"])
                        if not api_available and lookup_phase == phase and outage == "rest":
                            listed = list_pr(repo, branch)
                            return [{"number": listed["number"], "state": "open", "body": listed["body"],
                                     "head": {"ref": branch, "sha": PR_HEAD,
                                              "repo": {"full_name": repo, "id": BUILD_REPO_ID}},
                                     "base": {"ref": "main", "sha": parent,
                                              "repo": {"full_name": repo, "id": BUILD_REPO_ID}}}]
                        return []
                    if style == "central" and url.endswith("/pulls/114"):
                        if not api_available and lookup_phase == phase and outage == "rest":
                            raise WatchError(outages["rest"])
                        listed = list_pr(repo, branch)
                        detail = rest_pr(repo, listed, writer)
                        detail["head"]["sha"] = PR_HEAD
                        return detail
                    return fixture(url)

                def execute(*args):
                    nonlocal lookup_phase, pushed_manifest
                    calls.append(args)
                    if args[:3] == ("gh", "pr", "list"):
                        if api_available or lookup_phase != phase or args[args.index("--head") + 1] != branch:
                            return "[]"
                        if outage == "list":
                            raise WatchError(outages["list"])
                        return json.dumps([list_pr(repo, branch)])
                    if args == ("gh", "api", f"repos/{repo}/pulls/114"):
                        assert not api_available and lookup_phase == phase and outage == "rest"
                        raise WatchError(outages["rest"])
                    if args[:2] == ("git", "ls-remote"):
                        lookup_phase = "pre-write"
                        return f"{PR_HEAD} refs/heads/{branch}" if pushed_manifest is not None else ""
                    if args[:2] == ("git", "push"):
                        assert args[-1] == branch
                        lookup_phase = "post-push"
                        pushed_manifest = manifest.read_text(encoding="utf-8")
                        return ""
                    if args[:2] in {("git", "checkout"), ("git", "config"), ("git", "add"), ("git", "commit"),
                                    ("git", "fetch")}:
                        return ""
                    if args[:2] == ("git", "log"):
                        return parent if "--format=%P" in args else candidate_marker(branch)
                    if args[:2] == ("git", "show"):
                        assert pushed_manifest is not None
                        return pushed_manifest
                    if args == ("git", "rev-parse", "HEAD"):
                        return parent
                    if args[:6] == ("git", "diff", "--name-status", "-z", "-M", "-C"):
                        assert style == "central"
                        return f"M\0{manifest}\0"
                    if args[:2] == ("git", "diff"):
                        return str(manifest)
                    if args[:3] == ("gh", "pr", "create"):
                        return f"https://github.com/{repo}/pull/114"
                    if args[:3] == ("gh", "run", "list"):
                        return "[]"
                    if args[:3] == ("gh", "workflow", "run"):
                        return ""
                    raise AssertionError(args)

                def task():
                    if writer is None:
                        return c.propose(record, str(manifest), repo, str(watch))
                    return c.propose_candidate(record, str(manifest), repo, str(watch), writer=writer,
                                               fetch=fetch, now=CENTRAL_TIME, auth_binding=central_auth_binding(record))

                with patch.dict(os.environ, {"GITHUB_REPOSITORY": repo, "GITHUB_REF": "refs/heads/main",
                                            "GH_TOKEN": "fixture", "RUNNER_TEMP": temp}), \
                     patch.object(c, "github_get_json", side_effect=lambda url, token: fetch(url)), \
                     patch.object(update_watch_lib, "github_get_json", side_effect=lambda url, token: fetch(url)), \
                     patch.object(c, "execute", execute):
                    expect_fail(task, outages[outage])
                    assert any("/git/ref/tags/" in url for url in reads), (repo, phase, outage)
                    assert lookup_phase == phase, (repo, phase, outage, calls)
                    if phase != "post-push":
                        if phase == "initial":
                            if style == "central":
                                assert calls == [], (repo, outage, calls)
                            else:
                                assert len(calls) == {"tag": 0, "list": 1, "rest": 2}[outage], (repo, outage, calls)
                        assert_no_writes_or_dispatch(calls)
                        assert manifest.read_bytes() == original
                        continue

                    assert sum(args[:2] == ("git", "push") for args in calls) == 1
                    assert not any(args[:3] in {("gh", "pr", "create"), ("gh", "workflow", "run")}
                                   for args in calls), calls

                    # The next run starts from main and can fetch the already-pushed branch.
                    calls.clear()
                    manifest.write_bytes(original)
                    lookup_phase = "initial"
                    api_available = True
                    assert task() is None
                    assert [args[-1] for args in calls if args[:2] == ("git", "fetch")] == [
                        f"refs/heads/{branch}:refs/remotes/origin/{branch}"]
                    assert not any(args[:2] == ("git", "push") for args in calls), calls
                    assert sum(args[:3] == ("gh", "pr", "create") for args in calls) == 1
                    assert sum(args[:3] == ("gh", "workflow", "run") for args in calls) == (
                        0 if style == "central" else 1)


def exercise_common_candidate_resolver():
    """TC-17: complete REST pagination, strict detail binding, and predecessor outcomes."""
    root = c.plan(EXT, WATCH, POLICY, fixture, branch_style="central")
    writer = c.central_writer()
    api = "https://api.github.com/repos/" + CENTRAL_REPO
    list_prefix = api + "/pulls?state=all&sort=created&direction=asc&per_page=100&page="

    def pr(number, candidate_id, *, style="central", state="open", merged=False, owner=CENTRAL_REPO,
           sha=PR_HEAD):
        branch = c.candidate_branch.format_branch(EXT["name"], candidate_id, style)
        body = "<!-- " + c.MARKER_PREFIX + ":" + candidate_id + " -->"
        repo = {"full_name": owner, "id": BUILD_REPO_ID if owner == CENTRAL_REPO else 101}
        return ({"number": number, "state": state, "body": body,
                 "head": {"ref": branch, "sha": sha, "repo": repo},
                 "base": {"ref": "main", "sha": "a" * 40,
                          "repo": {"full_name": CENTRAL_REPO,
                                   "id": BUILD_REPO_ID if owner == CENTRAL_REPO else 101}}},
                {"number": number, "state": state, "merged": merged, "body": body,
                 "html_url": f"https://github.com/{CENTRAL_REPO}/pull/{number}",
                 "user": {"type": "Bot", "login": writer[0], "id": writer[1]},
                 "head": {"ref": branch, "sha": sha, "repo": repo},
                 "base": {"ref": "main", "sha": "a" * 40,
                          "repo": {"full_name": CENTRAL_REPO,
                                   "id": BUILD_REPO_ID if owner == CENTRAL_REPO else 101}}})

    def run(pages, details):
        calls = []
        def fetch(url):
            calls.append(url)
            if url.startswith(list_prefix):
                page = int(url.rsplit("=", 1)[1])
                value = pages.get(page, [])
                if isinstance(value, BaseException):
                    raise value
                return value
            number = int(url.rsplit("/", 1)[1])
            value = details[number]
            if isinstance(value, BaseException):
                raise value
            return value
        return c.resolve_candidate(root, CENTRAL_REPO, fetch=fetch, expected_writer=writer), calls

    # A candidate on page two is found; page one is still fetched exactly once.
    listed, detail = pr(124, root["candidateId"])
    page1 = [{"number": n, "state": "closed", "body": "unrelated",
              "head": {"ref": "unrelated-" + str(n), "sha": PR_HEAD,
                       "repo": {"full_name": CENTRAL_REPO}},
              "base": {"ref": "main", "repo": {"full_name": CENTRAL_REPO}}}
             for n in range(1, 101)]
    resolved, calls = run({1: page1, 2: [listed]}, {124: detail})
    assert resolved["candidateId"] == root["candidateId"] and resolved["branch"] == root["branch"]
    assert calls[:2] == [list_prefix + "1", list_prefix + "2"]

    # A full last page requires fetching the following empty page.
    resolved, calls = run({1: page1}, {})
    assert resolved["status"] == "candidate" and calls == [list_prefix + "1", list_prefix + "2"]

    # Closed predecessor deterministically resolves to a new successor; merged is a schema-preserving no-op.
    prev, prev_detail = pr(123, root["candidateId"], state="closed")
    successor_id = c.regenerated_candidate_id(root["candidateId"], 123)
    succ, succ_detail = pr(124, successor_id, state="open")
    resolved, _ = run({1: [prev, succ]}, {123: prev_detail, 124: succ_detail})
    assert resolved["candidateId"] == successor_id and resolved["branch"].endswith(successor_id)
    merged, merged_detail = pr(125, root["candidateId"], state="closed", merged=True)
    resolved, _ = run({1: [merged]}, {125: merged_detail})
    assert resolved["status"] == "no-op" and "candidateId" not in resolved and resolved["updates"] == []

    def denied(pages, details, expected_message=None):
        try:
            run(pages, details)
        except WatchError as exc:
            if expected_message is not None:
                assert str(exc) == expected_message, str(exc)
            return
        raise AssertionError("candidate resolver should fail closed")

    denied({1: WatchError("HTTP 403")}, {})
    denied({1: {"invalid": "json shape"}}, {})
    duplicate = dict(page1[0], number=1)
    denied({1: page1, 2: [duplicate]}, {})
    legacy, legacy_detail = pr(126, root["candidateId"], style="legacy")
    denied({1: [listed, legacy]}, {124: detail, 126: legacy_detail})
    fork, fork_detail = pr(127, root["candidateId"], owner="other-owner/fork")
    denied({1: [fork]}, {127: fork_detail})
    bad_detail = dict(detail, head=dict(detail["head"], sha="0" * 40))
    denied({1: [listed]}, {124: bad_detail})
    denied({1: page1, 2: WatchError("HTTP 503")}, {124: detail})

    with patch.object(c, "regenerated_candidate_id", return_value=root["candidateId"]):
        denied({1: [prev]}, {123: prev_detail})
    chain, chain_details, current_id = [], {}, root["candidateId"]
    for number in range(130, 138):
        item, item_detail = pr(number, current_id, state="closed")
        chain.append(item)
        chain_details[number] = item_detail
        current_id = c.regenerated_candidate_id(current_id, number)
    denied({1: chain}, chain_details)

    # A post-authorization state change is observed on a fresh history read.
    live_state = {"pr": prev, "detail": prev_detail}
    def changing_fetch(url):
        if url.startswith(list_prefix):
            return [live_state["pr"]]
        return live_state["detail"]
    before = c.resolve_candidate(root, CENTRAL_REPO, fetch=changing_fetch, expected_writer=writer)
    successor_id = c.regenerated_candidate_id(root["candidateId"], 123)
    successor_item, successor_object = pr(124, successor_id, state="open")
    live_state.update(pr=[prev, successor_item], detail={123: prev_detail, 124: successor_object})
    def successor_fetch(url):
        if url.startswith(list_prefix):
            return live_state["pr"]
        return live_state["detail"][int(url.rsplit("/", 1)[1])]
    appeared_decision, appeared_pr, _ = c._resolve_candidate(
        root, CENTRAL_REPO, fetch=successor_fetch, expected_writer=writer)
    assert appeared_decision["candidateId"] == successor_id and appeared_pr["number"] == 124
    merged_item, merged_object = pr(123, root["candidateId"], state="closed", merged=True)
    live_state.update(pr=[merged_item], detail={123: merged_object})
    after = c.resolve_candidate(root, CENTRAL_REPO, fetch=successor_fetch, expected_writer=writer)
    assert before["candidateId"] == c.regenerated_candidate_id(root["candidateId"], 123)
    assert after["status"] == "no-op"

    # Reject buildRepositoryId, base.sha, html_url, body, state/merged, and performed_via_github_app mismatches.
    bad_list_head_id = copy.deepcopy(listed)
    bad_list_head_id["head"]["repo"]["id"] = BUILD_REPO_ID + 1
    denied({1: [bad_list_head_id]}, {124: detail},
           "candidate PR repository ID differs from central App metadata")
    bad_list_base_id = copy.deepcopy(listed)
    bad_list_base_id["base"]["repo"]["id"] = BUILD_REPO_ID + 1
    denied({1: [bad_list_base_id]}, {124: detail},
           "candidate PR repository ID differs from central App metadata")
    bad_detail_head_id = copy.deepcopy(detail)
    bad_detail_head_id["head"]["repo"]["id"] = BUILD_REPO_ID + 1
    denied({1: [listed]}, {124: bad_detail_head_id},
           "candidate PR detail repository ID differs from central App metadata")
    bad_detail_base_id = copy.deepcopy(detail)
    bad_detail_base_id["base"]["repo"]["id"] = BUILD_REPO_ID + 1
    denied({1: [listed]}, {124: bad_detail_base_id},
           "candidate PR detail repository ID differs from central App metadata")

    bad_base_sha = copy.deepcopy(detail)
    bad_base_sha["base"]["sha"] = "0" * 40
    denied({1: [listed]}, {124: bad_base_sha},
           "candidate PR head or base differs between GitHub APIs")

    bad_html_url = dict(detail, html_url="https://github.com/other/repo/pull/124")
    denied({1: [listed]}, {124: bad_html_url}, "candidate PR URL is invalid")

    bad_body = dict(detail, body=detail["body"] + "\nunexpected")
    denied({1: [listed]}, {124: bad_body},
           "candidate PR marker differs between GitHub APIs")

    bad_open_merged = dict(detail, state="open", merged=True)
    denied({1: [listed]}, {124: bad_open_merged},
           "candidate PR state and merged flag are inconsistent")
    bad_merged_type = dict(detail, state="closed", merged="true")
    denied({1: [listed]}, {124: bad_merged_type},
           "candidate PR state and merged flag are inconsistent")
    bad_state_mismatch = dict(detail, state="closed", merged=False)
    denied({1: [listed]}, {124: bad_state_mismatch},
           "candidate PR state differs between GitHub APIs")

    # performed_via_github_app appId binding (L-1): matching appId passes; wrong/non-dict/bool fails closed.
    app_listed = dict(listed, performed_via_github_app={"id": APP_ID})
    app_detail = dict(detail, performed_via_github_app={"id": APP_ID})
    resolved_app, _ = run({1: [app_listed]}, {124: app_detail})
    assert resolved_app["candidateId"] == root["candidateId"]
    for bad_via in ({"id": APP_ID + 1}, {"id": True}, {"id": str(APP_ID)}, "invalid"):
        denied({1: [dict(listed, performed_via_github_app=bad_via)]}, {124: detail},
               "candidate PR GitHub App differs from central App metadata")
        denied({1: [listed]}, {124: dict(detail, performed_via_github_app=bad_via)},
               "candidate PR GitHub App differs from central App metadata")

    # Legacy OPEN end-to-end resolution on both central (legacy branch format) and legacy repositories,
    # plus legacy non-dict base_repo fail-closed check (L-1).
    legacy_open_central, legacy_open_central_detail = pr(128, root["candidateId"], style="legacy", state="open")
    def central_legacy_fetch(url):
        if url.startswith(list_prefix):
            return [legacy_open_central]
        return legacy_open_central_detail
    resolved_central_legacy, matched_central_legacy, _ = c._resolve_candidate(
        root, CENTRAL_REPO, fetch=central_legacy_fetch, expected_writer=writer)
    assert resolved_central_legacy["status"] == "candidate"
    assert resolved_central_legacy["branch"] == root["branch"]
    assert matched_central_legacy["state"] == "OPEN"
    assert matched_central_legacy["branch"] == legacy_open_central["head"]["ref"]

    legacy_root = c.plan(EXT, WATCH, POLICY, fixture, branch_style="legacy")
    legacy_branch = legacy_root["branch"]
    legacy_body = "<!-- " + c.MARKER_PREFIX + ":" + legacy_root["candidateId"] + " -->"
    legacy_api = "https://api.github.com/repos/" + LOCAL_REPO
    legacy_list_prefix = legacy_api + "/pulls?state=all&sort=created&direction=asc&per_page=100&page="
    legacy_repo_obj = {"full_name": LOCAL_REPO, "id": 101}
    legacy_listed = {
        "number": 201, "state": "open", "body": legacy_body,
        "head": {"ref": legacy_branch, "sha": PR_HEAD, "repo": legacy_repo_obj},
        "base": {"ref": "main", "sha": "a" * 40, "repo": legacy_repo_obj},
    }
    legacy_detail = {
        "number": 201, "state": "open", "merged": False, "body": legacy_body,
        "html_url": f"https://github.com/{LOCAL_REPO}/pull/201",
        "user": {"type": "Bot", "login": writer[0], "id": writer[1]},
        "head": {"ref": legacy_branch, "sha": PR_HEAD, "repo": legacy_repo_obj},
        "base": {"ref": "main", "sha": "a" * 40, "repo": legacy_repo_obj},
    }
    def legacy_repo_fetch(url):
        if url.startswith(legacy_list_prefix):
            return [legacy_listed]
        if url == legacy_api + "/pulls/201":
            return legacy_detail
        raise AssertionError(url)
    resolved_legacy, matched_legacy, _ = c._resolve_candidate(
        legacy_root, LOCAL_REPO, fetch=legacy_repo_fetch, expected_writer=writer)
    assert resolved_legacy["status"] == "candidate"
    assert resolved_legacy["branch"] == legacy_branch
    assert matched_legacy["state"] == "OPEN" and matched_legacy["number"] == 201

    bad_legacy_base_repo = copy.deepcopy(legacy_listed)
    bad_legacy_base_repo["base"]["repo"] = None
    expect_fail(
        lambda: c._resolve_candidate(
            legacy_root, LOCAL_REPO,
            fetch=lambda url: [bad_legacy_base_repo] if url.startswith(legacy_list_prefix) else legacy_detail,
            expected_writer=writer),
        "candidate PR head or base differs between GitHub APIs")

    # MERGED candidate in Issuer (local-auth-candidate.py::prepare) fails closed with STABLE_UPDATE_REQUIRED.
    auth_spec = importlib.util.spec_from_file_location("local_auth_candidate", ROOT / "scripts/local-auth-candidate.py")
    auth_mod = importlib.util.module_from_spec(auth_spec)
    auth_spec.loader.exec_module(auth_mod)
    base_sha = "a" * 40
    merged_pr_item, merged_pr_detail = pr(129, root["candidateId"], state="closed", merged=True)
    fleet_meta = json.loads((ROOT / "metadata/automation-fleet.json").read_text(encoding="utf-8"))
    registered_exts = frozenset(row["repository"].split("/")[1] for row in fleet_meta["entries"])
    ext_with_watch = dict(EXT, watch={k: v for k, v in WATCH.items() if k not in ("schemaVersion", "repository")})
    def issuer_file(_fetch, _repo, path_name, _sha):
        payload = fleet_meta if path_name == auth_mod.MANIFEST else ext_with_watch
        raw = json.dumps(payload).encode("utf-8")
        return {"path": path_name, "encoding": "base64", "content": base64.b64encode(raw).decode(),
                "sha": hashlib.sha1(f"blob {len(raw)}\0".encode() + raw).hexdigest()}
    def issuer_merged_fetch(url):
        if url == auth_mod.API + CENTRAL_REPO:
            return {"full_name": CENTRAL_REPO, "default_branch": "main", "id": BUILD_REPO_ID}
        if url.endswith("/branches/main"):
            return {"name": "main", "protected": True, "commit": {"sha": base_sha}}
        if url == f"{auth_mod.API}{CENTRAL_REPO}/actions/runs/100":
            ident = {"full_name": CENTRAL_REPO}
            return {"id": 100, "head_sha": base_sha, "head_branch": "main", "event": "schedule",
                    "path": auth_mod.WATCH_WORKFLOW, "run_attempt": 1, "status": "in_progress",
                    "repository": ident, "head_repository": ident}
        if url.startswith(list_prefix):
            return [merged_pr_item]
        if url == api + "/pulls/129":
            return merged_pr_detail
        return fixture(url)
    with patch.object(auth_mod, "load_authority", return_value=(base_sha, CENTRAL_AUTHORITY)),          patch.object(auth_mod, "enforce_policy"),          patch.object(auth_mod, "file_at", issuer_file),          patch.object(auth_mod.candidate, "execute", return_value=base_sha):
        try:
            auth_mod.prepare(CENTRAL_REPO, base_sha, 100, fetch=issuer_merged_fetch,
                             extension=EXT["name"], registered_extensions=registered_exts,
                             now=CENTRAL_TIME)
        except auth_mod.verifier.TicketRejected as exc:
            assert exc.code == "STABLE_UPDATE_REQUIRED", exc.code
        else:
            raise AssertionError("expected STABLE_UPDATE_REQUIRED for merged candidate in Issuer")

    # fleet-candidate.py plan CLI converts a MERGED candidate into a non-publishing no-op.
    fc_spec = importlib.util.spec_from_file_location("fleet_candidate_cli", ROOT / "scripts/fleet-candidate.py")
    fc_mod = importlib.util.module_from_spec(fc_spec)
    fc_spec.loader.exec_module(fc_mod)
    with tempfile.TemporaryDirectory() as cli_tmp, chdir(cli_tmp):
        cli_root = Path(cli_tmp)
        cli_manifest = cli_root / CENTRAL_MANIFEST
        cli_manifest.parent.mkdir(parents=True)
        cli_manifest.write_text(json.dumps(ext_with_watch), encoding="utf-8")
        snapshot_path = cli_root / "snapshot.json"
        record_path = cli_root / "decision.json"
        output_path = cli_root / "github_output"
        summary_path = cli_root / "github_summary"
        rows = [{"repository": row["repository"], "mainSha": base_sha, "status": "up-to-date", "updates": []}
                for row in fleet_meta["entries"]]
        target_row = next(row for row in rows if row["repository"] == LOCAL_REPO)
        target_row.update(
            status="update-available",
            updates=[{"current": {"ref": "v2.10.13", "version": "2.10.13"},
                      "candidate": {"ref": "v2.10.14", "version": "2.10.14"}}],
        )
        cli_now = datetime.now(timezone.utc)
        snapshot = {
            "schemaVersion": 1, "scope": "STABLE_UPSTREAM_GET_ONLY", "publication": "DENY",
            "candidatePrCreated": False, "fleetSize": len(rows), "indeterminate": 0,
            "updatesDetected": 1, "extensions": rows,
            "generatedAt": (cli_now - timedelta(minutes=2)).isoformat(),
        }
        snapshot_path.write_text(json.dumps(snapshot), encoding="utf-8")
        run_ctx = (
            {"id": 100, "status": "in_progress", "conclusion": None, "head_sha": base_sha,
             "event": "schedule", "path": fc_mod.receipt.WATCH_PATH, "head_branch": "main",
             "repository": {"full_name": CENTRAL_REPO}, "run_attempt": 1,
             "created_at": (cli_now - timedelta(minutes=4)).isoformat()},
            {"protected": True, "commit": {"sha": base_sha}},
            {"name": "readonly-fleet", "conclusion": "success", "status": "completed",
             "run_id": 100, "run_attempt": 1, "head_sha": base_sha,
             "completed_at": (cli_now - timedelta(minutes=1)).isoformat()},
            fleet_meta,
        )
        def cli_execute(*args):
            if args == ("git", "rev-parse", "HEAD"):
                return base_sha
            if args[:3] == ("git", "remote", "get-url"):
                return "https://github.com/" + CENTRAL_REPO
            if args[:2] == ("git", "status"):
                return ""
            raise AssertionError(args)
        def cli_read_api(url):
            if url.startswith(list_prefix):
                return [merged_pr_item]
            if url == api + "/pulls/129":
                return merged_pr_detail
            return fixture(url)
        cli_argv = [
            "fleet-candidate.py", "plan",
            "--snapshot", str(snapshot_path),
            "--repository", CENTRAL_REPO,
            "--extension", EXT["name"],
            "--record", str(record_path),
        ]
        with patch.dict(os.environ, {
                "GITHUB_OUTPUT": str(output_path),
                "GITHUB_STEP_SUMMARY": str(summary_path),
                "PGEXTWIN_SCAN_READ_TOKEN": "reader",
             }),              patch.object(sys, "argv", cli_argv),              patch.object(fc_mod, "same_run", return_value=run_ctx),              patch.object(fc_mod, "execution_mode", return_value="ENFORCE"),              patch.object(fc_mod.receipt, "api", return_value={"protected": True, "commit": {"sha": base_sha}}),              patch.object(fc_mod, "read_api", side_effect=cli_read_api),              patch.object(fc_mod.candidate, "execute", side_effect=cli_execute):
            assert fc_mod.main() == 0
        written = json.loads(record_path.read_text(encoding="utf-8"))
        assert written["status"] == "no-op" and "candidateId" not in written and "branch" not in written
        assert written["updates"] == []
        assert "candidate=false\n" in output_path.read_text(encoding="utf-8")
        assert "candidate decision: no-op" in summary_path.read_text(encoding="utf-8")

    print("TC-17 common resolver pagination, lineage, and fail-closed cases: PASS")
def exercise_writer_identity_normalization():
    """TC-10 authenticates the GraphQL App author via the independent REST bot user."""
    record = c.plan(EXT, WATCH, POLICY, fixture, branch_style="central")
    branch = record["branch"]
    marker = candidate_marker(branch)
    scenarios = [
        ("graphql-app-author-accepted", "OPEN", None),
        ("rest-type", "OPEN", lambda pr: pr["user"].update(type="User")),
        ("rest-login", "OPEN", lambda pr: pr["user"].update(login="other-app[bot]")),
        ("rest-id", "OPEN", lambda pr: pr["user"].update(id=999002)),
        ("rest-id-type", "OPEN", lambda pr: pr["user"].update(id=str(APP_WRITER[1]))),
        ("rest-number", "OPEN", lambda pr: pr.update(number=999)),
        ("rest-state", "OPEN", lambda pr: pr.update(state="closed")),
        ("closed-is-merged", "CLOSED", lambda pr: pr.update(merged=True)),
        ("open-is-merged", "OPEN", lambda pr: pr.update(merged=True)),
        ("merged-is-unmerged", "MERGED", lambda pr: pr.update(merged=False)),
        ("rest-head-ref", "OPEN", lambda pr: pr["head"].update(ref="main")),
        ("rest-base-ref", "OPEN", lambda pr: pr["base"].update(ref="other")),
        ("rest-head-repo", "OPEN", lambda pr: pr["head"]["repo"].update(full_name=LOCAL_REPO)),
        ("rest-base-repo", "OPEN", lambda pr: pr["base"]["repo"].update(full_name=LOCAL_REPO)),
        ("rest-head-sha", "OPEN", lambda pr: pr["head"].update(sha="0" * 40)),
        ("rest-marker-missing", "OPEN", lambda pr: pr.update(body="missing")),
        ("rest-marker-duplicate", "OPEN", lambda pr: pr.update(body=f"{marker}\n{marker}")),
    ]
    scenarios.extend((name, "OPEN", None) for name in INVALID_FETCHED_HEADS)
    with tempfile.TemporaryDirectory() as temp, chdir(temp):
        root = Path(temp)
        manifest, watch = CENTRAL_MANIFEST, root / "watch.json"
        manifest.parent.mkdir(parents=True)
        manifest.write_text(json.dumps(EXT), encoding="utf-8")
        watch.write_text(json.dumps(WATCH), encoding="utf-8")
        original = manifest.read_bytes()
        for name, state, mutate in scenarios:
            listed = list_pr(CENTRAL_REPO, branch, state=state)
            listed["author"] = {"login": "app/pgextwin-fleet-candidate"}
            rest = rest_pr(CENTRAL_REPO, listed, APP_WRITER)
            listed_rest = {"number": 114, "state": rest["state"], "body": listed["body"],
                           "head": {"ref": branch, "sha": PR_HEAD,
                                    "repo": {"full_name": CENTRAL_REPO, "id": BUILD_REPO_ID}},
                           "base": {"ref": "main", "sha": rest["base"]["sha"],
                                    "repo": {"full_name": CENTRAL_REPO, "id": BUILD_REPO_ID}}}
            if mutate:
                mutate(rest)
            calls = []

            def execute(*args):
                calls.append(args)
                if args[:3] == ("gh", "pr", "list"):
                    return json.dumps([listed] if branch in args else [])
                if args == ("gh", "api", f"repos/{CENTRAL_REPO}/pulls/114"):
                    return json.dumps(rest)
                if args[:2] == ("git", "ls-remote"):
                    return f"{PR_HEAD} refs/heads/{branch}"
                if args[:2] == ("git", "fetch"):
                    return ""
                if args[:2] == ("git", "log"):
                    return rest["base"]["sha"] if "--format=%P" in args else marker
                if args == ("git", "rev-parse", "HEAD"):
                    return rest["base"]["sha"]
                if args == ("git", "rev-parse", f"refs/remotes/origin/{branch}"):
                    return INVALID_FETCHED_HEADS.get(name, PR_HEAD)
                if args[:2] == ("git", "show"):
                    return json.dumps(c.apply(EXT, record))
                if args == ("git", "diff", "--name-status", "-z", "-M", "-C", "HEAD", f"refs/remotes/origin/{branch}"):
                    return f"M\0{manifest}\0"
                if args[:3] == ("gh", "run", "list"):
                    return "[]"
                if args[:3] == ("gh", "workflow", "run"):
                    return ""
                raise AssertionError(args)

            with patch.object(c, "execute", execute), patch.object(c, "peel_tag", return_value=SHA), \
                 patch.object(c, "repair_exact_bot_candidate_base_sync") as repair:
                def task():
                    return c.propose_candidate(record, str(manifest), CENTRAL_REPO, str(watch),
                                               writer=APP_WRITER, fetch=lambda url: (
                                                   [listed_rest] if "/pulls?state=all&" in url else
                                                   rest if url.endswith("/pulls/114") else REGISTRY_RESPONSE),
                                               now=CENTRAL_TIME, auth_binding=central_auth_binding(record))

                state_error_messages = {
                    "rest-state": "candidate PR state differs between GitHub APIs",
                    "open-is-merged": "candidate PR state and merged flag are inconsistent",
                    "closed-is-merged": "candidate resolution changed after authorization",
                    "merged-is-unmerged": "candidate resolution changed after authorization",
                }
                if name in INVALID_FETCHED_HEADS:
                    expect_fail(task, "fetched candidate branch head differs from candidate PR")
                elif name in state_error_messages:
                    expect_fail(task, state_error_messages[name])
                elif mutate:
                    expect_fail(task)
                else:
                    assert task() is None
            if name in INVALID_FETCHED_HEADS:
                assert_no_writes_or_dispatch(calls)
            elif mutate:
                assert_no_writes_or_dispatch(calls)
                assert manifest.read_bytes() == original, name
            else:
                assert sum(args[:3] == ("gh", "workflow", "run") for args in calls) == 0, name


def exercise_new_candidate_positive():
    """Mock the complete new-branch -> draft-PR -> Windows dispatch path; no live PR."""
    record=c.plan(EXT,WATCH,POLICY,fixture)
    marker="<!-- "+c.MARKER_PREFIX+":"+record["candidateId"]+" -->"
    central=json.loads((ROOT/"metadata/automation-fleet.json").read_text(encoding="utf-8"))
    response={"encoding":"base64","content":base64.b64encode(json.dumps(central).encode()).decode()}
    with tempfile.TemporaryDirectory() as temp:
        root=Path(temp)
        manifest=root/"extension.json"
        manifest.write_text(json.dumps(EXT),encoding="utf-8")
        (root/"watch.json").write_text(json.dumps(WATCH),encoding="utf-8")
        (root/"policy.json").write_text(json.dumps(POLICY),encoding="utf-8")
        commands=[]
        def execute(*args):
            commands.append(args)
            if args[:2]==("git","ls-remote"): return ""
            if args[:3]==("gh","pr","list"): return "[]"
            if args[:3]==("gh","pr","create"): return "https://example.invalid/draft/1"
            if args[:3]==("gh","run","list"): return "[]"
            if args[:3]==("gh","workflow","run"): return ""
            if args[0]=="git": return ""
            raise AssertionError("unexpected operation "+repr(args))
        with patch.dict(os.environ,{"GITHUB_REPOSITORY":"pgextwin/plpgsql_check",
                                    "GITHUB_REF":"refs/heads/main","GH_TOKEN":"fixture-token",
                                    "RUNNER_TEMP":temp}), \
             patch.object(update_watch_lib,"github_get_json",lambda url,token:response), \
             patch.object(c,"execute",execute), \
             patch.object(c,"peel_tag",lambda *args,**kwargs:SHA):
            assert c.propose(record,str(manifest),"pgextwin/plpgsql_check",
                             str(root/"watch.json"),str(root/"policy.json")) is None
        updated=json.loads(manifest.read_text(encoding="utf-8"))
        assert updated["upstream"]["commit"]==SHA and updated["upstream"]["ref"]=="v2.10.14"
        assert sum(x[:2]==("git","push") for x in commands)==1
        assert sum(x[:3]==("gh","pr","create") for x in commands)==1
        assert sum(x[:3]==("gh","workflow","run") for x in commands)==1
        created=[x for x in commands if x[:3]==("gh","pr","create")][0]
        assert "--draft" in created and "--base" in created
        commit=[x for x in commands if x[:2]==("git","commit")][0]
        assert marker in " ".join(commit)
        assert not any(x[:2]==("gh","release") for x in commands)


def exercise_central_proposal_guards():
    record = c.plan(EXT, WATCH, POLICY, fixture, branch_style="central")
    with tempfile.TemporaryDirectory() as temp, chdir(temp):
        root = Path(temp)
        manifest, watch = CENTRAL_MANIFEST, root / "watch.json"
        manifest.parent.mkdir(parents=True)
        manifest.write_text(json.dumps(EXT), encoding="utf-8")
        watch.write_text(json.dumps(WATCH), encoding="utf-8")
        original = manifest.read_bytes()
        calls = []

        def execute(*args):
            calls.append(args)
            if args[:3] == ("gh", "pr", "list"):
                return "[]"
            if args[:2] == ("git", "ls-remote"):
                return f"{PR_HEAD} {args[-1]}"
            if args[:2] == ("git", "fetch"):
                return ""
            if args[:2] == ("git", "log"):
                return "candidate without an immutable marker"
            raise AssertionError(args)

        def task(candidate_record):
            def fetch(url):
                if "/pulls?state=all&" in url:
                    return []
                return fixture(url)
            return c.propose_candidate(candidate_record, str(manifest), CENTRAL_REPO, str(watch), fetch=fetch,
                                       now=CENTRAL_TIME, auth_binding=central_auth_binding(record))

        with patch.object(c, "execute", execute), \
             patch.object(update_watch_lib, "github_get_json", return_value=REGISTRY_RESPONSE), \
             patch.object(c, "repair_exact_bot_candidate_base_sync") as repair:
            for invalid in (dict(record, firstRelease=True),
                            dict(record, branch=format_branch(EXT["name"], record["candidateId"], "legacy")),
                            dict(record, branch=format_branch("pg_bigm", record["candidateId"], "central"))):
                expect_fail(lambda: task(invalid))
            assert calls == []
            expect_fail(lambda: task(record))
            assert any(args[:2] == ("git", "log") for args in calls)
            repair.assert_not_called()
        assert_no_writes_or_dispatch(calls)
        assert manifest.read_bytes() == original


def exercise_candidate_regeneration(style="legacy", predecessor_style="legacy"):
    """Drive a closed base, an open successor, and a second closed predecessor."""
    record = c.plan(EXT, WATCH, POLICY, fixture, branch_style=style)
    initial_record = copy.deepcopy(record)
    original = copy.deepcopy(record)
    repository = CENTRAL_REPO if style == "central" else LOCAL_REPO
    writer = APP_WRITER
    parent, head = "a"*40, "b"*40
    actor = {"type": "Bot", "login": writer[0], "id": writer[1]}

    def listed_pr(branch, number, state):
        return list_pr(repository, branch, number, state)

    base_branch = format_branch(EXT["name"], record["candidateId"], predecessor_style)
    prs = {base_branch: listed_pr(base_branch, 114, "CLOSED")}
    branches = set()
    dispatched = set()
    rest_users = {}
    origin = Mock()
    created = Mock()
    def build_origin(ref, effective, predecessor):
        origin_record = {"decision": effective}
        if predecessor is not None:
            origin_record["regeneration"] = {
                "predecessorCandidateId": predecessor[0], "predecessorPrNumber": predecessor[1]}
        return origin_module.marker(origin_record)
    origin.side_effect = build_origin
    calls = []

    rest_reads = []
    current_branch = None
    race_at = None
    rest_outage = False
    with tempfile.TemporaryDirectory() as temp, chdir(temp):
        root = Path(temp)
        manifest = CENTRAL_MANIFEST if style == "central" else root/"extension.json"
        if style == "central":
            manifest.parent.mkdir(parents=True)
        watch = root/"watch.json"
        policy = root/"policy.json"
        original_manifest = json.dumps(EXT).encode("utf-8")
        watch.write_text(json.dumps(WATCH), encoding="utf-8")
        policy.write_text(json.dumps(POLICY), encoding="utf-8")

        def expose_competing_pr(branch):
            parsed = parse_branch(branch)
            legacy = format_branch(EXT["name"], parsed.candidate_id, "legacy")
            prs[legacy] = listed_pr(legacy, 999, "OPEN")

        def execute(*args):
            nonlocal current_branch
            calls.append(args)
            if args[:3] == ("gh", "pr", "list"):
                branch = args[args.index("--head") + 1]
                return json.dumps([prs[branch]] if branch in prs else [])
            if args[:2] == ("gh", "api"):
                number = int(args[2].rsplit("/", 1)[1])
                if rest_outage and number == 999:
                    raise WatchError("competing PR REST API outage")
                pr = next(pr for pr in prs.values() if pr["number"] == number)
                rest = rest_pr(repository, pr, writer)
                rest["user"] = rest_users.get(number, actor)
                return json.dumps(rest)
            if args[:2] == ("git", "ls-remote"):
                branch = args[-1].removeprefix("refs/heads/")
                if race_at == "pre-write":
                    expose_competing_pr(branch)
                return f"{head} {args[-1]}" if branch in branches else ""
            if args[:3] == ("git", "checkout", "-b"):
                current_branch = args[3]
                return ""
            if args[:2] == ("git", "push"):
                branches.add(args[-1])
                if race_at == "post-push":
                    expose_competing_pr(args[-1])
                return ""
            if args[:3] == ("git", "rev-parse", "HEAD"):
                return head if current_branch else parent
            if args[:2] == ("git", "rev-parse") and args[2].startswith("refs/remotes/origin/"):
                return head
            if args[:2] == ("git", "log"):
                return parent if "--format=%P" in args else candidate_marker(args[-1].removeprefix("refs/remotes/origin/"))
            if args[:2] == ("git", "show"):
                return json.dumps(c.apply(EXT, record))
            if args[:6] == ("git", "diff", "--name-status", "-z", "-M", "-C"):
                assert style == "central"
                assert args[6:] == ("HEAD~1", "HEAD") or args[-1].startswith("refs/remotes/origin/")
                return f"M\0{manifest}\0"
            if args[:2] == ("git", "diff"):
                return str(manifest)
            if args[:3] == ("gh", "pr", "create"):
                branch = args[args.index("--head") + 1]
                assert branch in branches and branch not in prs and "--draft" in args
                body = Path(args[args.index("--body-file") + 1]).read_text(encoding="utf-8")
                prs[branch] = dict(listed_pr(branch, 114 + len(prs), "OPEN"), body=body)
                return prs[branch]["url"]
            if args[:3] == ("gh", "run", "list"):
                branch = args[args.index("--branch") + 1]
                return json.dumps([{"databaseId": 100}] if branch in dispatched else [])
            if args[:3] == ("gh", "workflow", "run"):
                branch = args[args.index("--ref") + 1]
                assert branch in prs and branch not in dispatched
                dispatched.add(branch)
                return ""
            if args[:2] in {("git", "fetch"), ("git", "config"), ("git", "add"), ("git", "commit")}:
                return ""
            raise AssertionError("unexpected command " + repr(args))

        def task(candidate_record=record, root_decision=initial_record):
            nonlocal current_branch
            calls.clear()
            rest_reads.clear()
            current_branch = None
            manifest.write_bytes(original_manifest)
            binding = {"auth_binding": central_auth_binding(record)} if style == "central" else {}
            def history_fetch(url):
                if "/pulls?state=all&" in url:
                    rest_reads.append(url)
                    return [{"number": pr["number"], "state": "closed" if pr["state"] != "OPEN" else "open",
                             "body": pr["body"],
                             "head": {"ref": branch, "sha": head,
                                      "repo": {"full_name": repository,
                                               "id": BUILD_REPO_ID if repository == CENTRAL_REPO else 101}},
                             "base": {"ref": "main", "sha": parent,
                                      "repo": {"full_name": repository,
                                               "id": BUILD_REPO_ID if repository == CENTRAL_REPO else 101}}
                            } for branch, pr in prs.items()]
                if "/pulls/" in url:
                    rest_reads.append(url)
                    number = int(url.rsplit("/", 1)[1])
                    if rest_outage and number == 999:
                        raise WatchError("competing PR REST API outage")
                    pr = next(pr for pr in prs.values() if pr["number"] == number)
                    detail = rest_pr(repository, pr, writer)
                    detail["head"]["sha"] = head
                    detail["base"]["sha"] = parent
                    detail["user"] = rest_users.get(number, actor)
                    return detail
                return REGISTRY_RESPONSE
            c.propose_candidate(candidate_record, str(manifest), repository, str(watch), str(policy),
                                writer=writer, fetch=history_fetch,
                                origin_body=origin, on_created=created, now=CENTRAL_TIME,
                                root_decision=root_decision, **binding)

        def assert_new_proposal(predecessor, branch):
            parsed = parse_branch(branch, expected_extension=EXT["name"])
            predecessor_id = parse_branch(predecessor).candidate_id
            number = prs[predecessor]["number"]
            assert parsed.style == style
            assert parsed.candidate_id == c.regenerated_candidate_id(predecessor_id, number)
            assert [args[-1] for args in calls if args[:2] == ("git", "ls-remote")] == ["refs/heads/" + branch]
            assert [args[-1] for args in calls if args[:2] == ("git", "push")] == [branch]
            assert sum(args[:3] == ("gh", "pr", "create") for args in calls) == 1
            assert [args[-1] for args in calls if args[:3] == ("gh", "workflow", "run")] == (
                [] if style == "central" else [branch])
            assert any(args[:2] == ("git", "commit") and candidate_marker(branch) in args[-1] for args in calls)
            assert prs[branch]["body"].startswith(candidate_marker(branch) + "\n")
            attested = origin_module.parse_marker(prs[branch]["body"])
            assert attested["decision"]["candidateId"] == parsed.candidate_id
            assert attested["regeneration"] == {
                "predecessorCandidateId": predecessor_id, "predecessorPrNumber": number}
            assert origin.call_args.args[1]["candidateId"] == parsed.candidate_id
            assert origin.call_args.args[2] == (predecessor_id, number)
            assert created.call_args.args[1]["candidateId"] == parsed.candidate_id
            assert created.call_args.args[2] == (predecessor_id, number)
            assert prs[predecessor]["url"] in prs[branch]["body"]
            assert predecessor_id in prs[branch]["body"]
            assert prs[predecessor]["state"] == "CLOSED"
            assert record == original

        def assert_scanned(*candidate_branches):
            if style == "central":
                assert len([url for url in rest_reads if "/pulls?state=all&" in url]) >= 1
                assert all(url.endswith("page=1") for url in rest_reads if "/pulls?state=all&" in url)
            else:
                expected = [format_branch(EXT["name"], parse_branch(b).candidate_id, style)
                            for b in candidate_branches]
                assert [args[args.index("--head") + 1] for args in calls
                        if args[:3] == ("gh", "pr", "list")] == expected

        with patch.dict(os.environ, {"RUNNER_TEMP": temp}), \
             patch.object(c, "execute", execute), patch.object(c, "peel_tag", return_value=SHA):
            if style == "central":
                alternate_style = "legacy" if predecessor_style == "central" else "central"
                alternate = format_branch(EXT["name"], record["candidateId"], alternate_style)
                prs[base_branch]["state"] = "OPEN"
                branches.add(base_branch)
                dispatched.add(base_branch)
                task()
                assert_scanned(base_branch)
                assert_no_writes_or_dispatch(calls)
                assert alternate not in branches

                branches.clear()
                expect_fail(task)
                assert_no_writes_or_dispatch(calls)

                prs[base_branch]["state"] = "MERGED"
                expect_fail(task, "candidate resolution changed after authorization")
                assert_no_writes_or_dispatch(calls)

                prs[alternate] = listed_pr(alternate, 999, "OPEN")
                expect_fail(task)
                assert_scanned(base_branch)
                assert_no_writes_or_dispatch(calls)
                del prs[alternate]
                dispatched.clear()
                prs[base_branch]["state"] = "CLOSED"
                successor_id = c.regenerated_candidate_id(record["candidateId"], prs[base_branch]["number"])
                successor = format_branch(EXT["name"], successor_id, "central")
                successor_decision = {**record, "candidateId": successor_id, "branch": successor}
                expect_fail(lambda: task(successor_decision, record), "RUN_CLAIM_CHANGE_BINDING_MISMATCH")
                assert_no_writes_or_dispatch(calls)
                assert manifest.read_bytes() == original_manifest
                assert branches == set() and dispatched == set()
                origin.assert_not_called()
                created.assert_not_called()
                print(f"TC-17 {predecessor_style} CLOSED unsigned successor rejected before writes: PASS")

            else:
                task()
                first, = branches
                assert first != base_branch
                assert_new_proposal(base_branch, first)

                task()
                assert_scanned(base_branch, first)
                assert ("gh", "api", f"repos/{repository}/pulls/115") in calls
                assert not any(args[:3] in {("gh", "pr", "create"), ("gh", "workflow", "run")} for args in calls)
                assert not any(args[:2] == ("git", "push") for args in calls)

                rest_users[115] = dict(actor, login="other-app[bot]")
                expect_fail(task)
                assert not any(args[0] == "git" or args[:3] == ("gh", "workflow", "run") for args in calls)
                del rest_users[115]

                prs[first]["state"] = "CLOSED"
                task()
                second, = branches - {first}
                assert second not in {base_branch, first}
                assert_new_proposal(first, second)
                assert dispatched == {first, second}

                prs[second]["state"] = "MERGED"
                task()
                assert_scanned(base_branch, first, second)
                assert all(args[:3] == ("gh", "pr", "list") or args[:2] == ("gh", "api") for args in calls)
                assert origin.call_count == 2 and created.call_count == 2

            # The base candidate still gets the same origin callback contract,
            # with its unchanged decision and no regeneration field.
            prs.clear()
            task()
            base_attestation = origin_module.parse_marker(prs[record["branch"]]["body"])
            assert base_attestation["decision"] == original
            assert "regeneration" not in base_attestation
            assert origin.call_args.args[2] is None and created.call_args.args[2] is None

            if style == "central":
                # The competing legacy PR appears just after the remote branch check.
                prs.clear()
                branches.clear()
                race_at = "pre-write"
                expect_fail(task, "candidate PR appeared or lineage changed before PR creation")
                assert_scanned(record["branch"], record["branch"])
                assert_no_writes_or_dispatch(calls)
                assert manifest.read_bytes() == original_manifest

                # After a push, a competing legacy PR or an outage verifying it blocks creation and dispatch.
                race_at = "post-push"
                for rest_outage, message in ((False, "candidate PR appeared or lineage changed before PR creation"),
                                             (True, "competing PR REST API outage")):
                    prs.clear()
                    branches.clear()
                    expect_fail(task, message)
                    assert_scanned(record["branch"], record["branch"], record["branch"])
                    assert sum(args[:2] == ("git", "push") for args in calls) == 1
                    assert not any(args[:3] in {("gh", "pr", "create"), ("gh", "workflow", "run")}
                                   for args in calls), calls


def exercise_central_enforcement_before_write():
    record = c.plan(EXT, WATCH, POLICY, fixture, branch_style="central")
    cases = [
        ("CROSS_EXTENSION_DENIED", "extensions/pg_bigm/extension.json", record),
        ("PATH_CLASS_P5_DENIED", "metadata/local-candidate-authority.json", record),
        ("PATH_CLASS_P7_DENIED", "README.md", record),
        ("INVALID_PATH", "extensions/plpgsql_check/../pg_bigm/extension.json", record),
        ("BRANCH_EXTENSION_MISMATCH", str(CENTRAL_MANIFEST),
         dict(record, branch=format_branch("pg_bigm", record["candidateId"], "central"))),
    ]
    with tempfile.TemporaryDirectory() as temp, chdir(temp), patch.object(c, "execute") as execute:
        cases.append(("INVALID_PATH", str(Path(temp) / CENTRAL_MANIFEST), record))
        for code, manifest_path, decision in cases:
            expect_fail(lambda: c.propose_candidate(
                decision, manifest_path, CENTRAL_REPO, "watch.json", writer=APP_WRITER,
                fetch=lambda url: REGISTRY_RESPONSE, now=CENTRAL_TIME), code)
        expect_fail(lambda: c.propose_candidate(
            record, str(CENTRAL_MANIFEST), CENTRAL_REPO, "watch.json", writer=APP_WRITER,
            fetch=lambda url: REGISTRY_RESPONSE, now=CENTRAL_TIME, auth_binding=None),
            "RUN_CLAIM_CHANGE_BINDING_MISMATCH")
        print("TC-17 missing writer binding rejected before writes: PASS")

        with patch.dict(os.environ, {"GITHUB_REPOSITORY": CENTRAL_REPO, "GITHUB_REF": "refs/heads/main",
                                     "GH_TOKEN": "fixture"}), \
             patch.object(c, "datetime", wraps=datetime) as clock, \
             patch.object(update_watch_lib, "github_get_json", return_value=REGISTRY_RESPONSE):
            clock.now.return_value = CENTRAL_TIME
            expect_fail(lambda: c.propose(record, str(CENTRAL_MANIFEST), CENTRAL_REPO, "watch.json"),
                        "RUN_CLAIM_CHANGE_BINDING_MISMATCH")
        print("TC-17 direct central propose rejected before writes: PASS")

        revoked_epoch = CENTRAL_AUTHORITY["policyEpoch"]
        current_policy = dict(CENTRAL_AUTHORITY, policyEpoch=revoked_epoch + 1, revokedPolicyEpochs=[revoked_epoch])
        fleet_fetch = Mock(side_effect=WatchError("fleet get_live outage"))
        with patch.object(importlib.util, "spec_from_file_location", wraps=importlib.util.spec_from_file_location) as load:
            expect_fail(lambda: c.propose_candidate(
                record, str(CENTRAL_MANIFEST), CENTRAL_REPO, "watch.json", writer=APP_WRITER,
                fetch=fleet_fetch, authority_policy=current_policy, now=CENTRAL_TIME,
                auth_binding=central_auth_binding(record)), "EPOCH_REVOKED")
        load.assert_not_called()
        fleet_fetch.assert_not_called()
        execute.assert_not_called()
        assert not list(Path(temp).iterdir())
        print("TC-17 revoked writer ticket takes precedence over fleet outage: PASS")


def exercise_central_enforcement_diff(*, reuse):
    record = c.plan(EXT, WATCH, POLICY, fixture, branch_style="central")
    legacy_branch = format_branch(EXT["name"], record["candidateId"], "legacy")
    listed = list_pr(CENTRAL_REPO, legacy_branch)
    remote_ref = f"refs/remotes/origin/{legacy_branch}"
    diff = ("git", "diff", "--name-status", "-z", "-M", "-C") + (
        ("HEAD", remote_ref) if reuse else ("HEAD~1", "HEAD"))
    own = str(CENTRAL_MANIFEST)
    foreign = "extensions/pg_bigm/extension.json"
    policy = "metadata/local-candidate-authority.json"
    cases = [
        ("CROSS_EXTENSION_DENIED", f"M\0{foreign}\0"),
        ("PATH_CLASS_P2_DENIED", f"M\0{own}\0D\0{foreign}\0"),
        ("PATH_CLASS_P2_DENIED", f"R100\0{foreign}\0{own}\0"),
        ("PATH_CLASS_P2_DENIED", f"C100\0{own}\0{foreign}\0"),
        ("PATH_CLASS_P7_DENIED", f"R100\0{own}\0README.md\0"),
        ("PATH_CLASS_P5_DENIED", f"M\0{own}\0D\0{policy}\0"),
        ("PATH_CLASS_P5_DENIED", f"C100\0{policy}\0{own}\0"),
        ("CANDIDATE_CHANGE_DENIED", f"D\0{own}\0"),
        ("TYPECHANGE_DENIED", f"T\0{own}\0"),
        ("MALFORMED_CHANGE", f"M\0{own}"),
    ]
    calls = []

    def resolver_fetch(url):
        if "/pulls?state=all&" in url:
            if not reuse:
                return []
            return [{"number": 114, "state": "open", "body": listed["body"],
                     "head": {"ref": legacy_branch, "sha": PR_HEAD,
                              "repo": {"full_name": CENTRAL_REPO, "id": BUILD_REPO_ID}},
                     "base": {"ref": "main", "sha": "a" * 40,
                              "repo": {"full_name": CENTRAL_REPO, "id": BUILD_REPO_ID}}}]
        if url.endswith("/pulls/114"):
            return rest_pr(CENTRAL_REPO, listed, APP_WRITER)
        return REGISTRY_RESPONSE

    def execute(*args):
        calls.append(args)
        if args == diff:
            return name_status
        if args[:3] == ("gh", "pr", "list"):
            return json.dumps([listed] if reuse and legacy_branch in args else [])
        if args == ("gh", "api", f"repos/{CENTRAL_REPO}/pulls/114"):
            return json.dumps(rest_pr(CENTRAL_REPO, listed, APP_WRITER))
        if args[:2] == ("git", "ls-remote"):
            return f"{PR_HEAD} refs/heads/{legacy_branch}" if reuse else ""
        if reuse:
            if args[:2] == ("git", "fetch"):
                return ""
            if args == ("git", "rev-parse", remote_ref):
                return PR_HEAD
            if args == ("git", "rev-parse", "HEAD"):
                return "a" * 40
            if args == ("git", "log", "-1", "--format=%P", remote_ref):
                return "a" * 40
            if args == ("git", "log", "-1", "--format=%B", remote_ref):
                return candidate_marker(legacy_branch)
        elif args[:2] in {("git", "checkout"), ("git", "config"), ("git", "add"), ("git", "commit")}:
            return ""
        raise AssertionError(args)

    with tempfile.TemporaryDirectory() as temp, chdir(temp), patch.object(c, "execute", execute), \
            patch.object(c, "peel_tag", return_value=SHA):
        CENTRAL_MANIFEST.parent.mkdir(parents=True)
        Path("watch.json").write_text(json.dumps(WATCH), encoding="utf-8")
        original = json.dumps(EXT).encode("utf-8")
        for code, name_status in cases:
            calls.clear()
            CENTRAL_MANIFEST.write_bytes(original)
            expect_fail(lambda: c.propose_candidate(
                record, own, CENTRAL_REPO, "watch.json", writer=APP_WRITER,
                fetch=resolver_fetch, now=CENTRAL_TIME,
                auth_binding=central_auth_binding(record)), code)
            assert calls.count(diff) == 1 and calls[-1] == diff
            if reuse:
                assert_no_writes_or_dispatch(calls)
                assert CENTRAL_MANIFEST.read_bytes() == original
            else:
                assert calls[-2][:2] == ("git", "commit")
                assert not any(args[:2] == ("git", "push") or
                               args[:3] in {("gh", "pr", "create"), ("gh", "workflow", "run")} for args in calls)




def exercise_central_open_pr_advanced_main():
    """Allow reusing an existing open central PR whose single parent is an ancestor of HEAD."""
    record = c.plan(EXT, WATCH, POLICY, fixture, branch_style="central")
    branch = record["branch"]
    listed = list_pr(CENTRAL_REPO, branch)
    remote_ref = f"refs/remotes/origin/{branch}"
    own = str(CENTRAL_MANIFEST)
    policy = "metadata/local-candidate-authority.json"
    parent_sha = "a" * 40
    head_sha = "b" * 40
    other_sha = "c" * 40

    def make_fetch(has_pr):
        def resolver_fetch(url):
            if "/pulls?state=all&" in url:
                if not has_pr:
                    return []
                return [{"number": 114, "state": "open", "body": listed["body"],
                         "head": {"ref": branch, "sha": PR_HEAD,
                                  "repo": {"full_name": CENTRAL_REPO, "id": BUILD_REPO_ID}},
                         "base": {"ref": "main", "sha": parent_sha,
                                  "repo": {"full_name": CENTRAL_REPO, "id": BUILD_REPO_ID}}}]
            if url.endswith("/pulls/114"):
                return rest_pr(CENTRAL_REPO, listed, APP_WRITER)
            return REGISTRY_RESPONSE
        return resolver_fetch

    with tempfile.TemporaryDirectory() as temp, chdir(temp), patch.object(c, "peel_tag", return_value=SHA):
        CENTRAL_MANIFEST.parent.mkdir(parents=True)
        Path("watch.json").write_text(json.dumps(WATCH), encoding="utf-8")
        CENTRAL_MANIFEST.write_text(json.dumps(EXT), encoding="utf-8")
        expected_proposal = json.dumps(c.apply(EXT, record))

        # 1. Open PR branched from an ancestor main commit: diff is taken against parent_sha, not HEAD.
        calls = []

        def ok_execute(*args):
            calls.append(args)
            if args[:2] == ("git", "ls-remote"):
                return f"{PR_HEAD} refs/heads/{branch}"
            if args[:2] == ("git", "fetch"):
                return ""
            if args == ("git", "rev-parse", remote_ref):
                return PR_HEAD
            if args == ("git", "rev-parse", "HEAD"):
                return head_sha
            if args == ("git", "log", "-1", "--format=%B", remote_ref):
                return candidate_marker(branch)
            if args == ("git", "log", "-1", "--format=%P", remote_ref):
                return parent_sha
            if args == ("git", "merge-base", "--is-ancestor", parent_sha, "HEAD"):
                return ""
            if args == ("git", "diff", "--name-status", "-z", "-M", "-C", parent_sha, remote_ref):
                return f"M\0{own}\0"
            if args == ("git", "show", f"{remote_ref}:{own}"):
                return expected_proposal
            raise AssertionError(args)

        with patch.object(c, "execute", ok_execute):
            c.propose_candidate(
                record, own, CENTRAL_REPO, "watch.json", writer=APP_WRITER,
                fetch=make_fetch(True), now=CENTRAL_TIME, auth_binding=central_auth_binding(record))
        assert ("git", "merge-base", "--is-ancestor", parent_sha, "HEAD") in calls
        assert ("git", "diff", "--name-status", "-z", "-M", "-C", parent_sha, remote_ref) in calls
        assert_no_writes_or_dispatch(calls)

        # 2. Open PR branched from an ancestor commit that itself touched a P5 path is still rejected.
        def p5_execute(*args):
            if args == ("git", "diff", "--name-status", "-z", "-M", "-C", parent_sha, remote_ref):
                return f"M\0{own}\0M\0{policy}\0"
            return ok_execute(*args)

        with patch.object(c, "execute", p5_execute):
            expect_fail(lambda: c.propose_candidate(
                record, own, CENTRAL_REPO, "watch.json", writer=APP_WRITER,
                fetch=make_fetch(True), now=CENTRAL_TIME, auth_binding=central_auth_binding(record)),
                "PATH_CLASS_P5_DENIED")

        # 3. Open PR whose parent is NOT an ancestor of HEAD is rejected.
        def non_ancestor_execute(*args):
            if args == ("git", "merge-base", "--is-ancestor", parent_sha, "HEAD"):
                raise WatchError("git exited 1: ")
            return ok_execute(*args)

        with patch.object(c, "execute", non_ancestor_execute):
            expect_fail(lambda: c.propose_candidate(
                record, own, CENTRAL_REPO, "watch.json", writer=APP_WRITER,
                fetch=make_fetch(True), now=CENTRAL_TIME, auth_binding=central_auth_binding(record)),
                "central writer cannot reuse a branch with a changed base or extra files")

        # 4. Open PR with multiple parents (merge commit) is rejected.
        def merge_parent_execute(*args):
            if args == ("git", "log", "-1", "--format=%P", remote_ref):
                return f"{parent_sha} {other_sha}"
            return ok_execute(*args)

        with patch.object(c, "execute", merge_parent_execute):
            expect_fail(lambda: c.propose_candidate(
                record, own, CENTRAL_REPO, "watch.json", writer=APP_WRITER,
                fetch=make_fetch(True), now=CENTRAL_TIME, auth_binding=central_auth_binding(record)),
                "central writer cannot reuse a branch with a changed base or extra files")

        # 5. Orphan remote branch (no open PR yet) with an older ancestor parent is still rejected.
        with patch.object(c, "execute", ok_execute):
            expect_fail(lambda: c.propose_candidate(
                record, own, CENTRAL_REPO, "watch.json", writer=APP_WRITER,
                fetch=make_fetch(False), now=CENTRAL_TIME, auth_binding=central_auth_binding(record)),
                "central writer cannot reuse a branch with a changed base or extra files")

        print("TC-17 open central PR reuse across advanced main: PASS")


def exercise_upstream_expected_count_sync():
    """Verify candidate apply() recomputes source=='upstream' expectedCount from pinned upstream trees."""
    ext = {
        "schemaVersion": 1,
        "name": "hypopg",
        "upstream": {
            "repository": "HypoPG/hypopg",
            "ref": "1.4.5",
            "version": "1.4.5",
            "commit": "1" * 40,
        },
        "windows": {"architecture": "x64"},
        "packaging": {
            "files": [
                {"source": "buildOutput", "path": "hypopg.dll",
                 "destination": "lib/hypopg.dll", "targets": ["install", "zip"]},
                {"source": "buildOutput", "path": "generated--*.sql",
                 "destination": "share/extension/{fileName}", "targets": ["install", "zip"],
                 "expectedCount": 2},
                {"source": "upstream", "path": "hypopg--*.sql",
                 "destination": "share/extension/{fileName}", "targets": ["install", "zip"],
                 "expectedCount": 13, "requiredMatches": ["hypopg--{version}.sql"]},
                {"source": "upstream", "path": "updates/hypopg--*.sql",
                 "destination": "share/extension/{fileName}", "targets": ["install", "zip"],
                 "expectedCount": 2},
            ]
        },
    }
    new_commit = "32e0f751ef2bda3fa94ad1385604bf50b968d6f0"
    updates_tree_sha = "4" * 40
    rec = {
        "status": "candidate",
        "extension": "hypopg",
        "repository": "HypoPG/hypopg",
        "updates": [{
            "major": None, "oldRef": "1.4.5", "oldVersion": "1.4.5",
            "ref": "1.4.6", "version": "1.4.6", "commit": new_commit,
            "pinOnly": False, "initialOnly": False,
        }],
    }
    root_entries = [
        {"path": f"hypopg--1.4.{i}.sql", "mode": "100644", "type": "blob", "sha": "a" * 40}
        for i in range(1, 7)
    ] + [
        {"path": f"hypopg--1.4.{i}--1.4.{i+1}.sql", "mode": "100644", "type": "blob", "sha": "b" * 40}
        for i in range(1, 6)
    ] + [
        {"path": f"HYPOPG--1.3.{i}.sql", "mode": "100644", "type": "blob", "sha": "c" * 40}
        for i in range(1, 5)
    ] + [
        {"path": "updates", "mode": "040000", "type": "tree", "sha": updates_tree_sha},
        {"path": "README.md", "mode": "100644", "type": "blob", "sha": "d" * 40},
    ]
    assert len([e for e in root_entries if e["path"].lower().startswith("hypopg--")]) == 15
    sub_entries = [
        {"path": "hypopg--1.0--1.1.sql", "mode": "100644", "type": "blob", "sha": "e" * 40},
        {"path": "hypopg--1.1--1.2.sql", "mode": "100644", "type": "blob", "sha": "e" * 40},
        {"path": "hypopg--1.2--1.3.sql", "mode": "100644", "type": "blob", "sha": "e" * 40},
    ]
    tree_calls = []

    def tree_fetch(url):
        tree_calls.append(url)
        if url == f"https://api.github.com/repos/HypoPG/hypopg/git/trees/{new_commit}":
            return {"sha": new_commit, "truncated": False, "tree": root_entries}
        if url == f"https://api.github.com/repos/HypoPG/hypopg/git/trees/{updates_tree_sha}":
            return {"sha": updates_tree_sha, "truncated": False, "tree": sub_entries}
        raise WatchError("unexpected tree URL " + url)

    upgraded = c.apply(ext, rec, fetch=tree_fetch)
    assert upgraded["packaging"]["files"][1]["expectedCount"] == 2  # buildOutput untouched
    assert upgraded["packaging"]["files"][2]["expectedCount"] == 15  # 13 -> 15
    assert upgraded["packaging"]["files"][3]["expectedCount"] == 3   # updates subdir 2 -> 3
    assert len(tree_calls) == 2  # root tree cached across both rows

    # Fail closed on missing requiredMatches
    missing_req = [e for e in root_entries if e["path"] != "hypopg--1.4.6.sql"]
    expect_fail(lambda: c.apply(ext, rec, fetch=lambda u: (
        {"sha": new_commit, "truncated": False, "tree": missing_req}
        if u.endswith(new_commit) else {"sha": updates_tree_sha, "truncated": False, "tree": sub_entries}
    )))
    # Fail closed on truncated Git tree
    expect_fail(lambda: c.apply(ext, rec, fetch=lambda u: {"sha": new_commit, "truncated": True, "tree": root_entries}))
    # Fail closed on zero matches
    expect_fail(lambda: c.apply(ext, rec, fetch=lambda u: {"sha": new_commit, "truncated": False, "tree": []}))
    # Fail closed on symlink matching glob
    symlink_entries = list(root_entries) + [
        {"path": "hypopg--evil.sql", "mode": "120000", "type": "blob", "sha": "f" * 40}
    ]
    expect_fail(lambda: c.apply(ext, rec, fetch=lambda u: (
        {"sha": new_commit, "truncated": False, "tree": symlink_entries}
        if u.endswith(new_commit) else {"sha": updates_tree_sha, "truncated": False, "tree": sub_entries}
    )))

    # Per-PostgreSQL packaging globs only update the updated major(s)
    pg_ext = {
        "schemaVersion": 1,
        "name": "pgaudit",
        "upstream": {
            "repository": "pgaudit/pgaudit",
            "perPostgresql": {
                "16": {"ref": "16.0", "version": "16.0", "commit": "1" * 40},
                "17": {"ref": "17.0", "version": "17.0", "commit": "2" * 40},
            },
        },
        "packaging": {
            "files": [],
            "perPostgresql": {
                "16": {"files": [{"source": "upstream", "path": "pgaudit--*.sql",
                                  "destination": "share/extension/{fileName}",
                                  "targets": ["install", "zip"], "expectedCount": 3}]},
                "17": {"files": [{"source": "upstream", "path": "pgaudit--*.sql",
                                  "destination": "share/extension/{fileName}",
                                  "targets": ["install", "zip"], "expectedCount": 3}]},
            },
        },
    }
    pg17_new = "5" * 40
    pg_rec = {
        "status": "candidate",
        "extension": "pgaudit",
        "repository": "pgaudit/pgaudit",
        "updates": [{
            "major": 17, "oldRef": "17.0", "oldVersion": "17.0",
            "ref": "17.1", "version": "17.1", "commit": pg17_new,
            "pinOnly": False, "initialOnly": False,
        }],
    }
    pg_upgraded = c.apply(pg_ext, pg_rec, fetch=lambda u: (
        {"sha": pg17_new, "truncated": False, "tree": [
            {"path": f"pgaudit--17.{i}.sql", "mode": "100644", "type": "blob", "sha": "a" * 40}
            for i in range(4)
        ]} if u == f"https://api.github.com/repos/pgaudit/pgaudit/git/trees/{pg17_new}"
        else (_ for _ in ()).throw(WatchError("unexpected URL " + u))
    ))
    assert pg_upgraded["packaging"]["perPostgresql"]["16"]["files"][0]["expectedCount"] == 3
    assert pg_upgraded["packaging"]["perPostgresql"]["17"]["files"][0]["expectedCount"] == 4


def _control_contents_response(path, text):
    import base64
    raw = text.encode("utf-8")
    blob_sha = hashlib.sha1(f"blob {len(raw)}\0".encode("ascii") + raw).hexdigest()
    return {
        "path": path,
        "encoding": "base64",
        "size": len(raw),
        "sha": blob_sha,
        "content": base64.b64encode(raw).decode("ascii") + "\n",
    }


def exercise_upstream_sql_version_sync():
    """Verify candidate apply() syncs packaging.sqlVersion from pinned upstream .control files."""
    import contextlib
    import io

    # 1. Self-contained plpgsql_check 2.11.3 -> 2.12.1 (SQL 2.11 -> 2.12) sync
    plpgsql_ext = {
        "schemaVersion": 1,
        "name": "plpgsql_check",
        "upstream": {
            "repository": "okbob/plpgsql_check",
            "ref": "v2.11.3",
            "version": "2.11.3",
            "commit": "e4ac8784f36d9a5730dc014d75e222130c3e2441",
        },
        "windows": {"architecture": "x64"},
        "packaging": {
            "files": [
                {"source": "buildOutput", "path": "plpgsql_check.dll",
                 "destination": "lib/plpgsql_check.dll", "targets": ["install", "zip"]},
                {"source": "upstream", "path": "plpgsql_check.control",
                 "destination": "share/extension/plpgsql_check.control", "targets": ["install", "zip"]},
                {"source": "upstream", "path": "plpgsql_check--2.11.sql",
                 "destination": "share/extension/plpgsql_check--2.11.sql", "targets": ["install", "zip"]},
                {"source": "license", "path": "licenses/LICENSE",
                 "destination": "LICENSE", "targets": ["zip"]},
                {"source": "upstream", "path": "README.md",
                 "destination": "UPSTREAM-README.md", "targets": ["zip"]},
            ],
            "sqlVersion": "2.11",
            "packageInfo": [
                "plpgsql_check Windows package",
                "============================",
                "",
                "Upstream repository: {upstreamRepository}",
                "Upstream ref:        {upstreamRef}",
                "Upstream commit:     {upstreamCommit}",
                "Upstream version:    {version}",
                "SQL default_version: 2.11",
                "PostgreSQL major:    {pgMajor}",
            ],
        },
    }
    new_commit = "12c9e748218eac6c04a5dd57b4a6974826fbbf6d"
    rec = {
        "status": "candidate",
        "extension": "plpgsql_check",
        "repository": "okbob/plpgsql_check",
        "updates": [{
            "major": None,
            "oldRef": "v2.11.3",
            "oldVersion": "2.11.3",
            "ref": "v2.12.1",
            "version": "2.12.1",
            "commit": new_commit,
            "pinOnly": False,
            "initialOnly": False,
        }],
    }
    expected_url = (
        f"https://api.github.com/repos/okbob/plpgsql_check/contents/"
        f"plpgsql_check.control?ref={new_commit}"
    )
    control_212 = (
        "# plpgsql_check extension\n"
        "comment = 'extended check for plpgsql functions'\n"
        "default_version = '2.12'\n"
        "module_pathname = '$libdir/plpgsql_check'\n"
        "relocatable = true\n"
    )
    stderr_buf = io.StringIO()
    with contextlib.redirect_stderr(stderr_buf):
        upgraded = c.apply(
            plpgsql_ext,
            rec,
            fetch=lambda u: (
                _control_contents_response("plpgsql_check.control", control_212)
                if u == expected_url
                else (_ for _ in ()).throw(WatchError("unexpected URL " + u))
            ),
        )
    assert upgraded["packaging"]["sqlVersion"] == "2.12"
    assert upgraded["packaging"]["files"][2]["path"] == "plpgsql_check--2.12.sql"
    assert upgraded["packaging"]["files"][2]["destination"] == "share/extension/plpgsql_check--2.12.sql"
    assert upgraded["packaging"]["files"][0] == plpgsql_ext["packaging"]["files"][0]
    assert upgraded["packaging"]["files"][1] == plpgsql_ext["packaging"]["files"][1]
    assert upgraded["packaging"]["files"][3] == plpgsql_ext["packaging"]["files"][3]
    assert upgraded["packaging"]["files"][4] == plpgsql_ext["packaging"]["files"][4]
    assert "SQL default_version: 2.12" in upgraded["packaging"]["packageInfo"]
    assert "SQL default_version: 2.11" not in upgraded["packaging"]["packageInfo"]
    assert "2.11 -> 2.12" in stderr_buf.getvalue()

    # 2. Matching control default_version leaves packaging completely unchanged
    control_211 = control_212.replace("'2.12'", "'2.11'")
    stderr_buf = io.StringIO()
    with contextlib.redirect_stderr(stderr_buf):
        unchanged = c.apply(
            plpgsql_ext,
            rec,
            fetch=lambda u: (
                _control_contents_response("plpgsql_check.control", control_211)
                if u == expected_url
                else (_ for _ in ()).throw(WatchError("unexpected URL " + u))
            ),
        )
    assert unchanged["packaging"] == plpgsql_ext["packaging"]
    assert stderr_buf.getvalue() == ""

    # 3. Verify all existing central manifests with sqlVersion remain unchanged when control matches
    for manifest_path in sorted((ROOT / "extensions").glob("*/extension.json")):
        ext_doc = json.loads(manifest_path.read_text(encoding="utf-8"))
        pkg = ext_doc.get("packaging") or {}
        per_pg_pkg = pkg.get("perPostgresql") or {}
        has_sv = isinstance(pkg.get("sqlVersion"), str) or any(
            isinstance(v, dict) and isinstance(v.get("sqlVersion"), str)
            for v in per_pg_pkg.values()
        )
        if not has_sv:
            continue
        modified_doc = copy.deepcopy(ext_doc)
        repo = ext_doc["upstream"]["repository"]
        if "perPostgresql" in ext_doc["upstream"]:
            updates = []
            expected_responses = {}
            for major, target in ext_doc["upstream"]["perPostgresql"].items():
                sub = per_pg_pkg.get(major) or {}
                sv = sub.get("sqlVersion")
                if not sv:
                    continue
                sql_ext = sub.get("sqlExtensionName") or pkg.get("sqlExtensionName") or ext_doc["name"]
                ctrl = f"{sql_ext}.control"
                commit = (target.get("commit") or "").lower()
                url = f"https://api.github.com/repos/{repo}/contents/{ctrl}?ref={commit}"
                expected_responses[url] = _control_contents_response(ctrl, f"default_version = '{sv}'\n")
                updates.append({
                    "major": int(major), "oldRef": target["ref"], "oldVersion": target["version"],
                    "ref": target["ref"], "version": target["version"], "commit": target["commit"],
                    "pinOnly": False, "initialOnly": False,
                })
            syn_rec = {"status": "candidate", "extension": ext_doc["name"], "repository": repo, "updates": updates}
            stderr_buf = io.StringIO()
            with contextlib.redirect_stderr(stderr_buf):
                c._sync_upstream_sql_version(
                    modified_doc, syn_rec,
                    lambda u, r=expected_responses: r[u] if u in r else (_ for _ in ()).throw(WatchError("unexpected " + u)),
                )
            assert modified_doc["packaging"] == ext_doc["packaging"], f"unexpected change for {ext_doc['name']}"
        else:
            sv = pkg["sqlVersion"]
            sql_ext = pkg.get("sqlExtensionName") or ext_doc["name"]
            ctrl = f"{sql_ext}.control"
            commit = (ext_doc["upstream"].get("commit") or "").lower()
            url = f"https://api.github.com/repos/{repo}/contents/{ctrl}?ref={commit}"
            syn_rec = {
                "status": "candidate", "extension": ext_doc["name"], "repository": repo,
                "updates": [{
                    "major": None, "oldRef": ext_doc["upstream"]["ref"], "oldVersion": ext_doc["upstream"]["version"],
                    "ref": ext_doc["upstream"]["ref"], "version": ext_doc["upstream"]["version"],
                    "commit": commit, "pinOnly": False, "initialOnly": False,
                }],
            }
            stderr_buf = io.StringIO()
            with contextlib.redirect_stderr(stderr_buf):
                c._sync_upstream_sql_version(
                    modified_doc, syn_rec,
                    lambda u, expected=url, cpath=ctrl, ver=sv: (
                        _control_contents_response(cpath, f"default_version = '{ver}'\n")
                        if u == expected
                        else (_ for _ in ()).throw(WatchError("unexpected " + u))
                    ),
                )
            assert modified_doc["packaging"] == ext_doc["packaging"], f"unexpected change for {ext_doc['name']}"

    # 4. Graceful skip (non-fatal) with stderr logging when control is unreadable or lacks valid default_version
    for label, fetch_fn in (
        ("unreadable-404", lambda u: (_ for _ in ()).throw(WatchError("HTTP 404"))),
        ("missing-default-version", lambda u: _control_contents_response("plpgsql_check.control", "comment = 'x'\n")),
        ("duplicate-default-version", lambda u: _control_contents_response(
            "plpgsql_check.control", "default_version = '2.12'\ndefault_version = '2.13'\n"
        )),
        ("template-default-version", lambda u: _control_contents_response(
            "plpgsql_check.control", "default_version = '@EXTVERSION@'\n"
        )),
    ):
        stderr_buf = io.StringIO()
        with contextlib.redirect_stderr(stderr_buf):
            skipped = c.apply(plpgsql_ext, rec, fetch=fetch_fn)
        assert skipped["packaging"] == plpgsql_ext["packaging"], label
        assert "sqlVersion sync skipped" in stderr_buf.getvalue(), label

    # 5. buildOutput control (pg_repack shape) is skipped without fetching upstream
    repack_ext = {
        "schemaVersion": 1,
        "name": "pg_repack",
        "upstream": {
            "repository": "reorg/pg_repack",
            "ref": "ver_1.5.3",
            "version": "1.5.3",
            "commit": "ceda969343edc6884cb7e12af157b1e72eace3d5",
        },
        "windows": {"architecture": "x64"},
        "packaging": {
            "files": [
                {"source": "buildOutput", "path": "pg_repack.dll",
                 "destination": "lib/pg_repack.dll", "targets": ["install", "zip"]},
                {"source": "buildOutput", "path": "pg_repack.control",
                 "destination": "share/extension/pg_repack.control", "targets": ["install", "zip"]},
                {"source": "buildOutput", "path": "pg_repack--*.sql",
                 "destination": "share/extension/{fileName}", "targets": ["install", "zip"],
                 "expectedCount": 1},
            ],
            "sqlVersion": "1.5.3",
        },
    }
    repack_rec = {
        "status": "candidate", "extension": "pg_repack",
        "repository": repack_ext["upstream"]["repository"],
        "updates": [{
            "major": None, "oldRef": repack_ext["upstream"]["ref"],
            "oldVersion": repack_ext["upstream"]["version"],
            "ref": "ver_1.5.4", "version": "1.5.4", "commit": "a" * 40,
            "pinOnly": False, "initialOnly": False,
        }],
    }
    stderr_buf = io.StringIO()
    with contextlib.redirect_stderr(stderr_buf):
        repack_out = c.apply(
            repack_ext, repack_rec,
            fetch=lambda u: (_ for _ in ()).throw(AssertionError("should not fetch buildOutput control: " + u)),
        )
    assert repack_out["packaging"] == repack_ext["packaging"]
    assert "sqlVersion sync skipped" in stderr_buf.getvalue()

    # 6. Upgrade scripts (--from--to.sql) are not corrupted when sqlVersion bumps (pldebugger shape)
    pldbg_ext = {
        "schemaVersion": 1,
        "name": "pldebugger",
        "upstream": {
            "repository": "EnterpriseDB/pldebugger",
            "ref": "v1.11",
            "version": "1.11",
            "commit": "03e01d79e2e96972f543a3209f75ee5aca66957e",
        },
        "windows": {"architecture": "x64"},
        "packaging": {
            "files": [
                {"source": "buildOutput", "path": "plugin_debugger.dll",
                 "destination": "lib/plugin_debugger.dll", "targets": ["install", "zip"]},
                {"source": "upstream", "path": "pldbgapi.control",
                 "destination": "share/extension/pldbgapi.control", "targets": ["install", "zip"]},
                {"source": "upstream", "path": "pldbgapi--1.1.sql",
                 "destination": "share/extension/pldbgapi--1.1.sql", "targets": ["install", "zip"]},
                {"source": "upstream", "path": "pldbgapi--1.0--1.1.sql",
                 "destination": "share/extension/pldbgapi--1.0--1.1.sql", "targets": ["install", "zip"]},
                {"source": "upstream", "path": "pldbgapi--1.1--1.2.sql",
                 "destination": "share/extension/pldbgapi--1.1--1.2.sql", "targets": ["install", "zip"]},
                {"source": "upstream", "path": "pldbgapi--unpackaged--1.1.sql",
                 "destination": "share/extension/pldbgapi--unpackaged--1.1.sql", "targets": ["install", "zip"]},
            ],
            "sqlExtensionName": "pldbgapi",
            "sqlVersion": "1.2",
            "sqlInstallPath": ["1.1", "1.2"],
            "packageInfo": [
                "pldebugger Windows package",
                "SQL default_version: 1.2",
            ],
        },
    }
    pldbg_commit = "b" * 40
    pldbg_rec = {
        "status": "candidate", "extension": "pldebugger",
        "repository": pldbg_ext["upstream"]["repository"],
        "updates": [{
            "major": None, "oldRef": pldbg_ext["upstream"]["ref"],
            "oldVersion": pldbg_ext["upstream"]["version"],
            "ref": "v1.12", "version": "1.12", "commit": pldbg_commit,
            "pinOnly": False, "initialOnly": False,
        }],
    }
    pldbg_url = f"https://api.github.com/repos/{pldbg_ext['upstream']['repository']}/contents/pldbgapi.control?ref={pldbg_commit}"
    stderr_buf = io.StringIO()
    with contextlib.redirect_stderr(stderr_buf):
        pldbg_out = c.apply(
            pldbg_ext, pldbg_rec,
            fetch=lambda u: _control_contents_response("pldbgapi.control", "default_version = '1.3'\n")
            if u == pldbg_url else (_ for _ in ()).throw(WatchError("unexpected " + u)),
        )
    assert pldbg_out["packaging"]["sqlVersion"] == "1.3"
    assert "SQL default_version: 1.3" in pldbg_out["packaging"]["packageInfo"]
    assert any(r["path"] == "pldbgapi--1.1--1.2.sql" for r in pldbg_out["packaging"]["files"])

    # 7. buildOutput install SQL filename syncs too (pg_variables shape)
    pgvar_ext = {
        "schemaVersion": 1,
        "name": "pg_variables",
        "upstream": {
            "repository": "postgrespro/pg_variables",
            "ref": "v1.2.1",
            "version": "1.2.1",
            "commit": "1d1bfe26a5e2eec6dda761565e1307d679b1072b",
        },
        "windows": {"architecture": "x64"},
        "packaging": {
            "files": [
                {"source": "buildOutput", "path": "pg_variables.dll",
                 "destination": "lib/pg_variables.dll", "targets": ["install", "zip"]},
                {"source": "upstream", "path": "pg_variables.control",
                 "destination": "share/extension/pg_variables.control", "targets": ["install", "zip"]},
                {"source": "buildOutput", "path": "pg_variables--1.2.sql",
                 "destination": "share/extension/pg_variables--1.2.sql", "targets": ["install", "zip"]},
            ],
            "sqlVersion": "1.2",
        },
    }
    pgvar_commit = "c" * 40
    pgvar_rec = {
        "status": "candidate", "extension": "pg_variables",
        "repository": pgvar_ext["upstream"]["repository"],
        "updates": [{
            "major": None, "oldRef": pgvar_ext["upstream"]["ref"],
            "oldVersion": pgvar_ext["upstream"]["version"],
            "ref": "v1.3.0", "version": "1.3.0", "commit": pgvar_commit,
            "pinOnly": False, "initialOnly": False,
        }],
    }
    pgvar_url = f"https://api.github.com/repos/{pgvar_ext['upstream']['repository']}/contents/pg_variables.control?ref={pgvar_commit}"
    stderr_buf = io.StringIO()
    with contextlib.redirect_stderr(stderr_buf):
        pgvar_out = c.apply(
            pgvar_ext, pgvar_rec,
            fetch=lambda u: _control_contents_response("pg_variables.control", "default_version = '1.3'\n")
            if u == pgvar_url else (_ for _ in ()).throw(WatchError("unexpected " + u)),
        )
    assert pgvar_out["packaging"]["sqlVersion"] == "1.3"
    assert pgvar_out["packaging"]["files"][2]["path"] == "pg_variables--1.3.sql"
    assert pgvar_out["packaging"]["files"][2]["destination"] == "share/extension/pg_variables--1.3.sql"

    # 8. perPostgresql sqlVersion sync updates only the updated major (pgaudit shape)
    pgaudit_ext = {
        "schemaVersion": 1,
        "name": "pgaudit",
        "upstream": {
            "repository": "pgaudit/pgaudit",
            "perPostgresql": {
                "16": {"ref": "16.2", "version": "16.2",
                       "commit": "25c56a8c778e63f320bb0ff813197dbb7a0eb8fa"},
                "17": {"ref": "17.2", "version": "17.2",
                       "commit": "0ba8e31123ee511850c78ab678de7f7706ba79dd"},
            },
        },
        "windows": {"architecture": "x64"},
        "packaging": {
            "files": [
                {"source": "buildOutput", "path": "pgaudit.dll",
                 "destination": "lib/pgaudit.dll", "targets": ["install", "zip"]},
                {"source": "upstream", "path": "pgaudit.control",
                 "destination": "share/extension/pgaudit.control", "targets": ["install", "zip"]},
            ],
            "perPostgresql": {
                "16": {
                    "sqlVersion": "16.2",
                    "files": [
                        {"source": "upstream", "path": "pgaudit--*.sql",
                         "destination": "share/extension/{fileName}",
                         "targets": ["install", "zip"], "expectedCount": 3},
                    ],
                },
                "17": {
                    "sqlVersion": "17.2",
                    "files": [
                        {"source": "upstream", "path": "pgaudit--*.sql",
                         "destination": "share/extension/{fileName}",
                         "targets": ["install", "zip"], "expectedCount": 3},
                    ],
                },
            },
        },
    }
    pg17_commit = "d" * 40
    pgaudit_rec = {
        "status": "candidate", "extension": "pgaudit",
        "repository": pgaudit_ext["upstream"]["repository"],
        "updates": [{
            "major": 17,
            "oldRef": pgaudit_ext["upstream"]["perPostgresql"]["17"]["ref"],
            "oldVersion": pgaudit_ext["upstream"]["perPostgresql"]["17"]["version"],
            "ref": "17.3", "version": "17.3", "commit": pg17_commit,
            "pinOnly": False, "initialOnly": False,
        }],
    }
    pgaudit_ctrl_url = f"https://api.github.com/repos/pgaudit/pgaudit/contents/pgaudit.control?ref={pg17_commit}"
    pgaudit_tree_url = f"https://api.github.com/repos/pgaudit/pgaudit/git/trees/{pg17_commit}"
    stderr_buf = io.StringIO()
    with contextlib.redirect_stderr(stderr_buf):
        pgaudit_out = c.apply(
            pgaudit_ext, pgaudit_rec,
            fetch=lambda u: (
                _control_contents_response("pgaudit.control", "default_version = '17.3'\n")
                if u == pgaudit_ctrl_url else
                {"sha": pg17_commit, "truncated": False, "tree": [
                    {"path": f"pgaudit--17.{i}.sql", "mode": "100644", "type": "blob", "sha": "e" * 40}
                    for i in range(4)
                ]} if u == pgaudit_tree_url else
                (_ for _ in ()).throw(WatchError("unexpected " + u))
            ),
        )
    assert pgaudit_out["packaging"]["perPostgresql"]["17"]["sqlVersion"] == "17.3"
    assert pgaudit_out["packaging"]["perPostgresql"]["17"]["files"][0]["expectedCount"] == 4
    assert pgaudit_out["packaging"]["perPostgresql"]["16"]["sqlVersion"] == pgaudit_ext["packaging"]["perPostgresql"]["16"]["sqlVersion"]

    # 9. pinOnly candidates do not fetch upstream control or alter sqlVersion
    unpinned = copy.deepcopy(plpgsql_ext)
    unpinned["upstream"].pop("commit")
    pin_rec = {
        "status": "candidate", "extension": "plpgsql_check",
        "repository": "okbob/plpgsql_check",
        "updates": [{
            "major": None, "oldRef": unpinned["upstream"]["ref"],
            "oldVersion": unpinned["upstream"]["version"],
            "ref": unpinned["upstream"]["ref"], "version": unpinned["upstream"]["version"],
            "commit": "f" * 40, "pinOnly": True, "initialOnly": False,
        }],
    }
    pinned = c.apply(
        unpinned, pin_rec,
        fetch=lambda u: (_ for _ in ()).throw(AssertionError("pinOnly must not fetch control: " + u)),
    )
    assert pinned["packaging"] == plpgsql_ext["packaging"]


def main():
    for mode in ("WATCH", "OFF"):
        record=c.suppressed(EXT,mode)
        assert record["status"]=="centrally-suppressed"
        assert record["mode"]==mode and record["updates"]==[]
        assert record["releasePolicy"]=="manual-only"
        assert record["repository"]=="test/ext"
    expect_fail(lambda:c.suppressed(EXT,"BUILD"))
    expect_fail(lambda:c.suppressed(EXT,"UNKNOWN"))
    p=c.plan(EXT,WATCH,POLICY,fixture)
    assert p["status"]=="candidate" and p["updates"][0]["commit"]==SHA and p["updates"][0]["version"]=="2.10.14"
    assert len(p["candidateId"])==20 and p["branch"].startswith("auto-candidate/")
    assert c.plan(EXT,WATCH,POLICY,fixture)["candidateId"]==p["candidateId"]
    central = c.plan(EXT, WATCH, POLICY, fixture, branch_style="central")
    assert central["candidateId"] == p["candidateId"]
    assert central["branch"] == f"auto-candidate/{EXT['name']}/{p['candidateId']}"
    upgraded=c.apply(EXT,p)
    assert upgraded["upstream"]["commit"]==SHA and upgraded["upstream"]["ref"]=="v2.10.14"
    expect_fail(lambda:c.apply(upgraded,p))
    assert c.plan(upgraded,WATCH,POLICY,fixture)["status"]=="no-op"
    expect_fail(lambda:c.plan(EXT,WATCH,POLICY,lambda u: (_ for _ in ()).throw(WatchError("API unavailable"))))
    expect_fail(lambda:c.plan(EXT,WATCH,POLICY,lambda u: {"object":{"type":"commit","sha":"BAD"}} if "/git/ref/" in u else fixture(u)))
    bogus=copy.deepcopy(POLICY);bogus["releasePolicy"]="automatic"
    expect_fail(lambda:c.plan(EXT,WATCH,bogus,fixture))
    disabled=copy.deepcopy(POLICY);disabled["enabled"]=False
    assert c.plan(EXT,WATCH,disabled,fixture)["status"]=="disabled"
    old=copy.deepcopy(EXT);old["upstream"]["version"]="2.10.15";old["upstream"]["ref"]="v2.10.15"
    expect_fail(lambda:c.plan(old,WATCH,POLICY,fixture))  # Unresolvable current ref cannot be trusted/pinned.
    series=copy.deepcopy(EXT);series["upstream"]={"repository":"test/ext","perPostgresql":{
        "15":{"ref":"REL15_1_0_0","version":"1.0.0"},"16":{"ref":"REL16_1_0_0","version":"1.0.0"}}}
    watch=copy.deepcopy(WATCH);watch.pop("stableTagPattern");watch["strategy"]="github-releases-per-postgresql"
    watch["perPostgresql"]={"15":{"tagPattern":r"^REL15_(?P<version>[0-9]+_[0-9]+_[0-9]+)$"},
                            "16":{"tagPattern":r"^REL16_(?P<version>[0-9]+_[0-9]+_[0-9]+)$"},
                            "19":{"tagPattern":r"^REL19_(?P<version>[0-9]+_[0-9]+_[0-9]+)$","informational":True}}
    def series_fixture(u):
        if "/releases?" in u:
            return [{"tag_name":"REL15_1_0_1","draft":False,"prerelease":False},
                    {"tag_name":"REL19_1_0_1","draft":False,"prerelease":False}]
        if "/git/ref/tags/REL15_1_0_1" in u: return {"object":{"type":"commit","sha":SHA}}
        raise WatchError("unexpected URL "+u)
    q=c.plan(series,watch,POLICY,series_fixture)
    assert len(q["updates"])==1 and q["updates"][0]["major"]==15
    assert c.apply(series,q)["upstream"]["perPostgresql"]["16"]["ref"]=="REL16_1_0_0"
    # Source-pinning a stable current release does not change its version.
    baseline=copy.deepcopy(EXT)
    baseline["upstream"]["ref"]="v2.10.14"
    baseline["upstream"]["version"]="2.10.14"
    baseline_plan=c.plan(baseline,WATCH,POLICY,fixture)
    assert baseline_plan["status"]=="candidate"
    assert baseline_plan["updates"][0]["pinOnly"] is True
    assert baseline_plan["updates"][0]["ref"]=="v2.10.14"
    assert baseline_plan["updates"][0]["oldRef"]=="v2.10.14"
    untrusted_ref=copy.deepcopy(baseline)
    untrusted_ref["upstream"]["ref"]="release/2.10.14"
    expect_fail(lambda:c.plan(untrusted_ref,WATCH,POLICY,fixture))
    verified=c.apply(baseline,baseline_plan)
    assert verified["upstream"]["commit"]==SHA and verified["upstream"]["version"]=="2.10.14"
    assert c.plan(verified,WATCH,POLICY,fixture)["status"]=="no-op"
    expect_fail(lambda:c.apply(verified,baseline_plan))
    tampered=copy.deepcopy(baseline_plan)
    tampered["updates"][0]["version"]="2.10.15"
    expect_fail(lambda:c.apply(baseline,tampered))
    tampered=copy.deepcopy(baseline_plan)
    tampered["updates"][0]["pinOnly"]=False
    expect_fail(lambda:c.apply(baseline,tampered))
    # Per-PG unchanged baseline pins all unpinned currently stable sources.
    per=copy.deepcopy(series)
    per["upstream"]["perPostgresql"]["15"]["ref"]="REL15_1_0_1"
    per["upstream"]["perPostgresql"]["15"]["version"]="1.0.1"
    per["upstream"]["perPostgresql"]["16"]["ref"]="REL16_1_0_1"
    per["upstream"]["perPostgresql"]["16"]["version"]="1.0.1"
    def stable_series_fetch(u):
        if "/releases?" in u:
            return [{"tag_name":"REL15_1_0_1","draft":False,"prerelease":False},
                    {"tag_name":"REL16_1_0_1","draft":False,"prerelease":False}]
        if "/git/ref/tags/REL15_1_0_1" in u or "/git/ref/tags/REL16_1_0_1" in u:
            return {"object":{"type":"commit","sha":SHA}}
        raise WatchError("unexpected baseline URL "+u)
    baseline_pg=c.plan(per,watch,POLICY,stable_series_fetch)
    assert baseline_pg["status"]=="candidate"
    assert len(baseline_pg["updates"])==2
    assert all(u["pinOnly"] is True for u in baseline_pg["updates"])
    pinned_pg=c.apply(per,baseline_pg)
    assert all(v["commit"]==SHA for v in pinned_pg["upstream"]["perPostgresql"].values())
    exercise_proposer_safety()
    exercise_common_candidate_resolver()
    exercise_upstream_and_pr_lookup_outages()
    exercise_writer_identity_normalization()
    exercise_new_candidate_positive()
    exercise_central_proposal_guards()
    exercise_candidate_regeneration()
    exercise_candidate_regeneration("central", "central")
    exercise_candidate_regeneration("central", "legacy")
    exercise_central_enforcement_before_write()
    exercise_central_enforcement_diff(reuse=True)
    exercise_central_enforcement_diff(reuse=False)
    exercise_central_open_pr_advanced_main()
    exercise_upstream_expected_count_sync()
    exercise_upstream_sql_version_sync()
    print("Step 19/20 candidate and proposer-safety fixture tests passed")

if __name__=="__main__":main()
