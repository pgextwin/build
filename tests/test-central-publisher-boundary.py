#!/usr/bin/env python3
"""F21-07 TC-01–24 and NP-01–32. All GitHub operations use local fixtures."""

from contextlib import contextmanager, redirect_stdout
from copy import deepcopy
from datetime import date
import hashlib
from importlib import import_module
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import parse_qs, unquote, urlsplit
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
c = import_module("central-publisher-contract")
intake = import_module("central-publisher-intake")
runner = import_module("central-publisher-run")
manifest = import_module("central-publisher-t0-t3-manifest")
previous = runpy.run_path(str(ROOT / "tests/test-central-k3-admission.py"))
K3Fixture = previous["Fixture"]
K3Fixture.__init__.__globals__["PIN"] = c.PIN
NOW, MAIN, SIGNING_RUN = (previous[key] for key in ("NOW", "MAIN", "RUN_ID"))
CATALOG_COMMIT = "c" * 40
RELEASE_ID = 112233
PUBLISHER_RUN = 7654321
SAMPLE_DIR = os.environ.get("CENTRAL_PUBLISHER_SAMPLE_DIR")


def read(path):
    return json.loads(path.read_bytes())


def write(path, data):
    path.write_bytes(c.json_bytes(data))
    return path


class Fixture:
    def __init__(self, directory):
        self.directory = directory
        self.k3 = K3Fixture(directory)
        ext = self.k3.extension
        self.request = {"ext": ext, "pg": 17, "sha": MAIN, "run": SIGNING_RUN, "attempt": 1,
                        "tag": c.release_tag(self.k3.declaration, 3)}
        self.tag = self.request["tag"]
        self.encoded = self.tag.replace("/", "%2F")
        self.signing_endpoint = f"{c.REPO}/actions/runs/{SIGNING_RUN}"
        self.ref_endpoint = f"git/ref/tags/{self.encoded}"
        self.release_endpoint = f"releases/tags/{self.encoded}"
        self.inventory = "releases?per_page=100&page=1"
        self.comment = "/pgextwin publish-central " + " ".join(
            f"{key}={value}" for key, value in self.request.items())
        commenter = {"login": c.trigger.OWNER, "id": c.trigger.OWNER_ID, "type": "User"}
        notice = {"id": 456, "user": commenter, "author_association": "MEMBER", "body": self.comment,
                  "issue_url": f"https://api.github.com/{c.REPO}/issues/311",
                  "created_at": previous["TIMESTAMP"], "updated_at": previous["TIMESTAMP"]}
        issue = {"number": 311, "state": "open"}
        repo = {"full_name": c.REPOSITORY}
        self.event = {"action": "created", "repository": repo, "sender": commenter,
                      "issue": issue, "comment": notice}
        event_file = write(directory / "event.json", self.event)
        self.env = {
            "GITHUB_EVENT_NAME": "issue_comment", "GITHUB_REPOSITORY": c.REPOSITORY,
            "GITHUB_EVENT_PATH": str(event_file), "GITHUB_REF": c.auth.REF,
            "GITHUB_ACTOR": c.trigger.OWNER, "GITHUB_ACTOR_ID": str(c.trigger.OWNER_ID),
            "GITHUB_TRIGGERING_ACTOR": c.trigger.OWNER, "GITHUB_SHA": MAIN,
            "GITHUB_WORKFLOW_SHA": MAIN, "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_WORKFLOW_REF": f"{c.REPOSITORY}/{c.trigger.WORKFLOW}@{c.auth.REF}",
            "GITHUB_RUN_ID": str(PUBLISHER_RUN), "GITHUB_OUTPUT": str(directory / "outputs"),
        }
        k3_fleet = self.k3.fleet
        for row in k3_fleet["entries"]:
            if row["repository"] == c.REPOSITORY:
                row["reason"] = "Central Publisher enabled"
            if row["repository"] == f"pgextwin/{ext}":
                row["reason"] = "Central publication enabled"
        self.k3.set_central(c.k3.FLEET_PATH, k3_fleet)
        self.args = SimpleNamespace(
            trigger_comment=self.comment, expected_protected_sha=MAIN,
            fleet_config=write(directory / "fixture-fleet.json", k3_fleet),
            intent_dir=self.k3.intent_dir, unsigned_dir=self.k3.artifacts,
            signed_dir=self.k3.artifacts, claims_dir=self.k3.artifacts,
            ticket=directory / "ticket.json", inputs=directory / "inputs.json",
            issuance_policy=write(directory / "issuer-policy.json", self.k3.issuance),
            out_duplicate_observation=directory / "central-duplicate-observation.json",
            out_plan=directory / "plan.json", plan=directory / "plan.json",
            recovery_file=directory / "central-publisher-recovery.json",
            out_manifest=directory / "central-zip-t0-t3-manifest.json",
            phase="prepare", cli_receipt=None, catalog_commit=None, skip_release_publish=False)
        self.args.ticket.write_bytes(self.k3.raw_ticket)
        self.args.inputs.write_bytes(self.k3.raw_inputs)
        self.release = None
        self.other_release = None
        self.ref = None
        self.calls = []
        self.token_log = []
        self.writes = []
        self.files = {}
        self.failure = None
        self.race = False
        self.attestations = []
        self.downloads = []
        self.archives = {}
        for pg in self.k3.sources:
            self.add_attestation_fixture(pg)
        sample_run = read(self.claim_dir(17) / "run.json") | {"status": "completed", "conclusion": "success"}
        live_notice = deepcopy(notice) | {"author_association": "CONTRIBUTOR"}
        self.k3.central.update({f"{c.REPO}/issues/comments/456": live_notice,
                                f"{c.REPO}/issues/311": deepcopy(issue),
                                self.signing_endpoint: deepcopy(sample_run),
                                self.signing_endpoint + "/attempts/1": deepcopy(sample_run)})

    def claim_dir(self, pg):
        return self.k3.artifacts / c.artifact_names(self.request["ext"], pg)[2]

    def add_attestation_fixture(self, pg):
        unsigned, signed, claims = (self.k3.artifacts / name for name in
                                    c.artifact_names(self.request["ext"], pg))
        path = self.k3.zip_paths[pg]
        digest = c.package.sha256_file(path)
        sbom = {"spdxVersion": "SPDX-2.3", "name": path.stem,
                "creationInfo": {"creators": ["Tool: syft-1.54.1"]},
                "documentDescribes": ["SPDXRef-Archive"],
                "packages": [{"SPDXID": "SPDXRef-Archive", "name": path.stem,
                              "supplier": "Organization: pgextwin",
                              "versionInfo": self.k3.sources[pg]["version"],
                              "checksums": [{"algorithm": "SHA256", "checksumValue": digest}]}]}
        for folder in (unsigned, signed):
            folder.mkdir()
            shutil.copyfile(path, folder / path.name)
            write(folder / (path.stem + ".spdx.json"), sbom)
        slsa, spdx = read(claims / "slsa.json"), read(claims / "spdx.json")
        spdx[0]["verificationResult"]["statement"]["predicate"] = sbom
        write(claims / "spdx.json", spdx)
        for kind in ("slsa", "spdx"):
            write(signed / f"{kind}.sigstore.json", {"fixture": kind})
        report = c.audit.verify.verify_claims(path, signed / (path.stem + ".spdx.json"), slsa, spdx,
                                                self.k3.intents[pg], "schedule", major=pg)
        write(claims / "claims.json", report)
        write(claims / "audit.json", c.audit.audit(read(claims / "run.json"), self.k3.intents[pg], report))

    def use_artifact_downloads(self):
        for number, path in enumerate(sorted(self.k3.artifacts.iterdir()), 100):
            output = io.BytesIO()
            with zipfile.ZipFile(output, "w") as archive:
                for child in sorted(path.rglob("*")):
                    if child.is_file():
                        archive.write(child, child.relative_to(path).as_posix())
            data = output.getvalue()
            self.archives[path.name] = (
                {"name": path.name, "id": number, "expired": False, "size_in_bytes": len(data),
                 "digest": "sha256:" + hashlib.sha256(data).hexdigest(),
                 "workflow_run": {"id": SIGNING_RUN, "head_branch": "main", "head_sha": MAIN}}, data)
        self.args.intent_dir = self.args.unsigned_dir = self.args.signed_dir = self.args.claims_dir = None

    def archive(self, endpoint, destination):
        number = int(endpoint.split("/")[-2])
        self.downloads.append(number)
        destination.write_bytes(next(data for row, data in self.archives.values() if row["id"] == number))

    def get(self, endpoint, *, missing=False):
        self.calls.append(endpoint)
        if endpoint.startswith(self.signing_endpoint + "/artifacts?"):
            name = parse_qs(urlsplit(endpoint).query)["name"][0]
            row, _ = self.archives[name]
            return {"total_count": 1, "artifacts": [deepcopy(row)]}
        if endpoint.startswith(f"{c.REPO}/") and endpoint not in self.k3.central:
            path = endpoint.removeprefix(f"{c.REPO}/")
            if path == self.ref_endpoint:
                result = self.ref
            elif path == self.release_endpoint:
                result = self.release if self.release and not self.release["draft"] else None
            elif path == f"releases/{RELEASE_ID}":
                result = self.release
            elif path == self.inventory:
                result = [row for row in (self.release, self.other_release) if row is not None]
            else:
                raise AssertionError(endpoint)
            if result is None and not missing:
                raise AssertionError(endpoint)
            return deepcopy(result)
        return self.k3.central_api(endpoint)

    def attest(self, zip_path, sbom, signed, intent, major):
        self.attestations.append(major)
        with patch.object(c.subprocess, "run") as gh:
            gh.side_effect = lambda command, **_: SimpleNamespace(
                stdout=(self.claim_dir(major) / f"{Path(command[command.index('--bundle') + 1]).name.split('.')[0]}.json").read_bytes())
            result = c.verify_attestations(zip_path, sbom, signed, intent, major)
        if gh.call_count != 2:
            raise AssertionError("SLSA and SPDX must both be checked")
        return result

    def issue(self, action=intake.intake):
        issuer_api = SimpleNamespace(get=self.k3.issuer_api)
        return action(self.args, self, issuer_api, self.env, now=NOW, attestation_check=self.attest)

    def prepare(self):
        self.issue()
        result = self.issue(runner.run_phase)
        self.env["CENTRAL_PUBLISHER_PREPARED_SHA256"] = c.digest(result)
        self.args.phase = "publish"
        return result

    def existing_ref(self):
        return {"ref": "refs/tags/" + self.tag, "object": {"type": "commit", "sha": MAIN}}

    @contextmanager
    def mint(self, fleet, key, env):
        self.token_log.append("mint")
        if self.race:
            self.ref = self.existing_ref()
        try:
            yield "fixture-token"
        finally:
            self.token_log.append("revoke")

    def writer_get(self, path, *, release_page=False):
        result = self.get(f"{c.REPO}/{path}", missing=not release_page)
        return (result, False) if release_page else result

    def writer_command(self, *command):
        if command[:3] == ("gh", "release", "download"):
            path = Path(command[command.index("--dir") + 1])
            name = command[command.index("--pattern") + 1]
            (path / name).write_bytes(self.files[name])
            return
        self.writes.append(command[:4])
        if self.failure:
            raise self.failure
        if command[:4] == ("gh", "api", "-X", "POST"):
            self.ref = self.existing_ref()
        elif command[:3] == ("gh", "release", "create"):
            folder = Path(command[4]).parent
            self.files = {path.name: path.read_bytes() for path in folder.iterdir()}
            self.release = self.make_release(self.files, draft=True)
            self.release["body"] = Path(command[command.index("--notes-file") + 1]).read_text()
        elif command[:4] == ("gh", "api", "-X", "PATCH"):
            self.release["draft"] = False
        else:
            raise AssertionError(command)

    def make_release(self, files, *, draft=False):
        return {"tag_name": self.tag, "id": RELEASE_ID, "draft": draft, "target_commitish": MAIN,
                "html_url": f"https://github.com/{c.REPOSITORY}/releases/tag/{self.encoded}",
                "published_at": previous["TIMESTAMP"],
                "assets": [{"id": i, "name": name, "size": len(data), "state": "uploaded",
                            "digest": "sha256:" + hashlib.sha256(data).hexdigest()}
                           for i, (name, data) in enumerate(sorted(files.items()), 20)]}

    def publish(self):
        self.env["PUBLISHER_PRIVATE_KEY"] = "fixture-only"
        with patch.object(runner.writer, "get", side_effect=self.writer_get), \
             patch.object(runner.writer, "run", side_effect=self.writer_command), redirect_stdout(io.StringIO()):
            return runner.run_phase(self.args, self, SimpleNamespace(get=self.k3.issuer_api), self.env,
                                    now=NOW, attestation_check=self.attest, mint=self.mint)

    def receipt(self, document):
        return {"schemaVersion": "pgextwin-cli-batch-download/v1", "releaseMetadataVerified": False,
                **manifest.RECEIPT_CONSTANTS, "zipCount": len(document["entries"]),
                "packages": [{"extension": row["extension"], "pgMajor": str(row["pgMajor"]),
                              "relativePath": f"pg{row['pgMajor']}/{row['fileName']}", "bytes": row["size"],
                              "sha256": row["sha256"], "releaseTag": document["od01Tag"],
                              "catalogCommit": CATALOG_COMMIT, "repositoryId": 43,
                              "releaseId": row["release"]["releaseId"], "assetId": row["release"]["assetId"]}
                             for row in reversed(document["entries"])]}


class Boundary(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)

    def fixture(self, name="fixture"):
        directory = self.directory / name
        directory.mkdir()
        return Fixture(directory)

    def denied(self, code, action, *args):
        with self.assertRaises(c.Denied) as error:
            action(*args)
        self.assertEqual(error.exception.code, code)

    def sample(self, source, name):
        if SAMPLE_DIR:
            shutil.copyfile(source, Path(SAMPLE_DIR) / name)

    def assert_observation(self, f, kind):
        value = read(f.args.out_duplicate_observation)
        self.assertEqual(value["observationKind"], kind)
        self.assertEqual(value["tokenMinted"], kind != c.PREWRITE)
        self.assertEqual(value["writerAbsentDenied"], kind == c.WRITER)
        unknown = kind == c.UNKNOWN
        self.assertEqual(value["writeAttempted"], unknown)
        self.assertEqual(value["recoveryJsonGenerated"], unknown)
        self.assertEqual(f.args.recovery_file.exists(), unknown)
        self.assertEqual(value["unchangedAfterDenial"], not unknown)
        self.assertEqual(c.digest(value["beforeGet"]), value["beforeGetSha256"])
        self.assertEqual(c.digest(value["afterGet"]), value["afterGetSha256"])
        if not unknown:
            self.assertEqual(value["beforeGetSha256"], value["afterGetSha256"])
            self.assertIsNone(value["recoveryJsonPath"])
            self.assertEqual(f.writes, [])
        self.assertFalse(f.args.out_manifest.exists())
        return value

    def test_TC_01_intake_admits_protected_run_and_downloads_every_target(self):
        f = self.fixture()
        f.use_artifact_downloads()
        document = f.issue()
        self.assertEqual(document["request"], f.request)
        self.assertEqual(read(f.args.plan), document)
        self.assertEqual(set(f.attestations), set(f.k3.sources))
        self.assertEqual(len(f.downloads), 1 + 3 * len(f.k3.sources))
        self.assertGreater(len(f.k3.issuer_calls), 0)
        self.assertEqual(f.writes, [])

    def test_TC_02_rejects_legacy_and_malformed_commands(self):
        f = self.fixture()
        for case, text, expected in (
            ("NP-01", "/pgextwin publish pgvector", "CPUB_LEGACY_CONTRACT_REJECTED"),
            ("NP-02", '{"source":"external-direct"}', "CPUB_LEGACY_CONTRACT_REJECTED"),
            ("NP-02", "/pgextwin owner-source pg_bigm", "CPUB_LEGACY_CONTRACT_REJECTED"),
            ("NP-03", f.comment + " unknown=x", c.MALFORMED),
            ("NP-03", f.comment + " ext=pg_bigm", c.MALFORMED),
            ("NP-03", f.comment + "\n/pgextwin publish", c.MALFORMED),
            ("NP-03", f.comment + " && id", c.MALFORMED),
            ("NP-03", f.comment.rsplit(" ", 1)[0], c.MALFORMED),
            ("NP-03", c.PREFIX.rstrip(), c.MALFORMED),
        ):
            with self.subTest(case=case, text=text):
                self.denied(expected, c.parse_trigger, text)

    def test_TC_03_rejects_unauthorized_actor_pr_and_fork(self):
        f = self.fixture()
        # Webhook MEMBER + repo-scoped GITHUB_TOKEN REST CONTRIBUTOR is accepted for the exact owner.
        self.assertEqual(c.authorized_request(f.env, f, f.comment), f.request)
        write(Path(f.env["GITHUB_EVENT_PATH"]),
              f.event | {"comment": f.event["comment"] | {"author_association": "OWNER"}})
        self.assertEqual(c.authorized_request(f.env, f, f.comment), f.request)
        write(Path(f.env["GITHUB_EVENT_PATH"]), f.event)
        for label, change in (
            ("actor", {"sender": {"login": "someone"}}),
            ("pr", {"issue": f.event["issue"] | {"pull_request": {}}}),
            ("fork", {"repository": {"full_name": "some-user/build"}}),
            ("closed", {"issue": f.event["issue"] | {"state": "closed"}}),
            ("webhook_contributor", {"comment": f.event["comment"] | {"author_association": "CONTRIBUTOR"}}),
            ("webhook_none", {"comment": f.event["comment"] | {"author_association": "NONE"}}),
            ("edited", {"comment": f.event["comment"] | {"updated_at": "2026-12-06T15:40:01Z"}}),
        ):
            with self.subTest(case="NP-04", label=label):
                write(Path(f.env["GITHUB_EVENT_PATH"]), f.event | change)
                self.denied(c.UNAUTHORIZED, f.issue)
        write(Path(f.env["GITHUB_EVENT_PATH"]), f.event)
        live_key = f"{c.REPO}/issues/comments/456"
        original_live = deepcopy(f.k3.central[live_key])
        for label, change in (
            ("live_body", {"body": f.comment + " "}),
            ("live_edited", {"updated_at": "2026-12-06T15:40:01Z"}),
            ("live_user", {"user": {"login": "someone", "id": 1, "type": "User"}}),
        ):
            with self.subTest(case="NP-04", label=label):
                f.k3.central[live_key] = original_live | change
                self.denied(c.UNAUTHORIZED, f.issue)
        f.k3.central[live_key] = original_live
        for key, bad_value in (
            ("GITHUB_WORKFLOW_REF", f"{c.REPOSITORY}/.github/workflows/other.yml@{c.auth.REF}"),
            ("GITHUB_WORKFLOW_SHA", "0" * 40),
        ):
            with self.subTest(case="NP-04", label=key):
                bad_env = f.env | {key: bad_value}
                self.denied(c.UNAUTHORIZED, c.authorized_request, bad_env, f, f.comment)
        self.assertEqual(f.writes, [])

    def test_TC_04_rejects_extension_and_prefix_collisions(self):
        f = self.fixture()
        original_path = f.k3.intent_path(17)
        changed = read(original_path)
        write(original_path, changed | {"extension_name": "postgis"})
        self.denied(c.EXT, f.issue)  # NP-05
        write(original_path, changed)
        with TemporaryDirectory() as tmp:
            wrong = Path(tmp) / "central-signed-pg_bigmscale-pg17"
            wrong.mkdir()
            self.denied(c.EXT, c.check_artifact_roster, Path(tmp), "signed", "pg_bigm", [17])  # NP-06
        path = f.claim_dir(17) / "claims.json"
        claims = read(path)
        claims["subject"]["name"] = "postgis-1.2-pg17-windows-x64.zip"
        write(path, claims)
        self.denied(c.EXT, f.issue)  # NP-07
        pending = self.pending(f, reuse=False)
        receipt = f.receipt(pending)
        receipt["packages"][0]["extension"] = "postgis"
        self.denied(c.EXT, manifest.attach, pending, receipt, CATALOG_COMMIT, pending["entries"])

    def test_TC_05_rejects_wrong_postgresql_major(self):
        f = self.fixture()
        self.denied(c.PG, c.intent_series, f.k3.intent_dir, f.request | {"pg": 14})  # NP-08

    def test_TC_06_rejects_live_and_artifact_attempt_substitution(self):
        f = self.fixture()
        latest = f.k3.central[f.signing_endpoint]
        latest["run_attempt"] = 2
        self.denied(c.ATTEMPT, f.issue)  # NP-09
        latest["run_attempt"] = 1
        path = f.claim_dir(17) / "run.json"
        write(path, read(path) | {"run_attempt": 2})
        self.denied(c.ATTEMPT, f.issue)  # NP-10

    def test_TC_07_rejects_wrong_run_and_unfinished_or_failed_run(self):
        f = self.fixture()
        latest = f.k3.central[f.signing_endpoint]
        for case, change in (("NP-11", {"id": 19}), ("NP-12", {"conclusion": "failure"}),
                             ("NP-12", {"status": "in_progress", "conclusion": None}),
                             ("NP-12", {"conclusion": "cancelled"})):
            with self.subTest(case=case, change=change):
                f.k3.central[f.signing_endpoint] = latest | change
                self.denied(c.RUN, f.issue)

    def test_TC_08_rejects_wrong_or_abbreviated_protected_sha(self):
        f = self.fixture()
        f.args.expected_protected_sha = "f" + MAIN[1:]
        self.denied(c.SHA, f.issue)  # NP-13
        for value in ("aabbccdd", "main", "A" * 40):
            self.denied(c.SHA, c.parse_trigger, f.comment.replace(MAIN, value))  # NP-14

    def test_TC_09_rejects_workflow_or_pin_swap_and_reexecutes_k3(self):
        f = self.fixture()
        latest = f.k3.central[f.signing_endpoint]
        for change in ({"path": ".github/workflows/other.yml"}, {"referenced_workflows": []}):
            with self.subTest(case="NP-15", change=change):
                f.k3.central[f.signing_endpoint] = latest | change
                self.denied(c.K3, f.issue)
        f.k3.central[f.signing_endpoint] = latest
        write(f.k3.artifacts / "admitted.json", {"admitted": True, "verified": True})
        f.k3.authority["policyEpoch"] += 1
        f.k3.set_central(c.k3.AUTHORITY_PATH, f.k3.authority)
        self.denied(c.K3, f.issue)  # NP-16; genuine verifier rejects the revoked epoch
        self.assertGreater(len(f.attestations), 0)

    def test_TC_10_OD01_uses_exact_legacy_suffix_and_single_url_encoding(self):
        f = self.fixture()
        c.identity.validate_release_tag(f.k3.declaration, f.tag.split("/")[1])
        self.assertEqual(f.tag, "pg_bigm/v1.2-20261118-windows.3")
        for value in ("pg_bigm_1.2_pg17", "postgis/v1.2-windows.3", "pg_bigm%2Fv1.2-windows.3",
                      "pg_bigm//v1.2-windows.3", "pg_bigm/../v1.2-windows.3"):
            with self.subTest(case="NP-17", value=value):
                self.denied(c.TAG, c.parse_trigger, f.comment.replace(f.tag, value))
        self.denied(c.TAG, c.verify_tag, f.request | {"tag": "pg_bigm/v99.2-windows.3"}, f.k3.declaration)
        c.snapshot(f, f.request, [{"pgMajor": 17}])
        self.assertIn(f"{c.REPO}/releases/tags/pg_bigm%2Fv1.2-20261118-windows.3", f.calls)
        self.assertIn(f"{c.REPO}/git/ref/tags/pg_bigm%2Fv1.2-20261118-windows.3", f.calls)
        self.assertEqual(unquote(f.encoded), f.tag)

    def test_TC_11_prepare_then_publishes_once_with_provenance_and_manifest(self):
        f = self.fixture()
        plan = f.prepare()
        self.assertEqual(f.token_log, [])
        self.assertEqual(f.writes, [])
        prepared = f.env["CENTRAL_PUBLISHER_PREPARED_SHA256"]
        f.env["CENTRAL_PUBLISHER_PREPARED_SHA256"] = "0" * 64
        self.denied(runner.PLAN, f.publish)
        self.assertEqual(f.token_log, [])
        f.env["CENTRAL_PUBLISHER_PREPARED_SHA256"] = prepared
        document = f.publish()
        self.assertEqual(f.token_log, ["mint", "revoke"])
        self.assertEqual(len(f.writes), 3)
        self.assertEqual(document["stageStatus"], manifest.PENDING)
        self.assertEqual(read(f.args.out_manifest), document)
        marker = next(line for line in f.release["body"].splitlines() if line.startswith(c.MARKER))
        self.assertEqual(json.loads(marker.removeprefix(c.MARKER)), c.provenance(f.request, plan["entries"]))
        self.assertEqual(read(f.args.recovery_file)["state"], "PUBLISHED_VERIFIED")

    def test_TC_12_route_1_duplicate_release_ref_and_distinct_tag_same_run(self):
        for label, case in (("release", "NP-18"), ("ref", "NP-19"), ("run", "NP-20")):
            with self.subTest(case=case):
                f = self.fixture(label)
                if label == "release":
                    f.release = f.make_release({})
                elif label == "ref":
                    f.ref = f.existing_ref()
                else:
                    marker = c.provenance(f.request | {"pg": 16, "tag": c.release_tag(f.k3.declaration, 1)}, [])
                    f.other_release = {"id": 3434, "tag_name": marker["od01Tag"], "draft": False,
                                       "body": c.MARKER + json.dumps(marker)}
                self.denied(f"CPUB_{c.PREWRITE}", f.issue)
                self.assert_observation(f, c.PREWRITE)
                self.assertEqual(f.token_log, [])
                self.assertFalse(f.args.plan.exists())
                if label == "release":
                    self.sample(f.args.out_duplicate_observation, "central-duplicate-observation-sample.json")
        for phase in ("prepare", "publish"):
            with self.subTest(phase=phase):
                f = self.fixture(phase)
                f.prepare()
                f.args.phase = phase
                f.ref = f.existing_ref()
                self.denied(f"CPUB_{c.PREWRITE}", f.publish)
                self.assert_observation(f, c.PREWRITE)
                self.assertEqual(f.token_log, [])

    def test_TC_13_route_2_writer_absent_denial_has_no_recovery(self):
        f = self.fixture()
        f.prepare()
        f.race = True
        with patch.object(runner.writer, "absent", wraps=runner.writer.absent) as absent:
            self.denied(f"CPUB_{c.WRITER}", f.publish)  # NP-21, NP-22
        absent.assert_called_once_with(f.tag)
        self.assert_observation(f, c.WRITER)
        self.assertEqual(f.token_log, ["mint", "revoke"])
        self.sample(f.args.out_duplicate_observation, "central-duplicate-observation-route2-sample.json")

    def test_TC_14_route_3_502_and_timeout_quarantine_without_retry(self):
        for label, error in (("http", HTTPError("https://mock.invalid", 502, "fixture", {}, None)),
                             ("timeout", subprocess.TimeoutExpired("fixture", 1))):
            with self.subTest(case="NP-23", label=label):
                f = self.fixture(label)
                f.prepare()
                f.failure = error
                self.denied(f"CPUB_{c.UNKNOWN}", f.publish)
                self.assert_observation(f, c.UNKNOWN)
                self.assertEqual(read(f.args.recovery_file)["state"], "WRITE_OUTCOME_UNKNOWN_TAG_RESERVATION")
                self.assertEqual(f.writes, [("gh", "api", "-X", "POST")])
                self.assertEqual(f.token_log, ["mint", "revoke"])
                if label == "http":
                    self.sample(f.args.out_duplicate_observation, "central-duplicate-observation-route3-sample.json")
                    self.sample(f.args.recovery_file, "central-publisher-recovery-route3-sample.json")

    def test_TC_15_writer_optional_notes_are_backward_compatible(self):
        f = self.fixture()
        args = f.directory, {"name": f.request["ext"]}, {"releaseTag": f.tag, "majors": [17]}, MAIN, {}
        results = []
        for index, options in enumerate(({}, {"extra_notes": None}, {"extra_notes": ""},
                                         {"extra_notes": "CENTRAL_MARKER fixture"})):
            recovery = f.directory / f"notes-{index}.json"
            with patch.object(runner.writer, "absent"), \
                 patch.object(runner.writer, "run", side_effect=runner.writer.Denied("fixture stop after notes")):
                with self.assertRaises(runner.writer.Denied):
                    runner.writer.publish_preverified(*args, recovery, publish_run_id=1, **options)
            results.append(recovery.with_suffix(".md").read_bytes())
        self.assertEqual(results[0], results[1])
        self.assertEqual(results[0], results[2])
        self.assertEqual(results[3], results[0] + b"\nCENTRAL_MARKER fixture\n")

    def pending(self, f, majors=(16, 17), *, reuse=True):
        if reuse:
            all_rows = f.issue()["entries"]
        else:
            all_rows = []
            for major in majors:
                chain = {}
                for stage in ("T0", "T1", "T2"):
                    chain[stage] = c.package.handoff_record(stage, f.request["ext"], major,
                                                            f.k3.zip_paths[major], list(chain.values())[-1]
                                                            if chain else None)
                row = {key: chain["T2"][key] for key in ("extension", "pgMajor", "fileName", "sha256", "size")}
                all_rows.append(row | {"handoffs": chain})
        rows = [row for row in reversed(all_rows) if row["pgMajor"] in majors]
        files = {row["fileName"]: f.k3.zip_paths[row["pgMajor"]].read_bytes() for row in rows}
        return manifest.build(f.request, rows, f.make_release(files), rows)

    def test_TC_16_complete_single_and_multi_target_manifests_match_schema(self):
        f = self.fixture()
        schema = read(manifest.SCHEMA)
        manifest.Draft202012Validator.check_schema(schema)
        for majors in ((17,), (16, 17)):
            with self.subTest(majors=majors):
                pending = self.pending(f, majors)
                complete = manifest.attach(pending, f.receipt(pending), CATALOG_COMMIT, pending["entries"])
                manifest.Draft202012Validator(schema).validate(complete)
                for row in complete["entries"]:
                    actual = c.k3.zip_identity(f.k3.zip_paths[row["pgMajor"]])
                    for stage in row["handoffs"].values():
                        self.assertEqual((stage["sha256"], stage["size"]), actual)
                    self.assertEqual((row["release"]["assetSha256"], row["release"]["assetSize"]), actual)
                    self.assertEqual((row["cliReceipt"]["sha256"], row["cliReceipt"]["bytes"]), actual)

    def test_TC_17_cli_attaches_receipt_and_verifies_deterministic_output(self):
        f = self.fixture()
        rows = [row for row in f.issue()["entries"] if row["pgMajor"] in (16, 17)]
        expected = write(f.directory / "expected.json", rows)
        handoffs = write(f.directory / "handoff.json", list(reversed(rows)))
        release = write(f.directory / "release.json", f.make_release({
            row["fileName"]: f.k3.zip_paths[row["pgMajor"]].read_bytes() for row in rows}))
        path = f.args.out_manifest
        common = ["--manifest", str(path), "--expected-targets-json", str(expected)]
        self.assertEqual(manifest.main(["--mode", "build", *common, "--trigger-comment", f.comment,
                                        "--handoff-metadata", str(handoffs), "--release-metadata", str(release)]), 0)
        first_bytes = path.read_bytes()
        pending = read(path)
        self.assertEqual(pending["stageStatus"], manifest.PENDING)
        self.assertEqual([row["pgMajor"] for row in pending["entries"]], [16, 17])
        receipt = write(f.directory / "DOWNLOAD-INFO.json", f.receipt(pending))
        attach = ["--mode", "attach-cli-receipt", *common, "--cli-receipt", str(receipt),
                  "--catalog-commit", CATALOG_COMMIT, "--require-complete"]
        self.assertEqual(manifest.main(attach), 0)
        complete_bytes = path.read_bytes()
        path.write_bytes(first_bytes)
        self.assertEqual(manifest.main(attach), 0)
        self.assertEqual(path.read_bytes(), complete_bytes)
        self.assertEqual(manifest.main(["--mode", "verify", *common, "--require-complete"]), 0)
        self.sample(path, "central-zip-t0-t3-manifest-sample.json")

    def test_TC_18_missing_surplus_or_duplicate_target_rejected(self):
        f = self.fixture()
        pending = self.pending(f)
        expected = pending["entries"]
        self.denied(manifest.INCOMPLETE, manifest.validate, pending, expected + [["pg_bigm", 18, "other.zip"]])  # NP-24
        self.denied(manifest.INCOMPLETE, manifest.validate, pending, expected[:1])  # NP-25
        for packages in ([], f.receipt(pending)["packages"][:1],
                         [f.receipt(pending)["packages"][0]] * 2):
            receipt = f.receipt(pending) | {"packages": packages}
            self.denied(manifest.INCOMPLETE, manifest.attach, pending, receipt, CATALOG_COMMIT, expected)

    def test_TC_19_handoff_release_and_cli_must_match_same_bytes(self):
        f = self.fixture()
        pending = self.pending(f)
        for container, key, value in (("T0", "size", 1), ("T1", "previousSha256", "0" * 64),
                                      ("T2", "sha256", "0" * 64), ("release", "assetSha256", "0" * 64),
                                      ("release", "assetSize", 1)):
            with self.subTest(case="NP-26", stage=container, key=key):
                changed = deepcopy(pending)
                row = changed["entries"][0]
                target = row["release"] if container == "release" else row["handoffs"][container]
                target[key] = value
                self.denied(manifest.MISMATCH, manifest.validate, changed, pending["entries"])
        for key, value in (("sha256", "0" * 64), ("bytes", 1)):
            receipt = f.receipt(pending)
            receipt["packages"][0][key] = value
            self.denied(manifest.MISMATCH, manifest.attach, pending, receipt, CATALOG_COMMIT, pending["entries"])  # NP-27

    def test_TC_20_rejects_missing_ids_and_invalid_catalog_receipt(self):
        f = self.fixture()
        pending = self.pending(f)
        for key, value in (("releaseId", None), ("assetId", 0), ("assetId", True)):
            changed = deepcopy(pending)
            changed["entries"][0]["release"][key] = value
            self.denied(manifest.INCOMPLETE, manifest.validate, changed, pending["entries"])  # NP-28
        for key, value in [("source", "unknown"), ("verificationLevel", "AUTHORIZED"),
                           *[(flag, True) for flag in manifest.RECEIPT_FLAGS], ("signatureVerified", 0)]:
            receipt = f.receipt(pending) | {key: value}
            self.denied(manifest.INCOMPLETE, manifest.attach, pending, receipt, CATALOG_COMMIT, pending["entries"])  # NP-29
        for key, value in (("relativePath", "../other.zip"), ("releaseId", 1), ("assetId", 1),
                           ("releaseTag", "wrong"), ("catalogCommit", "d" * 40)):
            receipt = f.receipt(pending)
            receipt["packages"][0][key] = value
            self.denied(manifest.INCOMPLETE, manifest.attach, pending, receipt, CATALOG_COMMIT, pending["entries"])

    def test_TC_20b_full_cohort_receipt_attaches_target_extension_and_rejects_defects(self):
        f = self.fixture()
        pending = self.pending(f, (16, 17))
        base = f.receipt(pending)
        unrelated = [
            {
                "extension": "hypopg",
                "pgMajor": "16",
                "releaseTag": "v1.4.5-windows.2",
                "catalogCommit": CATALOG_COMMIT,
                "relativePath": "pg16/hypopg-1.4.5-pg16-windows-x64.zip",
                "sha256": "1" * 64,
                "bytes": 12345,
                "repositoryId": 111111,
                "releaseId": 222222,
                "assetId": 333333,
            },
            {
                "extension": "orafce",
                "pgMajor": "17",
                "releaseTag": "v4.17.2-windows.1",
                "catalogCommit": CATALOG_COMMIT,
                "relativePath": "pg17/orafce-4.17.2-pg17-windows-x64.zip",
                "sha256": "2" * 64,
                "bytes": 23456,
                "repositoryId": 444444,
                "releaseId": 555555,
                "assetId": 666666,
            },
        ]
        cohort_packages = [unrelated[0], *base["packages"], unrelated[1]]
        cohort_receipt = {**base, "zipCount": len(cohort_packages), "packages": cohort_packages}

        # Positive: extracts only target extension rows and records extracted zipCount
        complete = manifest.attach(pending, cohort_receipt, CATALOG_COMMIT, pending["entries"])
        self.assertEqual(complete["stageStatus"], manifest.COMPLETE)
        self.assertEqual(len(complete["entries"]), 2)
        for row in complete["entries"]:
            self.assertEqual(row["cliReceipt"]["zipCount"], 2)
            self.assertEqual(row["cliReceipt"]["catalogCommit"], CATALOG_COMMIT)
        manifest.validate(complete, pending["entries"], require_complete=True)

        # Negative 1: target row sha256 mismatch inside full-cohort receipt
        bad_sha = deepcopy(cohort_receipt)
        bad_sha["packages"][1]["sha256"] = "0" * 64
        self.denied(manifest.MISMATCH, manifest.attach, pending, bad_sha, CATALOG_COMMIT, pending["entries"])

        # Negative 2: missing one target row (extracted count < expected_targets)
        missing_target = deepcopy(cohort_receipt)
        missing_target["packages"] = [unrelated[0], base["packages"][0], unrelated[1]]
        missing_target["zipCount"] = len(missing_target["packages"])
        self.denied(manifest.INCOMPLETE, manifest.attach, pending, missing_target, CATALOG_COMMIT, pending["entries"])

        # Negative 3: overall zipCount != len(receipt.packages)
        bad_count = {**cohort_receipt, "zipCount": len(cohort_packages) + 1}
        self.denied(manifest.INCOMPLETE, manifest.attach, pending, bad_count, CATALOG_COMMIT, pending["entries"])

    def test_TC_21_missing_bundle_and_corrupt_zip_rejected(self):
        f = self.fixture()
        folder = f.k3.artifacts / c.artifact_names(f.request["ext"], 17)[1]
        bundle = folder / "slsa.sigstore.json"
        data = bundle.read_bytes()
        bundle.unlink()
        self.denied(c.LAYOUT, f.issue)
        bundle.write_bytes(data)
        with (folder / f.k3.zip_paths[17].name).open("ab") as archive:
            archive.write(b"tamper")
        self.denied(c.LAYOUT, f.issue)  # NP-30

    def test_TC_22_checked_in_fleet_fails_before_minting_or_writing(self):
        f = self.fixture()
        f.prepare()
        f.args.fleet_config = ROOT / c.k3.FLEET_PATH
        # No unarmed extension remains (pg_repack was the last); fail-closed is
        # proven on a synthetic fleet copy carrying pg_repack's pre-arming reason.
        unarmed_fleet = read(ROOT / c.k3.FLEET_PATH)
        for row in unarmed_fleet["entries"]:
            if row["repository"] == "pgextwin/pg_repack":
                row["reason"] = "Standing authorization for eligible new stable signed releases; exact protected local policy, native candidate CI, original signed main/push, independent Sigstore, scoped Publisher and create-only gates remain mandatory."
        unarmed_path = write(f.directory / "fleet-pg-repack-unarmed.json", unarmed_fleet)
        self.denied(c.POLICY, c.check_policy, unarmed_path, "pg_repack",
                    ROOT / c.CENTRAL_PUBLISHER_POLICY_PATH)
        # Disabling central-publisher.json fails publish closed before any mint or write (NP-31).
        disabled_path = write(f.directory / "central-policy-disabled-publish.json", {
            "schemaVersion": 1, "repository": c.REPOSITORY, "enabled": False,
            "reason": "Central Publisher enabled",
        })
        f.args.central_publisher_policy = disabled_path
        self.denied(c.POLICY, f.publish)
        self.assertEqual(f.token_log, [])
        self.assertEqual(f.writes, [])
        self.assertFalse(f.args.recovery_file.exists())
        # Armed extensions (pg_permissions, pg_bigm, pgaudit, pg_track_settings, pgtap, pg_profile, hypopg, pg_wait_sampling, pg_failover_slots, wal2json, set_user, pg_qualstats, pg_show_plans, odbc_fdw, pg_squeeze, pg_partman, pg_variables, pg_store_plans, pg_cron, plpgsql_check, pg_ivm, orafce, pg_stat_monitor, pldebugger, pg_hint_plan, pg_repack, pg_textsearch, pgmq, system_stats, h3, duckdb_fdw, powa, index_advisor, rum, http, credcheck, roaringbitmap, pg_tle, pg_incremental, vector, timeseries, pg_dbms_metadata, pgfr_record, pgfr_analyze, pg_statviz, pgfaceting, pgbouncer_fdw, pgq, sslutils, timescaledb, anon, pglogical, tdigest) pass check_policy via checked-in
        # 53-extension fleet (53 armed) and P5-protected metadata/central-publisher.json.
        for ext in ("pg_permissions", "pg_bigm", "pgaudit", "pg_track_settings", "pgtap", "pg_profile", "hypopg", "pg_wait_sampling", "pg_failover_slots", "wal2json", "set_user", "pg_qualstats", "pg_show_plans", "odbc_fdw", "pg_squeeze", "pg_partman", "pg_variables", "pg_store_plans", "pg_cron", "plpgsql_check", "pg_ivm", "orafce", "pg_stat_monitor", "pldebugger", "pg_hint_plan", "pg_repack", "pg_textsearch", "pgmq", "system_stats", "h3", "duckdb_fdw", "powa", "index_advisor", "rum", "http", "credcheck", "roaringbitmap", "pg_tle", "pg_incremental", "vector", "timeseries", "pg_dbms_metadata", "pgfr_record", "pgfr_analyze", "pg_statviz", "pgfaceting", "pgbouncer_fdw", "pgq", "sslutils", "timescaledb", "anon", "pglogical", "tdigest"):
            with self.subTest(case="armed-pilot", extension=ext):
                armed = c.check_policy(ROOT / c.k3.FLEET_PATH, ext,
                                       ROOT / c.CENTRAL_PUBLISHER_POLICY_PATH)
                self.assertIn(c.REPOSITORY, {row["repository"] for row in armed["entries"]})
        # Keep the real first-release boundary explicit: registration without
        # the exact opt-in is still denied even under the enabled central policy.
        unarmed_fleet = json.loads((ROOT / c.k3.FLEET_PATH).read_text(encoding="utf-8"))
        target = next(row for row in unarmed_fleet["entries"]
                      if row["repository"] == "pgextwin/tdigest")
        target["reason"] = "tdigest initial candidate registration; not armed for publication."
        unarmed_path = write(f.directory / "tdigest-pending-fleet.json", unarmed_fleet)
        self.denied(c.POLICY, c.check_policy, unarmed_path, "tdigest",
                    ROOT / c.CENTRAL_PUBLISHER_POLICY_PATH)
        self.assertEqual(c.k3.local_auth_central.classify_central_path(c.CENTRAL_PUBLISHER_POLICY_PATH),
                         ("P5", None))
        for label, bad_policy in (
            ("disabled", {"schemaVersion": 1, "repository": c.REPOSITORY, "enabled": False,
                          "reason": "Central Publisher enabled"}),
            ("wrong_reason", {"schemaVersion": 1, "repository": c.REPOSITORY, "enabled": True,
                              "reason": "wrong"}),
            ("wrong_repo", {"schemaVersion": 1, "repository": "pgextwin/other", "enabled": True,
                            "reason": "Central Publisher enabled"}),
            ("extra_field", {"schemaVersion": 1, "repository": c.REPOSITORY, "enabled": True,
                             "reason": "Central Publisher enabled", "extra": 1}),
        ):
            bad_path = write(f.directory / f"central-policy-{label}.json", bad_policy)
            for ext in ("pg_permissions", "pg_bigm", "pgaudit", "pg_track_settings", "pgtap", "pg_profile", "hypopg", "pg_wait_sampling", "pg_failover_slots", "wal2json", "set_user", "pg_qualstats", "pg_show_plans", "odbc_fdw", "pg_squeeze", "pg_partman", "pg_variables", "pg_store_plans", "pg_cron", "plpgsql_check", "pg_ivm", "orafce", "pg_stat_monitor", "pldebugger", "pg_hint_plan", "pg_repack", "pg_textsearch", "pgmq", "system_stats", "h3", "duckdb_fdw", "powa", "index_advisor", "rum", "http", "credcheck", "roaringbitmap", "pg_tle", "pg_incremental", "vector", "timeseries", "pg_dbms_metadata", "pgfr_record", "pgfr_analyze", "pg_statviz", "pgfaceting", "pgbouncer_fdw", "pgq", "sslutils", "timescaledb", "anon", "pglogical", "tdigest"):
                with self.subTest(case="NP-31-central-policy", label=label, extension=ext):
                    self.denied(c.POLICY, c.check_policy, ROOT / c.k3.FLEET_PATH, ext, bad_path)

    def test_TC_23_pg14_eol_uses_explicit_reference_dates(self):
        f = self.fixture()
        self.assertIn(14, c.identity.maintained_majors(f.k3.declaration, f.k3.lifecycle, date(2026, 11, 12)))
        self.assertNotIn(14, c.identity.maintained_majors(f.k3.declaration, f.k3.lifecycle, date(2026, 11, 13)))
        self.assertEqual(f.issue()["entries"][0]["pgMajor"], 15)

    def test_TC_24_security_rules_keep_route_y_retired_and_pin_actions(self):
        checker = runpy.run_path(str(ROOT / "tests/test-github-actions-security.py"))
        check = checker["central_publisher_errors"]
        path = ROOT / ".github/workflows/publisher-candidate-intake.yml"
        raw = path.read_bytes()
        self.assertEqual(check(raw), [])
        unsafe = (raw + b"\n  isolated_external_direct_catalog_pr:\n    runs-on: ubuntu-latest\n",
                  raw + b"\n/pgextwin external-direct propose-pg18\n",
                  raw + b"\nexternal-direct-source-pr-admission.py\n",
                  raw.replace(b"  isolated_owner_source_formal_publisher:", b"  renamed_owner:"),
                  raw.replace(b"central-publisher-intake-formal", b"central-publisher-intake"),
                  raw.replace(b"actions/download-artifact@3e5f45b2cfb9172054b4087a40e8e0b5a5461e7c # v8.0.1\n"
                              b"        with:\n          name: central-publisher-plan",
                              b"actions/download-artifact@v8\n        with:\n          name: central-publisher-plan"))
        for changed in unsafe:
            with self.subTest(case="NP-32"):
                self.assertNotEqual(changed, raw)
                self.assertTrue(check(changed))
        self.assertIn(str(manifest.SCHEMA.relative_to(ROOT)), c.k3.local_auth_central.P5_FILES)

    def test_TC_25_env_branch_issuer_evidence_and_claim_binding(self):
        f = self.fixture()
        f.args.ticket = f.args.inputs = f.args.issuance_policy = None
        claim_receipt = {
            "status": "CLAIM_CREATED",
            "requestId": f.k3.issuance["requestId"],
            "commit": f.k3.issuance["claimCommitSha"],
            "ticketSha256": f.k3.issuance["ticketSha256"],
        }

        def build_issuer_zip(receipt):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as archive:
                archive.writestr("ticket.json", f.k3.raw_ticket)
                archive.writestr("inputs.json", f.k3.raw_inputs)
                archive.writestr("claim-result.json", c.json_bytes(receipt))
            return buf.getvalue()

        def make_issuer_api(zip_bytes):
            artifact_row = {
                "name": c.issuance.ARTIFACT, "id": 9001, "expired": False,
                "size_in_bytes": len(zip_bytes),
                "digest": "sha256:" + hashlib.sha256(zip_bytes).hexdigest(),
                "workflow_run": {"id": f.k3.issuance["runId"]},
            }

            def get(endpoint, *, missing=False):
                if endpoint.startswith(f"{c.issuance.PREFIX}/actions/runs/{f.k3.issuance['runId']}/artifacts?"):
                    return {"total_count": 1, "artifacts": [deepcopy(artifact_row)]}
                return f.k3.issuer_api(endpoint)

            def archive(endpoint, destination):
                self.assertEqual(endpoint, f"{c.issuance.PREFIX}/actions/artifacts/9001/zip")
                destination.write_bytes(zip_bytes)

            return SimpleNamespace(get=get, archive=archive)

        policy_json = json.dumps(f.k3.issuance, sort_keys=True, separators=(",", ":"))
        good_env = f.env | {
            "CENTRAL_PUBLISHER_K3_ISSUANCE_POLICY": policy_json,
            "CENTRAL_PUBLISHER_ISSUER_READ_TOKEN": "fixture-issuer-token",
        }
        good_issuer = make_issuer_api(build_issuer_zip(claim_receipt))
        document = intake.intake(f.args, f, good_issuer, good_env, now=NOW, attestation_check=f.attest)
        self.assertEqual(document["request"], f.request)

        # Missing policy/token or malformed JSON must fail closed with K3.
        for label, bad_env in (
            ("missing_policy", f.env | {"CENTRAL_PUBLISHER_ISSUER_READ_TOKEN": "tok"}),
            ("missing_token", f.env | {"CENTRAL_PUBLISHER_K3_ISSUANCE_POLICY": policy_json}),
            ("bad_json", f.env | {"CENTRAL_PUBLISHER_K3_ISSUANCE_POLICY": "{",
                                  "CENTRAL_PUBLISHER_ISSUER_READ_TOKEN": "tok"}),
        ):
            with self.subTest(case="env_branch_negative", label=label):
                self.denied(c.K3, lambda: intake.intake(f.args, f, good_issuer, bad_env,
                                                        now=NOW, attestation_check=f.attest))

        # Mismatched claim-result.json inside the issuer artifact must fail closed with K3.
        for key, bad_val in (("status", "CLAIM_CONFLICT"), ("ticketSha256", "0" * 64), ("commit", "0" * 40)):
            with self.subTest(case="env_branch_bad_claim", key=key):
                bad_issuer = make_issuer_api(build_issuer_zip(claim_receipt | {key: bad_val}))
                self.denied(c.K3, lambda: intake.intake(f.args, f, bad_issuer, good_env,
                                                        now=NOW, attestation_check=f.attest))


    def test_TC_26_path_b_initial_central_ticket_passes_central_publisher_intake(self):
        f = self.fixture()
        comment_id = 888999
        anchor_commit = "8" * 40
        anchor = {
            "kind": c.k3.local_auth_central.INITIAL_ANCHOR_KIND,
            "issueNumber": c.k3.local_auth_central.INITIAL_ANCHOR_ISSUE,
            "commentId": comment_id,
            "actorLogin": c.k3.local_auth_central.INITIAL_ANCHOR_OWNER,
            "actorId": c.k3.local_auth_central.INITIAL_ANCHOR_OWNER_ID,
            "createdAt": "2026-12-06T15:25:00Z",
            "command": c.k3.local_auth_central.initial_command(f.k3.extension, MAIN),
        }
        f.k3.inputs = {
            "operation": "candidate",
            "issuanceMode": c.k3.local_auth_central.INITIAL_ISSUANCE_MODE,
            "repository": c.REPOSITORY,
            "extension": f.k3.extension,
            "targetMainSha": MAIN,
            "initialAnchor": anchor,
            "sources": list(f.k3.sources.values()),
            "centralScope": c.k3.local_auth_central.central_initial_scope(f.k3.extension),
        }
        anchor_doc = {
            "mode": c.k3.local_auth_central.INITIAL_ISSUANCE_MODE,
            "repository": c.REPOSITORY,
            "extension": f.k3.extension,
            "targetMainSha": MAIN,
            "ownerCommentId": comment_id,
            "commentCreatedAt": anchor["createdAt"],
            "policyEpoch": f.k3.authority["policyEpoch"],
            "issuerRepository": c.k3.live.ISSUER_REPOSITORY,
            "issuerRunId": str(f.k3.issuance["runId"]),
            "issuerRunAttempt": "1",
            "recordedAt": "2026-12-06T15:29:55Z",
        }
        prefix = f"repos/{c.k3.live.ISSUER_REPOSITORY}"
        f.k3.issuer[f"{prefix}/git/ref/initial-anchors/{comment_id}"] = {
            "ref": f"refs/initial-anchors/{comment_id}",
            "object": {"type": "commit", "sha": anchor_commit},
        }
        f.k3.issuer[f"{prefix}/contents/anchor.json?ref={anchor_commit}"] = previous["contents"](
            "anchor.json", c.k3.ticket_verifier.canonical_json(anchor_doc))
        f.k3.resign()
        f.args.ticket.write_bytes(f.k3.raw_ticket)
        f.args.inputs.write_bytes(f.k3.raw_inputs)
        previous["write"](f.args.issuance_policy, f.k3.issuance)

        document = intake.intake(f.args, f, SimpleNamespace(get=f.k3.issuer_api), f.env, now=NOW, attestation_check=f.attest)
        self.assertEqual(document["request"], f.request)

        # Removing the issuer initial-anchor ref must fail closed with CPUB_K3_ADMISSION_DENIED.
        del f.k3.issuer[f"{prefix}/git/ref/initial-anchors/{comment_id}"]
        self.denied(c.K3, lambda: intake.intake(f.args, f, SimpleNamespace(get=f.k3.issuer_api), f.env,
                                                now=NOW, attestation_check=f.attest))

    def bind_repackaging(self, fixture, tag):
        fixture.k3.enable_repackaging(tag)
        fixture.args.ticket.write_bytes(fixture.k3.raw_ticket)
        fixture.args.inputs.write_bytes(fixture.k3.raw_inputs)
        write(fixture.args.issuance_policy, fixture.k3.issuance)

    def test_repackaging_exact_tag_checked_at_intake_prepare_and_publish(self):
        f = self.fixture()
        self.bind_repackaging(f, f.tag)
        self.assertEqual(f.prepare()["request"]["tag"], f.tag)
        different = c.release_tag(f.k3.declaration, 4)
        self.bind_repackaging(f, different)
        f.args.phase = "prepare"
        self.denied(c.K3, lambda: f.issue(runner.run_phase))
        f.args.phase = "publish"
        self.denied(c.K3, f.publish)
        self.denied(c.K3, f.issue)
        self.assertEqual(f.token_log, [])
        self.assertEqual(f.writes, [])

    def test_repackaging_draft_collision_denied_before_writer(self):
        f = self.fixture()
        self.bind_repackaging(f, f.tag)
        f.prepare()
        draft = f.make_release({}, draft=True)

        def with_draft(endpoint, *, missing=False):
            if endpoint == f"{c.REPO}/{f.inventory}":
                return [draft]
            return f.get(endpoint, missing=missing)

        with patch.object(c, "GitHub", return_value=SimpleNamespace(get=with_draft)) as client:
            self.denied(f"CPUB_{c.PREWRITE}", f.publish)
        client.assert_called_once_with("fixture-token")
        self.assertEqual(f.token_log, ["mint", "revoke"])
        self.assertEqual(f.writes, [])

    def test_TC_27_path_a_v2_merged_candidate_ticket_passes_central_publisher_intake(self):
        f = self.fixture()
        fco = c.k3.fleet_candidate_origin
        comment_id = 889001
        pr_number = 868
        anchor_commit = "7" * 40
        h0_sha = "1" * 40
        origin_head_sha = "2" * 40
        pr_head_sha = "3" * 40
        merge_commit_sha = "4" * 40
        origin_run_id = 47443787594
        decision_art_id = 15897783484
        origin_art_id = 15899087209
        ext = f.k3.extension
        manifest_path = f"extensions/{ext}/extension.json"
        decl_entry = f.k3.central[f"{c.REPO}/contents/{manifest_path}?ref={MAIN}"]
        manifest_blob = decl_entry["sha"]
        upstream_repo = f.k3.declaration["upstream"]["repository"]
        updates = [{
            "major": None, "oldRef": "v0.0.1", "oldVersion": "0.0.1",
            "ref": f.k3.declaration["upstream"]["ref"],
            "version": f.k3.declaration["upstream"]["version"],
            "commit": f.k3.declaration["upstream"]["commit"],
            "notes": f"https://github.com/{upstream_repo}/releases",
            "pinOnly": False, "initialOnly": False,
        }]
        cid = fco._root_candidate_id({"repository": upstream_repo, "updates": updates})
        branch = f"auto-candidate/{ext}/{cid}"
        record = {
            "schemaVersion": 1, "repository": c.REPOSITORY,
            "repositoryId": fco.APP["buildRepositoryId"],
            "appId": fco.APP["appId"], "botUserId": fco.APP["botUserId"],
            "runId": origin_run_id, "runAttempt": 1, "runSha": h0_sha,
            "decisionArtifactId": decision_art_id,
            "baseSha": h0_sha, "headSha": origin_head_sha, "manifestBlob": manifest_blob,
            "decision": {
                "schemaVersion": 1, "extension": ext, "repository": upstream_repo,
                "detectedAt": "2026-12-06T10:06:32Z", "releasePolicy": "manual-only",
                "status": "candidate", "updates": updates,
                "candidateId": cid, "branch": branch,
            },
        }
        origin_art_name = fco.artifact_name(c.REPOSITORY, record, pr_number)
        origin_art_digest = "sha256:" + "d" * 64
        owner_user = {"login": c.k3.local_auth_central.INITIAL_ANCHOR_OWNER,
                      "id": c.k3.local_auth_central.INITIAL_ANCHOR_OWNER_ID, "type": "User"}
        bot_user = {"login": fco.BOT, "id": fco.APP["botUserId"], "type": "Bot"}
        build_repo = {"id": fco.APP["buildRepositoryId"], "full_name": c.REPOSITORY}
        command = c.k3.local_auth_central.merged_candidate_command(ext, pr_number, MAIN)
        anchor = {
            "kind": c.k3.local_auth_central.INITIAL_ANCHOR_KIND,
            "issueNumber": c.k3.local_auth_central.INITIAL_ANCHOR_ISSUE,
            "commentId": comment_id,
            "actorLogin": c.k3.local_auth_central.INITIAL_ANCHOR_OWNER,
            "actorId": c.k3.local_auth_central.INITIAL_ANCHOR_OWNER_ID,
            "createdAt": "2026-12-06T15:25:00Z",
            "command": command,
        }
        descriptor = {
            "pullRequestNumber": pr_number, "candidateId": cid, "branch": branch,
            "originRunId": origin_run_id, "originRunAttempt": 1, "originRunSha": h0_sha,
            "decisionArtifactId": decision_art_id, "originArtifactId": origin_art_id,
            "originArtifactName": origin_art_name, "originArtifactDigest": origin_art_digest,
            "originBaseSha": h0_sha, "originHeadSha": origin_head_sha, "prHeadSha": pr_head_sha,
            "originManifestBlob": manifest_blob, "manifestBlob": manifest_blob,
            "mergeCommitSha": merge_commit_sha,
            "mergedAt": "2026-12-06T12:00:00Z",
        }
        f.k3.inputs = {
            "operation": "candidate",
            "issuanceMode": c.k3.local_auth_central.MERGED_CANDIDATE_ISSUANCE_MODE,
            "repository": c.REPOSITORY, "extension": ext, "targetMainSha": MAIN,
            "mergedAnchor": anchor, "mergedCandidate": descriptor,
            "sources": list(f.k3.sources.values()),
            "centralScope": c.k3.local_auth_central.central_merged_candidate_scope(ext),
        }
        anchor_doc = {
            "mode": c.k3.local_auth_central.MERGED_CANDIDATE_ISSUANCE_MODE,
            "repository": c.REPOSITORY, "extension": ext, "targetMainSha": MAIN,
            "ownerCommentId": comment_id, "commentCreatedAt": anchor["createdAt"],
            "command": command, "candidatePrNumber": pr_number, "candidateId": cid,
            "originRunId": origin_run_id, "originRunAttempt": 1,
            "originArtifactId": origin_art_id, "originArtifactDigest": origin_art_digest,
            "originBaseSha": h0_sha, "originHeadSha": origin_head_sha, "prHeadSha": pr_head_sha,
            "originManifestBlob": manifest_blob, "manifestBlob": manifest_blob,
            "mergeCommitSha": merge_commit_sha,
            "policyEpoch": f.k3.authority["policyEpoch"],
            "issuerRepository": c.k3.live.ISSUER_REPOSITORY,
            "issuerRunId": str(f.k3.issuance["runId"]),
            "issuerRunAttempt": "1",
            "recordedAt": "2026-12-06T15:29:55Z",
        }
        prefix = f"repos/{c.k3.live.ISSUER_REPOSITORY}"
        f.k3.issuer[f"{prefix}/git/ref/merged-candidate-anchors/{comment_id}"] = {
            "ref": f"refs/merged-candidate-anchors/{comment_id}",
            "object": {"type": "commit", "sha": anchor_commit},
        }
        f.k3.issuer[f"{prefix}/contents/anchor.json?ref={anchor_commit}"] = previous["contents"](
            "anchor.json", c.k3.ticket_verifier.canonical_json(anchor_doc))
        # Register merged-candidate live central endpoints on fixture `f`
        f.k3.central[f"{c.REPO}/issues/311"] = {"number": 311, "state": "open"}
        f.k3.central[f"{c.REPO}/issues/comments/{comment_id}"] = {
            "id": comment_id,
            "issue_url": f"https://api.github.com/{c.REPO}/issues/311",
            "user": dict(owner_user),
            "created_at": anchor["createdAt"], "updated_at": anchor["createdAt"],
            "body": command,
        }
        f.k3.central[f"{c.REPO}/pulls/{pr_number}"] = {
            "number": pr_number, "state": "closed", "merged": True,
            "merged_at": descriptor["mergedAt"], "merge_commit_sha": merge_commit_sha,
            "created_at": "2026-12-06T10:08:10Z",
            "user": dict(bot_user), "merged_by": dict(owner_user),
            "performed_via_github_app": {"id": fco.APP["appId"]},
            "body": f"<!-- pgextwin-candidate:v1:{cid} -->\n{fco.marker(record)}\n",
            "head": {"ref": branch, "sha": pr_head_sha, "repo": dict(build_repo)},
            "base": {"ref": "main", "sha": h0_sha, "repo": dict(build_repo)},
        }
        root_tree_sha = "a1" * 20
        exts_tree_sha = "a2" * 20
        ext_tree_sha = "a3" * 20
        scripts_tree_sha = "a4" * 20
        msvc_blob_sha = "a5" * 20
        pgrx_blob_sha = "a6" * 20
        resolve_matrix_blob_sha = "a7" * 20
        metadata_tree_sha = "a8" * 20
        pg_json_blob_sha = "a9" * 20
        gitattributes_blob_sha = "aa" * 20
        f.k3.central[f"{c.REPO}/pulls/{pr_number}/commits?per_page=100"] = [
            {"sha": origin_head_sha, "author": dict(bot_user)},
            {"sha": pr_head_sha, "author": dict(owner_user), "committer": dict(owner_user),
             "commit": {"verification": {"verified": True, "reason": "valid"}}},
        ]
        f.k3.central[f"{c.REPO}/issues/{pr_number}/comments?per_page=100"] = [{
            "id": 880000,
            "issue_url": f"https://api.github.com/{c.REPO}/issues/{pr_number}",
            "user": dict(owner_user),
            "performed_via_github_app": None,
            "created_at": "2026-12-06T11:55:00Z",
            "updated_at": "2026-12-06T11:55:00Z",
            "body": fco.followup_attestation_command(ext, pr_number, pr_head_sha, ext_tree_sha),
        }]
        f.k3.central[f"{c.REPO}/pulls/{pr_number}/files?per_page=100"] = [
            {"filename": manifest_path, "status": "modified", "sha": manifest_blob},
            {"filename": f"extensions/{ext}/adapter.ps1", "status": "modified", "sha": "9" * 40},
        ]
        f.k3.central[f"{c.REPO}/actions/runs/{origin_run_id}"] = {
            "id": origin_run_id, "event": "schedule", "path": fco.WATCH,
            "head_branch": "main", "head_sha": h0_sha, "run_attempt": 1,
            "status": "completed", "conclusion": "success",
            "created_at": "2026-12-06T10:05:11Z",
            "repository": dict(build_repo), "head_repository": dict(build_repo),
        }
        f.k3.central[f"{c.REPO}/actions/runs/{origin_run_id}/attempts/1/jobs?per_page=100"] = {
            "total_count": 2,
            "jobs": [
                {"name": "readonly-fleet", "run_id": origin_run_id, "run_attempt": 1,
                 "head_sha": h0_sha, "status": "completed", "conclusion": "success",
                 "completed_at": "2026-12-06T10:05:51Z"},
                {"name": f"propose / Bind fleet candidate {ext}", "run_id": origin_run_id,
                 "run_attempt": 1, "head_sha": h0_sha, "status": "completed", "conclusion": "success",
                 "started_at": "2026-12-06T10:06:21Z", "completed_at": "2026-12-06T10:08:18Z",
                 "steps": [{"name": fco.UPLOAD_STEP, "status": "completed", "conclusion": "success",
                            "started_at": "2026-12-06T10:08:12Z", "completed_at": "2026-12-06T10:08:13Z"}]},
            ],
        }
        f.k3.central[f"{c.REPO}/actions/runs/{origin_run_id}/artifacts?per_page=100"] = {
            "total_count": 2,
            "artifacts": [
                {"id": decision_art_id, "name": f"candidate-decision-{ext}", "expired": False,
                 "digest": "sha256:" + "c" * 64, "size_in_bytes": 485,
                 "created_at": "2026-12-06T10:06:14Z",
                 "workflow_run": {"id": origin_run_id, "repository_id": fco.APP["buildRepositoryId"],
                                  "head_repository_id": fco.APP["buildRepositoryId"],
                                  "head_branch": "main", "head_sha": h0_sha}},
                {"id": origin_art_id, "name": origin_art_name, "expired": False,
                 "digest": origin_art_digest, "size_in_bytes": 741,
                 "created_at": "2026-12-06T10:08:13Z",
                 "workflow_run": {"id": origin_run_id, "repository_id": fco.APP["buildRepositoryId"],
                                  "head_repository_id": fco.APP["buildRepositoryId"],
                                  "head_branch": "main", "head_sha": h0_sha}},
            ],
        }
        f.k3.central[f"{c.REPO}/commits/{origin_head_sha}"] = {
            "sha": origin_head_sha, "parents": [{"sha": h0_sha}],
            "commit": {"tree": {"sha": root_tree_sha}},
            "files": [{"filename": manifest_path, "status": "modified", "sha": manifest_blob}],
        }
        f.k3.central[f"{c.REPO}/commits/{pr_head_sha}"] = {
            "sha": pr_head_sha, "commit": {"tree": {"sha": root_tree_sha}},
        }
        f.k3.central[f"{c.REPO}/commits/{merge_commit_sha}"] = {
            "sha": merge_commit_sha, "parents": [{"sha": "6" * 40}, {"sha": pr_head_sha}],
            "commit": {"tree": {"sha": root_tree_sha}},
        }
        f.k3.central[f"{c.REPO}/commits/{MAIN}"] = {
            "sha": MAIN, "commit": {"tree": {"sha": root_tree_sha}},
        }
        f.k3.central[f"{c.REPO}/git/trees/{root_tree_sha}"] = {
            "sha": root_tree_sha, "truncated": False,
            "tree": [
                {"path": ".gitattributes", "mode": "100644", "type": "blob", "sha": gitattributes_blob_sha},
                {"path": "extensions", "mode": "040000", "type": "tree", "sha": exts_tree_sha},
                {"path": "metadata", "mode": "040000", "type": "tree", "sha": metadata_tree_sha},
                {"path": "scripts", "mode": "040000", "type": "tree", "sha": scripts_tree_sha},
            ],
        }
        f.k3.central[f"{c.REPO}/git/trees/{exts_tree_sha}"] = {
            "sha": exts_tree_sha, "truncated": False,
            "tree": [{"path": ext, "mode": "040000", "type": "tree", "sha": ext_tree_sha}],
        }
        f.k3.central[f"{c.REPO}/git/trees/{metadata_tree_sha}"] = {
            "sha": metadata_tree_sha, "truncated": False,
            "tree": [{"path": "postgresql.json", "mode": "100644", "type": "blob", "sha": pg_json_blob_sha}],
        }
        signing_auth_blob_sha = "3e" * 20
        f.k3.central[f"{c.REPO}/git/trees/{scripts_tree_sha}"] = {
            "sha": scripts_tree_sha, "truncated": False,
            "tree": [
                {"path": "central-signing-auth.py", "mode": "100644", "type": "blob", "sha": signing_auth_blob_sha},
                {"path": "msvc-direct-build.ps1", "mode": "100644", "type": "blob", "sha": msvc_blob_sha},
                {"path": "pgrx-build.ps1", "mode": "100644", "type": "blob", "sha": pgrx_blob_sha},
                {"path": "resolve-matrix.ps1", "mode": "100644", "type": "blob", "sha": resolve_matrix_blob_sha},
            ],
        }
        for left, right in ((h0_sha, MAIN), (origin_head_sha, pr_head_sha), (merge_commit_sha, MAIN)):
            f.k3.central[f"{c.REPO}/compare/{left}...{right}"] = {
                "status": "ahead", "merge_base_commit": {"sha": left},
            }
        for ref in (origin_head_sha, pr_head_sha, merge_commit_sha):
            f.k3.central[f"{c.REPO}/contents/{manifest_path}?ref={ref}"] = deepcopy(decl_entry)

        f.k3.resign()
        f.args.ticket.write_bytes(f.k3.raw_ticket)
        f.args.inputs.write_bytes(f.k3.raw_inputs)
        previous["write"](f.args.issuance_policy, f.k3.issuance)

        document = intake.intake(f.args, f, SimpleNamespace(get=f.k3.issuer_api), f.env,
                                 now=NOW, attestation_check=f.attest)
        self.assertEqual(document["request"], f.request)

        # Removing the issuer merged-candidate anchor ref fails closed with CPUB_K3_ADMISSION_DENIED.
        del f.k3.issuer[f"{prefix}/git/ref/merged-candidate-anchors/{comment_id}"]
        self.denied(c.K3, lambda: intake.intake(f.args, f, SimpleNamespace(get=f.k3.issuer_api), f.env,
                                                now=NOW, attestation_check=f.attest))

if __name__ == "__main__":
    unittest.main(verbosity=2)
