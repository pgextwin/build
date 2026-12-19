#!/usr/bin/env python3
"""Offline K3 and PR-B5 artifact contract tests; uses public RFC 8032 test keys."""

import base64
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
from importlib import import_module
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
import zipfile

from jsonschema import Draft202012Validator, FormatChecker, ValidationError

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
k3 = import_module("verify-central-k3-admission")
identity = import_module("fleet-release-identity")
legacy = import_module("chat-signed-main-audit")
router = import_module("ci-router")
auth, audit, claims = k3.auth, k3.audit, k3.claims
rfc = runpy.run_path(str(ROOT / "tests/test-verify-local-authorized-candidate.py"))
sign_ticket = rfc["sign_ticket"]
canonical = k3.ticket_verifier.canonical_json

NOW = datetime(2026, 12, 6, 15, 40, tzinfo=timezone.utc)
TIMESTAMP = "2026-12-06T15:40:00Z"
MAIN, BASE, PIN, EXTENSION_SOURCE, ISSUER_MAIN, CLAIM_COMMIT = (c * 40 for c in "abcdef")
REQUEST_ID = "1" * 32
CANDIDATE_ID = "2" * 20
ISSUER_PREFIX = f"repos/{k3.live.ISSUER_REPOSITORY}"
RUN_ID = 123456789
ISSUER_RUN_ID = 44054867827
EVENT = "schedule"
MAJORS = list(range(15, 20))
ARTIFACT_NAME = "central-signed-main-intent-nonpublishing"


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write(path, value):
    Path(path).write_text(json.dumps(value), encoding="utf-8")


def contents(path, raw):
    blob = hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()
    return {"type": "file", "path": path, "encoding": "base64", "sha": blob,
            "size": len(raw), "content": base64.b64encode(raw).decode("ascii")}


class Fixture:
    def __init__(self, root, extension="pg_bigm", ticket_base=MAIN, event=EVENT):
        self.root = root
        self.extension = extension
        self.ticket_base = ticket_base
        self.event = event
        self.branch = f"auto-candidate/{extension}/{CANDIDATE_ID}"
        self.manifest = f"extensions/{extension}/extension.json"
        self.authority = load(ROOT / k3.AUTHORITY_PATH)
        self.authority.update(policyEpoch=3, issuerPublicKey=rfc["RFC_VECTORS"][0][0])
        self.fleet = load(ROOT / k3.FLEET_PATH)
        self.fleet["entries"].append({
            "repository": k3.REPOSITORY, "mode": "BUILD", "candidateEnabled": True,
            "releasePolicy": self.fleet["releasePolicy"], "reason": "K3 fixture",
        })
        self.admission = load(ROOT / k3.ADMISSION_PATH)
        self.lifecycle = load(ROOT / k3.LIFECYCLE_PATH)
        declarations = ROOT / "tests/fixtures/central-extension"
        self.declaration = k3.central_extension.convert_declaration(
            load(declarations / f"{extension}-extension.json"),
            load(declarations / f"{extension}-package.json"))
        admitted = identity.parse_admission(canonical(self.admission))
        declared = identity.sources(self.declaration, admission=admitted)
        self.sources = {major: declared[major] for major in MAJORS}
        self.upstream = self.declaration["upstream"]["repository"]
        self.inputs = {
            "repository": k3.REPOSITORY, "consumerRunId": 100, "operation": "candidate",
            "plan": {"extension": extension, "candidateId": CANDIDATE_ID, "branch": self.branch},
            "centralScope": k3.local_auth_central.central_scope(extension, self.branch),
            "sources": [dict(src, licenses=[{"sha256": "1" * 64}]) for src in self.sources.values()],
        }
        self.central = {k3.MAIN_ENDPOINT: {"name": "main", "protected": True, "commit": {"sha": MAIN}}}
        self.central_calls = []
        self.issuer_calls = []
        for path, obj in ((k3.AUTHORITY_PATH, self.authority), (k3.FLEET_PATH, self.fleet),
                          (k3.ADMISSION_PATH, self.admission), (k3.LIFECYCLE_PATH, self.lifecycle),
                          (self.manifest, self.declaration)):
            self.set_central(path, obj)
        if ticket_base != MAIN:
            self.set_central(k3.AUTHORITY_PATH, self.authority, sha=ticket_base)
            # A distinct baseline manifest models the pre-merge upstream pin.
            old_declaration = deepcopy(self.declaration)
            old_upstream = old_declaration["upstream"]
            for row in old_upstream.get("perPostgresql", {"default": old_upstream}).values():
                row["commit"] = "0" * 40
            self.set_central(self.manifest, old_declaration, sha=ticket_base)
        caller = (ROOT / auth.CALLER).read_text(encoding="utf-8")
        caller = caller.replace(auth.read_caller_pin(ROOT), PIN)
        self.set_central_raw(auth.CALLER, caller.encode())
        self.ticket = {
            "schemaVersion": 1, "sourceKind": "LOCAL_AUTH_REQUEST_V1", "operation": "candidate",
            "repository": k3.REPOSITORY, "repositoryId": 123, "workflowPath": k3.ticket_verifier.WORKFLOW_PATH,
            "issuerKeyId": k3.live.ISSUER_KEY_ID, "policyEpoch": 3, "requestId": REQUEST_ID, "nonce": "3" * 64,
            "issuedAt": "2026-12-06T15:30:00Z", "notBefore": "2026-12-06T15:30:00Z",
            "expiresAt": "2026-12-06T15:45:00Z",
            "manifestBlob": self.central[self.content_endpoint(self.manifest, ticket_base)]["sha"],
            **dict.fromkeys(("policySha", "centralMainSha", "targetMainSha", "verifierSha"), ticket_base),
        }
        issuer_repo = {"full_name": k3.live.ISSUER_REPOSITORY, "id": 321, "default_branch": "main"}
        self.issuer_run = {
            "id": ISSUER_RUN_ID, "run_attempt": 1,
            "repository": issuer_repo, "head_repository": issuer_repo,
            "head_branch": "main", "head_sha": ISSUER_MAIN,
            "event": "workflow_dispatch", "status": "completed", "conclusion": "success",
            "workflow_id": k3.issuer_workflow_id, "path": k3.live.ISSUER_WORKFLOW,
        }
        self.issuer = {
            ISSUER_PREFIX: issuer_repo,
            ISSUER_PREFIX + "/git/ref/heads/main": {
                "ref": "refs/heads/main", "object": {"type": "commit", "sha": ISSUER_MAIN}},
            f"{ISSUER_PREFIX}/actions/runs/{ISSUER_RUN_ID}": self.issuer_run,
            f"{ISSUER_PREFIX}/actions/workflows/{k3.issuer_workflow_id}": {
                "id": k3.issuer_workflow_id, "path": k3.live.ISSUER_WORKFLOW},
            f"{ISSUER_PREFIX}/git/ref/claims/{REQUEST_ID}": {
                "ref": f"refs/claims/{REQUEST_ID}", "object": {"type": "commit", "sha": CLAIM_COMMIT}},
        }
        self.claim_endpoint = f"{ISSUER_PREFIX}/contents/claim.json?ref={CLAIM_COMMIT}"
        self.claim_ref = f"{ISSUER_PREFIX}/git/ref/claims/{REQUEST_ID}"
        self.claim = {
            "requestId": REQUEST_ID, "issuerRepository": k3.live.ISSUER_REPOSITORY,
            "issuerRunId": str(ISSUER_RUN_ID), "issuerRunAttempt": "1", "operation": "candidate",
            "recordedAt": "2026-12-06T15:31:00Z",
        }
        self.resign()
        self.artifacts = self.root / "artifacts"
        self.intent_dir, self.audit_dir, self.dist_dir = (self.root / name for name in ("intent", "evidence", "dist"))
        self.dist_dir.mkdir()
        self.zip_paths, self.packages, self.intents = {}, {}, {}
        for major in MAJORS:
            self.make_signing_artifacts(major)

    @staticmethod
    def content_endpoint(path, sha=MAIN):
        return f"{k3.CENTRAL_API}/contents/{path}?ref={sha}"

    def central_api(self, endpoint):
        self.central_calls.append(endpoint)
        if endpoint not in self.central:
            raise OSError("fixture 404")
        return deepcopy(self.central[endpoint])

    def enable_repackaging(self, new_tag=None):
        central = k3.local_auth_central
        stem = f"{self.extension}/{identity.tag_stem(self.declaration)}-windows."
        prior_tag, new_tag = stem + "1", new_tag or stem + "3"
        prior_commit = "7" * 40
        release = {"priorTag": prior_tag, "newTag": new_tag,
                   "priorReleaseId": 475607070, "priorCommitSha": prior_commit}
        created = "2026-12-06T15:25:00Z"
        comment_id = 555123
        command = central.repackaging_command(self.extension, self.ticket_base, prior_tag, new_tag)
        anchor = {"kind": central.INITIAL_ANCHOR_KIND, "issueNumber": central.INITIAL_ANCHOR_ISSUE,
                  "commentId": comment_id, "actorLogin": central.INITIAL_ANCHOR_OWNER,
                  "actorId": central.INITIAL_ANCHOR_OWNER_ID, "createdAt": created, "command": command}
        mode = central.REPACKAGING_ISSUANCE_MODE
        self.inputs = {"operation": "candidate", "issuanceMode": mode, "repository": k3.REPOSITORY,
                       "extension": self.extension, "targetMainSha": self.ticket_base,
                       "repackagingAnchor": anchor, "repackaging": release,
                       "centralScope": central.central_repackaging_scope(self.extension),
                       "sources": list(self.sources.values())}
        self.anchor_doc = {
            "mode": mode, "repository": k3.REPOSITORY, "extension": self.extension,
            "targetMainSha": self.ticket_base, "ownerCommentId": comment_id, "commentCreatedAt": created,
            "policyEpoch": self.authority["policyEpoch"], "issuerRepository": k3.live.ISSUER_REPOSITORY,
            "issuerRunId": str(self.issuance["runId"]), "issuerRunAttempt": "1",
            "recordedAt": "2026-12-06T15:29:55Z", "command": command, **release,
        }
        ref = f"repackaging-anchors/{comment_id}"
        commit = "9" * 40
        self.anchor_ref = f"{ISSUER_PREFIX}/git/ref/{ref}"
        self.anchor_endpoint = f"{ISSUER_PREFIX}/contents/anchor.json?ref={commit}"
        self.issuer[self.anchor_ref] = {"ref": f"refs/{ref}", "object": {"type": "commit", "sha": commit}}
        self.issuer[self.anchor_endpoint] = contents("anchor.json", canonical(self.anchor_doc))
        self.comment_endpoint = f"{k3.CENTRAL_API}/issues/comments/{comment_id}"
        self.central[f"{k3.CENTRAL_API}/issues/311"] = {"number": 311, "state": "open"}
        self.central[self.comment_endpoint] = {
            "id": comment_id, "issue_url": f"https://api.github.com/{k3.CENTRAL_API}/issues/311",
            "user": {"login": anchor["actorLogin"], "id": anchor["actorId"], "type": "User"},
            "created_at": created, "updated_at": created, "body": command,
        }
        self.prior_release_endpoint, self.prior_ref_endpoint = central.repackaging_tag_paths(prior_tag)
        self.central[self.prior_release_endpoint] = {
            "id": release["priorReleaseId"], "tag_name": prior_tag, "draft": False, "prerelease": False,
            "published_at": created, "target_commitish": prior_commit,
        }
        self.central[self.prior_ref_endpoint] = {
            "ref": f"refs/tags/{prior_tag}", "object": {"type": "commit", "sha": prior_commit},
        }
        self.set_central(self.manifest, self.declaration, sha=prior_commit)
        self.resign(issuedAt="2026-12-06T15:31:00Z", notBefore="2026-12-06T15:31:00Z",
                    expiresAt="2026-12-06T15:41:00Z")
        # The anchor is recorded before ticket issuance and the claim after it.
        self.claim["recordedAt"] = "2026-12-06T15:31:01Z"
        self.set_claim()

    def issuer_api(self, endpoint):
        self.issuer_calls.append(endpoint)
        if endpoint not in self.issuer:
            raise OSError("fixture 404")
        return deepcopy(self.issuer[endpoint])

    def set_central_raw(self, path, raw, *, sha=MAIN):
        self.central[self.content_endpoint(path, sha)] = contents(path, raw)

    def set_central(self, path, obj, *, sha=MAIN):
        self.set_central_raw(path, canonical(obj), sha=sha)

    def set_claim(self):
        self.issuer[self.claim_endpoint] = contents("claim.json", canonical(self.claim))

    def set_ticket_bytes(self):
        self.raw_ticket = canonical(self.ticket)
        digest = k3.sha256(self.raw_ticket)
        self.issuance = {
            "repository": k3.live.ISSUER_REPOSITORY, "mainSha": ISSUER_MAIN,
            "workflowPath": k3.live.ISSUER_WORKFLOW, "workflowId": k3.issuer_workflow_id,
            "runId": ISSUER_RUN_ID, "claimCommitSha": CLAIM_COMMIT,
            "requestId": REQUEST_ID, "ticketSha256": digest,
        }
        self.claim["ticketSha256"] = digest
        self.set_claim()

    def resign(self, **overrides):
        self.raw_inputs = canonical(self.inputs)
        self.ticket.update(inputsSha256=k3.sha256(self.raw_inputs),
                           upstreamSourcesSha256=k3.sha256(canonical(self.inputs["sources"])))
        self.ticket.update(overrides)
        sign_ticket(self.ticket)
        self.set_ticket_bytes()

    def zip_and_audit(self, major):
        zip_path, package, intent = self.zip_paths[major], self.packages[major], self.intents[major]
        with zipfile.ZipFile(zip_path, "w") as archive:
            for name, obj in (("PACKAGE-INFO.json", package), (auth.INTENT_NAME, intent)):
                # Fixed ZipInfo timestamp keeps the X-02 sample reproducible.
                archive.writestr(zipfile.ZipInfo(name), canonical(obj))
        subject = {"name": zip_path.name, "digest": {"sha256": k3.sha256(zip_path.read_bytes())}}
        sbom = {"spdxVersion": "SPDX-2.3"}
        cert = {claim: expected for claim, expected, _ in claims.certificate_expectations(intent)}
        predicate_inputs = {
            claims.SLSA: {
                "buildDefinition": {"buildType": "https://actions.github.io/buildtypes/workflow/v1"},
                "runDetails": {"metadata": {"invocationId": intent["run_invocation_uri"]},
                               "builder": {"id": auth.signer_uri(PIN)}},
            },
            claims.SPDX: sbom,
        }
        reports = {}
        raw_claims = {}
        for kind, predicate in predicate_inputs.items():
            raw_claims[kind] = [{"verificationResult": {
                "signature": {"certificate": cert},
                "verifiedTimestamps": [{"type": "Tlog", "timestamp": TIMESTAMP}],
                "statement": {"subject": [subject], "predicateType": kind, "predicate": predicate},
            }}]
            reports[kind] = claims.compare(kind, raw_claims[kind], subject, intent, sbom, {
                "extension": self.extension, "zip_name": zip_path.name,
                "source_package": zip_path.stem, "sha256": subject["digest"]["sha256"],
            })
        report = {"schema_version": 1, "verified": True, "intent": intent,
                  "subject": subject, "claims": reports}
        run = {
            "repository": {"full_name": k3.REPOSITORY}, "path": f"{auth.CALLER}@{auth.REF}",
            "head_sha": MAIN, "head_branch": "main", "event": self.event, "id": RUN_ID, "run_attempt": 1,
            "actor": {"login": auth.OWNER, "id": auth.OWNER_ID, "type": "User"},
            "referenced_workflows": [{"sha": PIN, "path": f"{k3.REPOSITORY}/{auth.REUSABLE}@{PIN}"}],
        }
        directory = self.artifacts / f"central-claims-{self.extension}-pg{major}"
        directory.mkdir(exist_ok=True, parents=True)
        for name, content in (("audit.json", audit.audit(run, intent, report)), ("claims.json", report),
                              ("run.json", run), ("slsa.json", raw_claims[claims.SLSA]),
                              ("spdx.json", raw_claims[claims.SPDX])):
            write(directory / name, content)
        shutil.copytree(directory, self.audit_path(major).parent, dirs_exist_ok=True)

    def intent_path(self, major):
        return self.intent_dir / self.extension / str(major) / auth.INTENT_NAME

    def audit_path(self, major):
        return self.audit_dir / self.extension / str(major) / "audit.json"

    def make_signing_artifacts(self, major):
        src = self.sources[major]
        self.intents[major] = {
            **auth.FIXED_FIELDS, "extension_name": self.extension, "head_sha": MAIN, "reusable_pin_sha": PIN,
            "authentic_event": self.event, "run_id": RUN_ID, "run_attempt": 1,
            "run_invocation_uri": auth.run_uri(RUN_ID, 1), "actor_login": auth.OWNER,
            "extension_source_sha": EXTENSION_SOURCE, "publishing_allowed": False,
            "issue_comment_id": 123 if self.event == "issue_comment" else None,
            "upstream_tarball_sha256": k3.sha256(b"fixture tarball " + src["commit"].encode()),
        }
        artifact_path = self.artifacts / ARTIFACT_NAME / self.extension / str(major) / auth.INTENT_NAME
        artifact_path.parent.mkdir(parents=True)
        write(artifact_path, self.intents[major])
        shutil.copytree(self.artifacts / ARTIFACT_NAME, self.intent_dir, dirs_exist_ok=True)
        self.packages[major] = {
            "schemaVersion": 1, "buildMode": "release-attested",
            "package": {"name": self.extension, "platform": "windows", "architecture": "x64"},
            "upstream": {"repository": self.upstream, **{key: src[key] for key in ("ref", "version", "commit")}},
            "source": {"packagingRepository": k3.REPOSITORY, "packagingCommit": MAIN},
            "buildInfrastructure": {"repository": k3.REPOSITORY, "commit": PIN, "workflow": auth.REUSABLE},
            "postgresql": {"major": major, "testedVersion": f"{major}.1"},
            "workflowRun": {"id": RUN_ID, "attempt": 1, "url": auth.run_uri(RUN_ID, 1).rsplit("/attempts/", 1)[0],
                            "event": self.event, "ref": auth.REF},
        }
        self.zip_paths[major] = self.dist_dir / f"{self.extension}-{src['ref']}-pg{major}-windows-x64.zip"
        self.zip_and_audit(major)

    def verify(self, **overrides):
        inputs = {
            "extension": self.extension, "central_main_sha": MAIN, "reusable_pin_sha": PIN,
            "signing_run_id": RUN_ID, "expected_event": self.event, "raw_ticket_text": self.raw_ticket.decode(),
            "raw_inputs_bytes": self.raw_inputs, "issuance_policy": self.issuance, "dist_dir": self.dist_dir,
            "intent_dir": self.intent_dir, "audit_dir": self.audit_dir, "now": NOW,
            "central_api": self.central_api, "issuer_api": self.issuer_api,
            "ticket_base_sha": self.ticket_base if self.ticket_base != MAIN else None,
        }
        return k3.verify_central_k3_admission(**(inputs | overrides))

    def cli(self, output, **overrides):
        ticket_path, inputs_path, issuance_path = (self.root / name for name in ("ticket", "inputs", "issuance"))
        ticket_path.write_bytes(self.raw_ticket)
        inputs_path.write_bytes(self.raw_inputs)
        write(issuance_path, self.issuance)
        bin_dir = self.root / "bin"
        bin_dir.mkdir(exist_ok=True)
        fake_gh = bin_dir / "gh"
        fake_gh.write_text(
            f"#!{sys.executable}\n"
            "import json, os, sys\n"
            "from pathlib import Path\n"
            "argv = sys.argv[1:]\n"
            "assert argv[:5] == ['api', '--hostname', 'github.com', '--method', 'GET'] and len(argv) == 6\n"
            "assert 'GH_DEBUG' not in os.environ\n"
            "with open(os.environ['K3_TEST_GET_LOG'], 'a', encoding='utf-8') as log:\n"
            "    print(argv[-1], file=log)\n"
            "print(json.dumps(json.loads(Path(os.environ['K3_TEST_FACTS']).read_text())[argv[-1]]))\n",
            encoding="utf-8")
        fake_gh.chmod(0o755)
        facts = self.root / "facts.json"
        write(facts, self.central | self.issuer)
        self.gh_log = self.root / "gh-get.log"
        self.gh_log.unlink(missing_ok=True)
        args = {
            "extension": self.extension, "central-main-sha": MAIN, "reusable-pin-sha": PIN,
            "signing-run-id": RUN_ID, "expected-event": self.event, "now": TIMESTAMP, "ticket": ticket_path,
            "inputs": inputs_path, "issuance-policy": issuance_path, "dist-dir": self.dist_dir,
            "intent-dir": self.intent_dir, "audit-dir": self.audit_dir, "output": output,
        }
        if self.ticket_base != MAIN:
            args["ticket-base-sha"] = self.ticket_base
        return subprocess.run(
            [sys.executable, str(ROOT / k3.ENTRYPOINT),
             *(part for key, value in (args | overrides).items() for part in (f"--{key}", str(value)))],
            env=dict(os.environ, PATH=os.pathsep.join((str(bin_dir), os.environ["PATH"])),
                     K3_TEST_FACTS=str(facts), K3_TEST_GET_LOG=str(self.gh_log), PYTHONDONTWRITEBYTECODE="1"),
            capture_output=True, text=True, timeout=30, check=False)


class CentralK3Admission(unittest.TestCase):
    def fixture(self, **options):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        return Fixture(Path(temporary.name), **options)

    def reject(self, fixture, code, **arguments):
        with self.assertRaises(k3.Denied) as caught:
            fixture.verify(**arguments)
        self.assertEqual(caught.exception.code, code)

    def assert_schema(self, result):
        schema = load(k3.RESULT_SCHEMA)
        Draft202012Validator.check_schema(schema)
        Draft202012Validator(schema, format_checker=FormatChecker()).validate(result)

    def test_tc01_single_upstream_and_zip_schema(self):
        fixture = self.fixture()
        result = fixture.verify()
        self.assert_schema(result)
        self.assertEqual(result["status"], k3.STATUS)
        self.assertIs(result["publicationAuthorized"], False)
        self.assertIs(result["publishableReceipt"], False)
        self.assertEqual(result["admission"]["admittedMajors"], MAJORS)
        self.assertEqual(result["admission"]["verifiedMajors"], MAJORS)
        self.assertEqual([row["postgresqlMajor"] for row in result["zipResults"]], MAJORS)
        for row in result["zipResults"]:
            raw = fixture.zip_paths[row["postgresqlMajor"]].read_bytes()
            self.assertEqual(row["zipSha256"], k3.sha256(raw))
            self.assertEqual(row["zipSizeBytes"], len(raw))
            self.assertEqual(row["checks"], dict.fromkeys(k3.CHECKS, True))
        refs = result["canonicalReferences"]
        self.assertNotIn("ticketBaseAuthority", refs)
        self.assertEqual(fixture.central_calls[0], k3.MAIN_ENDPOINT)
        self.assertEqual(fixture.central_calls[-1], k3.MAIN_ENDPOINT)
        self.assertTrue(all(endpoint.endswith(f"?ref={MAIN}") for endpoint in fixture.central_calls[1:-1]))
        self.assertEqual(fixture.issuer_calls, list(fixture.issuer))
        for reference in refs.values():
            if "path" not in reference:
                continue
            files = fixture.central if reference["repository"] == k3.REPOSITORY else fixture.issuer
            endpoint = f"repos/{reference['repository']}/contents/{reference['path']}?ref={reference['ref']}"
            fetched = files[endpoint]
            self.assertEqual(reference["blobSha"], fetched["sha"])
            self.assertEqual(reference["contentSha256"], k3.sha256(base64.b64decode(fetched["content"])))
        bad = deepcopy(result)
        bad["zipResults"][0]["checks"]["signature"] = False
        self.assertFalse(Draft202012Validator(load(k3.RESULT_SCHEMA)).is_valid(bad))

    def test_tc02_per_series_upstream(self):
        fixture = self.fixture(extension="pgaudit", event="issue_comment")
        result = fixture.verify()
        self.assert_schema(result)
        self.assertEqual(result["principal"]["signingEvent"], "issue_comment")
        self.assertEqual(len({row["upstreamCommitSha"] for row in result["zipResults"]}), 5)
        for row in result["zipResults"]:
            major = row["postgresqlMajor"]
            source = fixture.sources[major]
            self.assertEqual((row["upstreamRef"], row["upstreamVersion"], row["upstreamCommitSha"]),
                             (source["ref"], source["version"], source["commit"]))
            self.assertEqual(row["upstreamTarballSha256"], fixture.intents[major]["upstream_tarball_sha256"])

    def test_tc03_explicit_candidate_base(self):
        fixture = self.fixture(ticket_base=BASE)
        self.reject(fixture, "K3_SHA_MISMATCH", ticket_base_sha=None)
        result = fixture.verify()
        self.assert_schema(result)
        refs = result["canonicalReferences"]
        self.assertEqual(refs["ticketBaseAuthority"]["ref"], BASE)
        self.assertEqual(refs["ticketBaseDeclaration"]["ref"], BASE)
        self.assertNotEqual(refs["ticketBaseDeclaration"]["blobSha"], refs["extensionDeclaration"]["blobSha"])
        self.assertEqual(result["shaBindings"]["manifestBlobSha"], refs["ticketBaseDeclaration"]["blobSha"])
        self.assertEqual(result["shaBindings"]["centralMainSha"], MAIN)
        self.assertEqual(result["shaBindings"]["ticketBaseSha"], BASE)

    def test_tc04_cli_pr_b5_artifact_layout_and_atomic_failure(self):
        fixture = self.fixture(ticket_base=BASE)
        # PR-B5 uploads the single shared intent tree and a flat evidence artifact per job.
        sibling = fixture.intent_dir / "pgaudit" / "15" / auth.INTENT_NAME
        sibling.parent.mkdir(parents=True)
        write(sibling, fixture.intents[15])
        caller = (ROOT / auth.CALLER).read_text(encoding="utf-8")
        for line in ('intent="intent/$EXTENSION/$PG_MAJOR/central-signed-main-intent.json"',
                     "--output-table verify-evidence/claims.json", "--output verify-evidence/audit.json",
                     "name: central-claims-${{ matrix.extension }}-pg${{ matrix.major }}", "path: verify-evidence/",
                     "name: central-signed-main-intent-nonpublishing", "path: intent"):
            self.assertIn(line, caller)
        for major in MAJORS:
            artifact = fixture.artifacts / f"central-claims-{fixture.extension}-pg{major}"
            self.assertEqual({p.name for p in artifact.iterdir()}, k3.AUDIT_FILES)
            self.assertEqual(fixture.audit_path(major).read_bytes(), (artifact / "audit.json").read_bytes())
        output = fixture.root / "result.json"
        success = fixture.cli(output)
        self.assertEqual((success.returncode, success.stderr), (0, ""))
        self.assert_schema(load(output))
        self.assertEqual(load(output), fixture.verify())
        self.assertEqual(fixture.gh_log.read_text().splitlines(),
                         fixture.central_calls[:4] + fixture.issuer_calls + fixture.central_calls[4:])
        original = output.read_bytes()
        failed = fixture.cli(output, **{"audit-dir": fixture.artifacts})
        self.assertEqual(failed.returncode, 1)
        self.assertEqual(json.loads(failed.stderr), {"error_code": "K3_SIGNING_BINDING_MISMATCH"})
        self.assertEqual(output.read_bytes(), original)
        output.unlink()
        failed = fixture.cli(output, **{"signing-run-attempt": 2})
        self.assertEqual(failed.returncode, 1)
        self.assertEqual(json.loads(failed.stderr), {"error_code": "K3_SIGNING_BINDING_MISMATCH"})
        self.assertFalse(output.exists())
        link = fixture.root / "unsafe-output.json"
        link.symlink_to(fixture.root / "untouched.json")
        failed = fixture.cli(link)
        self.assertEqual(failed.returncode, 1)
        self.assertEqual(json.loads(failed.stderr), {"error_code": "K3_OUTPUT_INVALID"})
        self.assertTrue(link.is_symlink())
        self.assertFalse(link.exists())
        self.assertFalse(list(fixture.root.glob(".unsafe-output.json.*")))

    def test_tc05_extension_and_target_swap(self):
        target = "K3_TARGET_EXTENSION_MISMATCH"
        for extension in ("pgaudit", "pg_bigm_extra"):
            with self.subTest(case="NK-01/NK-02", extension=extension):
                fixture = self.fixture()
                branch = f"auto-candidate/{extension}/{CANDIDATE_ID}"
                fixture.inputs["plan"].update(extension=extension, branch=branch)
                fixture.inputs["centralScope"] = k3.local_auth_central.central_scope(extension, branch)
                fixture.resign()
                self.reject(fixture, target)
        fixture = self.fixture()
        fixture.inputs["plan"]["branch"] = f"auto-candidate/pgaudit/{CANDIDATE_ID}"
        fixture.resign()
        self.reject(fixture, target)
        fixture = self.fixture()
        fixture.fleet["entries"].append(dict(fixture.fleet["entries"][-1], repository="pgextwin/PG_BIGM"))
        fixture.set_central(k3.FLEET_PATH, fixture.fleet)
        self.reject(fixture, target)
        self.reject(fixture, target, extension="con")
        for kind in ("intent", "audit", "filename", "metadata"):
            with self.subTest(case="NK-03", kind=kind):
                fixture = self.fixture()
                if kind == "intent":
                    write(fixture.intent_path(15), dict(fixture.intents[15], extension_name="pg_permissions"))
                    expected = "K3_SIGNING_BINDING_MISMATCH"
                elif kind == "audit":
                    path = fixture.audit_path(15)
                    report = load(path)
                    report["verification"]["intent"]["extension_name"] = "pg_permissions"
                    write(path, report)
                    expected = "K3_SIGNING_BINDING_MISMATCH"
                elif kind == "filename":
                    path = fixture.zip_paths[15]
                    path.rename(path.with_name(path.name.replace("pg_bigm", "pg_permissions", 1)))
                    expected = "K3_ZIP_MISSING_OR_EXTRA"
                else:
                    fixture.packages[15]["package"]["name"] = "pg_permissions"
                    fixture.zip_and_audit(15)
                    expected = "K3_ZIP_METADATA_MISMATCH"
                self.reject(fixture, expected)
        fixture = self.fixture()
        fixture.fleet["entries"] = [row for row in fixture.fleet["entries"]
                                    if row["repository"] != "pgextwin/pg_bigm"]
        fixture.set_central(k3.FLEET_PATH, fixture.fleet)
        self.reject(fixture, "K3_EXTENSION_NOT_ADMITTED")
        fixture = self.fixture(ticket_base=BASE)
        fixture.set_central(fixture.manifest, dict(fixture.declaration, name="pgaudit"))
        self.reject(fixture, "K3_DECLARATION_INVALID")

    def test_tc06_admission_series_eol_and_zip_set(self):
        fixture = self.fixture()
        fixture.admission["pg19OptIn"].remove(fixture.extension)
        fixture.set_central(k3.ADMISSION_PATH, fixture.admission)
        self.reject(fixture, "K3_PG_SERIES_NOT_ADMITTED")
        for major, code in ((14, "K3_PG_SERIES_EOL"), (20, "K3_PG_SERIES_NOT_ADMITTED")):
            with self.subTest(case="NK-06", major=major):
                fixture = self.fixture()
                fixture.inputs["sources"].append(dict(fixture.inputs["sources"][0], major=major))
                fixture.resign()
                self.reject(fixture, code)
        fixture = self.fixture(ticket_base=BASE)
        fixture.declaration["postgresql"]["majors"] = [14]
        fixture.set_central(fixture.manifest, fixture.declaration)
        self.reject(fixture, "K3_PG_SERIES_EOL")
        for rows in ([], MAJORS[:-1], [*MAJORS, 15]):
            with self.subTest(case="NK-07", rows=rows):
                fixture = self.fixture()
                fixture.inputs["sources"] = [fixture.sources[major] for major in rows]
                fixture.resign()
                self.reject(fixture, "K3_PG_SERIES_MISMATCH")
        for missing in (True, False):
            fixture = self.fixture()
            path = fixture.zip_paths[15]
            if missing:
                path.unlink()
            else:
                shutil.copyfile(path, fixture.dist_dir / "extra.zip")
            self.reject(fixture, "K3_ZIP_MISSING_OR_EXTRA")
        fixture = self.fixture()
        fixture.packages[15]["postgresql"]["major"] = 16
        fixture.zip_and_audit(15)
        self.reject(fixture, "K3_ZIP_METADATA_MISMATCH")

    def test_tc07_candidate_only_nonpublishing_and_no_j05(self):
        for operation in ("requalify", "publish"):
            with self.subTest(case="NK-09", operation=operation):
                fixture = self.fixture()
                fixture.resign(operation=operation)
                self.reject(fixture, "K3_OPERATION_NOT_ALLOWED")
                fixture = self.fixture()
                fixture.inputs["operation"] = operation
                fixture.resign()
                self.reject(fixture, "K3_OPERATION_NOT_ALLOWED")
                fixture = self.fixture()
                fixture.claim["operation"] = operation
                fixture.set_claim()
                self.reject(fixture, "K3_CLAIM_INVALID")
        fixture = self.fixture()
        fixture.set_central(k3.AUTHORITY_PATH, dict(fixture.authority, publication=True))
        self.reject(fixture, "K3_PUBLICATION_FORBIDDEN")
        fixture = self.fixture()
        fixture.inputs["centralScope"]["publication"] = True
        fixture.resign()
        self.reject(fixture, "K3_PUBLICATION_FORBIDDEN")
        for path, field in ((Fixture.intent_path, "publishing_allowed"), (Fixture.audit_path, "publishing_allowed")):
            fixture = self.fixture()
            evidence = path(fixture, 15)
            write(evidence, load(evidence) | {field: True})
            self.reject(fixture, "K3_SIGNING_BINDING_MISMATCH")
        for injected in (k3.AUTHORITY_PATH, "README.md", "extensions/pgaudit/extension.json"):
            with self.subTest(case="NK-11", path=injected):
                fixture = self.fixture()
                fixture.inputs["centralScope"]["allowedPaths"].append(injected)
                fixture.resign()
                self.reject(fixture, "K3_TARGET_EXTENSION_MISMATCH")
        fixture = self.fixture()
        fixture.authority["boundaries"]["admissionInferred"] = True
        fixture.set_central(k3.AUTHORITY_PATH, fixture.authority)
        self.reject(fixture, "K3_J05_FORBIDDEN")
        fixture = self.fixture(ticket_base=BASE)
        fixture.set_central(fixture.manifest, dict(fixture.declaration, j05=True))
        self.reject(fixture, "K3_J05_FORBIDDEN")
        fixture = self.fixture()
        fixture.inputs["plan"]["j05"] = True
        fixture.resign()
        self.reject(fixture, "K3_J05_FORBIDDEN")

    def test_tc08_authority_ticket_and_claim_windows(self):
        for field, stamp in (("delegationEndsAt", TIMESTAMP),
                             ("delegationStartsAt", "2026-12-06T15:41:00Z"),
                             ("delegationStartsAt", None), ("delegationEndsAt", None)):
            with self.subTest(case="NK-13", field=field, value=stamp):
                fixture = self.fixture()
                if stamp is None:
                    del fixture.authority[field]
                else:
                    fixture.authority[field] = stamp
                fixture.set_central(k3.AUTHORITY_PATH, fixture.authority)
                self.reject(fixture, "K3_AUTHORITY_EXPIRED_OR_OUTSIDE_WINDOW")
                self.assertEqual(fixture.issuer_calls, [])
        for changes in (
            {"expiresAt": TIMESTAMP},
            {"notBefore": "2026-12-06T15:41:01Z"},
            {"expiresAt": "2026-12-06T15:45:01Z"},
            {"notBefore": "2026-12-06T15:29:59Z"},
            {"notBefore": "2026-12-06T15:45:00Z"},
            {"expiresAt": "2026-12-06T15:29:59Z"},
        ):
            with self.subTest(case="NK-14/NK-15", changes=changes):
                fixture = self.fixture()
                fixture.resign(**changes)
                self.reject(fixture, "K3_TICKET_EXPIRED_OR_INVALID_WINDOW")
                self.assertEqual(fixture.issuer_calls, [])
        for recorded in ("2026-12-06T15:29:59Z", "2026-12-06T15:45:00Z"):
            fixture = self.fixture()
            fixture.claim["recordedAt"] = recorded
            fixture.set_claim()
            self.reject(fixture, "K3_CLAIM_INVALID")
        fixture = self.fixture()
        for bad_now in (NOW.replace(tzinfo=None), NOW.astimezone(timezone(timedelta(hours=1)))):
            self.reject(fixture, "K3_INVALID_CLOCK", now=bad_now)
        self.assertEqual(fixture.central_calls, [])

    def test_tc09_ed25519_and_canonical_ticket(self):
        fixture = self.fixture()
        good = bytes.fromhex(fixture.ticket["signature"])
        other_seed = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
        with patch.dict(rfc["test_only_sign"].__globals__, TEST_ONLY_RFC_SEED=other_seed):
            other = rfc["test_only_sign"](canonical({k: v for k, v in fixture.ticket.items() if k != "signature"}))
        for signature in (bytes([good[0] ^ 1]) + good[1:], other,
                          good[:32] + k3.ticket_verifier._L.to_bytes(32, "little"),
                          b"\x01" + bytes(31) + good[32:], bytes(32) + good[32:]):
            with self.subTest(case="NK-17", signature=signature.hex()):
                fixture.ticket["signature"] = signature.hex()
                fixture.set_ticket_bytes()
                self.reject(fixture, "K3_SIGNATURE_INVALID")
        fixture.ticket["signature"] = good.hex()
        fixture.ticket["repositoryId"] += 1
        fixture.set_ticket_bytes()
        self.reject(fixture, "K3_SIGNATURE_INVALID")
        fixture.ticket["repositoryId"] -= 1
        fixture.set_ticket_bytes()
        self.reject(fixture, "K3_SIGNATURE_INVALID", raw_ticket_text=fixture.raw_ticket.decode() + "\n")
        noncanonical = json.dumps(dict(reversed(list(fixture.ticket.items()))), separators=(",", ":"))
        self.reject(fixture, "K3_SIGNATURE_INVALID", raw_ticket_text=noncanonical)
        fixture.resign(issuerKeyId="other-key")
        self.reject(fixture, "K3_AUTHORITY_INVALID")

    def test_tc10_claim_ref_file_and_issuer_run(self):
        rejected = "K3_CLAIM_INVALID"
        for issue in ("missing", "ref-sha", "blob-sha", "ticket-sha"):
            with self.subTest(case="NK-19", issue=issue):
                fixture = self.fixture()
                if issue == "missing":
                    del fixture.issuer[fixture.claim_ref]
                elif issue == "ref-sha":
                    fixture.issuer[fixture.claim_ref]["object"]["sha"] = "0" * 40
                elif issue == "blob-sha":
                    fixture.issuer[fixture.claim_endpoint]["sha"] = "0" * 40
                else:
                    fixture.claim["ticketSha256"] = "0" * 64
                    fixture.set_claim()
                self.reject(fixture, rejected)
        for field, value in (("conclusion", "failure"), ("status", "in_progress"), ("run_attempt", 2),
                             ("event", "schedule"), ("path", ".github/workflows/other.yml"),
                             ("workflow_id", 1)):
            with self.subTest(case="NK-20", field=field):
                fixture = self.fixture()
                fixture.issuer_run[field] = value
                self.reject(fixture, rejected)
        fixture = self.fixture()
        fixture.issuance["workflowId"] += 1
        self.reject(fixture, "K3_ISSUANCE_POLICY_INVALID")
        self.assertEqual(fixture.central_calls, [])

    def test_tc11_four_ticket_shas(self):
        for field in ("policySha", "centralMainSha", "targetMainSha", "verifierSha"):
            with self.subTest(case="NK-21", field=field):
                fixture = self.fixture()
                fixture.resign(**{field: BASE})
                self.reject(fixture, "K3_SHA_MISMATCH")

    def test_tc12_manifest_blob(self):
        fixture = self.fixture()
        fixture.resign(manifestBlob="0" * 40)
        self.reject(fixture, "K3_SHA_MISMATCH")
        fixture = self.fixture(ticket_base=BASE)
        fixture.resign(manifestBlob=fixture.central[fixture.content_endpoint(fixture.manifest)]["sha"])
        self.reject(fixture, "K3_SHA_MISMATCH")

    def test_tc13_signed_input_and_upstream_pins(self):
        for field in ("inputsSha256", "upstreamSourcesSha256"):
            with self.subTest(case="NK-23", field=field):
                fixture = self.fixture()
                fixture.resign(**{field: "0" * 64})
                self.reject(fixture, "K3_SHA_MISMATCH")
        for extension in ("pg_bigm", "pgaudit"):
            fixture = self.fixture(extension=extension)
            fixture.inputs["sources"][0]["commit"] = "0" * 40
            fixture.resign()
            self.reject(fixture, "K3_SHA_MISMATCH")

    def test_tc14_signing_pin_run_and_zip_integrity(self):
        code = "K3_SIGNING_BINDING_MISMATCH"
        fixture = self.fixture()
        self.reject(fixture, "K3_SIGNING_PIN_MISMATCH", reusable_pin_sha=BASE)
        fixture.set_central_raw(auth.CALLER, b"    uses: untrusted/workflow@main\n")
        self.reject(fixture, "K3_SIGNING_PIN_MISMATCH")
        for field, value in (("head_sha", BASE), ("reusable_pin_sha", BASE),
                             ("extension_source_sha", BASE), ("run_id", RUN_ID + 1), ("run_attempt", 2),
                             ("upstream_tarball_sha256", "0" * 64)):
            with self.subTest(case="NK-24", field=field):
                fixture = self.fixture()
                write(fixture.intent_path(16), dict(fixture.intents[16], **{field: value}))
                self.reject(fixture, code)
        for field, value in (("head_sha", BASE), ("path", ".github/workflows/build-extension-attested.yml"),
                             ("id", RUN_ID + 1), ("run_attempt", 2), ("referenced_workflows", [{"sha": BASE}])):
            fixture = self.fixture()
            path = fixture.audit_path(15)
            report = load(path)
            report["run"][field] = value
            write(path, report)
            self.reject(fixture, code)
        fixture = self.fixture()
        fixture.audit_path(15).with_name("unrecognized.json").touch()
        self.reject(fixture, code)
        fixture = self.fixture()
        fixture.intent_path(20).parent.mkdir()
        self.reject(fixture, code)
        fixture = self.fixture()
        path = fixture.audit_path(15)
        original = path.rename(fixture.root / "original.json")
        path.symlink_to(original)
        self.reject(fixture, code)
        fixture = self.fixture()
        path = fixture.zip_paths[15]
        raw = path.read_bytes()
        path.write_bytes(raw[:10] + bytes([raw[10] ^ 1]) + raw[11:])
        self.reject(fixture, "K3_SHA_MISMATCH")
        fixture = self.fixture()
        path = fixture.zip_paths[15]
        target = path.rename(path.with_suffix(".other"))
        path.symlink_to(target)
        self.reject(fixture, "K3_ZIP_MISSING_OR_EXTRA")
        fixture = self.fixture()
        path = fixture.zip_paths[15]
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("PACKAGE-INFO.json", canonical(fixture.packages[15]))
            archive.writestr(auth.INTENT_NAME, canonical(fixture.intents[15]))
        raw = bytearray(path.read_bytes())
        # The first deflate block starts after the fixed local header and filename.
        raw[30 + len("PACKAGE-INFO.json")] = 0x07  # reserved deflate block type
        path.write_bytes(raw)
        audit_path = fixture.audit_path(15)
        report = load(audit_path)
        verification = report["verification"]
        verification["subject"]["digest"]["sha256"] = k3.sha256(raw)
        for rows in verification["claims"].values():
            rows[16]["expected"] = [verification["subject"]]
        write(audit_path, report)
        self.reject(fixture, "K3_ZIP_METADATA_MISMATCH")
        fixture = self.fixture()
        original_check = k3.verify_zip_metadata

        def mutate_after_check(path, *args):
            original_check(path, *args)
            path.write_bytes(path.read_bytes() + b"tampered")

        with patch.object(k3, "verify_zip_metadata", side_effect=mutate_after_check):
            self.reject(fixture, "K3_SHA_MISMATCH")

    def test_tc15_authority_absent_or_unreadable(self):
        for key in ("missing", "non-object", "blob", "json"):
            with self.subTest(case="NK-26", issue=key):
                fixture = self.fixture()
                endpoint = fixture.content_endpoint(k3.AUTHORITY_PATH)
                if key == "missing":
                    del fixture.central[endpoint]
                elif key == "non-object":
                    fixture.set_central(k3.AUTHORITY_PATH, [])
                elif key == "blob":
                    fixture.central[endpoint]["sha"] = BASE
                else:
                    fixture.set_central_raw(k3.AUTHORITY_PATH, b"{")
                self.reject(fixture, "K3_AUTHORITY_ABSENT")
                self.assertEqual(fixture.issuer_calls, [])
        fixture = self.fixture(ticket_base=BASE)
        del fixture.central[fixture.content_endpoint(k3.AUTHORITY_PATH, BASE)]
        self.reject(fixture, "K3_AUTHORITY_ABSENT")
        self.assertEqual(fixture.issuer_calls, [])

    def test_tc16_deny_has_priority_and_never_contacts_issuer(self):
        for changes, code in (
            ({"mode": "DENY", "publication": True}, "K3_AUTHORITY_DENY_MODE"),
            ({"mode": "OBSERVE"}, "K3_AUTHORITY_MODE_INVALID"),
            ({"issuerPublicKey": None}, "K3_AUTHORITY_INVALID"),
            ({"schemaVersion": True}, "K3_AUTHORITY_INVALID"),
            ({"unknown": False}, "K3_AUTHORITY_INVALID"),
        ):
            with self.subTest(case="NK-27", changes=changes):
                fixture = self.fixture(ticket_base=BASE)
                fixture.set_central(k3.AUTHORITY_PATH, fixture.authority | changes)
                self.reject(fixture, code, raw_ticket_text="invalid")
                self.assertEqual(fixture.issuer_calls, [])
                self.assertEqual(fixture.central_calls, [k3.MAIN_ENDPOINT, fixture.content_endpoint(k3.AUTHORITY_PATH)])

    def test_tc17_current_epoch_overrides_historical_ticket(self):
        for base, revoked in ((MAIN, []), (MAIN, [1, 2, 3]), (BASE, [1, 2, 3])):
            with self.subTest(case="NK-28", base=base, revoked=revoked):
                fixture = self.fixture(ticket_base=base)
                fixture.set_central(k3.AUTHORITY_PATH, dict(fixture.authority, policyEpoch=4,
                                                          revokedPolicyEpochs=revoked))
                code = "K3_AUTHORITY_EPOCH_REVOKED" if revoked else "K3_AUTHORITY_EPOCH_MISMATCH"
                self.reject(fixture, code)
                self.assertEqual(fixture.issuer_calls, [])
        # Historical Epoch 2 ticket against current Epoch 3 authority fails closed before any issuer call.
        for base in (MAIN, BASE):
            with self.subTest(case="NK-28-epoch2", base=base):
                fixture = self.fixture(ticket_base=base)
                fixture.resign(policyEpoch=2)
                self.reject(fixture, "K3_AUTHORITY_EPOCH_REVOKED")
                self.assertEqual(fixture.issuer_calls, [])

    def test_tc18_protected_anchor_drift_and_endpoint_allowlists(self):
        fixture = self.fixture()
        fixture.central[k3.MAIN_ENDPOINT]["protected"] = False
        self.reject(fixture, "K3_MAIN_NOT_PROTECTED")
        self.assertEqual(fixture.issuer_calls, [])
        for drift in ({"commit": {"sha": BASE}}, {"protected": False}):
            fixture = self.fixture()

            def drifted(endpoint):
                value = fixture.central_api(endpoint)
                if endpoint == k3.MAIN_ENDPOINT and fixture.central_calls.count(endpoint) == 2:
                    return value | drift
                return value

            self.reject(fixture, "K3_PROTECTED_MAIN_DRIFT", central_api=drifted)
        with patch.object(k3.subprocess, "run") as run:
            for endpoint in (
                f"{k3.CENTRAL_API}/contents/{k3.AUTHORITY_PATH}?ref=main",
                f"{k3.CENTRAL_API}/contents/extensions/con/extension.json?ref={MAIN}",
                f"{k3.CENTRAL_API}/contents/{k3.AUTHORITY_PATH}?ref={MAIN}&other=1",
                f"{k3.CENTRAL_API}/actions/runs/{RUN_ID}",
                f"https://github.com/{k3.MAIN_ENDPOINT}",
            ):
                with self.subTest(case="NK-29", endpoint=endpoint):
                    with self.assertRaisesRegex(k3.Denied, "^K3_ENDPOINT_DENIED$"):
                        k3.github_get(endpoint)
            with self.assertRaisesRegex(k3.ticket_verifier.TicketRejected, "^LIVE_ENDPOINT_DENIED$"):
                k3.live.github_get(f"{ISSUER_PREFIX}/contents/claim.json?ref=main")
            run.assert_not_called()

    def test_tc19a_pre_b9_epoch_1_authority_is_rejected(self):
        for prior_epoch, prior_revoked in ((1, []), (2, [1])):
            with self.subTest(prior_epoch=prior_epoch):
                fixture = self.fixture()
                prior = dict(fixture.authority, policyEpoch=prior_epoch, revokedPolicyEpochs=prior_revoked)
                fixture.set_central(k3.AUTHORITY_PATH, prior)
                self.reject(fixture, "K3_AUTHORITY_EPOCH_MISMATCH")
                self.assertEqual(fixture.issuer_calls, [])
                fixture = self.fixture()
                fixture.resign(policyEpoch=prior_epoch)
                self.reject(fixture, "K3_AUTHORITY_EPOCH_REVOKED")
                self.assertEqual(fixture.issuer_calls, [])

    def test_tc19b_checked_in_post_b9_authority_admits_real_fleet(self):
        real_authority = load(ROOT / k3.AUTHORITY_PATH)
        real_fleet = load(ROOT / k3.FLEET_PATH)
        self.assertEqual(real_authority["policyEpoch"], 3)
        self.assertEqual(real_authority["revokedPolicyEpochs"], [1, 2])
        self.assertNotIn(k3.REPOSITORY, {row["repository"] for row in real_fleet["entries"]})
        repositories, registered = k3.resolve_target_set(real_authority, real_fleet, "pg_bigm")
        self.assertIn(k3.REPOSITORY, repositories)
        self.assertEqual(len(registered), 53)
        self.assertNotIn("build", registered)
        with self.assertRaises(k3.Denied) as caught:
            k3.resolve_target_set(real_authority, real_fleet, "unregistered_ext")
        self.assertEqual(caught.exception.code, "K3_EXTENSION_NOT_ADMITTED")
        # End-to-end K3 verification succeeds against the real fleet (no pgextwin/build row) without REPO_NOT_IN_FLEET.
        fixture = self.fixture()
        fixture.set_central_raw(k3.FLEET_PATH, (ROOT / k3.FLEET_PATH).read_bytes())
        fixture.set_central_raw(k3.ADMISSION_PATH, (ROOT / k3.ADMISSION_PATH).read_bytes())
        result = fixture.verify()
        self.assert_schema(result)
        self.assertEqual(result["status"], k3.STATUS)
        self.assertEqual(result["principal"]["policyEpoch"], 3)

    def test_tc20_legacy_admission_does_not_verify_k3(self):
        for case, expected in (
            ("authority absent", "K3_AUTHORITY_ABSENT"), ("authority denied", "K3_AUTHORITY_DENY_MODE"),
            ("ticket expired", "K3_TICKET_EXPIRED_OR_INVALID_WINDOW"), ("signature broken", "K3_SIGNATURE_INVALID"),
            ("claim absent", "K3_CLAIM_INVALID"), ("epoch revoked", "K3_AUTHORITY_EPOCH_REVOKED"),
        ):
            with self.subTest(case="NK-30", failure=case):
                fixture = self.fixture()
                if case == "authority absent":
                    del fixture.central[fixture.content_endpoint(k3.AUTHORITY_PATH)]
                elif case == "authority denied":
                    fixture.set_central(k3.AUTHORITY_PATH, dict(fixture.authority, mode="DENY"))
                elif case == "ticket expired":
                    fixture.resign(expiresAt=TIMESTAMP)
                elif case == "signature broken":
                    fixture.ticket["signature"] = "0" * 128
                    fixture.set_ticket_bytes()
                elif case == "claim absent":
                    del fixture.issuer[fixture.claim_ref]
                else:
                    fixture.set_central(k3.AUTHORITY_PATH, dict(fixture.authority, revokedPolicyEpochs=[1, 2, 3]))
                self.assertEqual(legacy.protected_admission(
                    lambda endpoint: fixture.central_api(f"{k3.CENTRAL_API}/{endpoint}")),
                    identity.parse_admission(canonical(fixture.admission)))
                self.reject(fixture, expected)

    def test_tc21_p5_and_ci_router(self):
        paths = [k3.ENTRYPOINT, "schema/central-k3-admission-result.schema.json"]
        for path in paths:
            self.assertEqual(k3.local_auth_central.classify_central_path(path), ("P5", None))
        smoke = router.PILOT_SMOKE_EXTENSIONS
        result = router.route_changes([{"filename": path, "status": "added"} for path in paths],
                                      registered=router.registered_extensions(), smoke=smoke)
        self.assertEqual(result["targets"], sorted(smoke))
        self.assertEqual(result["resolver_conclusion"], "success")

    def test_tc22_github_contents_integrity(self):
        for corruption in ({"sha": BASE}, {"content": "%%%invalid"}, {"size": 1}, {"size": None},
                           {"type": "symlink"}, {"target": "file.json"}, {"path": "file.json"},
                           b'{"schemaVersion":1,"schemaVersion":1}', b'{"schemaVersion":NaN}',
                           b'{"schemaVersion":1e999}'):
            with self.subTest(corruption=corruption):
                fixture = self.fixture()
                if isinstance(corruption, dict):
                    fixture.central[fixture.content_endpoint(k3.AUTHORITY_PATH)].update(corruption)
                else:
                    fixture.set_central_raw(k3.AUTHORITY_PATH, corruption)
                self.reject(fixture, "K3_AUTHORITY_ABSENT")
                self.assertEqual(fixture.issuer_calls, [])

    def test_tc23_rate_limits_central_scope_unit_required(self):
        real_authority = load(ROOT / k3.AUTHORITY_PATH)
        self.assertEqual(real_authority["rateLimits"], k3.RATE_LIMITS)
        self.assertEqual(real_authority["rateLimits"]["centralScopeUnit"], "extension")
        missing_unit = {k: v for k, v in real_authority["rateLimits"].items() if k != "centralScopeUnit"}
        for bad_rates in (
            missing_unit,
            dict(real_authority["rateLimits"], centralScopeUnit="repository"),
            dict(real_authority["rateLimits"], centralScopeUnit=None),
            dict(real_authority["rateLimits"], maxUnresolvedCandidatesPerRepository=2),
            dict(real_authority["rateLimits"], maxUnresolvedCandidatesPerRepository=True),
            dict(real_authority["rateLimits"], candidateAuthorizationsPerRepositoryPer15Minutes=2),
            dict(real_authority["rateLimits"], candidateAuthorizationsPerRepositoryPerHour=5),
            dict(real_authority["rateLimits"], extra=1),
        ):
            with self.subTest(rateLimits=bad_rates):
                fixture = self.fixture()
                fixture.set_central(k3.AUTHORITY_PATH, dict(fixture.authority, rateLimits=bad_rates))
                self.reject(fixture, "K3_AUTHORITY_INVALID")
                self.assertEqual(fixture.issuer_calls, [])


    def make_path_b_fixture(self, *, extension="pg_permissions", event="issue_comment",
                            comment_id=555123, ticket_base=MAIN):
        fixture = self.fixture(extension=extension, event=event, ticket_base=ticket_base)
        anchor_commit = "9" * 40
        anchor = {
            "kind": k3.local_auth_central.INITIAL_ANCHOR_KIND,
            "issueNumber": k3.local_auth_central.INITIAL_ANCHOR_ISSUE,
            "commentId": comment_id,
            "actorLogin": k3.local_auth_central.INITIAL_ANCHOR_OWNER,
            "actorId": k3.local_auth_central.INITIAL_ANCHOR_OWNER_ID,
            "createdAt": "2026-12-06T15:25:00Z",
            "command": k3.local_auth_central.initial_command(extension, ticket_base),
        }
        fixture.inputs = {
            "operation": "candidate",
            "issuanceMode": k3.local_auth_central.INITIAL_ISSUANCE_MODE,
            "repository": k3.REPOSITORY,
            "extension": extension,
            "targetMainSha": ticket_base,
            "initialAnchor": anchor,
            "sources": list(fixture.sources.values()),
            "centralScope": k3.local_auth_central.central_initial_scope(extension),
        }
        fixture.anchor_doc = {
            "mode": k3.local_auth_central.INITIAL_ISSUANCE_MODE,
            "repository": k3.REPOSITORY,
            "extension": extension,
            "targetMainSha": ticket_base,
            "ownerCommentId": comment_id,
            "commentCreatedAt": anchor["createdAt"],
            "policyEpoch": fixture.authority["policyEpoch"],
            "issuerRepository": k3.live.ISSUER_REPOSITORY,
            "issuerRunId": str(fixture.issuance["runId"]),
            "issuerRunAttempt": "1",
            "recordedAt": "2026-12-06T15:29:55Z",
        }
        fixture.anchor_commit = anchor_commit
        fixture.comment_id = comment_id
        prefix = f"repos/{k3.live.ISSUER_REPOSITORY}"
        fixture.issuer[f"{prefix}/git/ref/initial-anchors/{comment_id}"] = {
            "ref": f"refs/initial-anchors/{comment_id}",
            "object": {"type": "commit", "sha": anchor_commit},
        }
        fixture.issuer[f"{prefix}/contents/anchor.json?ref={anchor_commit}"] = contents(
            "anchor.json", k3.ticket_verifier.canonical_json(fixture.anchor_doc))
        fixture.resign()
        return fixture

    def test_tc26_path_b_initial_central_single_and_per_series_with_cli_and_schema(self):
        for ext in ("pg_permissions", "pgaudit"):
            with self.subTest(extension=ext):
                fixture = self.make_path_b_fixture(extension=ext)
                result = fixture.verify()
                self.assert_schema(result)
                self.assertEqual(result["status"], k3.STATUS)
                self.assertIs(result["verified"], True)
                self.assertIs(result["publicationAuthorized"], False)
                self.assertEqual(result["admission"]["issuanceMode"], "initial-central")
                self.assertEqual(result["admission"]["initialAnchor"]["commentId"], fixture.comment_id)
                self.assertEqual(result["admission"]["initialAnchor"]["anchorCommitSha"], fixture.anchor_commit)
                self.assertNotIn("branch", result["admission"])
                self.assertNotIn("candidateId", result["admission"])
                self.assertNotIn("consumerRunId", result["admission"])
                self.assertEqual(result["canonicalReferences"]["issuerInitialAnchorRef"]["commitSha"],
                                 fixture.anchor_commit)
                self.assertEqual(result["canonicalReferences"]["issuerInitialAnchorFile"]["path"], "anchor.json")
                if ext == "pg_permissions":
                    output = fixture.root / "path-b-result.json"
                    cli_run = fixture.cli(output)
                    self.assertEqual((cli_run.returncode, cli_run.stderr), (0, ""))
                    self.assertEqual(load(output), result)

    def test_tc27_path_b_initial_central_negative_bindings_and_anchor_tampering(self):
        prefix = f"repos/{k3.live.ISSUER_REPOSITORY}"
        # Missing initial-anchor ref in issuer repo
        fixture = self.make_path_b_fixture()
        del fixture.issuer[f"{prefix}/git/ref/initial-anchors/{fixture.comment_id}"]
        self.reject(fixture, "K3_CLAIM_INVALID")

        # Tampered anchor.json fields in issuer repo
        for field, bad_val in (
            ("issuerRunId", "999999"),
            ("ownerCommentId", 999999),
            ("extension", "pg_bigm"),
            ("targetMainSha", "0" * 40),
            ("policyEpoch", 1),
            ("mode", "fleet-candidate"),
            ("commentCreatedAt", "2026-12-06T23:00:00Z"),
        ):
            with self.subTest(anchor_field=field):
                fixture = self.make_path_b_fixture()
                bad_doc = dict(fixture.anchor_doc, **{field: bad_val})
                fixture.issuer[f"{prefix}/contents/anchor.json?ref={fixture.anchor_commit}"] = contents(
                    "anchor.json", k3.ticket_verifier.canonical_json(bad_doc))
                self.reject(fixture, "K3_CLAIM_INVALID")

        # Stale owner comment (> 15 min before ticket issuedAt)
        fixture = self.make_path_b_fixture()
        stale_ts = "2026-12-06T15:00:00Z"
        fixture.inputs["initialAnchor"]["createdAt"] = stale_ts
        fixture.anchor_doc["commentCreatedAt"] = stale_ts
        fixture.issuer[f"{prefix}/contents/anchor.json?ref={fixture.anchor_commit}"] = contents(
            "anchor.json", k3.ticket_verifier.canonical_json(fixture.anchor_doc))
        fixture.resign()
        self.reject(fixture, "K3_CLAIM_INVALID")

        # Tampered inputs fields
        fixture = self.make_path_b_fixture()
        fixture.inputs["centralScope"]["publication"] = True
        fixture.resign()
        self.reject(fixture, "K3_PUBLICATION_FORBIDDEN")

        fixture = self.make_path_b_fixture()
        fixture.inputs["initialAnchor"]["actorId"] = 1
        fixture.resign()
        self.reject(fixture, "K3_TARGET_EXTENSION_MISMATCH")

        fixture = self.make_path_b_fixture()
        fixture.inputs["consumerRunId"] = 100
        fixture.resign()
        self.reject(fixture, "K3_TARGET_EXTENSION_MISMATCH")

    def test_tc28_schema_enforces_admission_and_canonical_references_coupling(self):
        path_a_result = self.fixture().verify()
        path_b_result = self.make_path_b_fixture().verify()
        self.assert_schema(path_a_result)
        self.assert_schema(path_b_result)

        anchor_ref = deepcopy(path_b_result["canonicalReferences"]["issuerInitialAnchorRef"])
        anchor_file = deepcopy(path_b_result["canonicalReferences"]["issuerInitialAnchorFile"])

        # Path A admission mixed with Path B canonicalReferences must be rejected
        for name, extra_refs in (
            ("path_a_with_both_anchor_refs", {
                "issuerInitialAnchorRef": anchor_ref,
                "issuerInitialAnchorFile": anchor_file,
            }),
            ("path_a_with_only_anchor_ref", {"issuerInitialAnchorRef": anchor_ref}),
            ("path_a_with_only_anchor_file", {"issuerInitialAnchorFile": anchor_file}),
        ):
            with self.subTest(case=name):
                mixed = deepcopy(path_a_result)
                mixed["canonicalReferences"].update(extra_refs)
                with self.assertRaises(ValidationError):
                    self.assert_schema(mixed)

        # Path B admission missing issuerInitialAnchorRef / issuerInitialAnchorFile must be rejected
        for name, drop_keys in (
            ("path_b_missing_both_anchor_refs", ("issuerInitialAnchorRef", "issuerInitialAnchorFile")),
            ("path_b_missing_anchor_ref", ("issuerInitialAnchorRef",)),
            ("path_b_missing_anchor_file", ("issuerInitialAnchorFile",)),
        ):
            with self.subTest(case=name):
                incomplete = deepcopy(path_b_result)
                for key in drop_keys:
                    del incomplete["canonicalReferences"][key]
                with self.assertRaises(ValidationError):
                    self.assert_schema(incomplete)

    def test_tc29_path_b_rejects_ticket_base_sha_mismatch(self):
        # F23-26 / PB-M1: Path B (initial-central) must require ticket_base_sha == central_main_sha.
        fixture = self.make_path_b_fixture(ticket_base=BASE)
        self.reject(fixture, "K3_SHA_MISMATCH")

    def test_repackaging_owner_anchor_prior_release_and_schema(self):
        fixture = self.fixture()
        fixture.enable_repackaging()
        result = fixture.verify()
        self.assert_schema(result)
        self.assertEqual(result["admission"]["repackaging"], fixture.inputs["repackaging"])
        self.assertEqual(result["admission"]["issuanceMode"], "central-repackaging")
        self.assertFalse(result["publicationAuthorized"])
        for key in ("issuerRepackagingAnchorRef", "issuerRepackagingAnchorFile"):
            incomplete = deepcopy(result)
            del incomplete["canonicalReferences"][key]
            with self.assertRaises(ValidationError):
                self.assert_schema(incomplete)
        extra = deepcopy(result)
        extra["admission"]["initialAnchor"] = result["admission"]["repackagingAnchor"]
        with self.assertRaises(ValidationError):
            self.assert_schema(extra)

        cli_output = fixture.root / "repackaging-k3.json"
        completed = fixture.cli(cli_output)
        self.assertEqual((completed.returncode, completed.stderr), (0, ""))
        self.assertEqual(load(cli_output), result)

    def test_repackaging_issuance_derives_bindings_and_rejects_ambiguous_absence(self):
        candidate = import_module("local-auth-candidate")
        fixture = self.fixture()
        fixture.enable_repackaging()
        release = fixture.inputs["repackaging"]
        marker = "https://api.github.com/"
        fixture.central[k3.CENTRAL_API] = {"id": 123, "full_name": k3.REPOSITORY,
                                          "default_branch": "main", "private": False}
        tags = f"{k3.CENTRAL_API}/git/matching-refs/tags/{fixture.extension}/"
        fixture.central[tags] = [fixture.central[fixture.prior_ref_endpoint]]
        release_path, ref_path = k3.local_auth_central.repackaging_tag_paths(release["newTag"])
        target = {release_path: 404, ref_path: 404}

        def fetch(url):
            self.assertTrue(url.startswith(marker))
            path = url.removeprefix(marker)
            if path in target:
                status = target[path]
                if status == 200:
                    return {"exists": True}
                raise candidate.candidate.WatchError("query refused") from HTTPError(url, status, "", {}, None)
            return fixture.central_api(path)

        arguments = (k3.REPOSITORY, MAIN, 555123, release["priorTag"], release["newTag"])
        options = {"extension": fixture.extension, "now": NOW, "fetch": fetch}
        with patch.object(candidate.candidate, "execute", return_value=MAIN), \
                patch.object(candidate, "versioned_sources", return_value=list(fixture.sources.values())) as sources:
            _, _, bindings, inputs, anchor = candidate.prepare_repackaging(*arguments, **options)
            self.assertEqual(json.loads(inputs), fixture.inputs)
            self.assertEqual(bindings["manifestBlob"], fixture.ticket["manifestBlob"])
            self.assertEqual(bindings["upstreamSourcesSha256"], fixture.ticket["upstreamSourcesSha256"])
            self.assertEqual({key: anchor[key] for key in release}, release)
            self.assertEqual(anchor["command"], fixture.inputs["repackagingAnchor"]["command"])
            sources.assert_called_once()
            with self.assertRaisesRegex(candidate.verifier.TicketRejected, "INITIAL_RELEASE_ALREADY_EXISTS"):
                candidate.prepare_initial(*arguments[:3], **options)
            for endpoint in target:
                with self.subTest(endpoint=endpoint):
                    target[endpoint] = 200
                    with self.assertRaisesRegex(candidate.verifier.TicketRejected, "REPACKAGING_TARGET_ALREADY_EXISTS"):
                        candidate.prepare_repackaging(*arguments, **options)
                    target[endpoint] = 403
                    with self.assertRaises(candidate.candidate.WatchError):
                        candidate.prepare_repackaging(*arguments, **options)
                    target[endpoint] = 404
            with self.assertRaisesRegex(candidate.verifier.TicketRejected, "REPACKAGING_ANCHOR_STALE"):
                candidate.prepare_repackaging(*arguments, **(options | {"now": NOW + timedelta(seconds=1)}))

    def test_repackaging_rejects_changed_binding_comment_or_prior(self):
        def change_anchor(fixture, **updates):
            fixture.issuer[fixture.anchor_endpoint] = contents(
                "anchor.json", canonical(fixture.anchor_doc | updates))

        def change_pin(fixture):
            prior = deepcopy(fixture.declaration)
            upstream = prior["upstream"]
            next(iter(upstream.get("perPostgresql", {"all": upstream}).values()))["commit"] = "0" * 40
            fixture.set_central(fixture.manifest, prior, sha=fixture.inputs["repackaging"]["priorCommitSha"])

        for description, mutate, code in (
            ("missing anchor", lambda f: f.issuer.pop(f.anchor_ref), "K3_CLAIM_INVALID"),
            ("cross-mode anchor", lambda f: change_anchor(f, mode="initial-central"), "K3_CLAIM_INVALID"),
            ("anchor tag", lambda f: change_anchor(f, newTag="other/v1.2-windows.3"), "K3_CLAIM_INVALID"),
            ("stale comment", lambda f: change_anchor(f, recordedAt="2026-12-06T15:59:00Z"), "K3_CLAIM_INVALID"),
            ("edited comment", lambda f: f.central[f.comment_endpoint].update(updated_at=TIMESTAMP),
             "K3_CLAIM_INVALID"),
            ("owner mismatch", lambda f: f.central[f.comment_endpoint]["user"].update(id=1), "K3_CLAIM_INVALID"),
            ("prior release missing", lambda f: f.central.pop(f.prior_release_endpoint), "K3_REPACKAGING_PRIOR_INVALID"),
            ("draft prior", lambda f: f.central[f.prior_release_endpoint].update(draft=True),
             "K3_REPACKAGING_PRIOR_INVALID"),
            ("prior id", lambda f: f.central[f.prior_release_endpoint].update(id=123), "K3_REPACKAGING_PRIOR_INVALID"),
            ("moved ref", lambda f: f.central[f.prior_ref_endpoint]["object"].update(sha=BASE),
             "K3_REPACKAGING_PRIOR_INVALID"),
            ("upstream pin", change_pin, "K3_REPACKAGING_PRIOR_INVALID"),
        ):
            with self.subTest(description=description):
                fixture = self.fixture()
                fixture.enable_repackaging()
                mutate(fixture)
                self.reject(fixture, code)

        fixture = self.fixture(ticket_base=BASE)
        fixture.enable_repackaging()
        self.reject(fixture, "K3_SHA_MISMATCH")

        fixture = self.fixture()
        fixture.enable_repackaging()
        fixture.inputs["repackaging"]["newTag"] = fixture.inputs["repackaging"]["priorTag"]
        fixture.resign()
        self.reject(fixture, "K3_TARGET_EXTENSION_MISMATCH")

    def make_merged_candidate_fixture(self, *, extension="pg_permissions", event="schedule",
                                      comment_id=555777, pr_number=868, ticket_base=MAIN,
                                      with_followup=True, owner_expected_count_delta=0):
        fco = k3.fleet_candidate_origin
        fixture = self.fixture(extension=extension, event=event, ticket_base=ticket_base)
        anchor_commit = "8" * 40
        h0_sha = "1" * 40
        origin_head_sha = "2" * 40
        pr_head_sha = "3" * 40 if with_followup else origin_head_sha
        merge_commit_sha = "4" * 40
        origin_run_id = 47443787594
        decision_art_id = 15897783484
        origin_art_id = 15899087209
        manifest_path = f"extensions/{extension}/extension.json"
        decl_entry = fixture.central[f"{k3.CENTRAL_API}/contents/{manifest_path}?ref={MAIN}"]
        manifest_blob = decl_entry["sha"]
        origin_decl_entry = deepcopy(decl_entry)
        origin_manifest_blob = manifest_blob
        if owner_expected_count_delta:
            origin_decl = deepcopy(fixture.declaration)
            pkg = origin_decl["packaging"]
            adjusted = False
            for row in pkg.get("files", []):
                if isinstance(row, dict) and "expectedCount" in row:
                    row["expectedCount"] = max(1, row["expectedCount"] + owner_expected_count_delta)
                    adjusted = True
                    break
            if not adjusted and isinstance(pkg.get("perPostgresql"), dict):
                for sub in pkg["perPostgresql"].values():
                    for row in sub.get("files", []):
                        if isinstance(row, dict) and "expectedCount" in row:
                            row["expectedCount"] = max(1, row["expectedCount"] + owner_expected_count_delta)
                            adjusted = True
                            break
                    if adjusted:
                        break
            assert adjusted, f"fixture {extension} has no expectedCount row"
            origin_decl_entry = contents(manifest_path, json.dumps(origin_decl, indent=2).encode("utf-8"))
            origin_manifest_blob = origin_decl_entry["sha"]
            assert origin_manifest_blob != manifest_blob
        upstream_repo = fixture.declaration["upstream"]["repository"]
        per_pg = fixture.declaration["upstream"].get("perPostgresql")
        if per_pg is None:
            updates = [{
                "major": None, "oldRef": "v0.0.1", "oldVersion": "0.0.1",
                "ref": fixture.declaration["upstream"]["ref"],
                "version": fixture.declaration["upstream"]["version"],
                "commit": fixture.declaration["upstream"]["commit"],
                "notes": f"https://github.com/{upstream_repo}/releases",
                "pinOnly": False, "initialOnly": False,
            }]
        else:
            updates = [{
                "major": int(m), "oldRef": "0.0.1", "oldVersion": "0.0.1",
                "ref": entry["ref"], "version": entry["version"], "commit": entry["commit"],
                "notes": f"https://github.com/{upstream_repo}/releases",
                "pinOnly": False, "initialOnly": False,
            } for m, entry in sorted(per_pg.items(), key=lambda kv: int(kv[0]))]
        cid = fco._root_candidate_id({"repository": upstream_repo, "updates": updates})
        branch = f"auto-candidate/{extension}/{cid}"
        record = {
            "schemaVersion": 1, "repository": k3.REPOSITORY,
            "repositoryId": fco.APP["buildRepositoryId"],
            "appId": fco.APP["appId"], "botUserId": fco.APP["botUserId"],
            "runId": origin_run_id, "runAttempt": 1, "runSha": h0_sha,
            "decisionArtifactId": decision_art_id,
            "baseSha": h0_sha, "headSha": origin_head_sha, "manifestBlob": origin_manifest_blob,
            "decision": {
                "schemaVersion": 1, "extension": extension, "repository": upstream_repo,
                "detectedAt": "2026-12-06T10:06:32Z", "releasePolicy": "manual-only",
                "status": "candidate", "updates": updates,
                "candidateId": cid, "branch": branch,
            },
        }
        origin_art_name = fco.artifact_name(k3.REPOSITORY, record, pr_number)
        origin_art_digest = "sha256:" + "d" * 64
        owner_user = {"login": k3.local_auth_central.INITIAL_ANCHOR_OWNER,
                      "id": k3.local_auth_central.INITIAL_ANCHOR_OWNER_ID, "type": "User"}
        bot_user = {"login": fco.BOT, "id": fco.APP["botUserId"], "type": "Bot"}
        build_repo = {"id": fco.APP["buildRepositoryId"], "full_name": k3.REPOSITORY}
        command = k3.local_auth_central.merged_candidate_command(extension, pr_number, ticket_base)
        anchor = {
            "kind": k3.local_auth_central.INITIAL_ANCHOR_KIND,
            "issueNumber": k3.local_auth_central.INITIAL_ANCHOR_ISSUE,
            "commentId": comment_id,
            "actorLogin": k3.local_auth_central.INITIAL_ANCHOR_OWNER,
            "actorId": k3.local_auth_central.INITIAL_ANCHOR_OWNER_ID,
            "createdAt": "2026-12-06T15:25:00Z",
            "command": command,
        }
        descriptor = {
            "pullRequestNumber": pr_number,
            "candidateId": cid,
            "branch": branch,
            "originRunId": origin_run_id,
            "originRunAttempt": 1,
            "originRunSha": h0_sha,
            "decisionArtifactId": decision_art_id,
            "originArtifactId": origin_art_id,
            "originArtifactName": origin_art_name,
            "originArtifactDigest": origin_art_digest,
            "originBaseSha": h0_sha,
            "originHeadSha": origin_head_sha,
            "prHeadSha": pr_head_sha,
            "originManifestBlob": origin_manifest_blob,
            "manifestBlob": manifest_blob,
            "mergeCommitSha": merge_commit_sha,
            "mergedAt": "2026-12-06T12:00:00Z",
        }
        fixture.inputs = {
            "operation": "candidate",
            "issuanceMode": k3.local_auth_central.MERGED_CANDIDATE_ISSUANCE_MODE,
            "repository": k3.REPOSITORY,
            "extension": extension,
            "targetMainSha": ticket_base,
            "mergedAnchor": anchor,
            "mergedCandidate": descriptor,
            "sources": list(fixture.sources.values()),
            "centralScope": k3.local_auth_central.central_merged_candidate_scope(extension),
        }
        fixture.anchor_doc = {
            "mode": k3.local_auth_central.MERGED_CANDIDATE_ISSUANCE_MODE,
            "repository": k3.REPOSITORY,
            "extension": extension,
            "targetMainSha": ticket_base,
            "ownerCommentId": comment_id,
            "commentCreatedAt": anchor["createdAt"],
            "command": command,
            "candidatePrNumber": pr_number,
            "candidateId": cid,
            "originRunId": origin_run_id,
            "originRunAttempt": 1,
            "originArtifactId": origin_art_id,
            "originArtifactDigest": origin_art_digest,
            "originBaseSha": h0_sha,
            "originHeadSha": origin_head_sha,
            "prHeadSha": pr_head_sha,
            "originManifestBlob": origin_manifest_blob,
            "manifestBlob": manifest_blob,
            "mergeCommitSha": merge_commit_sha,
            "policyEpoch": fixture.authority["policyEpoch"],
            "issuerRepository": k3.live.ISSUER_REPOSITORY,
            "issuerRunId": str(fixture.issuance["runId"]),
            "issuerRunAttempt": "1",
            "recordedAt": "2026-12-06T15:29:55Z",
        }
        fixture.anchor_commit = anchor_commit
        fixture.comment_id = comment_id
        fixture.pr_number = pr_number
        issuer_prefix = f"repos/{k3.live.ISSUER_REPOSITORY}"
        fixture.issuer[f"{issuer_prefix}/git/ref/merged-candidate-anchors/{comment_id}"] = {
            "ref": f"refs/merged-candidate-anchors/{comment_id}",
            "object": {"type": "commit", "sha": anchor_commit},
        }
        fixture.issuer[f"{issuer_prefix}/contents/anchor.json?ref={anchor_commit}"] = contents(
            "anchor.json", k3.ticket_verifier.canonical_json(fixture.anchor_doc))

        # Populate live central API fixtures for merged-candidate re-verification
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
        fixture.root_tree_sha = root_tree_sha
        fixture.exts_tree_sha = exts_tree_sha
        fixture.ext_tree_sha = ext_tree_sha
        fixture.scripts_tree_sha = scripts_tree_sha
        fixture.msvc_blob_sha = msvc_blob_sha
        fixture.pgrx_blob_sha = pgrx_blob_sha
        fixture.resolve_matrix_blob_sha = resolve_matrix_blob_sha
        fixture.metadata_tree_sha = metadata_tree_sha
        fixture.pg_json_blob_sha = pg_json_blob_sha
        fixture.gitattributes_blob_sha = gitattributes_blob_sha
        pr_files = [{"filename": manifest_path, "status": "modified", "sha": manifest_blob}]
        pr_commits = [{"sha": origin_head_sha, "author": dict(bot_user)}]
        if with_followup:
            pr_files.append({"filename": f"extensions/{extension}/adapter.ps1",
                             "status": "modified", "sha": "7" * 40})
            pr_commits.append({
                "sha": pr_head_sha,
                "author": dict(owner_user),
                "committer": dict(owner_user),
                "commit": {"verification": {"verified": True, "reason": "valid"}},
            })
        fixture.central[f"{k3.CENTRAL_API}/issues/311"] = {"number": 311, "state": "open"}
        fixture.central[f"{k3.CENTRAL_API}/issues/comments/{comment_id}"] = {
            "id": comment_id,
            "issue_url": f"https://api.github.com/{k3.CENTRAL_API}/issues/311",
            "user": dict(owner_user),
            "created_at": anchor["createdAt"],
            "updated_at": anchor["createdAt"],
            "body": command,
        }
        fixture.central[f"{k3.CENTRAL_API}/pulls/{pr_number}"] = {
            "number": pr_number, "state": "closed", "merged": True,
            "merged_at": descriptor["mergedAt"], "merge_commit_sha": merge_commit_sha,
            "created_at": "2026-12-06T10:08:10Z",
            "user": dict(bot_user), "merged_by": dict(owner_user),
            "performed_via_github_app": {"id": fco.APP["appId"]},
            "body": f"<!-- pgextwin-candidate:v1:{cid} -->\n{fco.marker(record)}\n",
            "head": {"ref": branch, "sha": pr_head_sha, "repo": dict(build_repo)},
            "base": {"ref": "main", "sha": h0_sha, "repo": dict(build_repo)},
        }
        fixture.central[f"{k3.CENTRAL_API}/pulls/{pr_number}/commits?per_page=100"] = pr_commits
        fixture.central[f"{k3.CENTRAL_API}/pulls/{pr_number}/files?per_page=100"] = pr_files
        fixture.central[f"{k3.CENTRAL_API}/actions/runs/{origin_run_id}"] = {
            "id": origin_run_id, "event": "schedule", "path": fco.WATCH,
            "head_branch": "main", "head_sha": h0_sha, "run_attempt": 1,
            "status": "completed", "conclusion": "success",
            "created_at": "2026-12-06T10:05:11Z",
            "repository": dict(build_repo), "head_repository": dict(build_repo),
        }
        fixture.central[f"{k3.CENTRAL_API}/actions/runs/{origin_run_id}/attempts/1/jobs?per_page=100"] = {
            "total_count": 2,
            "jobs": [
                {"name": "readonly-fleet", "run_id": origin_run_id, "run_attempt": 1,
                 "head_sha": h0_sha, "status": "completed", "conclusion": "success",
                 "completed_at": "2026-12-06T10:05:51Z"},
                {"name": f"propose / Bind fleet candidate {extension}", "run_id": origin_run_id,
                 "run_attempt": 1, "head_sha": h0_sha, "status": "completed", "conclusion": "success",
                 "started_at": "2026-12-06T10:06:21Z", "completed_at": "2026-12-06T10:08:18Z",
                 "steps": [{"name": fco.UPLOAD_STEP, "status": "completed", "conclusion": "success",
                            "started_at": "2026-12-06T10:08:12Z", "completed_at": "2026-12-06T10:08:13Z"}]},
            ],
        }
        fixture.central[f"{k3.CENTRAL_API}/actions/runs/{origin_run_id}/artifacts?per_page=100"] = {
            "total_count": 2,
            "artifacts": [
                {"id": decision_art_id, "name": f"candidate-decision-{extension}", "expired": False,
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
        pr_comments = []
        if with_followup:
            pr_comments.append({
                "id": 880000,
                "issue_url": f"https://api.github.com/{k3.CENTRAL_API}/issues/{pr_number}",
                "user": dict(owner_user),
                "performed_via_github_app": None,
                "created_at": "2026-12-06T11:55:00Z",
                "updated_at": "2026-12-06T11:55:00Z",
                "body": fco.followup_attestation_command(extension, pr_number, pr_head_sha, ext_tree_sha),
            })
        fixture.central[f"{k3.CENTRAL_API}/issues/{pr_number}/comments?per_page=100"] = pr_comments
        fixture.central[f"{k3.CENTRAL_API}/commits/{origin_head_sha}"] = {
            "sha": origin_head_sha, "parents": [{"sha": h0_sha}],
            "commit": {"tree": {"sha": root_tree_sha}},
            "files": [{"filename": manifest_path, "status": "modified", "sha": origin_manifest_blob}],
        }
        if pr_head_sha != origin_head_sha:
            fixture.central[f"{k3.CENTRAL_API}/commits/{pr_head_sha}"] = {
                "sha": pr_head_sha, "commit": {"tree": {"sha": root_tree_sha}},
            }
        fixture.central[f"{k3.CENTRAL_API}/commits/{merge_commit_sha}"] = {
            "sha": merge_commit_sha, "parents": [{"sha": "6" * 40}, {"sha": pr_head_sha}],
            "commit": {"tree": {"sha": root_tree_sha}},
        }
        for target_ref in {MAIN, ticket_base}:
            fixture.central[f"{k3.CENTRAL_API}/commits/{target_ref}"] = {
                "sha": target_ref, "commit": {"tree": {"sha": root_tree_sha}},
            }
        fixture.central[f"{k3.CENTRAL_API}/git/trees/{root_tree_sha}"] = {
            "sha": root_tree_sha, "truncated": False,
            "tree": [
                {"path": ".gitattributes", "mode": "100644", "type": "blob", "sha": gitattributes_blob_sha},
                {"path": "extensions", "mode": "040000", "type": "tree", "sha": exts_tree_sha},
                {"path": "metadata", "mode": "040000", "type": "tree", "sha": metadata_tree_sha},
                {"path": "scripts", "mode": "040000", "type": "tree", "sha": scripts_tree_sha},
            ],
        }
        fixture.central[f"{k3.CENTRAL_API}/git/trees/{exts_tree_sha}"] = {
            "sha": exts_tree_sha, "truncated": False,
            "tree": [{"path": extension, "mode": "040000", "type": "tree", "sha": ext_tree_sha}],
        }
        fixture.central[f"{k3.CENTRAL_API}/git/trees/{metadata_tree_sha}"] = {
            "sha": metadata_tree_sha, "truncated": False,
            "tree": [{"path": "postgresql.json", "mode": "100644", "type": "blob", "sha": pg_json_blob_sha}],
        }
        signing_auth_blob_sha = "3e" * 20
        fixture.signing_auth_blob_sha = signing_auth_blob_sha
        fixture.central[f"{k3.CENTRAL_API}/git/trees/{scripts_tree_sha}"] = {
            "sha": scripts_tree_sha, "truncated": False,
            "tree": [
                {"path": "central-signing-auth.py", "mode": "100644", "type": "blob", "sha": signing_auth_blob_sha},
                {"path": "msvc-direct-build.ps1", "mode": "100644", "type": "blob", "sha": msvc_blob_sha},
                {"path": "pgrx-build.ps1", "mode": "100644", "type": "blob", "sha": pgrx_blob_sha},
                {"path": "resolve-matrix.ps1", "mode": "100644", "type": "blob", "sha": resolve_matrix_blob_sha},
            ],
        }
        for left, right in ((h0_sha, MAIN), (origin_head_sha, pr_head_sha), (merge_commit_sha, MAIN)):
            if left != right:
                fixture.central[f"{k3.CENTRAL_API}/compare/{left}...{right}"] = {
                    "status": "ahead", "merge_base_commit": {"sha": left},
                }
        fixture.central[f"{k3.CENTRAL_API}/contents/{manifest_path}?ref={origin_head_sha}"] = deepcopy(origin_decl_entry)
        for ref in (pr_head_sha, merge_commit_sha):
            fixture.central[f"{k3.CENTRAL_API}/contents/{manifest_path}?ref={ref}"] = deepcopy(decl_entry)
        fixture.resign()
        return fixture

    def test_tc30_merged_candidate_single_and_per_series_with_cli_and_schema(self):
        for ext, followup, delta in (
            ("pg_permissions", True, 0),
            ("pg_permissions", False, 0),
            ("pg_permissions", True, -2),
            ("pgaudit", True, 0),
            ("pgaudit", True, 1),
        ):
            with self.subTest(extension=ext, followup=followup, delta=delta):
                fixture = self.make_merged_candidate_fixture(
                    extension=ext, with_followup=followup, owner_expected_count_delta=delta)
                result = fixture.verify()
                if delta:
                    self.assertNotEqual(
                        result["admission"]["mergedCandidate"]["originManifestBlob"],
                        result["admission"]["mergedCandidate"]["manifestBlob"],
                    )
                else:
                    self.assertEqual(
                        result["admission"]["mergedCandidate"]["originManifestBlob"],
                        result["admission"]["mergedCandidate"]["manifestBlob"],
                    )
                self.assert_schema(result)
                self.assertEqual(result["status"], k3.STATUS)
                self.assertIs(result["verified"], True)
                self.assertIs(result["publicationAuthorized"], False)
                self.assertEqual(result["admission"]["issuanceMode"], "merged-candidate")
                self.assertEqual(result["admission"]["mergedAnchor"]["commentId"], fixture.comment_id)
                self.assertEqual(result["admission"]["mergedAnchor"]["anchorCommitSha"], fixture.anchor_commit)
                self.assertEqual(result["admission"]["mergedCandidate"]["pullRequestNumber"], fixture.pr_number)
                self.assertEqual(
                    result["canonicalReferences"]["issuerMergedCandidateAnchorRef"]["commitSha"],
                    fixture.anchor_commit,
                )
                self.assertEqual(
                    result["canonicalReferences"]["issuerMergedCandidateAnchorFile"]["path"],
                    "anchor.json",
                )
                if ext == "pg_permissions" and followup:
                    output = fixture.root / "merged-candidate-result.json"
                    cli_run = fixture.cli(output)
                    self.assertEqual((cli_run.returncode, cli_run.stderr), (0, ""))
                    self.assertEqual(load(output), result)

    def test_tc31_merged_candidate_negative_bindings_anchor_and_live_tampering(self):
        prefix = f"repos/{k3.live.ISSUER_REPOSITORY}"
        # Missing merged-candidate anchor ref
        fixture = self.make_merged_candidate_fixture()
        del fixture.issuer[f"{prefix}/git/ref/merged-candidate-anchors/{fixture.comment_id}"]
        self.reject(fixture, "K3_CLAIM_INVALID")

        # Tampered anchor.json fields in issuer repo
        for field, bad_val in (
            ("issuerRunId", "999999"),
            ("ownerCommentId", 999999),
            ("candidatePrNumber", 999),
            ("extension", "pg_bigm"),
            ("targetMainSha", "0" * 40),
            ("originManifestBlob", "0" * 40),
            ("mergeCommitSha", "0" * 40),
            ("mode", "initial-central"),
        ):
            with self.subTest(anchor_field=field):
                fixture = self.make_merged_candidate_fixture()
                bad_doc = dict(fixture.anchor_doc, **{field: bad_val})
                fixture.issuer[f"{prefix}/contents/anchor.json?ref={fixture.anchor_commit}"] = contents(
                    "anchor.json", k3.ticket_verifier.canonical_json(bad_doc))
                self.reject(fixture, "K3_CLAIM_INVALID")

        # Squash-merged candidate PR with exact file/blob parity succeeds; drift fails closed.
        squash_fx = self.make_merged_candidate_fixture(
            extension="pg_permissions", with_followup=True, owner_expected_count_delta=-1)
        merge_sha = squash_fx.inputs["mergedCandidate"]["mergeCommitSha"]
        pr_files_key = f"{k3.CENTRAL_API}/pulls/{squash_fx.pr_number}/files?per_page=100"
        squash_fx.central[f"{k3.CENTRAL_API}/commits/{merge_sha}"] = {
            "sha": merge_sha,
            "parents": [{"sha": "6" * 40}],
            "commit": {"tree": {"sha": squash_fx.root_tree_sha}},
            "files": deepcopy(squash_fx.central[pr_files_key]),
        }
        sq_result = squash_fx.verify()
        self.assert_schema(sq_result)
        self.assertEqual(sq_result["status"], k3.STATUS)

        # Squash merge inherited-parent tree drift fails closed even with identical files list
        drift_root, drift_exts, drift_ext = "e1" * 20, "e2" * 20, "e3" * 20
        squash_fx.central[f"{k3.CENTRAL_API}/git/trees/{drift_root}"] = {
            "sha": drift_root, "truncated": False,
            "tree": [
                {"path": ".gitattributes", "mode": "100644", "type": "blob", "sha": squash_fx.gitattributes_blob_sha},
                {"path": "extensions", "mode": "040000", "type": "tree", "sha": drift_exts},
                {"path": "metadata", "mode": "040000", "type": "tree", "sha": squash_fx.metadata_tree_sha},
                {"path": "scripts", "mode": "040000", "type": "tree", "sha": squash_fx.scripts_tree_sha},
            ],
        }
        squash_fx.central[f"{k3.CENTRAL_API}/git/trees/{drift_exts}"] = {
            "sha": drift_exts, "truncated": False,
            "tree": [{"path": "pg_permissions", "mode": "040000", "type": "tree", "sha": drift_ext}],
        }
        squash_fx.central[f"{k3.CENTRAL_API}/commits/{merge_sha}"]["commit"]["tree"]["sha"] = drift_root
        self.reject(squash_fx, "K3_CLAIM_INVALID")
        squash_fx.central[f"{k3.CENTRAL_API}/commits/{merge_sha}"]["commit"]["tree"]["sha"] = squash_fx.root_tree_sha

        squash_fx.central[f"{k3.CENTRAL_API}/commits/{merge_sha}"]["files"].append(
            {"filename": "extensions/pg_permissions/extra.sql", "status": "added", "sha": "e" * 40}
        )
        self.reject(squash_fx, "K3_CLAIM_INVALID")

        # Post-merge target main extension tree drift fails closed
        drift_fx = self.make_merged_candidate_fixture()
        drift_fx.central[f"{k3.CENTRAL_API}/git/trees/{drift_root}"] = {
            "sha": drift_root, "truncated": False,
            "tree": [
                {"path": ".gitattributes", "mode": "100644", "type": "blob", "sha": drift_fx.gitattributes_blob_sha},
                {"path": "extensions", "mode": "040000", "type": "tree", "sha": drift_exts},
                {"path": "metadata", "mode": "040000", "type": "tree", "sha": drift_fx.metadata_tree_sha},
                {"path": "scripts", "mode": "040000", "type": "tree", "sha": drift_fx.scripts_tree_sha},
            ],
        }
        drift_fx.central[f"{k3.CENTRAL_API}/git/trees/{drift_exts}"] = {
            "sha": drift_exts, "truncated": False,
            "tree": [{"path": "pg_permissions", "mode": "040000", "type": "tree", "sha": drift_ext}],
        }
        drift_fx.central[f"{k3.CENTRAL_API}/commits/{MAIN}"]["commit"]["tree"]["sha"] = drift_root
        self.reject(drift_fx, "K3_CLAIM_INVALID")

        # pg_bigm shared build helper (scripts/msvc-direct-build.ps1) drift fails closed at squash merge & target main
        pg_bigm_fx = self.make_merged_candidate_fixture(extension="pg_bigm", with_followup=True)
        pg_bigm_ok = pg_bigm_fx.verify()
        self.assert_schema(pg_bigm_ok)
        self.assertEqual(pg_bigm_ok["status"], k3.STATUS)
        s_drift_root, s_drift_scripts = "f1" * 20, "f2" * 20
        pg_bigm_fx.central[f"{k3.CENTRAL_API}/git/trees/{s_drift_root}"] = {
            "sha": s_drift_root, "truncated": False,
            "tree": [
                {"path": ".gitattributes", "mode": "100644", "type": "blob", "sha": pg_bigm_fx.gitattributes_blob_sha},
                {"path": "extensions", "mode": "040000", "type": "tree", "sha": pg_bigm_fx.exts_tree_sha},
                {"path": "metadata", "mode": "040000", "type": "tree", "sha": pg_bigm_fx.metadata_tree_sha},
                {"path": "scripts", "mode": "040000", "type": "tree", "sha": s_drift_scripts},
            ],
        }
        pg_bigm_fx.central[f"{k3.CENTRAL_API}/git/trees/{s_drift_scripts}"] = {
            "sha": s_drift_scripts, "truncated": False,
            "tree": [
                {"path": "central-signing-auth.py", "mode": "100644", "type": "blob", "sha": pg_bigm_fx.signing_auth_blob_sha},
                {"path": "msvc-direct-build.ps1", "mode": "100644", "type": "blob", "sha": "f3" * 20},
                {"path": "pgrx-build.ps1", "mode": "100644", "type": "blob", "sha": pg_bigm_fx.pgrx_blob_sha},
                {"path": "resolve-matrix.ps1", "mode": "100644", "type": "blob", "sha": pg_bigm_fx.resolve_matrix_blob_sha},
            ],
        }
        # 1) Drift at target main (even though extensions/pg_bigm tree matches)
        pg_bigm_fx.central[f"{k3.CENTRAL_API}/commits/{MAIN}"]["commit"]["tree"]["sha"] = s_drift_root
        self.reject(pg_bigm_fx, "K3_CLAIM_INVALID")
        pg_bigm_fx.central[f"{k3.CENTRAL_API}/commits/{MAIN}"]["commit"]["tree"]["sha"] = pg_bigm_fx.root_tree_sha
        # 2) Drift at 1-parent squash merge commit (even though changed files & extensions/pg_bigm tree match)
        pg_bigm_merge_sha = pg_bigm_fx.inputs["mergedCandidate"]["mergeCommitSha"]
        pg_bigm_pr_files = pg_bigm_fx.central[f"{k3.CENTRAL_API}/pulls/{pg_bigm_fx.pr_number}/files?per_page=100"]
        pg_bigm_fx.central[f"{k3.CENTRAL_API}/commits/{pg_bigm_merge_sha}"] = {
            "sha": pg_bigm_merge_sha,
            "parents": [{"sha": "6" * 40}],
            "commit": {"tree": {"sha": s_drift_root}},
            "files": deepcopy(pg_bigm_pr_files),
        }
        self.reject(pg_bigm_fx, "K3_CLAIM_INVALID")

        # pg_bigm MSBuild parent-directory config injection at root or extensions/ fails closed (case-insensitive)
        for label, scope, filename in (
            ("root_directory_build_props", "root", "Directory.Build.props"),
            ("root_directory_build_targets", "root", "Directory.Build.targets"),
            ("root_directory_build_rsp", "root", "Directory.Build.rsp"),
            ("exts_directory_build_props_lower", "extensions", "directory.build.props"),
            ("exts_directory_build_targets", "extensions", "Directory.Build.targets"),
            ("exts_directory_build_rsp", "extensions", "Directory.Build.rsp"),
            ("root_directory_packages_props", "root", "Directory.Packages.props"),
            ("root_nuget_config", "root", "NuGet.Config"),
            ("root_global_json", "root", "global.json"),
        ):
            with self.subTest(msbuild_config=label):
                mb_fx = self.make_merged_candidate_fixture(extension="pg_bigm", with_followup=True)
                mb_root, mb_exts = "f4" * 20, "f5" * 20
                root_tree = [
                    {"path": ".gitattributes", "mode": "100644", "type": "blob", "sha": mb_fx.gitattributes_blob_sha},
                    {"path": "extensions", "mode": "040000", "type": "tree",
                     "sha": mb_exts if scope == "extensions" else mb_fx.exts_tree_sha},
                    {"path": "metadata", "mode": "040000", "type": "tree", "sha": mb_fx.metadata_tree_sha},
                    {"path": "scripts", "mode": "040000", "type": "tree", "sha": mb_fx.scripts_tree_sha},
                ]
                if scope == "root":
                    root_tree.append({"path": filename, "mode": "100644", "type": "blob", "sha": "f6" * 20})
                mb_fx.central[f"{k3.CENTRAL_API}/git/trees/{mb_root}"] = {
                    "sha": mb_root, "truncated": False, "tree": root_tree,
                }
                if scope == "extensions":
                    mb_fx.central[f"{k3.CENTRAL_API}/git/trees/{mb_exts}"] = {
                        "sha": mb_exts, "truncated": False,
                        "tree": [
                            {"path": "pg_bigm", "mode": "040000", "type": "tree", "sha": mb_fx.ext_tree_sha},
                            {"path": filename, "mode": "100644", "type": "blob", "sha": "f7" * 20},
                        ],
                    }
                mb_fx.central[f"{k3.CENTRAL_API}/commits/{MAIN}"]["commit"]["tree"]["sha"] = mb_root
                self.reject(mb_fx, "K3_CLAIM_INVALID")

        # Case-colliding path components on Windows (e.g. Extensions/Directory.Build.rsp alongside extensions/)
        # and caller scripts/central-signing-auth.py drift must fail closed.
        for label, collision_scope, sibling_name, sibling_type in (
            ("root_Extensions_sibling", "root", "Extensions", "tree"),
            ("root_Scripts_sibling", "root", "Scripts", "tree"),
            ("root_Metadata_sibling", "root", "Metadata", "tree"),
            ("exts_PG_BIGM_sibling", "extensions", "PG_BIGM", "tree"),
            ("scripts_CentralSigningAuth_sibling", "scripts", "Central-Signing-Auth.py", "blob"),
        ):
            with self.subTest(case_collision=label):
                cc_fx = self.make_merged_candidate_fixture(extension="pg_bigm", with_followup=True)
                cc_root, cc_exts, cc_scripts = "e4" * 20, "e5" * 20, "e6" * 20
                root_tree = [
                    {"path": ".gitattributes", "mode": "100644", "type": "blob", "sha": cc_fx.gitattributes_blob_sha},
                    {"path": "extensions", "mode": "040000", "type": "tree",
                     "sha": cc_exts if collision_scope == "extensions" else cc_fx.exts_tree_sha},
                    {"path": "metadata", "mode": "040000", "type": "tree", "sha": cc_fx.metadata_tree_sha},
                    {"path": "scripts", "mode": "040000", "type": "tree",
                     "sha": cc_scripts if collision_scope == "scripts" else cc_fx.scripts_tree_sha},
                ]
                sibling_entry = {
                    "path": sibling_name,
                    "mode": "040000" if sibling_type == "tree" else "100644",
                    "type": sibling_type,
                    "sha": "e7" * 20,
                }
                if collision_scope == "root":
                    root_tree.append(sibling_entry)
                cc_fx.central[f"{k3.CENTRAL_API}/git/trees/{cc_root}"] = {
                    "sha": cc_root, "truncated": False, "tree": root_tree,
                }
                if collision_scope == "extensions":
                    cc_fx.central[f"{k3.CENTRAL_API}/git/trees/{cc_exts}"] = {
                        "sha": cc_exts, "truncated": False,
                        "tree": [
                            {"path": "pg_bigm", "mode": "040000", "type": "tree", "sha": cc_fx.ext_tree_sha},
                            sibling_entry,
                        ],
                    }
                if collision_scope == "scripts":
                    cc_fx.central[f"{k3.CENTRAL_API}/git/trees/{cc_scripts}"] = {
                        "sha": cc_scripts, "truncated": False,
                        "tree": [
                            {"path": "central-signing-auth.py", "mode": "100644", "type": "blob", "sha": cc_fx.signing_auth_blob_sha},
                            {"path": "msvc-direct-build.ps1", "mode": "100644", "type": "blob", "sha": cc_fx.msvc_blob_sha},
                            {"path": "pgrx-build.ps1", "mode": "100644", "type": "blob", "sha": cc_fx.pgrx_blob_sha},
                            {"path": "resolve-matrix.ps1", "mode": "100644", "type": "blob", "sha": cc_fx.resolve_matrix_blob_sha},
                            sibling_entry,
                        ],
                    }
                cc_fx.central[f"{k3.CENTRAL_API}/commits/{MAIN}"]["commit"]["tree"]["sha"] = cc_root
                self.reject(cc_fx, "K3_CLAIM_INVALID")

        # Caller scripts/central-signing-auth.py drift at target main fails closed
        sa_fx = self.make_merged_candidate_fixture(extension="pg_bigm", with_followup=True)
        sa_root, sa_scripts = "e8" * 20, "e9" * 20
        sa_fx.central[f"{k3.CENTRAL_API}/git/trees/{sa_root}"] = {
            "sha": sa_root, "truncated": False,
            "tree": [
                {"path": ".gitattributes", "mode": "100644", "type": "blob", "sha": sa_fx.gitattributes_blob_sha},
                {"path": "extensions", "mode": "040000", "type": "tree", "sha": sa_fx.exts_tree_sha},
                {"path": "metadata", "mode": "040000", "type": "tree", "sha": sa_fx.metadata_tree_sha},
                {"path": "scripts", "mode": "040000", "type": "tree", "sha": sa_scripts},
            ],
        }
        sa_fx.central[f"{k3.CENTRAL_API}/git/trees/{sa_scripts}"] = {
            "sha": sa_scripts, "truncated": False,
            "tree": [
                {"path": "central-signing-auth.py", "mode": "100644", "type": "blob", "sha": "ea" * 20},
                {"path": "msvc-direct-build.ps1", "mode": "100644", "type": "blob", "sha": sa_fx.msvc_blob_sha},
                {"path": "pgrx-build.ps1", "mode": "100644", "type": "blob", "sha": sa_fx.pgrx_blob_sha},
                {"path": "resolve-matrix.ps1", "mode": "100644", "type": "blob", "sha": sa_fx.resolve_matrix_blob_sha},
            ],
        }
        sa_fx.central[f"{k3.CENTRAL_API}/commits/{MAIN}"]["commit"]["tree"]["sha"] = sa_root
        self.reject(sa_fx, "K3_CLAIM_INVALID")

        # Any follow-up (even GitHub-verified signed) fails without exact owner attestation comment
        no_att_fx = self.make_merged_candidate_fixture()
        no_att_fx.central[f"{k3.CENTRAL_API}/issues/{no_att_fx.pr_number}/comments?per_page=100"] = []
        self.reject(no_att_fx, "K3_CLAIM_INVALID")

        # Live comment edited after issuance
        fixture = self.make_merged_candidate_fixture()
        fixture.central[f"{k3.CENTRAL_API}/issues/comments/{fixture.comment_id}"]["updated_at"] = (
            "2026-12-06T15:26:00Z"
        )
        self.reject(fixture, "K3_CLAIM_INVALID")

        # Live comment author changed
        fixture = self.make_merged_candidate_fixture()
        fixture.central[f"{k3.CENTRAL_API}/issues/comments/{fixture.comment_id}"]["user"]["id"] = 1
        self.reject(fixture, "K3_CLAIM_INVALID")

        # Live origin artifact expired
        fixture = self.make_merged_candidate_fixture()
        fixture.central[f"{k3.CENTRAL_API}/actions/runs/47443787594/artifacts?per_page=100"]["artifacts"][1][
            "expired"
        ] = True
        self.reject(fixture, "K3_CLAIM_INVALID")

        # Live PR merge commit ancestry broken
        fixture = self.make_merged_candidate_fixture()
        fixture.central[f"{k3.CENTRAL_API}/compare/{'4' * 40}...{MAIN}"]["status"] = "diverged"
        self.reject(fixture, "K3_CLAIM_INVALID")

        # Ticket base SHA mismatch rejected
        fixture = self.make_merged_candidate_fixture(ticket_base=BASE)
        self.reject(fixture, "K3_SHA_MISMATCH")

        # Publication flag tampered in centralScope
        fixture = self.make_merged_candidate_fixture()
        fixture.inputs["centralScope"]["publication"] = True
        fixture.resign()
        self.reject(fixture, "K3_PUBLICATION_FORBIDDEN")

    def test_tc32_merged_candidate_schema_coupling_and_endpoint_allowlist(self):
        merged_result = self.make_merged_candidate_fixture().verify()
        path_a_result = self.fixture().verify()
        path_b_result = self.make_path_b_fixture().verify()
        self.assert_schema(merged_result)

        m_ref = deepcopy(merged_result["canonicalReferences"]["issuerMergedCandidateAnchorRef"])
        m_file = deepcopy(merged_result["canonicalReferences"]["issuerMergedCandidateAnchorFile"])
        for base_result in (path_a_result, path_b_result):
            mixed = deepcopy(base_result)
            mixed["canonicalReferences"]["issuerMergedCandidateAnchorRef"] = m_ref
            mixed["canonicalReferences"]["issuerMergedCandidateAnchorFile"] = m_file
            with self.assertRaises(ValidationError):
                self.assert_schema(mixed)
        for drop_key in ("issuerMergedCandidateAnchorRef", "issuerMergedCandidateAnchorFile"):
            incomplete = deepcopy(merged_result)
            del incomplete["canonicalReferences"][drop_key]
            with self.assertRaises(ValidationError):
                self.assert_schema(incomplete)

        # merged_candidate_github_get strict allowlist
        with patch.object(k3.subprocess, "run") as run:
            for bad in (
                f"{k3.CENTRAL_API}/issues/312",
                f"{k3.CENTRAL_API}/issues/868/comments",
                f"{k3.CENTRAL_API}/git/trees/main",
                f"{k3.CENTRAL_API}/actions/runs/47443787594/artifacts/1/zip",
                f"{k3.CENTRAL_API}/contents/metadata/local-candidate-authority.json?ref={MAIN}",
                f"repos/other/build/pulls/868",
            ):
                with self.subTest(bad=bad), self.assertRaisesRegex(k3.Denied, "^K3_ENDPOINT_DENIED$"):
                    k3.merged_candidate_github_get(bad)
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
