#!/usr/bin/env python3
"""Capture actual same-build observations for #1314; incomplete recipe remains HOLD."""
import argparse, hashlib, json, os, re, subprocess, zipfile
from pathlib import Path

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()

def read(path):
    return json.loads(Path(path).read_bytes())

def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args]).strip().decode()

def capture(plan, license_list, archive, context, recipe_facts):
    # Only called after the existing upstream verification, plan staging and
    # finalizer returned successfully in the same driver process.
    raw = archive.read_bytes()
    with zipfile.ZipFile(archive) as z:
        if z.testzip() is not None or len(set(z.namelist())) != len(z.namelist()):
            raise ValueError("invalid final ZIP")
        members = {}
        for name, expected in plan.items():
            actual = sha(z.read(name))
            if actual != expected:
                raise ValueError("staged ZIP-only member mismatch: " + name)
            members[name] = actual
        for item in license_list["licenses"]:
            if sha(z.read(item["zipPath"])) != item["sha256"]:
                raise ValueError("verified license disagrees with ZIP")
    return {"run": context, "recipe": None, "observedRecipeFacts": recipe_facts,
            "verification": {"context": {k:context[k] for k in ("slot","runId","attempt","job","head")},
                "upstreamResult": "pass", "zipSha256": sha(raw),
                "licenseSetSha256": sha(encode(members)), "memberSha256": members,
                "verifiedLicenseList": license_list},
            "package": None, "status": "HOLD_EFFECTIVE_RECIPE_NOT_MATERIALIZED",
            "formalBindingCount": 0}

def complete(obj, zip_path, sidecar, artifact_id, artifact_digest, artifact_name):
    digest = sha(zip_path.read_bytes())
    if digest != obj["verification"]["zipSha256"]:
        raise ValueError("different observed ZIP")
    if sidecar.read_text(encoding="ascii").split() != [digest, zip_path.name]:
        raise ValueError("sidecar mismatch")
    ctx = {k:obj["run"][k] for k in ("slot","runId","attempt","job","head")}
    ext, pg = ctx["slot"].split("|")
    if artifact_name != f"{ext}-pg{pg}-windows-x64" or artifact_id <= 0 or not re.fullmatch("[a-f0-9]{64}", artifact_digest):
        raise ValueError("artifact identity")
    obj["package"] = {"context":ctx,"zipSha256":digest,"artifactId":artifact_id,
                      "artifactSha256":artifact_digest,"artifactName":artifact_name}
    return obj

def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="mode", required=True)
    c = sub.add_parser("capture")
    for name in ("plan","licenses","zip","manifest","root","upstream","out"):
        c.add_argument("--"+name, type=Path, required=True)
    c.add_argument("--slot", required=True)
    c.add_argument("--matrix", type=Path, required=True)
    f = sub.add_parser("complete")
    for name in ("input","zip","sidecar","out"):
        f.add_argument("--"+name,type=Path,required=True)
    f.add_argument("--artifact-id",type=int,required=True)
    f.add_argument("--artifact-digest",required=True)
    f.add_argument("--artifact-name",required=True)
    a = p.parse_args()
    if a.mode == "capture":
        ctx = {"slot":a.slot,"runId":int(os.environ["GITHUB_RUN_ID"]),
               "attempt":int(os.environ["GITHUB_RUN_ATTEMPT"]), "job":os.environ["GITHUB_JOB"],
               "head":git(a.root,"rev-parse","HEAD"), "repository":os.environ["GITHUB_REPOSITORY"],
               "workflow":".github/workflows/build-extension.yml",
               "workflowSha":os.environ["GITHUB_WORKFLOW_SHA"],"mode":"normal",
               "purpose":"production-observation"}
        facts = {"manifestSha256":sha(a.manifest.read_bytes()),
                 "matrixCanonicalSha256":sha(encode(read(a.matrix))),
                 "sourceCommit":git(a.upstream,"rev-parse","HEAD"),
                 "buildTree":git(a.root,"rev-parse","HEAD^{tree}")}
        out = capture(read(a.plan),read(a.licenses),a.zip,ctx,facts)
    else:
        out = complete(read(a.input),a.zip,a.sidecar,a.artifact_id,
                       a.artifact_digest.removeprefix("sha256:"),a.artifact_name)
    a.out.write_bytes(encode(out)+b"\n")

if __name__ == "__main__":
    main()
