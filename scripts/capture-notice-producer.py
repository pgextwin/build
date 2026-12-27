#!/usr/bin/env python3
"""Capture the approved clean effective recipe and same-build #1314 receipt."""
import argparse, hashlib, json, os, re, subprocess, zipfile
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).parent / 'notice-receipt'))
from receipt import emit

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()

def read(path):
    return json.loads(Path(path).read_bytes())

def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args]).strip().decode()

def effective_recipe(manifest_raw, adapter_raw, matrix, workflow_sha, source_commit, build_tree):
    material = {"extensionJsonSha256":sha(manifest_raw), "adapterSha256":sha(adapter_raw) if adapter_raw is not None else None,
                "matrixRow":matrix, "workflowSha":workflow_sha,
                "sourceCommit":source_commit, "buildTree":build_tree}
    return material, sha(encode(material))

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
    return {"run": context, "recipe": {"context": {k:context[k] for k in ("slot","runId","attempt","job","head")}, "recipeSha256": sha(encode(recipe_facts))}, "observedRecipeFacts": recipe_facts,
            "verification": {"context": {k:context[k] for k in ("slot","runId","attempt","job","head")},
                "upstreamResult": "pass", "zipSha256": sha(raw),
                "licenseSetSha256": sha(encode(members)), "memberSha256": members,
                "verifiedLicenseList": license_list},
            "package": None, "status": "CAPTURED_SAME_BUILD_OBSERVATIONS",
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
    for name in ("plan","licenses","zip","manifest","adapter","root","upstream","out"):
        c.add_argument("--"+name, type=Path, required=True)
    c.add_argument("--slot", required=True)
    c.add_argument("--matrix", type=Path, required=True)
    f = sub.add_parser("complete")
    for name in ("input","zip","sidecar","out","evidence-out"):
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
               "purpose":"final","version":"notice-receipt-v1"}
        manifest_raw = a.manifest.read_bytes()
        has_adapter = bool(json.loads(manifest_raw).get("adapter"))
        if has_adapter != a.adapter.is_file():
            raise ValueError("consumed adapter identity")
        facts, _ = effective_recipe(manifest_raw, a.adapter.read_bytes() if has_adapter else None, read(a.matrix),
                    ctx["workflowSha"], git(a.upstream,"rev-parse","HEAD"),
                    git(a.root,"rev-parse","HEAD^{tree}"))
        out = capture(read(a.plan),read(a.licenses),a.zip,ctx,facts)
    else:
        out = complete(read(a.input),a.zip,a.sidecar,a.artifact_id,
                       a.artifact_digest.removeprefix("sha256:"),a.artifact_name)
    if a.mode == "complete":
        # Keep the exact unchanged #1314 schema. Evidence is retained separately.
        v = out["verification"]
        verified = {k:v[k] for k in ("context","upstreamResult","zipSha256","licenseSetSha256")}
        receipt = emit(out["run"],out["recipe"],verified,out["package"])
        a.evidence_out.write_bytes(encode(out)+b"\n")
        out = receipt
    a.out.write_bytes(encode(out)+b"\n")

if __name__ == "__main__":
    main()
