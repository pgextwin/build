#!/usr/bin/env python3
"""Stage the existing reviewed same-major provider outputs for clean bridge smoke."""
import argparse
import base64
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import zipfile

EXPECTED = {
    "pgfr_record": ("pg_cron",),
    "pgfr_analyze": ("pg_cron", "pgfr_record"),
    "timeseries": ("pg_cron", "pg_partman"),
}
COUNTS = {"pg_cron": 10, "pgfr_record": 2, "pg_partman": 104}
NATIVE = {"pg_cron": "lib/pg_cron.dll", "pg_partman": "lib/pg_partman_bgw.dll"}
REPO = "pgextwin/build-clean-candidate"

def need(ok, why):
    if not ok:
        raise ValueError(why)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def canonical(o):
    return (json.dumps(o, sort_keys=True, ensure_ascii=False, separators=(",", ":")) + "\n").encode()

def api(endpoint):
    # GH_TOKEN is scoped to this trusted host step, never the smoke environment.
    return subprocess.check_output(["gh", "api", endpoint])

def zip_map(raw):
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        names = z.namelist()
        need(len(names) == len(set(names)) and len(names) == len({n.casefold() for n in names}), "DUPLICATE_MEMBER")
        for info in z.infolist():
            p = PurePosixPath(info.filename)
            need(not info.is_dir() and info.filename == p.as_posix() and not p.is_absolute()
                 and all(x not in ("", ".", "..") for x in p.parts)
                 and "\\" not in info.filename and ":" not in info.filename
                 and (info.external_attr >> 16 & 0o170000) != 0o120000,
                 "UNSAFE_MEMBER")
        need(z.testzip() is None, "ZIP_CRC")
        return {n: z.read(n) for n in names}

def validate_provider(root, name, major, version, spec, outer_raw, art, run, out):
    expected = "sha256:" + spec["outerSha256"]
    need(art["id"] == spec["artifact"] and art["name"] == f"{name}-pg{major}-windows-x64"
         and not art["expired"] and art["workflow_run"]["id"] == spec["run"]
         and art["workflow_run"]["head_sha"] == spec["head"]
         and run["id"] == spec["run"] and run["head_sha"] == spec["head"]
         and run["status"] == "completed" and run["conclusion"] == "success"
         and run["event"] == "workflow_dispatch" and run["path"] == ".github/workflows/build-extension.yml"
         and run["head_repository"]["full_name"] == REPO, "PROVIDER_RUN_IDENTITY")
    need(art["digest"] == expected and len(outer_raw) == art["size_in_bytes"]
         and sha(outer_raw) == spec["outerSha256"], "PROVIDER_OUTER_DIGEST")
    outer = zip_map(outer_raw)
    names = [n for n in outer if n.endswith(".zip")]
    need(len(names) == 1, "PROVIDER_PACKAGE_COUNT")
    zn = names[0]
    sn = zn[:-4] + ".spdx.json"
    need(set(outer) == {zn, zn+".sha256", sn} and "/" not in zn, "PROVIDER_OUTER_ROSTER")
    raw = outer[zn]
    need(outer[zn+".sha256"].decode("ascii").strip() == sha(raw)+"  "+zn, "PROVIDER_SIDECAR")
    members = zip_map(raw)
    cfg_path = "extensions/"+name+"/extension.json"
    current_cfg = (root/cfg_path).read_bytes()
    old_cfg = json.loads(api("repos/"+REPO+"/contents/"+cfg_path+"?ref="+spec["head"]))
    need(old_cfg["encoding"] == "base64" and base64.b64decode(old_cfg["content"]) == current_cfg,
         "PROVIDER_RECIPE_BYTES_DRIFT")
    cfg = json.loads(current_cfg)
    info = json.loads(members["PACKAGE-INFO.json"])
    need(info["package"] == {"name":name,"platform":"windows","architecture":"x64"}
         and info["buildMode"] == "normal" and info["upstream"] == cfg["upstream"]
         and info["postgresql"]["major"] == major and info["postgresql"]["testedVersion"] == version
         and info["source"] == {"packagingRepository":REPO,"packagingCommit":spec["head"]}
         and info["buildInfrastructure"] == {"repository":REPO,"commit":spec["head"],
                                             "workflow":".github/workflows/build-extension.yml"}
         and info["workflowRun"]["id"] == spec["run"]
         and info["workflowRun"]["attempt"] == run["run_attempt"], "PROVIDER_PACKAGE_IDENTITY")
    # Use the existing metadata and SBOM validators for actual provider bytes.
    evidence = out/"validation"
    evidence.mkdir(exist_ok=True)
    zp = evidence/zn
    sp = evidence/sn
    zp.write_bytes(raw)
    sp.write_bytes(outer[sn])
    subprocess.run([sys.executable, str(root/"scripts/validate-package-metadata.py"),
                    "--schema",str(root/"schema/package-info.schema.json"),"--zip",str(zp)],check=True)
    subprocess.run([sys.executable,str(root/"scripts/validate-sbom.py"),"--sbom",str(sp),
                    "--zip",str(zp),"--expected-extension",name,"--expected-version",cfg["upstream"]["version"],
                    "--expected-tool-version","1.54.1"],check=True)
    zp.unlink()
    sp.unlink()
    install = {n:b for n,b in members.items()
               if n.casefold().startswith(("lib/","share/extension/"))}
    native = NATIVE.get(name)
    pattern = re.compile(r"share/extension/"+re.escape(name)+r"(?:\.control|--[0-9A-Za-z._-]+\.sql)\Z")
    need(len(install) == COUNTS[name] and f"share/extension/{name}.control" in install
         and (native is None or native in install)
         and all(n == native or pattern.fullmatch(n) for n in install), "PROVIDER_EXACT_INSTALL_ROSTER")
    dest = out/name
    for n, b in install.items():
        p = dest/n
        p.parent.mkdir(parents=True, exist_ok=True)
        with p.open("xb") as f:
            f.write(b)
    return {"run":spec["run"],"artifact":spec["artifact"],"head":spec["head"],
            "outerSha256":spec["outerSha256"],"zipSha256":sha(raw),
            "files":{n:sha(b) for n,b in sorted(install.items())}}

def stage(root, consumer, major, version, specs, out):
    need(consumer in EXPECTED and major in range(15,19), "EXISTING_BRIDGE_SCOPE")
    need(set(specs) == set(EXPECTED[consumer]), "REVIEWED_PROVIDER_INPUTS_REQUIRED")
    out.mkdir(parents=True,exist_ok=False)
    providers = {}
    for name in EXPECTED[consumer]:
        spec = specs[name]
        need(type(spec["run"]) is int and spec["run"] > 0
             and type(spec["artifact"]) is int and spec["artifact"] > 0
             and re.fullmatch(r"[a-f0-9]{40}",spec["head"])
             and re.fullmatch(r"[a-f0-9]{64}",spec["outerSha256"]), "PROVIDER_REFERENCE_INVALID")
        base = "repos/"+REPO+"/actions/"
        art = json.loads(api(base+"artifacts/"+str(spec["artifact"])))
        run = json.loads(api(base+"runs/"+str(spec["run"])))
        raw = api(base+"artifacts/"+str(spec["artifact"])+"/zip")
        providers[name] = validate_provider(root,name,major,version,spec,raw,art,run,out)
    receipt = canonical({"consumer":consumer,"pgMajor":major,"providers":providers,
                          "publicationAuthorized":False})
    (out/"BRIDGE-DEPENDENCIES.json").write_bytes(receipt)
    return sha(receipt)

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--root",type=Path,required=True)
    p.add_argument("--consumer",choices=EXPECTED,required=True)
    p.add_argument("--pg-major",type=int,required=True)
    p.add_argument("--pg-version",required=True)
    p.add_argument("--providers",required=True)
    p.add_argument("--out",type=Path,required=True)
    a=p.parse_args()
    print(stage(a.root.resolve(strict=True),a.consumer,a.pg_major,a.pg_version,
                json.loads(a.providers),a.out))
if __name__=="__main__":
    main()
