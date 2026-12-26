#!/usr/bin/env python3
"""Q3C same-build source/ZIP byte join, to be called by a reviewed private route.

No workflow, network, build, output admission, authority or signature. A
successful comparison alone is not proof that a compiler was invoked: the
existing private execution receipt must establish actual compilation, ownership
and cleanup. This is a missing comparison within #600, not a replacement gate.
"""
import argparse
import hashlib
import importlib.util
import json
import pathlib
import re

GENERATED=("q3c.c","dump.c","q3c-version.h")
SOURCE="SOURCES/q3c-2.0.6-corresponding-source.zip"
VERSION="36a237667878cb8e8ece5fe98cc0d703cb056a28"
ROUTES=(".github/workflows/build-extension.yml",".github/workflows/central-extension-attested.yml")
SHA64=r"[0-9a-f]{64}"
SHA40=r"[0-9a-f]{40}"

def need(condition, reason):
    if not condition:
        raise ValueError(reason)

def sha(b):
    return hashlib.sha256(b).hexdigest()

def facts(b):
    need(isinstance(b,bytes) and len(b)>0,"NONEMPTY_BYTES_REQUIRED")
    return {"bytes":len(b),"sha256":sha(b)}

def canonical(obj):
    return (json.dumps(obj,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()

def read_owned(root, path):
    root=root.resolve(strict=True)
    need(root.is_dir(),"OWNED_ROOT_REQUIRED")
    path=path.absolute()
    resolved=path.resolve(strict=True)
    need(path==resolved and resolved.is_relative_to(root) and resolved.is_file() and
         not any(p.is_symlink() for p in (path,*path.parents) if p.is_relative_to(root)),
         "LOCAL_OWNED_REGULAR_PATH_REQUIRED")
    return path.read_bytes()

def read_generated(work):
    return {n:read_owned(work,work/n) for n in GENERATED}

def validate_context(frame, control_lock):
    need(frame["schema"]=="pgextwin.final-candidate-private-frame/v1" and
         frame["slot_key"] in {f"q3c|{i}" for i in range(15,20)} and
         frame["mode"]=="BUILD_COMPARE" and frame["extension_upstream_commit"]==VERSION,
         "EXISTING_PRIVATE_FRAME_SCOPE")
    need(re.fullmatch(SHA40,frame["candidate_source_head"]) is not None and
         frame["candidate_source_head"]==control_lock["candidateSourceHead"] and
         re.fullmatch(SHA64,frame["effective_recipe_sha256"]) is not None and
         re.fullmatch(SHA64,frame["sdk"]["sha256"]) is not None,
         "FRAME_CONTROL_RECIPE_SDK_BINDING")
    return {"slotKey":frame["slot_key"],"candidateSourceHead":frame["candidate_source_head"],
            "effectiveRecipeSha256":frame["effective_recipe_sha256"],"sdkSha256":frame["sdk"]["sha256"]}

def make_checkpoint(generated,upstream,context,frame_sha,lock_sha):
    need(set(generated)==set(GENERATED) and len(upstream)==69,"INPUT_ROSTER")
    need(re.fullmatch(SHA64,frame_sha) is not None and re.fullmatch(SHA64,lock_sha) is not None,
         "EXISTING_REVIEWED_DIGEST_REQUIRED")
    return {"schema":"pgextwin.q3c-compiler-input-checkpoint/v1",
            "context":context,"privateFrameSha256":frame_sha,"reviewedControlLockSha256":lock_sha,
            "generated":{p:facts(v) for p,v in sorted(generated.items())},
            "upstreamRosterSha256":sha(canonical({p:facts(v) for p,v in sorted(upstream.items())}))}

def compare_compiler_inputs(checkpoint,generated,upstream,context,frame_sha,lock_sha):
    # Compare the exact existing emitted representation: Python equality
    # otherwise equates distinct JSON numeric values such as 42 and 42.0.
    need(canonical(checkpoint)==canonical(make_checkpoint(generated,upstream,context,frame_sha,lock_sha)),
         "COMPILER_INPUT_CHECKPOINT_DRIFT")

def checkpoint_from_bytes(raw):
    checkpoint=json.loads(raw)
    # checkpoint mode writes exactly canonical(...), create-exclusive, in the
    # owned build directory. Verify that same byte representation on re-read,
    # rather than silently re-serializing another input and reporting its SHA.
    need(type(checkpoint) is dict and raw==canonical(checkpoint),
         "COMPILER_INPUT_CHECKPOINT_EMITTED_BYTES_MISMATCH")
    return checkpoint

def join(helper,manifest,controls,date,upstream,generated,checkpoint,context,frame_sha,lock_sha,
         raw_source,raw_package,actual_dll,installed_dll):
    # generated = actual separately retained compiler input files. NEVER unpack
    # them from raw_source to substitute for the measured compiler input bytes.
    compare_compiler_inputs(checkpoint,generated,upstream,context,frame_sha,lock_sha)
    outer=helper["unzip"](raw_package,64*1024**2)
    expected_install={"lib/q3c.dll","share/extension/q3c.control"}
    expected_install.update("share/extension/"+p.removeprefix("scripts/") for p in upstream
                            if p.startswith("scripts/q3c--") and p.endswith(".sql"))
    # Count the Windows install targets irrespective of path casing. A ZIP-only
    # source/NOTICE member is not installed. Do not admit undeclared files under
    # lib/ or share/extension/ merely because the required files also exist.
    def is_install(p):
        parts=p.casefold().split("/")
        return parts[0]=="lib" or parts[:2]==["share","extension"]
    need(len(expected_install)==22 and {p for p in outer if is_install(p)}==expected_install,
         "FINAL_EXACT_INSTALL_ROSTER")
    need(outer.get("UPSTREAM-README.md")==upstream["README.md"],"FINAL_UPSTREAM_README_IDENTITY")
    info=json.loads(outer["PACKAGE-INFO.json"])
    pg=info["postgresql"]["major"]
    need(type(pg) is int and context["slotKey"]==f"q3c|{pg}","FINAL_PACKAGE_SLOT_MISMATCH")
    need(outer.get("lib/q3c.dll")==actual_dll==installed_dll,"FINAL_DLL_BUILD_INSTALL_BYTE_JOIN")
    helper["verify_nested"](raw_source,manifest,controls,date,upstream,generated)
    check=helper["inspect_final"](raw_package,raw_source,manifest,controls,date,upstream,generated)
    return {"status":"Q3C_SOURCE_AND_DLL_BYTE_JOIN_ONLY_NOT_FORMAL",
            "fixedSqlCount":check["sqlCount"],"source":facts(raw_source),"finalPackage":facts(raw_package),
            "dll":facts(actual_dll),"checkpointSha256":sha(canonical(checkpoint)),
            "context":context,"privateFrameSha256":frame_sha,"reviewedControlLockSha256":lock_sha,
            "generatedInputCount":len(generated),"upstreamInputCount":len(upstream),
            "actualCompileProvenByThisCheck":False,"actualRuntimeProvenByThisCheck":False,
            "formalBindingCount":0}

def load_helper(root):
    import runpy
    return runpy.run_path(str(root/"scripts/q3c-corresponding-source-v3.py"))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode",choices=("before-generator","checkpoint","post-finalize"))
    p.add_argument("--root",type=pathlib.Path,required=True)
    p.add_argument("--manifest",type=pathlib.Path,required=True)
    p.add_argument("--control-lock",type=pathlib.Path,required=True)
    p.add_argument("--control-lock-sha",required=True)
    p.add_argument("--private-frame",type=pathlib.Path,required=True)
    p.add_argument("--private-frame-sha",required=True)
    p.add_argument("--upstream",type=pathlib.Path,required=True)
    p.add_argument("--owned-work",type=pathlib.Path)
    p.add_argument("--generated-dir",type=pathlib.Path)
    p.add_argument("--checkpoint",type=pathlib.Path)
    p.add_argument("--source-zip",type=pathlib.Path)
    p.add_argument("--final-zip",type=pathlib.Path)
    p.add_argument("--built-dll",type=pathlib.Path)
    p.add_argument("--pg-root",type=pathlib.Path)
    a=p.parse_args()
    # Reuse #600 exact reviewed production profile. The existing candidate
    # still lacks both standard routes; these cannot be synthesized here.
    helper=load_helper(a.root)
    manifest,controls,date=helper["profile"](a.root,a.manifest,a.control_lock,a.control_lock_sha)
    lock=json.loads(a.control_lock.read_bytes())
    frame_raw=a.private_frame.read_bytes()
    need(sha(frame_raw)==a.private_frame_sha,"EXISTING_PRIVATE_FRAME_RAW_DIGEST")
    context=validate_context(json.loads(frame_raw),lock)
    upstream=helper["read_map"](a.upstream,manifest["upstreamFilesSHA256"])
    if a.mode=="before-generator":
        print(json.dumps({"status":"Q3C_UPSTREAM_INPUT_BYTE_MATCH_ONLY",
                          "upstreamCount":len(upstream),"context":context,"formalBindingCount":0},sort_keys=True))
        return
    need(a.owned_work and a.generated_dir and a.checkpoint,"OWNED_WORK_AND_CHECKPOINT_REQUIRED")
    owned=a.owned_work.resolve(strict=True)
    generated_dir=a.generated_dir.resolve(strict=True)
    need(generated_dir.is_relative_to(owned),"GENERATED_DIR_OUTSIDE_OWNED_WORK")
    g=read_generated(generated_dir)
    exports=json.loads(controls["extensions/q3c/exports.json"])["functions"]
    helper["generated_check"](g,upstream,manifest,date,exports)
    if a.mode=="checkpoint":
        dest=a.checkpoint.absolute()
        need(dest.parent.resolve(strict=True)==dest.parent and dest.parent.is_relative_to(owned),
             "CHECKPOINT_OUTSIDE_OWNED_WORK")
        with dest.open("xb") as f:
            f.write(canonical(make_checkpoint(g,upstream,context,a.private_frame_sha,a.control_lock_sha)))
        return
    need(a.source_zip and a.final_zip and a.built_dll and a.pg_root,"ACTUAL_OUTPUT_PATHS_REQUIRED")
    raw_source=read_owned(owned,a.source_zip)
    raw_package=read_owned(owned,a.final_zip)
    actual_dll=read_owned(owned,a.built_dll)
    installed_dll=read_owned(a.pg_root,a.pg_root/"lib/q3c.dll")
    checkpoint_raw=read_owned(owned,a.checkpoint)
    result=join(helper,manifest,controls,date,upstream,g,checkpoint_from_bytes(checkpoint_raw),context,
                a.private_frame_sha,a.control_lock_sha,raw_source,raw_package,actual_dll,installed_dll)
    need(result["checkpointSha256"]==sha(checkpoint_raw),"COMPILER_INPUT_CHECKPOINT_RECEIPT_SHA")
    print(json.dumps(result,sort_keys=True,allow_nan=False))

if __name__=="__main__":
    main()
