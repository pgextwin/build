#!/usr/bin/env python3
"""Proposed production Q3C source control profile; never the historical v2 route.
The control-lock digest must be independently bound to the existing trusted
candidate frame. This helper does not authorize builds, uploads or signing.
"""
import argparse, datetime, hashlib, io, json, pathlib, re, stat, zipfile

PREFIX="q3c-2.0.6/"
SOURCE="SOURCES/q3c-2.0.6-corresponding-source.zip"
EPOCH=(1980,1,1,0,0,0)
VERSION=b'#define Q3C_VERSION "2.0.6"\n'
# This clean candidate implements the normal producer only.
ROUTES={".github/workflows/build-extension.yml"}
FORBIDDEN={".github/workflows/fleet-rehearsal.yml","metadata/q3c-rehearsal.json","scripts/q3c-rehearsal.py"}
def need(ok,reason):
    if not ok: raise ValueError(reason)
def sha(b): return hashlib.sha256(b).hexdigest()
def safe(p):
    return (isinstance(p,str) and re.fullmatch(r"[A-Za-z0-9._/-]+",p) is not None
            and not p.startswith("/") and all(x not in ("",".","..") for x in p.split("/")))
def read_map(root,spec):
    found={}
    for p,h in spec.items():
        need(safe(p),"UNSAFE_CONTROL_PATH")
        f=root/p
        need(f.is_file() and not f.is_symlink() and f.resolve().is_relative_to(root.resolve()) and
             not any(q.is_symlink() for q in f.parents if q.is_relative_to(root)),"CONTROL_FILE_MISSING_OR_LINK")
        b=f.read_bytes();need(sha(b)==h,"SOURCE_OR_CONTROL_HASH_DRIFT")
        found[p]=b
    return found
def profile(root,manifest_path,lock_path,lock_sha):
    need(manifest_path.resolve()==(root/"extensions/q3c/corresponding-source.json").resolve(),
         "EXPLICIT_PRODUCTION_PROFILE_REQUIRED")
    manifest=json.loads(manifest_path.read_bytes())
    raw=lock_path.read_bytes();need(re.fullmatch("[a-f0-9]{64}",lock_sha or "") and sha(raw)==lock_sha,
                                   "TRUSTED_EXISTING_FRAME_CONTROL_LOCK_DIGEST_REQUIRED")
    lock=json.loads(raw)
    need(manifest["schema"]=="pgextwin.q3c-corresponding-source/v3" and
         lock["schema"]=="pgextwin.q3c-reviewed-control-lock/v1" and
         re.fullmatch("[a-f0-9]{40}",lock["candidateSourceHead"]) is not None,
         "PRODUCTION_PROFILE_SCHEMA_OR_CANDIDATE")
    need(manifest["upstreamCommit"]=="36a237667878cb8e8ece5fe98cc0d703cb056a28" and
         len(manifest["upstreamFilesSHA256"])==69,"Q3C_FIXED_UPSTREAM")
    expected=set(manifest["correspondingBuildFiles"])
    need(expected==set(lock["buildFilesSHA256"]) and ROUTES<=expected and not(expected&FORBIDDEN),
         "PRODUCTION_ROUTE_OR_CONTROL_ROSTER_UNSUPPLIED")
    need(lock["buildFilesSHA256"]["extensions/q3c/corresponding-source.json"]==sha(manifest_path.read_bytes()),
         "REVIEWED_PROFILE_BYTE_IDENTITY")
    date=lock["modificationDate"]
    need(datetime.date.fromisoformat(date).isoformat()==date,"ACTUAL_REVIEWED_MODIFICATION_DATE")
    controls=read_map(root,lock["buildFilesSHA256"])
    return manifest,controls,date
def header(kind,date):
    change=("Added PGDLLEXPORT to 22 SQL-callable function forward declarations." if kind=="q3c.c" else
            'Inserted line breaks only at "),Q3C_CONST(" boundaries; all table values are unchanged.')
    return (f"/*\n * Modified by pgextwin on {date} for Windows x64 MSVC builds.\n * {change}\n"
            " * Upstream segasai/q3c v2.0.6 (36a237667878cb8e8ece5fe98cc0d703cb056a28).\n"
            " * GPL-2.0-or-later; see upstream/COPYING and WINDOWS-MODIFICATIONS-NOTICE.txt.\n */\n").encode()
def prepare_c(up,functions,date):
    source=up["q3c.c"]; names={x.encode() for x in functions}
    official=set(re.findall(rb"'MODULE_PATHNAME',\s*'(\w+)'",up["scripts/q3c--2.0.6.sql"]))
    need(names==official==set(re.findall(rb"PG_FUNCTION_INFO_V1\(\s*(\w+)\s*\)",source)) and len(names)==22,
         "SQL_FUNCTION_ROSTER")
    seen=set()
    def fix(x):
        n=x.group(1)
        if n not in names: return x.group()
        need(n not in seen,"DUPLICATE_FORWARD_DECLARATION");seen.add(n)
        return b"PGDLLEXPORT "+x.group()
    source=re.sub(rb"(?m)^Datum ([A-Za-z0-9_]+)\(PG_FUNCTION_ARGS\);$",fix,source)
    need(seen==names,"MISSING_FORWARD_DECLARATION")
    return header("q3c.c",date)+source
def normalize(raw,m,date):
    raw=raw.replace(b"\r\n",b"\n")
    need(sha(raw)==m["dumpRawLfSHA256"],"GENERATOR_RAW_HASH")
    b=raw.replace(b"),Q3C_CONST(",b"),\nQ3C_CONST(")
    need(b.count(b"),\nQ3C_CONST(")>260000 and max(map(len,b.splitlines()))<4096,"GENERATOR_BOUNDARIES")
    return header("dump.c",date)+b
def generated_check(g,up,m,date,functions):
    need(set(g)=={"q3c.c","dump.c","q3c-version.h"} and g["q3c-version.h"]==VERSION,"GENERATED_ROSTER")
    need(g["q3c.c"]==prepare_c(up,functions,date),"ACTUAL_PREPARED_C_INPUT")
    hd=header("dump.c",date)
    need(g["dump.c"].startswith(hd),"GENERATED_MODIFICATION_NOTICE")
    raw=g["dump.c"][len(hd):].replace(b"),\nQ3C_CONST(",b"),Q3C_CONST(")
    need(g["dump.c"]==normalize(raw,m,date),"ACTUAL_GENERATED_DUMP_INPUT")
def notices(date):
    brief=(f"Q3C Windows modified/generated compiler inputs; pgextwin {date}.\n"
           "q3c.c: PGDLLEXPORT added to 22 upstream forward declarations. dump.c: only CRLF/LF and macro-boundary line wrapping.\n"
           'q3c-version.h: generated Q3C_VERSION "2.0.6". Unmodified upstream preserved; see upstream/COPYING.\n').encode()
    rebuild=("Use the exact reviewed Windows route and the build controls bundled in windows-build/. "
             "Use the same supported PostgreSQL SDK major, MSVC x64 and Python; resolve pinned inputs with the "
             "documented build-extension.yml / central-extension-attested.yml recipe. The adapter generates the three compiler inputs "
             "before compiling and this archive preserves those actual inputs. No signing credential is included or required to rebuild the source.\n").encode()
    return brief,rebuild
def package(m,controls,date,up,g):
    functions=json.loads(controls["extensions/q3c/exports.json"])["functions"]
    generated_check(g,up,m,date,functions)
    brief,rebuild=notices(date)
    data={**{PREFIX+"upstream/"+k:v for k,v in up.items()},
          **{PREFIX+"windows-build/"+k:v for k,v in controls.items()},
          **{PREFIX+"generated/"+k:v for k,v in g.items()},
          PREFIX+"WINDOWS-MODIFICATIONS-NOTICE.txt":brief,PREFIX+"REBUILD-WINDOWS.md":rebuild}
    return data
def zip_bytes(data):
    need(sum(map(len,data.values()))<=16*1024**2,"SOURCE_EXPANSION_CAP")
    out=io.BytesIO()
    with zipfile.ZipFile(out,"w") as z:
        for n,v in sorted(data.items()):
            need(safe(n),"UNSAFE_MEMBER")
            i=zipfile.ZipInfo(n,EPOCH);i.create_system=3;i.external_attr=0o100644<<16
            z.writestr(i,v,zipfile.ZIP_DEFLATED,compresslevel=9)
    b=out.getvalue();need(0<len(b)<=8*1024**2,"SOURCE_ARCHIVE_CAP")
    return b
def unzip(raw,cap):
    need(0<len(raw)<=cap,"ZIP_SIZE")
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        entries=z.infolist()
        need(0<len(entries)<=1000 and sum(v.file_size for v in entries)<=256*1024**2 and
             len({v.filename.casefold() for v in entries})==len(entries) and
             all(safe(v.filename) and not v.is_dir() and stat.S_IFMT(v.external_attr>>16) in (0,stat.S_IFREG)
                 and not v.flag_bits&1 for v in entries),"ZIP_ROSTER")
        return {i.filename:z.read(i) for i in entries}
def verify_nested(raw,m,controls,date,up,g):
    expected=package(m,controls,date,up,g)
    need(unzip(raw,8*1024**2)==expected and raw==zip_bytes(expected),"EXACT_CORRESPONDING_SOURCE_PACK")
    return expected
def inspect_final(raw,expected_source,m,controls,date,up,g):
    verify_nested(expected_source,m,controls,date,up,g)
    outer=unzip(raw,64*1024**2)
    need(outer[SOURCE]==expected_source and outer["LICENSE"]==up["COPYING"] and
         outer["NOTICE"]==controls["extensions/q3c/licenses/NOTICE"],"FINAL_SOURCE_OR_NOTICE_IDENTITY")
    expected_sql={n.removeprefix("scripts/"):v for n,v in up.items() if n.startswith("scripts/q3c--") and n.endswith(".sql")}
    actual_sql={n.removeprefix("share/extension/"):v for n,v in outer.items() if n.startswith("share/extension/") and n.endswith(".sql")}
    need(actual_sql==expected_sql and len(actual_sql)==20 and outer["share/extension/q3c.control"]==up["q3c.control"]
         and "lib/q3c.dll" in outer,"FINAL_EXACT_SQL_CONTROL_ROSTER")
    return {"status":"SOURCE_PACKAGE_MATCH_ONLY_NOT_FORMAL","sourceSha256":sha(expected_source),"sqlCount":20}
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode",choices=("check-controls","normalize","prepare-c","bundle","inspect-final"))
    p.add_argument("--root",type=pathlib.Path,required=True);p.add_argument("--manifest",type=pathlib.Path,required=True)
    p.add_argument("--control-lock",type=pathlib.Path,required=True);p.add_argument("--control-lock-sha",required=True)
    p.add_argument("--upstream",type=pathlib.Path);p.add_argument("--raw",type=pathlib.Path)
    p.add_argument("--dump",type=pathlib.Path);p.add_argument("--native",type=pathlib.Path);p.add_argument("--version",type=pathlib.Path)
    p.add_argument("--zip",type=pathlib.Path);p.add_argument("--package",type=pathlib.Path)
    a=p.parse_args();m,controls,date=profile(a.root,a.manifest,a.control_lock,a.control_lock_sha)
    if a.mode=="check-controls": print("Q3C_PRODUCTION_CONTROL_BYTES_MATCH_ONLY")
    elif a.mode=="normalize":
        with a.dump.open("xb") as f:f.write(normalize(a.raw.read_bytes(),m,date))
    else:
        up=read_map(a.upstream,m["upstreamFilesSHA256"])
        if a.mode=="prepare-c":
            with a.native.open("xb") as f:f.write(prepare_c(up,json.loads(controls["extensions/q3c/exports.json"])["functions"],date))
        elif a.mode=="bundle":
            g={"q3c.c":a.native.read_bytes(),"dump.c":a.dump.read_bytes(),"q3c-version.h":a.version.read_bytes()}
            b=zip_bytes(package(m,controls,date,up,g));verify_nested(b,m,controls,date,up,g)
            with a.zip.open("xb") as f:f.write(b)
        else:
            # Adapter output holds the actual generated C/H; never regenerate
            # them as a substitute for actual compilation input provenance.
            expected=a.zip.read_bytes();files=unzip(expected,8*1024**2)
            g={n:files[PREFIX+"generated/"+n] for n in ("q3c.c","dump.c","q3c-version.h")}
            print(json.dumps(inspect_final(a.package.read_bytes(),expected,m,controls,date,up,g),sort_keys=True))
if __name__=="__main__": main()
