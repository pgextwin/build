"""Collect original redistribution notice texts for the selected Windows Cargo graph.

This consumes the target-specific normal/no-proc-macro graph observed by Cargo
after the existing locked package build. It does not select SPDX alternatives,
assert link-map closure, fetch packages, or publish binaries/archives.
"""
import argparse
import hashlib
import json
import re
import tarfile
import tomllib
from pathlib import Path, PurePosixPath

TARGET = "x86_64-pc-windows-msvc"

ROOT = ("pg_parquet", "0.6.2")
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
LOCK_SHA = "64b64f4662053def6b2187c873b91bb64e35530f8e47b8f85a5914b15d11f351"
MAX_TEXT = 4 * 1024 * 1024
MAX_TOTAL = 64 * 1024 * 1024
NAME = re.compile(r"^([A-Za-z0-9_-]+) v([0-9][A-Za-z0-9.+-]*)(?: \(.+\))?(?: \(\*\))?$")
TEXT_NAME = re.compile(r"^(?:licen[cs]e|copying|copyright|notice|authors|third[-_ ]party(?:[-_ ](?:licenses?|notices?))?)(?:$|[._ -].*)", re.I)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def file_sha(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for block in iter(lambda:f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()

def selected_tree(text):
    pairs = set()
    for line in text.splitlines():
        if not line.strip():
            continue
        match=NAME.fullmatch(line.strip())
        if not match:
            raise ValueError("unrecognized cargo tree package row")
        pairs.add(match.groups())
    if ROOT not in pairs:
        raise ValueError("fixed package root missing from cargo tree")
    return sorted(pairs-{ROOT})

def package_index(metadata):
    packages={}
    for pkg in metadata["packages"]:
        key=(pkg["name"],pkg["version"])
        if key in packages:
            raise ValueError("ambiguous cargo metadata package identity")
        packages[key]=pkg
    root=packages.get(ROOT)
    if root is None or root["source"] is not None or metadata["resolve"]["root"] != root["id"]:
        raise ValueError("fixed local package root differs")
    return packages

def safe_relative(name):
    path=PurePosixPath(name)
    return (name and "\\" not in name and not path.is_absolute()
            and len(path.parts)>0 and all(x not in ("..",".") for x in path.parts)
            and not re.match(r"^[A-Za-z]:",name))

def declared_license_file(pkg):
    value=pkg.get("license_file")
    if value is None:
        return None
    # Cargo metadata may describe a relative or absolute local path. Only the
    # relative member path within this crate may leave the runner.
    raw=str(value).replace("\\","/")
    parent=str(pkg["manifest_path"]).replace("\\","/").rsplit("/",1)[0]
    if raw.startswith(parent+"/"):
        raw=raw[len(parent)+1:]
    if not safe_relative(raw):
        raise ValueError("declared license file escapes package")
    return raw

def is_notice(rel, declared):
    path=PurePosixPath(rel)
    return rel == declared or bool(TEXT_NAME.fullmatch(path.name)) or any(part.casefold()=="licenses" for part in path.parts[:-1])

def original_archive(cargo_home, key, checksum):
    name,version=key
    matches=sorted((Path(cargo_home)/"registry"/"cache").glob(f"*/{name}-{version}.crate"))
    for path in matches:
        if path.is_file() and file_sha(path)==checksum:
            return path
    raise ValueError("fixed crate cache archive missing or checksum mismatch")

def extract_texts(archive, key, declared):
    prefix=f"{key[0]}-{key[1]}/"
    found={}
    with tarfile.open(archive,mode="r:gz") as tar:
        for member in tar:
            if not member.name.startswith(prefix):
                # A root directory header may omit a trailing slash.
                if member.name==prefix[:-1] and member.isdir():
                    continue
                raise ValueError("unexpected crate archive root")
            rel=member.name[len(prefix):]
            if not rel:
                continue
            if not safe_relative(rel):
                raise ValueError("unsafe crate member path")
            if not is_notice(rel, declared):
                continue
            if member.isdir():
                continue
            if not member.isfile() or member.size>MAX_TEXT or member.size==0 or rel in found:
                raise ValueError("nonregular, empty, oversized or duplicate notice member")
            stream=tar.extractfile(member)
            if stream is None:
                raise ValueError("notice member unavailable")
            with stream:
                body=stream.read(MAX_TEXT+1)
            if len(body)!=member.size:
                raise ValueError("notice member length differs")
            # Never replace undecodable bytes with placeholders.
            body.decode("utf-8")
            found[rel]=body
    if declared is not None and declared not in found:
        raise ValueError("declared license file missing from exact crate")
    if not found:
        raise ValueError("no original license/notice text found in crate")
    # An AUTHORS/NOTICE file alone must not be called a license body.
    if declared is None and not any(
        re.match(r"^(?:licen[cs]e|copying)(?:$|[._ -])",PurePosixPath(name).name,re.I)
        or any(part.casefold()=="licenses" for part in PurePosixPath(name).parts[:-1])
        for name in found
    ):
        raise ValueError("license body not found; notice or attribution alone")
    return found


def upstream_notices(archive, key, pkg, checksum, fallback):
    """Use only fixed genuine originals absent from the locked crate."""
    entries=[x for x in fallback["packages"] if (x["name"],x["version"])==key]
    if len(entries)!=1 or fallback.get("lockSha256")!=LOCK_SHA:
        raise ValueError("no exact upstream notice fallback")
    entry=entries[0]
    if entry["crateSha256"]!=checksum or entry["licenseExpression"]!=pkg.get("license"):
        raise ValueError("upstream fallback identity differs")
    prefix=f"{key[0]}-{key[1]}/"
    with tarfile.open(archive,"r:gz") as t:
        def exact(name):
            item=t.getmember(prefix+name)
            if not item.isfile() or item.size>MAX_TEXT:
                raise ValueError("invalid crate source identity member")
            return t.extractfile(item).read()
        vcs=json.loads(exact(".cargo_vcs_info.json"))
        manifest=tomllib.loads(exact("Cargo.toml").decode("utf-8"))["package"]
    if (vcs["git"]["sha1"]!=entry["sourceCommit"] or vcs.get("path_in_vcs","")!=entry["pathInVcs"]
        or manifest.get("repository","").rstrip("/")!=entry["repository"]
        or manifest.get("license")!=entry["licenseExpression"]):
        raise ValueError("fixed upstream fallback source identity differs")
    if entry["relationship"]=="exact-crate-vcs-commit-ancestor-license":
        if entry["noticeCommit"]!=entry["sourceCommit"]:
            raise ValueError("upstream notice is not from exact crate commit")
    elif entry["relationship"]=="direct-child-license-only-upstream-correction":
        # The specific seahash 4.1.0 upstream direct child adds only LICENSE
        # to clarify its already-declared MIT terms; do not invent copyright.
        if (key!=("seahash","4.1.0") or entry["sourceCommit"]!="94b632aeac099031c373599313d5b5f0acbbaec0"
            or entry["noticeCommit"]!="3088c5c912b70b586d27bf553fbe964e025a2c89"
            or entry["directParent"]!=entry["sourceCommit"] or entry["changedPaths"]!=["LICENSE"]):
            raise ValueError("unreviewed upstream license correction")
    else:
        raise ValueError("unknown upstream fallback origin")
    texts={}
    for member in entry["members"]:
        body=fallback["texts"][member["sha256"]].encode("utf-8")
        blob=hashlib.sha1(f"blob {len(body)}".encode()+b"\x00"+body).hexdigest()
        if (not safe_relative(member["path"]) or len(body)!=member["bytes"]
            or sha(body)!=member["sha256"] or blob!=member["gitBlob"]):
            raise ValueError("upstream original notice bytes differ")
        ref=f"{entry['repository']}@{entry['noticeCommit']}:{member['path']}"
        if ref in texts:
            raise ValueError("duplicate upstream notice path")
        texts[ref]=body
    if not texts:
        raise ValueError("empty upstream license fallback")
    return texts, {k:v for k,v in entry.items() if k not in ("name","version","crateSha256","licenseExpression")}

def collect(metadata, tree, lock, cargo_home, fallback=None):
    lock_data=Path(lock).read_bytes()
    if sha(lock_data)!=LOCK_SHA:
        raise ValueError("fixed Cargo.lock mismatch")
    lock_rows=tomllib.loads(lock_data.decode("utf-8"))["package"]
    locks={(row["name"],row["version"],row.get("source")):row.get("checksum") for row in lock_rows}
    if len(locks)!=len(lock_rows):
        raise ValueError("duplicate lock identity")
    packages=package_index(metadata)
    selected=selected_tree(tree)
    groups={}
    rows=[]
    missing=[]
    total=0
    for key in selected:
        item={"name":key[0],"version":key[1]}
        try:
            pkg=packages[key]
            source=pkg["source"]
            checksum=locks[(key[0],key[1],source)]
            if source!=REGISTRY or not isinstance(checksum,str) or not re.fullmatch(r"[a-f0-9]{64}",checksum):
                raise ValueError("selected package lacks fixed crates.io lock checksum")
            item.update({"source":source,"crateSha256":checksum,"licenseExpression":pkg.get("license"),
                         "licenseSelectionMade":False})
            declared=declared_license_file(pkg)
            item["declaredLicenseFile"]=declared
            if not item["licenseExpression"] and declared is None:
                raise ValueError("license declaration missing")
            archive=original_archive(cargo_home,key,checksum)
            try:
                texts=extract_texts(archive,key,declared)
            except ValueError as error:
                if str(error)!="no original license/notice text found in crate" or declared is not None or fallback is None:
                    raise
                texts,item["upstreamNoticeEvidence"]=upstream_notices(archive,key,pkg,checksum,fallback)
            addition=sum(len(data) for data in texts.values())
            if total+addition>MAX_TOTAL:
                raise ValueError("notice collection exceeds bounded text size")
            total+=addition
            members=[]
            for rel,body in sorted(texts.items()):
                digest=sha(body)
                members.append({"path":rel,"bytes":len(body),"sha256":digest})
                group=groups.setdefault(digest,{"body":body,"refs":[]})
                if group["body"] != body:
                    raise ValueError("notice digest collision")
                group["refs"].append(f"{key[0]} {key[1]} :: {rel}")
            item["members"]=members
        except (KeyError, OSError, ValueError, UnicodeError, tarfile.TarError) as error:
            # Only controlled reason strings; no local path or archive URI output.
            reason=str(error) if isinstance(error,ValueError) and not isinstance(error,UnicodeError) else type(error).__name__
            missing.append({"name":key[0],"version":key[1],"reason":reason})
        rows.append(item)
    return rows,groups,missing

def render(rows,groups,partial):
    # Preserve exact source bytes in fenced blocks, deduplicating only exact SHA.
    lines=[b"# Third-party notices for pg_parquet 0.6.2 (Windows PG18)\n",
           b"Scope: locked Cargo normal dependency tree for x86_64-pc-windows-msvc, pg18, no default features; proc-macro dependencies excluded. This is a source-notice collection, not proof of actual final linker inclusion per file. SPDX alternatives are preserved without a new selection.\n"]
    if partial:
        lines.append(b"INCOMPLETE CANDIDATE: missing original evidence; do not use as a completed redistribution notice.\n")
    lines.append(b"\n## Package declarations\n")
    for row in rows:
        if "members" not in row:
            continue
        expr=row["licenseExpression"] or ("license-file: "+row["declaredLicenseFile"])
        lines.append(f"- {row['name']} {row['version']} — {expr}\n".encode())
        if "upstreamNoticeEvidence" in row:
            e=row["upstreamNoticeEvidence"]
            lines.append(f"  - Source: {e['repository']}@{e['sourceCommit']}; notice: {e['noticeCommit']}; {e['relationship']}\n".encode())
    lines.append(b"\n## Original license and attribution texts\n")
    for digest,group in sorted(groups.items()):
        text=group["body"]
        fence=b"\x60"*max(3,1+max((len(x) for x in re.findall(rb"\x60+",text)),default=0))
        lines.append(f"\n### SHA-256 {digest}\n".encode())
        lines.append(("\n".join("- "+ref for ref in sorted(group["refs"]))+"\n\n").encode())
        lines.extend([fence+b"\n",text,b"" if text.endswith(b"\n") else b"\n",fence+b"\n"])
    return b"".join(lines)

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--metadata",required=True)
    p.add_argument("--tree",required=True)
    p.add_argument("--lock",required=True)
    p.add_argument("--cargo-home",required=True)
    p.add_argument("--output",required=True)
    p.add_argument("--fallback")
    p.add_argument("--feature",required=True,choices=["pg15","pg16","pg17","pg18","pg19"])
    args=p.parse_args()
    out=Path(args.output)
    out.mkdir(parents=True,exist_ok=False)
    rows,groups,missing=collect(json.loads(Path(args.metadata).read_text(encoding="utf-8-sig")),
                               Path(args.tree).read_text(encoding="utf-8-sig"),args.lock,args.cargo_home,
                               json.loads(Path(args.fallback).read_text(encoding="utf-8")) if args.fallback else None)
    body=render(rows,groups,bool(missing))
    filename="THIRD-PARTY-NOTICES.partial.md" if missing else "THIRD-PARTY-NOTICES.md"
    (out/filename).write_bytes(body)
    facts={"schemaVersion":1,"scope":f"cargo tree normal,no-proc-macro (Windows target, {args.feature}, no-default-features)",
           "target":TARGET,"feature":args.feature,"lockSha256":LOCK_SHA,"packageVersion":ROOT[1],
           "selectedPackages":len(rows),"packagesWithOriginalTexts":sum("members" in x for x in rows),
           "distinctOriginalTexts":len(groups),"missing":missing,"packages":rows,
           "notice":{"name":filename,"bytes":len(body),"sha256":sha(body)},
           "originalTextCollectionComplete":not missing,"licenseAlternativesSelected":False,
           "permanentReferenceInstalled":False,"redistributionNoticeComplete":False,
           "rawSourceArchivesUploaded":False,"rawPackageUploaded":False}
    (out/"notice-collection.json").write_text(json.dumps(facts,indent=2,sort_keys=True)+"\n",encoding="utf-8")
    print(f"PG_PARQUET_NOTICE_COLLECTION packages={len(rows)} complete={not missing} texts={len(groups)} missing={len(missing)}")

if __name__=="__main__":
    main()
