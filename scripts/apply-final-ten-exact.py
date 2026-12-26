#!/usr/bin/env python3
"""Bounded exact patch and source-roster verification for the draft final-ten recipe ports.
No discovery, downloads, package creation, SQL execution or expected-output modification.
The parser bodies below originate from the accepted #567 and #554 diagnostic code.
"""
import argparse, hashlib, json, pathlib, re, stat, subprocess, sys

def need(ok, reason):
    if not ok:
        raise RuntimeError(reason)
def sha(b): return hashlib.sha256(b).hexdigest()
def fact(b): return {"bytes":len(b),"sha256":sha(b)}
def blob(b): return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def archive_name(n):
    need(re.fullmatch(r"[A-Za-z0-9_./+@ -]+",n) is not None
         and not n.startswith("/") and all(x not in ("",".","..") for x in n.split("/")),"unsafe path")

def apply_patch(base,patch):
 out=dict(base); total=0; modified=[]; path=None; positions={}; lines=patch.splitlines(keepends=True);i=0
 while i<len(lines):
  line=lines[i]
  if line.startswith("diff --git a/"):
   paths=line.strip().split(); path=paths[2][2:]; assert paths[3][2:]==path;modified.append(path);positions[path]=(0,0,[])
   i+=1;continue
  if not line.startswith("@@ "):i+=1;continue
  assert path and path in base
  old_start,old_n,new_start,new_n=[int(s) if s is not None else 1 for s in re.match(r'^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@',line).groups()]
  src=base[path].splitlines(keepends=True); offset,current,buf=positions[path]
  start=old_start-1 if old_n else old_start
  assert start>=current and new_start-1==start+offset,(path,line,start,offset)
  buf.extend(src[current:start]); i+=1; old=[];new=[]
  while i<len(lines) and not lines[i].startswith(("diff --git a/","@@ ")):
   x=lines[i]; assert x[0] in " +-",(path,x[:40])
   if x[0] in " -":old.append(x[1:].encode())
   if x[0] in " +":new.append(x[1:].encode())
   i+=1
  assert len(old)==old_n and len(new)==new_n,(path,line,len(old),len(new))
  assert src[start:start+old_n]==old,(path,line)
  buf.extend(new);positions[path]=(offset+new_n-old_n,start+old_n,buf);total+=1
 for path in modified:
  off,current,buf=positions[path];out[path]=b"".join(buf+base[path].splitlines(keepends=True)[current:])
 return out,total,modified

def apply_pg19_exact_context(base,patch):
    # The first patch shifts offsets in three files. The PG19-only patch must
    # match each complete old hunk uniquely at or after the preceding hunk;
    # no fuzz/whitespace matching and full final postimage pin below.
    out=dict(base);path=None;changed=[];count=0;positions={}
    ls=patch.splitlines(keepends=True);i=0
    while i<len(ls):
        line=ls[i]
        if line.startswith("diff --git a/"):
            ps=line.strip().split();path=ps[2][2:]
            need(ps[3][2:]==path and path in base and path not in positions,"PG19_PATCH_PATH")
            changed.append(path);positions[path]=0;i+=1;continue
        if not line.startswith("@@ "):i+=1;continue
        need(path in positions,"PG19_PATCH_HUNK_PATH")
        m=re.match(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@",line)
        need(m is not None,"PG19_PATCH_HUNK_HEADER")
        oldn=int(m.group(2)) if m.group(2) is not None else 1
        newn=int(m.group(4)) if m.group(4) is not None else 1
        i+=1;old=[];new=[]
        while i<len(ls) and not ls[i].startswith(("diff --git a/","@@ ")):
            x=ls[i];need(x[0] in " +-","PG19_PATCH_HUNK_CONTENT")
            if x[0] in " -":old.append(x[1:].encode())
            if x[0] in " +":new.append(x[1:].encode())
            i+=1
        need(len(old)==oldn and len(new)==newn,"PG19_PATCH_HUNK_LENGTH")
        rows=out[path].splitlines(keepends=True)
        valid=[j for j in range(positions[path],len(rows)-oldn+1) if rows[j:j+oldn]==old]
        need(len(valid)==1,"PG19_PATCH_UNIQUE_CONTEXT")
        j=valid[0]
        out[path]=b"".join(rows[:j]+new+rows[j+oldn:])
        positions[path]=j+newn;count+=1
    return out,count,changed


def lf_lines(b):
    """Lossless LF-separated records. No decoding, checkout, newline transformation or fuzz."""
    parts=b.split(b"\n")
    return [part+b"\n" for part in parts[:-1]] + ([parts[-1]] if parts[-1] else [])

def exact_patch_postimages(raw, originals, expected, evidence):
    """Interpret only the fixed 56-hunk Git unified diff on its five pinned source byte strings.

    No offset search, whitespace ignore, missing-line reconstruction or path expansion.
    Build and verify all postimages in memory before any source file changes.
    """
    need(raw.endswith(b"\n") and b"\r" not in raw,"PATCH_FORMAT_LF")
    lines=lf_lines(raw)
    i=0
    candidates={}
    counts={}
    total_hunks=0
    evidence["bytePatchMethod"]="STRICT_RAW_LF_RECORDS_EXACT_INDEX_NO_FUZZ"
    evidence["plannedPostimages"]={}
    while i<len(lines):
        match=re.fullmatch(rb"diff --git a/([A-Za-z0-9_./-]+) b/([A-Za-z0-9_./-]+)\n",lines[i])
        need(match is not None,"PATCH_FILE_HEADER")
        path=match[1].decode("ascii")
        need(match[1]==match[2] and path in expected and path in originals and path not in candidates,
             "PATCH_PATH_SET")
        archive_name(path)
        need(i+3<len(lines),"PATCH_FILE_HEADER_TRUNCATED")
        index=re.fullmatch(rb"index ([0-9a-f]{7,40})\.\.([0-9a-f]{7,40}) 100644\n",lines[i+1])
        need(index is not None and lines[i+2]==b"--- a/"+match[1]+b"\n" and
             lines[i+3]==b"+++ b/"+match[1]+b"\n","PATCH_INDEX_OR_PATH")
        before=originals[path]
        prior_blob=blob(before)
        evidence["plannedPostimages"][path]={"preimage":fact(before),"preimageGitBlob":prior_blob,
                                              "expectedPostimageSha256":expected[path]}
        need(prior_blob.startswith(index[1].decode("ascii")),"PATCH_PREIMAGE_GIT_INDEX")
        out=lf_lines(before)
        delta=0;count=0;previous_end=0
        i+=4
        while i<len(lines) and lines[i].startswith(b"@@ "):
            h=re.fullmatch(rb"@@ -([1-9][0-9]*)(?:,([0-9]+))? \+([1-9][0-9]*)(?:,([0-9]+))? @@[^\n]*\n",lines[i])
            need(h is not None,"PATCH_HUNK_HEADER")
            old_start=int(h[1]); nold=int(h[2] or b"1")
            new_start=int(h[3]); nnew=int(h[4] or b"1")
            need(nold>0 and nnew>0 and new_start==old_start+delta, "PATCH_HUNK_POSITION")
            pos=old_start-1+delta
            need(pos>=previous_end and pos+nold<=len(out), "PATCH_HUNK_RANGE")
            i+=1
            a=[];b=[]
            while len(a)<nold or len(b)<nnew:
                need(i<len(lines),"PATCH_HUNK_TRUNCATED")
                row=lines[i];i+=1
                marker=row[:1]
                need(marker in (b" ",b"-",b"+") and row.endswith(b"\n"),"PATCH_HUNK_RECORD")
                if marker in (b" ",b"-"): a.append(row[1:])
                if marker in (b" ",b"+"): b.append(row[1:])
                need(len(a)<=nold and len(b)<=nnew,"PATCH_HUNK_COUNT")
            need(out[pos:pos+nold]==a,"PATCH_HUNK_CONTEXT_BYTES")
            out[pos:pos+nold]=b
            delta+=nnew-nold;previous_end=pos+nnew
            count+=1;total_hunks+=1
        need(count>0,"PATCH_FILE_NO_HUNKS")
        candidate=b"".join(out)
        got=fact(candidate);post_blob=blob(candidate)
        evidence["plannedPostimages"][path].update(
            {"candidate":got,"candidateGitBlob":post_blob,"hunks":count,
             "byteMatch":got["sha256"]==expected[path],"gitIndexMatch":post_blob.startswith(index[2].decode("ascii"))})
        need(got["sha256"]==expected[path] and post_blob.startswith(index[2].decode("ascii")),
             "PATCH_STRICT_POSTIMAGE")
        candidates[path]=candidate;counts[path]=count
    evidence["hunksByPath"]=counts; evidence["verifiedHunks"]=total_hunks
    need(set(candidates)==set(expected)==set(originals) and total_hunks==56,
         "PATCH_COMPLETE_HUNK_AND_FILE_SET")
    return candidates


def verify_fact(b, spec):
    need(fact(b)=={"bytes":spec["bytes"],"sha256":spec["sha256"]},"input fact mismatch")
def plan_final(files, lock, pg, patch, extra=None):
    need(__debug__,"assert-enabled Python required")
    need(pg in (15,16,17,18,19),"unsupported PostgreSQL major")
    need(set(files)==set(lock["sourceFiles"]),"fixed source member roster mismatch")
    for n,b in files.items():
        verify_fact(b,lock["sourceFiles"][n])
    prop=lock["patch"]
    verify_fact(patch,prop)
    ext=lock["extension"]
    if ext=="rum":
        fixed,count,changed=apply_patch(files,patch.decode("utf-8"))
        need(count==prop["hunks"]==21 and set(changed)==set(prop["postimages"]),"RUM base hunk set")
        for n,s in prop["postimages"].items():
            need((len(files[n]),sha(files[n]),len(fixed[n]),sha(fixed[n]))==
                 (s["oldBytes"],s["oldSha256"],s["newBytes"],s["newSha256"]),"RUM base postimage")
        if pg==19:
            x=lock["pg19Compat"]
            verify_fact(extra,x)
            need(blob(extra)==x["gitBlob"],"RUM PG19 compatibility blob")
            base_fixed=fixed
            fixed,more,changed=apply_pg19_exact_context(base_fixed,extra.decode("utf-8"))
            need(more==35 and set(changed)==set(x["changed"]),"RUM PG19 hunk roster")
            need({n for n in files if fixed[n]!=files[n]}==set(x["stackPostimages"]),"RUM PG19 exact changes")
            for n,s in x["stackPostimages"].items():
                need((len(files[n]),sha(files[n]),len(base_fixed[n]),sha(base_fixed[n]),len(fixed[n]),sha(fixed[n]))==
                     (s["oldBytes"],s["oldSha256"],s["baseBytes"],s["baseSha256"],s["newBytes"],s["newSha256"]),
                     "RUM combined postimage mismatch")
            count+=more
        else:
            need(extra is None,"PG19 patch on non-PG19")
            need({n for n in files if fixed[n]!=files[n]}==set(prop["postimages"]),"RUM base exact changes")
    elif ext=="pg_tle":
        need(extra is None and blob(patch)==prop["gitBlob"],"pg_tle patch identity")
        expected=prop["postimagesSha256"]
        planned=exact_patch_postimages(patch,{n:files[n] for n in expected},expected,{})
        fixed={**files,**planned}
        count=56
        need({n for n in files if fixed[n]!=files[n]}==set(expected),"pg_tle fixed five changes")
    else:
        raise RuntimeError("unsupported extension")
    expected=[n for n in files if n.startswith(("expected/","test/expected/"))]
    need(len(expected)==lock["expectedCount"] and all(fixed[n]==files[n] for n in expected),"expected output unchanged")
    need(set(fixed)==set(files),"unexpected source paths")
    return fixed,count

def filesystem_members(root, lock):
    # git tracked set is checked before file access; no source fetch.
    result=subprocess.run(["git","-C",str(root),"ls-files","-z"],capture_output=True,check=True)
    roster=result.stdout.decode("utf-8").split("\0")[:-1]
    need(len(roster)==len(set(roster)) and set(roster)==set(lock["sourceFiles"]),"git source roster")
    need(not any(pathlib.Path(root/n).is_symlink() for n in roster),"source symlink")
    out={}
    for n in roster:
        archive_name(n)
        p=root/n
        need(p.is_file() and p.resolve().is_relative_to(root) and
             not (getattr(p,"is_junction",lambda:False)()),"source member path")
        out[n]=p.read_bytes()
    return out

def result_facts(fixed, count, old):
    return {"hunks":count,"changedFiles":{n:fact(b) for n,b in fixed.items() if b!=old[n]},
            "fixedExpectedChanged":False}

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--extension-dir",type=pathlib.Path,required=True)
    ap.add_argument("--source",type=pathlib.Path,required=True)
    ap.add_argument("--pg",type=int,required=True)
    ap.add_argument("--apply",action="store_true")
    ap.add_argument("--verify-applied",action="store_true")
    a=ap.parse_args()
    root=a.source.resolve(strict=True);ext=a.extension_dir.resolve(strict=True)
    lock=json.loads((ext/"final-ten-input-lock.json").read_text(encoding="utf-8"))
    commit=subprocess.run(["git","-C",str(root),"rev-parse","HEAD"],capture_output=True,check=True).stdout.decode().strip()
    need(commit==lock["sourceCommit"],"git source commit")
    need(not (a.apply and a.verify_applied),"exclusive mode")
    files=filesystem_members(root,lock)
    if a.verify_applied:
        expected={n:v["sha256"] for n,v in lock["sourceFiles"].items()}
        prop=lock["patch"]
        if lock["extension"]=="rum":
            post=lock["pg19Compat"]["stackPostimages"] if a.pg==19 else prop["postimages"]
            expected.update({n:v["newSha256"] for n,v in post.items()})
        else:
            expected.update(prop["postimagesSha256"])
        need(all(sha(files[n])==expected[n] for n in files),"patched tracked member changed")
        print(json.dumps({"verifiedPatchedTrackedMembers":len(files),"fixedExpectedChanged":False}))
        return
    neat=subprocess.run(["git","-C",str(root),"status","--porcelain","--untracked-files=all"],capture_output=True,check=True)
    need(not neat.stdout,"source checkout not pristine")
    raw=(ext/lock["patch"]["path"]).read_bytes()
    extra=(ext/lock["pg19Compat"]["patchPath"]).read_bytes() if lock["extension"]=="rum" and a.pg==19 else None
    fixed,count=plan_final(files,lock,a.pg,raw,extra)
    if a.apply:
        # Every prospective postimage is verified before the first write.
        for n,b in fixed.items():
            if b!=files[n]:
                need((root/n).read_bytes()==files[n],"source changed while validating")
        for n,b in fixed.items():
            if b!=files[n]:
                (root/n).write_bytes(b)
                need((root/n).read_bytes()==b,"written patch postimage")
        need(filesystem_members(root,lock)==fixed,"source re-read drift")
    print(json.dumps(result_facts(fixed,count,files),sort_keys=True))
if __name__=="__main__":
    main()
