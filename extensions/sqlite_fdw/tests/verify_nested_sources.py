"""Read back both source archives from the new unsigned ZIP."""
import hashlib
import io
import json
import pathlib
import sys
import zipfile

def digest(b):
    return hashlib.sha256(b).hexdigest()

def files(z):
    names=[x.filename.replace("\\","/") for x in z.infolist() if not x.is_dir()]
    if len(names)!=len(set(names)) or any(n.startswith("/") or ".." in n.split("/") for n in names):
        raise ValueError("Invalid or duplicate source ZIP member")
    return {n:z.read(x) for n,x in zip(names,[x for x in z.infolist() if not x.is_dir()])}

def verify_sources(package, extension_root, expected):
    p=expected["sqlite"]
    with zipfile.ZipFile(package) as z:
        if z.testzip() is not None: raise ValueError("Package CRC failed")
        source_bytes=z.read("source/sqlite_fdw-2.5.0-source.zip")
        sqlite_bytes=z.read("source/sqlite-amalgamation-3460000.zip")
    if len(sqlite_bytes)!=p["bytes"] or digest(sqlite_bytes)!=p["sha256"]:
        raise ValueError("Pinned SQLite amalgamation bytes changed")
    with zipfile.ZipFile(io.BytesIO(sqlite_bytes)) as z:
        if z.testzip() is not None: raise ValueError("SQLite archive CRC failed")
        sqlite=files(z)
    if set(sqlite)!={x["name"] for x in p["members"]}: raise ValueError("SQLite source roster differs")
    for x in p["members"]:
        b=sqlite[x["name"]]
        if len(b)!=x["bytes"] or digest(b)!=x["sha256"]: raise ValueError("SQLite source member differs")
    with zipfile.ZipFile(io.BytesIO(source_bytes)) as z:
        if z.testzip() is not None: raise ValueError("Corresponding source archive CRC failed")
        source=files(z)
    if len(source)!=p["sourceZipFileCount"]: raise ValueError("Corresponding source roster differs")
    root="sqlite_fdw-2.5.0/"
    current={root+"pgextwin/build.ps1":extension_root/"build.ps1",
             root+"pgextwin/patches/pg18-api.patch":extension_root/"patches/pg18-api.patch",
             root+"pgextwin/THIRD-PARTY-NOTICES.md":extension_root/"licenses/THIRD-PARTY-NOTICES.md"}
    for n,path in current.items():
        if source[n]!=path.read_bytes(): raise ValueError(f"Current corresponding source differs: {n}")
    verified=0
    for row in p["sourceZipObservedMembers"]:
        n=row["name"]
        if n in current: continue  # current script / exact fixed patch, not historical CRLF
        if len(source[n])!=row["bytes"] or digest(source[n])!=row["sha256"]:
            raise ValueError(f"Prior pinned source bytes differ: {n}")
        verified+=1
    return {"correspondingSource": {"bytes":len(source_bytes),"sha256":digest(source_bytes),
             "members":len(source),"crc":True,"verifiedPriorMembers":verified,
             "verifiedCurrentBuildInputs":len(current)},
            "sqliteAmalgamation": {"bytes":len(sqlite_bytes),"sha256":digest(sqlite_bytes),"members":len(sqlite),"crc":True}}

def main():
    package,root,receipt=map(pathlib.Path,sys.argv[1:])
    data=json.loads(receipt.read_bytes())
    expected=json.loads((root/"input.json").read_bytes())
    data["sourceArchives"]=verify_sources(package,root,expected)
    receipt.write_text(json.dumps(data,indent=2),encoding="utf-8")

if __name__=="__main__":
    main()
