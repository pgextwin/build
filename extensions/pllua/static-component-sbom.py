#!/usr/bin/env python3
"""Represent the pinned Lua that is statically linked into pllua.dll."""
import argparse,json
from pathlib import Path
P='SPDXRef-pinned-lua-5-4-9'
def add(data, born, zipname):
 p={"SPDXID":P,"name":"Lua","versionInfo":born["version"],"downloadLocation":born["archiveURL"],
    "filesAnalyzed":False,"licenseConcluded":"MIT","licenseDeclared":"MIT",
    "copyrightText":"Copyright (C) 1994-2026 Lua.org, PUC-Rio.",
    "checksums":[{"algorithm":"SHA256","checksumValue":born["archiveSHA256"]}],
    "sourceInfo":"Digest is of the hash-verified official source archive linked into pllua.dll. The Lua runtime is not distributed as a separate binary."}
 roots=[v for v in data["packages"] if v.get("name")==zipname]
 if len(roots)!=1 or any(v.get("SPDXID")==P for v in data["packages"]):raise ValueError("Unique source package and unnamed Lua asset required")
 r={"spdxElementId":roots[0]["SPDXID"],"relationshipType":"STATIC_LINK","relatedSpdxElement":P}
 data["packages"].append(p);data.setdefault("relationships",[]).append(r)
 return data
if __name__=="__main__":
 c=argparse.ArgumentParser();c.add_argument("--sbom",required=True,type=Path);c.add_argument("--zip",required=True,type=Path);q=c.parse_args()
 pins=json.loads((Path(__file__).parent/"build-inputs.json").read_bytes())["lua"]
 src=json.loads(q.sbom.read_bytes());dst=add(src,pins,q.zip.stem)
 q.sbom.write_text(json.dumps(dst,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
