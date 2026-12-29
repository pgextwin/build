#!/usr/bin/env python3
"""Replay only cargo-about's machine-dependent path fields for the historical hash.
The complete replayed JSON is still checked against the original exact SHA; this
does not edit a license body or dependency graph, or accept a new digest.
"""
import argparse
import json
import re
from pathlib import Path, PureWindowsPath

HISTORICAL = PureWindowsPath(r"D:\a\_temp\bounded-probe-pg_jsonschema")
PATH_KEYS = {"source_path", "manifest_path", "src_path", "license_file", "readme", "path"}
STRING = re.compile(rb'"(?:[^"\\]|\\.)*"')
COLON = re.compile(rb"\s*:\s*")

def replay(raw, source_dir, cargo_home):
    json.loads(raw)
    src, cargo = PureWindowsPath(source_dir), PureWindowsPath(cargo_home)
    if not src.is_absolute() or not cargo.is_absolute() or src == cargo:
        raise ValueError("absolute distinct source and Cargo roots required")
    mapping = [(src, HISTORICAL/"source"), (cargo, HISTORICAL/"cargo")]
    patterns = [(str(a),str(b)) for a,b in mapping]
    patterns += [(a.as_posix(),b.as_posix()) for a,b in mapping]
    ids = [(a.as_uri(),b.as_uri()) for a,b in mapping]
    def translate(value, key):
        pairs=ids if key=="id" else patterns
        for old,new in pairs:
            prefix="path+" if key=="id" else ""
            before=prefix+old
            if value[:len(before)].casefold()!=before.casefold():
                continue
            suffix=value[len(before):]
            if suffix and suffix[0] not in "\\/#":
                continue
            return prefix+new+suffix
        return value
    # Preserve serialization exactly outside the changed path value tokens.
    # The raw JSON is already valid, so a quoted token followed by ':' is a key.
    pieces=[]; pos=0; changes=0
    for tok in STRING.finditer(raw):
        key=json.loads(tok.group())
        if key not in PATH_KEYS and key!="id":
            continue
        match=COLON.match(raw,tok.end())
        if not match: continue
        val=STRING.match(raw,match.end())
        if not val: continue
        value=json.loads(val.group())
        new=translate(value,key)
        if new==value: continue
        pieces.append(raw[pos:val.start()])
        pieces.append(json.dumps(new,ensure_ascii=False).encode("utf-8"))
        pos=val.end(); changes+=1
    pieces.append(raw[pos:])
    result=b"".join(pieces)
    json.loads(result)
    return result,changes

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--raw",required=True,type=Path)
    p.add_argument("--output",required=True,type=Path)
    p.add_argument("--source-dir",required=True)
    p.add_argument("--cargo-home",required=True)
    a=p.parse_args()
    if a.output.exists() or a.output.is_symlink():
        raise ValueError("path replay output must be new")
    result, count=replay(a.raw.read_bytes(),a.source_dir,a.cargo_home)
    with a.output.open("xb") as f:f.write(result)
    print("Historical cargo-about path fields replayed:",count)

if __name__=="__main__":
    main()
