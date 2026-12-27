#!/usr/bin/env python3
"""Offline admission of one specific previously observed WinFlexBison archive.
No download, extraction, execution, logging of contents, or writing.
"""
import argparse, hashlib, io, json, os, pathlib, re, stat, struct, zipfile

NAME="win_flex_bison-2.5.24.zip"
ARCHIVE_BYTES=1042625
ARCHIVE_SHA="39c6086ce211d5415500acc5ed2d8939861ca1696aee48909c7f6daf5122b505"
EXE_NAME="win_flex.exe"
EXE_BYTES=569344
EXE_SHA="d370f1880fd7606325aefdf1bc10a0023187d63eb70455630550b609ff06cc46"
MAX_EXPANDED=536870912
MAX_MEMBERS=4096
WINDOWS=os.name=="nt"

def need(ok, code):
    if not ok: raise ValueError(code)
def sha(b): return hashlib.sha256(b).hexdigest()
def safe_path(n):
    return (n and not n.startswith("/") and "\\" not in n and "\0" not in n and
            not any(c in n for c in ':*?"<>|') and all(ord(c)>=32 and ord(c)!=127 for c in n)
            and all(x not in ("",".","..") and not x.endswith((" ",".")) for x in n.split("/")))
def windows_drive_type(root):
    # Windows drive metadata only; never open the original to determine
    # whether a network-mapped address is local.
    import ctypes
    from ctypes import wintypes
    fn=ctypes.WinDLL("kernel32",use_last_error=True).GetDriveTypeW
    fn.argtypes=(wintypes.LPCWSTR,)
    fn.restype=wintypes.UINT
    return fn(root)

def nonreparse(path,s):
    return (not stat.S_ISLNK(s.st_mode) and not path.is_symlink()
            and not (getattr(s,"st_file_attributes",0)&0x400))

def file_check(path):
    need(path.is_absolute() and path.name==NAME,"ORIGINAL_FULL_PATH_AND_NAME")
    if WINDOWS:
        # Fully-qualified UNC / device paths are not local-drive inputs.
        # A mapped drive can also point to a remote share. Accept known
        # local drive kinds, not unknown/absent/remote ones.
        need(re.fullmatch(r"[A-Za-z]:[\\/][^:]+",str(path)) is not None,
             "ORIGINAL_LOCAL_DRIVE_PATH")
        try: local=windows_drive_type(path.anchor)
        except (OSError,AttributeError): raise ValueError("ORIGINAL_NOT_LOCAL_DRIVE") from None
        need(local in (2,3,5,6),"ORIGINAL_NOT_LOCAL_DRIVE")
    try:
        s=path.lstat()
        need(stat.S_ISREG(s.st_mode) and nonreparse(path,s),"ORIGINAL_NOT_REGULAR_OR_REPARSE")
        # A regular leaf reached through a benign-looking directory
        # indirection does not establish the designated local source.
        for parent in path.parents:
            observed=parent.lstat()
            need(stat.S_ISDIR(observed.st_mode) and nonreparse(parent,observed),
                 "ORIGINAL_PARENT_NOT_REGULAR_OR_REPARSE")
    except OSError: raise ValueError("ORIGINAL_NOT_PROVIDED") from None
    need(s.st_size==ARCHIVE_BYTES,"ORIGINAL_SIZE")
    return validate_raw(path.read_bytes())

def validate_raw(raw):
    need(len(raw)==ARCHIVE_BYTES,"ORIGINAL_SIZE")
    need(sha(raw)==ARCHIVE_SHA,"ORIGINAL_SHA256")
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        entries=z.infolist()
        need(0<len(entries)<=MAX_MEMBERS and sum(e.file_size for e in entries)<=MAX_EXPANDED,"ARCHIVE_ROSTER_LIMIT")
        seen=set(); executable=[]
        for e in entries:
            n=e.filename[:-1] if e.is_dir() else e.filename
            need(safe_path(n) and n.casefold() not in seen,"ARCHIVE_UNSAFE_OR_DUPLICATE_PATH")
            seen.add(n.casefold())
            mode=stat.S_IFMT((e.external_attr>>16)&0xffff)
            need(mode in (0,stat.S_IFREG,stat.S_IFDIR) and not(e.flag_bits&1),"ARCHIVE_SPECIAL_OR_ENCRYPTED")
            if e.is_dir():
                need(e.file_size==0 and mode in (0,stat.S_IFDIR),"ARCHIVE_DIRECTORY")
            else:
                need(mode!=stat.S_IFDIR,"ARCHIVE_REGULAR_MEMBER")
                if pathlib.PurePosixPath(n).name.casefold()==EXE_NAME:
                    executable.append(n)
        need(executable==[EXE_NAME],"ARCHIVE_FLEX_EXE_ROSTER")
        need(z.testzip() is None,"ARCHIVE_CRC")
        exe=z.read(EXE_NAME)
        need(len(exe)==EXE_BYTES and sha(exe)==EXE_SHA,"FLEX_EXACT_EXE")
        need(exe[:2]==b"MZ" and len(exe)>64,"FLEX_PE_MZ")
        off=struct.unpack_from("<I",exe,60)[0]
        need(64<=off<=len(exe)-26 and exe[off:off+4]==b"PE\0\0","FLEX_PE_SIGNATURE")
        machine=struct.unpack_from("<H",exe,off+4)[0]
        flags,magic=struct.unpack_from("<HH",exe,off+22)
        need(machine==0x14c and magic==0x10b and flags&2 and not flags&0x2000,"FLEX_PE_I386_EXECUTABLE")
    return {"status":"LOCAL_ORIGINAL_STATIC_IDENTITY_ONLY","archive":{"bytes":len(raw),"sha256":sha(raw)},
            "member":{"path":EXE_NAME,"bytes":len(exe),"sha256":sha(exe),"machine":"I386"},
            "memberCount":len(entries),"crcVerified":True,"executed":False,"formalBindingCount":0}

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--original",type=pathlib.Path,required=True)
    args=ap.parse_args()
    print(json.dumps(file_check(args.original),sort_keys=True))
if __name__=="__main__":main()
