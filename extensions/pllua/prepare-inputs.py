#!/usr/bin/env python3
import argparse, hashlib, io, json, re, struct, tarfile
from pathlib import Path,PurePosixPath
def H(v):return hashlib.sha256(v).hexdigest()
def need(p,m):
 if not p:raise ValueError(m)
def lua(archive, root, pin, notice):
 b=archive.read_bytes();need(len(b)==pin['archivesize'] and H(b)==pin['archiveSHA256'],'Lua archive source hash')
 base='lua-'+pin['version']+'/src/'
 seen=set(); root.mkdir()
 with tarfile.open(fileobj=io.BytesIO(b),mode='r:gz') as t:
  for m in t:
   if not m.name.startswith(base) or m.isdir():continue
   k=m.name.removeprefix(base);p=PurePosixPath(k)
   if p.suffix not in ('.c','.h'):continue
   need(len(p.parts)==1 and k in pin['filesSHA256'] and k not in seen and m.isfile() and m.size<=1024*1024,'unsafe or unknown Lua source entry')
   z=t.extractfile(m).read(); need(H(z)==pin['filesSHA256'][k],'Lua source mismatch '+k)
   (root/k).write_bytes(z);seen.add(k)
 need(seen==set(pin['filesSHA256']),'incomplete Lua source')
 z=(root/'lua.h').read_bytes();i=z.rfind(b'/********');j=z.index(b'******/',i)+7
 z=z[i:j]+b'\n';need(z==notice.read_bytes() and H(z)==pin['licenseExcerptSHA256'],'Lua original notice differs')
def coff(chunk):
 # One COFF .rdata section, with two external public symbols denoting limits of unmodified luac output.
 need(chunk.startswith(b'\x1bLua\x54') and 16<len(chunk)<1024*1024,'expected Lua 5.4 luac bytecode')
 start=b'_binary_src_compat_luac_start\0';end=b'_binary_src_compat_luac_end\0'
 hdr=struct.pack('<HHIIIHH',0x8664,1,0,60+len(chunk),2,0,0)
 sec=struct.pack('<8sIIIIIIHHI',b'.rdata\0\0',0,0,len(chunk),60,0,0,0,0,0x40300040)
 def symbol(k,v):return struct.pack('<IIIhHBB',0,k,v,1,0,2,0)
 return hdr+sec+chunk+symbol(4,0)+symbol(4+len(start),len(chunk))+struct.pack('<I',4+len(start)+len(end))+start+end
if __name__=='__main__':
 p=argparse.ArgumentParser();sub=p.add_subparsers(dest='command',required=True)
 q=sub.add_parser('extract-lua')
 for name in ['archive','output','pins','notice']:q.add_argument('--'+name,required=True,type=Path)
 q=sub.add_parser('coff')
 for name in ['chunk','output']:q.add_argument('--'+name,required=True,type=Path)
 a=p.parse_args()
 try:
  if a.command=='extract-lua':lua(a.archive,a.output,json.loads(a.pins.read_bytes())['lua'],a.notice)
  else:a.output.write_bytes(coff(a.chunk.read_bytes()))
 except (ValueError,OSError,tarfile.TarError,KeyError) as e:p.exit(1,'DENIED: '+str(e)+'\n')
