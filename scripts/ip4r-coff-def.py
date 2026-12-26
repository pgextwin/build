#!/usr/bin/env python3
"""Build the .def from defined, external X64 COFF function pairs, never C text."""
import argparse
import collections
import json
from pathlib import Path
import re
import struct
import sys

MAGIC = "Pg_magic_func"
FINFO = "pg_finfo_"
NO_POSIX = {"ffs","_ffs","__imp_ffs","__imp__ffs","ffsl","ffsll","__imp_ffsl","__imp_ffsll"}
IDENTIFIER = re.compile(rb"[A-Za-z_][A-Za-z0-9_]{0,190}")


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def defined_externals(p):
    b = p.read_bytes()
    require(20 <= len(b) <= 32 * 1024**2, f"{p.name}: invalid object size")
    machine, sections, _, table, count, option, flags = struct.unpack_from("<HHIIIHH", b)
    require(machine == 0x8664 and 0 < sections <= 32767 and option == 0 and not flags & 0x2002,
            f"{p.name}: expected regular non-LTCG AMD64 MSVC COFF object")
    end = table + 18 * count
    require(count > 0 and table >= 20 + 40 * sections and end <= len(b) - 4,
            f"{p.name}: COFF symbols escaped the object")
    strings_len, = struct.unpack_from("<I", b, end)
    require(4 <= strings_len <= len(b) - end, f"{p.name}: invalid COFF string table")
    found = []
    i = 0
    while i < count:
        offset = table + 18 * i
        name = b[offset:offset+8]
        value, section, _, storage, aux = struct.unpack_from("<IhHBB", b, offset+8)
        require(i + aux < count, f"{p.name}: auxiliary record outside table")
        if storage == 2 and (section > 0 or (section == 0 and value == 0)):
            require(section <= sections, f"{p.name}: invalid defined symbol section")
            if name[:4] == b"\0\0\0\0":
                k, = struct.unpack_from("<I", name, 4)
                require(4 <= k < strings_len, f"{p.name}: name pointer outside COFF string table")
                term = b.find(b"\0", end+k, end+strings_len)
                require(term >= 0, f"{p.name}: unterminated COFF name")
                name = b[end+k:term]
            else:
                name = name.rstrip(b"\0")
            # MSVC x64 uses undecorated C identifiers here. Other externals
            # (e.g. compiler tags) are not part of our deliberately narrow ABI.
            if IDENTIFIER.fullmatch(name):
                symbol = name.decode("ascii")
                require(section > 0 or symbol not in NO_POSIX, f"{p.name}: forbidden raw POSIX relocation {symbol}")
                if section > 0:
                    found.append(symbol)
        i += 1 + aux
    return found


def abi_from_objects(spec, objects):
    expect = spec['functions']
    sql = spec['sqlFunctions']
    disabled = spec['disabledUpstream']
    require(len(objects) == len(spec['translationUnits']) == 6 and
            {p.stem for p in objects} == {Path(n).stem for n in spec['translationUnits']},
            "object roster differs from the six pinned translation units")
    require(len(expect) == len(set(expect)) == 282 and
            len(sql) == len(set(sql)) and set(sql) <= set(expect) and
            disabled == ["ip6_in_range_numeric"] and not set(disabled) & (set(expect) | set(sql)),
            "pinned active / SQL / upstream-disabled ABI contradiction")
    symbols = collections.Counter(n for p in objects for n in defined_externals(p))
    found = {n.removeprefix(FINFO) for n in symbols if n.startswith(FINFO)}
    require(found == set(expect), f"COFF finfo set mismatch: missing {sorted(set(expect)-found)}, unexpected {sorted(found-set(expect))}")
    require(not any(n in symbols for n in disabled), "upstream-disabled C symbol unexpectedly defined")
    # This also proves every C function reachable from the shipped SQL exists,
    # including overloads sharing one C symbol and upgrade-file definitions.
    exports = [MAGIC] + [n for f in sorted(found) for n in (f, FINFO+f)]
    require(len(exports) == 565 and all(symbols[n] == 1 for n in exports),
            "missing or duplicate COFF function definition or module magic")
    return exports


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--spec", type=Path, required=True)
    p.add_argument("--def", dest="out", type=Path, required=True)
    p.add_argument("objects", type=Path, nargs="+")
    a = p.parse_args()
    require(not a.out.exists(), ".def already exists")
    spec = json.loads(a.spec.read_bytes())
    out = abi_from_objects(spec, a.objects)
    a.out.write_bytes(("LIBRARY ip4r\nEXPORTS\n" + "\n".join("    "+n for n in out) + "\n").encode("ascii"))
    print(f"IP4R_COFF_SYMBOLS_OK functions={len(spec['functions'])} sql_bound={len(spec['sqlFunctions'])} exports={len(out)} upstream_disabled_absent=1 raw_posix_ffs_absent=1")


if __name__ == "__main__":
    try:
        main()
    except (OSError, KeyError, TypeError, ValueError, struct.error) as e:
        sys.exit(f"DENIED: {e}")
