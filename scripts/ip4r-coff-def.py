#!/usr/bin/env python3
"""Build the .def from defined, external X64 COFF function pairs.

The SQL-bound C symbols are parsed from the pinned upstream SQL files;
counts and the .def hash are pinned in exports.json instead of listing
every function name there.
"""
import argparse
import collections
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

MAGIC = "Pg_magic_func"
FINFO = "pg_finfo_"
NO_POSIX = {"ffs","_ffs","__imp_ffs","__imp__ffs","ffsl","ffsll","__imp_ffsl","__imp_ffsll"}
IDENTIFIER = re.compile(rb"[A-Za-z_][A-Za-z0-9_]{0,190}")
SQL_FUNCTION = re.compile(
    r"CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+(?:\w+\.)?(\w+)\s*\([^;]*?\)"
    r"\s+RETURNS\s+[^;]*?AS\s+'MODULE_PATHNAME'\s*(?:,\s*'(\w+)')?\s+LANGUAGE\s+C\b",
    re.IGNORECASE | re.DOTALL)
SQL_AS = re.compile(r"AS\s+'MODULE_PATHNAME'", re.IGNORECASE)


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


def sql_functions(spec, upstream):
    names = set()
    for rel in spec['sqlFiles']:
        require(re.fullmatch(r"scripts/[A-Za-z0-9_.-]+\.sql", rel),
                f"unexpected pinned SQL file {rel}")
        text = (upstream / rel).read_text(encoding="ascii")
        found = [m.group(2) or m.group(1) for m in SQL_FUNCTION.finditer(text)]
        # Every C-language definition must be parsed; probin references in
        # upgrade DO blocks are not definitions and carry no AS clause.
        require(len(found) == len(SQL_AS.findall(text)),
                f"{rel}: unparsed MODULE_PATHNAME definition")
        names.update(found)
    require(len(names) == spec['expectedSqlFunctions'],
            f"SQL-bound C symbol count {len(names)} != pinned {spec['expectedSqlFunctions']}")
    return names


def abi_from_objects(spec, objects, sql):
    disabled = spec['disabledUpstream']
    require(len(objects) == len(spec['translationUnits']) == 6 and
            {p.stem for p in objects} == {Path(n).stem for n in spec['translationUnits']},
            "object roster differs from the six pinned translation units")
    require(spec['expectedMagic'] == MAGIC and
            disabled == ["ip6_in_range_numeric"] and not set(disabled) & sql,
            "pinned magic / upstream-disabled ABI contradiction")
    symbols = collections.Counter(n for p in objects for n in defined_externals(p))
    found = {n.removeprefix(FINFO) for n in symbols if n.startswith(FINFO)}
    require(len(found) == spec['expectedFunctions'],
            f"COFF finfo count {len(found)} != pinned {spec['expectedFunctions']}")
    require(sql <= found,
            f"SQL-bound C symbols missing from COFF: {sorted(sql-found)}")
    require(not any(n in symbols for n in disabled), "upstream-disabled C symbol unexpectedly defined")
    # This also proves every C function reachable from the shipped SQL exists,
    # including overloads sharing one C symbol and upgrade-file definitions.
    exports = [MAGIC] + [n for f in sorted(found) for n in (f, FINFO+f)]
    require(len(exports) == spec['expectedExports'] and
            all(symbols[n] == 1 for n in exports),
            "missing or duplicate COFF function definition or module magic")
    extra = spec['extraDllExports']
    require(len(extra) == len(set(extra)) and not set(extra) & set(exports) and
            spec['expectedDllExports'] == len(exports) + len(extra),
            "pinned DLL export accounting contradiction")
    return exports


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--spec", type=Path, required=True)
    p.add_argument("--upstream", type=Path, required=True)
    p.add_argument("--def", dest="out", type=Path, required=True)
    p.add_argument("objects", type=Path, nargs="+")
    a = p.parse_args()
    require(not a.out.exists(), ".def already exists")
    spec = json.loads(a.spec.read_bytes())
    sql = sql_functions(spec, a.upstream)
    out = abi_from_objects(spec, a.objects, sql)
    def_bytes = ("LIBRARY ip4r\nEXPORTS\n" + "\n".join("    "+n for n in out) + "\n").encode("ascii")
    def_sha256 = hashlib.sha256(def_bytes).hexdigest()
    require(len(def_bytes) == spec['expectedDefBytes'] and
            def_sha256 == spec['expectedDefSha256'],
            f".def pin mismatch: bytes={len(def_bytes)} sha256={def_sha256}")
    a.out.write_bytes(def_bytes)
    print(f"IP4R_COFF_SYMBOLS_OK functions={spec['expectedFunctions']} sql_bound={len(sql)} exports={len(out)} def_bytes={len(def_bytes)} def_sha256={def_sha256} upstream_disabled_absent=1 raw_posix_ffs_absent=1")


if __name__ == "__main__":
    try:
        main()
    except (OSError, KeyError, TypeError, ValueError, struct.error) as e:
        sys.exit(f"DENIED: {e}")
