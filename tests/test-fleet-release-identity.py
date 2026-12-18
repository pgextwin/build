#!/usr/bin/env python3
"""No-network heterogeneous 17-extension manual Release identity denial matrix."""
from datetime import date
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("ident",ROOT/"scripts"/"fleet-release-identity.py")
lib = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lib)

# Real upstream ref conventions, as verified against existing signed GitHub Releases.
SOURCES = {
    "pg_bigm": ("v1.2-20250903", "1.2", "v1.2-20250903-windows.3"),
    "pg_cron": ("v1.6.8", "1.6.8", "v1.6.8-windows.3"),
    "set_user": ("REL4_2_0", "4.2.0", "v4.2.0-windows.3"),
    "pg_repack": ("ver_1.5.3", "1.5.3", "v1.5.3-windows.3"),
    "pg_ivm": ("v1.16", "1.16", "v1.16-windows.3"),
    "pg_qualstats": ("2.1.4", "2.1.4", "v2.1.4-windows.3"),
    "plpgsql_check": ("v2.10.14", "2.10.14", "v2.10.14-windows.2"),
    "hypopg": ("1.4.3", "1.4.3", "v1.4.3-windows.2"),
    "wal2json": ("wal2json_2_6", "2.6", "v2.6-windows.2"),
    "pg_partman": ("v5.5.0", "5.5.0", "v5.5.0-windows.3"),
    "pg_stat_monitor": ("2.4.0", "2.4.0", "v2.4.0-windows.2"),
    "orafce": ("VERSION_4_16_13", "4.16.13", "v4.16.13-windows.2"),
    "pgtap": ("v1.3.4", "1.3.4", "v1.3.4-windows.1"),
    "pg_variables": ("v1.2.1", "1.2.1", "v1.2.1-windows.1"),
    "pg_store_plans": ("1.10", "1.10", "v1.10-windows.1"),
    "pg_permissions": ("REL_1_4_1", "1.4.1", "v1.4.1-windows.1"),
    "pg_track_settings": ("2.1.2", "2.1.2", "v2.1.2-windows.1"),
    "pg_profile": ("4.16", "4.16", "v4.16-windows.1"),
    "pg_show_plans": ("v2.1.8", "2.1.8", "v2.1.8-windows.1"),
    "pldebugger": ("v1.10", "1.10", "v1.10-windows.1"),
    "pg_wait_sampling": ("v1.1.11", "1.1.11", "v1.1.11-windows.1"),
    "pg_failover_slots": ("v1.2.1", "1.2.1", "v1.2.1-windows.1"),
    "pg_squeeze": ("REL1_9_4", "1.9.4", "v1.9.4-windows.1"),
    "odbc_fdw": ("dfb157dbf75c41381687608caf8fd35e2f973493", "0.5.2.3", "v0.5.2.3-windows.1"),
    "pg_textsearch": ("v1.6.1", "1.6.1", "v1.6.1-windows.1"),
    "pgmq": ("v1.13.2", "1.13.2", "v1.13.2-windows.1"),
    "system_stats": ("v4.1", "4.1", "v4.1-windows.1"),
    "h3": ("04227cb62a7338eb2a655fff875b125de2f043f4", "4.2.3", "v4.2.3-windows.1"),
    "duckdb_fdw": ("v2.0.2", "2.0.2", "v2.0.2-windows.1"),
    "powa": ("REL_5_3_0", "5.3.0", "v5.3.0-windows.1"),
    "index_advisor": ("v0.2.1", "0.2.1", "v0.2.1-windows.1"),
    "rum": ("1.3.15", "1.3.15", "v1.3.15-windows.1"),
    "http": ("v1.7.2", "1.7.2", "v1.7.2-windows.1"),
    "credcheck": ("v6.0", "6.0", "v6.0-windows.1"),
    "roaringbitmap": ("v1.3.0", "1.3.0", "v1.3.0-windows.1"),
    "pg_tle": ("v1.5.3", "1.5.3", "v1.5.3-windows.1"),
    "pg_incremental": ("v1.6.1", "1.6.1", "v1.6.1-windows.1"),
    "vector": ("v1.0.0", "1.0.0", "v1.0.0-windows.1"),
    "timeseries": ("v0.2.1", "0.2.1", "v0.2.1-windows.1"),
    "pg_dbms_metadata": ("v1.1.0", "1.1.0", "v1.1.0-windows.1"),
    "pgfr_record": ("v2.32.1", "2.32.1", "v2.32.1-windows.1"),
    "pgfr_analyze": ("v2.32.1", "2.32.1", "v2.32.1-windows.1"),
    "pg_statviz": ("v1.2.1", "1.2.1", "v1.2.1-windows.1"),
    "pgfaceting": ("v0.2.0", "0.2.0", "v0.2.0-windows.1"),
    "pgbouncer_fdw": ("v1.4.0", "1.4.0", "v1.4.0-windows.1"),
    "pgq": ("v3.5.2", "3.5.2", "v3.5.2-windows.1"),
    "sslutils": ("v1.4.2", "1.4.2", "v1.4.2-windows.1"),
    "timescaledb": ("2.32.2", "2.32.2", "v2.32.2-windows.1"),
    "anon": ("3.4.0", "3.4.0", "v3.4.0-windows.1"),
    "pglogical": ("REL2_4_8", "2.4.8", "v2.4.8-windows.1"),
    "tdigest": ("v1.4.7", "1.4.7", "v1.4.7-windows.1"),
}
PER_MAJOR = {
    "pgaudit": {
        14: ("1.6.3","1.6.3"),15: ("1.7.1","1.7.1"),
        16: ("16.1","16.1"),17: ("17.1","17.1"),18: ("18.0","18.0")
    },
    "pg_hint_plan": {
        14: ("REL14_1_4_4","1.4.4"),15: ("REL15_1_5_3","1.5.3"),
        16: ("REL16_1_6_2","1.6.2"),17: ("REL17_1_7_1","1.7.1"),
        18: ("REL18_1_8_0","1.8.0")
    },
}
TAGS = {"pgaudit":"v18.0-windows.3","pg_hint_plan":"v1.8.0-windows.3"}

def manifest(name):
    obj={"schemaVersion":1,"name":name,
         "upstream":{"repository":lib.UPSTREAMS[name]},
         "postgresql":{"majors":[14,15,16,17,18]}}
    if name in SOURCES:
        ref,version,_=SOURCES[name]
        obj["upstream"].update(ref=ref,version=version,commit="a"*40)
    else:
        obj["upstream"]["perPostgresql"]={
            str(m):{"ref":ref,"version":version,"commit":"b"*40}
            for m,(ref,version) in PER_MAJOR[name].items()
        }
    return obj

class IdentityTests(unittest.TestCase):
    def test_every_fleet_member_has_an_exact_tag_and_fifteen_assets(self):
        self.assertEqual(len(lib.UPSTREAMS),53)
        self.assertEqual(set(lib.UPSTREAMS),set(SOURCES)|set(PER_MAJOR))
        for name in lib.UPSTREAMS:
            with self.subTest(extension=name):
                obj=manifest(name)
                tag=SOURCES[name][2] if name in SOURCES else TAGS[name]
                lib.validate_release_tag(obj,tag)
                self.assertEqual(len(lib.expected_assets(obj,[14,15,16,17,18])),16)
                self.assertEqual(len(lib.sources(obj)),5)
                for m in range(14,19):
                    stem=lib.asset_stem(obj,m)
                    self.assertIn(stem+".zip",lib.expected_assets(obj,[14,15,16,17,18]))

    def test_pg14_lifecycle_eol_is_respected(self):
        data={"schemaVersion":1,"postgresql":[
            {"major":m,"eol":"2026-11-12" if m==14 else "2030-12-31"}
            for m in range(14,19)]}
        ext=manifest("hypopg")
        self.assertEqual(lib.maintained_majors(ext,data,date(2026,10,11)),[14,15,16,17,18])
        self.assertEqual(lib.maintained_majors(ext,data,date(2026,11,13)),[15,16,17,18])

    def test_pg19_opt_in_uses_manifest_and_lifecycle(self):
        data = json.loads((ROOT / "metadata/postgresql.json").read_text("utf-8"))
        today = date(2026, 11, 19)
        wal2json = manifest("wal2json")
        wal2json["postgresql"]["majors"].append(19)
        self.assertEqual(lib.maintained_majors(wal2json, data, today), [15, 16, 17, 18, 19])

        pldebugger = manifest("pldebugger")
        pldebugger["postgresql"]["majors"] = [15, 16, 17, 18, 19]
        self.assertEqual(lib.maintained_majors(pldebugger, data, today), [15, 16, 17, 18, 19])

        pg_partman = manifest("pg_partman")
        pg_partman["postgresql"]["majors"].append(19)
        self.assertEqual(lib.maintained_majors(pg_partman, data, today), [15, 16, 17, 18, 19])

        pg_textsearch = manifest("pg_textsearch")
        pg_textsearch["postgresql"]["majors"] = [17, 18, 19]
        self.assertEqual(lib.maintained_majors(pg_textsearch, data, today), [17, 18, 19])

        pgmq = manifest("pgmq")
        pgmq["postgresql"]["majors"] = [15, 16, 17, 18, 19]
        self.assertEqual(lib.maintained_majors(pgmq, data, today), [15, 16, 17, 18, 19])

        system_stats = manifest("system_stats")
        system_stats["postgresql"]["majors"] = [15, 16, 17, 18, 19]
        self.assertEqual(lib.maintained_majors(system_stats, data, today), [15, 16, 17, 18, 19])

        h3 = manifest("h3")
        h3["postgresql"]["majors"] = [15, 16, 17, 18, 19]
        self.assertEqual(lib.maintained_majors(h3, data, today), [15, 16, 17, 18, 19])

        duckdb_fdw = manifest("duckdb_fdw")
        duckdb_fdw["postgresql"]["majors"] = [15, 16, 17, 18, 19]
        self.assertEqual(lib.maintained_majors(duckdb_fdw, data, today), [15, 16, 17, 18, 19])

        powa = manifest("powa")
        powa["postgresql"]["majors"] = [15, 16, 17, 18, 19]
        self.assertEqual(lib.maintained_majors(powa, data, today), [15, 16, 17, 18, 19])

        index_advisor = manifest("index_advisor")
        index_advisor["postgresql"]["majors"] = [15, 16, 17, 18, 19]
        self.assertEqual(lib.maintained_majors(index_advisor, data, today), [15, 16, 17, 18, 19])

        rum = manifest("rum")
        rum["postgresql"]["majors"] = [15, 16, 17, 18, 19]
        self.assertEqual(lib.maintained_majors(rum, data, today), [15, 16, 17, 18, 19])

        http_ext = manifest("http")
        http_ext["postgresql"]["majors"] = [15, 16, 17, 18, 19]
        self.assertEqual(lib.maintained_majors(http_ext, data, today), [15, 16, 17, 18, 19])

        credcheck_ext = manifest("credcheck")
        credcheck_ext["postgresql"]["majors"] = [15, 16, 17, 18, 19]
        self.assertEqual(lib.maintained_majors(credcheck_ext, data, today), [15, 16, 17, 18, 19])

        roaring_ext = manifest("roaringbitmap")
        roaring_ext["postgresql"]["majors"] = [15, 16, 17, 18, 19]
        self.assertEqual(lib.maintained_majors(roaring_ext, data, today), [15, 16, 17, 18, 19])

        pg_tle_ext = manifest("pg_tle")
        pg_tle_ext["postgresql"]["majors"] = [15, 16, 17, 18, 19]
        self.assertEqual(lib.maintained_majors(pg_tle_ext, data, today), [15, 16, 17, 18, 19])

        pg_inc_ext = manifest("pg_incremental")
        pg_inc_ext["postgresql"]["majors"] = [15, 16, 17, 18, 19]
        self.assertEqual(lib.maintained_majors(pg_inc_ext, data, today), [15, 16, 17, 18, 19])

        vector_ext = manifest("vector")
        vector_ext["postgresql"]["majors"] = [15, 16, 17, 18, 19]
        self.assertEqual(lib.maintained_majors(vector_ext, data, today), [15, 16, 17, 18, 19])

        timeseries_ext = manifest("timeseries")
        timeseries_ext["postgresql"]["majors"] = [15, 16, 17, 18]
        self.assertEqual(lib.maintained_majors(timeseries_ext, data, today), [15, 16, 17, 18])
        for pgfr_name in ("pgfr_record", "pgfr_analyze"):
            pgfr_ext = manifest(pgfr_name)
            pgfr_ext["postgresql"]["majors"] = [15, 16, 17, 18]
            self.assertEqual(lib.maintained_majors(pgfr_ext, data, today), [15, 16, 17, 18])

        pg_dbms_metadata_ext = manifest("pg_dbms_metadata")
        pg_dbms_metadata_ext["postgresql"]["majors"] = [15, 16, 17, 18, 19]
        self.assertEqual(lib.maintained_majors(pg_dbms_metadata_ext, data, today), [15, 16, 17, 18, 19])
        pg_statviz_ext = manifest("pg_statviz")
        pg_statviz_ext["postgresql"]["majors"] = [15, 16, 17, 18, 19]
        self.assertEqual(lib.maintained_majors(pg_statviz_ext, data, today), [15, 16, 17, 18, 19])
        pgfaceting_ext = manifest("pgfaceting")
        pgfaceting_ext["postgresql"]["majors"] = [15, 16, 17, 18, 19]
        self.assertEqual(lib.maintained_majors(pgfaceting_ext, data, today), [15, 16, 17, 18, 19])

        pgbouncer_fdw_ext = manifest("pgbouncer_fdw")
        pgbouncer_fdw_ext["postgresql"]["majors"] = [15, 16, 17, 18, 19]
        self.assertEqual(lib.maintained_majors(pgbouncer_fdw_ext, data, today), [15, 16, 17, 18, 19])

        pgq_ext = manifest("pgq")
        pgq_ext["postgresql"]["majors"] = [15, 16, 17, 18, 19]
        self.assertEqual(lib.maintained_majors(pgq_ext, data, today), [15, 16, 17, 18, 19])

        sslutils_ext = manifest("sslutils")
        sslutils_ext["postgresql"]["majors"] = [15, 16, 17, 18, 19]
        self.assertEqual(lib.maintained_majors(sslutils_ext, data, today), [15, 16, 17, 18, 19])
        timescaledb_ext = manifest("timescaledb")
        timescaledb_ext["postgresql"]["majors"] = [15, 16, 17, 18]
        self.assertEqual(lib.maintained_majors(timescaledb_ext, data, today), [15, 16, 17, 18])

        ext = manifest("hypopg")
        ext["postgresql"] = {"minMajor": 14, "maxMajor": 19}
        with patch.object(lib, "PG19_ADMISSION_OPT_IN", frozenset()):
            with self.assertRaisesRegex(lib.Denied, "untrusted or duplicate PG majors"):
                lib.maintained_majors(ext, data, today)
        with patch.object(lib, "PG19_ADMISSION_OPT_IN", frozenset({"hypopg"})):
            self.assertEqual(lib.maintained_majors(ext, data, today), [15, 16, 17, 18, 19])
            self.assertEqual(lib.maintained_majors(ext, data, date(2031, 1, 1)), [19])
            self.assertEqual(lib.maintained_majors(manifest("hypopg"), data, today),
                             [15, 16, 17, 18])
            without_pg19 = {**data, "postgresql": [
                row for row in data["postgresql"] if row["major"] != 19]}
            with self.assertRaisesRegex(lib.Denied, "configured PG major absent"):
                lib.maintained_majors(ext, without_pg19, today)
            with self.assertRaisesRegex(lib.Denied, "configured PG major absent"):
                lib.maintained_majors(ext, data, date(2032, 1, 1))
            for majors in ([18, 20], [19, 19], ["19"], [True]):
                with self.subTest(majors=majors), self.assertRaises(lib.Denied):
                    lib.configured_majors({**ext, "postgresql": {"majors": majors}})
            other = manifest("pg_repack")
            other["postgresql"]["majors"].append(19)
            with self.assertRaises(lib.Denied):
                lib.sources(other)

    def test_tampering_and_missing_sha_fail_closed(self):
        x=manifest("wal2json")
        x["upstream"]["commit"]=None
        with self.assertRaises(lib.Denied):lib.sources(x)
        self.assertEqual(len(lib.sources(x,require_pins=False)),5)
        x=manifest("pgaudit")
        x["upstream"]["perPostgresql"].pop("17")
        with self.assertRaises(lib.Denied):lib.sources(x)
        x=manifest("hypopg")
        x["upstream"]["repository"]="attacker/hypopg"
        with self.assertRaises(lib.Denied):lib.sources(x)
        x=manifest("pg_bigm")
        x["upstream"]["ref"]="v1.2-20250903-malicious"
        with self.assertRaises(lib.Denied):lib.tag_stem(x)
        x=manifest("pg_ivm")
        for bad in ("v1.16-windows.0","v1.16-windows.2;evil",
                    "v1.17-windows.1","refs/heads/main","v1.16-windows.01"):
            with self.subTest(tag=bad),self.assertRaises(lib.Denied):
                lib.validate_release_tag(x,bad)
        x=manifest("pg_repack")
        with self.assertRaises(lib.Denied):lib.expected_assets(x,[15,15,16])
        with self.assertRaises(lib.Denied):lib.expected_assets(x,[13,14])
        with self.assertRaises(lib.Denied):lib.asset_stem(x,19)
        x["postgresql"]["majors"]=[14,14,15]
        with self.assertRaises(lib.Denied):lib.configured_majors(x)

if __name__ == "__main__":
    unittest.main()
