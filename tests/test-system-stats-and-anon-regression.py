#!/usr/bin/env python3
"""Regression tests for system_stats network_info OOB fix (P0-1) and anon SQL graph fix (P1-1)."""
from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

C_HARNESS = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define IP_ADDR_SIZE 16
#define MIB_IPADDR_PRIMARY      0x0001
#define MIB_IPADDR_DYNAMIC      0x0004
#define MIB_IPADDR_DISCONNECTED 0x0008
#define MIB_IPADDR_DELETED      0x0040
#define MIB_IPADDR_TRANSIENT    0x0080

typedef struct {
    int indx;
    char addr[IP_ADDR_SIZE];
} IPROW;

typedef struct {
    uint32_t dwAddr;
    uint32_t dwIndex;
    uint16_t wType;
} MOCK_MIB_IPADDRROW;

typedef struct {
    uint32_t dwNumEntries;
    MOCK_MIB_IPADDRROW table[16];
} MOCK_MIB_IPADDRTABLE;

static void format_ipv4(uint32_t addr_be, char *out, size_t out_sz) {
    snprintf(out, out_sz, "%u.%u.%u.%u",
             (addr_be >> 24) & 0xFFu,
             (addr_be >> 16) & 0xFFu,
             (addr_be >> 8) & 0xFFu,
             addr_be & 0xFFu);
}

/* Exercises the exact patched filtering and compacted indexing logic from
 * extensions/system_stats/patches/fix-network-info-iprow-oob.patch with
 * leading/trailing heap canary guards to detect any OOB write. */
static int run_patched_filter(const MOCK_MIB_IPADDRTABLE *tbl,
                              IPROW *out_rows,
                              int max_out) {
    int allocate_buffer_cnt = 0;
    for (int iter = 0; iter < (int)tbl->dwNumEntries; iter++) {
        if ((tbl->table[iter].wType & MIB_IPADDR_PRIMARY) ||
            (tbl->table[iter].wType & MIB_IPADDR_DYNAMIC)) {
            allocate_buffer_cnt++;
        }
    }
    if (allocate_buffer_cnt <= 0) {
        return 0;
    }

    const uint64_t CANARY = 0xDEADBEEFCAFEBABEULL;
    size_t alloc_bytes = sizeof(uint64_t) + (size_t)allocate_buffer_cnt * sizeof(IPROW) + sizeof(uint64_t);
    unsigned char *raw = (unsigned char *)calloc(1, alloc_bytes);
    assert(raw != NULL);
    memcpy(raw, &CANARY, sizeof(CANARY));
    memcpy(raw + sizeof(uint64_t) + (size_t)allocate_buffer_cnt * sizeof(IPROW), &CANARY, sizeof(CANARY));
    IPROW *ip_rows = (IPROW *)(raw + sizeof(uint64_t));

    int row_idx = 0;
    for (int iter = 0; iter < (int)tbl->dwNumEntries && row_idx < allocate_buffer_cnt; iter++) {
        if ((tbl->table[iter].wType & MIB_IPADDR_PRIMARY) ||
            (tbl->table[iter].wType & MIB_IPADDR_DYNAMIC)) {
            ip_rows[row_idx].indx = (int)tbl->table[iter].dwIndex;
            char ip_buf[IP_ADDR_SIZE];
            format_ipv4(tbl->table[iter].dwAddr, ip_buf, sizeof(ip_buf));
            snprintf(ip_rows[row_idx].addr, IP_ADDR_SIZE, "%s", ip_buf);
            row_idx++;
        }
    }

    uint64_t head_canary = 0, tail_canary = 0;
    memcpy(&head_canary, raw, sizeof(head_canary));
    memcpy(&tail_canary, raw + sizeof(uint64_t) + (size_t)allocate_buffer_cnt * sizeof(IPROW), sizeof(tail_canary));
    assert(head_canary == CANARY);
    assert(tail_canary == CANARY);
    assert(row_idx == allocate_buffer_cnt);

    int copied = row_idx < max_out ? row_idx : max_out;
    for (int i = 0; i < copied; i++) {
        out_rows[i] = ip_rows[i];
    }
    free(raw);
    return row_idx;
}

int main(void) {
    /* Case 1: Multiple interfaces mixed with non-PRIMARY/non-DYNAMIC rows
     * (DISCONNECTED, DELETED, TRANSIENT, 0) before, between, and after valid rows. */
    MOCK_MIB_IPADDRTABLE mixed = {0};
    mixed.dwNumEntries = 8;
    mixed.table[0] = (MOCK_MIB_IPADDRROW){ 0x7F000001u, 1, MIB_IPADDR_DISCONNECTED };
    mixed.table[1] = (MOCK_MIB_IPADDRROW){ 0x0A00000Au, 4, MIB_IPADDR_PRIMARY };
    mixed.table[2] = (MOCK_MIB_IPADDRROW){ 0xA9FE0102u, 5, MIB_IPADDR_DELETED };
    mixed.table[3] = (MOCK_MIB_IPADDRROW){ 0xAC100014u, 7, MIB_IPADDR_DYNAMIC };
    mixed.table[4] = (MOCK_MIB_IPADDRROW){ 0x00000000u, 8, 0 };
    mixed.table[5] = (MOCK_MIB_IPADDRROW){ 0xC0A80132u, 11, MIB_IPADDR_PRIMARY | MIB_IPADDR_DYNAMIC };
    mixed.table[6] = (MOCK_MIB_IPADDRROW){ 0xC0A80163u, 12, MIB_IPADDR_TRANSIENT };
    mixed.table[7] = (MOCK_MIB_IPADDRROW){ 0x0A010203u, 15, MIB_IPADDR_PRIMARY };

    IPROW out[8];
    int count = run_patched_filter(&mixed, out, 8);
    assert(count == 4);
    assert(out[0].indx == 4 && strcmp(out[0].addr, "10.0.0.10") == 0);
    assert(out[1].indx == 7 && strcmp(out[1].addr, "172.16.0.20") == 0);
    assert(out[2].indx == 11 && strcmp(out[2].addr, "192.168.1.50") == 0);
    assert(out[3].indx == 15 && strcmp(out[3].addr, "10.1.2.3") == 0);

    /* Case 2: Zero valid interfaces (only non-PRIMARY/non-DYNAMIC rows). */
    MOCK_MIB_IPADDRTABLE none_valid = {0};
    none_valid.dwNumEntries = 3;
    none_valid.table[0] = (MOCK_MIB_IPADDRROW){ 0x7F000001u, 1, MIB_IPADDR_DISCONNECTED };
    none_valid.table[1] = (MOCK_MIB_IPADDRROW){ 0xA9FE0101u, 2, MIB_IPADDR_DELETED };
    none_valid.table[2] = (MOCK_MIB_IPADDRROW){ 0x00000000u, 3, MIB_IPADDR_TRANSIENT };
    assert(run_patched_filter(&none_valid, out, 8) == 0);

    /* Case 3: Single valid interface at last slot after multiple skipped rows. */
    MOCK_MIB_IPADDRTABLE tail_only = {0};
    tail_only.dwNumEntries = 5;
    tail_only.table[0] = (MOCK_MIB_IPADDRROW){ 0x7F000001u, 1, 0 };
    tail_only.table[1] = (MOCK_MIB_IPADDRROW){ 0x7F000002u, 2, MIB_IPADDR_DISCONNECTED };
    tail_only.table[2] = (MOCK_MIB_IPADDRROW){ 0x7F000003u, 3, MIB_IPADDR_DELETED };
    tail_only.table[3] = (MOCK_MIB_IPADDRROW){ 0x7F000004u, 4, MIB_IPADDR_TRANSIENT };
    tail_only.table[4] = (MOCK_MIB_IPADDRROW){ 0xC0A864C8u, 99, MIB_IPADDR_DYNAMIC };
    count = run_patched_filter(&tail_only, out, 8);
    assert(count == 1);
    assert(out[0].indx == 99 && strcmp(out[0].addr, "192.168.100.200") == 0);

    printf("SYSTEM_STATS_IPROW_C_REGRESSION=PASS\n");
    return 0;
}
"""


class SystemStatsAndAnonRegressionTests(unittest.TestCase):
    def test_system_stats_patch_and_c_multi_interface_mixed_rows(self):
        patch_text = (ROOT / "extensions/system_stats/patches/fix-network-info-iprow-oob.patch").read_text(
            encoding="utf-8"
        )
        self.assertIn("+	int row_idx = 0;", patch_text)
        self.assertIn("row_idx < allocate_buffer_cnt", patch_text)
        self.assertIn("ip_rows[row_idx].indx =", patch_text)
        self.assertIn("snprintf(ip_rows[row_idx].addr, IP_ADDR_SIZE,", patch_text)
        self.assertIn("ip_rows[o_index].indx", patch_text)
        self.assertIn("ip_rows[o_index].addr", patch_text)
        self.assertIn("+	bufsize = sizeof(MIB_IFTABLE);", patch_text)

        cc = shutil.which("gcc") or shutil.which("cc")
        self.assertIsNotNone(cc, "C compiler (gcc/cc) is required to run system_stats IPROW C regression test")
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "test_iprow.c"
            exe = Path(tmp) / "test_iprow"
            src.write_text(C_HARNESS, encoding="utf-8")
            subprocess.run([cc, "-Wall", "-Wextra", "-Werror", str(src), "-o", str(exe)], check=True)
            res = subprocess.run([str(exe)], check=True, capture_output=True, text=True)
            self.assertIn("SYSTEM_STATS_IPROW_C_REGRESSION=PASS", res.stdout)

    def test_system_stats_smoke_covers_standalone_and_combined_sql(self):
        smoke = (ROOT / "extensions/system_stats/tests/smoke-test.ps1").read_text(encoding="utf-8")
        for fn in (
            "pg_sys_network_info",
            "pg_sys_os_info",
            "pg_sys_cpu_info",
            "pg_sys_memory_info",
            "pg_sys_disk_info",
            "pg_sys_load_avg_info",
            "pg_sys_cpu_usage_info",
            "pg_sys_io_analysis_info",
            "pg_sys_process_info",
            "pg_sys_cpu_memory_by_process",
        ):
            self.assertIn(f"FROM {fn}();", smoke, f"Missing standalone SQL call for {fn}")
            self.assertIn(f"'{fn}'", smoke, f"Missing combined UNION ALL entry for {fn}")
        self.assertIn("UNION ALL", smoke)
        self.assertIn("DROP EXTENSION system_stats;", smoke)

    def test_anon_patch_adapter_and_smoke_regression_contract(self):
        patch_text = (ROOT / "extensions/anon/patches/fix-pgrx-sql-graph-cycle.patch").read_text(
            encoding="utf-8"
        )
        self.assertIn('-extension_sql_file!("../sql/anon.sql", name = "anon", finalize);', patch_text)
        self.assertIn("masking_functions::array::array_remove_regex", patch_text)
        self.assertIn("catalog_PG17_plus.sql", patch_text)
        self.assertIn('requires = ["anon", "catalog", masking_functions::array::array_remove_regex]', patch_text)
        self.assertIn("refresh_replica_trigger_for_table", patch_text)
        self.assertIn("anonymize_table", patch_text)

        adapter_text = (ROOT / "extensions/anon/adapter.ps1").read_text(encoding="utf-8")
        self.assertIn("-VerifySqlDeterminismRuns 2", adapter_text)
        self.assertIn("array_remove_regex", adapter_text)
        self.assertIn("SECURITY LABEL FOR _catalog", adapter_text)
        self.assertIn("NormalizeGeneratedSql", adapter_text)
        self.assertIn("allow_rules_on_catalog", adapter_text)

        pgrx_text = (ROOT / "scripts/pgrx-build.ps1").read_text(encoding="utf-8")
        self.assertIn("$VerifySqlDeterminismRuns", pgrx_text)
        self.assertIn("Repeated SQL content drift detected", pgrx_text)
        self.assertIn("ValidateGeneratedSql", pgrx_text)
        self.assertIn("NormalizeGeneratedSql", pgrx_text)

        smoke_text = (ROOT / "extensions/anon/tests/smoke-test.ps1").read_text(encoding="utf-8")
        self.assertGreaterEqual(smoke_text.count("CREATE EXTENSION anon;"), 2)
        self.assertGreaterEqual(smoke_text.count("DROP EXTENSION anon;"), 2)
        self.assertIn("anon.anonymize_table", smoke_text)
        self.assertIn("array_remove_regex", smoke_text)


if __name__ == "__main__":
    unittest.main()
