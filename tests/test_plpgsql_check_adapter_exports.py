import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
ADAPTER = ROOT / "extensions/plpgsql_check/adapter.ps1"
SMOKE = ROOT / "extensions/plpgsql_check/tests/smoke-test.ps1"


class PlpgsqlCheckAdapterExportAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = ADAPTER.read_text(encoding="utf-8")

    def test_shmem_hook_callbacks_are_pin_audited(self):
        match = re.search(
            r"\$script:AuditedHookCallbacks\s*=\s*@\((.*?)\)",
            self.source,
            re.DOTALL,
        )
        self.assertIsNotNone(match)
        callbacks = re.findall(r"'([A-Za-z0-9_]+)'", match.group(1))
        self.assertEqual(
            callbacks,
            [
                "plpgsql_check_profiler_shmem_request",
                "plpgsql_check_profiler_shmem_startup",
            ],
        )

    def test_hook_audit_rejects_unapproved_registrations(self):
        self.assertIn("function Confirm-HookCallbackExportAudit", self.source)
        self.assertIn(
            "[regex]::Matches($content, '(?m)^\\s*[A-Za-z0-9_]+_hook\\s*=\\s*([A-Za-z0-9_]+)\\s*;')",
            self.source,
        )
        self.assertIn(
            "$registeredCallbacks | Where-Object { $script:AuditedHookCallbacks -notcontains $_ }",
            self.source,
        )
        self.assertIn("Confirm-HookCallbackExportAudit -SourceRoot $UpstreamDir", self.source)

    def test_hook_callbacks_are_written_and_verified_as_dll_exports(self):
        self.assertIn(
            "@('Pg_magic_func', '_PG_init') + $script:AuditedFunctions + $script:AuditedHookCallbacks",
            self.source,
        )
        self.assertEqual(self.source.count("$script:AuditedFunctions + $script:AuditedHookCallbacks"), 2)

    def test_profiler_startup_rehydrates_local_size_before_shared_array_attach(self):
        self.assertIn("function Repair-ProfilerShmemStartupState", self.source)
        self.assertIn(
            "estimated_stmt_stats_count = profiler_ss->stmt_stats_count;",
            self.source,
        )
        self.assertIn(
            "starttime_max_stat_size = profiler_ss->starttime_max_stat_size;",
            self.source,
        )
        self.assertIn("Repair-ProfilerShmemStartupState -SourceCopy $sourceCopy", self.source)
        self.assertIn("Profiler shared-memory startup block changed", self.source)

    def test_functional_smoke_preloads_extension_and_runs_profiler(self):
        smoke = SMOKE.read_text(encoding="utf-8")
        self.assertIn("shared_preload_libraries=plpgsql_check", smoke)
        self.assertIn("plpgsql_profiler_function_tb", smoke)
        self.assertIn("raised_errors_type", smoke)


if __name__ == "__main__":
    unittest.main()
