import json
import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
ADAPTER = ROOT / "extensions/plpgsql_check/adapter.ps1"
MANIFEST = ROOT / "extensions/plpgsql_check/extension.json"
SMOKE = ROOT / "extensions/plpgsql_check/tests/smoke-test.ps1"


class PlpgsqlCheckAdapterExportAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = ADAPTER.read_text(encoding="utf-8")
        cls.manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))

    def _parse_ps_array(self, var_name):
        match = re.search(
            rf"\$script:{re.escape(var_name)}\s*=\s*@\((.*?)\)",
            self.source,
            re.DOTALL,
        )
        self.assertIsNotNone(match, f"Missing $script:{var_name} array in adapter.ps1")
        return re.findall(r"'([A-Za-z0-9_]+)'", match.group(1))

    def test_v2113_and_v2121_pins_and_function_audits_are_housed(self):
        # Main manifest stays pinned at v2.11.3 / SQL 2.11
        self.assertEqual(self.manifest["upstream"]["ref"], "v2.11.3")
        self.assertEqual(self.manifest["upstream"]["version"], "2.11.3")
        self.assertEqual(
            self.manifest["upstream"]["commit"],
            "e4ac8784f36d9a5730dc014d75e222130c3e2441",
        )
        self.assertEqual(self.manifest["packaging"]["sqlVersion"], "2.11")

        # Default adapter pin matches main (v2.11.3)
        self.assertIn("$script:PinnedUpstreamRef = 'v2.11.3'", self.source)
        self.assertIn("$script:PinnedUpstreamVersion = '2.11.3'", self.source)
        self.assertIn(
            "$script:PinnedUpstreamCommit = 'e4ac8784f36d9a5730dc014d75e222130c3e2441'",
            self.source,
        )
        self.assertIn("$script:PinnedSqlVersion = '2.11'", self.source)

        # v2.12.1 exact-tuple housing switches commit, SQL version, and 25-function audit
        self.assertIn("$Declaration.upstream.ref -ceq 'v2.12.1'", self.source)
        self.assertIn("$Declaration.upstream.version -ceq '2.12.1'", self.source)
        self.assertIn(
            "$Declaration.upstream.commit -ceq '12c9e748218eac6c04a5dd57b4a6974826fbbf6d'",
            self.source,
        )
        self.assertIn("$script:PinnedSqlVersion = '2.12'", self.source)
        self.assertIn("$script:AuditedFunctions = $script:AuditedFunctionsV2121", self.source)

        v2113 = self._parse_ps_array("AuditedFunctionsV2113")
        v2121 = self._parse_ps_array("AuditedFunctionsV2121")
        self.assertEqual(len(v2113), 23)
        self.assertEqual(len(set(v2113)), 23)
        self.assertEqual(v2113, sorted(v2113))
        self.assertEqual(len(v2121), 25)
        self.assertEqual(len(set(v2121)), 25)
        self.assertEqual(v2121, sorted(v2121))
        self.assertEqual(
            sorted(set(v2121) - set(v2113)),
            [
                "plpgsql_profiler_function_branches_tb",
                "plpgsql_profiler_function_branches_tb_name",
            ],
        )
        self.assertEqual(set(v2113) - set(v2121), set())

    def test_control_and_sql_checks_bind_to_pinned_sql_version(self):
        code_lines = "\n".join(
            line for line in self.source.splitlines()
            if not line.lstrip().startswith("#")
        )
        self.assertIn(
            "[regex]::Escape($script:PinnedSqlVersion)",
            code_lines,
        )
        self.assertIn(
            '"plpgsql_check--$($script:PinnedSqlVersion).sql"',
            code_lines,
        )
        self.assertNotIn("plpgsql_check--2.11.sql", code_lines)
        self.assertNotIn("default_version\\s*=\\s*'2\\.11'", code_lines)

    def test_shmem_hook_callbacks_are_pin_audited(self):
        callbacks = self._parse_ps_array("AuditedHookCallbacks")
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
