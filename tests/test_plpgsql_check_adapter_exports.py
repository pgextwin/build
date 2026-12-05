import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
ADAPTER = ROOT / "extensions/plpgsql_check/adapter.ps1"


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


if __name__ == "__main__":
    unittest.main()
