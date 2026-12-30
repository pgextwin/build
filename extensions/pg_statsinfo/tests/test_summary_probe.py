import unittest
import io
from contextlib import redirect_stdout
import os
import subprocess
import sys
import time
import tempfile
from unittest.mock import patch
from pathlib import Path
from summary_probe import verify_metrics,LABELS,verify_summary,verify_list,runner_scratch,file_capture,daemon_failure_logs,fixture_connection_settings
VALUES=["123456","fixture-host","55433","18.7","2026-12-28 00:00:00","2026-12-28 00:00:05","00:00:05","16 MiB","12","1"]
def report(values=VALUES):
    return "STATSINFO Report (host: fixture-host, port: 55433)\n/* Summary */\n"+"\n".join(f"{k:<22}: {v}" for k,v in zip(LABELS,values))+"\n"
class SummaryTests(unittest.TestCase):
    def metrics(self):
        return dict(totalKB=100, memory=[70, None, 10, 0, 1], load=[2, 1.5, 1],
                    initialQueue=[None]*3, started=True, loadTicks=1,
                    cpu=dict(vendor_id="GenuineIntel", processors=8, model_name=None,
                             cpu_mhz=None, sockets=1, threads_per_core=2, cores_per_socket=4),
                    wait=[None, None], maintenanceEmpty=True,
                    spaces={"pg_default": ["2:0", 10, 20, None],
                            "<WAL directory>": ["2:0", 10, 20, "."]},
                    deviceDiag=[1, "idle", 0, 0, 0, 0, 42, 1] + [0]*5,
                    devices=[["2", "0", "PhysicalDrive2", *range(13)]])

    def test_measured_and_unavailable(self):
        m = self.metrics()
        self.assertEqual(verify_metrics(m, ".")["measuredDevices"], 1)
        m.update(load=[None]*3, memory=[0]+[None]*4, devices=[["2", "0"]+[None]*14])
        m["cpu"].update(threads_per_core=None, cores_per_socket=None)
        m["deviceDiag"] = [0, "discover", 0x800007D5, 0, 0, 122, 0, 0] + [0]*5
        result = verify_metrics(m, ".")
        self.assertEqual(result["deviceDiag"], dict(ioctlOk=0, pdhStage="discover",
                         pdhStatus=0x800007D5, instances=0, counter=0,
                         dosDeviceError=122, deviceNames=0, physicalDrives=0,
                         accessDenied=0, invalidFunction=0, notSupported=0, missing=0, otherError=0))
        self.assertEqual(result["unavailableDevices"], 1)
        self.assertIsNone(result["memoryKB"]["swap"])

    def test_empty_enumeration_with_successful_fallback(self):
        m = self.metrics()
        m["deviceDiag"] = [1, "idle", 0, 0, 0, 0, 42, 0] + [0]*5
        result = verify_metrics(m, ".")
        self.assertEqual(result["measuredDevices"], 1)
        self.assertEqual(result["deviceDiag"]["physicalDrives"], 0)
        self.assertEqual(result["deviceDiag"]["deviceNames"], 42)

    def test_timer_and_io_failures(self):
        m = self.metrics()
        m.update(load=[None]*3, started=False, loadTicks=None)
        m["deviceDiag"][8:] = [1, 2, 3, 26, 122]
        diag = verify_metrics(m, ".")["deviceDiag"]
        self.assertEqual([diag[k] for k in ("accessDenied", "invalidFunction",
                         "notSupported", "missing", "otherError")], [1, 2, 3, 26, 122])
        with self.assertRaises(ValueError):
            verify_metrics(dict(m, load=[0]*3), ".")
        m.update(started=True, loadTicks=1)
        self.assertEqual(verify_metrics(m, ".")["load"], [None]*3)
        self.assertEqual(verify_metrics(dict(m, load=[0]*3), ".")["load"], [0]*3)

    def test_device_diag_bounds(self):
        m = self.metrics()
        m["deviceDiag"] = [0, "ok", 0, 3, 0, 0, 42, 1] + [0]*5
        self.assertEqual(verify_metrics(m, ".")["deviceDiag"]["instances"], 3)
        for index, bad in ((0, True), (1, "C:/private"), (2, 2**32), (3, -1), (4, 8),
                           (5, 2**32), (5, 122), (6, "private"), (6, 2**20 + 1),
                           (7, -1), (7, 43), (7, True), (8, -1), (9, False), (10, "x"), (11, -1), (12, 2**32)):
            diag = m["deviceDiag"].copy()
            diag[index] = bad
            with self.subTest(index=index), self.assertRaises(ValueError):
                verify_metrics(dict(m, deviceDiag=diag), ".")
        with self.assertRaises(ValueError):
            verify_metrics(dict(m, deviceDiag=m["deviceDiag"] + ["private"]), ".")

    def test_invalid_windows_metrics(self):
        for field, value in (("initialQueue", [0]*3), ("loadTicks", 0), ("load", [-1, 2, 3]), ("load", [1, None, 1]),
                             ("memory", [70, 0, None, None, None]),
                             ("memory", [101]+[None]*4), ("memory", [70, None, -1, 0, 0]),
                             ("wait", [0, 0]), ("maintenanceEmpty", False),
                             ("devices", [["2", "0", None, 0]+[None]*12]),
                             ("devices", [["0", "0"]+[None]*14])):
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                verify_metrics({**self.metrics(), field: value}, ".")
        m = self.metrics()
        m["cpu"]["sockets"] = 2
        with self.assertRaises(ValueError):
            verify_metrics(m, ".")
        with self.assertRaises(ValueError):
            verify_metrics(self.metrics(), "..")

    def test_daemon_connections_use_owned_pg_role_and_port(self):
        for port in (15432,55433):
            self.assertEqual(fixture_connection_settings(port),
                f"pg_statsinfo.repository_server = 'host=127.0.0.1 port={port} dbname=postgres user=postgres'\n"
                "pg_statsinfo.target_server = 'host=127.0.0.1 user=postgres'\n")
    def test_summary_fields(self): self.assertEqual(verify_summary(report(),VALUES),10)
    def test_summary_crlf(self): self.assertEqual(verify_summary(report().replace("\n","\r\n"),VALUES),10)
    def test_blank(self):
        with self.assertRaises(ValueError):verify_summary("",VALUES)
    def test_header_only(self):
        with self.assertRaises(ValueError):verify_summary("STATSINFO Report (host: fixture-host, port: 55433)\n/* Summary */\n",VALUES)
    def test_mismatch(self):
        with self.assertRaises(ValueError):verify_summary(report(),VALUES[:-1]+["2"])
    def test_duplicate(self):
        with self.assertRaises(ValueError):verify_summary(report()+"Total Commits: 12\n",VALUES)
    def test_missing_sql_value(self):
        with self.assertRaises(ValueError):verify_summary(report(),VALUES[:-1]+[None])
    def test_negative(self):
        v=VALUES[:-1]+["-1"]
        with self.assertRaises(ValueError):verify_summary(report(v),v)
    def test_list_scope(self):
        self.assertEqual(verify_list("Snapshot List\n  1  3 localhost 55433\n  2  3 localhost 55433\n",(1,2),3),2)
        with self.assertRaises(ValueError):verify_list("Snapshot List\n  1  3 localhost 55433\n  2  4 localhost 55433\n",(1,2),3)
class ScratchTests(unittest.TestCase):
    def test_inherited_acl_owned_unique_path(self):
        parent=Path.cwd().resolve()
        with patch("summary_probe.Path.mkdir") as mkdir, patch("summary_probe.shutil.rmtree") as remove:
            with runner_scratch(parent) as root:
                self.assertEqual(root.parent,parent)
                self.assertTrue(root.name.startswith("statsinfo-summary-"))
                mkdir.assert_called_once_with(mode=0o777,parents=False,exist_ok=False)
                remove.assert_not_called()
            remove.assert_called_once_with(root)
    def test_cleanup_on_inner_failure(self):
        with patch("summary_probe.Path.mkdir"), patch("summary_probe.shutil.rmtree") as remove:
            with self.assertRaisesRegex(RuntimeError,"fixture failure"):
                with runner_scratch(Path.cwd()) as root:
                    raise RuntimeError("fixture failure")
            remove.assert_called_once_with(root)
    def test_collision_not_removed(self):
        with patch("summary_probe.Path.mkdir",side_effect=FileExistsError), patch("summary_probe.shutil.rmtree") as remove:
            with self.assertRaises(FileExistsError):
                with runner_scratch(Path.cwd()):
                    self.fail("existing path must not be accepted")
            remove.assert_not_called()
class FileCaptureTests(unittest.TestCase):
    def test_regular_files_not_pipes(self):
        out=io.BytesIO()
        err=io.BytesIO()
        def fake_run(args,**kwargs):
            self.assertIs(kwargs["stdout"],out)
            self.assertIs(kwargs["stderr"],err)
            self.assertEqual(kwargs["stdin"],subprocess.DEVNULL)
            self.assertEqual(kwargs["timeout"],7)
            kwargs["stdout"].write(b"actual stdout")
            kwargs["stderr"].write(b"actual stderr")
            return subprocess.CompletedProcess(args,0)
        with patch("summary_probe.Path.open",side_effect=[out,err]) as opened, patch("summary_probe.subprocess.run",side_effect=fake_run):
            result=file_capture(["tool"],cwd=Path.cwd(),env={},timeout=7,label="probe")
        self.assertEqual((result.returncode,result.stdout,result.stderr),(0,b"actual stdout",b"actual stderr"))
        self.assertEqual(opened.call_count,2)
    def test_timeout_propagates_no_pipe_retry(self):
        with patch("summary_probe.Path.open",side_effect=[io.BytesIO(),io.BytesIO()]), patch("summary_probe.subprocess.run",side_effect=subprocess.TimeoutExpired(["tool"],1)) as proc:
            with self.assertRaises(subprocess.TimeoutExpired):
                file_capture(["tool"],cwd=Path.cwd(),env={},timeout=1,label="probe")
            proc.assert_called_once()
    def test_real_inherited_handle_parent_can_return(self):
        # A child retains stdout/stderr until a marker appears. A pipe-based
        # wrapper cannot reach marker creation without waiting for pipe EOF.
        with tempfile.TemporaryDirectory(prefix="summary-file-capture-test-") as work:
            root=Path(work)
            marker=root/"release"
            done=root/"done"
            child="import pathlib,time,sys; marker=pathlib.Path(sys.argv[1]); deadline=time.monotonic()+8; \\nwhile not marker.exists() and time.monotonic()<deadline: time.sleep(.05)\\npathlib.Path(sys.argv[2]).touch()"
            child=child.replace("\\n","\n")
            parent="import subprocess,sys; subprocess.Popen([sys.executable,'-c',sys.argv[1],sys.argv[2],sys.argv[3]],close_fds=False); print('parent-returned')"
            try:
                result=file_capture([sys.executable,"-c",parent,child,str(marker),str(done)],cwd=root,env=dict(os.environ),timeout=5,label="parent")
                self.assertEqual(result.returncode,0)
                self.assertIn(b"parent-returned",result.stdout)
                self.assertFalse(done.exists(),"parent wrapper waited for inherited handles")
            finally:
                marker.touch()
                deadline=time.monotonic()+10
                while not done.exists() and time.monotonic()<deadline:time.sleep(.05)
            self.assertTrue(done.exists(),"test child did not stop")
class DaemonDiagnosticsTests(unittest.TestCase):
    def test_tail_is_bounded_and_missing_logs_safe(self):
        with tempfile.TemporaryDirectory(prefix="summary-daemon-log-test-") as work:
            root=Path(work)
            data=root/"data"
            (root/"pg.log").write_bytes(b"OLD_PREFIX"+b"x"*5000+b"END_MARKER")
            out=io.StringIO()
            with redirect_stdout(out): daemon_failure_logs(root,data)
            self.assertIn("DAEMON_DIAGNOSTIC pg.log TAIL_BYTES 4096",out.getvalue())
            self.assertIn("END_MARKER",out.getvalue())
            self.assertNotIn("OLD_PREFIX",out.getvalue())
if __name__=="__main__":unittest.main()
