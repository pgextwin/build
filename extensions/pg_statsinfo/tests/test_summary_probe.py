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
from summary_probe import LABELS,verify_summary,verify_list,runner_scratch,file_capture,daemon_failure_logs,fixture_connection_settings
VALUES=["123456","fixture-host","55433","18.7","2026-12-28 00:00:00","2026-12-28 00:00:05","00:00:05","16 MiB","12","1"]
def report(values=VALUES):
    return "STATSINFO Report (host: fixture-host, port: 55433)\n/* Summary */\n"+"\n".join(f"{k:<22}: {v}" for k,v in zip(LABELS,values))+"\n"
class SummaryTests(unittest.TestCase):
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
