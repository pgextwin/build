#!/usr/bin/env python3
"""Run the existing candidate monitoring-set in a disposable Windows PG tree."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import shutil
import uuid
from contextlib import contextmanager
import time
from decimal import Decimal

# Separate statements guarantee the backend has sampled before reading its diagnostic.
METRICS_SQL = """
CREATE FUNCTION pg_temp.load_ticks() RETURNS integer
AS '$libdir/pg_statsinfo', 'statsinfo_load_ticks' LANGUAGE C VOLATILE;
CREATE TEMP TABLE first_load AS SELECT json_build_array(loadavg1,loadavg5,loadavg15) AS sample
FROM statsinfo.loadavg();
CREATE TEMP TABLE first_tick AS SELECT pg_temp.load_ticks() AS ticks;
DO $$ BEGIN
  FOR i IN 1..16 LOOP
    EXIT WHEN pg_temp.load_ticks() IS DISTINCT FROM 0;
    PERFORM pg_sleep(0.5);
  END LOOP;
END $$;
CREATE TEMP TABLE probe_devices AS SELECT * FROM statsinfo.devicestats();
CREATE FUNCTION pg_temp.device_diag() RETURNS text
AS '$libdir/pg_statsinfo', 'statsinfo_device_diag' LANGUAGE C VOLATILE;
SELECT json_build_object(
  'totalKB', statsinfo.meminfo()/1024,
  'memory', json_build_array(memfree,buffers,cached,swap,dirty),
  'initialQueue', (SELECT sample FROM first_load),
  'started', (SELECT ticks IS NOT NULL FROM first_tick),
  'loadTicks', pg_temp.load_ticks(),
  'load', json_build_array(loadavg1,loadavg5,loadavg15),
  'cpu', row_to_json(c),
  'wait', json_build_array(cpu_iowait,overflow_iowait),
  'maintenanceEmpty', current_setting('pg_statsinfo.log_maintenance_command') = '',
  'spaces', (SELECT json_object_agg(name,json_build_array(device,avail,total,
             CASE WHEN name='<WAL directory>' THEN location END))
             FROM statsinfo.tablespaces WHERE name IN ('pg_default','<WAL directory>')),
  'devices', (SELECT json_agg(json_build_array(device_major,device_minor,device_name,
             device_readsector,device_readtime,device_writesector,device_writetime,
             device_ioqueue,device_iototaltime,device_rsps_max,device_wsps_max,
             overflow_drs,overflow_drt,overflow_dws,overflow_dwt,overflow_dit))
             FROM pg_temp.probe_devices),
  'deviceDiag', pg_temp.device_diag()::json)
FROM statsinfo.memory() CROSS JOIN statsinfo.loadavg()
CROSS JOIN statsinfo.cpuinfo() c CROSS JOIN statsinfo.cpustats()
"""

PDH_STAGES = frozenset("""
    idle open wildcard discover size allocate array match format add collect
    raw data type negative timebase scale ok
""".split())

def verify_device_diag(raw):
    if (type(raw) is not list or len(raw) != 13 or type(raw[1]) is not str
            or raw[1] not in PDH_STAGES
            or any(type(raw[i]) is not int or not 0 <= raw[i] <= 0xffffffff
                   for i in range(len(raw)) if i != 1)
            or raw[4] > 7 or not raw[7] <= raw[6] <= 1024 * 1024
            or (raw[5] and raw[6])):
        raise ValueError("invalid device diagnostic")
    return dict(zip(("ioctlOk", "pdhStage", "pdhStatus", "instances", "counter",
                     "dosDeviceError", "deviceNames", "physicalDrives",
                     "accessDenied", "invalidFunction", "notSupported", "missing",
                     "otherError"), raw))

def verify_metrics(m, wal):
    def nonnegative(x):
        return type(x) in (int, float) and 0 <= x < float("inf")

    free, buffers, cached, swap, dirty = m["memory"]
    if not (m["totalKB"] > 0 and nonnegative(free) and free <= m["totalKB"]
            and buffers is None and all(x is None or nonnegative(x) for x in (cached, swap, dirty))
            and all(x is None or x <= m["totalKB"] for x in (cached, dirty))):
        raise ValueError("invalid memory gauges")
    load = m["load"]
    ticks = m["loadTicks"]
    if (m["initialQueue"] != [None]*3 or type(m["started"]) is not bool
            or (m["started"] and (type(ticks) is not int or ticks <= 0))
            or (not m["started"] and (ticks not in (None, 0) or load != [None]*3))
            or (load != [None]*3 and (len(load) != 3 or not all(map(nonnegative, load))))):
        raise ValueError("invalid initial queue, timer progress or load averages")
    cpu = m["cpu"]
    topology = [cpu[k] for k in ("sockets", "cores_per_socket", "threads_per_core")]
    if (not cpu["vendor_id"] or cpu["processors"] <= 0 or cpu["model_name"] == ""
            or any(x is not None and x <= 0 for x in [*topology, cpu["cpu_mhz"]])
            or (None not in topology and topology[0]*topology[1]*topology[2] != cpu["processors"])):
        raise ValueError("invalid CPU information")
    if m["wait"] != [None, None] or not m["maintenanceEmpty"]:
        raise ValueError("unexpected iowait or maintenance default")
    measured = 0
    keys = set()
    for major, minor, name, *values in m["devices"] or []:
        keys.add((major, minor))
        if name is None and values == [None]*13:
            continue
        if (minor != "0" or not major.isdigit() or name != "PhysicalDrive"+major
                or len(values) != 13 or not all(map(nonnegative, values))):
            raise ValueError("invalid or partial device counters")
        measured += 1
    for space in ("pg_default", "<WAL directory>"):
        device, avail, total, target = m["spaces"][space]
        if not device or tuple(device.partition(":")[::2]) not in keys or not (0 <= avail <= total and total > 0):
            raise ValueError("invalid volume or unmatched device")
        if space != "pg_default" and not Path(target).samefile(wal):
            raise ValueError("WAL junction resolved to unexpected directory")
    return {"memoryKB": dict(zip(("free", "buffers", "cached", "swap", "dirty"), m["memory"])),
            "deviceDiag": verify_device_diag(m.get("deviceDiag")),
            "initialQueue": m["initialQueue"], "loadStarted": m["started"],
            "loadTicks": ticks, "load": load, "cpu": cpu, "measuredDevices": measured,
            "unavailableDevices": len(m["devices"])-measured, "walResolved": True,
            "iowait": m["wait"], "maintenanceEmpty": True}


LABELS = (
    "Database System ID", "Host", "Port", "PostgreSQL Version",
    "Snapshot Begin", "Snapshot End", "Snapshot Duration",
    "Total Database Size", "Total Commits", "Total Rollbacks",
)

def verify_summary(report, sql_values):
    if len(sql_values) != len(LABELS) or any(not isinstance(v,str) or not v for v in sql_values):
        raise ValueError("statsrepo.get_summary did not supply ten nonempty values")
    if not re.search(r"(?m)^STATSINFO Report \(host: ", report) or len(re.findall(r"(?m)^/\* Summary \*/\s*$",report)) != 1:
        raise ValueError("reporter returned no unique Summary section")
    actual=[]
    for label in LABELS:
        matches=re.findall(r"(?m)^"+re.escape(label)+r"[ \t]*:[ \t]*(.*?)\r?$",report)
        if len(matches)!=1 or not matches[0].strip():
            raise ValueError(f"report missing or repeats {label}")
        actual.append(matches[0].strip())
    for label,got,expected in zip(LABELS,actual,sql_values):
        if got!=expected.strip():
            raise ValueError(f"report SQL mismatch: {label}")
    if Decimal(actual[8])<0 or Decimal(actual[9])<0:
        raise ValueError("negative transaction summary count")
    return len(actual)

def verify_list(output, ids, instid):
    if "Snapshot List" not in output:
        raise ValueError("reporter list header missing")
    for snap in ids:
        if len(re.findall(r"(?m)^\s*"+str(snap)+r"\s+"+str(instid)+r"\s+\S",output))!=1:
            raise ValueError("reporter list missing unique requested snapshot ID")
    return len(ids)

def fixture_connection_settings(port):
    # The daemon's writer and collector use pg_statsinfo's conninfo GUCs.
    # On the normal Build credential-free environment libpq otherwise defaults
    # to the Windows runner's OS login, which is not the initdb role.
    # Keep both daemon connections on this disposable loopback cluster.
    return (
        f"pg_statsinfo.repository_server = 'host=127.0.0.1 port={port} dbname=postgres user=postgres'\n"
        "pg_statsinfo.target_server = 'host=127.0.0.1 user=postgres'\n"
    )

def digest(data):
    return hashlib.sha256(data).hexdigest()

@contextmanager
def runner_scratch(runner_temp):
    # tempfile.mkdtemp uses mode 0700; on modern Windows Python this
    # creates a special owner/admin-only DACL. PostgreSQL initdb launches
    # with a restricted token. Inherit the runner's existing ACL instead,
    # as in the known-good RUNNER_TEMP/data probe. Do not change any ACL.
    parent=Path(runner_temp).resolve(strict=True)
    root=parent/("statsinfo-summary-"+uuid.uuid4().hex)
    root.mkdir(mode=0o777,parents=False,exist_ok=False)
    try:
        yield root
    finally:
        shutil.rmtree(root)

def file_capture(command, *, cwd, env, timeout, label):
    # pg_ctl starts a long-lived child which may retain stdout/stderr
    # handles. PIPE makes subprocess.communicate wait for EOF even after
    # pg_ctl exits (the Windows timeout handler also joins pipe threads).
    # Capture to ordinary scratch files, as in the known-good #1748 probe.
    token=uuid.uuid4().hex
    stdout_path=cwd/(label+"-"+token+".stdout")
    stderr_path=cwd/(label+"-"+token+".stderr")
    with stdout_path.open("w+b") as stdout, stderr_path.open("w+b") as stderr:
        p=subprocess.run(command,cwd=cwd,env=env,stdin=subprocess.DEVNULL,
                         stdout=stdout,stderr=stderr,timeout=timeout,check=False)
        stdout.seek(0)
        stderr.seek(0)
        return subprocess.CompletedProcess(command,p.returncode,stdout.read(),stderr.read())

def daemon_failure_logs(root,data):
    # Keep the existing receipt-only upload policy. Capture a bounded tail
    # of the disposable cluster logs to CI console before scratch removal.
    try:
        files=[root/"pg.log"]
        logdir=data/"log"
        if logdir.is_dir():
            files+=sorted(p for p in logdir.iterdir() if p.suffix.lower() in {".log",".csv"} and p.is_file())[-2:]
        for path in files:
            if not path.is_file():
                continue
            try:
                with path.open("rb") as f:
                    f.seek(0,2)
                    f.seek(max(0,f.tell()-4096))
                    tail=f.read(4096)
                print(f"DAEMON_DIAGNOSTIC {path.name} TAIL_BYTES {len(tail)}",flush=True)
                print(tail.decode("utf-8",errors="replace"),flush=True)
            except OSError as exc:
                print(f"DAEMON_DIAGNOSTIC READ_FAILED {path.name} {type(exc).__name__}",flush=True)
    except OSError as exc:
        print(f"DAEMON_DIAGNOSTIC UNAVAILABLE {type(exc).__name__}",flush=True)

def run(args):
    receipt={"candidateOnly":True,"officialInclusion":False,"publication":False,"signature":False,
             "commit":os.environ.get("GITHUB_SHA"),"runId":os.environ.get("GITHUB_RUN_ID"),
             "pgMajor":args.major,"phase":"initialize","status":"HOLD","snapshotIds":None,
             "sameInstance":False,"summarySQLRows":0,"summaryFieldsMatched":0,
             "reporterListRowsMatched":0,"reporterExit":None,"summaryBytes":None,"summarySHA256":None,
             "windowsMetrics":None,"daemonSpawn":False,"cleanup":False}
    receipt_path=Path(args.receipt)
    evidence=Path(args.build_observation)
    if not evidence.is_file():raise RuntimeError("build input observation missing")
    receipt["buildObservation"]=json.loads(evidence.read_text(encoding="utf-8-sig"))
    def save():
        receipt_path.write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n",encoding="utf-8")
    save()
    pg=Path(args.pg_root).resolve();bin=pg/"bin"
    env=dict(os.environ,PGCONNECT_TIMEOUT="5",PGCLIENTENCODING="UTF8",PGTZ="UTC",
             PGOPTIONS="-c statement_timeout=30000 -c DateStyle=ISO,YMD -c IntervalStyle=postgres",
             PGEXTWIN_STATSINFOD_EXE=str(bin/"pg_statsinfod.exe"))
    conn=["-h","127.0.0.1","-p",str(args.port),"-U","postgres","-d","postgres"]
    with runner_scratch(os.environ["TEMP"]) as root:
        data=root/"data"
        started=False;start_attempted=False
        def checked(name,exe,argv,seconds=45):
            print(f"{name} BEGIN",flush=True)
            try:
                p=file_capture([str(exe),*map(str,argv)],cwd=root,env=env,timeout=seconds,label=name)
            except subprocess.TimeoutExpired:
                print(f"{name} TIMEOUT {seconds}s",flush=True)
                if name.startswith("pg_ctl") and (root/"pg.log").exists():
                    print((root/"pg.log").read_text(encoding="utf-8",errors="replace")[-3000:],flush=True)
                raise
            print(f"{name} EXIT {p.returncode}",flush=True)
            if p.returncode:
                print(p.stdout.decode("utf-8",errors="replace")[-3000:],flush=True)
                print(p.stderr.decode("utf-8",errors="replace")[-3000:],flush=True)
                if name.startswith("pg_ctl") and (root/"pg.log").exists():
                    print((root/"pg.log").read_text(encoding="utf-8",errors="replace")[-3000:],flush=True)
                raise RuntimeError(f"{name} failed with exit {p.returncode}")
            return p.stdout
        def sql(statement):
            return checked("psql",bin/"psql.exe",["-X","-qAt","-v","ON_ERROR_STOP=1",*conn,"-c",statement]).decode("utf-8").strip()
        def daemon_pids():
            # Match this runner's exact daemon executable, not another service.
            query="@(Get-Process -Name pg_statsinfod -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $env:PGEXTWIN_STATSINFOD_EXE } | ForEach-Object Id) | ConvertTo-Json -Compress"
            out=checked("daemon-check","pwsh",["-NoProfile","-NonInteractive","-Command",query],20).decode("utf-8-sig").strip()
            if not out:return []
            value=json.loads(out);return value if isinstance(value,list) else [value]
        def until(fn,seconds=80):
            deadline=time.monotonic()+seconds
            while time.monotonic()<deadline:
                value=fn()
                if value:return value
                time.sleep(1)
            raise TimeoutError("bounded readiness/snapshot poll expired")
        def ready():
            return sql("SELECT (to_regprocedure('statsinfo.snapshot(text)') IS NOT NULL AND to_regclass('statsrepo.snapshot') IS NOT NULL AND to_regprocedure('statsrepo.get_summary(bigint,bigint)') IS NOT NULL)::int")=="1"
        def snapshot(label):
            # The comment identifies only the requested real repository row.
            sql(f"SELECT statsinfo.snapshot('{label}')")
            def poll():
                value=sql(f"SELECT json_build_array(snapid,instid)::text FROM statsrepo.snapshot WHERE comment='{label}' ORDER BY snapid")
                lines=value.splitlines()
                if len(lines)>1:raise ValueError("duplicate named snapshot")
                if not lines:return None
                snap,inst=json.loads(lines[0])
                if not isinstance(snap,int) or not isinstance(inst,int) or min(snap,inst)<1:
                    raise ValueError("invalid repository snapshot identity")
                return snap,inst
            return until(poll)
        if daemon_pids():
            raise RuntimeError("pre-existing daemon matches installed executable; no process was stopped")
        try:
            receipt["phase"]="initdb";save()
            checked("initdb",bin/"initdb.exe",["-D",data,"--waldir",root/"wal","-U","postgres","--auth=trust","-E","UTF8"],90)
            with (data/"postgresql.conf").open("a",encoding="ascii") as f:
                f.write(
                    f"\nport = {args.port}\nlisten_addresses = '127.0.0.1'\n"
                    "shared_preload_libraries = 'pg_statsinfo'\n"
                    + fixture_connection_settings(args.port)
                    + "pg_statsinfo.snapshot_interval = 1min\n"
                    "pg_statsinfo.enable_maintenance = 'off'\n"
                    "pg_statsinfo.textlog_min_messages = log\n"
                    "pg_statsinfo.repolog_min_messages = log\n"
                    "pg_statsinfo.syslog_min_messages = log\n"
                    "logging_collector = on\nlog_destination = 'stderr,csvlog'\n"
                    "log_directory = 'log'\nlog_filename = 'postgresql-%Y-%m-%d_%H%M%S.log'\n"
                )
            receipt["phase"]="daemon";save()
            start_attempted=True
            checked("pg_ctl-start",bin/"pg_ctl.exe",["-D",data,"-l",root/"pg.log","-t","60","-w","start"],90)
            started=True
            until(daemon_pids,30);receipt["daemonSpawn"]=True
            if int(sql("SELECT current_setting('server_version_num')"))//10000 != args.major:
                raise ValueError("live PostgreSQL major mismatch")
            until(ready,80)
            membership = """SELECT e.oid::text FROM pg_extension e JOIN pg_depend d
              ON d.refclassid='pg_extension'::regclass AND d.refobjid=e.oid AND d.deptype='e'
              WHERE e.extname='pg_statsinfo' AND e.extversion='18.0'
              AND d.classid='pg_proc'::regclass AND d.objid='statsinfo.snapshot(text)'::regprocedure"""
            oid = sql(membership)
            if not oid.isdecimal(): raise ValueError("missing extension membership")
            sql("CREATE EXTENSION IF NOT EXISTS pg_statsinfo WITH SCHEMA public")
            if sql(membership) != oid: raise ValueError("duplicate installation")
            receipt["extensionOid"] = oid
            receipt["phase"]="memory";save()
            receipt["windowsMetrics"] = verify_metrics(json.loads(sql(METRICS_SQL)), root/"wal")
            save()
            receipt["phase"]="snapshot-begin";save()
            b,i=snapshot("pgextwin-summary-begin")
            # Real transaction activity between snapshots; do not fabricate repository rows.
            checked("workload",bin/"psql.exe",["-X","-q","-v","ON_ERROR_STOP=1",*conn,
                "-c","BEGIN; CREATE TEMP TABLE statsinfo_summary_probe(x integer); INSERT INTO statsinfo_summary_probe VALUES (1),(2); COMMIT;",
                "-c","BEGIN; INSERT INTO statsinfo_summary_probe VALUES (3); ROLLBACK;",
                "-c","SELECT pg_stat_force_next_flush();"],45)
            time.sleep(2)
            receipt["phase"]="snapshot-end";save()
            e,j=snapshot("pgextwin-summary-end")
            if e<=b or i!=j:raise ValueError("snapshot IDs not strictly increasing in same instance")
            if sql(f"""SELECT count(*) FROM statsrepo.memory JOIN statsrepo.cpu USING (snapid)
                       JOIN statsrepo.loadavg USING (snapid)
                       WHERE snapid IN ({b},{e}) AND memfree >= 0 AND buffers IS NULL
                       AND (swap IS NULL OR swap >= 0) AND (cached IS NULL OR cached >= 0)
                       AND (dirty IS NULL OR dirty >= 0)
                       AND cpu_iowait IS NULL AND overflow_iowait IS NULL
                       AND (num_nonnulls(loadavg1,loadavg5,loadavg15)=0 OR
                            (loadavg1>=0 AND loadavg5>=0 AND loadavg15>=0))""") != "2":
                raise ValueError("snapshot metric contract failed")
            if sql(f"""SELECT bool_and(iowait IS NULL AND "user" IS NOT NULL
                       AND system IS NOT NULL AND idle IS NOT NULL)
                       FROM statsrepo.get_cpu_usage_tendency({b},{e})""") != "t":
                raise ValueError("CPU tendency lost measured fields or fabricated iowait")
            receipt["memoryVerified"]=True
            elapsed=sql(f"SELECT extract(epoch FROM (e.time-b.time))::text FROM statsrepo.snapshot b JOIN statsrepo.snapshot e ON e.instid=b.instid WHERE b.snapid={b} AND e.snapid={e}")
            if Decimal(elapsed)<=0:raise ValueError("snapshot duration not positive")
            receipt.update(snapshotIds=[b,e],sameInstance=True,snapshotIntervalSeconds=elapsed)
            receipt["phase"]="reporter-list";save()
            listed=checked("reporter-list",bin/"pg_statsinfo.exe",["-l","-i",i,*conn])
            receipt["reporterListRowsMatched"]=verify_list(listed.decode("utf-8"),(b,e),i)
            receipt["phase"]="reporter-summary";save()
            # Exact upstream SQL_SELECT_SUMMARY field order. Cast to text to
            # compare the same libpq wire text that the upstream C reporter prints.
            lines=sql(f"SELECT json_build_array(instname::text,hostname::text,port::text,pg_version::text,snap_begin::text,snap_end::text,duration::text,total_dbsize::text,total_commits::text,total_rollbacks::text)::text FROM statsrepo.get_summary({b},{e})").splitlines()
            if len(lines)!=1:raise ValueError("get_summary did not return exactly one row")
            values=json.loads(lines[0]);receipt["summarySQLRows"]=1
            report=checked("reporter-summary",bin/"pg_statsinfo.exe",["-r","Summary","-i",i,"-b",b,"-e",e,*conn],60)
            receipt["reporterExit"]=0;receipt["summaryBytes"]=len(report);receipt["summarySHA256"]=digest(report)
            receipt["summaryFieldsMatched"]=verify_summary(report.decode("utf-8"),values)
            print(f"SUMMARY_FIELDS_MATCHED {receipt['summaryFieldsMatched']} SNAPSHOTS {b},{e}",flush=True)
            receipt["phase"]="daemon-restart";save()
            # A signaled process may legitimately have exit code STILL_ACTIVE.
            # Hold its handle while checking both the executable and this cluster.
            import _winapi
            lock=data/f"{args.port}.pid"
            postmaster=int((data/"postmaster.pid").read_text().splitlines()[0])
            old, parent=map(int,lock.read_text().splitlines()[:2])
            if old < 1 or parent != postmaster or daemon_pids() != [old]:
                raise RuntimeError("daemon identity mismatch")
            handle=_winapi.OpenProcess(0x00100001, False, old)  # SYNCHRONIZE | PROCESS_TERMINATE
            try:
                if daemon_pids() != [old] or _winapi.WaitForSingleObject(handle,0) != 258:
                    raise RuntimeError("daemon changed before exit test")
                _winapi.TerminateProcess(handle,259)
                if _winapi.WaitForSingleObject(handle,10000) != 0:
                    raise RuntimeError("daemon did not exit")
                def replacement():
                    ids=daemon_pids()
                    return ids[0] if len(ids)==1 and old not in ids else None
                new=until(replacement,30)
            finally:
                _winapi.CloseHandle(handle)
            time.sleep(3)
            if daemon_pids() != [new] or int(lock.read_text().splitlines()[0]) != new:
                raise RuntimeError("replacement daemon did not retain lock")
            receipt["restartPids"]=[old,new]
            print(f"DAEMON_RESTART exit=259 old={old} new={new}",flush=True)
            receipt["phase"]="complete";receipt["status"]="PASS"
        except Exception as exc:
            receipt["errorType"]=type(exc).__name__
            if receipt["phase"]=="daemon":daemon_failure_logs(root,data)
            raise
        finally:
            try:
                if start_attempted:
                    # No action outside this disposable data directory.
                    stop=file_capture([str(bin/"pg_ctl.exe"),"-D",str(data),"-m","immediate","-t","30","-w","stop"],cwd=root,env=env,timeout=45,label="pg_ctl-stop")
                    print(f"pg_ctl-stop EXIT {stop.returncode}",flush=True)
                    if started and stop.returncode!=0:raise RuntimeError("pg_ctl-stop failed")
                if start_attempted:
                    for pid in daemon_pids():
                        # Only IDs re-measured against this runner executable path, after a fresh start attempt.
                        checked("daemon-stop","pwsh",["-NoProfile","-NonInteractive","-Command",f"Stop-Process -Id {int(pid)} -Force -ErrorAction Stop"],20)
                    if daemon_pids():raise RuntimeError("candidate daemon still running")
            except Exception:
                receipt["status"]="HOLD";receipt["cleanup"]=False;raise
            finally:
                save()
    # The exclusively created runner scratch has been removed.
    receipt["cleanup"]=True;save()
    if receipt["status"]!="PASS":raise RuntimeError("probe not PASS")

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--pg-root",required=True)
    p.add_argument("--major",type=int,required=True,choices=(18,))
    p.add_argument("--port",type=int,required=True)
    p.add_argument("--receipt",required=True)
    p.add_argument("--build-observation",required=True)
    args=p.parse_args()
    if not 1 <= args.port <= 65535: p.error("invalid port")
    run(args)
