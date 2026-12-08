[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$PgRoot,

    [Parameter(Mandatory = $true)]
    [int]$PgPort,

    [Parameter(Mandatory = $true)]
    [int]$PostgreSqlMajor
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($PostgreSqlMajor -notin @(15, 16, 17, 18, 19)) {
    throw "Unsupported PostgreSQL major for pgmq: $PostgreSqlMajor"
}

$config = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../extension.json') -Raw | ConvertFrom-Json
$expectedVersion = [string]$config.upstream.version
if ($expectedVersion -cnotmatch '^[0-9]+\.[0-9]+\.[0-9]+$' -or
    [string]$config.upstream.ref -cne "v$expectedVersion") {
    throw 'Untrusted pgmq version for functional test'
}

$bin = Join-Path $PgRoot 'bin'
$pgVersion = (& (Join-Path $bin 'pg_config.exe') --version).Trim()
if ($LASTEXITCODE -ne 0 -or $pgVersion -notmatch ('^PostgreSQL\s+' + $PostgreSqlMajor + '(?:\.|\s)')) {
    throw "Wrong PostgreSQL distribution: $pgVersion"
}

$temp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$root = Join-Path $temp ('pgmq-smoke-' + [Guid]::NewGuid().ToString('N'))
$data = Join-Path $root 'data'
$log = Join-Path $root 'server.log'
$sqlFile = Join-Path $root 'functional.sql'
$started = $false
New-Item -Path $root -ItemType Directory -Force | Out-Null

try {
    & (Join-Path $bin 'initdb.exe') -D $data -U postgres -A trust --encoding=UTF8 --no-locale
    if ($LASTEXITCODE -ne 0) { throw 'initdb failed' }

    $serverOptions = "-p $PgPort -c listen_addresses=127.0.0.1"
    & (Join-Path $bin 'pg_ctl.exe') -D $data -l $log -o $serverOptions start
    if ($LASTEXITCODE -ne 0) { throw 'pg_ctl start failed' }
    $started = $true

    $ready = $false
    for ($i = 0; $i -lt 45; $i++) {
        & (Join-Path $bin 'pg_isready.exe') -h 127.0.0.1 -p $PgPort -q
        if ($LASTEXITCODE -eq 0) { $ready = $true; break }
        Start-Sleep -Seconds 2
    }
    if (-not $ready) { throw 'Temporary PostgreSQL never became ready' }

    $sqlBody = @'
\set ON_ERROR_STOP on
CREATE EXTENSION pgmq;

DO $$
DECLARE
    v_extversion text;
    v_queue_count integer;
    v_msg_id bigint;
    v_rec record;
    v_hidden_count integer;
    v_archived boolean;
    v_archive_rows integer;
    v_batch_ids text;
    v_deleted boolean;
    v_metrics record;
    v_purged bigint;
    v_delivered integer;
    v_unbound boolean;
    v_dropped boolean;
BEGIN
    SELECT extversion INTO v_extversion FROM pg_extension WHERE extname = 'pgmq';
    IF v_extversion IS DISTINCT FROM '@@EXPECTED_PGMQ_VERSION@@' THEN
        RAISE EXCEPTION 'Wrong pgmq extension version: %', v_extversion;
    END IF;

    PERFORM pgmq.create('smoke_queue');
    PERFORM pgmq.create_unlogged('smoke_unlogged');
    PERFORM pgmq.create('smoke_topic_q');

    SELECT count(*) INTO v_queue_count
    FROM pgmq.list_queues()
    WHERE queue_name IN ('smoke_queue', 'smoke_unlogged', 'smoke_topic_q');
    IF v_queue_count IS DISTINCT FROM 3 THEN
        RAISE EXCEPTION 'Expected 3 queues in pgmq.list_queues(), got %', v_queue_count;
    END IF;

    SELECT pgmq.send('smoke_queue', '{"hello": "world"}'::jsonb, '{"trace": "s1"}'::jsonb) INTO v_msg_id;
    IF v_msg_id IS DISTINCT FROM 1 THEN
        RAISE EXCEPTION 'Expected initial msg_id 1, got %', v_msg_id;
    END IF;

    SELECT msg_id, read_ct, message->>'hello' AS hello, headers->>'trace' AS trace
    INTO v_rec
    FROM pgmq.read('smoke_queue', 30, 1);
    IF v_rec.msg_id IS DISTINCT FROM 1 OR v_rec.read_ct IS DISTINCT FROM 1
       OR v_rec.hello IS DISTINCT FROM 'world' OR v_rec.trace IS DISTINCT FROM 's1' THEN
        RAISE EXCEPTION 'Unexpected first read record: %', v_rec;
    END IF;

    SELECT count(*) INTO v_hidden_count FROM pgmq.read('smoke_queue', 30, 1);
    IF v_hidden_count IS DISTINCT FROM 0 THEN
        RAISE EXCEPTION 'Expected 0 visible messages during active VT, got %', v_hidden_count;
    END IF;

    SELECT msg_id INTO v_msg_id FROM pgmq.set_vt('smoke_queue', 1, 0);
    IF v_msg_id IS DISTINCT FROM 1 THEN
        RAISE EXCEPTION 'Expected set_vt msg_id 1, got %', v_msg_id;
    END IF;

    SELECT msg_id, read_ct INTO v_rec FROM pgmq.read('smoke_queue', 30, 1);
    IF v_rec.msg_id IS DISTINCT FROM 1 OR v_rec.read_ct IS DISTINCT FROM 2 THEN
        RAISE EXCEPTION 'Expected second read (1, 2), got (%, %)', v_rec.msg_id, v_rec.read_ct;
    END IF;

    SELECT pgmq.archive('smoke_queue', 1) INTO v_archived;
    IF v_archived IS NOT TRUE THEN
        RAISE EXCEPTION 'Expected pgmq.archive to return true, got %', v_archived;
    END IF;

    SELECT count(*) INTO v_archive_rows FROM pgmq.a_smoke_queue WHERE msg_id = 1;
    IF v_archive_rows IS DISTINCT FROM 1 THEN
        RAISE EXCEPTION 'Expected 1 archived row in pgmq.a_smoke_queue, got %', v_archive_rows;
    END IF;

    SELECT string_agg(id::text, ',' ORDER BY id) INTO v_batch_ids
    FROM pgmq.send_batch('smoke_queue', ARRAY['{"n": 1}', '{"n": 2}']::jsonb[]) AS id;
    IF v_batch_ids IS DISTINCT FROM '2,3' THEN
        RAISE EXCEPTION 'Expected send_batch IDs 2,3, got %', v_batch_ids;
    END IF;

    SELECT msg_id, message->>'n' AS n INTO v_rec FROM pgmq.pop('smoke_queue');
    IF v_rec.msg_id IS DISTINCT FROM 2 OR v_rec.n IS DISTINCT FROM '1' THEN
        RAISE EXCEPTION 'Unexpected pgmq.pop result: %', v_rec;
    END IF;

    SELECT pgmq.delete('smoke_queue', 3) INTO v_deleted;
    IF v_deleted IS NOT TRUE THEN
        RAISE EXCEPTION 'Expected pgmq.delete to return true, got %', v_deleted;
    END IF;

    SELECT queue_length, total_messages INTO v_metrics FROM pgmq.metrics('smoke_queue');
    IF v_metrics.queue_length IS DISTINCT FROM 0 OR v_metrics.total_messages IS DISTINCT FROM 3 THEN
        RAISE EXCEPTION 'Unexpected pgmq.metrics result: queue_length=%, total_messages=%',
            v_metrics.queue_length, v_metrics.total_messages;
    END IF;

    SELECT pgmq.send('smoke_unlogged', '{"kind": "ephemeral"}'::jsonb) INTO v_msg_id;
    IF v_msg_id IS DISTINCT FROM 1 THEN
        RAISE EXCEPTION 'Expected unlogged send msg_id 1, got %', v_msg_id;
    END IF;

    SELECT pgmq.purge_queue('smoke_unlogged') INTO v_purged;
    IF v_purged IS DISTINCT FROM 1 THEN
        RAISE EXCEPTION 'Expected pgmq.purge_queue to remove 1 message, got %', v_purged;
    END IF;

    PERFORM pgmq.bind_topic('orders.*', 'smoke_topic_q');
    SELECT pgmq.send_topic('orders.created', '{"order": 42}'::jsonb) INTO v_delivered;
    IF v_delivered IS DISTINCT FROM 1 THEN
        RAISE EXCEPTION 'Expected pgmq.send_topic to deliver to 1 queue, got %', v_delivered;
    END IF;

    SELECT message->>'order' AS ord INTO v_rec FROM pgmq.read('smoke_topic_q', 5, 1);
    IF v_rec.ord IS DISTINCT FROM '42' THEN
        RAISE EXCEPTION 'Expected topic message order=42, got %', v_rec.ord;
    END IF;

    SELECT pgmq.unbind_topic('orders.*', 'smoke_topic_q') INTO v_unbound;
    IF v_unbound IS NOT TRUE THEN
        RAISE EXCEPTION 'Expected pgmq.unbind_topic to return true, got %', v_unbound;
    END IF;

    v_dropped := pgmq.drop_queue('smoke_queue')
        AND pgmq.drop_queue('smoke_unlogged')
        AND pgmq.drop_queue('smoke_topic_q');
    IF v_dropped IS NOT TRUE THEN
        RAISE EXCEPTION 'Expected all smoke queues to drop cleanly, got %', v_dropped;
    END IF;
END $$;

DROP EXTENSION pgmq;
'@
    $sqlBody.Replace('@@EXPECTED_PGMQ_VERSION@@', $expectedVersion) |
        Set-Content -Path $sqlFile -Encoding utf8

    & (Join-Path $bin 'psql.exe') -X -w -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -f $sqlFile
    if ($LASTEXITCODE -ne 0) { throw 'pgmq functional smoke test failed' }
    Write-Host "PASS: PG$PostgreSqlMajor pgmq $expectedVersion CREATE EXTENSION, queue lifecycle, archive/batch/pop/delete/metrics, unlogged purge, and topic routing"
}
catch {
    if (Test-Path $log) {
        Write-Host '----- PostgreSQL test log -----'
        Get-Content $log -Tail 250 | ForEach-Object { Write-Host $_ }
    }
    throw
}
finally {
    if ($started -or (Test-Path (Join-Path $data 'postmaster.pid'))) {
        try { & (Join-Path $bin 'pg_ctl.exe') -D $data -m immediate stop | Out-Null }
        catch { Write-Warning "Failed to stop temporary PostgreSQL: $_" }
    }
    if (Test-Path $root) {
        try { Remove-Item $root -Recurse -Force }
        catch { Write-Warning "Failed to remove temporary PostgreSQL data: $_" }
    }
}
