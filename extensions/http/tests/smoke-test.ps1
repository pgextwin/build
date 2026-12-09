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
    throw 'Only PG15-19 are allowed'
}

$config = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../extension.json') -Raw | ConvertFrom-Json
$expectedSqlVersion = [string]$config.packaging.sqlVersion
if ([string]::IsNullOrWhiteSpace($expectedSqlVersion)) {
    throw 'Untrusted http SQL version for functional test'
}

$bin = Join-Path $PgRoot 'bin'
$version = (& (Join-Path $bin 'pg_config.exe') --version).Trim()
if ($LASTEXITCODE -ne 0 -or $version -notmatch ('^PostgreSQL\s+' + $PostgreSqlMajor + '(?:\.|\s)')) {
    throw "Wrong PostgreSQL distribution: $version"
}

$temp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$root = Join-Path $temp ('http-smoke-' + [Guid]::NewGuid().ToString('N'))
$data = Join-Path $root 'data'
$log = Join-Path $root 'server.log'
$sqlFile = Join-Path $root 'functional.sql'
$serverScript = Join-Path $root 'mock_http_server.py'
$portFile = Join-Path $root 'mock_http_port.txt'
$started = $false
$serverProc = $null
New-Item -Path $root -ItemType Directory -Force | Out-Null

$mockServerCode = @'
import http.server
import json
import sys
import urllib.parse

port_file = sys.argv[1]

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def _send_json(self, code, payload, extra_headers=None):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _handle(self):
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8", errors="replace") if length > 0 else ""

        if parsed.path.startswith("/status/"):
            code = int(parsed.path.split("/")[2])
            self._send_json(code, {"status": code})
            return

        if parsed.path == "/headers":
            self._send_json(
                200,
                {"ok": True},
                extra_headers={"X-Custom-Header": "pgextwin-ok", "Abcde": "abcde"},
            )
            return

        if parsed.path == "/echo":
            self._send_json(
                200,
                {
                    "method": self.command,
                    "path": parsed.path,
                    "args": {k: v[0] for k, v in qs.items()},
                    "data": body,
                    "content_type": self.headers.get("Content-Type", ""),
                    "x_req": self.headers.get("X-Req-Header", ""),
                },
            )
            return

        self._send_json(404, {"error": "not found"})

    do_GET = _handle
    do_POST = _handle
    do_PUT = _handle
    do_PATCH = _handle
    do_DELETE = _handle
    do_HEAD = _handle

httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
with open(port_file, "w", encoding="ascii") as fh:
    fh.write(str(httpd.server_address[1]))
httpd.serve_forever()
'@

try {
    [IO.File]::WriteAllText($serverScript, $mockServerCode, [Text.Encoding]::ASCII)
    $pythonCmd = Get-Command python -ErrorAction SilentlyContinue
    if ($null -eq $pythonCmd) {
        $pythonCmd = Get-Command python3 -ErrorAction SilentlyContinue
    }
    if ($null -eq $pythonCmd) {
        throw 'python was not found for local loopback HTTP smoke server'
    }
    $serverProc = Start-Process -FilePath $pythonCmd.Source -ArgumentList @($serverScript, $portFile) -PassThru -WindowStyle Hidden

    $httpPort = $null
    for ($i = 0; $i -lt 30; $i++) {
        if (Test-Path -LiteralPath $portFile -PathType Leaf) {
            $rawPort = (Get-Content -LiteralPath $portFile -Raw).Trim()
            if ($rawPort -match '^[0-9]+$') {
                $httpPort = [int]$rawPort
                break
            }
        }
        Start-Sleep -Milliseconds 200
    }
    if ($null -eq $httpPort) {
        throw 'Local loopback HTTP smoke server failed to report its listening port'
    }
    $baseUrl = "http://127.0.0.1:$httpPort"

    & (Join-Path $bin 'initdb.exe') -D $data -U postgres -A trust --encoding=UTF8 --no-locale
    if ($LASTEXITCODE -ne 0) { throw 'initdb failed' }

    & (Join-Path $bin 'pg_ctl.exe') -D $data -l $log -o "-p $PgPort -c listen_addresses=127.0.0.1" start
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
SET statement_timeout = 30000;
CREATE EXTENSION http;

DO $smoke$
DECLARE
    ext_ver text;
    resp http_response;
    hdr_val text;
    enc_str text;
    enc_jb text;
    roundtrip text;
    opt_count int;
BEGIN
    SELECT extversion INTO ext_ver FROM pg_extension WHERE extname = 'http';
    IF ext_ver IS DISTINCT FROM '@@EXPECTED_SQL_VERSION@@' THEN
        RAISE EXCEPTION 'Wrong http extension version: %', ext_ver;
    END IF;

    -- Status code
    SELECT * INTO resp FROM http_get('@@BASE_URL@@/status/202');
    IF resp.status <> 202 THEN
        RAISE EXCEPTION 'Expected status 202, got %', resp.status;
    END IF;

    -- Response header parsing (exercises MSVC header_string_to_array)
    SELECT value INTO hdr_val
    FROM (
        SELECT (unnest(headers)).*
        FROM http_get('@@BASE_URL@@/headers')
    ) h
    WHERE lower(field) = 'x-custom-header';
    IF hdr_val IS DISTINCT FROM 'pgextwin-ok' THEN
        RAISE EXCEPTION 'Expected header X-Custom-Header=pgextwin-ok, got %', hdr_val;
    END IF;

    -- GET with query args
    SELECT * INTO resp FROM http_get('@@BASE_URL@@/echo?foo=bar');
    IF resp.status <> 200 OR (resp.content::jsonb->'args'->>'foo') IS DISTINCT FROM 'bar' THEN
        RAISE EXCEPTION 'Unexpected GET response: status=%, content=%', resp.status, resp.content;
    END IF;

    -- POST with payload
    SELECT * INTO resp FROM http_post('@@BASE_URL@@/echo', 'hello-post', 'text/plain');
    IF resp.status <> 200 OR (resp.content::jsonb->>'method') IS DISTINCT FROM 'POST' OR (resp.content::jsonb->>'data') IS DISTINCT FROM 'hello-post' THEN
        RAISE EXCEPTION 'Unexpected POST response: status=%, content=%', resp.status, resp.content;
    END IF;

    -- PUT with payload
    SELECT * INTO resp FROM http_put('@@BASE_URL@@/echo', 'hello-put', 'text/plain');
    IF resp.status <> 200 OR (resp.content::jsonb->>'method') IS DISTINCT FROM 'PUT' OR (resp.content::jsonb->>'data') IS DISTINCT FROM 'hello-put' THEN
        RAISE EXCEPTION 'Unexpected PUT response: status=%, content=%', resp.status, resp.content;
    END IF;

    -- PATCH with JSON payload
    SELECT * INTO resp FROM http_patch('@@BASE_URL@@/echo', '{"k":"v"}', 'application/json');
    IF resp.status <> 200 OR (resp.content::jsonb->>'method') IS DISTINCT FROM 'PATCH' OR (resp.content::jsonb->>'data') IS DISTINCT FROM '{"k":"v"}' THEN
        RAISE EXCEPTION 'Unexpected PATCH response: status=%, content=%', resp.status, resp.content;
    END IF;

    -- DELETE
    SELECT * INTO resp FROM http_delete('@@BASE_URL@@/echo?del=1');
    IF resp.status <> 200 OR (resp.content::jsonb->>'method') IS DISTINCT FROM 'DELETE' THEN
        RAISE EXCEPTION 'Unexpected DELETE response: status=%, content=%', resp.status, resp.content;
    END IF;

    -- HEAD
    SELECT value INTO hdr_val
    FROM (
        SELECT (unnest(headers)).*
        FROM http_head('@@BASE_URL@@/headers')
    ) h
    WHERE lower(field) = 'abcde';
    IF hdr_val IS DISTINCT FROM 'abcde' THEN
        RAISE EXCEPTION 'Expected HEAD header Abcde=abcde, got %', hdr_val;
    END IF;

    -- Custom request header via http()
    SELECT * INTO resp FROM http(('GET', '@@BASE_URL@@/echo', ARRAY[http_header('X-Req-Header', 'sent-ok')], NULL, NULL)::http_request);
    IF resp.status <> 200 OR (resp.content::jsonb->>'x_req') IS DISTINCT FROM 'sent-ok' THEN
        RAISE EXCEPTION 'Unexpected custom header echo: status=%, content=%', resp.status, resp.content;
    END IF;

    -- Utility functions
    enc_str := urlencode('a b&c=1');
    IF enc_str IS DISTINCT FROM 'a%20b%26c%3D1' THEN
        RAISE EXCEPTION 'Unexpected urlencode(varchar): %', enc_str;
    END IF;

    enc_jb := urlencode(jsonb_build_object('this', 'that'));
    IF enc_jb IS DISTINCT FROM 'this=that' THEN
        RAISE EXCEPTION 'Unexpected urlencode(jsonb): %', enc_jb;
    END IF;

    roundtrip := bytea_to_text(text_to_bytea('pgextwin-binary-check'));
    IF roundtrip IS DISTINCT FROM 'pgextwin-binary-check' THEN
        RAISE EXCEPTION 'Unexpected text_to_bytea/bytea_to_text roundtrip: %', roundtrip;
    END IF;

    -- curlopt set / list / reset and GUC
    IF NOT http_set_curlopt('CURLOPT_TIMEOUT_MS', '15000') THEN
        RAISE EXCEPTION 'http_set_curlopt failed';
    END IF;
    SELECT count(*) INTO opt_count FROM http_list_curlopt() WHERE curlopt = 'CURLOPT_TIMEOUT_MS' AND value = '15000';
    IF opt_count <> 1 THEN
        RAISE EXCEPTION 'Expected CURLOPT_TIMEOUT_MS=15000 in http_list_curlopt(), got count %', opt_count;
    END IF;
    IF NOT http_reset_curlopt() THEN
        RAISE EXCEPTION 'http_reset_curlopt failed';
    END IF;
END;
$smoke$;

SET http.CURLOPT_TIMEOUT_MS = '10000';
SHOW http.CURLOPT_TIMEOUT_MS;
RESET http.CURLOPT_TIMEOUT_MS;
DROP EXTENSION http;
'@
    $sqlBody = $sqlBody.Replace('@@EXPECTED_SQL_VERSION@@', $expectedSqlVersion).Replace('@@BASE_URL@@', $baseUrl)
    [IO.File]::WriteAllText($sqlFile, $sqlBody, [Text.Encoding]::UTF8)

    & (Join-Path $bin 'psql.exe') -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -f $sqlFile
    if ($LASTEXITCODE -ne 0) {
        throw "http smoke test SQL failed for PostgreSQL $PostgreSqlMajor"
    }

    Write-Host "http smoke test passed on PostgreSQL $PostgreSqlMajor (SQL $expectedSqlVersion)."
}
finally {
    if ($started) {
        try { & (Join-Path $bin 'pg_ctl.exe') -D $data -m fast stop | Out-Null } catch {}
    }
    if ($null -ne $serverProc -and -not $serverProc.HasExited) {
        try { Stop-Process -Id $serverProc.Id -Force } catch {}
    }
    if (Test-Path -LiteralPath $root) {
        try { Remove-Item -LiteralPath $root -Recurse -Force } catch {}
    }
}
