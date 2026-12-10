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
$ErrorActionPreference = "Stop"

if ($PostgreSqlMajor -notin @(15, 16, 17, 18, 19)) {
    throw "Unsupported PostgreSQL major for pgfaceting: $PostgreSqlMajor"
}

$config = Get-Content -LiteralPath (Join-Path $PSScriptRoot "../extension.json") -Raw | ConvertFrom-Json
$expectedSqlVersion = [string]$config.packaging.sqlVersion
if ([string]::IsNullOrWhiteSpace($expectedSqlVersion)) {
    throw "Missing packaging.sqlVersion in extension.json"
}

$roaringExtDir = (Resolve-Path (Join-Path $PSScriptRoot "..\..\roaringbitmap")).Path
$roaringConfig = Get-Content -LiteralPath (Join-Path $roaringExtDir "extension.json") -Raw | ConvertFrom-Json
$roaringRepo = [string]$roaringConfig.upstream.repository
$roaringRef = [string]$roaringConfig.upstream.ref
$roaringCommit = [string]$roaringConfig.upstream.commit
if ($roaringRepo -cne "ChenHuajun/pg_roaringbitmap" -or
    [string]::IsNullOrWhiteSpace($roaringRef) -or
    $roaringCommit -cnotmatch "^[a-f0-9]{40}$") {
    throw "Invalid pinned roaringbitmap declaration in $roaringExtDir"
}

$roaringAdapter = Join-Path $roaringExtDir "adapter.ps1"
if (-not (Test-Path -LiteralPath $roaringAdapter -PathType Leaf)) {
    throw "Missing roaringbitmap adapter script: $roaringAdapter"
}

$initdb = Join-Path $PgRoot "bin\initdb.exe"
$pgCtl = Join-Path $PgRoot "bin\pg_ctl.exe"
$pgIsReady = Join-Path $PgRoot "bin\pg_isready.exe"
$psql = Join-Path $PgRoot "bin\psql.exe"

$tempRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$runId = [Guid]::NewGuid().ToString("N")
$workRoot = Join-Path $tempRoot "pgfaceting-pg$PostgreSqlMajor-$runId"
$roaringUpstreamDir = Join-Path $workRoot "roaringbitmap-upstream"
$roaringBuildDir = Join-Path $workRoot "roaringbitmap-build"
$dataDir = Join-Path $workRoot "data"
$logFile = Join-Path $workRoot "postgres.log"
$verifySql = Join-Path $workRoot "verify.sql"

[void][IO.Directory]::CreateDirectory($workRoot)

function Show-PostgresLog {
    if (Test-Path -LiteralPath $logFile) {
        Write-Host "----- PostgreSQL log -----"
        Get-Content -LiteralPath $logFile -Tail 300
        Write-Host "--------------------------"
    }
}

function Wait-Postgres {
    for ($i = 0; $i -lt 45; $i++) {
        & $pgIsReady -h 127.0.0.1 -p $PgPort -q
        if ($LASTEXITCODE -eq 0) {
            return
        }
        Start-Sleep -Seconds 2
    }
    Show-PostgresLog
    throw "Temporary PostgreSQL cluster did not become ready."
}

$installedRoaringFiles = [Collections.Generic.List[string]]::new()
$started = $false

try {
    # Stage the pinned roaringbitmap runtime dependency from the central fleet declaration
    # (roaringbitmap is registered in pgextwin/build but not yet armed/published).
    $roaringUrl = "https://github.com/$roaringRepo.git"
    $cloned = $false
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        if (Test-Path -LiteralPath $roaringUpstreamDir) {
            Remove-Item -LiteralPath $roaringUpstreamDir -Recurse -Force -ErrorAction SilentlyContinue
        }
        & git clone --depth 1 --branch $roaringRef --single-branch $roaringUrl $roaringUpstreamDir
        if ($LASTEXITCODE -eq 0) {
            $cloned = $true
            break
        }
        if ($attempt -eq 3) {
            throw "Failed to clone pinned roaringbitmap ($roaringRepo @ $roaringRef) after 3 attempts."
        }
        Start-Sleep -Seconds (2 * $attempt)
    }
    if (-not $cloned) {
        throw "Failed to clone pinned roaringbitmap."
    }

    $actualRoaringCommit = (& git -C $roaringUpstreamDir rev-parse HEAD).Trim().ToLowerInvariant()
    if ($LASTEXITCODE -ne 0 -or $actualRoaringCommit -cne $roaringCommit) {
        throw "Pinned roaringbitmap commit mismatch: expected $roaringCommit, got $actualRoaringCommit"
    }

    [void][IO.Directory]::CreateDirectory($roaringBuildDir)
    & $roaringAdapter `
        -PgRoot $PgRoot `
        -UpstreamDir $roaringUpstreamDir `
        -BuildOutputDir $roaringBuildDir `
        -PostgreSqlMajor $PostgreSqlMajor

    $roaringDll = Join-Path $roaringBuildDir "roaringbitmap.dll"
    if (-not (Test-Path -LiteralPath $roaringDll -PathType Leaf)) {
        throw "roaringbitmap adapter did not produce $roaringDll"
    }
    $targetDll = Join-Path $PgRoot "lib\roaringbitmap.dll"
    if (-not (Test-Path -LiteralPath $targetDll)) {
        Copy-Item -LiteralPath $roaringDll -Destination $targetDll -Force
        $installedRoaringFiles.Add($targetDll)
    }

    $roaringShareFiles = @(Get-ChildItem -Path $roaringUpstreamDir -File | Where-Object {
        $_.Name -eq "roaringbitmap.control" -or $_.Name -like "roaringbitmap--*.sql"
    })
    if ($roaringShareFiles.Count -lt 2) {
        throw "Pinned roaringbitmap checkout did not contain roaringbitmap.control and SQL scripts."
    }
    $shareExtDir = Join-Path $PgRoot "share\extension"
    foreach ($file in $roaringShareFiles) {
        $dest = Join-Path $shareExtDir $file.Name
        if (-not (Test-Path -LiteralPath $dest)) {
            Copy-Item -LiteralPath $file.FullName -Destination $dest -Force
            $installedRoaringFiles.Add($dest)
        }
    }

    & $initdb -D $dataDir -U postgres -A trust --encoding=UTF8 --no-locale
    if ($LASTEXITCODE -ne 0) {
        throw "initdb failed."
    }

    $serverOptions = "-p $PgPort -c listen_addresses=127.0.0.1"
    & $pgCtl -D $dataDir -l $logFile -o $serverOptions start
    if ($LASTEXITCODE -ne 0) {
        Show-PostgresLog
        throw "Failed to start PostgreSQL for pgfaceting smoke test."
    }
    $started = $true

    Wait-Postgres

    $sqlBody = @'
CREATE EXTENSION roaringbitmap;
CREATE EXTENSION pgfaceting;

DO $test$
DECLARE
    ext_ver text;
    ext_schema text;
    ext_reloc boolean;
BEGIN
    SELECT e.extversion, n.nspname, e.extrelocatable
      INTO ext_ver, ext_schema, ext_reloc
      FROM pg_extension e
      JOIN pg_namespace n ON n.oid = e.extnamespace
     WHERE e.extname = 'pgfaceting';

    IF ext_ver IS DISTINCT FROM '@@EXPECTED_SQL_VERSION@@' THEN
        RAISE EXCEPTION 'Expected pgfaceting version @@EXPECTED_SQL_VERSION@@, got %', ext_ver;
    END IF;
    IF ext_schema IS DISTINCT FROM 'faceting' THEN
        RAISE EXCEPTION 'Expected pgfaceting schema faceting, got %', ext_schema;
    END IF;
    IF ext_reloc IS DISTINCT FROM false THEN
        RAISE EXCEPTION 'Expected pgfaceting relocatable=false, got %', ext_reloc;
    END IF;
END $test$;

CREATE SCHEMA faceting_smoke;

CREATE TABLE faceting_smoke.documents (
    id int8 PRIMARY KEY,
    created timestamptz NOT NULL,
    category_id int8,
    tags text[],
    type text,
    size int8
);

CREATE TABLE faceting_smoke.authors (
    document_id int8 REFERENCES faceting_smoke.documents (id) ON DELETE CASCADE,
    author_id int8,
    PRIMARY KEY (document_id, author_id)
);

INSERT INTO faceting_smoke.documents (id, created, category_id, tags, type, size) VALUES
    (1, '2026-01-10 00:00:00+00', 24, ARRAY['blue', 'green'],  'pdf',  5000),
    (2, '2026-01-15 00:00:00+00', 24, ARRAY['blue', 'orange'], 'html', 25000),
    (3, '2026-02-01 00:00:00+00',  9, ARRAY['blue', 'red'],    'pdf',  150000),
    (4, '2026-02-10 00:00:00+00',  8, ARRAY['orange'],         'png',  500);

INSERT INTO faceting_smoke.authors (document_id, author_id) VALUES
    (1, 101),
    (2, 101),
    (3, 102),
    (4, 101);

SELECT faceting.add_faceting_to_table(
    'faceting_smoke.documents',
    key => 'id',
    facets => ARRAY[
        faceting.plain_facet('category_id'),
        faceting.datetrunc_facet('created', 'month'),
        faceting.array_facet('tags'),
        faceting.bucket_facet('size', buckets => ARRAY[0, 1000, 10000, 100000]),
        faceting.joined_plain_facet(
            'author_id',
            from_clause => 'faceting_smoke.authors a',
            correlation => 'a.document_id = {TABLE}.id',
            p_facet_name => 'author'
        )
    ],
    populate => false
);

SELECT faceting.populate_facets('faceting_smoke.documents'::regclass);

DO $test$
DECLARE
    cat24_cnt int8;
    blue_cnt int8;
    author101_cnt int8;
BEGIN
    SELECT cardinality INTO cat24_cnt
      FROM faceting.top_values('faceting_smoke.documents'::regclass)
     WHERE facet_name = 'category_id' AND facet_value = '24';
    IF cat24_cnt IS DISTINCT FROM 2 THEN
        RAISE EXCEPTION 'Expected category_id=24 cardinality 2, got %', cat24_cnt;
    END IF;

    SELECT cardinality INTO blue_cnt
      FROM faceting.top_values('faceting_smoke.documents'::regclass)
     WHERE facet_name = 'tags' AND facet_value = 'blue';
    IF blue_cnt IS DISTINCT FROM 3 THEN
        RAISE EXCEPTION 'Expected tags=blue cardinality 3, got %', blue_cnt;
    END IF;

    SELECT cardinality INTO author101_cnt
      FROM faceting.top_values('faceting_smoke.documents'::regclass)
     WHERE facet_name = 'author' AND facet_value = '101';
    IF author101_cnt IS DISTINCT FROM 3 THEN
        RAISE EXCEPTION 'Expected author=101 cardinality 3, got %', author101_cnt;
    END IF;
END $test$;

SELECT faceting.add_facets(
    'faceting_smoke.documents',
    facets => ARRAY[faceting.plain_facet('type')]
);

DO $test$
DECLARE
    filtered_blue int8;
    filtered_pdf int8;
    filtered_html int8;
BEGIN
    SELECT cardinality INTO filtered_blue
      FROM faceting.count_results(
          'faceting_smoke.documents'::regclass,
          filters => ARRAY[ROW('category_id', '24')]::faceting.facet_filter[]
      )
     WHERE facet_name = 'tags' AND facet_value = 'blue';
    IF filtered_blue IS DISTINCT FROM 2 THEN
        RAISE EXCEPTION 'Expected filtered tags=blue cardinality 2, got %', filtered_blue;
    END IF;

    SELECT cardinality INTO filtered_pdf
      FROM faceting.count_results(
          'faceting_smoke.documents'::regclass,
          filters => ARRAY[ROW('category_id', '24')]::faceting.facet_filter[]
      )
     WHERE facet_name = 'type' AND facet_value = 'pdf';
    IF filtered_pdf IS DISTINCT FROM 1 THEN
        RAISE EXCEPTION 'Expected filtered type=pdf cardinality 1, got %', filtered_pdf;
    END IF;

    SELECT cardinality INTO filtered_html
      FROM faceting.count_results(
          'faceting_smoke.documents'::regclass,
          filters => ARRAY[ROW('category_id', '24')]::faceting.facet_filter[]
      )
     WHERE facet_name = 'type' AND facet_value = 'html';
    IF filtered_html IS DISTINCT FROM 1 THEN
        RAISE EXCEPTION 'Expected filtered type=html cardinality 1, got %', filtered_html;
    END IF;
END $test$;

INSERT INTO faceting_smoke.documents (id, created, category_id, tags, type, size) VALUES
    (5, '2026-01-20 00:00:00+00', 24, ARRAY['blue', 'red'], 'pdf', 50000);
DELETE FROM faceting_smoke.documents WHERE id = 3;

SELECT faceting.merge_deltas('faceting_smoke.documents'::regclass);

DO $test$
DECLARE
    cat24_cnt int8;
    blue_cnt int8;
    pdf_cnt int8;
BEGIN
    SELECT cardinality INTO cat24_cnt
      FROM faceting.top_values('faceting_smoke.documents'::regclass)
     WHERE facet_name = 'category_id' AND facet_value = '24';
    IF cat24_cnt IS DISTINCT FROM 3 THEN
        RAISE EXCEPTION 'Expected post-merge category_id=24 cardinality 3, got %', cat24_cnt;
    END IF;

    SELECT cardinality INTO blue_cnt
      FROM faceting.top_values('faceting_smoke.documents'::regclass)
     WHERE facet_name = 'tags' AND facet_value = 'blue';
    IF blue_cnt IS DISTINCT FROM 3 THEN
        RAISE EXCEPTION 'Expected post-merge tags=blue cardinality 3, got %', blue_cnt;
    END IF;

    SELECT cardinality INTO pdf_cnt
      FROM faceting.top_values('faceting_smoke.documents'::regclass)
     WHERE facet_name = 'type' AND facet_value = 'pdf';
    IF pdf_cnt IS DISTINCT FROM 2 THEN
        RAISE EXCEPTION 'Expected post-merge type=pdf cardinality 2, got %', pdf_cnt;
    END IF;
END $test$;

SELECT faceting.drop_facets('faceting_smoke.documents', ARRAY['type']);

DO $test$
DECLARE
    type_rows integer;
BEGIN
    SELECT count(*) INTO type_rows
      FROM faceting.top_values('faceting_smoke.documents'::regclass)
     WHERE facet_name = 'type';
    IF type_rows <> 0 THEN
        RAISE EXCEPTION 'Expected 0 rows for dropped facet type, got %', type_rows;
    END IF;
END $test$;

SELECT faceting.drop_faceting('faceting_smoke.documents');

DROP SCHEMA faceting_smoke CASCADE;
DROP EXTENSION pgfaceting;
DROP EXTENSION roaringbitmap;
'@
    $sqlBody.Replace("@@EXPECTED_SQL_VERSION@@", $expectedSqlVersion) |
        Set-Content -LiteralPath $verifySql -Encoding utf8NoBOM

    & $psql -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -f $verifySql
    if ($LASTEXITCODE -ne 0) {
        Show-PostgresLog
        throw "pgfaceting functional smoke test failed on PG$PostgreSqlMajor."
    }

    Write-Host "PASS: pgfaceting PG$PostgreSqlMajor functional smoke test"
}
catch {
    Show-PostgresLog
    throw
}
finally {
    if ($started -or (Test-Path -LiteralPath (Join-Path $dataDir "postmaster.pid"))) {
        & $pgCtl -D $dataDir -m fast stop
    }
    foreach ($file in $installedRoaringFiles) {
        if (Test-Path -LiteralPath $file) {
            Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
        }
    }
    if (Test-Path -LiteralPath $workRoot) {
        Remove-Item -LiteralPath $workRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
