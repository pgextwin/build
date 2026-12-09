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
    throw "Unsupported PostgreSQL major for index_advisor: $PostgreSqlMajor"
}

$hypopgVersion = "1.4.6"
$hypopgReleaseTag = "hypopg/v1.4.6-windows.1"
$hypopgChecksums = @{
    15 = "595c770f1890f692e8a29e4d411a82e8a5c51e1bdb865f451abd1d2aba32806b"
    16 = "7b406facbb16d4f75197c6c74bd1d84e9cdb57e19359a30ef577b1f8f3b20a62"
    17 = "a81787e55a62a91a118c987d338819b2738a45064dac43926d78c721f102dd9d"
    18 = "cfb66736520f6f8df2446d3e6bc4eda92e52771a03c460f07df08b1026ee447d"
    19 = "16ab5a1e12ed6255d524c1358f3fa1ff80525353d881102fbeba6a7a68ecf8a3"
}

$initdb = Join-Path $PgRoot "bin\initdb.exe"
$pgCtl = Join-Path $PgRoot "bin\pg_ctl.exe"
$pgIsReady = Join-Path $PgRoot "bin\pg_isready.exe"
$psql = Join-Path $PgRoot "bin\psql.exe"

$tempRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$runId = [Guid]::NewGuid().ToString("N")
$workRoot = Join-Path $tempRoot "index_advisor-pg$PostgreSqlMajor-$runId"
$dataDir = Join-Path $workRoot "data"
$logFile = Join-Path $workRoot "postgres.log"
$hypopgZip = Join-Path $workRoot "hypopg-$hypopgVersion-pg$PostgreSqlMajor-windows-x64.zip"
$hypopgExtractDir = Join-Path $workRoot "hypopg-extract"
$regressionSql = Join-Path $workRoot "regression.sql"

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

$installedHypopgFiles = [Collections.Generic.List[string]]::new()
$started = $false

try {
    # Stage the required hypopg runtime dependency from the central pgextwin release
    # with strict SHA-256 verification before starting the temporary PostgreSQL cluster.
    $expectedSha256 = $hypopgChecksums[$PostgreSqlMajor]
    $hypopgUrl = "https://github.com/pgextwin/build/releases/download/$hypopgReleaseTag/hypopg-$hypopgVersion-pg$PostgreSqlMajor-windows-x64.zip"
    $downloaded = $false
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        try {
            Invoke-WebRequest -Uri $hypopgUrl -OutFile $hypopgZip -MaximumRedirection 5 -ErrorAction Stop
            $downloaded = $true
            break
        }
        catch {
            if ($attempt -eq 3) {
                throw "Failed to download required hypopg package from $hypopgUrl after 3 attempts: $_"
            }
            Start-Sleep -Seconds (2 * $attempt)
        }
    }
    if (-not $downloaded -or -not (Test-Path -LiteralPath $hypopgZip)) {
        throw "Required hypopg archive was not downloaded: $hypopgZip"
    }

    $actualSha256 = (Get-FileHash -LiteralPath $hypopgZip -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualSha256 -cne $expectedSha256) {
        throw "SHA-256 mismatch for hypopg PG$PostgreSqlMajor archive: expected $expectedSha256, got $actualSha256"
    }

    Expand-Archive -LiteralPath $hypopgZip -DestinationPath $hypopgExtractDir -Force

    $hypopgDll = Get-ChildItem -Path $hypopgExtractDir -Filter "hypopg.dll" -Recurse -File | Select-Object -First 1
    if ($null -eq $hypopgDll) {
        throw "Extracted hypopg archive did not contain hypopg.dll."
    }
    $targetDll = Join-Path $PgRoot "lib\hypopg.dll"
    if (-not (Test-Path -LiteralPath $targetDll)) {
        Copy-Item -LiteralPath $hypopgDll.FullName -Destination $targetDll -Force
        $installedHypopgFiles.Add($targetDll)
    }

    $hypopgShareFiles = @(Get-ChildItem -Path $hypopgExtractDir -Recurse -File | Where-Object {
        $_.Name -eq "hypopg.control" -or $_.Name -like "hypopg--*.sql"
    })
    if ($hypopgShareFiles.Count -lt 2) {
        throw "Extracted hypopg archive did not contain hypopg.control and SQL scripts."
    }
    $shareExtDir = Join-Path $PgRoot "share\extension"
    foreach ($file in $hypopgShareFiles) {
        $dest = Join-Path $shareExtDir $file.Name
        if (-not (Test-Path -LiteralPath $dest)) {
            Copy-Item -LiteralPath $file.FullName -Destination $dest -Force
            $installedHypopgFiles.Add($dest)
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
        throw "Failed to start PostgreSQL for index_advisor smoke test."
    }
    $started = $true

    Wait-Postgres

    @'
-- 1. Unversioned CREATE EXTENSION must resolve the full 0.1.0 -> 0.2.1 upgrade chain.
BEGIN;
    CREATE EXTENSION index_advisor CASCADE;
    DO $test$
    DECLARE
        v text;
    BEGIN
        SELECT extversion INTO v FROM pg_extension WHERE extname = 'index_advisor';
        IF v IS DISTINCT FROM '0.2.1' THEN
            RAISE EXCEPTION 'Expected default index_advisor version 0.2.1, got %', v;
        END IF;
    END $test$;
ROLLBACK;

-- 2. Upgrade from oldest version (0.1.0 -> 0.1.1 -> 0.1.2 -> 0.2.0 -> 0.2.1) and verify recommendation.
BEGIN;
    CREATE EXTENSION index_advisor VERSION '0.1.0' CASCADE;
    ALTER EXTENSION index_advisor UPDATE;
    CREATE TABLE public.book(id int);
    DO $test$
    DECLARE
        v text;
        rec record;
    BEGIN
        SELECT extversion INTO v FROM pg_extension WHERE extname = 'index_advisor';
        IF v IS DISTINCT FROM '0.2.1' THEN
            RAISE EXCEPTION 'Expected upgraded index_advisor version 0.2.1, got %', v;
        END IF;
        SELECT * INTO rec FROM index_advisor($$ select * from book where id = $1 $$);
        IF rec.errors <> '{}'::text[] THEN
            RAISE EXCEPTION 'Unexpected errors after upgrade: %', rec.errors;
        END IF;
        IF NOT ('CREATE INDEX ON public.book USING btree (id)' = ANY(rec.index_statements)) THEN
            RAISE EXCEPTION 'Expected btree(id) recommendation after upgrade, got %', rec.index_statements;
        END IF;
        IF (rec.total_cost_after::text)::numeric >= (rec.total_cost_before::text)::numeric THEN
            RAISE EXCEPTION 'Expected total_cost_after (%) < total_cost_before (%)', rec.total_cost_after, rec.total_cost_before;
        END IF;
    END $test$;
ROLLBACK;

-- 3. hypopg installed outside caller search_path (schema-qualified hypopg_reset() fix in 0.2.1).
BEGIN;
    CREATE SCHEMA ext;
    CREATE EXTENSION hypopg WITH SCHEMA ext;
    CREATE EXTENSION index_advisor VERSION '0.2.1';
    SET LOCAL search_path = public;
    CREATE TABLE public.book(id int);
    DO $test$
    DECLARE
        rec record;
    BEGIN
        SELECT * INTO rec FROM index_advisor($$ select * from book where id = $1 $$);
        IF rec.errors <> '{}'::text[] THEN
            RAISE EXCEPTION 'Qualified hypopg_reset() failed with errors: %', rec.errors;
        END IF;
        IF NOT ('CREATE INDEX ON public.book USING btree (id)' = ANY(rec.index_statements)) THEN
            RAISE EXCEPTION 'Expected btree(id) with ext.hypopg, got %', rec.index_statements;
        END IF;
    END $test$;
ROLLBACK;

-- 4. Core regression behaviors on 0.2.1: non-btree json column (issue_1), multi-index join,
--    multiple block comments, semicolon in line comment, trailing vs embedded semicolon,
--    unknown parameter type, PostgREST CTE, and unrelated prepared statement preservation.
BEGIN;
    CREATE EXTENSION index_advisor CASCADE;

    -- 4a. Non-btree json column must not break btree index recommendation (issue_1).
    CREATE TABLE public.book_json(id int, meta json);
    DO $test$
    DECLARE
        rec record;
    BEGIN
        SELECT * INTO rec FROM index_advisor($$ select * from book_json where id = $1 $$);
        IF rec.errors <> '{}'::text[] THEN
            RAISE EXCEPTION 'issue_1 json column test returned errors: %', rec.errors;
        END IF;
        IF NOT ('CREATE INDEX ON public.book_json USING btree (id)' = ANY(rec.index_statements)) THEN
            RAISE EXCEPTION 'issue_1 json column test missed index: %', rec.index_statements;
        END IF;
    END $test$;

    -- 4b. Multiple block comments and semicolon in line comment.
    DO $test$
    DECLARE
        rec record;
    BEGIN
        SELECT * INTO rec FROM index_advisor($$
            select /* first comment */ id /* second comment */ from book_json where id = $1
        $$);
        IF rec.errors <> '{}'::text[] OR NOT ('CREATE INDEX ON public.book_json USING btree (id)' = ANY(rec.index_statements)) THEN
            RAISE EXCEPTION 'multiple_block_comments failed: stmts=%, errors=%', rec.index_statements, rec.errors;
        END IF;

        SELECT * INTO rec FROM index_advisor($$
            -- some comment with a semicolon;
            select * from book_json where id = $1
        $$);
        IF rec.errors <> '{}'::text[] OR NOT ('CREATE INDEX ON public.book_json USING btree (id)' = ANY(rec.index_statements)) THEN
            RAISE EXCEPTION 'semicolon_in_comment_query failed: stmts=%, errors=%', rec.index_statements, rec.errors;
        END IF;
    END $test$;

    -- 4c. Trailing semicolon allowed; multiple statements rejected.
    DO $test$
    DECLARE
        rec record;
    BEGIN
        SELECT * INTO rec FROM index_advisor($$ select 1; $$);
        IF rec.errors <> '{}'::text[] THEN
            RAISE EXCEPTION 'Trailing semicolon unexpectedly rejected: %', rec.errors;
        END IF;

        SELECT * INTO rec FROM index_advisor($$ select 1; select 1 $$);
        IF rec.errors <> ARRAY['Query must not contain a semicolon'] THEN
            RAISE EXCEPTION 'Expected semicolon rejection error, got %', rec.errors;
        END IF;
    END $test$;

    -- 4d. Unknown parameter type error reporting.
    DO $test$
    DECLARE
        rec record;
    BEGIN
        SELECT * INTO rec FROM index_advisor(
            'SELECT concat(schemaname, $1, tablename, $2, policyname) as policy FROM pg_policies ORDER BY 1 desc'
        );
        IF array_length(rec.errors, 1) IS DISTINCT FROM 1 OR rec.errors[1] NOT LIKE '%could not determine data type of parameter $1%' THEN
            RAISE EXCEPTION 'Expected unknown parameter type error, got %', rec.errors;
        END IF;
    END $test$;

    -- 4e. PostgREST CTE query.
    CREATE FUNCTION public.get_info(x int) RETURNS text LANGUAGE sql AS $$ SELECT 'foo' $$;
    DO $test$
    DECLARE
        rec record;
    BEGIN
        SELECT * INTO rec FROM index_advisor($$
            WITH pgrst_source AS (WITH pgrst_payload AS (SELECT $1 AS json_data), pgrst_body AS ( SELECT CASE WHEN json_typeof(json_data) = $4 THEN json_data ELSE json_build_array(json_data) END AS val FROM pgrst_payload), pgrst_args AS ( SELECT * FROM json_to_recordset((SELECT val FROM pgrst_body)) AS _("x" integer) )SELECT "public"."get_info"("x" := (SELECT "x" FROM pgrst_args LIMIT $5)) AS pgrst_scalar) SELECT $6::bigint AS total_result_set, pg_catalog.count(_postgrest_t) AS page_total, coalesce((json_agg(_postgrest_t.pgrst_scalar)->$7)::text, $8) AS body, nullif(current_setting($9, $10), $11) AS response_headers, nullif(current_setting($12, $13), $14) AS response_status FROM (SELECT "get_info".* FROM "pgrst_source" AS "get_info" LIMIT $2 OFFSET $3) _postgrest_t
        $$);
        IF rec.errors <> '{}'::text[] THEN
            RAISE EXCEPTION 'postgrest_query failed with errors: %', rec.errors;
        END IF;
    END $test$;

    -- 4f. Multi-index join recommendation.
    CREATE TABLE public.author(id serial primary key, name text not null);
    CREATE TABLE public.press(id serial primary key, name text not null, corporate_address text);
    CREATE TABLE public.book(id serial primary key, author_id int not null references public.author(id), press_id int not null references public.press(id), title text);
    CREATE TABLE public.review(id serial primary key, book_id int references public.book(id), body text not null);
    DO $test$
    DECLARE
        rec record;
    BEGIN
        SELECT * INTO rec FROM index_advisor('
            select
                book.id,
                book.title,
                press.name as press_name,
                author.name as author_name,
                review.body review_body
            from
                book
                join press on book.press_id = press.id
                join author on book.author_id = author.id
                join review on book.id = review.book_id
            where
                author.id = $1
                and press.id = $2
        ');
        IF rec.errors <> '{}'::text[] THEN
            RAISE EXCEPTION 'multi_index failed with errors: %', rec.errors;
        END IF;
        IF NOT (
            'CREATE INDEX ON public.book USING btree (author_id)' = ANY(rec.index_statements)
            AND 'CREATE INDEX ON public.book USING btree (press_id)' = ANY(rec.index_statements)
            AND 'CREATE INDEX ON public.review USING btree (book_id)' = ANY(rec.index_statements)
        ) THEN
            RAISE EXCEPTION 'multi_index missed expected indexes: %', rec.index_statements;
        END IF;
        IF (rec.total_cost_after::text)::numeric >= (rec.total_cost_before::text)::numeric THEN
            RAISE EXCEPTION 'multi_index expected total_cost_after (%) < total_cost_before (%)', rec.total_cost_after, rec.total_cost_before;
        END IF;
    END $test$;

    -- 4g. Unrelated prepared statements are preserved across index_advisor() calls.
    PREPARE unrelated_statement AS SELECT 1;
    SELECT index_advisor($$ select * from book_json where id = $1 $$);
    DO $test$
    BEGIN
        IF NOT EXISTS (SELECT 1 FROM pg_prepared_statements WHERE name = 'unrelated_statement') THEN
            RAISE EXCEPTION 'unrelated_statement was unexpectedly deallocated by index_advisor()';
        END IF;
        IF EXISTS (SELECT 1 FROM pg_prepared_statements WHERE name = 'index_advisor_working_statement') THEN
            RAISE EXCEPTION 'index_advisor_working_statement leaked after index_advisor()';
        END IF;
    END $test$;
ROLLBACK;

-- 5. Clean install/drop cycle outside a rolled-back transaction.
CREATE EXTENSION index_advisor CASCADE;
DROP EXTENSION index_advisor;
DROP EXTENSION hypopg;
'@ | Set-Content -LiteralPath $regressionSql -Encoding utf8NoBOM

    & $psql -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -f $regressionSql
    if ($LASTEXITCODE -ne 0) {
        Show-PostgresLog
        throw "index_advisor functional and regression smoke test failed on PG$PostgreSqlMajor."
    }

    Write-Host "PASS: index_advisor PG$PostgreSqlMajor functional and upstream regression smoke test"
}
catch {
    Show-PostgresLog
    throw
}
finally {
    if ($started -or (Test-Path -LiteralPath (Join-Path $dataDir "postmaster.pid"))) {
        & $pgCtl -D $dataDir -m fast stop
    }
    foreach ($installedFile in $installedHypopgFiles) {
        if (Test-Path -LiteralPath $installedFile) {
            Remove-Item -LiteralPath $installedFile -Force -ErrorAction SilentlyContinue
        }
    }
    if (Test-Path -LiteralPath $workRoot) {
        Remove-Item -LiteralPath $workRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
