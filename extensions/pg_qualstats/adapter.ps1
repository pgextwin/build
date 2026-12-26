[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$PgRoot,

    [Parameter(Mandatory = $true)]
    [string]$UpstreamDir,

    [Parameter(Mandatory = $true)]
    [string]$BuildOutputDir,

    [Parameter(Mandatory = $true)]
    [int]$PostgreSqlMajor
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

. (Join-Path $PSScriptRoot '..\..\scripts\msvc-direct-build.ps1')

$config = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'extension.json') -Raw | ConvertFrom-Json
$expectedCommit = [string]$config.upstream.commit
if ($expectedCommit -cnotmatch '^[a-f0-9]{40}$' -or $config.upstream.repository -cne 'powa-team/pg_qualstats') {
    throw 'Invalid upstream identity'
}
$actualCommit = (& git -C $UpstreamDir rev-parse HEAD).Trim().ToLowerInvariant()
if ($LASTEXITCODE -ne 0 -or $actualCommit -cne $expectedCommit) {
    throw "Upstream commit mismatch: $actualCommit"
}

if ($PostgreSqlMajor -notin @(15, 16, 17, 18, 19)) {
    throw "Unsupported PostgreSQL major: $PostgreSqlMajor"
}
$pgVersion = (& (Join-Path $PgRoot 'bin\pg_config.exe') --version).Trim()
if ($LASTEXITCODE -ne 0 -or $pgVersion -notmatch '^PostgreSQL\s+(15|16|17|18|19)(?:\.|\s)') {
    throw "Unsupported PostgreSQL version: $pgVersion"
}
$pgMajor = [int]$Matches[1]
if ($pgMajor -ne $PostgreSqlMajor) {
    throw "PostgreSQL major mismatch: pg_config reports $pgMajor, expected $PostgreSqlMajor"
}

$expectedVersion = [string]$config.upstream.version
if ($expectedVersion -cnotmatch '^[0-9]+\.[0-9]+\.[0-9]+$' -or
    [string]$config.upstream.ref -cne $expectedVersion) {
    throw 'Invalid or mismatched pinned pg_qualstats version'
}

$controlPath = Join-Path $UpstreamDir "pg_qualstats.control"
$sourcePath = Join-Path $UpstreamDir "pg_qualstats.c"
if (-not (Test-Path -LiteralPath $controlPath -PathType Leaf)) {
    throw "Control file missing: $controlPath"
}
if (-not (Test-Path -LiteralPath $sourcePath -PathType Leaf)) {
    throw "Source file missing: $sourcePath"
}

$control = Get-Content -LiteralPath $controlPath -Raw
$controlVersion = [regex]::Escape($expectedVersion)
if ($control -cnotmatch "(?m)^default_version\s*=\s*'$controlVersion'\s*$") {
    throw "Upstream control version disagrees with immutable manifest (expected $expectedVersion)."
}

$source = Get-Content -LiteralPath $sourcePath -Raw

# pg_qualstats 2.1.4 added a compatibility macro for PostgreSQL < 19:
#   #define ShmemInitHash(n, nelem, i, f) ...
# Later in pgqs_shmem_startup(), a preprocessor #if/#else appears inside a
# ShmemInitHash() argument list. GCC accepts that layout, but MSVC treats '#'
# as an invalid token while collecting macro arguments. Preserve the exact
# flags while moving the conditional outside the macro invocation in the
# disposable CI checkout.
$hashCallOld = @'
	pgqs_query_examples_hash = ShmemInitHash("pg_qualqueryexamples_hash",
											 pgqs_max,
											 &queryinfo,

/* On PG > 9.5, use the HASH_BLOBS optimization for uint32 keys. */
#if PG_VERSION_NUM >= 90500
											 HASH_ELEM | HASH_BLOBS | HASH_FIXED_SIZE);
#else
											 HASH_ELEM | HASH_FUNCTION | HASH_FIXED_SIZE);
#endif
'@

$hashCallNew = @'
/* On PG > 9.5, use the HASH_BLOBS optimization for uint32 keys. */
#if PG_VERSION_NUM >= 90500
	{
		int query_hash_flags = HASH_ELEM | HASH_BLOBS | HASH_FIXED_SIZE;
#else
	{
		int query_hash_flags = HASH_ELEM | HASH_FUNCTION | HASH_FIXED_SIZE;
#endif

		pgqs_query_examples_hash = ShmemInitHash("pg_qualqueryexamples_hash",
											 pgqs_max,
											 &queryinfo,
											 query_hash_flags);
	}
'@

if (-not $source.Contains($hashCallOld)) {
    throw "Expected pg_qualstats $expectedVersion ShmemInitHash block was not found; review upstream before continuing."
}
$source = $source.Replace($hashCallOld, $hashCallNew)
[IO.File]::WriteAllText($sourcePath, $source, [Text.UTF8Encoding]::new($false))

if ($source -notmatch '\bPG_MODULE_MAGIC\b' -or $source -notmatch '\b_PG_init\s*\(') {
    throw 'Missing PG_MODULE_MAGIC or _PG_init in pg_qualstats.c'
}

$exports = @("Pg_magic_func", "_PG_init")
$functions = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($match in [regex]::Matches($source, 'PG_FUNCTION_INFO_V1\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)')) {
    $functionName = $match.Groups[1].Value
    [void]$functions.Add($functionName)
    $exports += $functionName
    $exports += "pg_finfo_$functionName"
}
$exports = @($exports | Sort-Object -Unique)
if ($functions.Count -lt 1 -or -not $functions.Contains('pg_qualstats_reset') -or -not $functions.Contains('pg_qualstats')) {
    throw 'Unexpected pg_qualstats export inventory'
}

[void][IO.Directory]::CreateDirectory($BuildOutputDir)
$defPath = Join-Path $BuildOutputDir "pg_qualstats.pgextwin.def"
[IO.File]::WriteAllLines($defPath, [string[]](@("LIBRARY pg_qualstats", "EXPORTS") + @($exports | ForEach-Object { "    $_" })), [Text.Encoding]::ASCII)

[void](Initialize-MsvcEnvironment -RequiredTools @("cl.exe", "link.exe", "dumpbin.exe"))

$objPath = Join-Path $BuildOutputDir "pg_qualstats.obj"
$dllPath = Join-Path $BuildOutputDir "pg_qualstats.dll"

$commands = [System.Collections.Generic.List[string]]::new()
$commands.Add('@echo off')
if ($pgMajor -ge 19) {
    $commands.Add('set "CL=/std:c11"')
}
$commands.Add('cd /d "' + $UpstreamDir + '"')
$commands.Add(('cl /nologo /O2 /MD /DWIN32 /DWIN32_NO_STATUS /D_CRT_SECURE_NO_WARNINGS /I"{0}" /I"{1}" /I"{2}" /I"{3}" /c "{4}" /Fo"{5}"' -f
    (Join-Path $PgRoot 'include\server\port\win32_msvc'),
    (Join-Path $PgRoot 'include\server\port\win32'),
    (Join-Path $PgRoot 'include\server'),
    (Join-Path $PgRoot 'include'),
    $sourcePath,
    $objPath))
$commands.Add('if errorlevel 1 exit /b %errorlevel%')
$commands.Add(('link /nologo /DLL /OUT:"{0}" /DEF:"{1}" "{2}" "{3}" "{4}"' -f
    $dllPath,
    $defPath,
    $objPath,
    (Join-Path $PgRoot 'lib\postgres.lib'),
    (Join-Path $PgRoot 'lib\libintl.lib')))
$commands.Add('if errorlevel 1 exit /b %errorlevel%')
$commands.Add('dumpbin /nologo /exports "' + $dllPath + '"')
$commands.Add('if errorlevel 1 exit /b %errorlevel%')

$tempRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$cmdFile = Join-Path $tempRoot "pg_qualstats-pg$PostgreSqlMajor-msvc-build.cmd"
[IO.File]::WriteAllLines($cmdFile, [string[]]$commands.ToArray(), [Text.Encoding]::ASCII)

$output = @(& cmd.exe /d /c $cmdFile)
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $dllPath)) {
    $output | ForEach-Object { Write-Host $_ }
    throw "pg_qualstats MSVC compile/link/dumpbin failed for PostgreSQL $PostgreSqlMajor with exit code $LASTEXITCODE."
}

$exportText = $output -join [Environment]::NewLine
foreach ($requiredExport in $exports) {
    if ($exportText -notmatch ('(?m)\b' + [regex]::Escape($requiredExport) + '\b')) {
        throw "Required DLL export was not found: $requiredExport"
    }
}

Write-Host "Built pinned pg_qualstats $expectedVersion for PostgreSQL $PostgreSqlMajor; verified $($exports.Count) DLL exports: $($exports -join ', ')"
