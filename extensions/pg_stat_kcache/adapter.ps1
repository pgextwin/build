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
if ($expectedCommit -cnotmatch '^[a-f0-9]{40}$' -or $config.upstream.repository -cne 'powa-team/pg_stat_kcache') {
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
    [string]$config.upstream.ref -cne ('REL' + $expectedVersion.Replace('.', '_'))) {
    throw 'Invalid or mismatched pinned pg_stat_kcache version'
}

$controlPath = Join-Path $UpstreamDir "pg_stat_kcache.control"
$sourcePath = Join-Path $UpstreamDir "pg_stat_kcache.c"
foreach ($required in @($controlPath, $sourcePath, (Join-Path $UpstreamDir 'pg_stat_kcache.h'),
                        (Join-Path $UpstreamDir "pg_stat_kcache--$expectedVersion.sql"))) {
    if (-not (Test-Path -LiteralPath $required -PathType Leaf)) {
        throw "Required upstream file missing: $required"
    }
}
$control = Get-Content -LiteralPath $controlPath -Raw
$controlVersion = [regex]::Escape($expectedVersion)
if ($control -cnotmatch "(?m)^default_version\s*=\s*'$controlVersion'\s*$") {
    throw "Upstream control version disagrees with immutable manifest (expected $expectedVersion)."
}
if ($control -cnotmatch "(?m)^requires\s*=\s*'pg_stat_statements'\s*$") {
    throw 'Upstream control no longer requires pg_stat_statements; review before continuing.'
}

# pgextwin Windows patch: GetProcessIoCounters reads/writes (process I/O
# transfer bytes incl. OS-cache reads, not Linux physical block I/O;
# getrusage-only counters stay NULL) plus the C4273 dll-linkage fix for
# pgsk_counters_hook. See NOTICE / README.md for the user-facing limitation.
$patchPath = Join-Path $PSScriptRoot 'patches\pg_stat_kcache-win32-io.patch'
if (-not (Test-Path -LiteralPath $patchPath -PathType Leaf)) {
    throw "Patch missing: $patchPath"
}
& git -C $UpstreamDir apply --check $patchPath
if ($LASTEXITCODE -ne 0) { throw 'Windows I/O patch does not apply cleanly to the pinned upstream.' }
& git -C $UpstreamDir apply $patchPath
if ($LASTEXITCODE -ne 0) { throw 'Windows I/O patch apply failed.' }

$source = Get-Content -LiteralPath $sourcePath -Raw
if ($source -notmatch '\bPG_MODULE_MAGIC\b' -or $source -notmatch '\b_PG_init\s*\(') {
    throw 'Missing PG_MODULE_MAGIC or _PG_init in pg_stat_kcache.c'
}
if ($source -notmatch 'GetProcessIoCounters') {
    throw 'Patched source does not reference GetProcessIoCounters.'
}

$exports = @("Pg_magic_func", "_PG_init", "pgsk_counters_hook")
$functions = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($match in [regex]::Matches($source, 'PG_FUNCTION_INFO_V1\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)')) {
    $functionName = $match.Groups[1].Value
    [void]$functions.Add($functionName)
    $exports += $functionName
    $exports += "pg_finfo_$functionName"
}
$exports = @($exports | Sort-Object -Unique)
foreach ($requiredFn in @('pg_stat_kcache', 'pg_stat_kcache_reset', 'pg_stat_kcache_2_3')) {
    if (-not $functions.Contains($requiredFn)) {
        throw "Unexpected pg_stat_kcache export inventory: missing $requiredFn"
    }
}

[void][IO.Directory]::CreateDirectory($BuildOutputDir)
$defPath = Join-Path $BuildOutputDir "pg_stat_kcache.pgextwin.def"
[IO.File]::WriteAllLines($defPath, [string[]](@("LIBRARY pg_stat_kcache", "EXPORTS") + @($exports | ForEach-Object { "    $_" })), [Text.Encoding]::ASCII)

[void](Initialize-MsvcEnvironment -RequiredTools @("cl.exe", "link.exe", "dumpbin.exe"))

$objPath = Join-Path $BuildOutputDir "pg_stat_kcache.obj"
$dllPath = Join-Path $BuildOutputDir "pg_stat_kcache.dll"

$commands = [System.Collections.Generic.List[string]]::new()
$commands.Add('@echo off')
if ($pgMajor -ge 19) {
    $commands.Add('set "CL=/std:c17"')
}
$commands.Add('cd /d "' + $UpstreamDir + '"')
$commands.Add(('cl /nologo /O2 /MD /TC /std:c17 /W3 /DWIN32 /DWIN32_NO_STATUS /D__WINDOWS__ /D_CRT_SECURE_NO_WARNINGS /I"{0}" /I"{1}" /I"{2}" /I"{3}" /c "{4}" /Fo"{5}"' -f
    (Join-Path $PgRoot 'include\server\port\win32_msvc'),
    (Join-Path $PgRoot 'include\server\port\win32'),
    (Join-Path $PgRoot 'include\server'),
    (Join-Path $PgRoot 'include'),
    $sourcePath,
    $objPath))
$commands.Add('if errorlevel 1 exit /b %errorlevel%')
$commands.Add(('link /nologo /DLL /MACHINE:X64 /OUT:"{0}" /DEF:"{1}" "{2}" "{3}"' -f
    $dllPath,
    $defPath,
    $objPath,
    (Join-Path $PgRoot 'lib\postgres.lib')))
$commands.Add('if errorlevel 1 exit /b %errorlevel%')
$commands.Add('dumpbin /nologo /exports "' + $dllPath + '"')
$commands.Add('if errorlevel 1 exit /b %errorlevel%')
$commands.Add('dumpbin /nologo /imports "' + $dllPath + '"')
$commands.Add('if errorlevel 1 exit /b %errorlevel%')

$tempRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$cmdFile = Join-Path $tempRoot "pg_stat_kcache-pg$PostgreSqlMajor-msvc-build.cmd"
[IO.File]::WriteAllLines($cmdFile, [string[]]$commands.ToArray(), [Text.Encoding]::ASCII)

$output = @(& cmd.exe /d /c $cmdFile 2>&1)
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $dllPath)) {
    $output | ForEach-Object { Write-Host $_ }
    throw "pg_stat_kcache MSVC compile/link/dumpbin failed for PostgreSQL $PostgreSqlMajor with exit code $LASTEXITCODE."
}
$outputText = $output -join [Environment]::NewLine
Write-Host $outputText
if ($outputText -match 'C4273') {
    throw 'MSVC warning C4273 (inconsistent dll linkage) is present after the patch.'
}
foreach ($requiredExport in $exports) {
    if ($outputText -notmatch ('(?m)\b' + [regex]::Escape($requiredExport) + '\b')) {
        throw "Required DLL export was not found: $requiredExport"
    }
}
if ($outputText -notmatch 'GetProcessIoCounters') {
    throw 'GetProcessIoCounters import was not found in the built DLL.'
}

Write-Host "Built pinned pg_stat_kcache $expectedVersion for PostgreSQL $PostgreSqlMajor; verified $($exports.Count) DLL exports: $($exports -join ', ')"
