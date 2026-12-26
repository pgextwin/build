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
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot '..\..\scripts\msvc-direct-build.ps1')

$config = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'extension.json') -Raw | ConvertFrom-Json
$expectedCommit = [string]$config.upstream.commit
if ($expectedCommit -cnotmatch '^[a-f0-9]{40}$' -or $config.upstream.repository -cne 'pgpartman/pg_partman') {
    throw 'Invalid upstream identity'
}
$actualCommit = (& git -C $UpstreamDir rev-parse HEAD).Trim().ToLowerInvariant()
if ($LASTEXITCODE -ne 0 -or $actualCommit -cne $expectedCommit) {
    throw "Upstream commit mismatch: $actualCommit"
}

if ($PostgreSqlMajor -notin @(15, 16, 17, 18, 19)) {
    throw "Unsupported PostgreSQL major: $PostgreSqlMajor"
}
$pgVersion = (& (Join-Path $PgRoot 'bin/pg_config.exe') --version).Trim()
if ($LASTEXITCODE -ne 0 -or $pgVersion -notmatch '^PostgreSQL\s+(15|16|17|18|19)(?:\.|\s)') {
    throw "Unsupported PostgreSQL version: $pgVersion"
}
$pgMajor = [int]$Matches[1]
if ($pgMajor -ne $PostgreSqlMajor) {
    throw "PostgreSQL major mismatch: pg_config reports $pgMajor, expected $PostgreSqlMajor"
}

$expectedVersion = [string]$config.upstream.version
$expectedRef = 'v' + $expectedVersion
if ($expectedVersion -cnotmatch '^[0-9]+\.[0-9]+\.[0-9]+$' -or
    [string]$config.upstream.ref -cne $expectedRef) {
    throw 'Invalid or mismatched pinned pg_partman version/ref'
}

$controlPath = Join-Path $UpstreamDir 'pg_partman.control'
if (-not (Test-Path -LiteralPath $controlPath -PathType Leaf)) {
    throw 'Missing pg_partman.control in upstream source'
}
$control = Get-Content -LiteralPath $controlPath -Raw
$escapedVersion = [regex]::Escape($expectedVersion)
if ($control -cnotmatch "(?m)^default_version\s*=\s*'$escapedVersion'\s*$") {
    throw "Upstream control version disagrees with pinned version ($expectedVersion)"
}

[void][IO.Directory]::CreateDirectory($BuildOutputDir)

# Concatenate upstream SQL components in canonical group and filename order into BuildOutputDir.
$chunks = [System.Collections.Generic.List[string]]::new()
$sqlFileCount = 0
foreach ($group in @('sql/types', 'sql/tables', 'sql/functions', 'sql/procedures')) {
    $groupDir = Join-Path $UpstreamDir $group
    if (-not (Test-Path -LiteralPath $groupDir -PathType Container)) {
        throw "Missing SQL directory: $group"
    }
    $files = [string[]]@(Get-ChildItem -LiteralPath $groupDir -File -Filter '*.sql' | ForEach-Object Name)
    if ($files.Count -eq 0) {
        throw "Missing SQL components in $group"
    }
    # Filenames here are ASCII; ordinal order matches the upstream Makefile's wildcard expansion.
    [Array]::Sort($files, [StringComparer]::Ordinal)
    foreach ($file in $files) {
        $chunks.Add([IO.File]::ReadAllText((Join-Path $groupDir $file), [Text.Encoding]::UTF8).TrimEnd([char[]]@(13, 10)))
        $sqlFileCount++
    }
}
$sqlOutputPath = Join-Path $BuildOutputDir "pg_partman--$expectedVersion.sql"
[IO.File]::WriteAllText(
    $sqlOutputPath,
    ($chunks -join [Environment]::NewLine) + [Environment]::NewLine,
    [Text.UTF8Encoding]::new($false)
)
if ((Get-Item -LiteralPath $sqlOutputPath).Length -lt 100000) {
    throw "Generated SQL unexpectedly small: $sqlOutputPath"
}

# Build the optional native BGW DLL from pinned upstream src/pg_partman_bgw.c into BuildOutputDir.
$bgwSource = Join-Path $UpstreamDir 'src/pg_partman_bgw.c'
if (-not (Test-Path -LiteralPath $bgwSource -PathType Leaf)) {
    throw 'Missing src/pg_partman_bgw.c in upstream source'
}

$exports = @(
    'Pg_magic_func',
    '_PG_init',
    'pg_partman_bgw_main',
    'pg_partman_bgw_run_maint'
)

$tempRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$workDir = Join-Path $tempRoot ("pg_partman-pg$PostgreSqlMajor-bgw-" + [Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($workDir)

$defPath = Join-Path $workDir 'pg_partman_bgw.def'
[IO.File]::WriteAllLines(
    $defPath,
    [string[]](@('LIBRARY pg_partman_bgw', 'EXPORTS') + @($exports | ForEach-Object { "    $_" })),
    [Text.Encoding]::ASCII
)

[void](Initialize-MsvcEnvironment -RequiredTools @('cl.exe', 'link.exe', 'dumpbin.exe'))

$dllPath = Join-Path $BuildOutputDir 'pg_partman_bgw.dll'
$cmdPath = Join-Path $workDir "pg_partman-pg$PostgreSqlMajor-msvc-build.cmd"

$commands = [System.Collections.Generic.List[string]]::new()
$commands.Add('@echo off')
$commands.Add('cd /d "' + $workDir + '"')
$commands.Add(('cl /nologo /std:c11 /LD /MD /O2 /W2 /DWIN32 /I"{0}" /I"{1}" /I"{2}" /I"{3}" "{4}" /link /DLL /MACHINE:X64 /DEF:"{5}" /LIBPATH:"{6}" postgres.lib /OUT:"{7}"' -f
    (Join-Path $PgRoot 'include\server\port\win32_msvc'),
    (Join-Path $PgRoot 'include\server\port\win32'),
    (Join-Path $PgRoot 'include\server'),
    (Join-Path $PgRoot 'include'),
    $bgwSource,
    $defPath,
    (Join-Path $PgRoot 'lib'),
    $dllPath))
$commands.Add('if errorlevel 1 exit /b %errorlevel%')
$commands.Add('dumpbin /nologo /exports "' + $dllPath + '"')
$commands.Add('if errorlevel 1 exit /b %errorlevel%')
$commands.Add('dumpbin /nologo /dependents "' + $dllPath + '"')
$commands.Add('if errorlevel 1 exit /b %errorlevel%')

[IO.File]::WriteAllLines($cmdPath, [string[]]$commands.ToArray(), [Text.Encoding]::ASCII)

try {
    $output = @(& cmd.exe /d /c $cmdPath)
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $dllPath -PathType Leaf)) {
        $output | ForEach-Object { Write-Host $_ }
        throw "pg_partman BGW MSVC compile/link/dumpbin failed for PostgreSQL $PostgreSqlMajor with exit code $LASTEXITCODE."
    }

    $dump = $output -join [Environment]::NewLine
    foreach ($symbol in $exports) {
        if ($dump -notmatch ('(?m)\s' + [regex]::Escape($symbol) + '\s*$')) {
            throw "Required BGW DLL export missing: $symbol"
        }
    }
} finally {
    if (Test-Path -LiteralPath $workDir) {
        Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Host "Built pinned pg_partman $expectedVersion ($sqlFileCount SQL files + optional BGW DLL, $($exports.Count) exports) for PostgreSQL $PostgreSqlMajor."
