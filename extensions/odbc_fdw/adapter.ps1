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
$expected = [string]$config.upstream.commit
if ($expected -cnotmatch '^[a-f0-9]{40}$' -or $config.upstream.repository -cne 'CartoDB/odbc_fdw') {
    throw 'Invalid upstream identity'
}
$actual = (& git -C $UpstreamDir rev-parse HEAD).Trim().ToLowerInvariant()
if ($LASTEXITCODE -ne 0 -or $actual -cne $expected) {
    throw "Upstream commit mismatch: $actual"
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
if ($expectedVersion -cnotmatch '^[0-9]+(?:\.[0-9]+){2,3}$' -or
    [string]$config.upstream.ref -cne $expected) {
    throw 'Invalid or mismatched pinned odbc_fdw version/ref'
}
$expectedSqlVersion = [string]$config.packaging.sqlVersion
if ([string]::IsNullOrWhiteSpace($expectedSqlVersion)) {
    throw 'Missing packaging.sqlVersion in extension.json'
}
$control = Get-Content -LiteralPath (Join-Path $UpstreamDir 'odbc_fdw.control') -Raw
$controlVersion = [regex]::Escape($expectedSqlVersion)
if ($control -cnotmatch "(?m)^default_version\s*=\s*'$controlVersion'\s*$") {
    throw "Upstream control version disagrees with packaging.sqlVersion ($expectedSqlVersion)"
}

$sourceFile = Join-Path $UpstreamDir 'odbc_fdw.c'
if (-not (Test-Path -LiteralPath $sourceFile -PathType Leaf)) {
    throw 'Source missing: odbc_fdw.c'
}

$patchPath = Join-Path $PSScriptRoot 'patches\pg18-compat.patch'
if (-not (Test-Path -LiteralPath $patchPath -PathType Leaf)) {
    throw "Patch missing: $patchPath"
}
& git -C $UpstreamDir apply --ignore-space-change $patchPath
if ($LASTEXITCODE -ne 0) {
    throw 'Could not apply the PostgreSQL 18 compatibility patch'
}

$exports = @(
    'Pg_magic_func',
    'odbc_fdw_handler',
    'odbc_fdw_validator',
    'odbc_tables_list',
    'odbc_table_size',
    'odbc_query_size',
    'pg_finfo_odbc_fdw_handler',
    'pg_finfo_odbc_fdw_validator',
    'pg_finfo_odbc_tables_list',
    'pg_finfo_odbc_table_size',
    'pg_finfo_odbc_query_size'
)

[void][IO.Directory]::CreateDirectory($BuildOutputDir)
[void](Initialize-MsvcEnvironment -RequiredTools @("cl.exe", "link.exe", "dumpbin.exe"))

$objPath = Join-Path $BuildOutputDir 'odbc_fdw.obj'
$dllPath = Join-Path $BuildOutputDir 'odbc_fdw.dll'

$commands = [System.Collections.Generic.List[string]]::new()
$commands.Add('@echo off')
$commands.Add('cd /d "' + $UpstreamDir + '"')
$commands.Add(('cl /nologo /std:c11 /O2 /MD /DWIN32 /DWIN32_NO_STATUS /D_CRT_SECURE_NO_WARNINGS /I"{0}" /I"{1}" /I"{2}" /I"{3}" /c "{4}" /Fo"{5}"' -f
    (Join-Path $PgRoot 'include\server\port\win32_msvc'),
    (Join-Path $PgRoot 'include\server\port\win32'),
    (Join-Path $PgRoot 'include\server'),
    (Join-Path $PgRoot 'include'),
    $sourceFile,
    $objPath))
$commands.Add('if errorlevel 1 exit /b %errorlevel%')
$commands.Add(('link /nologo /DLL /MACHINE:X64 /OUT:"{0}" "{1}" "{2}" odbc32.lib' -f
    $dllPath,
    $objPath,
    (Join-Path $PgRoot 'lib\postgres.lib')))
$commands.Add('if errorlevel 1 exit /b %errorlevel%')
$commands.Add('dumpbin /nologo /exports "' + $dllPath + '"')
$commands.Add('if errorlevel 1 exit /b %errorlevel%')

$temp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$cmd = Join-Path $temp "odbc_fdw-pg$PostgreSqlMajor-msvc-build.cmd"
[IO.File]::WriteAllLines($cmd, [string[]]$commands.ToArray(), [Text.Encoding]::ASCII)

$output = @(& cmd.exe /d /c $cmd)
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $dllPath)) {
    $output | ForEach-Object { Write-Host $_ }
    throw "odbc_fdw MSVC compile/link/dumpbin failed for PostgreSQL $PostgreSqlMajor with exit code $LASTEXITCODE."
}

$dump = $output -join [Environment]::NewLine
foreach ($symbol in $exports) {
    if ($dump -notmatch ('(?m)\s' + [regex]::Escape($symbol) + '\s*$')) {
        throw "Required DLL export missing: $symbol"
    }
}

Write-Host "Built pinned odbc_fdw $expectedVersion for PostgreSQL $PostgreSqlMajor; verified $($exports.Count) DLL exports."
