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
if ($expected -cnotmatch '^[a-f0-9]{40}$' -or $config.upstream.repository -cne 'eulerto/wal2json') {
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

$source = Join-Path $UpstreamDir 'wal2json.c'
if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
    throw 'Missing source: wal2json.c'
}
$code = Get-Content -LiteralPath $source -Raw

# Keep the SHA-pinned manifest, upstream ref, string and numeric version in sync.
# 2.x is the reviewed API family; a future major requires an explicit re-audit.
$version = [string]$config.upstream.version
if ($version -cnotmatch '^2\.[0-9]{1,2}$') {
    throw "Unsupported wal2json version $version; re-audit before compiling"
}
if ([string]$config.upstream.ref -cne ('wal2json_' + $version.Replace('.', '_'))) {
    throw 'Upstream tag does not match the pinned manifest version'
}
$expectedVersionNum = 200 + [int]($version.Split('.')[1])
$versionDefs = [regex]::Matches($code, '(?m)^[ \t]*#[ \t]*define[ \t]+WAL2JSON_VERSION[ \t]+"([^"\r\n]+)"[ \t]*\r?$')
$numberDefs = [regex]::Matches($code, '(?m)^[ \t]*#[ \t]*define[ \t]+WAL2JSON_VERSION_NUM[ \t]+([0-9]+)[ \t]*\r?$')
if ($versionDefs.Count -ne 1 -or $numberDefs.Count -ne 1 -or
    $versionDefs[0].Groups[1].Value -cne $version -or
    [int]$numberDefs[0].Groups[1].Value -ne $expectedVersionNum) {
    throw "Upstream version macros do not match pinned version $version"
}
if ($code -notmatch '\bPG_MODULE_MAGIC(?:_EXT)?\b' -or
    $code -notmatch '\bPGDLLEXPORT\s+_PG_output_plugin_init\s*\(' -or
    $code -notmatch '(?m)^\s*_PG_output_plugin_init\s*\(OutputPluginCallbacks\s*\*\s*cb\s*\)') {
    throw 'Upstream plugin API or exports changed; re-audit before compiling'
}

$exports = [System.Collections.Generic.List[string]]::new()
$exports.Add('Pg_magic_func')
$exports.Add('_PG_output_plugin_init')
foreach ($match in [regex]::Matches($code, '\bPG_FUNCTION_INFO_V1\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)')) {
    $fn = $match.Groups[1].Value
    $exports.Add($fn)
    $exports.Add("pg_finfo_$fn")
}
$exports = @($exports | Sort-Object -Unique)

[void][IO.Directory]::CreateDirectory($BuildOutputDir)
$defPath = Join-Path $BuildOutputDir 'pgextwin-exports.def'
[IO.File]::WriteAllLines($defPath, [string[]](@('LIBRARY wal2json', 'EXPORTS') + @($exports | ForEach-Object { "    $_" })), [Text.Encoding]::ASCII)

[void](Initialize-MsvcEnvironment -RequiredTools @("cl.exe", "link.exe", "dumpbin.exe"))

# PostgreSQL 19 headers use C11 keywords (_Noreturn, alignas) that the
# MSVC default C mode rejects (C2054/C2061 in c.h); PG19 requires C11.
$stdFlag = if ($pgMajor -ge 19) { '/std:c11 ' } else { '' }
$objPath = Join-Path $BuildOutputDir 'wal2json.obj'
$dllPath = Join-Path $BuildOutputDir 'wal2json.dll'

$commands = @(
    '@echo off',
    ('cd /d "' + $UpstreamDir + '"'),
    ('cl ' + $stdFlag + '/nologo /O2 /MD /DWIN32 /D__WINDOWS__ /DWIN32_NO_STATUS /D_CRT_SECURE_NO_WARNINGS /D_CRT_NONSTDC_NO_WARNINGS /I"{0}" /I"{1}" /I"{2}" /I"{3}" /c "{4}" /Fo"{5}"' -f
        (Join-Path $PgRoot 'include\server\port\win32_msvc'),
        (Join-Path $PgRoot 'include\server\port\win32'),
        (Join-Path $PgRoot 'include\server'),
        (Join-Path $PgRoot 'include'),
        $source,
        $objPath),
    'if errorlevel 1 exit /b %errorlevel%',
    ('link /nologo /DLL /MACHINE:X64 /OUT:"{0}" /DEF:"{1}" "{2}" "{3}"' -f
        $dllPath,
        $defPath,
        $objPath,
        (Join-Path $PgRoot 'lib\postgres.lib')),
    'if errorlevel 1 exit /b %errorlevel%',
    ('dumpbin /nologo /exports "' + $dllPath + '"'),
    'if errorlevel 1 exit /b %errorlevel%'
)

$temp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$cmd = Join-Path $temp "wal2json-pg$PostgreSqlMajor-msvc-build.cmd"
[IO.File]::WriteAllLines($cmd, [string[]]$commands, [Text.Encoding]::ASCII)

$output = @(& cmd.exe /d /c $cmd)
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $dllPath)) {
    $output | ForEach-Object { Write-Host $_ }
    throw "wal2json MSVC compile/link/dumpbin failed for PostgreSQL $PostgreSqlMajor with exit code $LASTEXITCODE."
}

$dump = $output -join [Environment]::NewLine
foreach ($symbol in $exports) {
    if ($dump -notmatch ('(?m)\s' + [regex]::Escape($symbol) + '\s*$')) {
        throw "Required output plugin export missing: $symbol"
    }
}

Write-Host "Built pinned wal2json $version for PostgreSQL $PostgreSqlMajor; verified $($exports.Count) DLL exports."
