#Requires -Version 5.1

<#
.SYNOPSIS
    Build pg_store_plans 1.10 for Windows (x64) with MSVC (direct cl.exe / link.exe).

.DESCRIPTION
    Central adapter for extensions/pg_store_plans. Builds the upstream
    ossc-db/pg_store_plans 1.10 sources (commit
    e802804d4d2763ad3b32fc8fcf9f218c61cc475f) into pg_store_plans.dll for
    PostgreSQL 15-18 (x64). Distribution kind is dll-sql: the DLL plus the
    prebuilt upstream pg_store_plans--1.10.sql and pg_store_plans.control.

    Windows-only source adaptations (exact-match, failing closed on count drift):
      - pg_store_plans.c: remove '#include <dlfcn.h>' and replace
        '#include <unistd.h>' with '#include <io.h>'.
      - pg_store_plans.c: prepend 'PGDLLEXPORT ' to the 10
        'Datum pg_store_plans...(PG_FUNCTION_ARGS);' declarations so the
        MSVC declarations match PG_FUNCTION_INFO_V1.
      - pgsp_json.c: replace '#include "parser/gram.h"' with
        '#include "pgextwin-token-compat.h"' and copy
        packaging/pg14-15-token-compat.h to
        $UpstreamDir\pgextwin-token-compat.h. EDB Windows PostgreSQL 15
        developer headers omit the generated parser/gram.h; PG16-18 take
        the #else branch in pgsp_json.c and include pgsp_token_types.h
        directly, so the shim is compiled only on PG15.

    No PG19 support: upstream PR #58 is unmerged, and no downstream PG19
    token-table patch is applied (owner decision 2026-12-03). Upstream PR
    #61 (PG18 keyword token numbers) is likewise not patched downstream;
    the previously published legacy behaviour is carried over as-is.

.PARAMETER PgRoot
    PostgreSQL installation root (contains bin\pg_config.exe and lib\postgres.lib).

.PARAMETER UpstreamDir
    Directory holding the pinned upstream pg_store_plans sources.

.PARAMETER BuildOutputDir
    Directory receiving pg_store_plans.def, the four .obj files and pg_store_plans.dll.

.PARAMETER PostgreSqlMajor
    PostgreSQL major version to build against (15, 16, 17 or 18).
#>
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
[void](Initialize-MsvcEnvironment -RequiredTools @('cl.exe', 'link.exe', 'dumpbin.exe'))

$ExtensionRoot = $PSScriptRoot
$ExtensionJsonPath = Join-Path $ExtensionRoot 'extension.json'
if (-not (Test-Path -LiteralPath $ExtensionJsonPath)) {
    throw "extension.json not found: $ExtensionJsonPath"
}
$Extension = Get-Content -LiteralPath $ExtensionJsonPath -Raw | ConvertFrom-Json

if ($Extension.upstream.repository -cne 'ossc-db/pg_store_plans') {
    throw "Unexpected upstream.repository: $($Extension.upstream.repository) (expected 'ossc-db/pg_store_plans')"
}
if ($Extension.upstream.version -ne '1.10' -or $Extension.upstream.ref -ne '1.10') {
    throw "Unexpected upstream version/ref: version=$($Extension.upstream.version) ref=$($Extension.upstream.ref) (expected '1.10')"
}
if ($Extension.upstream.commit -notmatch '^[0-9a-f]{40}$') {
    throw "Unexpected upstream.commit: $($Extension.upstream.commit)"
}
if ($PostgreSqlMajor -notin @(15, 16, 17, 18)) {
    throw "Unsupported PostgreSQL major: $PostgreSqlMajor (supported: 15, 16, 17, 18)"
}
if ($Extension.packaging.sqlVersion -ne '1.10') {
    throw "Unexpected packaging.sqlVersion: $($Extension.packaging.sqlVersion) (expected '1.10')"
}

$UpstreamCommit = git -C $UpstreamDir rev-parse HEAD
if ($LASTEXITCODE -ne 0) {
    throw "Failed to read upstream HEAD from $UpstreamDir"
}
$UpstreamCommit = $UpstreamCommit.Trim()
if ($UpstreamCommit -cne $Extension.upstream.commit) {
    throw "Upstream commit mismatch: $UpstreamCommit (expected $($Extension.upstream.commit))"
}

$PgConfig = Join-Path $PgRoot 'bin\pg_config.exe'
if (-not (Test-Path -LiteralPath $PgConfig)) {
    throw "pg_config.exe not found: $PgConfig"
}
$PgConfigVersion = & $PgConfig --version
if ($PgConfigVersion -notmatch "PostgreSQL $PostgreSqlMajor\.") {
    throw "pg_config version mismatch: '$PgConfigVersion' (expected PostgreSQL $PostgreSqlMajor.x)"
}

$ControlPath = Join-Path $UpstreamDir 'pg_store_plans.control'
$ControlText = Get-Content -LiteralPath $ControlPath -Raw
if ($ControlText -notmatch "default_version\s*=\s*'1\.10'") {
    throw "pg_store_plans.control default_version is not '1.10'"
}

if (-not (Test-Path -LiteralPath $BuildOutputDir)) {
    New-Item -ItemType Directory -Path $BuildOutputDir -Force | Out-Null
}

# --- Exact-match source adaptations (fail closed on count drift) ---
$MainSource = Join-Path $UpstreamDir 'pg_store_plans.c'
$MainText = Get-Content -LiteralPath $MainSource -Raw

$DlfcnCount = ([regex]::Matches($MainText, '(?m)^#include <dlfcn\.h>\r?$')).Count
if ($DlfcnCount -ne 1) {
    throw "Expected exactly 1 '#include <dlfcn.h>' in pg_store_plans.c, found $DlfcnCount"
}
$MainText = $MainText -replace '(?m)^#include <dlfcn\.h>\r?\n', ''

$UnistdCount = ([regex]::Matches($MainText, '(?m)^#include <unistd\.h>\r?$')).Count
if ($UnistdCount -ne 1) {
    throw "Expected exactly 1 '#include <unistd.h>' in pg_store_plans.c, found $UnistdCount"
}
$MainText = $MainText -replace '(?m)^#include <unistd\.h>$', '#include <io.h>'

$DeclarationPattern = '(?m)^(Datum[ \t]+)(pg_store_plans(?:_[A-Za-z0-9_]+)?)\s*\(PG_FUNCTION_ARGS\);'
$DeclarationCount = ([regex]::Matches($MainText, $DeclarationPattern)).Count
if ($DeclarationCount -ne 10) {
    throw "Expected exactly 10 PGDLLEXPORT declarations in pg_store_plans.c, found $DeclarationCount"
}
$MainText = [regex]::Replace($MainText, $DeclarationPattern, 'PGDLLEXPORT $1$2(PG_FUNCTION_ARGS);')
Set-Content -LiteralPath $MainSource -Value $MainText -Encoding utf8NoBOM

$JsonSource = Join-Path $UpstreamDir 'pgsp_json.c'
$JsonText = Get-Content -LiteralPath $JsonSource -Raw
$GramCount = ([regex]::Matches($JsonText, '(?m)^#include "parser/gram\.h"\r?$')).Count
if ($GramCount -ne 1) {
    throw "Expected exactly 1 '#include `"parser/gram.h`"' in pgsp_json.c, found $GramCount"
}
$JsonText = $JsonText -replace '(?m)^#include "parser/gram\.h"\r?$', '#include "pgextwin-token-compat.h"'
if (([regex]::Matches($JsonText, '(?m)^#include "parser/gram\.h"\r?$')).Count -ne 0) {
    throw "Failed to replace '#include `"parser/gram.h`"' in pgsp_json.c"
}
Set-Content -LiteralPath $JsonSource -Value $JsonText -Encoding utf8NoBOM

$CompatSource = Join-Path $ExtensionRoot 'packaging\pg14-15-token-compat.h'
if (-not (Test-Path -LiteralPath $CompatSource)) {
    throw "Token compatibility header not found: $CompatSource"
}
Copy-Item -LiteralPath $CompatSource -Destination (Join-Path $UpstreamDir 'pgextwin-token-compat.h') -Force

# --- Explicit DLL exports (30 symbols) ---
$DllPath = Join-Path $BuildOutputDir 'pg_store_plans.dll'
$DefPath = Join-Path $BuildOutputDir 'pg_store_plans.def'
$FunctionNames = @(
    'pg_store_plans',
    'pg_store_plans_1_6',
    'pg_store_plans_1_7',
    'pg_store_plans_1_9',
    'pg_store_plans_1_10',
    'pg_store_plans_hash_query',
    'pg_store_plans_info',
    'pg_store_plans_jsonplan',
    'pg_store_plans_normalize',
    'pg_store_plans_reset',
    'pg_store_plans_shorten',
    'pg_store_plans_textplan',
    'pg_store_plans_xmlplan',
    'pg_store_plans_yamlplan'
)
$ExpectedExports = @('Pg_magic_func', '_PG_init')
$DefLines = @('LIBRARY pg_store_plans', 'EXPORTS', '    Pg_magic_func', '    _PG_init')
foreach ($FunctionName in $FunctionNames) {
    $DefLines += "    $FunctionName"
    $DefLines += "    pg_finfo_$FunctionName"
    $ExpectedExports += $FunctionName
    $ExpectedExports += "pg_finfo_$FunctionName"
}
if ($ExpectedExports.Count -ne 30) {
    throw "Expected 30 DLL exports, counted $($ExpectedExports.Count)"
}
Set-Content -LiteralPath $DefPath -Value $DefLines -Encoding ascii

# --- Compile, link and dumpbin via a temporary .cmd script (fleet pattern) ---
# Direct PowerShell splatting of cl.exe / link.exe mangles the embedded quotes
# in /I"..." arguments under Windows PowerShell 5.1 native-arg quoting, which
# broke include lookup (fatal error C1083 postgres.h, CI Run 47052580556).
# The .cmd pattern used by pg_variables and pg_failover_slots passes the
# quoted command lines to cmd.exe instead.
$commands = [System.Collections.Generic.List[string]]::new()
$commands.Add('@echo off')
$commands.Add('cd /d "' + $UpstreamDir + '"')
$SourceFiles = @('pg_store_plans.c', 'pgsp_json.c', 'pgsp_json_text.c', 'pgsp_explain.c')
$ObjectFiles = @()
foreach ($SourceFile in $SourceFiles) {
    $SourcePath = Join-Path $UpstreamDir $SourceFile
    $ObjectPath = Join-Path $BuildOutputDir ([IO.Path]::ChangeExtension($SourceFile, '.obj'))
    $ObjectFiles += $ObjectPath
    $commands.Add(('cl /nologo /O2 /MD /DWIN32 /DWIN32_NO_STATUS /D__WINDOWS__ /D_CRT_SECURE_NO_WARNINGS /D_CRT_NONSTDC_NO_WARNINGS /I"{0}" /I"{1}" /I"{2}" /I"{3}" /I"{4}" /c "{5}" /Fo"{6}"' -f
        (Join-Path $PgRoot 'include\server\port\win32_msvc'),
        (Join-Path $PgRoot 'include\server\port\win32'),
        (Join-Path $PgRoot 'include\server'),
        (Join-Path $PgRoot 'include'),
        $UpstreamDir,
        $SourcePath,
        $ObjectPath))
    $commands.Add('if errorlevel 1 exit /b %errorlevel%')
}
$PostgresLib = Join-Path $PgRoot 'lib\postgres.lib'
$commands.Add(('link /nologo /DLL /MACHINE:X64 /OUT:"{0}" /DEF:"{1}" "{2}" "{3}" "{4}" "{5}" "{6}"' -f
    $DllPath,
    $DefPath,
    $ObjectFiles[0],
    $ObjectFiles[1],
    $ObjectFiles[2],
    $ObjectFiles[3],
    $PostgresLib))
$commands.Add('if errorlevel 1 exit /b %errorlevel%')
$commands.Add('dumpbin /nologo /exports "' + $DllPath + '"')
$commands.Add('if errorlevel 1 exit /b %errorlevel%')

$tempRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$cmdFile = Join-Path $tempRoot "pg_store_plans-pg$PostgreSqlMajor-msvc-build.cmd"
[IO.File]::WriteAllLines($cmdFile, [string[]]$commands.ToArray(), [Text.Encoding]::ASCII)

$output = @(& cmd.exe /d /c $cmdFile)
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $DllPath)) {
    $output | ForEach-Object { Write-Host $_ }
    throw "pg_store_plans MSVC compile/link/dumpbin failed for PostgreSQL $PostgreSqlMajor with exit code $LASTEXITCODE."
}

# --- Verify all 30 expected exports with dumpbin ---
$DumpbinText = $output -join [Environment]::NewLine
$DumpbinText = $output -join "`n"
$MissingExports = @()
foreach ($ExpectedExport in $ExpectedExports) {
    if ($DumpbinText -notmatch [regex]::Escape($ExpectedExport)) {
        $MissingExports += $ExpectedExport
    }
}
if ($MissingExports.Count -gt 0) {
    throw "Missing expected DLL exports: $($MissingExports -join ', ')"
}

Write-Host "pg_store_plans 1.10 built for PostgreSQL $PostgreSqlMajor (x64): $DllPath (30 exports verified)"
