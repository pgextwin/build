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
if ($expectedCommit -cnotmatch '^[a-f0-9]{40}$' -or $config.upstream.repository -cne 'postgrespro/pg_variables') {
    throw 'Invalid upstream identity'
}
$actualCommit = (& git -C $UpstreamDir rev-parse HEAD).Trim().ToLowerInvariant()
if ($LASTEXITCODE -ne 0 -or $actualCommit -cne $expectedCommit) {
    throw "Upstream commit mismatch: $actualCommit"
}

if ($PostgreSqlMajor -notin @(15, 16, 17, 18)) {
    throw "Unsupported PostgreSQL major: $PostgreSqlMajor"
}
$pgVersion = (& (Join-Path $PgRoot 'bin\pg_config.exe') --version).Trim()
if ($LASTEXITCODE -ne 0 -or $pgVersion -notmatch '^PostgreSQL\s+(15|16|17|18)(?:\.|\s)') {
    throw "Unsupported PostgreSQL version: $pgVersion"
}
$pgMajor = [int]$Matches[1]
if ($pgMajor -ne $PostgreSqlMajor) {
    throw "PostgreSQL major mismatch: pg_config reports $pgMajor, expected $PostgreSqlMajor"
}

$expectedVersion = [string]$config.upstream.version
if ($expectedVersion -cne '1.2.1' -or [string]$config.upstream.ref -cne 'v1.2.1') {
    throw 'Invalid or mismatched pinned pg_variables version'
}

$sqlVersion = [string]$config.packaging.sqlVersion
if ($sqlVersion -cne '1.2') {
    throw "Invalid packaging sqlVersion: $sqlVersion"
}

$controlPath = Join-Path $UpstreamDir 'pg_variables.control'
$mainSourcePath = Join-Path $UpstreamDir 'pg_variables.c'
$recordSourcePath = Join-Path $UpstreamDir 'pg_variables_record.c'
$sqlPartPaths = @(
    (Join-Path $UpstreamDir 'pg_variables--1.0.sql'),
    (Join-Path $UpstreamDir 'pg_variables--1.0--1.1.sql'),
    (Join-Path $UpstreamDir 'pg_variables--1.1--1.2.sql')
)
foreach ($requiredPath in @($controlPath, $mainSourcePath, $recordSourcePath) + $sqlPartPaths) {
    if (-not (Test-Path -LiteralPath $requiredPath -PathType Leaf)) {
        throw "Required upstream file missing: $requiredPath"
    }
}

$control = Get-Content -LiteralPath $controlPath -Raw
if ($control -cnotmatch "(?m)^default_version\s*=\s*'1\.2'\s*$") {
    throw "Upstream control default_version disagrees with packaging sqlVersion (expected '1.2')."
}

function Invoke-ExactReplacement {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Old,
        [Parameter(Mandatory = $true)][string]$New,
        [Parameter(Mandatory = $true)][string]$Label
    )
    $content = Get-Content -LiteralPath $Path -Raw
    $found = [regex]::Matches($content, [regex]::Escape($Old))
    if ($found.Count -ne 1) {
        throw "Expected exactly one match for $Label in $Path (found $($found.Count))."
    }
    $content = $content.Replace($Old, $New)
    [IO.File]::WriteAllText($Path, $content, [Text.UTF8Encoding]::new($false))
}

# PG14-18 MemoryContextMethods::stats takes 5 arguments (print_to_stderr).
Invoke-ExactReplacement -Path $mainSourcePath `
    -Old '(*context->methods->stats) (context, NULL, NULL, &totals);' `
    -New '(*context->methods->stats) (context, NULL, NULL, &totals, false);' `
    -Label 'MemoryContext stats 5-argument call'
# AssertArg was removed from modern PostgreSQL headers.
Invoke-ExactReplacement -Path $mainSourcePath `
    -Old 'AssertArg(MemoryContextIsValid(context));' `
    -New 'Assert(MemoryContextIsValid(context));' `
    -Label 'AssertArg to Assert'
# toast_flatten_tuple_to_datum() is declared in access/heaptoast.h on PG14-18.
Invoke-ExactReplacement -Path $recordSourcePath `
    -Old '#include "access/tuptoaster.h"' `
    -New '#include "access/heaptoast.h"' `
    -Label 'tuptoaster.h to heaptoast.h'

$mainSource = Get-Content -LiteralPath $mainSourcePath -Raw
$recordSource = Get-Content -LiteralPath $recordSourcePath -Raw
if ($mainSource -notmatch '\bPG_MODULE_MAGIC\b' -or $mainSource -notmatch '\b_PG_init\s*\(' -or
    $mainSource -notmatch '\bVARIABLE_GET_TEMPLATE\b' -or $mainSource -notmatch '\bVARIABLE_SET_TEMPLATE\b') {
    throw 'Missing PG_MODULE_MAGIC, _PG_init or variable getter/setter templates in pg_variables.c'
}

$exports = @('Pg_magic_func', '_PG_init', '_PG_fini')
$variableTypes = @('int', 'text', 'numeric', 'timestamp', 'timestamptz', 'date', 'jsonb', 'any', 'array')
foreach ($variableType in $variableTypes) {
    foreach ($operation in @('get', 'set')) {
        $exports += "variable_${operation}_$variableType"
        $exports += "pg_finfo_variable_${operation}_$variableType"
    }
}
$explicitFunctions = @(
    'get_packages_and_variables', 'get_packages_stats', 'package_exists',
    'remove_package', 'remove_packages', 'remove_variable', 'variable_delete',
    'variable_exists', 'variable_insert', 'variable_select',
    'variable_select_by_value', 'variable_select_by_values', 'variable_update'
)
foreach ($functionName in $explicitFunctions) {
    if ($mainSource -notmatch ('\bPG_FUNCTION_INFO_V1\(\s*' + [regex]::Escape($functionName) + '\s*\)') -and
        $recordSource -notmatch ('\bPG_FUNCTION_INFO_V1\(\s*' + [regex]::Escape($functionName) + '\s*\)')) {
        throw "Missing PG_FUNCTION_INFO_V1 for $functionName"
    }
    $exports += $functionName
    $exports += "pg_finfo_$functionName"
}
$exports = @($exports | Sort-Object -Unique)
if ($exports.Count -ne 65) {
    throw "Unexpected pg_variables export inventory: $($exports.Count) (expected 65)."
}

[void][IO.Directory]::CreateDirectory($BuildOutputDir)
$defPath = Join-Path $BuildOutputDir 'pg_variables.def'
[IO.File]::WriteAllLines($defPath, [string[]](@('LIBRARY pg_variables', 'EXPORTS') + @($exports | ForEach-Object { "    $_" })), [Text.Encoding]::ASCII)

[void](Initialize-MsvcEnvironment -RequiredTools @('cl.exe', 'link.exe', 'dumpbin.exe'))

$mainObjPath = Join-Path $BuildOutputDir 'pg_variables.obj'
$recordObjPath = Join-Path $BuildOutputDir 'pg_variables_record.obj'
$dllPath = Join-Path $BuildOutputDir 'pg_variables.dll'

$commands = [System.Collections.Generic.List[string]]::new()
$commands.Add('@echo off')
$commands.Add('cd /d "' + $UpstreamDir + '"')
$commands.Add(('cl /nologo /O2 /MD /DWIN32 /DWIN32_NO_STATUS /D__WINDOWS__ /D_CRT_SECURE_NO_WARNINGS /D_CRT_NONSTDC_NO_WARNINGS /I"{0}" /I"{1}" /I"{2}" /I"{3}" /I"{4}" /c "{5}" /Fo"{6}"' -f
    (Join-Path $PgRoot 'include\server\port\win32_msvc'),
    (Join-Path $PgRoot 'include\server\port\win32'),
    (Join-Path $PgRoot 'include\server'),
    (Join-Path $PgRoot 'include'),
    $UpstreamDir,
    $mainSourcePath,
    $mainObjPath))
$commands.Add('if errorlevel 1 exit /b %errorlevel%')
$commands.Add(('cl /nologo /O2 /MD /DWIN32 /DWIN32_NO_STATUS /D__WINDOWS__ /D_CRT_SECURE_NO_WARNINGS /D_CRT_NONSTDC_NO_WARNINGS /I"{0}" /I"{1}" /I"{2}" /I"{3}" /I"{4}" /c "{5}" /Fo"{6}"' -f
    (Join-Path $PgRoot 'include\server\port\win32_msvc'),
    (Join-Path $PgRoot 'include\server\port\win32'),
    (Join-Path $PgRoot 'include\server'),
    (Join-Path $PgRoot 'include'),
    $UpstreamDir,
    $recordSourcePath,
    $recordObjPath))
$commands.Add('if errorlevel 1 exit /b %errorlevel%')
$commands.Add(('link /nologo /DLL /MACHINE:X64 /OUT:"{0}" /DEF:"{1}" "{2}" "{3}" "{4}"' -f
    $dllPath,
    $defPath,
    $mainObjPath,
    $recordObjPath,
    (Join-Path $PgRoot 'lib\postgres.lib')))
$commands.Add('if errorlevel 1 exit /b %errorlevel%')
$commands.Add('dumpbin /nologo /exports "' + $dllPath + '"')
$commands.Add('if errorlevel 1 exit /b %errorlevel%')

$tempRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$cmdFile = Join-Path $tempRoot "pg_variables-pg$PostgreSqlMajor-msvc-build.cmd"
[IO.File]::WriteAllLines($cmdFile, [string[]]$commands.ToArray(), [Text.Encoding]::ASCII)

$output = @(& cmd.exe /d /c $cmdFile)
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $dllPath)) {
    $output | ForEach-Object { Write-Host $_ }
    throw "pg_variables MSVC compile/link/dumpbin failed for PostgreSQL $PostgreSqlMajor with exit code $LASTEXITCODE."
}

$exportText = $output -join [Environment]::NewLine
foreach ($requiredExport in $exports) {
    if ($exportText -notmatch ('(?m)\b' + [regex]::Escape($requiredExport) + '\b')) {
        throw "Required DLL export was not found: $requiredExport"
    }
}

# Concatenate the upstream install scripts into pg_variables--1.2.sql (build output only).
$sqlParts = @($sqlPartPaths | ForEach-Object { Get-Content -LiteralPath $_ -Raw })
$generatedSqlPath = Join-Path $BuildOutputDir 'pg_variables--1.2.sql'
[IO.File]::WriteAllText($generatedSqlPath, ($sqlParts -join "`n"), [Text.UTF8Encoding]::new($false))
if (-not (Test-Path -LiteralPath $generatedSqlPath) -or (Get-Item -LiteralPath $generatedSqlPath).Length -eq 0) {
    throw "Generated SQL script was not created: $generatedSqlPath"
}

Write-Host "Built pinned pg_variables $expectedVersion for PostgreSQL $PostgreSqlMajor; verified $($exports.Count) DLL exports: $($exports -join ', ')"
