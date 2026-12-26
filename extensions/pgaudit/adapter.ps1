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

[void](Initialize-MsvcEnvironment -RequiredTools @("cl.exe", "link.exe"))

[void][IO.Directory]::CreateDirectory($BuildOutputDir)

$controlPath = Join-Path $UpstreamDir "pgaudit.control"
$sourcePath = Join-Path $UpstreamDir "pgaudit.c"

$control = Get-Content -LiteralPath $controlPath -Raw
if ($control -notmatch "default_version\s*=\s*'([^']+)'") {
    throw "Could not determine pgAudit version from pgaudit.control."
}
$pgauditVersion = $Matches[1]

$pgVersion = & (Join-Path $PgRoot "bin\pg_config.exe") --version
if ($LASTEXITCODE -ne 0) {
    throw "Could not determine PostgreSQL version from pg_config."
}
# PostgreSQL 19 server headers require C11.
$cStandard = if ($pgVersion -match '^PostgreSQL 19\.') { "/std:c11 " } else { "" }

$source = Get-Content -LiteralPath $sourcePath -Raw
$exports = @("Pg_magic_func", "_PG_init")
foreach ($match in [regex]::Matches($source, 'PG_FUNCTION_INFO_V1\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)')) {
    $exports += $match.Groups[1].Value
}
$exports = @($exports | Sort-Object -Unique)

$defPath = Join-Path $BuildOutputDir "pgaudit.pgextwin.def"
(@("LIBRARY pgaudit", "EXPORTS") + @($exports | ForEach-Object { "    $_" })) |
    Set-Content -LiteralPath $defPath -Encoding ascii

$objPath = Join-Path $BuildOutputDir "pgaudit.obj"
$dllPath = Join-Path $BuildOutputDir "pgaudit.dll"

$tempRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$cmdFile = Join-Path $tempRoot "pgaudit-pg$PostgreSqlMajor-build.cmd"

@"
@echo off
cd /d "$UpstreamDir"

cl /nologo /O2 /MD ${cStandard}/DWIN32 /DWIN32_NO_STATUS /D_CRT_SECURE_NO_WARNINGS /DPGAUDIT_VERSION=\""$pgauditVersion\"" ^
  /I"$PgRoot\include\server\port\win32_msvc" ^
  /I"$PgRoot\include\server\port\win32" ^
  /I"$PgRoot\include\server" ^
  /I"$PgRoot\include" ^
  /c "$sourcePath" /Fo"$objPath"
if errorlevel 1 exit /b %errorlevel%

link /nologo /DLL /OUT:"$dllPath" /DEF:"$defPath" ^
  "$objPath" ^
  "$PgRoot\lib\postgres.lib" ^
  "$PgRoot\lib\libintl.lib"
if errorlevel 1 exit /b %errorlevel%
"@ | Set-Content -LiteralPath $cmdFile -Encoding ascii

& cmd.exe /d /c $cmdFile
if ($LASTEXITCODE -ne 0) {
    throw "pgAudit MSVC build failed for PostgreSQL $PostgreSqlMajor with exit code $LASTEXITCODE."
}

if (-not (Test-Path -LiteralPath $dllPath)) {
    throw "Expected pgaudit.dll was not produced: $dllPath"
}

Write-Host "Built pgAudit $pgauditVersion for PostgreSQL $PostgreSqlMajor with exports: $($exports -join ', ')"
