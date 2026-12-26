#Requires -Version 7.0
[CmdletBinding()]
param(
 [Parameter(Mandatory)][string]$PgRoot,
 [Parameter(Mandatory)][string]$UpstreamDir,
 [Parameter(Mandatory)][string]$BuildOutputDir,
 [Parameter(Mandatory)][int]$PostgreSqlMajor
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '../../scripts/msvc-direct-build.ps1')
if ($PostgreSqlMajor -notin (15..19)) { throw 'Only PG15-19 are allowed' }
$pc = Join-Path $PgRoot 'bin/pg_config.exe'
$version = & $pc --version
if ($LASTEXITCODE -or $version -cnotmatch ('^PostgreSQL '+$PostgreSqlMajor+'\.[0-9]+$')) { throw "Unexpected PostgreSQL version: $version" }
if ((& git -C $UpstreamDir rev-parse HEAD) -cne '37dbc9c4acf5e2504adf2b218e9c6b41751022f3' -or $LASTEXITCODE) { throw 'Wrong source commit' }
New-Item -ItemType Directory -Force -Path $BuildOutputDir | Out-Null
[void](Initialize-MsvcEnvironment -RequiredTools @('cl.exe','link.exe','dumpbin.exe'))
$headers = @('include/server/port/win32_msvc','include/server/port/win32','include/server','include')
$incs = @($headers | ForEach-Object { '/I'+(Join-Path $PgRoot $_) })
$c = Join-Path $UpstreamDir 'safeupdate.c'
$obj = Join-Path $BuildOutputDir 'safeupdate.obj'
$dll = Join-Path $BuildOutputDir 'safeupdate.dll'
$def = Join-Path $BuildOutputDir 'safeupdate.def'
@('LIBRARY safeupdate','EXPORTS','    Pg_magic_func','    _PG_init') | Set-Content -LiteralPath $def -Encoding ascii
& cl.exe /nologo /O2 /MD /TC /std:c17 /DWIN32 /DWIN32_NO_STATUS /D__WINDOWS__ /D_CRT_SECURE_NO_WARNINGS @incs /c $c "/Fo$obj"
if ($LASTEXITCODE -or -not (Test-Path -LiteralPath $obj -PathType Leaf)) { throw 'safeupdate MSVC compile failed' }
$lib=Join-Path $PgRoot 'lib/postgres.lib'
if (-not (Test-Path -LiteralPath $lib -PathType Leaf)) { throw 'Missing official postgres.lib' }
& link.exe /nologo /DLL /MACHINE:X64 "/DEF:$def" "/OUT:$dll" $obj $lib
if ($LASTEXITCODE -or -not (Test-Path -LiteralPath $dll -PathType Leaf)) { throw 'safeupdate MSVC link failed' }
$exports = (& dumpbin.exe /nologo /exports $dll) -join [Environment]::NewLine
if ($LASTEXITCODE -or $exports -cnotmatch '(?m)\sPg_magic_func\s*$' -or $exports -cnotmatch '(?m)\s_PG_init\s*$') { throw 'Module exports missing' }
Write-Host "SAFEUPDATE_NATIVE_EXPORTS_OK pg=$PostgreSqlMajor upstream=1.7 exports=Pg_magic_func,_PG_init"
