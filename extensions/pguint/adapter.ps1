#Requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$PgRoot,
    [Parameter(Mandatory=$true)][string]$UpstreamDir,
    [Parameter(Mandatory=$true)][string]$BuildOutputDir,
    [Parameter(Mandatory=$true)][int]$PostgreSqlMajor
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\..\scripts\msvc-direct-build.ps1')
if ($PostgreSqlMajor -notin (15..19)) { throw 'Only PostgreSQL 15 through 19 are allowed' }
$pgConfig = Join-Path $PgRoot 'bin/pg_config.exe'
$version = & $pgConfig --version
if ($LASTEXITCODE -ne 0 -or $version -cnotmatch ('^PostgreSQL '+$PostgreSqlMajor+'\.[0-9]+$')) { throw "Unexpected PostgreSQL version: $version" }
$head = & git -C $UpstreamDir rev-parse HEAD
if ($LASTEXITCODE -ne 0 -or $head -cne '409259655a66ab51a4de76164ff27607b306361a') { throw 'Incorrect pguint upstream commit' }
$control = Get-Content -Raw -LiteralPath (Join-Path $UpstreamDir 'uint.control')
if ($control -cnotmatch '(?m)^default_version = 0\r?$') { throw 'Unexpected upstream SQL version' }
$spec = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'exports.json') | ConvertFrom-Json
$paths = @($spec.translationUnits)
if ($paths.Count -ne 7 -or @($paths | Where-Object { $_ -cnotmatch '^[A-Za-z0-9_]+\.c$' }).Count) {
    throw 'Unexpected native translation unit roster'
}
New-Item -ItemType Directory -Path $BuildOutputDir -Force | Out-Null
$generator = Join-Path $PSScriptRoot '..\..\scripts\pguint-native-inputs.py'
$patch = Join-Path $PSScriptRoot 'patches/signed-unsigned-order.patch'
& python $generator --source $UpstreamDir --output $BuildOutputDir --major $PostgreSqlMajor --patch $patch
if ($LASTEXITCODE) { throw 'The hash-bound upstream pguint generation failed' }
$def = Join-Path $BuildOutputDir 'uint.def'
[void](Initialize-MsvcEnvironment -RequiredTools @('cl.exe','link.exe','dumpbin.exe'))
$defs = @('/nologo','/O2','/MD','/TC','/std:c17','/DWIN32','/DWIN32_NO_STATUS','/D__WINDOWS__',
    '/D_CRT_SECURE_NO_WARNINGS','/D_CRT_NONSTDC_NO_WARNINGS')
$includeDirs = @('include/server/port/win32_msvc','include/server/port/win32','include/server','include')
$incs = @('/I'+$UpstreamDir) + @($includeDirs | ForEach-Object { '/I'+(Join-Path $PgRoot $_) })
$objs = @(
    foreach ($u in $paths) {
        $sourceRoot = if ($u -ceq 'operators.c') { $BuildOutputDir } else { $UpstreamDir }
        $p = Join-Path $sourceRoot $u
        $out = Join-Path $BuildOutputDir ([IO.Path]::GetFileNameWithoutExtension($p)+'.obj')
        & cl.exe @defs @incs /c $p "/Fo$out" | ForEach-Object { Write-Host $_ }
        if ($LASTEXITCODE -or -not (Test-Path -LiteralPath $out -PathType Leaf)) { throw "MSVC compilation failed for $u" }
        $out
    }
)
# Use only defined external symbols in the actual compiler-produced X64 COFF
# objects. A source regex would include declarations under inactive #if blocks.
$symbolChecker = Join-Path $PSScriptRoot '..\..\scripts\pguint-coff-def.py'
& python $symbolChecker --spec (Join-Path $PSScriptRoot 'exports.json') --def $def @objs
if ($LASTEXITCODE -or -not (Test-Path -LiteralPath $def -PathType Leaf)) { throw 'COFF / SQL-entrypoint verification failed' }
$exports = @((Get-Content -LiteralPath $def | Select-Object -Skip 2 | ForEach-Object { $_.Trim() }))
if ($exports.Count -ne 1575) { throw 'Unexpected number of verified exports' }
$dll = Join-Path $BuildOutputDir 'uint.dll'
$pgLib = Join-Path $PgRoot 'lib/postgres.lib'
if (-not (Test-Path -LiteralPath $pgLib -PathType Leaf)) { throw 'PostgreSQL import library is missing' }
& link.exe /nologo /DLL /MACHINE:X64 "/OUT:$dll" "/DEF:$def" @objs $pgLib
if ($LASTEXITCODE -or -not (Test-Path -LiteralPath $dll -PathType Leaf)) { throw 'MSVC link failed' }
$dump = (& dumpbin.exe /nologo /exports $dll) -join [Environment]::NewLine
if ($LASTEXITCODE) { throw 'MSVC export readback failed' }
foreach ($n in $exports) {
    if ($dump -cnotmatch ('(?m)\s'+[regex]::Escape($n)+'\s*$')) { throw "Missing DLL export: $n" }
}
Write-Host "PGUINT_NATIVE_EXPORTS_OK version=1.20260630 sql=0 pg=$PostgreSqlMajor functions=$($spec.functions.Count) required_exports=$($exports.Count)"
