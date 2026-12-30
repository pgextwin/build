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
if ($LASTEXITCODE -ne 0 -or $head -cne '261341b1a4119226d22c2758f38bf63ac9e3a446') { throw 'Incorrect ip4r upstream commit' }
$header = Get-Content -Raw -LiteralPath (Join-Path $UpstreamDir 'src/ipr_internal.h')
if ($header -cnotmatch '(?m)^#define IP4R_VERSION_STR "2\.4\.3"\r?$') { throw 'Unexpected upstream source version' }
$control = Get-Content -Raw -LiteralPath (Join-Path $UpstreamDir 'ip4r.control')
if ($control -cnotmatch "(?m)^default_version = '2\.4'\r?$") { throw 'Unexpected upstream SQL version' }
$patch = Join-Path $PSScriptRoot 'patches/win32-msvc-compat.patch'
& git -C $UpstreamDir apply --check $patch
if ($LASTEXITCODE) { throw 'Portability patch does not apply exactly' }
& git -C $UpstreamDir apply $patch
if ($LASTEXITCODE) { throw 'Portability patch could not be applied' }

$spec = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'exports.json') | ConvertFrom-Json
$paths = @($spec.translationUnits)
if ($paths.Count -ne 6 -or @($paths | Where-Object { $_ -cnotmatch '^src/[A-Za-z0-9_]+\.c$' }).Count) {
    throw 'Unexpected native translation-unit roster'
}
New-Item -ItemType Directory -Path $BuildOutputDir -Force | Out-Null
$def = Join-Path $BuildOutputDir 'ip4r.def'
[void](Initialize-MsvcEnvironment -RequiredTools @('cl.exe','link.exe','dumpbin.exe'))
$defs = @('/nologo','/O2','/MD','/TC','/std:c17','/DWIN32','/DWIN32_NO_STATUS','/D__WINDOWS__',
    '/D_CRT_SECURE_NO_WARNINGS','/D_CRT_NONSTDC_NO_WARNINGS')
$includeDirs = @('include/server/port/win32_msvc','include/server/port/win32','include/server','include')
$incs = @($includeDirs | ForEach-Object { '/I'+(Join-Path $PgRoot $_) })
$objs = @(
    foreach ($u in $paths) {
        $p = Join-Path $UpstreamDir $u
        $out = Join-Path $BuildOutputDir ([IO.Path]::GetFileNameWithoutExtension($p)+'.obj')
        & cl.exe @defs @incs /c $p "/Fo$out" | ForEach-Object { Write-Host $_ }
        if ($LASTEXITCODE -or -not (Test-Path -LiteralPath $out -PathType Leaf)) { throw "MSVC compilation failed for $u" }
        $out
    }
)
# Use only defined external symbols in the actual compiler-produced X64 COFF
# objects. A source regex would include declarations under inactive #if blocks.
$symbolChecker = Join-Path $PSScriptRoot '..\..\scripts\ip4r-coff-def.py'
& python $symbolChecker --spec (Join-Path $PSScriptRoot 'exports.json') --upstream $UpstreamDir --def $def @objs
if ($LASTEXITCODE -or -not (Test-Path -LiteralPath $def -PathType Leaf)) { throw 'COFF / SQL-entrypoint verification failed' }
$exports = @((Get-Content -LiteralPath $def | Select-Object -Skip 2 | ForEach-Object { $_.Trim() }))
if ($exports.Count -ne $spec.expectedExports) { throw 'Unexpected number of verified exports' }
$dll = Join-Path $BuildOutputDir 'ip4r.dll'
$pgLib = Join-Path $PgRoot 'lib/postgres.lib'
if (-not (Test-Path -LiteralPath $pgLib -PathType Leaf)) { throw 'PostgreSQL import library is missing' }
& link.exe /nologo /DLL /MACHINE:X64 "/OUT:$dll" "/DEF:$def" @objs $pgLib
if ($LASTEXITCODE -or -not (Test-Path -LiteralPath $dll -PathType Leaf)) { throw 'MSVC link failed' }
$dump = (& dumpbin.exe /nologo /exports $dll) -join [Environment]::NewLine
if ($LASTEXITCODE) { throw 'MSVC export readback failed' }
$actual = @([regex]::Matches($dump, '(?m)^\s+\d+\s+[0-9A-Fa-f]+\s+[0-9A-Fa-f]{8}\s+(\S+)\s*$') |
    ForEach-Object { $_.Groups[1].Value })
$expectedDll = @($exports + @($spec.extraDllExports))
$missing = @($expectedDll | Where-Object { $_ -cnotin $actual })
$unexpected = @($actual | Where-Object { $_ -cnotin $expectedDll })
$beyondDef = @($actual | Where-Object { $_ -cnotin $exports })
Write-Host "IP4R_DUMPBIN_EXPORTS count=$($actual.Count) expected=$($spec.expectedDllExports) beyond_def=$($beyondDef -join ',')"
if (@($actual | Sort-Object -Unique).Count -ne $actual.Count -or
    $actual.Count -ne $spec.expectedDllExports -or $missing.Count -or $unexpected.Count) {
    throw "DLL export set mismatch: count=$($actual.Count) missing=$($missing -join ',') unexpected=$($unexpected -join ',')"
}
Write-Host "IP4R_NATIVE_EXPORTS_OK version=2.4.3 sql=2.4 pg=$PostgreSqlMajor functions=$($spec.expectedFunctions) required_exports=$($exports.Count) dll_exports=$($actual.Count)"
