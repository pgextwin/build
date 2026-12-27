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
$spec=Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'build-inputs.json') | ConvertFrom-Json
if ($PostgreSqlMajor -notin (15..19)) { throw 'Only PG15 through PG19 are allowed' }
$pc=Join-Path $PgRoot 'bin/pg_config.exe'
$v = & $pc --version
if ($LASTEXITCODE -or $v -cnotmatch ('^PostgreSQL '+$PostgreSqlMajor+'\.[0-9]+$')) { throw "Unexpected PostgreSQL version: $v" }
if ((& git -C $UpstreamDir rev-parse HEAD) -cne '989b0b453a7c8d98ed07f6bc7baf95bc96bbee93' -or $LASTEXITCODE) { throw 'Wrong official source checkout' }
$proc = Join-Path $PgRoot 'include/server/storage/proc.h'
$guc = Join-Path $PgRoot 'include/server/utils/guc.h'
$before=Get-FileHash -LiteralPath $proc -Algorithm SHA256
$got = (Get-Content -LiteralPath $proc -Raw) + [Environment]::NewLine + (Get-Content -LiteralPath $guc -Raw)
if ($got -cnotmatch '(?m)^\s*extern\s+PGDLLIMPORT\s+int\s+StatementTimeout\s*;') {
 throw 'Standard PostgreSQL header lacks the expected imported StatementTimeout declaration; do not edit it'
}
$after=Get-FileHash -LiteralPath $proc -Algorithm SHA256
if ($before.Hash -cne $after.Hash) {throw 'PostgreSQL header changed unexpectedly'}
Write-Host "STANDARD_PG_HEADERS_OK pg=$PostgreSqlMajor proc_sha=$($before.Hash.ToLowerInvariant())"

$patch = Join-Path $PSScriptRoot 'patches/windows-v2.patch'
& git -C $UpstreamDir apply --check $patch
if ($LASTEXITCODE) { throw 'Windows portability patch does not apply exactly' }
& git -C $UpstreamDir apply $patch
if ($LASTEXITCODE) { throw 'Windows portability patch could not be applied' }

New-Item -ItemType Directory -Path $BuildOutputDir -Force | Out-Null
[void](Initialize-MsvcEnvironment -RequiredTools @('cl.exe','link.exe','dumpbin.exe'))
$dirs=@('include/server/port/win32_msvc','include/server/port/win32','include/server','include')
$incs = @($dirs | ForEach-Object {'/I'+(Join-Path $PgRoot $_)}) + @($spec.localIncludeDirs | ForEach-Object {'/I'+(Join-Path $UpstreamDir $_)})
$objs=@(
 foreach ($path in $spec.translationUnits) {
   $c=Join-Path $UpstreamDir $path
   $obj=Join-Path $BuildOutputDir ([IO.Path]::GetFileNameWithoutExtension($path)+'.obj')
   & cl.exe /nologo /O2 /MD /TC /std:c17 /DWIN32 /DWIN32_NO_STATUS /D__WINDOWS__ /D_CRT_SECURE_NO_WARNINGS @incs /c $c "/Fo$obj" | ForEach-Object {Write-Host $_}
   if ($LASTEXITCODE -or -not (Test-Path -LiteralPath $obj -PathType Leaf)) { throw "MSVC compilation failed: $path" }
   $obj
 }
)
$def=Join-Path $BuildOutputDir ($spec.name+'.def')
$dll=Join-Path $BuildOutputDir ($spec.name+'.dll')
@(('LIBRARY '+$spec.name),'EXPORTS')+@($spec.exports|ForEach-Object {'  '+$_}) | Set-Content -LiteralPath $def -Encoding ascii
$libs=@($spec.targetLibraries | ForEach-Object {
 $p=Join-Path $PgRoot ("lib/"+$_)
 if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { throw "Missing standard installed import library: $_" }
 $p
})
& link.exe /nologo /DLL /MACHINE:X64 "/DEF:$def" "/OUT:$dll" @objs @libs
if ($LASTEXITCODE -or -not (Test-Path -LiteralPath $dll -PathType Leaf)) { throw 'MSVC linking failed' }
$got=(& dumpbin.exe /nologo /exports $dll) -join [Environment]::NewLine
if ($LASTEXITCODE) { throw 'Could not read back MSVC exports' }
foreach ($n in $spec.exports) {
 if ($got -cnotmatch ('(?m)\s'+[regex]::Escape($n)+'\s*$')) { throw "Missing export: $n" }
}
Write-Host "ADMISSION_NATIVE_EXPORTS_OK extension=$($spec.name) pg=$PostgreSqlMajor exports=$($spec.exports.Count)"
