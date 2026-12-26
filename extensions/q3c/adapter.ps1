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
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
. (Join-Path $root 'scripts/msvc-direct-build.ps1')
if ($PostgreSqlMajor -notin (15..19)) { throw 'Only PostgreSQL 15 through 19 are allowed' }
$PgRoot = [IO.Path]::GetFullPath($PgRoot)
$UpstreamDir = [IO.Path]::GetFullPath($UpstreamDir)
$BuildOutputDir = [IO.Path]::GetFullPath($BuildOutputDir)
$pgConfig = Join-Path $PgRoot 'bin/pg_config.exe'
$version = & $pgConfig --version
if ($LASTEXITCODE -ne 0 -or $version -cnotmatch ('^PostgreSQL '+$PostgreSqlMajor+'\.[0-9]+$')) { throw "Unexpected PostgreSQL version: $version" }
$head = & git -C $UpstreamDir rev-parse HEAD
if ($LASTEXITCODE -or $head -cne '36a237667878cb8e8ece5fe98cc0d703cb056a28') { throw 'Wrong official Q3C source' }
$sourceTool=Join-Path $root 'scripts/q3c-corresponding-source-v3.py'
$sourceManifest=Join-Path $PSScriptRoot 'corresponding-source.json'
foreach ($name in @('PGEXTWIN_Q3C_CONTROL_LOCK','PGEXTWIN_Q3C_CONTROL_LOCK_SHA256','PGEXTWIN_Q3C_FRAME_PATH','PGEXTWIN_Q3C_FRAME_SHA256','PGEXTWIN_Q3C_OWNED_ROOT')) {
    if ([string]::IsNullOrWhiteSpace([Environment]::GetEnvironmentVariable($name))) { throw 'Q3C reviewed source frame and controls required' }
}
$sourceArgs=@('--root',$root,'--manifest',$sourceManifest,'--control-lock',$env:PGEXTWIN_Q3C_CONTROL_LOCK,'--control-lock-sha',$env:PGEXTWIN_Q3C_CONTROL_LOCK_SHA256)
$joinTool=Join-Path $root 'scripts/q3c-source-byte-join.py'
$joinArgs=@($sourceArgs)+@('--private-frame',$env:PGEXTWIN_Q3C_FRAME_PATH,'--private-frame-sha',$env:PGEXTWIN_Q3C_FRAME_SHA256,'--upstream',$UpstreamDir)
& python $joinTool before-generator @joinArgs
if ($LASTEXITCODE) { throw 'Q3C source controls and upstream bytes not bound' }
& python $sourceTool check-controls @sourceArgs
if ($LASTEXITCODE) { throw 'Q3C corresponding-source controls do not match this build route; no compilation or packaging' }
[void](Initialize-MsvcEnvironment -RequiredTools @('cl.exe','link.exe','dumpbin.exe'))
New-Item -ItemType Directory -Path $BuildOutputDir -Force | Out-Null
$work = [IO.Directory]::CreateTempSubdirectory('q3c-native-').FullName
try {
    $headPath = Join-Path $work 'q3c-version.h'
    [IO.File]::WriteAllText($headPath,'#define Q3C_VERSION "2.0.6"'+[char]10,[Text.Encoding]::ASCII)
    $defs=@('/nologo','/O2','/MD','/TC','/std:c17','/D__STDC_FORMAT_MACROS','/D_CRT_SECURE_NO_WARNINGS','/D_CRT_NONSTDC_NO_WARNINGS',"/FI$headPath","/I$UpstreamDir")
    $incDirs=@('include/server/port/win32_msvc','include/server/port/win32','include/server','include')
    $inc=@($incDirs | ForEach-Object { '/I'+(Join-Path $PgRoot $_) })
    Push-Location $work
    try {
        $generatorObjects=@(foreach($name in ('prepare','q3cube','q3c_poly')) {
            $source=Join-Path $UpstreamDir "$name.c"
            $object=Join-Path $work "prepare-$name.obj"
            & cl.exe @defs /DQ3C_STANDALONE /c $source "/Fo$object" | ForEach-Object { Write-Host $_ }
            if ($LASTEXITCODE -or -not (Test-Path -LiteralPath $object -PathType Leaf)) { throw "Q3C generator C compilation failed: $name" }
            $object
        })
        $generator=Join-Path $work 'prepare.exe'
        & link.exe /nologo /MACHINE:X64 "/OUT:$generator" @generatorObjects
        if ($LASTEXITCODE -or -not (Test-Path -LiteralPath $generator -PathType Leaf)) { throw 'Q3C generator link failed' }
        & $generator
        if ($LASTEXITCODE -or -not (Test-Path -LiteralPath 'dump.c' -PathType Leaf)) { throw 'Q3C data generation failed' }
        Rename-Item -LiteralPath 'dump.c' -NewName 'dump-raw.c'
        $dump=Join-Path $work 'dump.c'
        & python $sourceTool normalize @sourceArgs --raw (Join-Path $work 'dump-raw.c') --dump $dump
        if ($LASTEXITCODE) { throw 'Q3C generated source differs from pinned independent generator' }
        $native=Join-Path $work 'q3c.c'
        & python $sourceTool prepare-c @sourceArgs --upstream $UpstreamDir --native $native
        if ($LASTEXITCODE) { throw 'Q3C Windows export declarations differ' }
        $witnessDir=Join-Path $env:PGEXTWIN_Q3C_OWNED_ROOT 'q3c-generated'
        if (Test-Path -LiteralPath $witnessDir) { throw 'Q3C actual generated witness already exists' }
        [void][IO.Directory]::CreateDirectory($witnessDir)
        foreach ($generated in @($native,$dump,$headPath)) {
            [IO.File]::Copy($generated,(Join-Path $witnessDir ([IO.Path]::GetFileName($generated))),$false)
        }
        & python $joinTool checkpoint @joinArgs --owned-work $env:PGEXTWIN_Q3C_OWNED_ROOT --generated-dir $witnessDir --checkpoint (Join-Path $env:PGEXTWIN_Q3C_OWNED_ROOT 'q3c-checkpoint.json')
        if ($LASTEXITCODE) { throw 'Q3C compiler-input checkpoint mismatch' }
        $dump=Join-Path $witnessDir 'dump.c'
        $native=Join-Path $witnessDir 'q3c.c'
        $headPath=Join-Path $witnessDir 'q3c-version.h'
        $defs=@('/nologo','/O2','/MD','/TC','/std:c17','/D__STDC_FORMAT_MACROS','/D_CRT_SECURE_NO_WARNINGS','/D_CRT_NONSTDC_NO_WARNINGS',"/FI$headPath","/I$UpstreamDir")
        $objs=@(foreach($name in ('dump','q3c','q3c_poly','q3cube')) {
            $source=if($name -ceq 'dump') { $dump } elseif($name -ceq 'q3c') { $native } else { Join-Path $UpstreamDir "$name.c" }
            $object=Join-Path $work "$name.obj"
            & cl.exe @defs @inc /DWIN32 /DWIN32_NO_STATUS /D__WINDOWS__ /c $source "/Fo$object" | ForEach-Object { Write-Host $_ }
            if ($LASTEXITCODE -or -not (Test-Path -LiteralPath $object -PathType Leaf)) { throw "Q3C C compilation failed: $name" }
            $object
        })
        $def=Join-Path $work 'q3c.def'
        & python (Join-Path $root 'scripts/q3c-coff-def.py') --spec (Join-Path $PSScriptRoot 'exports.json') --def $def @objs
        if ($LASTEXITCODE) { throw 'Q3C actual COFF export verification failed' }
        $dll=Join-Path $BuildOutputDir 'q3c.dll'
        $pgLib=Join-Path $PgRoot 'lib/postgres.lib'
        if (-not (Test-Path -LiteralPath $pgLib -PathType Leaf)) { throw 'Missing PG x64 import library' }
        & link.exe /nologo /DLL /MACHINE:X64 "/OUT:$dll" "/DEF:$def" @objs $pgLib
        if ($LASTEXITCODE -or -not (Test-Path -LiteralPath $dll -PathType Leaf)) { throw 'Q3C native DLL link failed' }
        $exports=@((Get-Content -LiteralPath $def | Select-Object -Skip 2 | ForEach-Object { $_.Trim() }))
        $reported=(& dumpbin.exe /nologo /exports $dll) -join [Environment]::NewLine
        if ($LASTEXITCODE -or $exports.Count -ne 45) { throw 'Unexpected Q3C DLL export count' }
        foreach($entry in $exports) {
            if ($reported -cnotmatch ('(?m)\s'+[regex]::Escape($entry)+'\s*$')) { throw "Missing compiled SQL entry point: $entry" }
        }
        & python $sourceTool bundle @sourceArgs --upstream $UpstreamDir --dump $dump --native $native --version $headPath --zip (Join-Path $BuildOutputDir 'q3c-2.0.6-corresponding-source.zip')
        if ($LASTEXITCODE) { throw 'Q3C corresponding source could not be verified; no binary artifact' }
        Write-Host "Q3C_NATIVE_EXPORTS_OK version=2.0.6 sql=2.0.6 pg=$PostgreSqlMajor functions=22 required_exports=45"
    } finally { Pop-Location }
} finally { Remove-Item -LiteralPath $work -Recurse -Force }
