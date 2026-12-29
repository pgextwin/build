[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$PgRoot,
    [Parameter(Mandatory = $true)][string]$UpstreamDir,
    [Parameter(Mandatory = $true)][string]$BuildOutputDir,
    [Parameter(Mandatory = $true)][ValidateSet(15, 16, 17, 18, 19)][int]$PostgreSqlMajor
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ExpectedCommit = 'a1632a27e8de149c5bad4a40e11d0c4a8db41804'
$ExpectedTree   = '1a6d44954a01b37cf101ae681d62008bb20b511c'
$Version        = '1.8.0'
$ControlVersion = '1.8'

function Assert-LastExit([string]$What) {
    if ($LASTEXITCODE -ne 0) { throw "$What failed with exit code $LASTEXITCODE" }
}

# ---- pinned upstream identity -------------------------------------------
$head = (& git -C $UpstreamDir rev-parse HEAD).Trim().ToLowerInvariant()
Assert-LastExit 'git rev-parse HEAD'
$tree = (& git -C $UpstreamDir rev-parse 'HEAD^{tree}').Trim().ToLowerInvariant()
Assert-LastExit 'git rev-parse HEAD^{tree}'
if ($head -cne $ExpectedCommit) { throw "Upstream commit mismatch: $head" }
if ($tree -cne $ExpectedTree)   { throw "Upstream tree mismatch: $tree" }
$dirty = @(& git -C $UpstreamDir status --porcelain)
Assert-LastExit 'git status'
if ($dirty.Count -ne 0) { throw "Upstream tree is dirty: $($dirty -join '; ')" }

# byte-exactness of the files that enter the binary/source ZIPs
# (guards against CRLF conversion on the Windows runner)
$expectedBlobs = [ordered]@{
    'LICENSE'                = 'a612ad9813b006ce81d1ee438dd784da99a54007'
    'pg_uuidv7.c'            = '9593999d6fae35ea3aff959e4c7742ef60442b7c'
    'pg_uuidv7.control'      = '0b129591d162deee25384b91f81582cab5ece80b'
    'sql/pg_uuidv7--1.8.sql' = '9a553cb86a18f4db519c7d417e2d642ae6953591'
}
foreach ($rel in $expectedBlobs.Keys) {
    $blob = (& git -C $UpstreamDir hash-object --no-filters -- $rel).Trim().ToLowerInvariant()
    Assert-LastExit "git hash-object $rel"
    if ($blob -cne $expectedBlobs[$rel]) {
        throw "Upstream file is not byte-exact: $rel blob=$blob expected=$($expectedBlobs[$rel])"
    }
}
Write-Host 'Upstream LICENSE/source/control/SQL blobs byte-exact (4/4)'

$control = Get-Content -LiteralPath (Join-Path $UpstreamDir 'pg_uuidv7.control') -Raw
if ($control -cnotmatch "(?m)^default_version\s*=\s*'$ControlVersion'\s*$") {
    throw 'Upstream control default_version is not 1.8'
}

# ---- PostgreSQL major identity ------------------------------------------
$pgConfig = Join-Path $PgRoot 'bin\pg_config.exe'
if (-not (Test-Path -LiteralPath $pgConfig)) { throw "pg_config not found: $pgConfig" }
$pgVersion = (& $pgConfig --version).Trim()
Assert-LastExit 'pg_config --version'
if ($pgVersion -notmatch ('^PostgreSQL ' + $PostgreSqlMajor + '\.')) { throw "Expected PostgreSQL $PostgreSqlMajor, got: $pgVersion" }
$includedirServer = (& $pgConfig --includedir-server).Trim()
$includedir       = (& $pgConfig --includedir).Trim()
$libdir           = (& $pgConfig --libdir).Trim()
$pkglibdir        = (& $pgConfig --pkglibdir).Trim()
$sharedir         = (& $pgConfig --sharedir).Trim()
$bindir           = (& $pgConfig --bindir).Trim()
Write-Host "PostgreSQL: $pgVersion"
Write-Host "pkglibdir=$pkglibdir sharedir=$sharedir libdir=$libdir"

# ---- MSVC build of the unmodified upstream source ------------------------
$work = $BuildOutputDir
[void][IO.Directory]::CreateDirectory($work)

$exports = @(
    'Pg_magic_func',
    'uuid_generate_v7', 'pg_finfo_uuid_generate_v7',
    'uuid_v7_to_timestamptz', 'pg_finfo_uuid_v7_to_timestamptz',
    'uuid_v7_to_timestamp', 'pg_finfo_uuid_v7_to_timestamp',
    'uuid_timestamptz_to_v7', 'pg_finfo_uuid_timestamptz_to_v7',
    'uuid_timestamp_to_v7', 'pg_finfo_uuid_timestamp_to_v7'
)
$defPath = Join-Path $work 'pg_uuidv7.def'
[IO.File]::WriteAllLines($defPath,
    [string[]](@('LIBRARY pg_uuidv7', 'EXPORTS') + @($exports | ForEach-Object { "    $_" })),
    [Text.Encoding]::ASCII)

$shim = Join-Path $PSScriptRoot 'windows-clock-shim.h'
$obj  = Join-Path $work 'pg_uuidv7.obj'
$dll  = Join-Path $work 'pg_uuidv7.dll'

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vsPath = (& $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath).Trim()
Assert-LastExit 'vswhere'
if (-not $vsPath) { throw 'Visual Studio C++ tools not found' }
$vsDevCmd = Join-Path $vsPath 'Common7\Tools\VsDevCmd.bat'
Write-Host "VsDevCmd: $vsDevCmd"

$clPrefix = if ($PostgreSqlMajor -ge 19) { 'cl /nologo /std:c11 ' } else { 'cl /nologo ' }
$cmdLines = @(
    '@echo off',
    ('call "{0}" -arch=x64 -host_arch=x64 >nul' -f $vsDevCmd),
    'if errorlevel 1 exit /b %errorlevel%',
    'cl 2>&1 | findstr /C:"Version"',
    ($clPrefix + '/O2 /MD /DWIN32 /DWIN32_NO_STATUS /D__WINDOWS__ /D_CRT_SECURE_NO_WARNINGS /D_CRT_NONSTDC_NO_WARNINGS /FI"{0}" /I"{1}" /I"{2}" /I"{3}" /I"{4}" /I"{5}" /c "{6}" /Fo"{7}"' -f
        $shim,
        (Join-Path $includedirServer 'port\win32_msvc'),
        (Join-Path $includedirServer 'port\win32'),
        $includedirServer,
        $includedir,
        $UpstreamDir,
        (Join-Path $UpstreamDir 'pg_uuidv7.c'),
        $obj),
    'if errorlevel 1 exit /b %errorlevel%',
    ('link /nologo /DLL /MACHINE:X64 /OUT:"{0}" /DEF:"{1}" "{2}" "{3}"' -f
        $dll, $defPath, $obj, (Join-Path $libdir 'postgres.lib')),
    'if errorlevel 1 exit /b %errorlevel%',
    ('dumpbin /nologo /exports "{0}"' -f $dll),
    'if errorlevel 1 exit /b %errorlevel%',
    ('dumpbin /nologo /dependents "{0}"' -f $dll),
    'if errorlevel 1 exit /b %errorlevel%'
)
$cmdPath = Join-Path $work 'build.cmd'
[IO.File]::WriteAllLines($cmdPath, [string[]]$cmdLines, [Text.Encoding]::ASCII)
$buildOutput = @(& cmd.exe /d /c $cmdPath 2>&1)
$buildExit = $LASTEXITCODE
$buildOutput | ForEach-Object { Write-Host $_ }
if ($buildExit -ne 0 -or -not (Test-Path -LiteralPath $dll)) {
    throw "MSVC build failed with exit code $buildExit"
}
$dumpText = $buildOutput -join "`n"
foreach ($symbol in $exports) {
    if ($dumpText -notmatch ('(?m)\s' + [regex]::Escape($symbol) + '\s*$')) {
        throw "Required DLL export missing: $symbol"
    }
}
$dllHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $dll).Hash.ToLowerInvariant()
$dllSize = (Get-Item -LiteralPath $dll).Length
Write-Host "DLL built: $dllSize bytes sha256=$dllHash; $($exports.Count) exports verified"

# MPL corresponding-source output consumed by the existing central package map.
& python (Join-Path $PSScriptRoot 'build-source-bundle.py') --upstream $UpstreamDir --extension-root $PSScriptRoot --output (Join-Path $BuildOutputDir "pg_uuidv7-$Version-corresponding-source.zip")
Assert-LastExit 'MPL corresponding source ZIP'
