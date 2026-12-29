[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$PgRoot,
    [Parameter(Mandatory = $true)][string]$UpstreamDir,
    [Parameter(Mandatory = $true)][string]$DistDir,
    [int]$PgMajor = 18,
    [Parameter(Mandatory = $true)][switch]$CentralBuildOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Name           = 'pg_hashids'
$ExpectedCommit = '16907249ccbc300b31c89c3eccd6042c5674505f'
$ExpectedTree   = '2a9ba6f7d1737f978efe01845e77ba78a76ee946'
$Version        = '1.2.1'
$ControlVersion = '1.2.1'
$UpstreamRepo   = 'iCyberon/pg_hashids'
$LicenseSpdx    = 'MIT'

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

$expectedBlobs = [ordered]@{
    'LICENSE'                 = 'ca201017880e1548752e7d4a41ca40c65cbc7512'
    'pg_hashids.control'      = '3311cfa73b3d2619af5b5161d0260eb67fe43607'
    'pg_hashids.c'            = '5588f2be77ff57189be5f69b80c58e17c75a825c'
    'hashids.c'               = 'bd368549158586aee153ac5f45f14425b8712efc'
    'hashids.h'               = '6b2c59674f47e144ee15cdfaa241ab6944d95ce9'
    'pg_hashids--1.2.1.sql'   = '9d6249e778c288c1b4e46ee19ec34b3a3c9bbbb1'
}
foreach ($rel in $expectedBlobs.Keys) {
    $blob = (& git -C $UpstreamDir hash-object -- $rel).Trim().ToLowerInvariant()
    Assert-LastExit "git hash-object $rel"
    if ($blob -cne $expectedBlobs[$rel]) {
        throw "Upstream file is not byte-exact: $rel blob=$blob expected=$($expectedBlobs[$rel])"
    }
}
Write-Host "Upstream LICENSE/source/control/SQL blobs byte-exact ($($expectedBlobs.Count)/$($expectedBlobs.Count))"

# Repository copy of the upstream license must be identical. The staging
# checkout may have CRLF working-tree line endings (autocrlf is disabled
# only after that checkout), so compare with line endings normalized; the
# git blob itself is verified byte-exact against upstream above, and the
# ZIP receives the upstream LICENSE file directly.
function Get-NormalizedTextHash([string]$Path) {
    $text = [IO.File]::ReadAllText($Path) -replace "`r`n", "`n"
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes($text)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-', '') }
    finally { $sha.Dispose() }
}
function Copy-NormalizedText([string]$Source, [string]$Destination) {
    $text = [IO.File]::ReadAllText($Source) -replace "`r`n", "`n"
    [IO.File]::WriteAllText($Destination, $text, [Text.UTF8Encoding]::new($false))
}
$repoLicenseHash = Get-NormalizedTextHash (Join-Path $PSScriptRoot 'licenses\LICENSE')
$upstreamLicenseHash = Get-NormalizedTextHash (Join-Path $UpstreamDir 'LICENSE')
if ($repoLicenseHash -cne $upstreamLicenseHash) { throw 'licenses/LICENSE differs from upstream LICENSE' }

$control = Get-Content -LiteralPath (Join-Path $UpstreamDir 'pg_hashids.control') -Raw
if ($control -cnotmatch "(?m)^default_version\s*=\s*'$ControlVersion'\s*$") {
    throw "Upstream control default_version is not $ControlVersion"
}

# ---- PostgreSQL identity --------------------------------------------------
$pgConfig = Join-Path $PgRoot 'bin\pg_config.exe'
if (-not (Test-Path -LiteralPath $pgConfig)) { throw "pg_config not found: $pgConfig" }
$pgVersion = (& $pgConfig --version).Trim()
Assert-LastExit 'pg_config --version'
if ($pgVersion -notmatch "^PostgreSQL $PgMajor\.") { throw "Expected PostgreSQL $PgMajor, got: $pgVersion" }
$includedirServer = (& $pgConfig --includedir-server).Trim()
$includedir       = (& $pgConfig --includedir).Trim()
$libdir           = (& $pgConfig --libdir).Trim()
$pkglibdir        = (& $pgConfig --pkglibdir).Trim()
$sharedir         = (& $pgConfig --sharedir).Trim()
$bindir           = (& $pgConfig --bindir).Trim()
Write-Host "PostgreSQL: $pgVersion"
Write-Host "pkglibdir=$pkglibdir sharedir=$sharedir libdir=$libdir"

# ---- MSVC build of the unmodified upstream source -------------------------
$tempRoot = $env:RUNNER_TEMP
if (-not $tempRoot) { $tempRoot = $env:TEMP }
$work = if ($CentralBuildOnly) { [IO.Directory]::CreateTempSubdirectory('pg-hashids-central-build-').FullName } else { Join-Path $tempRoot 'pg_hashids-work' }
if (-not $CentralBuildOnly -and (Test-Path -LiteralPath $work)) { Remove-Item -LiteralPath $work -Recurse -Force }
[void][IO.Directory]::CreateDirectory($work)
[void][IO.Directory]::CreateDirectory($DistDir)

try {
# exports: Pg_magic_func plus every PG_FUNCTION_INFO_V1 symbol and its pg_finfo_
$sourceText = Get-Content -LiteralPath (Join-Path $UpstreamDir 'pg_hashids.c') -Raw
$funcNames = @([regex]::Matches($sourceText, 'PG_FUNCTION_INFO_V1\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)') |
    ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
if ($funcNames.Count -ne 4) { throw "Unexpected PG_FUNCTION_INFO_V1 symbol count: $($funcNames.Count)" }
$exports = @('Pg_magic_func') + @($funcNames | ForEach-Object { $_; "pg_finfo_$_" })
$defPath = Join-Path $work 'pg_hashids.def'
[IO.File]::WriteAllLines($defPath,
    [string[]](@('LIBRARY pg_hashids', 'EXPORTS') + @($exports | ForEach-Object { "    $_" })),
    [Text.Encoding]::ASCII)

$dll = Join-Path $work 'pg_hashids.dll'
$includes = @(
    (Join-Path $includedirServer 'port\win32_msvc'),
    (Join-Path $includedirServer 'port\win32'),
    $includedirServer,
    $includedir,
    $UpstreamDir
)
$compat = Join-Path $PSScriptRoot 'windows-compat.h'
$hashidsCompat = Join-Path $PSScriptRoot 'hashids-compat.h'
# Build-time patch on a copy (upstream tree stays byte-exact): id_encode and
# id_encode_array allocate palloc(bytes_encoded) and then SET_VARSIZE to
# bytes_encoded + VARHDRSZ and write that many bytes, overflowing the
# allocation by VARHDRSZ. On Windows this corrupts the heap and breaks
# salted encode/decode round trips. Allocate the full varlena size.
$patchedSource = Join-Path $work 'pg_hashids.c'
$sourceCopy = [IO.File]::ReadAllText((Join-Path $UpstreamDir 'pg_hashids.c'))
$allocCount = ([regex]::Matches($sourceCopy, [regex]::Escape('palloc( bytes_encoded )'))).Count
if ($allocCount -ne 2) { throw "Expected 2 undersized palloc sites, found $allocCount" }
$sourceCopy = $sourceCopy.Replace('palloc( bytes_encoded )', 'palloc( bytes_encoded + VARHDRSZ )')
[IO.File]::WriteAllText($patchedSource, $sourceCopy, [Text.UTF8Encoding]::new($false))
Write-Host 'Applied build-time palloc size patch to a copy of pg_hashids.c (2 sites)'
$units = @(
    @{ Source = $patchedSource; Obj = (Join-Path $work 'pg_hashids.obj');
       Extra = "/std:c11 /FI`"$compat`"" },
    @{ Source = (Join-Path $UpstreamDir 'hashids.c');    Obj = (Join-Path $work 'hashids.obj');
       Extra = "/std:c11 /FI`"$hashidsCompat`"" }
)

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vsPath = (& $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath).Trim()
Assert-LastExit 'vswhere'
if (-not $vsPath) { throw 'Visual Studio C++ tools not found' }
$vsDevCmd = Join-Path $vsPath 'Common7\Tools\VsDevCmd.bat'
Write-Host "VsDevCmd: $vsDevCmd"

$includeArgs = ($includes | ForEach-Object { '/I"' + $_ + '"' }) -join ' '
$cmdLines = @(
    '@echo off',
    ('call "{0}" -arch=x64 -host_arch=x64 >nul' -f $vsDevCmd),
    'if errorlevel 1 exit /b %errorlevel%',
    'cl 2>&1 | findstr /C:"Version"'
)
foreach ($unit in $units) {
    $cmdLines += ('cl /nologo /O2 /MD /DWIN32 /DWIN32_NO_STATUS /D__WINDOWS__ /D_CRT_SECURE_NO_WARNINGS /D_CRT_NONSTDC_NO_WARNINGS {0} {1} /c "{2}" /Fo"{3}"' -f
        $unit.Extra, $includeArgs, $unit.Source, $unit.Obj)
    $cmdLines += 'if errorlevel 1 exit /b %errorlevel%'
}
$objArgs = ($units | ForEach-Object { '"' + $_.Obj + '"' }) -join ' '
$cmdLines += ('link /nologo /DLL /MACHINE:X64 /OUT:"{0}" /DEF:"{1}" {2} "{3}"' -f
    $dll, $defPath, $objArgs, (Join-Path $libdir 'postgres.lib'))
$cmdLines += 'if errorlevel 1 exit /b %errorlevel%'
$cmdLines += ('dumpbin /nologo /exports "{0}"' -f $dll)
$cmdLines += 'if errorlevel 1 exit /b %errorlevel%'
$cmdLines += ('dumpbin /nologo /dependents "{0}"' -f $dll)
$cmdLines += 'if errorlevel 1 exit /b %errorlevel%'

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

# ---- extension SQL files (upstream Makefile DATA list, byte-exact) ----------
$sqlNames = @(
    'pg_hashids--1.2.1.sql', 'pg_hashids--1.2.sql',
    'pg_hashids--1.1--1.2.sql', 'pg_hashids--1.0--1.1.sql'
)
$shareStage = Join-Path $work 'share-extension'
[void][IO.Directory]::CreateDirectory($shareStage)
Copy-Item -LiteralPath (Join-Path $UpstreamDir 'pg_hashids.control') -Destination $shareStage -Force
foreach ($sqlName in $sqlNames) {
    $srcSql = Join-Path $UpstreamDir $sqlName
    if (-not (Test-Path -LiteralPath $srcSql)) { throw "Upstream SQL missing: $srcSql" }
    Copy-Item -LiteralPath $srcSql -Destination $shareStage -Force
}

# In the central adapter mode the common Build owns install, independent smoke and packaging.
if ($CentralBuildOnly) {
    if ($PgMajor -notin @(18)) { throw 'Unsupported PostgreSQL major' }
    Copy-Item -LiteralPath $dll -Destination (Join-Path $DistDir 'pg_hashids.dll')
    Get-ChildItem -LiteralPath $shareStage -File | ForEach-Object {
        Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $DistDir $_.Name)
    }
    [void][IO.Directory]::CreateDirectory((Join-Path $DistDir 'licenses'))
    Copy-NormalizedText (Join-Path $PSScriptRoot 'licenses\hashids.c-LICENSE') (Join-Path $DistDir 'licenses\hashids.c-LICENSE')
    Copy-NormalizedText (Join-Path $PSScriptRoot 'licenses\THIRD-PARTY-NOTICES.md') (Join-Path $DistDir 'licenses\THIRD-PARTY-NOTICES.md')
    [ordered]@{productionBuildDefinition=$true;formalInclusion=$false;formalRedistribution=$false;pgMajor=$PgMajor;upstreamCommit=$head;upstreamTree=$tree;dllSha256=$dllHash;dllBytes=$dllSize;exportsVerified=$exports.Count;extensionSqlCount=$sqlNames.Count} |
        ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $DistDir 'pg_hashids-build.json') -Encoding utf8NoBOM
    return
}
} finally {
    if ($CentralBuildOnly -and (Test-Path -LiteralPath $work)) {
        Remove-Item -LiteralPath $work -Recurse -Force
    }
}
