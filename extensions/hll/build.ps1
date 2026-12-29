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

$Name           = 'hll'
$ExpectedCommit = '2ea763a879b129101eccd7a48639f8da7fbe2354'
$ExpectedTree   = 'aa867eb71d5e3388f50bea624c1c633f34d1c0b5'
$Version        = '2.21'
$ControlVersion = '2.21'
$UpstreamRepo   = 'citusdata/postgresql-hll'
$LicenseSpdx    = 'Apache-2.0'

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
    'LICENSE'               = '59c03aadf376e7b52c75b1f8c0127cf19ff84f46'
    'hll.control'           = 'd8ccdf7dc5dbf5be62fcaf643158e6878688ed0c'
    'src/hll.c'             = 'efbb8245e71a4390b8d055876ff5f99a36ae3cda'
    'src/MurmurHash3.cpp'   = 'e6f80368dcbe6638e0832d04b9dc9b6cbed7293c'
    'include/MurmurHash3.h' = '1ad73f7374978418368663b3cc3941576d560341'
}
foreach ($rel in $expectedBlobs.Keys) {
    $blob = (& git -C $UpstreamDir hash-object -- $rel).Trim().ToLowerInvariant()
    Assert-LastExit "git hash-object $rel"
    if ($blob -cne $expectedBlobs[$rel]) {
        throw "Upstream file is not byte-exact: $rel blob=$blob expected=$($expectedBlobs[$rel])"
    }
}
Write-Host "Upstream LICENSE/source/control blobs byte-exact ($($expectedBlobs.Count)/$($expectedBlobs.Count))"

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

$control = Get-Content -LiteralPath (Join-Path $UpstreamDir 'hll.control') -Raw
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
$work = if ($CentralBuildOnly) { [IO.Directory]::CreateTempSubdirectory('hll-central-build-').FullName } else { Join-Path $tempRoot 'hll-work' }
if (-not $CentralBuildOnly -and (Test-Path -LiteralPath $work)) { Remove-Item -LiteralPath $work -Recurse -Force }
[void][IO.Directory]::CreateDirectory($work)
[void][IO.Directory]::CreateDirectory($DistDir)

# exports: Pg_magic_func plus every PG_FUNCTION_INFO_V1 symbol and its pg_finfo_
$sourceText = Get-Content -LiteralPath (Join-Path $UpstreamDir 'src\hll.c') -Raw
$funcNames = @([regex]::Matches($sourceText, 'PG_FUNCTION_INFO_V1\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)') |
    ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
if ($funcNames.Count -lt 40) { throw "Unexpectedly few PG_FUNCTION_INFO_V1 symbols: $($funcNames.Count)" }
$exports = @('Pg_magic_func') + @($funcNames | ForEach-Object { $_; "pg_finfo_$_" })
$defPath = Join-Path $work 'hll.def'
[IO.File]::WriteAllLines($defPath,
    [string[]](@('LIBRARY hll', 'EXPORTS') + @($exports | ForEach-Object { "    $_" })),
    [Text.Encoding]::ASCII)

$shimDir = Join-Path $PSScriptRoot 'windows-shim'
$compat  = Join-Path $shimDir 'windows-compat.h'
$dll     = Join-Path $work 'hll.dll'

$pgIncludes = @(
    (Join-Path $includedirServer 'port\win32_msvc'),
    (Join-Path $includedirServer 'port\win32'),
    $includedirServer,
    $includedir
)
# hll.c sees the shim dir first (byteswap.h + stdint-based MurmurHash3.h
# declarations); MurmurHash3.cpp is compiled against the upstream header.
$hllIncludes    = @($shimDir) + $pgIncludes + @((Join-Path $UpstreamDir 'include'))
$murmurIncludes = $pgIncludes + @((Join-Path $UpstreamDir 'include'))
$units = @(
    @{ Source = (Join-Path $UpstreamDir 'src\hll.c');          Obj = (Join-Path $work 'hll.obj');
       Includes = $hllIncludes;    Extra = "/std:c11 /FI`"$compat`"" },
    @{ Source = (Join-Path $UpstreamDir 'src\MurmurHash3.cpp'); Obj = (Join-Path $work 'MurmurHash3.obj');
       Includes = $murmurIncludes; Extra = '/EHsc' }
)

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vsPath = (& $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath).Trim()
Assert-LastExit 'vswhere'
if (-not $vsPath) { throw 'Visual Studio C++ tools not found' }
$vsDevCmd = Join-Path $vsPath 'Common7\Tools\VsDevCmd.bat'
Write-Host "VsDevCmd: $vsDevCmd"

$cmdLines = @(
    '@echo off',
    ('call "{0}" -arch=x64 -host_arch=x64 >nul' -f $vsDevCmd),
    'if errorlevel 1 exit /b %errorlevel%',
    'cl 2>&1 | findstr /C:"Version"'
)
foreach ($unit in $units) {
    $includeArgs = ($unit.Includes | ForEach-Object { '/I"' + $_ + '"' }) -join ' '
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

# ---- extension SQL files ----------------------------------------------------
# Upstream Makefile generates these from update/*.sql with cpp
# (-imacros pg_config.h). The only preprocessor use is IFPARALLEL in
# hll--2.14--2.15.sql, which expands to its argument for PG >= 10;
# reproduce exactly that expansion and copy every other file byte-exact.
$sqlNames = @(
    'hll--2.10.sql', 'hll--2.10--2.11.sql', 'hll--2.11--2.12.sql',
    'hll--2.12--2.13.sql', 'hll--2.13--2.14.sql', 'hll--2.14--2.15.sql',
    'hll--2.15--2.16.sql', 'hll--2.16--2.17.sql', 'hll--2.17--2.18.sql',
    'hll--2.18--2.19.sql', 'hll--2.19--2.20.sql', 'hll--2.20--2.21.sql'
)
$shareStage = Join-Path $work 'share-extension'
[void][IO.Directory]::CreateDirectory($shareStage)
Copy-Item -LiteralPath (Join-Path $UpstreamDir 'hll.control') -Destination $shareStage -Force
foreach ($sqlName in $sqlNames) {
    $srcSql = Join-Path $UpstreamDir "update\$sqlName"
    if (-not (Test-Path -LiteralPath $srcSql)) { throw "Upstream SQL missing: $srcSql" }
    $dstSql = Join-Path $shareStage $sqlName
    $raw = [IO.File]::ReadAllText($srcSql)
    if ($raw -match 'IFPARALLEL') {
        $lines = @($raw -split "`r?`n" | Where-Object { $_ -notmatch '^#' })
        $text = ($lines -join "`n")
        $text = $text.Replace('IFPARALLEL(PARALLEL SAFE)', 'PARALLEL SAFE')
        $text = $text -replace "(?m)^IFPARALLEL\(`r?`n", ''
        $text = $text -replace "(?m)^\)\s*$", ''
        if ($text -match 'IFPARALLEL' -or $text -match '(?m)^#') {
            throw "IFPARALLEL expansion incomplete for $sqlName"
        }
        [IO.File]::WriteAllText($dstSql, $text, [Text.UTF8Encoding]::new($false))
    } else {
        Copy-Item -LiteralPath $srcSql -Destination $dstSql -Force
    }
}

# In the central adapter mode the common Build owns install, independent smoke and packaging.
if ($CentralBuildOnly) {
    try {
        if ($PgMajor -notin @(18)) { throw 'Unsupported PostgreSQL major' }
        Copy-Item -LiteralPath $dll -Destination (Join-Path $DistDir 'hll.dll')
        Get-ChildItem -LiteralPath $shareStage -File | ForEach-Object {
            Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $DistDir $_.Name)
        }
        [void][IO.Directory]::CreateDirectory((Join-Path $DistDir 'licenses'))
        Copy-NormalizedText (Join-Path $PSScriptRoot 'licenses\THIRD-PARTY-NOTICES.md') (Join-Path $DistDir 'licenses\THIRD-PARTY-NOTICES.md')
        [ordered]@{productionBuildDefinition=$true;formalInclusion=$false;formalRedistribution=$false;pgMajor=$PgMajor;upstreamCommit=$head;upstreamTree=$tree;dllSha256=$dllHash;dllBytes=$dllSize;exportsVerified=$exports.Count;extensionSqlCount=$sqlNames.Count} |
            ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $DistDir 'hll-build.json') -Encoding utf8NoBOM
    } finally { Remove-Item -LiteralPath $work -Recurse -Force }
    return
}
