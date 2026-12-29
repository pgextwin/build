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

$ExpectedCommit = '707adfc7b96cac212f37bc30aea655df22a66c6f'
$ExpectedTree   = '42b115c459334314351cf2899531ff1260bed772'
$Version        = '1.11.0'
$ControlVersion = '1.11'

# ICU build-time archives pinned per ICU major. The EDB PostgreSQL
# Windows install bundles ICU DLLs in its bin directory (PG18: 77.1);
# the script detects that major and downloads the matching ICU4C
# archive for headers + import libraries only. The DLL
# links icuuc<major>.dll / icuin<major>.dll by name and resolves at
# runtime to the PostgreSQL-bundled copies. ICU binaries are not
# redistributed.
$IcuArchives = @{
    67 = @{ Version = '67.1'; Url = 'https://github.com/unicode-org/icu/releases/download/release-67-1/icu4c-67_1-Win64-MSVC2017.zip'; Sha256 = '11b883ba7d07bc690d96dc890315309793a76294b895e72680e1c58e8971c672' }
    71 = @{ Version = '71.1'; Url = 'https://github.com/unicode-org/icu/releases/download/release-71-1/icu4c-71_1-Win64-MSVC2019.zip'; Sha256 = 'ce33c94226155052220e7629ea27f00812b824b51be7ad73f9c9e6682fc2a511' }
    73 = @{ Version = '73.2'; Url = 'https://github.com/unicode-org/icu/releases/download/release-73-2/icu4c-73_2-Win64-MSVC2019.zip'; Sha256 = '27e3794025eac675ed5cff2921062baca547291dc5ad623aa36ebd5eadc54f77' }
    74 = @{ Version = '74.2'; Url = 'https://github.com/unicode-org/icu/releases/download/release-74-2/icu4c-74_2-Win64-MSVC2019.zip'; Sha256 = '7d86f7911ea16eabc1ab4f57c2904fa97dada16cad39fa0630edbfe457c35ae6' }
    76 = @{ Version = '76.1'; Url = 'https://github.com/unicode-org/icu/releases/download/release-76-1/icu4c-76_1-Win64-MSVC2022.zip'; Sha256 = 'bedba77dd1feca09e9ae9922109a285c0ecf46d09c80b65eae6eae63a4e155dc' }
    77 = @{ Version = '77.1'; Url = 'https://github.com/unicode-org/icu/releases/download/release-77-1/icu4c-77_1-Win64-MSVC2022.zip'; Sha256 = '6b62471ed2895959d6a85c64c58572ac677734547fe8383e6e3fd706a06dc3fa' }
    78 = @{ Version = '78.3'; Url = 'https://github.com/unicode-org/icu/releases/download/release-78.3/icu4c-78.3-Win64-MSVC2022.zip'; Sha256 = '446b671f9437227daa79e221d4521d75793f9ecd65ac44c06e34dd848f201ac2' }
}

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
    'LICENSE.md'            = '4565762e5b13db5dda93b639f201f75f60aeb377'
    'icu_ext.control'       = '859f2bdc5a76dc044cea8ef1d1c2c3a7e5f1b711'
    'icu_ext.c'             = 'ae34ce5518d2009fe46f39c64f41bb7256b0327f'
    'sql/icu_ext--1.3.sql'  = 'f74e0d09e864c812a10f73147943d2a225011802'
}
foreach ($rel in $expectedBlobs.Keys) {
    $blob = (& git -C $UpstreamDir hash-object -- $rel).Trim().ToLowerInvariant()
    Assert-LastExit "git hash-object $rel"
    if ($blob -cne $expectedBlobs[$rel]) {
        throw "Upstream file is not byte-exact: $rel blob=$blob expected=$($expectedBlobs[$rel])"
    }
}
Write-Host 'Upstream LICENSE/control/source/SQL blobs byte-exact (4/4)'

$control = Get-Content -LiteralPath (Join-Path $UpstreamDir 'icu_ext.control') -Raw
if ($control -cnotmatch "(?m)^default_version\s*=\s*'$ControlVersion'\s*$") {
    throw "Upstream control default_version is not $ControlVersion"
}
# Upstream installs sql/icu_*.sql (base 1.3 plus the upgrade chain to
# 1.11); CREATE EXTENSION follows the upgrade path to default_version.
$sqlFiles = @(Get-ChildItem -LiteralPath (Join-Path $UpstreamDir 'sql') -Filter 'icu_ext--*.sql' |
    Sort-Object Name)
if ($sqlFiles.Count -ne 14) { throw "Expected 14 upstream SQL files, got $($sqlFiles.Count)" }
Write-Host "Upstream SQL files: $($sqlFiles.Name -join ', ')"

# ---- PostgreSQL identity -------------------------------------------------
$pgConfig = Join-Path $PgRoot 'bin\pg_config.exe'
if (-not (Test-Path -LiteralPath $pgConfig)) { throw "pg_config not found: $pgConfig" }
$pgVersion = (& $pgConfig --version).Trim()
Assert-LastExit 'pg_config --version'
if ($pgVersion -notmatch "^PostgreSQL $PgMajor(\.|beta|rc)") {
    throw "Expected PostgreSQL $PgMajor, got: $pgVersion"
}
$includedirServer = (& $pgConfig --includedir-server).Trim()
$includedir       = (& $pgConfig --includedir).Trim()
$libdir           = (& $pgConfig --libdir).Trim()
$pkglibdir        = (& $pgConfig --pkglibdir).Trim()
$sharedir         = (& $pgConfig --sharedir).Trim()
$bindir           = (& $pgConfig --bindir).Trim()
Write-Host "PostgreSQL: $pgVersion"
Write-Host "pkglibdir=$pkglibdir sharedir=$sharedir libdir=$libdir bindir=$bindir"

# ---- PostgreSQL-bundled ICU detection ------------------------------------
$binDlls = @(Get-ChildItem -LiteralPath $bindir -Filter '*.dll' | ForEach-Object { $_.Name })
Write-Host "PostgreSQL bin DLLs: $($binDlls -join ', ')"
$libLibs = @(Get-ChildItem -LiteralPath $libdir -Filter '*.lib' -ErrorAction SilentlyContinue |
    ForEach-Object { $_.Name })
Write-Host "PostgreSQL lib import libraries: $($libLibs -join ', ')"
Write-Host "PostgreSQL include/unicode present: $(Test-Path -LiteralPath (Join-Path $includedir 'unicode\ucol.h'))"

$icuUc = @($binDlls | Where-Object { $_ -match '^icuuc(\d+)\.dll$' })
$icuIn = @($binDlls | Where-Object { $_ -match '^icuin(\d+)\.dll$' })
if ($icuUc.Count -ne 1 -or $icuIn.Count -ne 1) {
    throw "Expected exactly one icuuc<major>.dll and icuin<major>.dll in $bindir, got uc=$($icuUc -join ',') in=$($icuIn -join ',')"
}
$bundledIcuMajor = [int]([regex]::Match($icuUc[0], '^icuuc(\d+)\.dll$').Groups[1].Value)
$bundledIcuInMajor = [int]([regex]::Match($icuIn[0], '^icuin(\d+)\.dll$').Groups[1].Value)
Write-Host "PostgreSQL-bundled ICU: $($icuUc[0]) / $($icuIn[0]) (major $bundledIcuMajor)"
if ($bundledIcuMajor -ne $bundledIcuInMajor) {
    throw "PostgreSQL-bundled ICU majors differ: icuuc $bundledIcuMajor vs icuin $bundledIcuInMajor"
}
if (-not $IcuArchives.ContainsKey($bundledIcuMajor)) {
    throw "No pinned ICU4C build-time archive for PostgreSQL-bundled ICU major $bundledIcuMajor; pin it in build.ps1 first"
}
$IcuMajor = $bundledIcuMajor
$IcuVersion = $IcuArchives[$IcuMajor].Version
$IcuArchiveUrl = $IcuArchives[$IcuMajor].Url
$IcuArchiveSha256 = $IcuArchives[$IcuMajor].Sha256

$work = if ($CentralBuildOnly) { [IO.Directory]::CreateTempSubdirectory('icu-ext-central-build-').FullName } else { Join-Path $env:RUNNER_TEMP 'icu_ext-work' }
if (-not $CentralBuildOnly -and (Test-Path -LiteralPath $work)) { Remove-Item -LiteralPath $work -Recurse -Force }
[void][IO.Directory]::CreateDirectory($work)
[void][IO.Directory]::CreateDirectory($DistDir)

try {
# ---- ICU headers + import libraries (build time only) --------------------
$icuZip = Join-Path $work 'icu4c.zip'
Invoke-WebRequest -Uri $IcuArchiveUrl -OutFile $icuZip -UseBasicParsing
$icuZipHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $icuZip).Hash.ToLowerInvariant()
if ($icuZipHash -cne $IcuArchiveSha256) {
    throw "ICU archive SHA-256 mismatch: $icuZipHash expected $IcuArchiveSha256"
}
$icuDir = Join-Path $work 'icu4c'
Expand-Archive -LiteralPath $icuZip -DestinationPath $icuDir -Force
$icuInclude = Join-Path $icuDir 'include'
$icuUcLib = Join-Path $icuDir 'lib64\icuuc.lib'
$icuInLib = Join-Path $icuDir 'lib64\icuin.lib'
foreach ($p in @((Join-Path $icuInclude 'unicode\ucol.h'), $icuUcLib, $icuInLib)) {
    if (-not (Test-Path -LiteralPath $p)) { throw "ICU archive missing expected file: $p" }
}
Write-Host "ICU $IcuVersion headers/import libraries ready (archive sha256 verified)"

# ---- MSVC build of the unmodified upstream sources -----------------------
# Source list from the upstream Makefile OBJS.
$sources = @('icu_ext.c', 'icu_break.c', 'icu_num.c', 'icu_spoof.c',
             'icu_transform.c', 'icu_search.c', 'icu_normalize.c',
             'icu_date.c', 'icu_timestamptz.c', 'icu_interval.c')
foreach ($src in $sources) {
    if (-not (Test-Path -LiteralPath (Join-Path $UpstreamDir $src))) {
        throw "Upstream source missing: $src"
    }
}

# Export list derived from the upstream PG_FUNCTION_INFO_V1 declarations.
$functionNames = @()
foreach ($src in $sources) {
    $text = Get-Content -LiteralPath (Join-Path $UpstreamDir $src) -Raw
    foreach ($m in [regex]::Matches($text, 'PG_FUNCTION_INFO_V1\((\w+)\)')) {
        $functionNames += $m.Groups[1].Value
    }
}
$functionNames = @($functionNames | Sort-Object -Unique)
if ($functionNames.Count -ne 59) {
    throw "Expected 59 PG_FUNCTION_INFO_V1 functions, got $($functionNames.Count)"
}
$exports = @('Pg_magic_func') + @($functionNames | ForEach-Object { $_; "pg_finfo_$_" })
$defPath = Join-Path $work 'icu_ext.def'
[IO.File]::WriteAllLines($defPath,
    [string[]](@('LIBRARY icu_ext', 'EXPORTS') + @($exports | ForEach-Object { "    $_" })),
    [Text.Encoding]::ASCII)

$dll = Join-Path $work 'icu_ext.dll'
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vsPath = (& $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath).Trim()
Assert-LastExit 'vswhere'
if (-not $vsPath) { throw 'Visual Studio C++ tools not found' }
$vsDevCmd = Join-Path $vsPath 'Common7\Tools\VsDevCmd.bat'
Write-Host "VsDevCmd: $vsDevCmd"

$includeFlags = @(
    (Join-Path $includedirServer 'port\win32_msvc'),
    (Join-Path $includedirServer 'port\win32'),
    $includedirServer,
    $includedir,
    $icuInclude,
    $UpstreamDir
) | ForEach-Object { '/I"{0}"' -f $_ }
# PostgreSQL 19 headers use C11 _Noreturn/alignas; MSVC needs /std:c11.
$cStandard = if ($PgMajor -ge 19) { '/std:c11 ' } else { '' }
$cmdLines = @(
    '@echo off',
    ('call "{0}" -arch=x64 -host_arch=x64 >nul' -f $vsDevCmd),
    'if errorlevel 1 exit /b %errorlevel%',
    'cl 2>&1 | findstr /C:"Version"'
)
$objPaths = @()
foreach ($src in $sources) {
    $obj = Join-Path $work ([IO.Path]::GetFileNameWithoutExtension($src) + '.obj')
    $objPaths += $obj
    $cmdLines += ('cl /nologo /O2 /MD ' + $cStandard + '/DWIN32 /DWIN32_NO_STATUS /D__WINDOWS__ /D_CRT_SECURE_NO_WARNINGS /D_CRT_NONSTDC_NO_WARNINGS /FI"{0}" {1} /c "{2}" /Fo"{3}"' -f
        (Join-Path $PSScriptRoot 'compat\windows-compat.h'),
        ($includeFlags -join ' '), (Join-Path $UpstreamDir $src), $obj)
    $cmdLines += 'if errorlevel 1 exit /b %errorlevel%'
}
$cmdLines += ('link /nologo /DLL /MACHINE:X64 /OUT:"{0}" /DEF:"{1}" {2} "{3}" "{4}" "{5}"' -f
    $dll, $defPath,
    (($objPaths | ForEach-Object { '"{0}"' -f $_ }) -join ' '),
    (Join-Path $libdir 'postgres.lib'), $icuUcLib, $icuInLib)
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
foreach ($dep in @("icuuc$IcuMajor.dll", "icuin$IcuMajor.dll")) {
    if ($dumpText -notmatch [regex]::Escape($dep)) {
        throw "DLL does not depend on PostgreSQL-bundled $dep"
    }
    if (-not (Test-Path -LiteralPath (Join-Path $bindir $dep))) {
        throw "Runtime dependency $dep not present in PostgreSQL bin directory"
    }
}
$dllHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $dll).Hash.ToLowerInvariant()
$dllSize = (Get-Item -LiteralPath $dll).Length
Write-Host "DLL built: $dllSize bytes sha256=$dllHash; $($exports.Count) exports verified; depends on icuuc$IcuMajor.dll/icuin$IcuMajor.dll (PostgreSQL-bundled)"

$notice = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'licenses\NOTICE.md'), [Text.UTF8Encoding]::new($false))
$thirdParty = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'licenses\THIRD-PARTY-NOTICES.md'), [Text.UTF8Encoding]::new($false))


# In the central adapter mode the common Build owns install, independent smoke and packaging.
if ($CentralBuildOnly) {
    if ($PgMajor -ne 18 -or $IcuMajor -ne 77 -or $IcuVersion -cne '77.1') { throw 'Central PG18/ICU77.1 only' }
    $fixedLicense = Join-Path $icuDir 'LICENSE'
    $repoLicense = Join-Path $PSScriptRoot 'licenses\ICU-LICENSE.txt'
    $licenseSha = (Get-FileHash -LiteralPath $fixedLicense -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($licenseSha -cne (Get-FileHash -LiteralPath $repoLicense -Algorithm SHA256).Hash.ToLowerInvariant() -or $licenseSha -cne 'de8a5576714c2308536eb4f1cc7908acf189bc46095ebc6df134341a6ff21e24') {
        throw 'Pinned ICU archive license differs from historical exact bytes'
    }
    Copy-Item -LiteralPath $dll -Destination (Join-Path $DistDir 'icu_ext.dll')
    Copy-Item -LiteralPath (Join-Path $UpstreamDir 'icu_ext.control') -Destination $DistDir
    foreach ($sql in $sqlFiles) { Copy-Item -LiteralPath $sql.FullName -Destination $DistDir }
    [void][IO.Directory]::CreateDirectory((Join-Path $DistDir 'licenses'))
    Copy-Item -LiteralPath $fixedLicense -Destination (Join-Path $DistDir 'licenses\ICU-LICENSE.txt')
    # Preserve actual Windows PG18 prior notice bytes, independent of checkout EOL.
    $crlf = [string][char]13 + [char]10
    [IO.File]::WriteAllText((Join-Path $DistDir 'licenses\NOTICE.md'), ($notice -replace '\r?\n', $crlf), [Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText((Join-Path $DistDir 'licenses\THIRD-PARTY-NOTICES.md'), ($thirdParty -replace '\r?\n', $crlf), [Text.UTF8Encoding]::new($false))
    [ordered]@{productionBuildDefinition=$true;formalInclusion=$false;formalRedistribution=$false;pgMajor=$PgMajor;upstreamCommit=$head;upstreamTree=$tree;dllSha256=$dllHash;dllBytes=$dllSize;exportsVerified=$exports.Count;extensionSqlCount=$sqlFiles.Count;icuMajor=$IcuMajor;icuBuildTimeVersion=$IcuVersion;icuArchiveSha256=$icuZipHash;icuArchiveBytes=(Get-Item -LiteralPath $icuZip).Length;icuLicenseSha256=$licenseSha;runtimeDlls=@($icuUc[0],$icuIn[0]);icuRedistributed=$false} |
        ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $DistDir 'icu_ext-build.json') -Encoding utf8NoBOM
    return
}
} finally {
    if ($CentralBuildOnly -and (Test-Path -LiteralPath $work)) { Remove-Item -LiteralPath $work -Recurse -Force }
}
