[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$PgRoot,
    [Parameter(Mandatory = $true)][string]$UpstreamDir,
    [Parameter(Mandatory = $true)][string]$BuildOutputDir,
    [Parameter(Mandatory = $true)][ValidateSet(15,16,17,18,19)][int]$PostgreSqlMajor
)
$PgMajor = $PostgreSqlMajor

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)

$Name                  = 'pg_jieba'
$ExpectedCommit        = '8120aaf1f7ef70c0efbcdf22f0c9884141ad8b8b'
$ExpectedTree          = 'ca729479bf113976ca9636dfc66fc3006b29b3cb'
$ExpectedSubmoduleHead = '45809955f5a345886ec3d49cbed3ec68ced70b1c'
$ExpectedSubmoduleTree = '3ee1270de4391f34238f82ce1920d5dbf642cebe'
$Version               = '2.0.1'
$ControlVersion        = '1.1.0'
$UpstreamRepo          = 'jaiminpan/pg_jieba'
$SubmoduleRepo         = 'yanyiwu/cppjieba'
$LicenseSpdx           = 'BSD-3-Clause'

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
    '.gitmodules'             = 'fc886d57ca2bf3753ab8dc4d17fd2e4dad19f38a'
    'CMakeLists.txt'          = 'b48052bf24ef3119876b05e29e68f4eb16595bbf'
    'LICENSE'                 = '61d60f8999dbfb02b790c25c5248543abf749746'
    'pg_jieba.control'        = '590239984dd7465808a8c19004bc7b0f58730701'
    'pg_jieba.cpp'            = '24c513e11ce60fb878f4e1b89fadb4b23950064e'
    'pg_jieba.sql'            = '4da824c757d2a965a82046000afd94b06f960729'
    'pg_jieba--unpackaged.sql'= '8fe5d699dd2a299ade911ee019ae233162b671bb'
}
foreach ($rel in $expectedBlobs.Keys) {
    $blob = (& git -C $UpstreamDir hash-object -- $rel).Trim().ToLowerInvariant()
    Assert-LastExit "git hash-object $rel"
    if ($blob -cne $expectedBlobs[$rel]) {
        throw "Upstream file is not byte-exact: $rel blob=$blob expected=$($expectedBlobs[$rel])"
    }
}
Write-Host "Upstream pg_jieba LICENSE/source/control/SQL blobs byte-exact ($($expectedBlobs.Count)/$($expectedBlobs.Count))"

# ---- pinned libjieba submodule identity ---------------------------------
$subDir = Join-Path $UpstreamDir 'libjieba'
if (-not (Test-Path -LiteralPath (Join-Path $subDir 'include\cppjieba\Jieba.hpp'))) {
    throw "libjieba submodule not checked out: $subDir"
}
$gitlinkLine = (& git -C $UpstreamDir ls-tree HEAD -- libjieba).Trim()
Assert-LastExit 'git ls-tree HEAD libjieba'
if ($gitlinkLine -notmatch "^160000 commit $ExpectedSubmoduleHead\s+libjieba$") {
    throw "Upstream gitlink mismatch for libjieba: $gitlinkLine"
}
$subHead = (& git -C $subDir rev-parse HEAD).Trim().ToLowerInvariant()
Assert-LastExit 'git -C libjieba rev-parse HEAD'
$subTree = (& git -C $subDir rev-parse 'HEAD^{tree}').Trim().ToLowerInvariant()
Assert-LastExit 'git -C libjieba rev-parse HEAD^{tree}'
if ($subHead -cne $ExpectedSubmoduleHead) { throw "libjieba commit mismatch: $subHead" }
if ($subTree -cne $ExpectedSubmoduleTree) { throw "libjieba tree mismatch: $subTree" }
$subDirty = @(& git -C $subDir status --porcelain)
Assert-LastExit 'git -C libjieba status'
if ($subDirty.Count -ne 0) { throw "libjieba tree is dirty: $($subDirty -join '; ')" }

$expectedDictBlobs = [ordered]@{
    'dict/jieba.dict.utf8' = '0015948de30f38fa97dd20adef231c1909bd8efd'
    'dict/hmm_model.utf8'  = '2e1f807a0f31eeee3abe4cd1e0a0419d143af96a'
    'dict/user.dict.utf8'  = '6a42ee4e06fb197d968d2bb39becad65e01b2e57'
    'dict/stop_words.utf8' = '32ac9e67dc44222534de99cc298dccd4b8de9907'
    'dict/idf.utf8'        = '4ca9cecfc1d4108d639f06b83d42ab930a79fa92'
}
foreach ($rel in $expectedDictBlobs.Keys) {
    $blob = (& git -C $subDir hash-object -- $rel).Trim().ToLowerInvariant()
    Assert-LastExit "git -C libjieba hash-object $rel"
    if ($blob -cne $expectedDictBlobs[$rel]) {
        throw "Submodule dict file is not byte-exact: $rel blob=$blob expected=$($expectedDictBlobs[$rel])"
    }
}
Write-Host "Pinned libjieba commit/tree and $($expectedDictBlobs.Count) dict blobs verified byte-exact"

# Repository copy of upstream LICENSE must match upstream LICENSE.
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

$control = Get-Content -LiteralPath (Join-Path $UpstreamDir 'pg_jieba.control') -Raw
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

# ---- apply minimal pinned patch (after byte-exact upstream verification) --
$patchRel  = 'patches\0001-fix-jieba_lextype-palloc-size.patch'
$patchPath = Join-Path $PSScriptRoot $patchRel
if (-not (Test-Path -LiteralPath $patchPath)) { throw "Patch missing: $patchPath" }
& git -C $UpstreamDir apply --check $patchPath
Assert-LastExit "git apply --check $patchRel"
& git -C $UpstreamDir apply $patchPath
Assert-LastExit "git apply $patchRel"
Write-Host "Applied pinned patch: $patchRel"

# ---- MSVC C++ build of pinned upstream source (+ CI patch) -----------------
$work = $BuildOutputDir
[void][IO.Directory]::CreateDirectory($work)

# exports: Pg_magic_func, _PG_init, _PG_fini plus every PG_FUNCTION_INFO_V1 symbol and its pg_finfo_
$sourceText = Get-Content -LiteralPath (Join-Path $UpstreamDir 'pg_jieba.cpp') -Raw
$funcNames = @([regex]::Matches($sourceText, 'PG_FUNCTION_INFO_V1\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)') |
    ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
if ($funcNames.Count -ne 5) { throw "Unexpected PG_FUNCTION_INFO_V1 symbol count: $($funcNames.Count)" }
$exports = @('Pg_magic_func', '_PG_init', '_PG_fini') + @($funcNames | ForEach-Object { $_; "pg_finfo_$_" })
$defPath = Join-Path $work 'pg_jieba.def'
[IO.File]::WriteAllLines($defPath,
    [string[]](@('LIBRARY pg_jieba', 'EXPORTS') + @($exports | ForEach-Object { "    $_" })),
    [Text.Encoding]::ASCII)

$dll = Join-Path $work 'pg_jieba.dll'
$obj = Join-Path $work 'pg_jieba.obj'
$includes = @(
    (Join-Path $subDir 'include'),
    (Join-Path $subDir 'deps'),
    (Join-Path $includedirServer 'port\win32_msvc'),
    (Join-Path $includedirServer 'port\win32'),
    $includedirServer,
    $includedir,
    $UpstreamDir
)
$compat = Join-Path $PSScriptRoot 'windows-compat.h'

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
    'cl 2>&1 | findstr /C:"Version"',
    ('cl /nologo /O2 /MD /EHsc /std:c++20 /utf-8 /DWIN32 /DWIN32_NO_STATUS /D__WINDOWS__ /DNOMINMAX /D_HAS_AUTO_PTR_ETC=1 /D_HAS_FEATURES_REMOVED_IN_CXX20=1 /D_SILENCE_ALL_CXX17_DEPRECATION_WARNINGS /D_CRT_SECURE_NO_WARNINGS /D_CRT_NONSTDC_NO_WARNINGS /FI"{0}" {1} /c "{2}" /Fo"{3}"' -f
        $compat, $includeArgs, (Join-Path $UpstreamDir 'pg_jieba.cpp'), $obj),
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

# ---- extension SQL & tsearch_data files (upstream CMakeLists.txt rules) ---
$shareExtStage = Join-Path $work 'share-extension'
$tsearchStage  = Join-Path $work 'share-tsearch_data'
[void][IO.Directory]::CreateDirectory($shareExtStage)
[void][IO.Directory]::CreateDirectory($tsearchStage)

Copy-Item -LiteralPath (Join-Path $UpstreamDir 'pg_jieba.control') -Destination $shareExtStage -Force
$versionedSql = "pg_jieba--$ControlVersion.sql"
Copy-Item -LiteralPath (Join-Path $UpstreamDir 'pg_jieba.sql') -Destination (Join-Path $shareExtStage $versionedSql) -Force

$dictMappings = [ordered]@{
    'dict\jieba.dict.utf8' = 'jieba.dict.utf8'
    'dict\hmm_model.utf8'  = 'jieba.hmm_model.utf8'
    'dict\user.dict.utf8'  = 'jieba.user.dict.utf8'
    'dict\stop_words.utf8' = 'jieba.stop'
    'dict\idf.utf8'        = 'jieba.idf.utf8'
}
foreach ($srcRel in $dictMappings.Keys) {
    $srcFile = Join-Path $subDir $srcRel
    $dstName = $dictMappings[$srcRel]
    if (-not (Test-Path -LiteralPath $srcFile)) { throw "Upstream dict missing: $srcFile" }
    Copy-Item -LiteralPath $srcFile -Destination (Join-Path $tsearchStage $dstName) -Force
}
