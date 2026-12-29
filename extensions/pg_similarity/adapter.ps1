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

# Pinned upstream: master HEAD, NOT the old pg_similarity_1_0 tag
# (2018-03-27). The control file still says version 1.0 on master.
$ExpectedCommit = '3a3ac5f5aaadce22d0dc303475f73ba90dfcd7a6'
$ExpectedTree   = '2e25284cff67a53c7a5c3b475c715cc4f7353640'
$Version        = '1.0'
$PatchName      = '0001-qgram-empty-short-and-gin-index-consistency.patch'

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

$control = Get-Content -LiteralPath (Join-Path $UpstreamDir 'pg_similarity.control') -Raw
if ($control -cnotmatch "(?m)^default_version\s*=\s*'$Version'\s*$") {
    throw 'Upstream control default_version is not 1.0'
}

# ---- apply the pgextwin patch ---------------------------------
# Fixes tokenizeByGram() for empty/one-character strings (it read past
# the terminating NUL and invented spurious tokens, so upstream test5
# failed: qgram('','') = 0.75, unnormalized qgram('','euler') = 11) and
# makes GIN index scans agree with sequential scans for qgram and the
# other operators in gin_similarity_ops. See patches/$PatchName and
# README.md in this directory.
$patchPath = Join-Path $PSScriptRoot "patches\$PatchName"
& git -C $UpstreamDir apply --check $patchPath
Assert-LastExit 'git apply --check'
& git -C $UpstreamDir apply $patchPath
Assert-LastExit 'git apply'
Write-Host "Applied $PatchName"

# ---- PostgreSQL major identity ------------------------------------------
$pgConfig = Join-Path $PgRoot 'bin\pg_config.exe'
if (-not (Test-Path -LiteralPath $pgConfig)) { throw "pg_config not found: $pgConfig" }
$pgVersion = (& $pgConfig --version).Trim()
Assert-LastExit 'pg_config --version'
if ($pgVersion -notmatch ('^PostgreSQL ' + $PgMajor + '\.')) { throw "Expected PostgreSQL $PgMajor, got: $pgVersion" }
$includedirServer = (& $pgConfig --includedir-server).Trim()
$includedir       = (& $pgConfig --includedir).Trim()
$libdir           = (& $pgConfig --libdir).Trim()
$pkglibdir        = (& $pgConfig --pkglibdir).Trim()
$sharedir         = (& $pgConfig --sharedir).Trim()
$bindir           = (& $pgConfig --bindir).Trim()
Write-Host "PostgreSQL: $pgVersion"

# ---- MSVC build ----------------------------------------------------------
$work = $BuildOutputDir
[void][IO.Directory]::CreateDirectory($work)

$exports = @(
    'Pg_magic_func',
    'block',
    'pg_finfo_block',
    'block_op',
    'pg_finfo_block_op',
    'cosine',
    'pg_finfo_cosine',
    'cosine_op',
    'pg_finfo_cosine_op',
    'dice',
    'pg_finfo_dice',
    'dice_op',
    'pg_finfo_dice_op',
    'euclidean',
    'pg_finfo_euclidean',
    'euclidean_op',
    'pg_finfo_euclidean_op',
    'gin_extract_query_token',
    'pg_finfo_gin_extract_query_token',
    'gin_extract_value_token',
    'pg_finfo_gin_extract_value_token',
    'gin_token_consistent',
    'pg_finfo_gin_token_consistent',
    'hamming',
    'pg_finfo_hamming',
    'hamming_op',
    'pg_finfo_hamming_op',
    'hamming_text',
    'pg_finfo_hamming_text',
    'hamming_text_op',
    'pg_finfo_hamming_text_op',
    'jaccard',
    'pg_finfo_jaccard',
    'jaccard_op',
    'pg_finfo_jaccard_op',
    'jaro',
    'pg_finfo_jaro',
    'jaro_op',
    'pg_finfo_jaro_op',
    'jarowinkler',
    'pg_finfo_jarowinkler',
    'jarowinkler_op',
    'pg_finfo_jarowinkler_op',
    'lev',
    'pg_finfo_lev',
    'lev_op',
    'pg_finfo_lev_op',
    'levslow',
    'pg_finfo_levslow',
    'levslow_op',
    'pg_finfo_levslow_op',
    'matchingcoefficient',
    'pg_finfo_matchingcoefficient',
    'matchingcoefficient_op',
    'pg_finfo_matchingcoefficient_op',
    'mongeelkan',
    'pg_finfo_mongeelkan',
    'mongeelkan_op',
    'pg_finfo_mongeelkan_op',
    'needlemanwunsch',
    'pg_finfo_needlemanwunsch',
    'needlemanwunsch_op',
    'pg_finfo_needlemanwunsch_op',
    'overlapcoefficient',
    'pg_finfo_overlapcoefficient',
    'overlapcoefficient_op',
    'pg_finfo_overlapcoefficient_op',
    'qgram',
    'pg_finfo_qgram',
    'qgram_op',
    'pg_finfo_qgram_op',
    'smithwaterman',
    'pg_finfo_smithwaterman',
    'smithwaterman_op',
    'pg_finfo_smithwaterman_op',
    'smithwatermangotoh',
    'pg_finfo_smithwatermangotoh',
    'smithwatermangotoh_op',
    'pg_finfo_smithwatermangotoh_op',
    'soundex',
    'pg_finfo_soundex',
    'soundex_op',
    'pg_finfo_soundex_op'
)
$defPath = Join-Path $work 'pg_similarity.def'
[IO.File]::WriteAllLines($defPath,
    [string[]](@('LIBRARY pg_similarity', 'EXPORTS') + @($exports | ForEach-Object { "    $_" })),
    [Text.Encoding]::ASCII)

$sources = @('tokenizer', 'similarity', 'similarity_gin', 'block', 'cosine', 'dice', 'euclidean', 'hamming', 'jaccard', 'jaro', 'levenshtein', 'matching', 'mongeelkan', 'needlemanwunsch', 'overlap', 'qgram', 'smithwaterman', 'smithwatermangotoh', 'soundex')
$dll = Join-Path $work 'pg_similarity.dll'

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
# PostgreSQL 19 headers use C11 _Noreturn/alignas; PG15-18 keep the
# default standard of the already-verified build.
$cStdFlag = if ($PgMajor -ge 19) { ' /std:c11' } else { '' }
foreach ($src in $sources) {
    $cmdLines += ('cl /nologo{7} /O2 /MD /DWIN32 /DWIN32_NO_STATUS /D__WINDOWS__ /D_CRT_SECURE_NO_WARNINGS /D_CRT_NONSTDC_NO_WARNINGS /I"{0}" /I"{1}" /I"{2}" /I"{3}" /I"{4}" /c "{5}" /Fo"{6}"' -f
        (Join-Path $includedirServer 'port\win32_msvc'),
        (Join-Path $includedirServer 'port\win32'),
        $includedirServer,
        $includedir,
        $UpstreamDir,
        (Join-Path $UpstreamDir "$src.c"),
        (Join-Path $work "$src.obj"),
        $cStdFlag)
    $cmdLines += 'if errorlevel 1 exit /b %errorlevel%'
}
$objList = ($sources | ForEach-Object { '"' + (Join-Path $work "$_.obj") + '"' }) -join ' '
$cmdLines += ('link /nologo /DLL /MACHINE:X64 /OUT:"{0}" /DEF:"{1}" {2} "{3}"' -f
    $dll, $defPath, $objList, (Join-Path $libdir 'postgres.lib'))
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

$notice = @"
pg_similarity $Version - unofficial Windows x64 build by pgextwin
(not an official upstream release)

Upstream: eulerto/pg_similarity
Upstream ref: master (not the pg_similarity_1_0 tag)
Upstream commit: $ExpectedCommit
Upstream tree: $ExpectedTree
PostgreSQL: $pgVersion (major $PgMajor)
Architecture: Windows x64
License: BSD-3-Clause; see COPYRIGHT for the full text.

pgextwin patch applied on top of the upstream commit:
patches/$PatchName (also included in this ZIP). It fixes qgram on
empty/one-character strings and GIN index/sequential scan agreement;
see patches/$PatchName bundled in this package for full diff details.
Existing gin_similarity_ops indexes built with an unpatched build must
be REINDEXed.

Known limitation: Tokenization in this build is case-sensitive:
although the upstream README states that tokens are lowercase,
PGS_IGNORE_CASE never reaches tokenizer.c, so uppercase and lowercase
forms do not match each other (block('EULER', 'euler') = 0). By
upstream design, non-ASCII input is tokenized byte by byte (UTF-8),
where identical strings score 1 and qgram returns 0.4 for single
differing Japanese characters. This behavior is documented as a known
limitation of this package.

pg_similarity 1.0 - pgextwin による非公式 Windows x64 パッケージ
（上流の公式リリースではありません）

上流リポジトリ: eulerto/pg_similarity
上流参照: master（pg_similarity_1_0 タグではありません）
上流コミット: 3a3ac5f5aaadce22d0dc303475f73ba90dfcd7a6
上流ツリー: 2e25284cff67a53c7a5c3b475c715cc4f7353640
対象 PostgreSQL: PostgreSQL 15〜19（Windows x64、各メジャー別パッケージを提供）
アーキテクチャ: Windows x64
ライセンス: BSD-3-Clause（全文は同梱の COPYRIGHT を参照してください）

上流コミットに対して適用している pgextwin パッチ:
patches/0001-qgram-empty-short-and-gin-index-consistency.patch（本 ZIP に同梱）。
空文字および 1 文字入力時の qgram 処理と、GIN インデックススキャンおよびシーケンシャルスキャンの結果一致を修正しています。差分の詳細は同梱の patches/0001-qgram-empty-short-and-gin-index-consistency.patch を参照してください。
未パッチ版で作成した既存の gin_similarity_ops インデックスは REINDEX が必要です。

既知の制約: 本パッケージのトークン化は大文字・小文字を区別します。上流 README にはトークンが小文字化されると記載されていますが、PGS_IGNORE_CASE が tokenizer.c に到達しないため、大文字と小文字は一致しません（block('EULER', 'euler') = 0）。また上流設計により、非 ASCII 文字列は UTF-8 バイト単位でトークン化され、同一文字列のスコアは 1、異なる日本語 1 文字同士の qgram は 0.4 となります。本動作は本パッケージの既知の制約として明記します。
"@

# Preserve notice text; canonical LF agrees with the verified per-major license input.
$notice = $notice.Replace("`r`n", "`n")
[IO.File]::WriteAllText((Join-Path $BuildOutputDir 'NOTICE.md'), $notice, [Text.UTF8Encoding]::new($false))
