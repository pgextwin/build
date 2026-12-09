[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$PgRoot,

    [Parameter(Mandatory = $true)]
    [string]$UpstreamDir,

    [Parameter(Mandatory = $true)]
    [string]$BuildOutputDir,

    [Parameter(Mandatory = $true)]
    [int]$PostgreSqlMajor
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

. (Join-Path $PSScriptRoot '..\..\scripts\msvc-direct-build.ps1')

$config = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'extension.json') -Raw | ConvertFrom-Json
$expected = [string]$config.upstream.commit
if ($expected -cnotmatch '^[a-f0-9]{40}$' -or $config.upstream.repository -cne 'aws/pg_tle') {
    throw 'Invalid upstream identity'
}
$actual = (& git -C $UpstreamDir rev-parse HEAD).Trim().ToLowerInvariant()
if ($LASTEXITCODE -ne 0 -or $actual -cne $expected) {
    throw "Upstream commit mismatch: $actual"
}

if ($PostgreSqlMajor -notin @(15, 16, 17, 18, 19)) {
    throw "Unsupported PostgreSQL major: $PostgreSqlMajor"
}
$pgVersion = (& (Join-Path $PgRoot 'bin/pg_config.exe') --version).Trim()
if ($LASTEXITCODE -ne 0 -or $pgVersion -notmatch '^PostgreSQL\s+(15|16|17|18|19)(?:\.|\s)') {
    throw "Unsupported PostgreSQL version: $pgVersion"
}
$pgMajor = [int]$Matches[1]
if ($pgMajor -ne $PostgreSqlMajor) {
    throw "PostgreSQL major mismatch: pg_config reports $pgMajor, expected $PostgreSqlMajor"
}

$expectedVersion = [string]$config.upstream.version
$expectedRef = 'v' + $expectedVersion
if ($expectedVersion -cnotmatch '^[0-9]+\.[0-9]+\.[0-9]+$' -or
    [string]$config.upstream.ref -cne $expectedRef) {
    throw 'Invalid or mismatched pinned pg_tle version'
}
$expectedSqlVersion = [string]$config.packaging.sqlVersion
if ([string]::IsNullOrWhiteSpace($expectedSqlVersion)) {
    throw 'Missing packaging.sqlVersion in extension.json'
}

$makefilePath = Join-Path $UpstreamDir 'Makefile'
$makefileText = Get-Content -LiteralPath $makefilePath -Raw
$escapedVersion = [regex]::Escape($expectedVersion)
if ($makefileText -cnotmatch "(?m)^EXTVERSION\s*=\s*$escapedVersion\s*$") {
    throw "Upstream Makefile EXTVERSION disagrees with pinned version ($expectedVersion)"
}
if ($makefileText -cnotmatch "(?m)^SCHEMA\s*=\s*pgtle\s*$") {
    throw "Upstream Makefile SCHEMA does not match expected 'pgtle'"
}

$controlTemplatePath = Join-Path $UpstreamDir 'pg_tle.control.in'
if (-not (Test-Path -LiteralPath $controlTemplatePath -PathType Leaf)) {
    throw "Control template missing: $controlTemplatePath"
}
$controlTemplate = Get-Content -LiteralPath $controlTemplatePath -Raw
$renderedControl = $controlTemplate.
    Replace('EXTVERSION', $expectedSqlVersion).
    Replace('EXTNAME', 'pg_tle').
    Replace('SCHEMA', 'pgtle')
$controlVersion = [regex]::Escape($expectedSqlVersion)
if ($renderedControl -cnotmatch "(?m)^default_version\s*=\s*'$controlVersion'\s*$") {
    throw "Rendered control default_version disagrees with packaging.sqlVersion ($expectedSqlVersion)"
}

foreach ($patchName in @('win32-msvc-compat.patch')) {
    $patchPath = Join-Path $PSScriptRoot ("patches\$patchName")
    if (-not (Test-Path -LiteralPath $patchPath -PathType Leaf)) {
        throw "Patch missing: $patchPath"
    }
    & git -C $UpstreamDir apply --ignore-space-change $patchPath
    if ($LASTEXITCODE -ne 0) {
        throw "Could not apply patch: $patchName"
    }
}

# Locate or fetch checksum-verified win_flex.exe to generate src/guc-file.c from src/guc-file.l
$temp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$winFlex = Get-Command win_flex.exe -ErrorAction SilentlyContinue
if ($null -eq $winFlex) {
    $chocoBin = Join-Path $env:ProgramData "chocolatey\bin"
    $chocoWinFlex = Join-Path $chocoBin "win_flex.exe"
    if (Test-Path -LiteralPath $chocoWinFlex -PathType Leaf) {
        $winFlex = Get-Command $chocoWinFlex -ErrorAction SilentlyContinue
    }
}
if ($null -eq $winFlex) {
    $winFlexVersion = "2.5.24"
    $winFlexWorkDir = Join-Path $temp "pg_tle-winflex-$winFlexVersion"
    [void][IO.Directory]::CreateDirectory($winFlexWorkDir)
    $winFlexArchive = Join-Path $winFlexWorkDir "win_flex_bison-$winFlexVersion.zip"
    $winFlexRoot = Join-Path $winFlexWorkDir "extracted"
    $winFlexUrl = "https://github.com/lexxmark/winflexbison/releases/download/v$winFlexVersion/win_flex_bison-$winFlexVersion.zip"
    $winFlexSha256 = "39C6086CE211D5415500ACC5ED2D8939861CA1696AEE48909C7F6DAF5122B505"
    if (-not (Test-Path -LiteralPath $winFlexArchive -PathType Leaf)) {
        Invoke-WebRequest -Uri $winFlexUrl -OutFile $winFlexArchive -ErrorAction Stop
    }
    $actualWinFlexSha = (Get-FileHash -LiteralPath $winFlexArchive -Algorithm SHA256).Hash
    if ($actualWinFlexSha -ine $winFlexSha256) {
        throw "WinFlexBison upstream ZIP SHA-256 mismatch: $actualWinFlexSha"
    }
    if (-not (Test-Path -LiteralPath $winFlexRoot -PathType Container)) {
        Expand-Archive -Path $winFlexArchive -DestinationPath $winFlexRoot -Force
    }
    $winFlexFile = Get-ChildItem -LiteralPath $winFlexRoot -Recurse -Filter win_flex.exe -File | Select-Object -First 1
    if ($null -eq $winFlexFile) {
        throw "win_flex.exe was not found after verified extraction."
    }
    $winFlex = Get-Command $winFlexFile.FullName -ErrorAction Stop
    Write-Host "Using checksum-verified WinFlexBison $winFlexVersion from its original release archive."
}

$gucFlexInput = Join-Path $UpstreamDir 'src\guc-file.l'
$gucFlexOutput = Join-Path $UpstreamDir 'src\guc-file.c'
if (-not (Test-Path -LiteralPath $gucFlexInput -PathType Leaf)) {
    throw "Flex scanner source missing: $gucFlexInput"
}
& $winFlex.Source "--wincompat" "--outfile=$gucFlexOutput" $gucFlexInput
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $gucFlexOutput -PathType Leaf)) {
    throw "win_flex.exe failed to generate src/guc-file.c with exit code $LASTEXITCODE."
}

$src = @(
    'src/tleextension.c',
    'src/guc-file.c',
    'src/feature.c',
    'src/passcheck.c',
    'src/uni_api.c',
    'src/datatype.c',
    'src/clientauth.c'
)

$functions = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($file in $src) {
    $path = Join-Path $UpstreamDir $file
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "Source missing: $file"
    }
    $code = Get-Content -LiteralPath $path -Raw
    foreach ($match in [regex]::Matches($code, '\bPG_FUNCTION_INFO_V1\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)')) {
        [void]$functions.Add($match.Groups[1].Value)
    }
}

if ($functions.Count -ne 16) {
    throw "Unexpected pg_tle SQL function export count: expected 16, found $($functions.Count)"
}

$module = Get-Content -LiteralPath (Join-Path $UpstreamDir 'src/uni_api.c') -Raw
if (($module -notmatch '\bPG_MODULE_MAGIC\b' -and $module -notmatch '\bPG_MODULE_MAGIC_EXT\b') -or
    $module -notmatch '\b_PG_init\s*\(') {
    throw 'Missing magic or _PG_init in src/uni_api.c'
}

$exports = @('Pg_magic_func', '_PG_init', '_PG_fini', 'clientauth_launcher_main', 'passcheck_worker_main')
foreach ($f in $functions) {
    $exports += $f
    $exports += "pg_finfo_$f"
}
$exports = @($exports | Sort-Object -Unique)

[void][IO.Directory]::CreateDirectory($BuildOutputDir)

$controlOutPath = Join-Path $BuildOutputDir 'pg_tle.control'
[IO.File]::WriteAllText($controlOutPath, $renderedControl.Replace("`r`n", "`n"), [Text.UTF8Encoding]::new($false))

$defPath = Join-Path $BuildOutputDir 'pgextwin-exports.def'
[IO.File]::WriteAllLines(
    $defPath,
    [string[]](@('LIBRARY pg_tle', 'EXPORTS') + @($exports | ForEach-Object { "    $_" })),
    [Text.Encoding]::ASCII
)

[void](Initialize-MsvcEnvironment -RequiredTools @("cl.exe", "link.exe", "dumpbin.exe"))

$cStd = if ($pgMajor -ge 19) { '/std:c17' } else { '/std:c11' }

$commands = [System.Collections.Generic.List[string]]::new()
$commands.Add('@echo off')
$commands.Add('cd /d "' + $UpstreamDir + '"')

$objects = [System.Collections.Generic.List[string]]::new()
foreach ($file in $src) {
    $source = Join-Path $UpstreamDir $file
    $obj = Join-Path $BuildOutputDir (($file -replace '[/\\]', '_') -replace '\.c$', '.obj')
    $objects.Add('"' + $obj + '"')
    $commands.Add(('cl /nologo /O2 /MD /TC {0} /DWIN32 /DWIN32_NO_STATUS /D__WINDOWS__ /D_CRT_SECURE_NO_WARNINGS /D_CRT_NONSTDC_NO_WARNINGS /I"{1}" /I"{2}" /I"{3}" /I"{4}" /I"{5}" /I"{6}" /c "{7}" /Fo"{8}"' -f
        $cStd,
        (Join-Path $PgRoot 'include\server\port\win32_msvc'),
        (Join-Path $PgRoot 'include\server\port\win32'),
        (Join-Path $PgRoot 'include\server'),
        (Join-Path $PgRoot 'include'),
        (Join-Path $UpstreamDir 'include'),
        $UpstreamDir,
        $source,
        $obj))
    $commands.Add('if errorlevel 1 exit /b %errorlevel%')
}

$dllPath = Join-Path $BuildOutputDir 'pg_tle.dll'
$commands.Add(('link /nologo /DLL /MACHINE:X64 /OUT:"{0}" /DEF:"{1}" {2} "{3}"' -f
    $dllPath,
    $defPath,
    ($objects -join ' '),
    (Join-Path $PgRoot 'lib\postgres.lib')))
$commands.Add('if errorlevel 1 exit /b %errorlevel%')
$commands.Add('dumpbin /nologo /exports "' + $dllPath + '"')
$commands.Add('if errorlevel 1 exit /b %errorlevel%')

$cmd = Join-Path $temp "pg_tle-pg$PostgreSqlMajor-msvc-build.cmd"
[IO.File]::WriteAllLines($cmd, [string[]]$commands.ToArray(), [Text.Encoding]::ASCII)

$output = @(& cmd.exe /d /c $cmd)
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $dllPath)) {
    $output | ForEach-Object { Write-Host $_ }
    throw "pg_tle MSVC compile/link/dumpbin failed for PostgreSQL $PostgreSqlMajor with exit code $LASTEXITCODE."
}

$dump = $output -join [Environment]::NewLine
foreach ($symbol in $exports) {
    if ($dump -notmatch ('(?m)\s' + [regex]::Escape($symbol) + '\s*$')) {
        throw "Required DLL export missing: $symbol"
    }
}

Write-Host "Built pinned pg_tle $expectedVersion (SQL $expectedSqlVersion) for PostgreSQL $PostgreSqlMajor; verified $($exports.Count) DLL exports."
