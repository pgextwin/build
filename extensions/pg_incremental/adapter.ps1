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
if ($expected -cnotmatch '^[a-f0-9]{40}$' -or $config.upstream.repository -cne 'CrunchyData/pg_incremental') {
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
    throw 'Invalid or mismatched pinned pg_incremental version'
}
$expectedSqlVersion = [string]$config.packaging.sqlVersion
if ([string]::IsNullOrWhiteSpace($expectedSqlVersion)) {
    throw 'Missing packaging.sqlVersion in extension.json'
}

$controlPath = Join-Path $UpstreamDir 'pg_incremental.control'
if (-not (Test-Path -LiteralPath $controlPath -PathType Leaf)) {
    throw "Control file missing: $controlPath"
}
$controlText = Get-Content -LiteralPath $controlPath -Raw
$controlVersion = [regex]::Escape($expectedSqlVersion)
if ($controlText -cnotmatch "(?m)^default_version\s*=\s*'$controlVersion'\s*$") {
    throw "Upstream control default_version disagrees with packaging.sqlVersion ($expectedSqlVersion)"
}
if ($controlText -cnotmatch "(?m)^relocatable\s*=\s*false\s*$") {
    throw "Upstream control relocatable does not match expected 'false'"
}
if ($controlText -cnotmatch "(?m)^schema\s*=\s*pg_catalog\s*$") {
    throw "Upstream control schema does not match expected 'pg_catalog'"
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

$src = @(
    'src/cron.c',
    'src/file_list.c',
    'src/init.c',
    'src/pipeline.c',
    'src/query.c',
    'src/sequence.c',
    'src/time_interval.c'
)

foreach ($file in $src) {
    $path = Join-Path $UpstreamDir $file
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "Source missing: $file"
    }
}

# Collect SQL-callable C functions defined in src/pipeline.c (src/sequence.c has an
# orphan PG_FUNCTION_INFO_V1(incremental_sequence_range) with no function definition).
$pipelineCode = Get-Content -LiteralPath (Join-Path $UpstreamDir 'src/pipeline.c') -Raw
$functions = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($match in [regex]::Matches($pipelineCode, '\bPG_FUNCTION_INFO_V1\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)')) {
    [void]$functions.Add($match.Groups[1].Value)
}

if ($functions.Count -ne 9) {
    throw "Unexpected pg_incremental SQL function export count: expected 9, found $($functions.Count)"
}

$initCode = Get-Content -LiteralPath (Join-Path $UpstreamDir 'src/init.c') -Raw
if (($initCode -notmatch '\bPG_MODULE_MAGIC\b' -and $initCode -notmatch '\bPG_MODULE_MAGIC_EXT\b') -or
    $initCode -notmatch '\b_PG_init\s*\(') {
    throw 'Missing magic or _PG_init in src/init.c'
}

$exports = @('Pg_magic_func', '_PG_init')
foreach ($f in $functions) {
    $exports += $f
    $exports += "pg_finfo_$f"
}
$exports = @($exports | Sort-Object -Unique)

[void][IO.Directory]::CreateDirectory($BuildOutputDir)

$defPath = Join-Path $BuildOutputDir 'pgextwin-exports.def'
[IO.File]::WriteAllLines(
    $defPath,
    [string[]](@('LIBRARY pg_incremental', 'EXPORTS') + @($exports | ForEach-Object { "    $_" })),
    [Text.Encoding]::ASCII
)

[void](Initialize-MsvcEnvironment -RequiredTools @("cl.exe", "link.exe", "dumpbin.exe"))

$cStd = if ($pgMajor -ge 19) { '/std:c17' } else { '/std:c11' }

$temp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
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

$dllPath = Join-Path $BuildOutputDir 'pg_incremental.dll'
$commands.Add(('link /nologo /DLL /MACHINE:X64 /OUT:"{0}" /DEF:"{1}" {2} "{3}"' -f
    $dllPath,
    $defPath,
    ($objects -join ' '),
    (Join-Path $PgRoot 'lib\postgres.lib')))
$commands.Add('if errorlevel 1 exit /b %errorlevel%')
$commands.Add('dumpbin /nologo /exports "' + $dllPath + '"')
$commands.Add('if errorlevel 1 exit /b %errorlevel%')

$cmd = Join-Path $temp "pg_incremental-pg$PostgreSqlMajor-msvc-build.cmd"
[IO.File]::WriteAllLines($cmd, [string[]]$commands.ToArray(), [Text.Encoding]::ASCII)

$output = @(& cmd.exe /d /c $cmd)
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $dllPath)) {
    $output | ForEach-Object { Write-Host $_ }
    throw "pg_incremental MSVC compile/link/dumpbin failed for PostgreSQL $PostgreSqlMajor with exit code $LASTEXITCODE."
}

$dump = $output -join [Environment]::NewLine
foreach ($symbol in $exports) {
    if ($dump -notmatch ('(?m)\s' + [regex]::Escape($symbol) + '\s*$')) {
        throw "Required DLL export missing: $symbol"
    }
}

Write-Host "Built pinned pg_incremental $expectedVersion (SQL $expectedSqlVersion) for PostgreSQL $PostgreSqlMajor; verified $($exports.Count) DLL exports."
