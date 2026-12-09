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
if ($expected -cnotmatch '^[a-f0-9]{40}$' -or $config.upstream.repository -cne 'pgvector/pgvector') {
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
    throw 'Invalid or mismatched pinned pgvector version'
}
$expectedSqlVersion = [string]$config.packaging.sqlVersion
if ([string]::IsNullOrWhiteSpace($expectedSqlVersion) -or $expectedSqlVersion -cne $expectedVersion) {
    throw "packaging.sqlVersion ($expectedSqlVersion) must match upstream version ($expectedVersion)"
}

$controlPath = Join-Path $UpstreamDir 'vector.control'
if (-not (Test-Path -LiteralPath $controlPath -PathType Leaf)) {
    throw "Control file missing: $controlPath"
}
$controlText = Get-Content -LiteralPath $controlPath -Raw
$controlVersion = [regex]::Escape($expectedSqlVersion)
if ($controlText -cnotmatch "(?m)^default_version\s*=\s*'$controlVersion'\s*$") {
    throw "Upstream control default_version disagrees with packaging.sqlVersion ($expectedSqlVersion)"
}
if ($controlText -cnotmatch "(?m)^relocatable\s*=\s*true\s*$") {
    throw "Upstream control relocatable does not match expected 'true'"
}
if ($controlText -cnotmatch '(?m)^module_pathname\s*=\s*''\$libdir/vector''\s*$') {
    throw "Upstream control module_pathname does not match expected '`$libdir/vector'"
}

$sqlTemplatePath = Join-Path $UpstreamDir 'sql\vector.sql'
if (-not (Test-Path -LiteralPath $sqlTemplatePath -PathType Leaf)) {
    throw "Upstream SQL template missing: $sqlTemplatePath"
}

$src = @(
    'src/bitutils.c',
    'src/bitvec.c',
    'src/halfutils.c',
    'src/halfvec.c',
    'src/hnsw.c',
    'src/hnswbuild.c',
    'src/hnswinsert.c',
    'src/hnswscan.c',
    'src/hnswutils.c',
    'src/hnswvacuum.c',
    'src/ivfbuild.c',
    'src/ivfflat.c',
    'src/ivfinsert.c',
    'src/ivfkmeans.c',
    'src/ivfscan.c',
    'src/ivfutils.c',
    'src/ivfvacuum.c',
    'src/sparseutils.c',
    'src/sparsevec.c',
    'src/vector.c',
    'src/vecutils.c'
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

if ($functions.Count -ne 105) {
    throw "Unexpected pgvector SQL function export count: expected 105, found $($functions.Count)"
}

$vectorCode = Get-Content -LiteralPath (Join-Path $UpstreamDir 'src/vector.c') -Raw
if (($vectorCode -notmatch '\bPG_MODULE_MAGIC\b' -and $vectorCode -notmatch '\bPG_MODULE_MAGIC_EXT\b') -or
    $vectorCode -notmatch '\b_PG_init\s*\(') {
    throw 'Missing magic or _PG_init in src/vector.c'
}

$exports = @('Pg_magic_func', '_PG_init', 'HnswParallelBuildMain', 'IvfflatParallelBuildMain')
foreach ($f in $functions) {
    $exports += $f
    $exports += "pg_finfo_$f"
}
$exports = @($exports | Sort-Object -Unique)

[void][IO.Directory]::CreateDirectory($BuildOutputDir)

# Generate sql/vector--<version>.sql equivalent into BuildOutputDir (matches Makefile.win)
$builtSqlPath = Join-Path $BuildOutputDir ("vector--$expectedVersion.sql")
Copy-Item -LiteralPath $sqlTemplatePath -Destination $builtSqlPath -Force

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
    $commands.Add(('cl /nologo /O2 /fp:fast /MD /TC {0} /DWIN32 /DWIN32_NO_STATUS /D__WINDOWS__ /D_CRT_SECURE_NO_WARNINGS /D_CRT_NONSTDC_NO_WARNINGS /I"{1}" /I"{2}" /I"{3}" /I"{4}" /I"{5}" /c "{6}" /Fo"{7}"' -f
        $cStd,
        (Join-Path $PgRoot 'include\server\port\win32_msvc'),
        (Join-Path $PgRoot 'include\server\port\win32'),
        (Join-Path $PgRoot 'include\server'),
        (Join-Path $PgRoot 'include'),
        (Join-Path $UpstreamDir 'src'),
        $source,
        $obj))
    $commands.Add('if errorlevel 1 exit /b %errorlevel%')
}

$dllPath = Join-Path $BuildOutputDir 'vector.dll'
$commands.Add(('link /nologo /DLL /MACHINE:X64 /OUT:"{0}" {1} "{2}"' -f
    $dllPath,
    ($objects -join ' '),
    (Join-Path $PgRoot 'lib\postgres.lib')))
$commands.Add('if errorlevel 1 exit /b %errorlevel%')
$commands.Add('dumpbin /nologo /exports "' + $dllPath + '"')
$commands.Add('if errorlevel 1 exit /b %errorlevel%')

$cmd = Join-Path $temp "vector-pg$PostgreSqlMajor-msvc-build.cmd"
[IO.File]::WriteAllLines($cmd, [string[]]$commands.ToArray(), [Text.Encoding]::ASCII)

$output = @(& cmd.exe /d /c $cmd)
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $dllPath)) {
    $output | ForEach-Object { Write-Host $_ }
    throw "pgvector MSVC compile/link/dumpbin failed for PostgreSQL $PostgreSqlMajor with exit code $LASTEXITCODE."
}

$dump = $output -join [Environment]::NewLine
foreach ($symbol in $exports) {
    if ($dump -notmatch ('(?m)\s' + [regex]::Escape($symbol) + '\s*$')) {
        throw "Required DLL export missing: $symbol"
    }
}

Write-Host "Built pinned pgvector $expectedVersion (SQL $expectedSqlVersion) for PostgreSQL $PostgreSqlMajor; verified $($exports.Count) DLL exports."
