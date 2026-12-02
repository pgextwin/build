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
if ($expected -cnotmatch '^[a-f0-9]{40}$' -or $config.upstream.repository -cne 'pgaudit/set_user') {
    throw 'Invalid upstream identity'
}
$actual = (& git -C $UpstreamDir rev-parse HEAD).Trim().ToLowerInvariant()
if ($LASTEXITCODE -ne 0 -or $actual -cne $expected) {
    throw "Upstream commit mismatch: $actual"
}

if ($PostgreSqlMajor -notin @(15, 16, 17, 18, 19)) {
    throw "Unsupported PostgreSQL major: $PostgreSqlMajor"
}
$pgVersion = (& (Join-Path $PgRoot 'bin\pg_config.exe') --version).Trim()
if ($LASTEXITCODE -ne 0 -or $pgVersion -notmatch '^PostgreSQL\s+(15|16|17|18|19)(?:\.|\s)') {
    throw "Unsupported PostgreSQL version: $pgVersion"
}
$pgMajor = [int]$Matches[1]
if ($pgMajor -ne $PostgreSqlMajor) {
    throw "PostgreSQL major mismatch: pg_config reports $pgMajor, expected $PostgreSqlMajor"
}

$expectedVersion = [string]$config.upstream.version
if ($expectedVersion -cnotmatch '^[0-9]+\.[0-9]+\.[0-9]+$') {
    throw "Invalid pinned set_user version: $expectedVersion"
}

$controlPath = Join-Path $UpstreamDir 'set_user.control'
$sourcePath = Join-Path $UpstreamDir 'src\set_user.c'
$baseTemplate = Join-Path $UpstreamDir 'extension\set_user.sql'

foreach ($requiredPath in @($controlPath, $sourcePath, $baseTemplate)) {
    if (-not (Test-Path -LiteralPath $requiredPath -PathType Leaf)) {
        throw "Required upstream file missing: $requiredPath"
    }
}

$control = Get-Content -LiteralPath $controlPath -Raw
$controlVersion = [regex]::Escape($expectedVersion)
if ($control -cnotmatch "(?m)^default_version\s*=\s*'$controlVersion'\s*$") {
    throw "Upstream set_user.control default_version disagrees with pinned version $expectedVersion."
}
$extVersion = $expectedVersion

# Apply Windows linkage compatibility patch to src/set_user.c (no central patches/ precedent exists yet).
$source = Get-Content -LiteralPath $sourcePath -Raw
$prototype = 'extern Datum set_user(PG_FUNCTION_ARGS);'
$exportPrototype = 'extern PGDLLEXPORT Datum set_user(PG_FUNCTION_ARGS);'

if (-not $source.Contains($prototype) -and -not $source.Contains($exportPrototype)) {
    throw "Expected set_user prototype was not found; review upstream before continuing."
}

if ($source.Contains($prototype)) {
    $source = $source.Replace($prototype, $exportPrototype)
    Set-Content -LiteralPath $sourcePath -Value $source -Encoding utf8
    Write-Host "Applied Windows linkage compatibility patch to set_user prototype."
}

$source = Get-Content -LiteralPath $sourcePath -Raw
$exports = @("Pg_magic_func", "_PG_init", "_PG_fini")
foreach ($match in [regex]::Matches($source, 'PG_FUNCTION_INFO_V1\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)')) {
    $exports += $match.Groups[1].Value
}
$exports = @($exports | Sort-Object -Unique)
if ($exports -notcontains 'set_user') {
    throw 'Expected set_user export was not detected from PG_FUNCTION_INFO_V1 declarations.'
}

[void][IO.Directory]::CreateDirectory($BuildOutputDir)
$defPath = Join-Path $BuildOutputDir 'set_user.pgextwin.def'
[IO.File]::WriteAllLines($defPath, [string[]](@('LIBRARY set_user', 'EXPORTS') + @($exports | ForEach-Object { "    $_" })), [Text.Encoding]::ASCII)

$baseSql = Join-Path $BuildOutputDir "set_user--$extVersion.sql"
Copy-Item -LiteralPath $baseTemplate -Destination $baseSql -Force
if (-not (Test-Path -LiteralPath $baseSql -PathType Leaf)) {
    throw "Expected generated extension SQL was not produced: $baseSql"
}

[void](Initialize-MsvcEnvironment -RequiredTools @("cl.exe", "link.exe", "dumpbin.exe"))

$objPath = Join-Path $BuildOutputDir 'set_user.obj'
$dllPath = Join-Path $BuildOutputDir 'set_user.dll'

$commands = [System.Collections.Generic.List[string]]::new()
$commands.Add('@echo off')
# PostgreSQL 19 server headers require C11.
if ($pgMajor -ge 19) {
    $commands.Add('set "CL=/std:c11"')
}
$commands.Add('cd /d "' + $UpstreamDir + '"')
$commands.Add(('cl /nologo /O2 /MD /DWIN32 /DWIN32_NO_STATUS /D_CRT_SECURE_NO_WARNINGS /DEXTVERSION=\""{0}\"" /I"{1}" /I"{2}" /I"{3}" /I"{4}" /I"{5}" /c "{6}" /Fo"{7}"' -f
    $extVersion,
    (Join-Path $PgRoot 'include\server\port\win32_msvc'),
    (Join-Path $PgRoot 'include\server\port\win32'),
    (Join-Path $PgRoot 'include\server'),
    (Join-Path $PgRoot 'include'),
    (Join-Path $UpstreamDir 'src'),
    $sourcePath,
    $objPath))
$commands.Add('if errorlevel 1 exit /b %errorlevel%')
$commands.Add(('link /nologo /DLL /MACHINE:X64 /OUT:"{0}" /DEF:"{1}" "{2}" "{3}" "{4}"' -f
    $dllPath,
    $defPath,
    $objPath,
    (Join-Path $PgRoot 'lib\postgres.lib'),
    (Join-Path $PgRoot 'lib\libintl.lib')))
$commands.Add('if errorlevel 1 exit /b %errorlevel%')
$commands.Add('dumpbin /nologo /exports "' + $dllPath + '"')
$commands.Add('if errorlevel 1 exit /b %errorlevel%')

$temp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$cmdFile = Join-Path $temp "set_user-pg$PostgreSqlMajor-msvc-build.cmd"
[IO.File]::WriteAllLines($cmdFile, [string[]]$commands.ToArray(), [Text.Encoding]::ASCII)

$output = @(& cmd.exe /d /c $cmdFile)
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $dllPath)) {
    $output | ForEach-Object { Write-Host $_ }
    throw "set_user MSVC compile/link/dumpbin failed for PostgreSQL $PostgreSqlMajor with exit code $LASTEXITCODE."
}

$dump = $output -join [Environment]::NewLine
foreach ($symbol in $exports) {
    if ($dump -notmatch ('(?m)\s' + [regex]::Escape($symbol) + '\s*$')) {
        throw "Required DLL export missing: $symbol"
    }
}

Write-Host "Built pinned set_user $extVersion for PostgreSQL $PostgreSqlMajor; verified $($exports.Count) DLL exports: $($exports -join ', ')"
