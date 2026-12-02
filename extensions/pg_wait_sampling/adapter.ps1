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
if ($expected -cnotmatch '^[a-f0-9]{40}$' -or $config.upstream.repository -cne 'postgrespro/pg_wait_sampling') {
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
if ($expectedVersion -cnotmatch '^[0-9]+\.[0-9]+\.[0-9]+$' -or
    [string]$config.upstream.ref -cne "v$expectedVersion") {
    throw 'Invalid or mismatched pinned pg_wait_sampling version'
}
$expectedSqlVersion = [string]$config.packaging.sqlVersion
if ([string]::IsNullOrWhiteSpace($expectedSqlVersion)) {
    throw 'Missing packaging.sqlVersion in extension.json'
}
$control = Get-Content -LiteralPath (Join-Path $UpstreamDir 'pg_wait_sampling.control') -Raw
$controlVersion = [regex]::Escape($expectedSqlVersion)
if ($control -cnotmatch "(?m)^default_version\s*=\s*'$controlVersion'\s*$") {
    throw "Upstream control version disagrees with packaging.sqlVersion ($expectedSqlVersion)"
}

$src = @('pg_wait_sampling.c', 'collector.c')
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
$requiredFunctions = @(
    'pg_wait_sampling_get_current',
    'pg_wait_sampling_get_history',
    'pg_wait_sampling_get_profile',
    'pg_wait_sampling_reset_profile'
)
foreach ($req in $requiredFunctions) {
    if (-not $functions.Contains($req)) {
        throw "Expected pg_wait_sampling function missing from source scan: $req"
    }
}
$module = Get-Content -LiteralPath (Join-Path $UpstreamDir 'pg_wait_sampling.c') -Raw
if ($module -notmatch '\bPG_MODULE_MAGIC\b' -or $module -notmatch '\b_PG_init\s*\(') {
    throw 'Missing magic or initializer'
}
$exports = @('Pg_magic_func', '_PG_init')
foreach ($f in $functions) {
    $exports += $f
    $exports += "pg_finfo_$f"
}
$exports = @($exports | Sort-Object -Unique)

[void][IO.Directory]::CreateDirectory($BuildOutputDir)
$defPath = Join-Path $BuildOutputDir 'pgextwin-exports.def'
[IO.File]::WriteAllLines($defPath, [string[]](@('LIBRARY pg_wait_sampling', 'EXPORTS') + @($exports | ForEach-Object { "    $_" })), [Text.Encoding]::ASCII)

[void](Initialize-MsvcEnvironment -RequiredTools @("cl.exe", "link.exe", "dumpbin.exe"))

$commands = [System.Collections.Generic.List[string]]::new()
$commands.Add('@echo off')
if ($pgMajor -ge 19) {
    $commands.Add('set "CL=/std:c11"')
}
$commands.Add('cd /d "' + $UpstreamDir + '"')

$objects = [System.Collections.Generic.List[string]]::new()
foreach ($file in $src) {
    $source = Join-Path $UpstreamDir $file
    $obj = Join-Path $BuildOutputDir (($file -replace '[/\\]', '_') -replace '\.c$', '.obj')
    $objects.Add('"' + $obj + '"')
    $commands.Add(('cl /nologo /O2 /MD /DWIN32 /DWIN32_NO_STATUS /D__WINDOWS__ /D_CRT_SECURE_NO_WARNINGS /D_CRT_NONSTDC_NO_WARNINGS /I"{0}" /I"{1}" /I"{2}" /I"{3}" /I"{4}" /c "{5}" /Fo"{6}"' -f
        (Join-Path $PgRoot 'include\server\port\win32_msvc'),
        (Join-Path $PgRoot 'include\server\port\win32'),
        (Join-Path $PgRoot 'include\server'),
        (Join-Path $PgRoot 'include'),
        $UpstreamDir,
        $source,
        $obj))
    $commands.Add('if errorlevel 1 exit /b %errorlevel%')
}

$dllPath = Join-Path $BuildOutputDir 'pg_wait_sampling.dll'
$commands.Add(('link /nologo /DLL /MACHINE:X64 /OUT:"{0}" /DEF:"{1}" {2} "{3}" "{4}"' -f
    $dllPath,
    $defPath,
    ($objects -join ' '),
    (Join-Path $PgRoot 'lib\postgres.lib'),
    (Join-Path $PgRoot 'lib\libintl.lib')))
$commands.Add('if errorlevel 1 exit /b %errorlevel%')
$commands.Add('dumpbin /nologo /exports "' + $dllPath + '"')
$commands.Add('if errorlevel 1 exit /b %errorlevel%')

$temp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$cmd = Join-Path $temp "pg_wait_sampling-pg$PostgreSqlMajor-msvc-build.cmd"
[IO.File]::WriteAllLines($cmd, [string[]]$commands.ToArray(), [Text.Encoding]::ASCII)

$output = @(& cmd.exe /d /c $cmd)
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $dllPath)) {
    $output | ForEach-Object { Write-Host $_ }
    throw "pg_wait_sampling MSVC compile/link/dumpbin failed for PostgreSQL $PostgreSqlMajor with exit code $LASTEXITCODE."
}

$dump = $output -join [Environment]::NewLine
foreach ($symbol in $exports) {
    if ($dump -notmatch ('(?m)\s' + [regex]::Escape($symbol) + '\s*$')) {
        throw "Required DLL export missing: $symbol"
    }
}

Write-Host "Built pinned pg_wait_sampling $expectedVersion for PostgreSQL $PostgreSqlMajor; verified $($exports.Count) DLL exports."
