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
if ($expected -cnotmatch '^[a-f0-9]{40}$' -or $config.upstream.repository -cne 'Cybertec-PostgreSQL/pg_squeeze') {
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
$expectedRef = 'REL' + $expectedVersion.Replace('.', '_')
if ($expectedVersion -cnotmatch '^[0-9]+\.[0-9]+\.[0-9]+$' -or
    [string]$config.upstream.ref -cne $expectedRef) {
    throw 'Invalid or mismatched pinned pg_squeeze version/ref'
}
$expectedSqlVersion = [string]$config.packaging.sqlVersion
if ([string]::IsNullOrWhiteSpace($expectedSqlVersion)) {
    throw 'Missing packaging.sqlVersion in extension.json'
}
$control = Get-Content -LiteralPath (Join-Path $UpstreamDir 'pg_squeeze.control') -Raw
$controlVersion = [regex]::Escape($expectedSqlVersion)
if ($control -cnotmatch "(?m)^default_version\s*=\s*'$controlVersion'\s*$") {
    throw "Upstream control version disagrees with packaging.sqlVersion ($expectedSqlVersion)"
}

$pgstatTemplateName = if ($pgMajor -ge 19) { 'pgstatapprox.in.c' } else { 'pgstatapprox.in.old.c' }
foreach ($requiredSource in @('pg_squeeze.c', 'concurrent.c', 'worker.c', $pgstatTemplateName)) {
    $requiredPath = Join-Path $UpstreamDir $requiredSource
    if (-not (Test-Path -LiteralPath $requiredPath -PathType Leaf)) {
        throw "Source missing: $requiredSource"
    }
}

# The win32 patch edits the pgstatapprox templates (.in.c/.in.old.c), so apply
# patches first and generate pgstatapprox.c from the patched template after.
foreach ($patchName in @('pg_squeeze-win32.patch', 'pg_squeeze-msvc-declarations.patch', 'pg_squeeze-version-string.patch')) {
    $patchPath = Join-Path $PSScriptRoot "patches\$patchName"
    if (-not (Test-Path -LiteralPath $patchPath -PathType Leaf)) {
        throw "Patch missing: $patchPath"
    }
    & git -C $UpstreamDir apply --check --ignore-space-change $patchPath
    if ($LASTEXITCODE -ne 0) {
        throw "Patch $patchName does not apply cleanly to the pinned pg_squeeze source"
    }
    & git -C $UpstreamDir apply --ignore-space-change $patchPath
    if ($LASTEXITCODE -ne 0) {
        throw "Could not apply patch $patchName"
    }
}

Copy-Item -LiteralPath (Join-Path $UpstreamDir $pgstatTemplateName) -Destination (Join-Path $UpstreamDir 'pgstatapprox.c') -Force

$exports = @(
    '_PG_init',
    '_PG_output_plugin_init',
    'squeeze_table',
    'squeeze_table_new',
    'squeeze_start_worker',
    'squeeze_stop_worker',
    'squeeze_get_active_workers',
    'squeeze_pgstattuple_approx',
    'get_heap_fillfactor',
    'get_heap_freespace'
)

[void][IO.Directory]::CreateDirectory($BuildOutputDir)
$defPath = Join-Path $BuildOutputDir 'pg_squeeze.def'
[IO.File]::WriteAllLines(
    $defPath,
    [string[]](@('LIBRARY pg_squeeze', 'EXPORTS') + @($exports | ForEach-Object { "    $_" })),
    [Text.Encoding]::ASCII
)

[void](Initialize-MsvcEnvironment -RequiredTools @('cl.exe', 'link.exe', 'dumpbin.exe'))

$sourceFiles = @('pg_squeeze.c', 'concurrent.c', 'worker.c', 'pgstatapprox.c')
$dllPath = Join-Path $BuildOutputDir 'pg_squeeze.dll'

$commands = [System.Collections.Generic.List[string]]::new()
$commands.Add('@echo off')
if ($pgMajor -ge 19) {
    $commands.Add('set "CL=/std:c11"')
}
$commands.Add('cd /d "' + $BuildOutputDir + '"')
$sourceArgs = ($sourceFiles | ForEach-Object { '"' + (Join-Path $UpstreamDir $_) + '"' }) -join ' '
$objArgs = ($sourceFiles | ForEach-Object { '"' + (Join-Path $BuildOutputDir ([IO.Path]::ChangeExtension($_, '.obj'))) + '"' }) -join ' '
$commands.Add(('cl /nologo /O2 /MD /DWIN32 /DWIN32_NO_STATUS /D_CRT_SECURE_NO_WARNINGS /I"{0}" /I"{1}" /I"{2}" /I"{3}" /I"{4}" /c {5}' -f
    $UpstreamDir,
    (Join-Path $PgRoot 'include\server\port\win32_msvc'),
    (Join-Path $PgRoot 'include\server\port\win32'),
    (Join-Path $PgRoot 'include\server'),
    (Join-Path $PgRoot 'include'),
    $sourceArgs))
$commands.Add('if errorlevel 1 exit /b %errorlevel%')
$commands.Add(('link /nologo /DLL /MACHINE:X64 /OUT:"{0}" /DEF:"{1}" {2} "{3}" "{4}"' -f
    $dllPath,
    $defPath,
    $objArgs,
    (Join-Path $PgRoot 'lib\postgres.lib'),
    (Join-Path $PgRoot 'lib\libintl.lib')))
$commands.Add('if errorlevel 1 exit /b %errorlevel%')
$commands.Add('dumpbin /nologo /exports "' + $dllPath + '"')
$commands.Add('if errorlevel 1 exit /b %errorlevel%')

$temp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$cmd = Join-Path $temp "pg_squeeze-pg$PostgreSqlMajor-msvc-build.cmd"
[IO.File]::WriteAllLines($cmd, [string[]]$commands.ToArray(), [Text.Encoding]::ASCII)

$output = @(& cmd.exe /d /c $cmd)
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $dllPath)) {
    $output | ForEach-Object { Write-Host $_ }
    throw "pg_squeeze MSVC compile/link/dumpbin failed for PostgreSQL $PostgreSqlMajor with exit code $LASTEXITCODE."
}

$dump = $output -join [Environment]::NewLine
foreach ($symbol in $exports) {
    if ($dump -notmatch ('(?m)\s' + [regex]::Escape($symbol) + '\s*$')) {
        throw "Required DLL export missing: $symbol"
    }
}

Write-Host "Built pinned pg_squeeze $expectedVersion for PostgreSQL $PostgreSqlMajor; verified $($exports.Count) DLL exports."
