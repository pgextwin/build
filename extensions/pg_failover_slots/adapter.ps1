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
if ($expected -cnotmatch '^[a-f0-9]{40}$' -or $config.upstream.repository -cne 'EnterpriseDB/pg_failover_slots') {
    throw 'Invalid upstream identity'
}
$actual = (& git -C $UpstreamDir rev-parse HEAD).Trim().ToLowerInvariant()
if ($LASTEXITCODE -ne 0 -or $actual -cne $expected) {
    throw "Upstream commit mismatch: $actual"
}

if ($PostgreSqlMajor -notin @(15, 16, 17, 18)) {
    throw "Unsupported PostgreSQL major: $PostgreSqlMajor"
}
$pgVersion = (& (Join-Path $PgRoot 'bin/pg_config.exe') --version).Trim()
if ($LASTEXITCODE -ne 0 -or $pgVersion -notmatch '^PostgreSQL\s+(15|16|17|18)(?:\.|\s)') {
    throw "Unsupported PostgreSQL version: $pgVersion"
}
$pgMajor = [int]$Matches[1]
if ($pgMajor -ne $PostgreSqlMajor) {
    throw "PostgreSQL major mismatch: pg_config reports $pgMajor, expected $PostgreSqlMajor"
}

$expectedVersion = [string]$config.upstream.version
if ($expectedVersion -cnotmatch '^[0-9]+\.[0-9]+\.[0-9]+$' -or
    [string]$config.upstream.ref -cne "v$expectedVersion") {
    throw 'Invalid or mismatched pinned pg_failover_slots version'
}

$sourceFile = Join-Path $UpstreamDir 'pg_failover_slots.c'
if (-not (Test-Path -LiteralPath $sourceFile -PathType Leaf)) {
    throw 'Source missing: pg_failover_slots.c'
}

$raw = [IO.File]::ReadAllText($sourceFile)
if ($raw -notmatch '\bPG_MODULE_MAGIC\b' -or
    $raw -notmatch '\b_PG_init\s*\(' -or
    $raw -notmatch '\bpg_failover_slots_main\s*\(') {
    throw 'Missing expected module magic, initializer, or worker entry point in pg_failover_slots.c'
}

# pg_failover_slots.c unconditionally includes four POSIX headers
# (dirent.h, sys/file.h, sys/stat.h, unistd.h) that do not exist in MSVC.
# Guard that contiguous 4-line block with #ifndef WIN32 ... #endif on the
# temporary checkout after upstream commit verification.
$lines = @(Get-Content -LiteralPath $sourceFile)
$idx = [Array]::IndexOf($lines, '#include <dirent.h>')
if ($idx -lt 0 -or ($idx + 3) -ge $lines.Count -or
    $lines[$idx + 1] -cne '#include <sys/file.h>' -or
    $lines[$idx + 2] -cne '#include <sys/stat.h>' -or
    $lines[$idx + 3] -cne '#include <unistd.h>') {
    throw 'POSIX include block not found at expected position in pg_failover_slots.c'
}
$newLines = [System.Collections.Generic.List[string]]::new()
for ($i = 0; $i -lt $idx; $i++) {
    $newLines.Add($lines[$i])
}
$newLines.Add('#ifndef WIN32')
$newLines.Add($lines[$idx])
$newLines.Add($lines[$idx + 1])
$newLines.Add($lines[$idx + 2])
$newLines.Add($lines[$idx + 3])
$newLines.Add('#endif')
for ($i = $idx + 4; $i -lt $lines.Count; $i++) {
    $newLines.Add($lines[$i])
}
[IO.File]::WriteAllLines($sourceFile, [string[]]$newLines.ToArray(), [Text.UTF8Encoding]::new($false))
Write-Host 'Guarded POSIX includes with #ifndef WIN32'

$defExports = @('_PG_init', 'pg_failover_slots_main')
[void][IO.Directory]::CreateDirectory($BuildOutputDir)
$defPath = Join-Path $BuildOutputDir 'pgextwin-exports.def'
[IO.File]::WriteAllLines(
    $defPath,
    [string[]](@('LIBRARY pg_failover_slots', 'EXPORTS') + @($defExports | ForEach-Object { "    $_" })),
    [Text.Encoding]::ASCII
)

[void](Initialize-MsvcEnvironment -RequiredTools @("cl.exe", "link.exe", "dumpbin.exe"))

$objPath = Join-Path $BuildOutputDir 'pg_failover_slots.obj'
$dllPath = Join-Path $BuildOutputDir 'pg_failover_slots.dll'

$commands = [System.Collections.Generic.List[string]]::new()
$commands.Add('@echo off')
$commands.Add('cd /d "' + $UpstreamDir + '"')
$commands.Add(('cl /nologo /O2 /MD /DWIN32 /DWIN32_NO_STATUS /D_CRT_SECURE_NO_WARNINGS /I"{0}" /I"{1}" /I"{2}" /I"{3}" /c "{4}" /Fo"{5}"' -f
    (Join-Path $PgRoot 'include\server\port\win32_msvc'),
    (Join-Path $PgRoot 'include\server\port\win32'),
    (Join-Path $PgRoot 'include\server'),
    (Join-Path $PgRoot 'include'),
    $sourceFile,
    $objPath))
$commands.Add('if errorlevel 1 exit /b %errorlevel%')
$commands.Add(('link /nologo /DLL /MACHINE:X64 /OUT:"{0}" /DEF:"{1}" "{2}" "{3}" "{4}"' -f
    $dllPath,
    $defPath,
    $objPath,
    (Join-Path $PgRoot 'lib\postgres.lib'),
    (Join-Path $PgRoot 'lib\libpq.lib')))
$commands.Add('if errorlevel 1 exit /b %errorlevel%')
$commands.Add('dumpbin /nologo /exports "' + $dllPath + '"')
$commands.Add('if errorlevel 1 exit /b %errorlevel%')

$temp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$cmd = Join-Path $temp "pg_failover_slots-pg$PostgreSqlMajor-msvc-build.cmd"
[IO.File]::WriteAllLines($cmd, [string[]]$commands.ToArray(), [Text.Encoding]::ASCII)

$output = @(& cmd.exe /d /c $cmd)
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $dllPath)) {
    $output | ForEach-Object { Write-Host $_ }
    throw "pg_failover_slots MSVC compile/link/dumpbin failed for PostgreSQL $PostgreSqlMajor with exit code $LASTEXITCODE."
}

$expectedExports = @('Pg_magic_func', '_PG_init', 'pg_failover_slots_main')
$dump = $output -join [Environment]::NewLine
foreach ($symbol in $expectedExports) {
    if ($dump -notmatch ('(?m)\s' + [regex]::Escape($symbol) + '\s*$')) {
        throw "Required DLL export missing: $symbol"
    }
}

Write-Host "Built pinned pg_failover_slots $expectedVersion for PostgreSQL $PostgreSqlMajor; verified $($expectedExports.Count) DLL exports."
