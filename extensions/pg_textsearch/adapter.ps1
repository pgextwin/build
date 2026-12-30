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
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot '..\..\scripts\msvc-direct-build.ps1')

# Pin identity: refuse to build anything other than the exact upstream
# commit recorded in extension.json.
$config = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'extension.json') -Raw | ConvertFrom-Json
$expectedCommit = [string]$config.upstream.commit
if ($expectedCommit -cnotmatch '^[a-f0-9]{40}$' -or $config.upstream.repository -cne 'timescale/pg_textsearch') {
    throw 'Invalid upstream identity'
}
$actualCommit = (& git -C $UpstreamDir rev-parse HEAD).Trim().ToLowerInvariant()
if ($LASTEXITCODE -ne 0 -or $actualCommit -cne $expectedCommit) {
    throw "Upstream commit mismatch: $actualCommit"
}

if ($PostgreSqlMajor -notin @(17, 18, 19)) {
    throw "Unsupported PostgreSQL major: $PostgreSqlMajor (pg_textsearch supports PostgreSQL 17, 18, and 19 only)"
}
$pgVersion = (& (Join-Path $PgRoot 'bin\pg_config.exe') --version).Trim()
if ($LASTEXITCODE -ne 0 -or $pgVersion -notmatch '^PostgreSQL\s+(17|18|19)(?:\.|\s)') {
    throw "Unsupported PostgreSQL version: $pgVersion (pg_textsearch supports PostgreSQL 17, 18, and 19 only)"
}
$pgMajor = [int]$Matches[1]
if ($pgMajor -ne $PostgreSqlMajor) {
    throw "PostgreSQL major mismatch: pg_config reports $pgMajor, expected $PostgreSqlMajor"
}

$expectedVersion = [string]$config.upstream.version
if ($expectedVersion -cnotmatch '^[0-9]+\.[0-9]+\.[0-9]+$' -or
    [string]$config.upstream.ref -cne "v$expectedVersion") {
    throw 'Invalid or mismatched pinned pg_textsearch version'
}

$controlPath = Join-Path $UpstreamDir 'pg_textsearch.control'
$installSqlPath = Join-Path $UpstreamDir "sql\pg_textsearch--$expectedVersion.sql"
$upstreamBuildScript = Join-Path $UpstreamDir 'scripts\msvc-build.ps1'
foreach ($required in @($controlPath, $installSqlPath, $upstreamBuildScript)) {
    if (-not (Test-Path -LiteralPath $required -PathType Leaf)) {
        throw "Required upstream file missing: $required"
    }
}

$control = Get-Content -LiteralPath $controlPath -Raw
$escapedVersion = [regex]::Escape($expectedVersion)
if ($control -cnotmatch "(?m)^default_version\s*=\s*'$escapedVersion'\s*$") {
    throw "Upstream control default_version disagrees with pinned manifest version '$expectedVersion'"
}

# Build with upstream's own MSVC recipe (scripts/msvc-build.ps1 at the
# pinned commit) instead of a pgextwin copy of it. That script reads OBJS
# and DATA from the upstream Makefile, compiles layout_check.c first as a
# struct-layout gate, uses /W3 /WX with only the three known conversion
# warnings suppressed, defines PG_TEXTSEARCH_VERSION from the control file,
# links against postgres.lib, and fails unless every MODULE_PATHNAME symbol
# in the DATA SQL files is exported by the DLL. It sets no /fp flag, so
# MSVC's default /fp:precise applies, matching the upstream Makefile's
# -ffp-contract=off (Makefile.win's /fp:fast is deliberately not used).
[void](Initialize-MsvcEnvironment -RequiredTools @('cl.exe', 'link.exe', 'dumpbin.exe'))

[void][IO.Directory]::CreateDirectory($BuildOutputDir)
$dllPath = Join-Path $BuildOutputDir 'pg_textsearch.dll'
if (Test-Path -LiteralPath $dllPath) {
    Remove-Item -LiteralPath $dllPath -Force
}

$tempBase = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$workDir = Join-Path $tempBase ("pg_textsearch-pg$PostgreSqlMajor-" + [Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($workDir)

try {
    # VS 18 MSVC (14.52) emits C4815 for the intentional flexible-array
    # dictionary structs, which upstream's /WX turns into a build failure;
    # upstream's script predates that warning. Suppress only C4815 through
    # the CL environment variable so /WX still gates every other warning.
    $previousCl = $env:CL
    try {
        $env:CL = if ([string]::IsNullOrWhiteSpace($previousCl)) { '/wd4815' } else { "$previousCl /wd4815" }
        & $upstreamBuildScript -PgRoot $PgRoot -WorkDir $workDir -ExpectedMajor "$PostgreSqlMajor"
    }
    finally {
        if ($null -eq $previousCl) { Remove-Item Env:CL -ErrorAction SilentlyContinue }
        else { $env:CL = $previousCl }
    }
    $builtDll = Join-Path $workDir 'pg_textsearch.dll'
    if (-not (Test-Path -LiteralPath $builtDll -PathType Leaf)) {
        throw "Upstream MSVC build did not produce $builtDll"
    }
    Copy-Item -LiteralPath $builtDll -Destination $dllPath -Force

    # Upstream's export gate covers the SQL-bound symbols. Also require the
    # module entry points PostgreSQL and the parallel-build background
    # worker resolve by name, and that the DLL binds to the server binary.
    $exportLines = @(& dumpbin.exe /nologo /exports $dllPath)
    if ($LASTEXITCODE -ne 0) {
        throw "dumpbin /exports failed for $dllPath with exit code $LASTEXITCODE"
    }
    $exported = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($line in $exportLines) {
        $match = [regex]::Match($line, '^\s+\d+\s+[0-9A-Fa-f]+\s+[0-9A-Fa-f]{8}\s+(\S+)')
        if ($match.Success) {
            [void]$exported.Add($match.Groups[1].Value)
        }
    }
    $missing = @(@('Pg_magic_func', '_PG_init', 'tp_parallel_build_worker_main') |
        Where-Object { -not $exported.Contains($_) } | Sort-Object)
    if ($missing.Count -gt 0) {
        throw "Required DLL exports missing from pg_textsearch.dll: $($missing -join ', ')"
    }

    $dependents = @(& dumpbin.exe /nologo /dependents $dllPath)
    if ($LASTEXITCODE -ne 0) {
        throw "dumpbin /dependents failed for $dllPath with exit code $LASTEXITCODE"
    }
    $dependentsText = $dependents -join [Environment]::NewLine
    if ($dependentsText -notmatch 'postgres\.exe' -and $dependentsText -notmatch 'postgres\.dll') {
        throw 'Built pg_textsearch.dll does not depend on postgres.exe or postgres.dll'
    }

    Write-Host "Built pinned pg_textsearch $expectedVersion for PostgreSQL $PostgreSqlMajor with upstream scripts/msvc-build.ps1; verified module entry-point exports ($($exported.Count) total exports)."
}
finally {
    if (Test-Path -LiteralPath $workDir) {
        Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
