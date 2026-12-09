#Requires -Version 7.0
<#
.SYNOPSIS
    Builds the anon (PostgreSQL Anonymizer) extension via cargo-pgrx + MSVC x64.

.DESCRIPTION
    Builds dalibo/postgresql_anonymizer pinned at tag 3.4.0
    (commit af44448668924dbe4c9b952ef7cc4ccf8b7091b3, Cargo.toml pgrx = "0.19.3",
    Cargo.lock pgrx = "0.19.5") using cargo pgrx package against the installed
    Windows x64 PostgreSQL pg_config.

    NOTE: Execution under pgextwin's central isolated adapter environment requires
    Muse's architectural decisions documented in the PR description:
      1. GitLab upstream checkout support (dalibo/postgresql_anonymizer is on GitLab).
      2. Rust / cargo-pgrx / libclang toolchain availability inside the sanitized
         central-package.py adapter environment.
#>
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

$config = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'extension.json') -Raw | ConvertFrom-Json
$expectedCommit = [string]$config.upstream.commit
$expectedVersion = [string]$config.upstream.version
if ($expectedCommit -cnotmatch '^[a-f0-9]{40}$' -or $config.upstream.repository -cne 'dalibo/postgresql_anonymizer') {
    throw 'Invalid upstream identity in extension.json'
}
if ($PostgreSqlMajor -notin @(15, 16, 17, 18, 19)) {
    throw "Unsupported PostgreSQL major for anon: $PostgreSqlMajor"
}

$actualCommit = (& git -C $UpstreamDir rev-parse HEAD).Trim().ToLowerInvariant()
if ($LASTEXITCODE -ne 0 -or $actualCommit -cne $expectedCommit) {
    throw "Upstream commit mismatch: expected $expectedCommit, got $actualCommit"
}

Initialize-MsvcEnvironment

$pgConfig = Join-Path $PgRoot 'bin\pg_config.exe'
if (-not (Test-Path -LiteralPath $pgConfig)) {
    throw "pg_config.exe not found at $pgConfig"
}

$cargoCmd = Get-Command cargo -ErrorAction SilentlyContinue
if (-not $cargoCmd) {
    throw 'cargo is not available on PATH inside the isolated adapter environment. See PR design decision for Rust/cargo-pgrx toolchain provisioning.'
}

$pgrxVersionCheck = & cargo pgrx --version 2>&1
if ($LASTEXITCODE -ne 0) {
    throw "cargo-pgrx is not installed or not reachable in the isolated adapter environment: $pgrxVersionCheck"
}

$pgFeature = "pg$PostgreSqlMajor"
$workRoot = [IO.Directory]::CreateTempSubdirectory('pgextwin-anon-pgrx-').FullName

try {
    $env:PGRX_HOME = Join-Path $workRoot 'pgrx-home'
    $env:CARGO_TARGET_DIR = Join-Path $workRoot 'target'
    New-Item -Path $env:PGRX_HOME -ItemType Directory -Force | Out-Null

    Push-Location -LiteralPath $UpstreamDir
    try {
        & cargo pgrx init "--$pgFeature=$pgConfig"
        if ($LASTEXITCODE -ne 0) {
            throw "cargo pgrx init failed for $pgFeature"
        }

        & cargo pgrx package --pg-config $pgConfig --no-default-features --features $pgFeature
        if ($LASTEXITCODE -ne 0) {
            throw "cargo pgrx package failed for $pgFeature"
        }
    } finally {
        Pop-Location
    }

    $pkgRoot = Join-Path $env:CARGO_TARGET_DIR "release\anon-$pgFeature"
    if (-not (Test-Path -LiteralPath $pkgRoot)) {
        throw "Expected cargo pgrx package output directory not found: $pkgRoot"
    }

    $dll = Get-ChildItem -LiteralPath $pkgRoot -Recurse -Filter 'anon.dll' -File | Select-Object -First 1
    $control = Get-ChildItem -LiteralPath $pkgRoot -Recurse -Filter 'anon.control' -File | Select-Object -First 1
    $sqlName = "anon--$expectedVersion.sql"
    $sql = Get-ChildItem -LiteralPath $pkgRoot -Recurse -Filter $sqlName -File | Select-Object -First 1

    if (-not $dll) { throw "Generated anon.dll not found under $pkgRoot" }
    if (-not $control) { throw "Generated anon.control not found under $pkgRoot" }
    if (-not $sql) { throw "Generated $sqlName not found under $pkgRoot" }

    $controlText = Get-Content -LiteralPath $control.FullName -Raw
    if ($controlText -match '@CARGO_VERSION@') {
        throw 'anon.control still contains unsubstituted @CARGO_VERSION@ placeholder'
    }
    if ($controlText -notmatch ("default_version\s*=\s*'" + [regex]::Escape($expectedVersion) + "'")) {
        throw "anon.control default_version does not match expected $expectedVersion"
    }

    New-Item -Path $BuildOutputDir -ItemType Directory -Force | Out-Null
    Copy-Item -LiteralPath $dll.FullName -Destination (Join-Path $BuildOutputDir 'anon.dll') -Force
    Copy-Item -LiteralPath $control.FullName -Destination (Join-Path $BuildOutputDir 'anon.control') -Force
    Copy-Item -LiteralPath $sql.FullName -Destination (Join-Path $BuildOutputDir $sqlName) -Force

    $dumpbin = Get-Command dumpbin.exe -ErrorAction SilentlyContinue
    if ($dumpbin) {
        $exports = & $dumpbin.Source /exports (Join-Path $BuildOutputDir 'anon.dll')
        if ($LASTEXITCODE -ne 0) {
            throw 'dumpbin /exports failed on anon.dll'
        }
        $exportText = $exports -join "`n"
        foreach ($sym in @('Pg_magic_func', '_PG_init')) {
            if ($exportText -notmatch [regex]::Escape($sym)) {
                throw "Expected symbol '$sym' not exported by anon.dll"
            }
        }
    }
} finally {
    if (Test-Path -LiteralPath $workRoot) {
        Remove-Item -LiteralPath $workRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
