#Requires -Version 7.0
<#
.SYNOPSIS
    Builds the anon (PostgreSQL Anonymizer) extension via shared cargo-pgrx + MSVC helper.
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

. (Join-Path $PSScriptRoot '..\..\scripts\pgrx-build.ps1')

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

Invoke-PgrxBuild `
    -ExtensionName 'anon' `
    -PgRoot $PgRoot `
    -UpstreamDir $UpstreamDir `
    -BuildOutputDir $BuildOutputDir `
    -PostgreSqlMajor $PostgreSqlMajor `
    -ExpectedVersion $expectedVersion `
    -RequiredExports @('Pg_magic_func', '_PG_init')
