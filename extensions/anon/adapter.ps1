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

foreach ($patchName in @('win32-msvc-compat.patch', 'fix-pgrx-sql-graph-cycle.patch')) {
    $patchPath = Join-Path $PSScriptRoot ("patches\$patchName")
    if (-not (Test-Path -LiteralPath $patchPath -PathType Leaf)) {
        throw "Patch missing: $patchPath"
    }
    & git -C $UpstreamDir apply --ignore-space-change $patchPath
    if ($LASTEXITCODE -ne 0) {
        throw "Could not apply patch: $patchName"
    }
}

# EDB Windows PostgreSQL 15 packages omit include/server/parser/gram.h, while
# pgrx-pg-sys 0.19.5's include/pg15.h still includes parser/gramparse.h (removed in pg16.h+).
# Guard GRAMPARSE_H for both bindgen and cc-rs (pgrx-cshim.c) when parser/gram.h is absent.
if ($PostgreSqlMajor -eq 15 -and -not (Test-Path -LiteralPath (Join-Path $PgRoot 'include\server\parser\gram.h'))) {
    if ([string]::IsNullOrWhiteSpace($env:BINDGEN_EXTRA_CLANG_ARGS)) {
        $env:BINDGEN_EXTRA_CLANG_ARGS = '-DGRAMPARSE_H'
    } elseif ($env:BINDGEN_EXTRA_CLANG_ARGS -notmatch '(^|\s)-DGRAMPARSE_H(\s|$)') {
        $env:BINDGEN_EXTRA_CLANG_ARGS = "$($env:BINDGEN_EXTRA_CLANG_ARGS) -DGRAMPARSE_H"
    }

    if ([string]::IsNullOrWhiteSpace($env:CFLAGS)) {
        $env:CFLAGS = '-DGRAMPARSE_H'
    } elseif ($env:CFLAGS -notmatch '(^|\s)[-/]DGRAMPARSE_H(\s|$)') {
        $env:CFLAGS = "$($env:CFLAGS) -DGRAMPARSE_H"
    }
}

$normalizeAnonSql = {
    param([string]$SqlPath, [int]$RunIndex)
    $raw = [IO.File]::ReadAllText($SqlPath, [Text.UTF8Encoding]::new($false))
    $fnIdx = $raw.IndexOf('array_remove_regex', [StringComparison]::Ordinal)
    if ($fnIdx -lt 0) {
        return
    }
    $pattern = '(?ms)^SET anon\.allow_rules_on_catalog TO TRUE;
?
.*?^RESET anon\.allow_rules_on_catalog;
?
?'
    $blockMatches = [regex]::Matches($raw, $pattern)
    if ($blockMatches.Count -eq 0) {
        return
    }
    $needsMove = $false
    foreach ($m in $blockMatches) {
        if ($m.Index -lt $fnIdx) {
            $needsMove = $true
            break
        }
    }
    if (-not $needsMove) {
        return
    }
    $movedBlocks = [Collections.Generic.List[string]]::new()
    foreach ($m in $blockMatches) {
        if ($m.Index -lt $fnIdx) {
            $movedBlocks.Add($m.Value.TrimEnd("`r", "`n"))
        }
    }
    $sb = [Text.StringBuilder]::new()
    $cursor = 0
    foreach ($m in $blockMatches) {
        if ($m.Index -lt $fnIdx) {
            $sb.Append($raw, $cursor, $m.Index - $cursor) | Out-Null
            $cursor = $m.Index + $m.Length
        }
    }
    $sb.Append($raw, $cursor, $raw.Length - $cursor) | Out-Null
    $rebuilt = $sb.ToString().TrimEnd("`r", "`n") + "`n`n" + ($movedBlocks -join "`n`n") + "`n"
    [IO.File]::WriteAllText($SqlPath, $rebuilt, [Text.UTF8Encoding]::new($false))
    Write-Host "Normalized anon SQL (run #$RunIndex): relocated $($movedBlocks.Count) catalog label block(s) after array_remove_regex."
}

$validateAnonSql = {
    param([string]$SqlPath, [int]$RunIndex)
    $generatedSql = Get-Content -LiteralPath $SqlPath -Raw
    $fnPos = $generatedSql.IndexOf('array_remove_regex', [StringComparison]::Ordinal)
    $labelPos = $generatedSql.IndexOf('SECURITY LABEL FOR _catalog', [StringComparison]::Ordinal)
    if ($fnPos -lt 0 -or $labelPos -lt 0 -or $fnPos -gt $labelPos) {
        throw "Generated anon--$expectedVersion.sql (run #$RunIndex) ordering invalid: array_remove_regex ($fnPos) must precede SECURITY LABEL FOR _catalog ($labelPos)."
    }
}

Invoke-PgrxBuild `
    -ExtensionName 'anon' `
    -PgRoot $PgRoot `
    -UpstreamDir $UpstreamDir `
    -BuildOutputDir $BuildOutputDir `
    -PostgreSqlMajor $PostgreSqlMajor `
    -ExpectedVersion $expectedVersion `
    -RequiredExports @('Pg_magic_func', '_PG_init') `
    -VerifySqlDeterminismRuns 2 `
    -NormalizeGeneratedSql $normalizeAnonSql `
    -ValidateGeneratedSql $validateAnonSql
