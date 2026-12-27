#Requires -Version 7.0
<#
.SYNOPSIS
    Builds the pg_stat_monitor Windows package for one PostgreSQL major.

.DESCRIPTION
    Builds upstream percona/pg_stat_monitor 2.4.1 (commit
    33eeadf2a4b7bfe9797fbd867d506a4c0cb176db) with MSVC x64 and the pinned
    Meson 1.8.3 and Ninja 1.11.1.4 installed from PyPI.

    Because the upstream meson.build is a PostgreSQL in-tree contrib fragment
    that cannot be configured standalone, this adapter verifies the pinned C
    source inventory (src/pg_stat_monitor.c, src/hash_query.c, src/guc.c)
    against both src/*.c and upstream meson.build (failing closed on drift),
    copies the upstream tree to a disposable directory, and generates a narrow
    standalone meson.build for pg_stat_monitor.dll wired with vs_module_defs:
    'pgextwin.exports.def'.

    The export surface is a checked-in audit of the 12 PG_FUNCTION_INFO_V1()
    declarations in src/*.c, cross-checked against all 6 install and upgrade
    SQL scripts (9 SQL-referenced C entry points plus 3 audited C-only
    declarations: pg_stat_monitor, pg_stat_monitor_1_0,
    pg_stat_monitor_hook_stats), along with PG_MODULE_MAGIC_EXT (PG18-19) /
    PG_MODULE_MAGIC (PG15-17) and _PG_init in src/pg_stat_monitor.c.

    Two narrow, major-gated compatibility edits are applied to the disposable
    source copy (failing closed if expected source context drifts):
      1. dsa_create_in_place() in src/hash_query.c: MSVC rejects preprocessor
         directives inside a function-like macro/call argument list, so the
         single guarded call is replaced wholesale with LWLockNewTrancheId("pg_stat_monitor_dsa")
         on PG19+ or LWLockNewTrancheId() on PG15-18.
      2. rusagestub.h in src/pg_stat_monitor.c (PG15 only): replaces the
         single #include <sys/resource.h> with a PG15 guard resolving
         rusagestub.h from the PG15 server headers. Not applied on PG16-19.

    For PostgreSQL 19 the build passes -Dc_std=c11, because PostgreSQL 19
    headers use C11 constructs rejected by Meson's default mode.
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

$script:PinnedName = 'pg_stat_monitor'
$script:PinnedUpstreamRepository = 'percona/pg_stat_monitor'
$script:PinnedUpstreamRef = '2.4.1'
$script:PinnedUpstreamVersion = '2.4.1'
$script:PinnedUpstreamCommit = '33eeadf2a4b7bfe9797fbd867d506a4c0cb176db'
$script:PinnedSqlVersion = '2.4'
$script:MesonVersion = '1.8.3'
$script:NinjaVersion = '1.11.1.4'

# Expected upstream C source inventory for the pinned commit above.
$script:ExpectedSources = @(
    'src/guc.c',
    'src/hash_query.c',
    'src/pg_stat_monitor.c'
)

$script:ExpectedSqlFiles = @(
    'pg_stat_monitor--1.0--2.0.sql',
    'pg_stat_monitor--2.0--2.1.sql',
    'pg_stat_monitor--2.0.sql',
    'pg_stat_monitor--2.1--2.2.sql',
    'pg_stat_monitor--2.2--2.3.sql',
    'pg_stat_monitor--2.3--2.4.sql'
)

# Export audit for the pinned commit above. Do not carry this list forward
# to a different pin; regenerate and review it when the source changes.
$script:AuditedFunctions = @(
    'get_histogram_timings',
    'pg_stat_monitor',
    'pg_stat_monitor_1_0',
    'pg_stat_monitor_2_0',
    'pg_stat_monitor_2_1',
    'pg_stat_monitor_2_3',
    'pg_stat_monitor_2_4',
    'pg_stat_monitor_decode_error_level',
    'pg_stat_monitor_get_cmd_type',
    'pg_stat_monitor_hook_stats',
    'pg_stat_monitor_reset',
    'pg_stat_monitor_version'
)

# Audited PG_FUNCTION_INFO_V1() declarations present in the pinned C sources
# that are not directly referenced via MODULE_PATHNAME in the 6 shipped SQL
# scripts (pg_stat_monitor--2.0.sql through pg_stat_monitor--2.3--2.4.sql).
$script:AuditedNonSqlFunctions = @(
    'pg_stat_monitor',
    'pg_stat_monitor_1_0',
    'pg_stat_monitor_hook_stats'
)

function Fail {
    param(
        [Parameter(Mandatory = $true)]
        [string] $Message
    )
    throw $Message
}

function Test-Executable {
    param(
        [Parameter(Mandatory = $true)]
        [string] $Path
    )
    return (Test-Path -LiteralPath $Path -PathType Leaf)
}

function Get-ExtensionDeclaration {
    param(
        [Parameter(Mandatory = $true)]
        [string] $ExtensionRoot
    )
    $declarationPath = Join-Path -Path $ExtensionRoot -ChildPath 'extension.json'
    if (-not (Test-Path -LiteralPath $declarationPath -PathType Leaf)) {
        Fail "Extension declaration was not found at '$declarationPath'."
    }
    $raw = Get-Content -LiteralPath $declarationPath -Raw -Encoding utf8
    $declaration = $raw | ConvertFrom-Json
    if ($null -eq $declaration) {
        Fail "Extension declaration at '$declarationPath' could not be parsed."
    }
    return $declaration
}

function Confirm-PinnedExtensionIdentity {
    param(
        [Parameter(Mandatory = $true)]
        [object] $Declaration
    )
    if ($Declaration.name -ne $script:PinnedName) {
        Fail "Extension name '$($Declaration.name)' does not match the pinned name '$script:PinnedName'."
    }
    if ($Declaration.upstream.repository -ne $script:PinnedUpstreamRepository) {
        Fail "Upstream repository '$($Declaration.upstream.repository)' does not match the pinned repository '$script:PinnedUpstreamRepository'."
    }
    if ($Declaration.upstream.ref -ne $script:PinnedUpstreamRef) {
        Fail "Upstream ref '$($Declaration.upstream.ref)' does not match the pinned ref '$script:PinnedUpstreamRef'."
    }
    if ($Declaration.upstream.version -ne $script:PinnedUpstreamVersion) {
        Fail "Upstream version '$($Declaration.upstream.version)' does not match the pinned version '$script:PinnedUpstreamVersion'."
    }
    if ($Declaration.upstream.commit -ne $script:PinnedUpstreamCommit) {
        Fail "Upstream commit '$($Declaration.upstream.commit)' does not match the pinned commit '$script:PinnedUpstreamCommit'."
    }
    if ([string]$Declaration.packaging.sqlVersion -ne $script:PinnedSqlVersion) {
        Fail "Packaging SQL version '$($Declaration.packaging.sqlVersion)' does not match the pinned SQL version '$script:PinnedSqlVersion'."
    }
}

function Get-UpstreamHeadCommit {
    param(
        [Parameter(Mandatory = $true)]
        [string] $UpstreamDir
    )
    $output = & git.exe -C $UpstreamDir rev-parse HEAD 2>&1
    if ($LASTEXITCODE -ne 0) {
        Fail "Failed to read the upstream source HEAD: $($output -join [Environment]::NewLine)"
    }
    return ($output | Out-String).Trim()
}

function Get-PgMajorFromConfig {
    param(
        [Parameter(Mandatory = $true)]
        [string] $PgConfigPath
    )
    $output = & $PgConfigPath --version 2>&1
    if ($LASTEXITCODE -ne 0) {
        Fail "pg_config.exe --version failed: $($output -join [Environment]::NewLine)"
    }
    $versionText = ($output | Out-String).Trim()
    if ($versionText -notmatch 'PostgreSQL\s+(\d+)\.') {
        Fail "Could not determine the PostgreSQL major from pg_config output: '$versionText'."
    }
    return [int] $Matches[1]
}

function Confirm-SourceInventory {
    param(
        [Parameter(Mandatory = $true)]
        [string] $SourceRoot
    )
    $srcDir = Join-Path -Path $SourceRoot -ChildPath 'src'
    if (-not (Test-Path -LiteralPath $srcDir -PathType Container)) {
        Fail "Upstream source directory was not found at '$srcDir'."
    }

    $discoveredC = @(
        Get-ChildItem -LiteralPath $srcDir -Filter '*.c' -File -Recurse -ErrorAction Stop |
            ForEach-Object {
                $rel = [System.IO.Path]::GetRelativePath($SourceRoot, $_.FullName).Replace('\', '/')
                $rel
            } |
            Sort-Object
    )
    $expectedC = @($script:ExpectedSources | Sort-Object)
    if (($discoveredC -join ',') -cne ($expectedC -join ',')) {
        Fail "Upstream src/*.c inventory drifted. Expected: [$($expectedC -join ', ')]; found: [$($discoveredC -join ', ')]."
    }

    $rootC = @(Get-ChildItem -LiteralPath $SourceRoot -Filter '*.c' -File -ErrorAction Stop)
    if ($rootC.Count -gt 0) {
        Fail "Unexpected root-level C source files found in upstream checkout: $(($rootC.Name | Sort-Object) -join ', ')."
    }

    $upstreamMesonPath = Join-Path -Path $SourceRoot -ChildPath 'meson.build'
    if (-not (Test-Path -LiteralPath $upstreamMesonPath -PathType Leaf)) {
        Fail "Upstream meson.build was not found at '$upstreamMesonPath'."
    }
    $upstreamMeson = Get-Content -LiteralPath $upstreamMesonPath -Raw -Encoding utf8
    $sourcesMatch = [regex]::Match(
        $upstreamMeson,
        '(?s)pg_stat_monitor_sources\s*=\s*files\s*\((.*?)\)'
    )
    if (-not $sourcesMatch.Success) {
        Fail 'Upstream meson.build pg_stat_monitor_sources = files(...) block was not found; refusing to generate standalone meson.build.'
    }
    $mesonSources = @(
        [regex]::Matches($sourcesMatch.Groups[1].Value, "'([^']+)'") |
            ForEach-Object { $_.Groups[1].Value } |
            Sort-Object
    )
    if (($mesonSources -join ',') -cne ($expectedC -join ',')) {
        Fail "Upstream meson.build source list drifted. Expected: [$($expectedC -join ', ')]; found: [$($mesonSources -join ', ')]."
    }
}

function Get-SqlCallableFunctions {
    param(
        [Parameter(Mandatory = $true)]
        [string] $SourceRoot
    )
    $functions = @()
    foreach ($relativePath in $script:ExpectedSources) {
        $fullPath = Join-Path -Path $SourceRoot -ChildPath $relativePath
        if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
            Fail "Expected C source file was not found at '$fullPath'."
        }
        $content = Get-Content -LiteralPath $fullPath -Raw -Encoding utf8
        if ($null -eq $content) {
            $content = ''
        }
        $matches = [regex]::Matches($content, 'PG_FUNCTION_INFO_V1\(\s*([A-Za-z0-9_]+)\s*\)')
        foreach ($match in $matches) {
            $functions += $match.Groups[1].Value
        }
    }
    if ($functions.Count -eq 0) {
        Fail 'No PG_FUNCTION_INFO_V1() declarations were found in the upstream sources.'
    }
    $unique = @($functions | Sort-Object -Unique)
    if ($unique.Count -ne $functions.Count) {
        Fail 'Duplicate PG_FUNCTION_INFO_V1() declarations were found in the upstream sources.'
    }
    return $unique
}

function Confirm-ExportAudit {
    param(
        [Parameter(Mandatory = $true)]
        [string[]] $DiscoveredFunctions
    )
    $missing = @($script:AuditedFunctions | Where-Object { $DiscoveredFunctions -notcontains $_ })
    if ($missing.Count -gt 0) {
        Fail "Audited functions are missing from the upstream sources: $($missing -join ', ')."
    }
    $unapproved = @($DiscoveredFunctions | Where-Object { $script:AuditedFunctions -notcontains $_ })
    if ($unapproved.Count -gt 0) {
        Fail "Unapproved PG_FUNCTION_INFO_V1() declarations were found in the upstream sources; the export audit must be regenerated and reviewed: $($unapproved -join ', ')."
    }
}

function Test-ModuleMagicAndInit {
    param(
        [Parameter(Mandatory = $true)]
        [string] $SourceRoot
    )
    $mainPath = Join-Path -Path $SourceRoot -ChildPath 'src\pg_stat_monitor.c'
    if (-not (Test-Path -LiteralPath $mainPath -PathType Leaf)) {
        Fail "Module source was not found at '$mainPath'."
    }
    $content = Get-Content -LiteralPath $mainPath -Raw -Encoding utf8
    if ($content -notmatch '(?m)^\s*#define\s+BUILD_VERSION\s+"2\.4\.1"\s*$') {
        Fail 'Expected #define BUILD_VERSION "2.4.1" was not found in src/pg_stat_monitor.c.'
    }
    $magicPattern = '(?s)#if\s+PG_VERSION_NUM\s*>=\s*180000\s+PG_MODULE_MAGIC_EXT\(\s*\.name\s*=\s*"pg_stat_monitor"\s*,\s*\.version\s*=\s*BUILD_VERSION\s*\)\s*;\s*#else\s+PG_MODULE_MAGIC\s*;\s*#endif'
    if ($content -notmatch $magicPattern) {
        Fail 'Expected PG_MODULE_MAGIC_EXT (PG18+) / PG_MODULE_MAGIC (PG15-17) branch was not found in src/pg_stat_monitor.c.'
    }
    if ($content -notmatch '(?s)void\s+_PG_init\s*\(\s*void\s*\)') {
        Fail '_PG_init(void) was not found in src/pg_stat_monitor.c.'
    }
}

function Confirm-SqlEntryPoints {
    param(
        [Parameter(Mandatory = $true)]
        [string[]] $SqlPaths
    )
    $sqlReferenced = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($sqlPath in $SqlPaths) {
        $sql = Get-Content -LiteralPath $sqlPath -Raw -Encoding utf8
        if ($null -eq $sql) {
            $sql = ''
        }
        # Two-argument form: AS 'MODULE_PATHNAME', 'c_symbol'
        $explicitMatches = [regex]::Matches(
            $sql,
            "AS\s+'MODULE_PATHNAME'\s*,\s*'([A-Za-z_][A-Za-z0-9_]*)'",
            [System.Text.RegularExpressions.RegexOptions]::IgnoreCase
        )
        foreach ($m in $explicitMatches) {
            [void]$sqlReferenced.Add($m.Groups[1].Value)
        }
        # Single-argument form: CREATE [OR REPLACE] FUNCTION [schema.]name(...) ... AS 'MODULE_PATHNAME'
        $implicitMatches = [regex]::Matches(
            $sql,
            "CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+(?:[A-Za-z_][A-Za-z0-9_]*\.)?([A-Za-z_][A-Za-z0-9_]*)\s*\([^;]*?\bAS\s+'MODULE_PATHNAME'(?!\s*,)",
            [System.Text.RegularExpressions.RegexOptions]::IgnoreCase -bor [System.Text.RegularExpressions.RegexOptions]::Singleline
        )
        foreach ($m in $implicitMatches) {
            [void]$sqlReferenced.Add($m.Groups[1].Value)
        }
    }

    if ($sqlReferenced.Count -eq 0) {
        Fail 'No MODULE_PATHNAME C entry points were discovered in the install or upgrade SQL.'
    }

    $missingInAudit = @($sqlReferenced | Where-Object { $script:AuditedFunctions -notcontains $_ } | Sort-Object)
    if ($missingInAudit.Count -gt 0) {
        Fail "SQL references C entry points missing from the export audit: $($missingInAudit -join ', ')."
    }

    $unreferencedInSql = @($script:AuditedFunctions | Where-Object { -not $sqlReferenced.Contains($_) } | Sort-Object)
    $expectedNonSql = @($script:AuditedNonSqlFunctions | Sort-Object)
    $unexpectedNonSql = @($unreferencedInSql | Where-Object { $expectedNonSql -notcontains $_ })
    $missingNonSql = @($expectedNonSql | Where-Object { $unreferencedInSql -notcontains $_ })
    if ($unexpectedNonSql.Count -gt 0 -or $missingNonSql.Count -gt 0) {
        Fail "SQL/C entry-point cross-check mismatch. Unexpected non-SQL declarations: [$($unexpectedNonSql -join ', ')]; expected non-SQL declarations now referenced or missing: [$($missingNonSql -join ', ')]."
    }
}

# The Ninja binary reports its own version (1.11.1.git.kitware.jobserver-1),
# not the pip package version, so verify the installed package metadata
# instead of the binary --version output.
function Get-PythonModuleVersion {
    param(
        [Parameter(Mandatory = $true)]
        [string] $PythonPath,

        [Parameter(Mandatory = $true)]
        [string] $Package,

        [Parameter(Mandatory = $true)]
        [string] $ExpectedVersion,

        [Parameter(Mandatory = $true)]
        [string] $Label
    )
    $output = & $PythonPath -c "import importlib.metadata,sys; print(importlib.metadata.version(sys.argv[1]))" $Package 2>&1
    if ($LASTEXITCODE -ne 0) {
        Fail "$Label version check failed: $($output -join [Environment]::NewLine)"
    }
    $version = ($output | Out-String).Trim()
    if ($version -ne $ExpectedVersion) {
        Fail "$Label version '$version' does not match the pinned version '$ExpectedVersion'."
    }
}

function Update-DsaCreateInPlace {
    param(
        [Parameter(Mandatory = $true)]
        [string] $SourceCopy,

        [Parameter(Mandatory = $true)]
        [int] $Major
    )
    $hashPath = Join-Path -Path $SourceCopy -ChildPath 'src\hash_query.c'
    if (-not (Test-Path -LiteralPath $hashPath -PathType Leaf)) {
        Fail "Expected source file was not found at '$hashPath'."
    }
    $hashSource = [System.IO.File]::ReadAllText($hashPath, [System.Text.Encoding]::UTF8)

    # Confirm there is exactly one dsa_create_in_place call in src/hash_query.c
    # and that it matches the exact guarded form expected at the pinned commit.
    $allCalls = [regex]::Matches($hashSource, '\bdsa_create_in_place\s*\(')
    if ($allCalls.Count -ne 1) {
        Fail "Expected exactly 1 dsa_create_in_place() call in src/hash_query.c, found $($allCalls.Count)."
    }

    $guardedPattern = '(?s)dsa\s*=\s*dsa_create_in_place\(\s*pgsm->raw_dsa_area\s*,\s*pgsm_query_area_size\(\)\s*,\s*#if\s+PG_VERSION_NUM\s*>=\s*190000\s+LWLockNewTrancheId\("pg_stat_monitor_dsa"\)\s*,\s*0\);\s*#else\s+LWLockNewTrancheId\(\)\s*,\s*0\);\s*#endif'
    $guardedMatches = [regex]::Matches($hashSource, $guardedPattern)
    if ($guardedMatches.Count -ne 1) {
        Fail "Expected exactly 1 guarded dsa_create_in_place() call context in src/hash_query.c, found $($guardedMatches.Count)."
    }

    $trancheExpr = if ($Major -ge 19) { 'LWLockNewTrancheId("pg_stat_monitor_dsa")' } else { 'LWLockNewTrancheId()' }
    $replacement = "dsa = dsa_create_in_place(pgsm->raw_dsa_area, pgsm_query_area_size(), $trancheExpr, 0);"
    $updated = [regex]::Replace($hashSource, $guardedPattern, $replacement, 1)
    [System.IO.File]::WriteAllText($hashPath, $updated, [System.Text.UTF8Encoding]::new($false))
}

function Update-Pg15ResourceHeader {
    param(
        [Parameter(Mandatory = $true)]
        [string] $SourceCopy,

        [Parameter(Mandatory = $true)]
        [string] $PgConfigPath
    )
    $pgServerDir = (& $PgConfigPath --includedir-server 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($pgServerDir)) {
        Fail 'pg_config.exe --includedir-server failed while resolving PG15 rusagestub.h.'
    }
    $rusageHeader = Join-Path -Path $pgServerDir -ChildPath 'rusagestub.h'
    if (-not (Test-Path -LiteralPath $rusageHeader -PathType Leaf)) {
        Fail "PG15 header rusagestub.h was not found at '$rusageHeader'."
    }

    $mainPath = Join-Path -Path $SourceCopy -ChildPath 'src\pg_stat_monitor.c'
    if (-not (Test-Path -LiteralPath $mainPath -PathType Leaf)) {
        Fail "Expected source file was not found at '$mainPath'."
    }
    $content = [System.IO.File]::ReadAllText($mainPath, [System.Text.Encoding]::UTF8)
    $headerLine = '#include <sys/resource.h>'
    $matches = [regex]::Matches($content, '(?m)^\s*' + [regex]::Escape($headerLine) + '\s*$')
    if ($matches.Count -ne 1) {
        Fail "Expected exactly 1 '$headerLine' directive in src/pg_stat_monitor.c, found $($matches.Count)."
    }
    $replacement = "#if PG_VERSION_NUM < 160000`n#include `"rusagestub.h`"`n#else`n$headerLine`n#endif"
    $updated = [regex]::Replace($content, '(?m)^\s*' + [regex]::Escape($headerLine) + '\s*$', $replacement, 1)
    [System.IO.File]::WriteAllText($mainPath, $updated, [System.Text.UTF8Encoding]::new($false))
}

function New-ExportDefinition {
    param(
        [Parameter(Mandatory = $true)]
        [string] $DefinitionPath
    )
    $exports = @('Pg_magic_func', '_PG_init') + $script:AuditedFunctions
    foreach ($function in $script:AuditedFunctions) {
        $exports += "pg_finfo_$function"
    }
    $definitionLines = @('LIBRARY pg_stat_monitor', 'EXPORTS') + $exports
    Set-Content -LiteralPath $DefinitionPath -Value $definitionLines -Encoding ascii
}

function Write-StandaloneMesonProject {
    param(
        [Parameter(Mandatory = $true)]
        [string] $SourceCopy
    )
    $mesonContent = @"
project('pg_stat_monitor', 'c', version: '$($script:PinnedUpstreamVersion)')
pg_config = find_program('pg_config', required: true)
pgincludedir = run_command(pg_config, '--includedir', check: true).stdout().strip()
pgserverdir = run_command(pg_config, '--includedir-server', check: true).stdout().strip()
pglibdir = run_command(pg_config, '--libdir', check: true).stdout().strip()
postgres_lib = meson.get_compiler('c').find_library('postgres', dirs: pglibdir, required: true)
shared_module('pg_stat_monitor',
  files('src/pg_stat_monitor.c', 'src/hash_query.c', 'src/guc.c'),
  include_directories: [pgserverdir / 'port/win32_msvc', pgserverdir / 'port/win32', pgserverdir, pgincludedir, 'src'],
  dependencies: postgres_lib,
  vs_module_defs: 'pgextwin.exports.def',
  c_args: ['/DWIN32', '/Zc:preprocessor'],
  link_args: ['ws2_32.lib'],
  name_prefix: '',
  install: false
)
"@
    $mesonPath = Join-Path -Path $SourceCopy -ChildPath 'meson.build'
    [System.IO.File]::WriteAllText($mesonPath, $mesonContent, [System.Text.UTF8Encoding]::new($false))
}

function Get-DllExports {
    param(
        [Parameter(Mandatory = $true)]
        [string] $DllPath
    )
    $output = & dumpbin.exe /EXPORTS $DllPath 2>&1
    if ($LASTEXITCODE -ne 0) {
        Fail "dumpbin /EXPORTS failed for '$DllPath': $($output -join [Environment]::NewLine)"
    }
    $exports = @()
    foreach ($line in ($output -split "`n")) {
        $match = [regex]::Match($line, '^\s*\d+\s+[0-9A-Fa-f]+\s+[0-9A-Fa-f]+\s+(\S+)\s*$')
        if ($match.Success) {
            $exports += $match.Groups[1].Value
        }
    }
    return @($exports | Sort-Object -Unique)
}

function Confirm-DllExports {
    param(
        [Parameter(Mandatory = $true)]
        [string] $DllPath,

        [Parameter(Mandatory = $true)]
        [string] $PgRoot
    )
    $expected = @('Pg_magic_func', '_PG_init') + $script:AuditedFunctions
    foreach ($function in $script:AuditedFunctions) {
        $expected += "pg_finfo_$function"
    }
    $expected = @($expected | Sort-Object -Unique)
    $actual = Get-DllExports -DllPath $DllPath
    $missing = @($expected | Where-Object { $actual -notcontains $_ })
    if ($missing.Count -gt 0) {
        Fail "The built DLL is missing expected exports: $($missing -join ', ')."
    }
    $extra = @($actual | Where-Object { $expected -notcontains $_ })
    if ($extra.Count -gt 0) {
        Fail "The built DLL has unexpected exports: $($extra -join ', ')."
    }
    $dependents = & dumpbin.exe /DEPENDENTS $DllPath 2>&1
    if ($LASTEXITCODE -ne 0) {
        Fail "dumpbin /DEPENDENTS failed for '$DllPath': $($dependents -join [Environment]::NewLine)"
    }
    $dependentsText = ($dependents | Out-String)
    if ($dependentsText -notmatch 'postgres\.exe' -and $dependentsText -notmatch 'postgres\.dll') {
        Fail 'The built DLL does not depend on postgres.exe or postgres.dll.'
    }
    $icuMatches = [regex]::Matches($dependentsText, '(?im)^\s*(icu[A-Za-z0-9_]*\.dll)\s*$')
    foreach ($icuMatch in $icuMatches) {
        $icuDll = $icuMatch.Groups[1].Value
        $pgBinIcu = Join-Path -Path (Join-Path -Path $PgRoot -ChildPath 'bin') -ChildPath $icuDll
        if (-not (Test-Path -LiteralPath $pgBinIcu -PathType Leaf)) {
            Fail "The built DLL depends on '$icuDll', which was not found in the selected PostgreSQL bin directory '$pgBinIcu'."
        }
    }
}

$extensionRoot = $PSScriptRoot

$declaration = Get-ExtensionDeclaration -ExtensionRoot $extensionRoot
Confirm-PinnedExtensionIdentity -Declaration $declaration

if ($PostgreSqlMajor -lt 15 -or $PostgreSqlMajor -gt 19) {
    Fail "PostgreSQL major $PostgreSqlMajor is not supported by pg_stat_monitor (supported majors: 15-19)."
}

$pgConfigPath = Join-Path -Path $PgRoot -ChildPath 'bin\pg_config.exe'
if (-not (Test-Executable -Path $pgConfigPath)) {
    Fail "pg_config.exe was not found at '$pgConfigPath'."
}

$pgMajor = Get-PgMajorFromConfig -PgConfigPath $pgConfigPath
if ($pgMajor -ne $PostgreSqlMajor) {
    Fail "pg_config.exe reports PostgreSQL $pgMajor, but PostgreSQL $PostgreSqlMajor was requested."
}

$upstreamHead = Get-UpstreamHeadCommit -UpstreamDir $UpstreamDir
if ($upstreamHead -ne $script:PinnedUpstreamCommit) {
    Fail "Upstream source HEAD '$upstreamHead' does not match the pinned commit '$script:PinnedUpstreamCommit'."
}

$controlPath = Join-Path -Path $UpstreamDir -ChildPath 'pg_stat_monitor.control'
if (-not (Test-Path -LiteralPath $controlPath -PathType Leaf)) {
    Fail "Upstream control file was not found at '$controlPath'."
}
$control = Get-Content -LiteralPath $controlPath -Raw -Encoding utf8
if ($control -notmatch "(?m)^\s*default_version\s*=\s*'2\.4'\s*$") {
    Fail "Upstream control file does not report default_version = '2.4'."
}

$sqlFiles = @(Get-ChildItem -Path $UpstreamDir -Filter 'pg_stat_monitor--*.sql' -File | Sort-Object Name)
$expectedSqlSorted = @($script:ExpectedSqlFiles | Sort-Object)
if (($sqlFiles.Name -join ',') -cne ($expectedSqlSorted -join ',')) {
    Fail "Upstream SQL file set drifted. Expected: [$($expectedSqlSorted -join ', ')]; found: [$($sqlFiles.Name -join ', ')]."
}

Confirm-SourceInventory -SourceRoot $UpstreamDir
$discoveredFunctions = Get-SqlCallableFunctions -SourceRoot $UpstreamDir
Confirm-ExportAudit -DiscoveredFunctions $discoveredFunctions
Test-ModuleMagicAndInit -SourceRoot $UpstreamDir
Confirm-SqlEntryPoints -SqlPaths $sqlFiles.FullName

. (Join-Path -Path $PSScriptRoot -ChildPath '..\..\scripts\msvc-direct-build.ps1')
Initialize-MsvcEnvironment -RequiredTools @('cl.exe', 'link.exe', 'dumpbin.exe')

# Meson and Ninja are not Visual Studio tools, so install the pinned
# versions from PyPI with the Python available on the runner instead of
# asking the MSVC helper to look for them.
$python = (Get-Command python.exe -ErrorAction Stop).Source
$wheelHelper = Join-Path -Path $PSScriptRoot -ChildPath '..\..\scripts\pinned-meson-ninja-wheels.py'
& $python $wheelHelper --extension 'pg_stat_monitor' --pg-major $PostgreSqlMajor
if ($LASTEXITCODE -ne 0) { Fail 'Pinned Meson/Ninja installation failed.' }

Get-PythonModuleVersion -PythonPath $python -Package 'meson' -ExpectedVersion $script:MesonVersion -Label 'Meson'
Get-PythonModuleVersion -PythonPath $python -Package 'ninja' -ExpectedVersion $script:NinjaVersion -Label 'Ninja'

$env:PATH = (Join-Path -Path $PgRoot -ChildPath 'bin') + [IO.Path]::PathSeparator + $env:PATH

$temporaryRoot = New-Item -ItemType Directory -Path (Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath ('pg-stat-monitor-' + [Guid]::NewGuid().ToString('N')))
$sourceCopy = Join-Path -Path $temporaryRoot.FullName -ChildPath 'src'
$buildDir = Join-Path -Path $temporaryRoot.FullName -ChildPath 'build'
try {
    New-Item -ItemType Directory -Force -Path $sourceCopy | Out-Null
    Get-ChildItem -LiteralPath $UpstreamDir | Where-Object { $_.Name -ne '.git' } | Copy-Item -Destination $sourceCopy -Recurse -Force

    Update-DsaCreateInPlace -SourceCopy $sourceCopy -Major $PostgreSqlMajor
    if ($PostgreSqlMajor -eq 15) {
        Update-Pg15ResourceHeader -SourceCopy $sourceCopy -PgConfigPath $pgConfigPath
    }

    New-ExportDefinition -DefinitionPath (Join-Path -Path $sourceCopy -ChildPath 'pgextwin.exports.def')
    Write-StandaloneMesonProject -SourceCopy $sourceCopy

    New-Item -ItemType Directory -Force -Path $buildDir | Out-Null
    $setupArgs = @('setup', $buildDir, $sourceCopy, '--buildtype=release', '--backend', 'ninja', '--wipe')
    if ($PostgreSqlMajor -eq 19) {
        $setupArgs += '-Dc_std=c11'
    }
    & $python -m mesonbuild.mesonmain @setupArgs
    if ($LASTEXITCODE -ne 0) {
        Fail "meson setup failed with exit code $LASTEXITCODE."
    }

    & $python -m mesonbuild.mesonmain compile -C $buildDir
    if ($LASTEXITCODE -ne 0) {
        Fail "ninja failed with exit code $LASTEXITCODE."
    }

    $dllPath = Join-Path -Path $buildDir -ChildPath 'pg_stat_monitor.dll'
    if (-not (Test-Path -LiteralPath $dllPath -PathType Leaf)) {
        Fail "Build output was not found at '$dllPath'."
    }
    $dllFiles = @(Get-ChildItem -LiteralPath $buildDir -Filter 'pg_stat_monitor.dll' -File)
    if ($dllFiles.Count -ne 1 -or $dllFiles[0].Name -cne 'pg_stat_monitor.dll') {
        Fail 'The build output module is not exactly pg_stat_monitor.dll.'
    }
    Confirm-DllExports -DllPath $dllPath -PgRoot $PgRoot

    New-Item -ItemType Directory -Force -Path $BuildOutputDir | Out-Null
    Copy-Item -LiteralPath $dllPath -Destination (Join-Path -Path $BuildOutputDir -ChildPath 'pg_stat_monitor.dll') -Force
}
finally {
    if ($null -ne $temporaryRoot -and (Test-Path -LiteralPath $temporaryRoot.FullName)) {
        Remove-Item -LiteralPath $temporaryRoot.FullName -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Host "Built pg_stat_monitor 2.4.1 for PostgreSQL $PostgreSqlMajor."
