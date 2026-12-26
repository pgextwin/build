#Requires -Version 7.0
<#
.SYNOPSIS
    Builds the plpgsql_check Windows package for one PostgreSQL major.

.DESCRIPTION
    Builds the declared upstream plpgsql_check version from an explicitly audited pin
    with MSVC x64 and the pinned Meson 1.8.3 and Ninja 1.11.1.4 installed
    from PyPI, following the upstream Meson route
    (python -m mesonbuild.mesonmain setup --buildtype release --backend ninja,
    then python -m mesonbuild.mesonmain compile).

    The export surface is a checked-in audit, not a scan of whatever the
    source happens to declare: the adapter selects the audited SQL-callable C
    function list for the declared pin (23 for v2.11.3, 25 for v2.12.1),
    cross-checks each one against the
    PG_FUNCTION_INFO_V1() declarations in src/*.c and against the install
    SQL, and audits the hook callbacks registered by _PG_init. It fails on
    any missing, duplicate, unapproved or newly discovered declaration.
    It also verifies PG_MODULE_MAGIC in
    src/plpgsql_check.c and the _PG_init definition there, generates
    pgextwin.exports.def (LIBRARY plpgsql_check, Pg_magic_func, _PG_init
    and the audited SQL-function / hook-callback / pg_finfo_<function>
    exports), and inserts
    vs_module_defs: 'pgextwin.exports.def' into the single expected
    Meson module_lib = shared_module(...) block. The upstream source is
    copied to a disposable directory first, so the checked-out source
    is never patched in place; only the copy's meson.build and profiler
    startup initialization are changed, and the build directory is disposable.

    For PostgreSQL 19 the build passes -Dc_std=c11, because PostgreSQL 19
    headers use C11 constructs rejected by Meson's default mode.
    The built plpgsql_check.dll is copied to the build output directory
    for packaging. The control file and the install SQL are shipped from
    the pinned upstream checkout by the packaging step, not by this
    adapter; this adapter only verifies that they report the pinned SQL
    version (2.11 for v2.11.3, 2.12 for v2.12.1).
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

$script:PinnedName = 'plpgsql_check'
$script:PinnedUpstreamRepository = 'okbob/plpgsql_check'
$script:PinnedUpstreamRef = 'v2.11.3'
$script:PinnedUpstreamVersion = '2.11.3'
$script:PinnedUpstreamCommit = 'e4ac8784f36d9a5730dc014d75e222130c3e2441'
$script:PinnedSqlVersion = '2.11'
$script:MesonVersion = '1.8.3'
$script:NinjaVersion = '1.11.1.4'

# Export audit for the current main pin: v2.11.3 / e4ac8784f36d9a5730dc014d75e222130c3e2441
# (SQL default_version 2.11, plpgsql_check--2.11.sql).
# Regenerated for v2.11.3 from all 20 src/*.c files and the install SQL:
# 23 declarations, 23 unique, all 23 referenced in SQL.
# Do not carry this list forward to another pin without regenerating and reviewing it.
$script:AuditedFunctionsV2113 = @(
    'plpgsql_check_function',
    'plpgsql_check_function_name',
    'plpgsql_check_function_tb',
    'plpgsql_check_function_tb_name',
    'plpgsql_check_pragma',
    'plpgsql_check_profiler_ctrl',
    'plpgsql_check_tracer_ctrl',
    'plpgsql_coverage_branches',
    'plpgsql_coverage_branches_name',
    'plpgsql_coverage_statements',
    'plpgsql_coverage_statements_name',
    'plpgsql_make_pragma',
    'plpgsql_profiler_function_statements_tb',
    'plpgsql_profiler_function_statements_tb_name',
    'plpgsql_profiler_function_tb',
    'plpgsql_profiler_function_tb_name',
    'plpgsql_profiler_functions_all_tb',
    'plpgsql_profiler_install_fake_queryid_hook',
    'plpgsql_profiler_remove_fake_queryid_hook',
    'plpgsql_profiler_reset',
    'plpgsql_profiler_reset_all',
    'plpgsql_show_dependency_tb',
    'plpgsql_show_dependency_tb_name'
)

# Export audit for the next approved pin: v2.12.1 / 12c9e748218eac6c04a5dd57b4a6974826fbbf6d
# (SQL default_version 2.12, plpgsql_check--2.12.sql).
# Regenerated for v2.12.1 from all 20 src/*.c files and plpgsql_check--2.12.sql:
# 25 declarations, 25 unique, all 25 referenced in SQL
# (+2 in src/tablefunc.c: plpgsql_profiler_function_branches_tb,
# plpgsql_profiler_function_branches_tb_name).
# Do not carry this list forward to another pin without regenerating and reviewing it.
$script:AuditedFunctionsV2121 = @(
    'plpgsql_check_function',
    'plpgsql_check_function_name',
    'plpgsql_check_function_tb',
    'plpgsql_check_function_tb_name',
    'plpgsql_check_pragma',
    'plpgsql_check_profiler_ctrl',
    'plpgsql_check_tracer_ctrl',
    'plpgsql_coverage_branches',
    'plpgsql_coverage_branches_name',
    'plpgsql_coverage_statements',
    'plpgsql_coverage_statements_name',
    'plpgsql_make_pragma',
    'plpgsql_profiler_function_branches_tb',
    'plpgsql_profiler_function_branches_tb_name',
    'plpgsql_profiler_function_statements_tb',
    'plpgsql_profiler_function_statements_tb_name',
    'plpgsql_profiler_function_tb',
    'plpgsql_profiler_function_tb_name',
    'plpgsql_profiler_functions_all_tb',
    'plpgsql_profiler_install_fake_queryid_hook',
    'plpgsql_profiler_remove_fake_queryid_hook',
    'plpgsql_profiler_reset',
    'plpgsql_profiler_reset_all',
    'plpgsql_show_dependency_tb',
    'plpgsql_show_dependency_tb_name'
)

$script:AuditedFunctions = $script:AuditedFunctionsV2113

# Exported function-pointer callbacks registered by _PG_init for the exact
# audited v2.11.3 and v2.12.1 pins. PostgreSQL 15+ requires both profiler
# shmem hooks to be reachable outside the DLL. Keep this list in sync with
# the audited assignments in src/plpgsql_check.c.
$script:AuditedHookCallbacks = @(
    'plpgsql_check_profiler_shmem_request',
    'plpgsql_check_profiler_shmem_startup'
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
    # Select the next audited pin only as an exact ref/version/commit tuple.
    # Keep the current main pin (v2.11.3 / SQL 2.11 / 23 functions) usable until
    # the genuine manifest-only candidate (v2.12.1 / SQL 2.12 / 25 functions)
    # is regenerated on a protected main containing this housing change.
    if ($Declaration.upstream.ref -ceq 'v2.12.1' -and
        $Declaration.upstream.version -ceq '2.12.1' -and
        $Declaration.upstream.commit -ceq '12c9e748218eac6c04a5dd57b4a6974826fbbf6d') {
        $script:PinnedUpstreamRef = 'v2.12.1'
        $script:PinnedUpstreamVersion = '2.12.1'
        $script:PinnedUpstreamCommit = '12c9e748218eac6c04a5dd57b4a6974826fbbf6d'
        $script:PinnedSqlVersion = '2.12'
        $script:AuditedFunctions = $script:AuditedFunctionsV2121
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

function Get-SqlCallableFunctions {
    param(
        [Parameter(Mandatory = $true)]
        [string] $SourceRoot
    )
    $sourceDirectory = Join-Path -Path $SourceRoot -ChildPath 'src'
    $sourceFiles = Get-ChildItem -LiteralPath $sourceDirectory -Filter '*.c' -File -ErrorAction Stop
    if ($sourceFiles.Count -eq 0) {
        Fail "No C sources were found in '$sourceDirectory'."
    }
    $functions = @()
    foreach ($sourceFile in $sourceFiles) {
        $content = Get-Content -LiteralPath $sourceFile.FullName -Raw -Encoding utf8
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

function Confirm-HookCallbackExportAudit {
    param(
        [Parameter(Mandatory = $true)]
        [string] $SourceRoot
    )
    $modulePath = Join-Path -Path $SourceRoot -ChildPath 'src\plpgsql_check.c'
    $content = Get-Content -LiteralPath $modulePath -Raw -Encoding utf8
    $registeredCallbacks = @(
        [regex]::Matches($content, '(?m)^\s*[A-Za-z0-9_]+_hook\s*=\s*([A-Za-z0-9_]+)\s*;') |
            ForEach-Object { $_.Groups[1].Value } |
            Where-Object { $_ -notmatch '_hook$' } |
            Sort-Object -Unique
    )
    $missing = @($script:AuditedHookCallbacks | Where-Object { $registeredCallbacks -notcontains $_ })
    if ($missing.Count -gt 0) {
        Fail "Audited _PG_init hook callbacks are not registered by the pinned source: $($missing -join ', ')."
    }
    $unapproved = @($registeredCallbacks | Where-Object { $script:AuditedHookCallbacks -notcontains $_ })
    if ($unapproved.Count -gt 0) {
        Fail "Unapproved _PG_init hook callbacks were found; the export audit must be regenerated and reviewed: $($unapproved -join ', ')."
    }
}

function Repair-ProfilerShmemStartupState {
    param(
        [Parameter(Mandatory = $true)]
        [string] $SourceCopy
    )

    # A process attaching to preloaded shared memory may not have run the
    # postmaster's shmem_request_hook. Restore its local sizing from state
    # initialized by the postmaster before attaching to the statement array.
    $profilerPath = Join-Path -Path $SourceCopy -ChildPath 'src\profiler.c'
    if (-not (Test-Path -LiteralPath $profilerPath -PathType Leaf)) {
        Fail "Profiler source was not found at '$profilerPath'."
    }
    $content = Get-Content -LiteralPath $profilerPath -Raw -Encoding utf8
    $pattern = '(?m)^(\t)\}\r?\n\r?\n(\t)SharedStmtStatsArray = ShmemInitStruct\("plpgsql_check profiler shared statements stats",'
    $matches = [regex]::Matches($content, $pattern)
    if ($matches.Count -ne 1) {
        Fail 'Profiler shared-memory startup block changed; refusing to apply the audited per-process size fix.'
    }
    $newline = if ($content.Contains("`r`n")) { "`r`n" } else { "`n" }
    $replacement = '$1}' + $newline + $newline +
        '$1/* Restore per-process sizing from the shared state allocated by the postmaster. */' + $newline +
        '$1estimated_stmt_stats_count = profiler_ss->stmt_stats_count;' + $newline +
        '$1starttime_max_stat_size = profiler_ss->starttime_max_stat_size;' + $newline + $newline +
        '$2SharedStmtStatsArray = ShmemInitStruct("plpgsql_check profiler shared statements stats",'
    $content = [regex]::Replace($content, $pattern, $replacement, 1)
    Set-Content -LiteralPath $profilerPath -Value $content -Encoding utf8
    Write-Host 'Applied profiler shared-memory startup size rehydration from ProfilerSharedState.'
}

function Test-ModuleMagicAndInit {
    param(
        [Parameter(Mandatory = $true)]
        [string] $SourceRoot
    )
    $modulePath = Join-Path -Path $SourceRoot -ChildPath 'src\plpgsql_check.c'
    if (-not (Test-Path -LiteralPath $modulePath -PathType Leaf)) {
        Fail "Module source was not found at '$modulePath'."
    }
    $content = Get-Content -LiteralPath $modulePath -Raw -Encoding utf8
    if ($content -notmatch 'PG_MODULE_MAGIC') {
        Fail 'PG_MODULE_MAGIC was not found in src/plpgsql_check.c.'
    }
    if ($content -notmatch '"plpgsql_check"') {
        Fail 'The module name "plpgsql_check" was not found in the PG_MODULE_MAGIC block in src/plpgsql_check.c.'
    }
    if ($content -notmatch ('"' + [regex]::Escape($script:PinnedUpstreamVersion) + '"')) {
        Fail "The module version '$script:PinnedUpstreamVersion' was not found in the PG_MODULE_MAGIC block in src/plpgsql_check.c."
    }
    if ($content -notmatch 'void\s+_PG_init\s*\(') {
        Fail '_PG_init was not found in src/plpgsql_check.c.'
    }
}

function Confirm-SqlEntryPoints {
    param(
        [Parameter(Mandatory = $true)]
        [string] $SqlPath
    )
    $sql = Get-Content -LiteralPath $SqlPath -Raw -Encoding utf8
    foreach ($function in $script:AuditedFunctions) {
        if ($sql -notmatch [regex]::Escape("'$function'")) {
            Fail "Audited function '$function' is not referenced as a C entry point in the install SQL at '$SqlPath'."
        }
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

function New-ExportDefinition {
    param(
        [Parameter(Mandatory = $true)]
        [string] $DefinitionPath
    )
    $exports = @('Pg_magic_func', '_PG_init') + $script:AuditedFunctions + $script:AuditedHookCallbacks
    foreach ($function in $script:AuditedFunctions) {
        $exports += "pg_finfo_$function"
    }
    $definitionLines = @('LIBRARY plpgsql_check', 'EXPORTS') + $exports
    Set-Content -LiteralPath $DefinitionPath -Value $definitionLines -Encoding ascii
}

function Add-MesonModuleDefs {
    param(
        [Parameter(Mandatory = $true)]
        [string] $SourceCopy
    )
    $mesonPath = Join-Path -Path $SourceCopy -ChildPath 'meson.build'
    if (-not (Test-Path -LiteralPath $mesonPath -PathType Leaf)) {
        Fail "Upstream meson.build was not found at '$mesonPath'."
    }
    $lines = Get-Content -LiteralPath $mesonPath -Encoding utf8
    if (($lines -join "`n") -match 'vs_module_defs') {
        Fail 'Upstream meson.build already contains vs_module_defs; refusing to patch it.'
    }
    $moduleLibIndices = @(0..($lines.Count - 1) | Where-Object { $lines[$_] -match '^\s*module_lib\s*=\s*shared_module\s*\(\s*$' })
    if ($moduleLibIndices.Count -ne 1) {
        Fail 'Upstream meson.build module_lib = shared_module(...) block has changed (expected exactly one match); refusing to patch it.'
    }
    $dependencyIndices = @(0..($lines.Count - 1) | Where-Object { $lines[$_] -eq '  dependencies: postgres_lib,' })
    if ($dependencyIndices.Count -ne 1) {
        Fail 'Upstream meson.build dependencies: postgres_lib, line has changed (expected exactly one match); refusing to patch it.'
    }
    $patched = @()
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $patched += $lines[$i]
        if ($i -eq $dependencyIndices[0]) {
            $patched += "  vs_module_defs: 'pgextwin.exports.def',"
        }
    }
    Set-Content -LiteralPath $mesonPath -Value $patched -Encoding utf8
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
        [string] $DllPath
    )
    $expected = @('Pg_magic_func', '_PG_init') + $script:AuditedFunctions + $script:AuditedHookCallbacks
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
}

$extensionRoot = $PSScriptRoot

$declaration = Get-ExtensionDeclaration -ExtensionRoot $extensionRoot
Confirm-PinnedExtensionIdentity -Declaration $declaration

if ($PostgreSqlMajor -lt 15 -or $PostgreSqlMajor -gt 19) {
    Fail "PostgreSQL major $PostgreSqlMajor is not supported by plpgsql_check (supported majors: 15-19)."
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

$controlPath = Join-Path -Path $UpstreamDir -ChildPath 'plpgsql_check.control'
if (-not (Test-Path -LiteralPath $controlPath -PathType Leaf)) {
    Fail "Upstream control file was not found at '$controlPath'."
}
$control = Get-Content -LiteralPath $controlPath -Raw -Encoding utf8
$expectedControlPattern = "(?m)^\s*default_version\s*=\s*'" + [regex]::Escape($script:PinnedSqlVersion) + "'\s*$"
if ($control -notmatch $expectedControlPattern) {
    Fail "Upstream control file does not report default_version = '$($script:PinnedSqlVersion)'."
}

$sqlPath = Join-Path -Path $UpstreamDir -ChildPath ("plpgsql_check--$($script:PinnedSqlVersion).sql")
if (-not (Test-Path -LiteralPath $sqlPath -PathType Leaf)) {
    Fail "Upstream install SQL was not found at '$sqlPath'."
}

$discoveredFunctions = Get-SqlCallableFunctions -SourceRoot $UpstreamDir
Confirm-ExportAudit -DiscoveredFunctions $discoveredFunctions
Confirm-HookCallbackExportAudit -SourceRoot $UpstreamDir
Test-ModuleMagicAndInit -SourceRoot $UpstreamDir
Confirm-SqlEntryPoints -SqlPath $sqlPath

. (Join-Path -Path $PSScriptRoot -ChildPath '..\..\scripts\msvc-direct-build.ps1')
Initialize-MsvcEnvironment -RequiredTools @('cl.exe', 'link.exe', 'dumpbin.exe')

# Meson and Ninja are not Visual Studio tools, so install the pinned
# versions from PyPI with the Python available on the runner instead of
# asking the MSVC helper to look for them.
$python = (Get-Command python.exe -ErrorAction Stop).Source
$ownedWheelRoot = $env:PGEXTWIN_PLPGSQL_CHECK_WHEEL_ROOT
if (-not [string]::IsNullOrWhiteSpace($ownedWheelRoot)) {
    # Private single-slot diagnostic: only the two exact owner-approved wheels
    # already staged by the caller, no PyPI lookup or dependency resolution.
    $mesonWheel = Join-Path $ownedWheelRoot 'meson-1.8.3-py3-none-any.whl'
    $ninjaWheel = Join-Path $ownedWheelRoot 'ninja-1.11.1.4-py3-none-win_amd64.whl'
    if ((Get-Item -LiteralPath $mesonWheel).Length -ne 1014616 -or
        (Get-FileHash -LiteralPath $mesonWheel -Algorithm SHA256).Hash.ToLowerInvariant() -cne 'ef02b806ce0c5b6becd5bb5dc9fa67662320b29b337e7ace73e4354500590233' -or
        (Get-Item -LiteralPath $ninjaWheel).Length -ne 296461 -or
        (Get-FileHash -LiteralPath $ninjaWheel -Algorithm SHA256).Hash.ToLowerInvariant() -cne '4617b3c12ff64b611a7d93fd9e378275512bb36eff8babff7c83f5116b4f8d66') { Fail 'Exact owned Meson/Ninja wheel bytes required.' }
    $venv = Join-Path $ownedWheelRoot 'venv'
    if (Test-Path -LiteralPath $venv) { Fail 'Fresh private Meson/Ninja environment required.' }
    & $python -m venv $venv
    if ($LASTEXITCODE -ne 0) { Fail 'Local wheel environment creation failed.' }
    $python = Join-Path $venv 'Scripts\python.exe'
    & $python -m pip --isolated install --no-index --no-deps --no-cache-dir --disable-pip-version-check --quiet $mesonWheel $ninjaWheel
    if ($LASTEXITCODE -ne 0) { Fail 'Exact local Meson/Ninja wheel installation failed.' }
    $ninja = Join-Path $venv 'Scripts\ninja.exe'
    if (-not (Test-Path -LiteralPath $ninja -PathType Leaf)) { Fail 'Local Ninja executable missing.' }
    $env:PATH = (Join-Path $venv 'Scripts') + [IO.Path]::PathSeparator + $env:PATH
    $env:NINJA = $ninja
} else {
    # The preexisting ordinary adapter route remains unchanged.
    & $python -m pip install --disable-pip-version-check --quiet 'meson==1.8.3' 'ninja==1.11.1.4'
    if ($LASTEXITCODE -ne 0) { Fail 'Pinned Meson/Ninja installation failed.' }
}

Get-PythonModuleVersion -PythonPath $python -Package 'meson' -ExpectedVersion $script:MesonVersion -Label 'Meson'
Get-PythonModuleVersion -PythonPath $python -Package 'ninja' -ExpectedVersion $script:NinjaVersion -Label 'Ninja'

$env:PATH = (Join-Path -Path $PgRoot -ChildPath 'bin') + [IO.Path]::PathSeparator + $env:PATH

$temporaryBase = if ([string]::IsNullOrWhiteSpace($ownedWheelRoot)) { [System.IO.Path]::GetTempPath() } else { $ownedWheelRoot }
$temporaryRoot = New-Item -ItemType Directory -Path (Join-Path -Path $temporaryBase -ChildPath ('plpgsql-check-' + [Guid]::NewGuid().ToString('N')))
$sourceCopy = Join-Path -Path $temporaryRoot.FullName -ChildPath 'src'
$buildDir = Join-Path -Path $temporaryRoot.FullName -ChildPath 'build'
try {
    New-Item -ItemType Directory -Force -Path $sourceCopy | Out-Null
    Get-ChildItem -LiteralPath $UpstreamDir | Where-Object { $_.Name -ne '.git' } | Copy-Item -Destination $sourceCopy -Recurse -Force

    Repair-ProfilerShmemStartupState -SourceCopy $sourceCopy
    New-ExportDefinition -DefinitionPath (Join-Path -Path $sourceCopy -ChildPath 'pgextwin.exports.def')
    Add-MesonModuleDefs -SourceCopy $sourceCopy

    New-Item -ItemType Directory -Force -Path $buildDir | Out-Null
    $setupArgs = @('setup', $buildDir, $sourceCopy, '--buildtype=release', '--backend', 'ninja', '--wipe')
    if (-not [string]::IsNullOrWhiteSpace($ownedWheelRoot)) { $setupArgs += '--wrap-mode=nodownload' }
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

    $dllPath = Join-Path -Path $buildDir -ChildPath 'plpgsql_check.dll'
    if (-not (Test-Path -LiteralPath $dllPath -PathType Leaf)) {
        Fail "Build output was not found at '$dllPath'."
    }
    $dllFiles = @(Get-ChildItem -LiteralPath $buildDir -Filter 'plpgsql_check.dll' -File)
    if ($dllFiles.Count -ne 1 -or $dllFiles[0].Name -cne 'plpgsql_check.dll') {
        Fail 'The build output module is not exactly plpgsql_check.dll.'
    }
    Confirm-DllExports -DllPath $dllPath
    Write-Host 'Verified DLL exports: plpgsql_check_profiler_shmem_request, plpgsql_check_profiler_shmem_startup.'

    New-Item -ItemType Directory -Force -Path $BuildOutputDir | Out-Null
    Copy-Item -LiteralPath $dllPath -Destination (Join-Path -Path $BuildOutputDir -ChildPath 'plpgsql_check.dll') -Force
}
finally {
    if ($null -ne $temporaryRoot -and (Test-Path -LiteralPath $temporaryRoot.FullName)) {
        Remove-Item -LiteralPath $temporaryRoot.FullName -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Host "Built plpgsql_check $($script:PinnedUpstreamVersion) for PostgreSQL $PostgreSqlMajor."
