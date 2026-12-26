#Requires -Version 7.0
<#
.SYNOPSIS
    Builds the pldebugger Windows package for one PostgreSQL major.

.DESCRIPTION
    Builds upstream EnterpriseDB/pldebugger v1.11 (version 1.11, commit
    03e01d79e2e96972f543a3209f75ee5aca66957e) unmodified using the upstream
    MSBuild project (pldebugger.proj) and MSVC x64 via the shared D-01 helper
    scripts/msvc-direct-build.ps1.

    The upstream source is copied to a disposable directory first and is never
    patched (preserving Artistic License 2.0 Standard Version compliance). A
    minimal PostgreSQL build-tree shim provides src/backend/postgres.lib for
    pldebugger.proj while CL, LIB, and _LINK_ point to the installed PostgreSQL
    SDK headers and libintl.lib.

    The export surface is a checked-in audit for the pinned commit:
      - 19 PG_FUNCTION_INFO_V1() declarations across pldbgapi.c (18) and
        plugin_debugger.c (1), all referenced literally as
        '$libdir/plugin_debugger' by the shipped SQL scripts.
      - PG_MODULE_MAGIC in pldbgapi.c and _PG_init in plugin_debugger.c.
      - Upstream plugin_debugger.def exports (_PG_init, the 19 SQL-callable
        functions, and 14 internal Breakpoint*/dbgcomm_* symbols).

    Only plugin_debugger.dll is produced and copied to BuildOutputDir; no
    pldbgapi.dll alias is created because the shipped SQL references
    '$libdir/plugin_debugger' directly.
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

$script:PinnedName = 'pldebugger'
$script:PinnedUpstreamRepository = 'EnterpriseDB/pldebugger'
$script:PinnedUpstreamRef = 'v1.11'
$script:PinnedUpstreamVersion = '1.11'
$script:PinnedUpstreamCommit = '03e01d79e2e96972f543a3209f75ee5aca66957e'
$script:PinnedSqlVersion = '1.2'

$script:ExpectedSqlFiles = @(
    'pldbgapi--1.0--1.1.sql',
    'pldbgapi--1.1--1.2.sql',
    'pldbgapi--1.1.sql',
    'pldbgapi--unpackaged--1.1.sql'
)

# Export audit for the pinned commit above (18 in pldbgapi.c + 1 in plugin_debugger.c).
# Do not carry this list forward to a different pin; regenerate and review it when the source changes.
$script:AuditedFunctions = @(
    'pldbg_abort_target',
    'pldbg_attach_to_port',
    'pldbg_continue',
    'pldbg_create_listener',
    'pldbg_deposit_value',
    'pldbg_drop_breakpoint',
    'pldbg_get_breakpoints',
    'pldbg_get_proxy_info',
    'pldbg_get_source',
    'pldbg_get_stack',
    'pldbg_get_variables',
    'pldbg_oid_debug',
    'pldbg_select_frame',
    'pldbg_set_breakpoint',
    'pldbg_set_global_breakpoint',
    'pldbg_step_into',
    'pldbg_step_over',
    'pldbg_wait_for_breakpoint',
    'pldbg_wait_for_target'
)

# Additional non-SQL internal symbols exported by upstream plugin_debugger.def.
$script:AuditedDefInternalExports = @(
    'BreakpointBusySession',
    'BreakpointCleanupProc',
    'BreakpointDelete',
    'BreakpointFreeSession',
    'BreakpointGetList',
    'BreakpointInsert',
    'BreakpointInsertOrUpdate',
    'BreakpointLookup',
    'BreakpointOnId',
    'BreakpointReleaseList',
    'BreakpointShowAll',
    'dbgcomm_accept_target',
    'dbgcomm_connect_to_target',
    'dbgcomm_listen_for_target'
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
    if ($versionText -notmatch 'PostgreSQL\s+(\d+)[.\s]') {
        Fail "Could not determine the PostgreSQL major from pg_config output: '$versionText'."
    }
    return [int] $Matches[1]
}

function Get-SqlCallableFunctions {
    param(
        [Parameter(Mandatory = $true)]
        [string] $SourceRoot
    )
    $sourceFiles = @(Get-ChildItem -LiteralPath $SourceRoot -Filter '*.c' -File -ErrorAction Stop)
    if ($sourceFiles.Count -eq 0) {
        Fail "No C source files were found in '$SourceRoot'."
    }
    $functions = @()
    foreach ($sourceFile in $sourceFiles) {
        $content = Get-Content -LiteralPath $sourceFile.FullName -Raw -Encoding utf8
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
    $magicPath = Join-Path -Path $SourceRoot -ChildPath 'pldbgapi.c'
    if (-not (Test-Path -LiteralPath $magicPath -PathType Leaf)) {
        Fail "Module magic source was not found at '$magicPath'."
    }
    $magicContent = Get-Content -LiteralPath $magicPath -Raw -Encoding utf8
    if ($magicContent -notmatch '(?m)^\s*PG_MODULE_MAGIC\s*;') {
        Fail 'PG_MODULE_MAGIC was not found in pldbgapi.c.'
    }

    $initPath = Join-Path -Path $SourceRoot -ChildPath 'plugin_debugger.c'
    if (-not (Test-Path -LiteralPath $initPath -PathType Leaf)) {
        Fail "Module init source was not found at '$initPath'."
    }
    $initContent = Get-Content -LiteralPath $initPath -Raw -Encoding utf8
    if ($initContent -notmatch 'void\s+_PG_init\s*\(') {
        Fail '_PG_init was not found in plugin_debugger.c.'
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
        if ($sql -match 'MODULE_PATHNAME') {
            Fail "Unexpected MODULE_PATHNAME reference found in '$sqlPath'; pldebugger SQL must reference '`$libdir/plugin_debugger'."
        }
        $implicitMatches = [regex]::Matches(
            $sql,
            'CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+(?:[A-Za-z_][A-Za-z0-9_]*\.)?([A-Za-z_][A-Za-z0-9_]*)\s*\([^;]*?\bAS\s+''\$libdir/plugin_debugger''',
            [System.Text.RegularExpressions.RegexOptions]::IgnoreCase -bor [System.Text.RegularExpressions.RegexOptions]::Singleline
        )
        foreach ($m in $implicitMatches) {
            [void]$sqlReferenced.Add($m.Groups[1].Value)
        }
    }

    if ($sqlReferenced.Count -eq 0) {
        Fail "No '`$libdir/plugin_debugger' C entry points were discovered in the shipped SQL scripts."
    }

    $missingInAudit = @($sqlReferenced | Where-Object { $script:AuditedFunctions -notcontains $_ } | Sort-Object)
    if ($missingInAudit.Count -gt 0) {
        Fail "SQL references C entry points missing from the export audit: $($missingInAudit -join ', ')."
    }

    $unreferencedInSql = @($script:AuditedFunctions | Where-Object { -not $sqlReferenced.Contains($_) } | Sort-Object)
    if ($unreferencedInSql.Count -gt 0) {
        Fail "Audited C entry points are not referenced by the shipped SQL scripts: $($unreferencedInSql -join ', ')."
    }
}

function Confirm-UpstreamModuleDef {
    param(
        [Parameter(Mandatory = $true)]
        [string] $SourceRoot
    )
    $defPath = Join-Path -Path $SourceRoot -ChildPath 'plugin_debugger.def'
    if (-not (Test-Path -LiteralPath $defPath -PathType Leaf)) {
        Fail "Upstream module definition was not found at '$defPath'."
    }
    $defExports = @()
    $inExports = $false
    foreach ($line in (Get-Content -LiteralPath $defPath -Encoding utf8)) {
        $trimmed = $line.Trim()
        if ([string]::IsNullOrWhiteSpace($trimmed) -or $trimmed.StartsWith(';')) {
            continue
        }
        if ($trimmed -ieq 'EXPORTS') {
            $inExports = $true
            continue
        }
        if ($inExports) {
            $defExports += ($trimmed -split '\s+')[0]
        }
    }
    $expectedDef = @('_PG_init') + $script:AuditedFunctions + $script:AuditedDefInternalExports
    $expectedDef = @($expectedDef | Sort-Object -Unique)
    $actualDef = @($defExports | Sort-Object -Unique)

    $missing = @($expectedDef | Where-Object { $actualDef -notcontains $_ })
    $extra = @($actualDef | Where-Object { $expectedDef -notcontains $_ })
    if ($missing.Count -gt 0 -or $extra.Count -gt 0) {
        Fail "Upstream plugin_debugger.def exports changed. Missing: [$($missing -join ', ')]; Extra: [$($extra -join ', ')]."
    }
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
    $expected = @('Pg_magic_func', '_PG_init') + $script:AuditedFunctions + $script:AuditedDefInternalExports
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
    Fail "PostgreSQL major $PostgreSqlMajor is not supported by pldebugger (supported majors: 15-19)."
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

$controlPath = Join-Path -Path $UpstreamDir -ChildPath 'pldbgapi.control'
if (-not (Test-Path -LiteralPath $controlPath -PathType Leaf)) {
    Fail "Upstream control file was not found at '$controlPath'."
}
$control = Get-Content -LiteralPath $controlPath -Raw -Encoding utf8
if ($control -notmatch "(?m)^\s*default_version\s*=\s*'1\.2'\s*$") {
    Fail "Upstream control file does not report default_version = '1.2'."
}

$sqlPaths = @()
foreach ($sqlName in $script:ExpectedSqlFiles) {
    $sqlPath = Join-Path -Path $UpstreamDir -ChildPath $sqlName
    if (-not (Test-Path -LiteralPath $sqlPath -PathType Leaf)) {
        Fail "Expected upstream SQL file was not found at '$sqlPath'."
    }
    $sqlPaths += $sqlPath
}

$discoveredFunctions = Get-SqlCallableFunctions -SourceRoot $UpstreamDir
Confirm-ExportAudit -DiscoveredFunctions $discoveredFunctions
Test-ModuleMagicAndInit -SourceRoot $UpstreamDir
Confirm-SqlEntryPoints -SqlPaths $sqlPaths
Confirm-UpstreamModuleDef -SourceRoot $UpstreamDir

. (Join-Path -Path $PSScriptRoot -ChildPath '..\..\scripts\msvc-direct-build.ps1')
Initialize-MsvcEnvironment -RequiredTools @('cl.exe', 'link.exe', 'dumpbin.exe', 'msbuild.exe') | Out-Null

$postgresLib = Join-Path -Path $PgRoot -ChildPath 'lib\postgres.lib'
if (-not (Test-Path -LiteralPath $postgresLib -PathType Leaf)) {
    Fail "PostgreSQL import library was not found at '$postgresLib'."
}

$temporaryRoot = New-Item -ItemType Directory -Path (Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath ('pldebugger-' + [Guid]::NewGuid().ToString('N')))
$sourceCopy = Join-Path -Path $temporaryRoot.FullName -ChildPath 'src'
$pgBuildShim = Join-Path -Path $temporaryRoot.FullName -ChildPath 'pg-build'

$prevCL = [Environment]::GetEnvironmentVariable('CL', 'Process')
$prevLIB = [Environment]::GetEnvironmentVariable('LIB', 'Process')
$prevLink = [Environment]::GetEnvironmentVariable('_LINK_', 'Process')
try {
    New-Item -ItemType Directory -Force -Path $sourceCopy | Out-Null
    Get-ChildItem -LiteralPath $UpstreamDir | Where-Object { $_.Name -ne '.git' } | Copy-Item -Destination $sourceCopy -Recurse -Force

    # Upstream pldebugger.proj expects postgres.lib inside a PostgreSQL build tree.
    $shimBackend = New-Item -ItemType Directory -Force -Path (Join-Path -Path $pgBuildShim -ChildPath 'src\backend')
    Copy-Item -LiteralPath $postgresLib -Destination $shimBackend.FullName -Force

    $pgLibDir = Join-Path -Path $PgRoot -ChildPath 'lib'
    $env:CL = "/DWIN32_NO_STATUS /I`"$PgRoot\include\server\port\win32_msvc`" /I`"$PgRoot\include\server\port\win32`" /I`"$PgRoot\include\server`" /I`"$PgRoot\include`""
    $env:LIB = if ([string]::IsNullOrWhiteSpace($prevLIB)) { $pgLibDir } else { "$pgLibDir;$prevLIB" }
    $env:_LINK_ = 'libintl.lib'

    Push-Location -LiteralPath $sourceCopy
    try {
        & msbuild.exe 'pldebugger.proj' '/nologo' '/t:all' '/p:ARCH=x64' "/p:PGPATH=$pgBuildShim" "/p:PGBUILDPATH=$pgBuildShim"
        if ($LASTEXITCODE -ne 0) {
            Fail "Upstream pldebugger MSBuild failed with exit code $LASTEXITCODE."
        }
    }
    finally {
        Pop-Location
    }

    $dllPath = Join-Path -Path $sourceCopy -ChildPath 'plugin_debugger.dll'
    if (-not (Test-Path -LiteralPath $dllPath -PathType Leaf)) {
        Fail "Build output was not found at '$dllPath'."
    }
    $dllFiles = @(Get-ChildItem -LiteralPath $sourceCopy -Filter '*.dll' -File)
    if ($dllFiles.Count -ne 1 -or $dllFiles[0].Name -cne 'plugin_debugger.dll') {
        Fail "Expected exactly plugin_debugger.dll in build output, but found: $($dllFiles.Name -join ', ')."
    }

    Confirm-DllExports -DllPath $dllPath -PgRoot $PgRoot

    New-Item -ItemType Directory -Force -Path $BuildOutputDir | Out-Null
    Copy-Item -LiteralPath $dllPath -Destination (Join-Path -Path $BuildOutputDir -ChildPath 'plugin_debugger.dll') -Force
}
finally {
    [Environment]::SetEnvironmentVariable('CL', $prevCL, 'Process')
    [Environment]::SetEnvironmentVariable('LIB', $prevLIB, 'Process')
    [Environment]::SetEnvironmentVariable('_LINK_', $prevLink, 'Process')
    if ($null -ne $temporaryRoot -and (Test-Path -LiteralPath $temporaryRoot.FullName)) {
        Remove-Item -LiteralPath $temporaryRoot.FullName -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Host "Built pldebugger 1.11 for PostgreSQL $PostgreSqlMajor."
