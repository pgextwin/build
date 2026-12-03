#Requires -Version 7.0
<#
.SYNOPSIS
    Builds the pg_cron Windows package for one PostgreSQL major.

.DESCRIPTION
    Builds upstream pg_cron v1.6.8 (commit 5cedfa472ccc83567aa23ec645925ed8489a7797)
    with the native Windows route documented upstream: set PGROOT to a
    PostgreSQL installation and run `nmake /F Makefile.win`.

    PG15 needs a link-time-only compatibility step: PostgreSQL 15 does not
    export the SQL-callable functions from the DLL the way later majors do,
    so this adapter scans src/*.c for PG_FUNCTION_INFO_V1() declarations,
    generates a sorted, unique .def file containing _PG_init plus each
    SQL-callable function, and builds with a temporary compatibility copy
    of Makefile.win whose link command adds /DEF:<generated def>.
    _PG_fini is declared but not defined upstream, so it is never exported.
    PG16-19 use upstream Makefile.win unchanged. No persistent C-source
    patch is applied.

    PG19 is built with /std:c11 (in addition to /O2); PG15-18 use /O2.
    The built pg_cron.dll and the generated pg_cron--1.0.sql are copied to
    the build output directory for packaging.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string] $PgRoot,

    [Parameter(Mandatory = $true)]
    [ValidateRange(15, 19)]
    [int] $PostgreSqlMajor,

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string] $UpstreamRoot,

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string] $BuildOutputRoot,

    [Parameter(Mandatory = $false)]
    [string] $ExtensionRoot
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$script:PinnedName = 'pg_cron'
$script:PinnedUpstreamRepository = 'citusdata/pg_cron'
$script:PinnedUpstreamRef = 'v1.6.8'
$script:PinnedUpstreamVersion = '1.6.8'
$script:PinnedUpstreamCommit = '5cedfa472ccc83567aa23ec645925ed8489a7797'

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
}

function Get-UpstreamHeadCommit {
    param(
        [Parameter(Mandatory = $true)]
        [string] $UpstreamRoot
    )
    $output = & git.exe -C $UpstreamRoot rev-parse HEAD 2>&1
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
    $functions = @($functions | Sort-Object -Unique)
    if ($functions.Count -eq 0) {
        Fail 'No PG_FUNCTION_INFO_V1() declarations were found in the upstream sources.'
    }
    if ($functions -contains '_PG_fini') {
        Fail '_PG_fini must not be exported: it is declared but not defined upstream.'
    }
    return $functions
}

function Test-PgInitDefined {
    param(
        [Parameter(Mandatory = $true)]
        [string] $SourceRoot
    )
    $sourceFiles = Get-ChildItem -LiteralPath (Join-Path -Path $SourceRoot -ChildPath 'src') -Filter '*.c' -File -ErrorAction Stop
    foreach ($sourceFile in $sourceFiles) {
        $content = Get-Content -LiteralPath $sourceFile.FullName -Raw -Encoding utf8
        if ($content -match 'void\s+_PG_init\s*\(') {
            return $true
        }
    }
    return $false
}

function New-Pg15CompatibilityMakefile {
    param(
        [Parameter(Mandatory = $true)]
        [string] $UpstreamRoot,

        [Parameter(Mandatory = $true)]
        [string] $DefinitionPath,

        [Parameter(Mandatory = $true)]
        [string] $TemporaryDirectory
    )
    $makefilePath = Join-Path -Path $UpstreamRoot -ChildPath 'Makefile.win'
    $makefileText = Get-Content -LiteralPath $makefilePath -Raw -Encoding utf8
    # Guard the known upstream link line; fail if upstream changed it.
    $linkPattern = '(?m)^[ \t]*\$\(CC\)[ \t]+\$\(CFLAGS\)[ \t]+\$\(OBJS\)[ \t]+\$\(LIBS\)[ \t]+/link[ \t]+/DLL[ \t]+/OUT:\$\(SHLIB\)[ \t]*\r?$'
    $linkMatches = [regex]::Matches($makefileText, $linkPattern)
    if ($linkMatches.Count -ne 1) {
        Fail "Upstream Makefile.win link command has changed (expected exactly one match); refusing to patch it for PG15."
    }
    $replacement = '$0 /DEF:"' + $DefinitionPath + '"'
    $patchedText = [regex]::Replace($makefileText, $linkPattern, $replacement, 1)
    $compatibilityMakefilePath = Join-Path -Path $TemporaryDirectory -ChildPath 'Makefile.win'
    Set-Content -LiteralPath $compatibilityMakefilePath -Value $patchedText -Encoding ascii -NoNewline
    return $compatibilityMakefilePath
}

if ([string]::IsNullOrWhiteSpace($ExtensionRoot)) {
    $extensionRoot = $PSScriptRoot
} else {
    $extensionRoot = (Resolve-Path -LiteralPath $ExtensionRoot).Path
}
$repoRoot = Split-Path -Parent (Split-Path -Parent $extensionRoot)

$declaration = Get-ExtensionDeclaration -ExtensionRoot $extensionRoot
Confirm-PinnedExtensionIdentity -Declaration $declaration

if ($PostgreSqlMajor -lt 15 -or $PostgreSqlMajor -gt 19) {
    Fail "PostgreSQL major $PostgreSqlMajor is not supported by pg_cron (supported majors: 15-19)."
}

$pgConfigPath = Join-Path -Path $PgRoot -ChildPath 'bin\pg_config.exe'
if (-not (Test-Executable -Path $pgConfigPath)) {
    Fail "pg_config.exe was not found at '$pgConfigPath'."
}

$pgMajor = Get-PgMajorFromConfig -PgConfigPath $pgConfigPath
if ($pgMajor -ne $PostgreSqlMajor) {
    Fail "pg_config.exe reports PostgreSQL $pgMajor, but PostgreSQL $PostgreSqlMajor was requested."
}

$upstreamHead = Get-UpstreamHeadCommit -UpstreamRoot $UpstreamRoot
if ($upstreamHead -ne $script:PinnedUpstreamCommit) {
    Fail "Upstream source HEAD '$upstreamHead' does not match the pinned commit '$script:PinnedUpstreamCommit'."
}

. (Join-Path -Path $repoRoot -ChildPath 'scripts\msvc-direct-build.ps1')
Initialize-MsvcEnvironment -RequiredTools @('cl.exe', 'nmake.exe')

$env:PGROOT = $PgRoot
if ($PostgreSqlMajor -eq 19) {
    $env:CL = '/std:c11 /O2'
} else {
    $env:CL = '/O2'
}

$makefilePath = Join-Path -Path $UpstreamRoot -ChildPath 'Makefile.win'
if (-not (Test-Path -LiteralPath $makefilePath -PathType Leaf)) {
    Fail "Upstream Makefile.win was not found at '$makefilePath'."
}

$temporaryRoot = $null
$selectedMakefile = $makefilePath
try {
    if ($PostgreSqlMajor -eq 15) {
        $functions = Get-SqlCallableFunctions -SourceRoot $UpstreamRoot
        if (-not (Test-PgInitDefined -SourceRoot $UpstreamRoot)) {
            Fail '_PG_init was not found in the upstream sources.'
        }
        $temporaryRoot = New-Item -ItemType Directory -Path (Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath ('pg_cron-pg15-' + [Guid]::NewGuid().ToString('N')))
        $definitionPath = Join-Path -Path $temporaryRoot.FullName -ChildPath 'pg_cron.def'
        $exports = @('_PG_init') + $functions | Sort-Object -Unique
        $definitionLines = @('EXPORTS') + $exports
        Set-Content -LiteralPath $definitionPath -Value $definitionLines -Encoding ascii
        $selectedMakefile = New-Pg15CompatibilityMakefile -UpstreamRoot $UpstreamRoot -DefinitionPath $definitionPath -TemporaryDirectory $temporaryRoot.FullName
    }

    Push-Location -LiteralPath $UpstreamRoot
    try {
        & nmake.exe /F $selectedMakefile all
        if ($LASTEXITCODE -ne 0) {
            Fail "nmake /F $selectedMakefile all failed with exit code $LASTEXITCODE."
        }
    }
    finally {
        Pop-Location
    }
}
finally {
    if ($null -ne $temporaryRoot -and (Test-Path -LiteralPath $temporaryRoot.FullName)) {
        Remove-Item -LiteralPath $temporaryRoot.FullName -Recurse -Force
    }
}

$dllPath = Join-Path -Path $UpstreamRoot -ChildPath 'pg_cron.dll'
$sqlPath = Join-Path -Path $UpstreamRoot -ChildPath 'pg_cron--1.0.sql'
if (-not (Test-Path -LiteralPath $dllPath -PathType Leaf)) {
    Fail "Build output was not found at '$dllPath'."
}
if (-not (Test-Path -LiteralPath $sqlPath -PathType Leaf)) {
    Fail "Generated SQL was not found at '$sqlPath'."
}

New-Item -ItemType Directory -Force -Path $BuildOutputRoot | Out-Null
Copy-Item -LiteralPath $dllPath -Destination (Join-Path -Path $BuildOutputRoot -ChildPath 'pg_cron.dll') -Force
Copy-Item -LiteralPath $sqlPath -Destination (Join-Path -Path $BuildOutputRoot -ChildPath 'pg_cron--1.0.sql') -Force

Write-Host "Built pg_cron 1.6.8 for PostgreSQL $PostgreSqlMajor."
