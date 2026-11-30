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

function Invoke-VswhereVersion {
    param(
        [Parameter(Mandatory = $true)]
        [string]$VswherePath,

        [Parameter(Mandatory = $true)]
        [string[]]$Arguments,

        [Parameter(Mandatory = $true)]
        [string]$Label
    )

    $rawLines = @(& $VswherePath @Arguments)
    $exitCode = $LASTEXITCODE
    Write-Host "[diag] vswhere query '$Label': exit=$exitCode lines=$($rawLines.Count)"
    if ($exitCode -ne 0) {
        throw "vswhere.exe ($Label) failed with exit code $exitCode while detecting Visual Studio."
    }

    foreach ($line in $rawLines) {
        if ($null -ne $line) {
            $trimmed = "$line".Trim()
            if (-not [string]::IsNullOrWhiteSpace($trimmed)) {
                return $trimmed
            }
        }
    }

    return ""
}

$programFilesX86 = ${env:ProgramFiles(x86)}
$vswhere = if ([string]::IsNullOrWhiteSpace($programFilesX86)) { "" } else { Join-Path $programFilesX86 "Microsoft Visual Studio\Installer\vswhere.exe" }
$vswhereExists = (-not [string]::IsNullOrWhiteSpace($vswhere)) -and (Test-Path -LiteralPath $vswhere)
Write-Host "[diag] ProgramFiles(x86)='$programFilesX86' vswhere='$vswhere' exists=$vswhereExists"

$vs18Enterprise = "C:\Program Files\Microsoft Visual Studio\18\Enterprise"
$vs18Exists = Test-Path -LiteralPath $vs18Enterprise
Write-Host "[diag] Test-Path '$vs18Enterprise' = $vs18Exists"
if ($vs18Exists) {
    $childDirs = @(Get-ChildItem -LiteralPath $vs18Enterprise -Directory -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
    Write-Host "[diag] VS 18 Enterprise child dirs: $($childDirs -join ', ')"
}

$cmakeCmd = Get-Command cmake -ErrorAction SilentlyContinue
if ($null -ne $cmakeCmd) {
    $cmakeVersionLines = @(& cmake --version 2>&1)
    $cmakeExit = $LASTEXITCODE
    $cmakeFirstLine = ""
    foreach ($line in $cmakeVersionLines) {
        if ($null -ne $line) {
            $trimmed = "$line".Trim()
            if (-not [string]::IsNullOrWhiteSpace($trimmed)) {
                $cmakeFirstLine = $trimmed
                break
            }
        }
    }
    Write-Host "[diag] cmake --version (exit=$cmakeExit): $cmakeFirstLine"
} else {
    Write-Host "[diag] cmake: not-found"
}

$clCmd = Get-Command cl.exe -ErrorAction SilentlyContinue
$clInfo = if ($null -ne $clCmd) { "found ($($clCmd.Source))" } else { "not-found" }
Write-Host "[diag] Get-Command cl.exe: $clInfo"

if ([string]::IsNullOrWhiteSpace($programFilesX86)) {
    throw "ProgramFiles(x86) environment variable is not set; cannot locate vswhere.exe."
}

if (-not $vswhereExists) {
    throw "vswhere.exe was not found at '$vswhere'; cannot detect installed Visual Studio generator."
}

$vswhereAllLines = @(& $vswhere -all -format json 2>&1)
$vswhereAllExit = $LASTEXITCODE
$vswhereAllJoined = (@($vswhereAllLines | Where-Object { $null -ne $_ } | ForEach-Object { "$_" }) -join "`n").Trim()
$vswhereAllSummary = if ([string]::IsNullOrWhiteSpace($vswhereAllJoined)) {
    "EMPTY"
} elseif ($vswhereAllJoined.Length -gt 2000) {
    $vswhereAllJoined.Substring(0, 2000)
} else {
    $vswhereAllJoined
}
Write-Host "[diag] vswhere -all -format json (exit=$vswhereAllExit, len=$($vswhereAllJoined.Length)): $vswhereAllSummary"

$queries = @(
    @{
        Label = "default"
        Args  = @("-latest", "-products", "*", "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property", "installationVersion")
    },
    @{
        Label = "prerelease"
        Args  = @("-latest", "-prerelease", "-products", "*", "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property", "installationVersion")
    },
    @{
        Label = "unfiltered"
        Args  = @("-latest", "-property", "installationVersion")
    },
    @{
        Label = "unfiltered-prerelease"
        Args  = @("-latest", "-prerelease", "-products", "*", "-property", "installationVersion")
    }
)

$vsVersion = ""
foreach ($query in $queries) {
    $vsVersion = Invoke-VswhereVersion -VswherePath $vswhere -Arguments $query.Args -Label $query.Label
    if (-not [string]::IsNullOrWhiteSpace($vsVersion)) {
        break
    }
}

if ([string]::IsNullOrWhiteSpace($vsVersion)) {
    throw "vswhere.exe did not return a Visual Studio installationVersion across default, prerelease, unfiltered, and unfiltered-prerelease queries. vswhere -all -format json (exit=$vswhereAllExit): $vswhereAllSummary"
}

if ($vsVersion -notmatch '^(\d+)\.') {
    throw "Could not parse Visual Studio major version from vswhere output: '$vsVersion'."
}

$vsMajor = [int]$Matches[1]
$generatorMap = @{
    17 = "Visual Studio 17 2022"
    18 = "Visual Studio 18 2026"
}

if (-not $generatorMap.ContainsKey($vsMajor)) {
    $supported = ($generatorMap.Keys | Sort-Object) -join ", "
    throw "Unsupported Visual Studio major version $vsMajor (detected '$vsVersion'); supported major versions: $supported."
}

$generator = $generatorMap[$vsMajor]
$sourceDir = Join-Path $PSScriptRoot "packaging"

cmake -S $sourceDir -B $BuildOutputDir -G $generator -A x64 "-DPGROOT=$PgRoot" "-DUPSTREAM_DIR=$UpstreamDir"
if ($LASTEXITCODE -ne 0) {
    throw "CMake configure failed for PostgreSQL $PostgreSqlMajor using generator '$generator'."
}

cmake --build $BuildOutputDir --config Release
if ($LASTEXITCODE -ne 0) {
    throw "CMake build failed for PostgreSQL $PostgreSqlMajor."
}

$dll = Join-Path $BuildOutputDir "Release\pg_bigm.dll"
if (-not (Test-Path -LiteralPath $dll)) {
    throw "Expected pg_bigm.dll was not produced: $dll"
}
