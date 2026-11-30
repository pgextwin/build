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

function Import-VsDevEnvironment {
    param(
        [Parameter(Mandatory = $true)]
        [string]$BatchPath,

        [Parameter(Mandatory = $false)]
        [bool]$PassArchAmd64 = $false
    )

    $env:PG_BIGM_VS_BAT = $BatchPath
    try {
        if ($PassArchAmd64) {
            $envLines = @(& cmd.exe /d /s /c 'call "%PG_BIGM_VS_BAT%" -arch=amd64 && set')
        } else {
            $envLines = @(& cmd.exe /d /s /c 'call "%PG_BIGM_VS_BAT%" && set')
        }
        $cmdExit = $LASTEXITCODE
    } finally {
        Remove-Item Env:PG_BIGM_VS_BAT -ErrorAction SilentlyContinue
    }

    Write-Host "[diag] Imported VS dev env via '$BatchPath' (archFlag=$PassArchAmd64): exit=$cmdExit lines=$($envLines.Count)"
    if ($cmdExit -ne 0) {
        throw "Failed to initialize Visual Studio developer environment via '$BatchPath' (exit=$cmdExit)."
    }

    foreach ($line in $envLines) {
        if ($null -ne $line) {
            $text = "$line"
            $eqIdx = $text.IndexOf('=')
            if ($eqIdx -gt 0) {
                $name = $text.Substring(0, $eqIdx)
                $val = $text.Substring($eqIdx + 1)
                if ($name -notmatch '^[=:]' -and $name -ne 'PG_BIGM_VS_BAT') {
                    [System.Environment]::SetEnvironmentVariable($name, $val, [System.EnvironmentVariableTarget]::Process)
                }
            }
        }
    }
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

$vswhereAllExit = -1
$vswhereAllSummary = "NOT-RUN"
$vsVersion = ""

if ($vswhereExists) {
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

    foreach ($query in $queries) {
        $vsVersion = Invoke-VswhereVersion -VswherePath $vswhere -Arguments $query.Args -Label $query.Label
        if (-not [string]::IsNullOrWhiteSpace($vsVersion)) {
            break
        }
    }
}

$sourceDir = Join-Path $PSScriptRoot "packaging"
$releaseDir = Join-Path $BuildOutputDir "Release"

if (-not [string]::IsNullOrWhiteSpace($vsVersion)) {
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
    cmake -S $sourceDir -B $BuildOutputDir -G $generator -A x64 "-DPGROOT=$PgRoot" "-DUPSTREAM_DIR=$UpstreamDir"
    if ($LASTEXITCODE -ne 0) {
        throw "CMake configure failed for PostgreSQL $PostgreSqlMajor using generator '$generator'."
    }

    cmake --build $BuildOutputDir --config Release
    if ($LASTEXITCODE -ne 0) {
        throw "CMake build failed for PostgreSQL $PostgreSqlMajor."
    }
} else {
    $vsDevCmdPath = Join-Path $vs18Enterprise "Common7\Tools\VsDevCmd.bat"
    $vcvars64Path = Join-Path $vs18Enterprise "VC\Auxiliary\Build\vcvars64.bat"
    $vsDevCmdExists = Test-Path -LiteralPath $vsDevCmdPath
    $vcvars64Exists = Test-Path -LiteralPath $vcvars64Path
    Write-Host "[diag] Fixed-path fallback: VsDevCmd.bat=$vsDevCmdExists ('$vsDevCmdPath'), vcvars64.bat=$vcvars64Exists ('$vcvars64Path')"

    if ($vsDevCmdExists) {
        Import-VsDevEnvironment -BatchPath $vsDevCmdPath -PassArchAmd64 $true
    } elseif ($vcvars64Exists) {
        Import-VsDevEnvironment -BatchPath $vcvars64Path -PassArchAmd64 $false
    } else {
        throw "vswhere returned no Visual Studio instance and no fixed-path developer prompt script was found. vswhere -all -format json (exit=$vswhereAllExit): $vswhereAllSummary; Test-Path '$vsDevCmdPath'=$vsDevCmdExists; Test-Path '$vcvars64Path'=$vcvars64Exists"
    }

    $clAfter = Get-Command cl.exe -ErrorAction SilentlyContinue
    if ($null -eq $clAfter) {
        throw "cl.exe was not found on PATH after initializing Visual Studio developer environment. vswhere -all -format json (exit=$vswhereAllExit): $vswhereAllSummary; Test-Path '$vsDevCmdPath'=$vsDevCmdExists; Test-Path '$vcvars64Path'=$vcvars64Exists"
    }
    Write-Host "[diag] cl.exe after VS dev env init: $($clAfter.Source)"

    $ninjaCmd = Get-Command ninja -ErrorAction SilentlyContinue
    $fallbackGenerator = if ($null -ne $ninjaCmd) { "Ninja" } else { "NMake Makefiles" }
    Write-Host "[diag] Using fallback CMake generator: '$fallbackGenerator'"

    cmake -S $sourceDir -B $BuildOutputDir -G $fallbackGenerator `
        "-DCMAKE_BUILD_TYPE=Release" `
        "-DCMAKE_RUNTIME_OUTPUT_DIRECTORY=$releaseDir" `
        "-DCMAKE_LIBRARY_OUTPUT_DIRECTORY=$releaseDir" `
        "-DPGROOT=$PgRoot" `
        "-DUPSTREAM_DIR=$UpstreamDir"
    if ($LASTEXITCODE -ne 0) {
        throw "CMake configure failed for PostgreSQL $PostgreSqlMajor using fallback generator '$fallbackGenerator'."
    }

    cmake --build $BuildOutputDir --config Release
    if ($LASTEXITCODE -ne 0) {
        throw "CMake build failed for PostgreSQL $PostgreSqlMajor using fallback generator '$fallbackGenerator'."
    }

    $fallbackDll = Join-Path $releaseDir "pg_bigm.dll"
    if (-not (Test-Path -LiteralPath $fallbackDll)) {
        $rootDll = Join-Path $BuildOutputDir "pg_bigm.dll"
        if (Test-Path -LiteralPath $rootDll) {
            [void][IO.Directory]::CreateDirectory($releaseDir)
            Copy-Item -LiteralPath $rootDll -Destination $fallbackDll -Force
        }
    }
}

$dll = Join-Path $BuildOutputDir "Release\pg_bigm.dll"
if (-not (Test-Path -LiteralPath $dll)) {
    throw "Expected pg_bigm.dll was not produced: $dll"
}
