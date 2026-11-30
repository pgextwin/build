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

function Invoke-VswherePath {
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

    $env:PGAUDIT_VS_BAT = $BatchPath
    try {
        if ($PassArchAmd64) {
            $envLines = @(& cmd.exe /d /s /c 'call "%PGAUDIT_VS_BAT%" -arch=amd64 -host_arch=amd64 && set')
        } else {
            $envLines = @(& cmd.exe /d /s /c 'call "%PGAUDIT_VS_BAT%" && set')
        }
        $cmdExit = $LASTEXITCODE
    } finally {
        Remove-Item Env:PGAUDIT_VS_BAT -ErrorAction SilentlyContinue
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
                if ($name -notmatch '^[=:]' -and $name -ne 'PGAUDIT_VS_BAT') {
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

$clCmd = Get-Command cl.exe -ErrorAction SilentlyContinue
$clInfo = if ($null -ne $clCmd) { "found ($($clCmd.Source))" } else { "not-found" }
Write-Host "[diag] Get-Command cl.exe: $clInfo"

$vswhereAllExit = -1
$vswhereAllSummary = "NOT-RUN"
$vsRoot = ""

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
            Args  = @("-latest", "-products", "*", "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property", "installationPath")
        },
        @{
            Label = "prerelease"
            Args  = @("-latest", "-prerelease", "-products", "*", "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property", "installationPath")
        },
        @{
            Label = "unfiltered"
            Args  = @("-latest", "-property", "installationPath")
        },
        @{
            Label = "unfiltered-prerelease"
            Args  = @("-latest", "-prerelease", "-products", "*", "-property", "installationPath")
        }
    )

    foreach ($query in $queries) {
        $vsRoot = Invoke-VswherePath -VswherePath $vswhere -Arguments $query.Args -Label $query.Label
        if (-not [string]::IsNullOrWhiteSpace($vsRoot)) {
            break
        }
    }
}

$candidateRoots = @()
if (-not [string]::IsNullOrWhiteSpace($vsRoot)) {
    $candidateRoots += $vsRoot
}
if ($candidateRoots -notcontains $vs18Enterprise) {
    $candidateRoots += $vs18Enterprise
}

$envImported = $false
$checkedScripts = @()

foreach ($root in $candidateRoots) {
    $vsDevCmdPath = Join-Path $root "Common7\Tools\VsDevCmd.bat"
    $vcvars64Path = Join-Path $root "VC\Auxiliary\Build\vcvars64.bat"
    $vsDevCmdExists = Test-Path -LiteralPath $vsDevCmdPath
    $vcvars64Exists = Test-Path -LiteralPath $vcvars64Path
    $checkedScripts += "VsDevCmd.bat=$vsDevCmdExists ('$vsDevCmdPath'), vcvars64.bat=$vcvars64Exists ('$vcvars64Path')"
    Write-Host "[diag] Checking VS root '$root': VsDevCmd.bat=$vsDevCmdExists, vcvars64.bat=$vcvars64Exists"

    if ($vsDevCmdExists) {
        Import-VsDevEnvironment -BatchPath $vsDevCmdPath -PassArchAmd64 $true
        $envImported = $true
        break
    } elseif ($vcvars64Exists) {
        Import-VsDevEnvironment -BatchPath $vcvars64Path -PassArchAmd64 $false
        $envImported = $true
        break
    }
}

if (-not $envImported) {
    throw "No Visual Studio developer prompt script was found (checked: $($checkedScripts -join '; ')). vswhere -all -format json (exit=$vswhereAllExit): $vswhereAllSummary"
}

$clAfter = Get-Command cl.exe -ErrorAction SilentlyContinue
if ($null -eq $clAfter) {
    throw "cl.exe was not found on PATH after initializing Visual Studio developer environment (checked: $($checkedScripts -join '; ')). vswhere -all -format json (exit=$vswhereAllExit): $vswhereAllSummary"
}
Write-Host "[diag] cl.exe after VS dev env init: $($clAfter.Source)"

$linkAfter = Get-Command link.exe -ErrorAction SilentlyContinue
if ($null -eq $linkAfter) {
    throw "link.exe was not found on PATH after initializing Visual Studio developer environment."
}
Write-Host "[diag] link.exe after VS dev env init: $($linkAfter.Source)"

[void][IO.Directory]::CreateDirectory($BuildOutputDir)

$controlPath = Join-Path $UpstreamDir "pgaudit.control"
$sourcePath = Join-Path $UpstreamDir "pgaudit.c"

$control = Get-Content -LiteralPath $controlPath -Raw
if ($control -notmatch "default_version\s*=\s*'([^']+)'") {
    throw "Could not determine pgAudit version from pgaudit.control."
}
$pgauditVersion = $Matches[1]

$pgVersion = & (Join-Path $PgRoot "bin\pg_config.exe") --version
if ($LASTEXITCODE -ne 0) {
    throw "Could not determine PostgreSQL version from pg_config."
}
# PostgreSQL 19 server headers require C11.
$cStandard = if ($pgVersion -match '^PostgreSQL 19\.') { "/std:c11 " } else { "" }

$source = Get-Content -LiteralPath $sourcePath -Raw
$exports = @("Pg_magic_func", "_PG_init")
foreach ($match in [regex]::Matches($source, 'PG_FUNCTION_INFO_V1\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)')) {
    $exports += $match.Groups[1].Value
}
$exports = @($exports | Sort-Object -Unique)

$defPath = Join-Path $BuildOutputDir "pgaudit.pgextwin.def"
(@("LIBRARY pgaudit", "EXPORTS") + @($exports | ForEach-Object { "    $_" })) |
    Set-Content -LiteralPath $defPath -Encoding ascii

$objPath = Join-Path $BuildOutputDir "pgaudit.obj"
$dllPath = Join-Path $BuildOutputDir "pgaudit.dll"

$tempRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$cmdFile = Join-Path $tempRoot "pgaudit-pg$PostgreSqlMajor-build.cmd"

@"
@echo off
cd /d "$UpstreamDir"

cl /nologo /O2 /MD ${cStandard}/DWIN32 /DWIN32_NO_STATUS /D_CRT_SECURE_NO_WARNINGS /DPGAUDIT_VERSION=\""$pgauditVersion\"" ^
  /I"$PgRoot\include\server\port\win32_msvc" ^
  /I"$PgRoot\include\server\port\win32" ^
  /I"$PgRoot\include\server" ^
  /I"$PgRoot\include" ^
  /c "$sourcePath" /Fo"$objPath"
if errorlevel 1 exit /b %errorlevel%

link /nologo /DLL /OUT:"$dllPath" /DEF:"$defPath" ^
  "$objPath" ^
  "$PgRoot\lib\postgres.lib" ^
  "$PgRoot\lib\libintl.lib"
if errorlevel 1 exit /b %errorlevel%
"@ | Set-Content -LiteralPath $cmdFile -Encoding ascii

& cmd.exe /d /c $cmdFile
if ($LASTEXITCODE -ne 0) {
    throw "pgAudit MSVC build failed for PostgreSQL $PostgreSqlMajor with exit code $LASTEXITCODE."
}

if (-not (Test-Path -LiteralPath $dllPath)) {
    throw "Expected pgaudit.dll was not produced: $dllPath"
}

Write-Host "Built pgAudit $pgauditVersion for PostgreSQL $PostgreSqlMajor with exports: $($exports -join ', ')"
