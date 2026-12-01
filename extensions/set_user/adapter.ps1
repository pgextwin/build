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

    $env:SET_USER_VS_BAT = $BatchPath
    try {
        if ($PassArchAmd64) {
            $envLines = @(& cmd.exe /d /s /c 'call "%SET_USER_VS_BAT%" -arch=amd64 -host_arch=amd64 && set')
        } else {
            $envLines = @(& cmd.exe /d /s /c 'call "%SET_USER_VS_BAT%" && set')
        }
        $cmdExit = $LASTEXITCODE
    } finally {
        Remove-Item Env:SET_USER_VS_BAT -ErrorAction SilentlyContinue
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
                if ($name -notmatch '^[=:]' -and $name -ne 'SET_USER_VS_BAT') {
                    [System.Environment]::SetEnvironmentVariable($name, $val, [System.EnvironmentVariableTarget]::Process)
                }
            }
        }
    }
}

$config = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'extension.json') -Raw | ConvertFrom-Json
$expected = [string]$config.upstream.commit
if ($expected -cnotmatch '^[a-f0-9]{40}$' -or $config.upstream.repository -cne 'pgaudit/set_user') {
    throw 'Invalid upstream identity'
}
$actual = (& git -C $UpstreamDir rev-parse HEAD).Trim().ToLowerInvariant()
if ($LASTEXITCODE -ne 0 -or $actual -cne $expected) {
    throw "Upstream commit mismatch: $actual"
}

if ($PostgreSqlMajor -notin @(15, 16, 17, 18, 19)) {
    throw "Unsupported PostgreSQL major: $PostgreSqlMajor"
}
$pgVersion = (& (Join-Path $PgRoot 'bin\pg_config.exe') --version).Trim()
if ($LASTEXITCODE -ne 0 -or $pgVersion -notmatch '^PostgreSQL\s+(15|16|17|18|19)(?:\.|\s)') {
    throw "Unsupported PostgreSQL version: $pgVersion"
}
$pgMajor = [int]$Matches[1]
if ($pgMajor -ne $PostgreSqlMajor) {
    throw "PostgreSQL major mismatch: pg_config reports $pgMajor, expected $PostgreSqlMajor"
}

$expectedVersion = [string]$config.upstream.version
if ($expectedVersion -cnotmatch '^[0-9]+\.[0-9]+\.[0-9]+$') {
    throw "Invalid pinned set_user version: $expectedVersion"
}

$controlPath = Join-Path $UpstreamDir 'set_user.control'
$sourcePath = Join-Path $UpstreamDir 'src\set_user.c'
$baseTemplate = Join-Path $UpstreamDir 'extension\set_user.sql'

foreach ($requiredPath in @($controlPath, $sourcePath, $baseTemplate)) {
    if (-not (Test-Path -LiteralPath $requiredPath -PathType Leaf)) {
        throw "Required upstream file missing: $requiredPath"
    }
}

$control = Get-Content -LiteralPath $controlPath -Raw
$controlVersion = [regex]::Escape($expectedVersion)
if ($control -cnotmatch "(?m)^default_version\s*=\s*'$controlVersion'\s*$") {
    throw "Upstream set_user.control default_version disagrees with pinned version $expectedVersion."
}
$extVersion = $expectedVersion

# Apply Windows linkage compatibility patch to src/set_user.c (no central patches/ precedent exists yet).
$source = Get-Content -LiteralPath $sourcePath -Raw
$prototype = 'extern Datum set_user(PG_FUNCTION_ARGS);'
$exportPrototype = 'extern PGDLLEXPORT Datum set_user(PG_FUNCTION_ARGS);'

if (-not $source.Contains($prototype) -and -not $source.Contains($exportPrototype)) {
    throw "Expected set_user prototype was not found; review upstream before continuing."
}

if ($source.Contains($prototype)) {
    $source = $source.Replace($prototype, $exportPrototype)
    Set-Content -LiteralPath $sourcePath -Value $source -Encoding utf8
    Write-Host "Applied Windows linkage compatibility patch to set_user prototype."
}

$source = Get-Content -LiteralPath $sourcePath -Raw
$exports = @("Pg_magic_func", "_PG_init", "_PG_fini")
foreach ($match in [regex]::Matches($source, 'PG_FUNCTION_INFO_V1\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)')) {
    $exports += $match.Groups[1].Value
}
$exports = @($exports | Sort-Object -Unique)
if ($exports -notcontains 'set_user') {
    throw 'Expected set_user export was not detected from PG_FUNCTION_INFO_V1 declarations.'
}

[void][IO.Directory]::CreateDirectory($BuildOutputDir)
$defPath = Join-Path $BuildOutputDir 'set_user.pgextwin.def'
[IO.File]::WriteAllLines($defPath, [string[]](@('LIBRARY set_user', 'EXPORTS') + @($exports | ForEach-Object { "    $_" })), [Text.Encoding]::ASCII)

$baseSql = Join-Path $BuildOutputDir "set_user--$extVersion.sql"
Copy-Item -LiteralPath $baseTemplate -Destination $baseSql -Force
if (-not (Test-Path -LiteralPath $baseSql -PathType Leaf)) {
    throw "Expected generated extension SQL was not produced: $baseSql"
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

$dumpbinAfter = Get-Command dumpbin.exe -ErrorAction SilentlyContinue
if ($null -eq $dumpbinAfter) {
    throw "dumpbin.exe was not found on PATH after initializing Visual Studio developer environment."
}
Write-Host "[diag] dumpbin.exe after VS dev env init: $($dumpbinAfter.Source)"

$objPath = Join-Path $BuildOutputDir 'set_user.obj'
$dllPath = Join-Path $BuildOutputDir 'set_user.dll'

$commands = [System.Collections.Generic.List[string]]::new()
$commands.Add('@echo off')
# PostgreSQL 19 server headers require C11.
if ($pgMajor -ge 19) {
    $commands.Add('set "CL=/std:c11"')
}
$commands.Add('cd /d "' + $UpstreamDir + '"')
$commands.Add(('cl /nologo /O2 /MD /DWIN32 /DWIN32_NO_STATUS /D_CRT_SECURE_NO_WARNINGS /DEXTVERSION=\""{0}\"" /I"{1}" /I"{2}" /I"{3}" /I"{4}" /I"{5}" /c "{6}" /Fo"{7}"' -f
    $extVersion,
    (Join-Path $PgRoot 'include\server\port\win32_msvc'),
    (Join-Path $PgRoot 'include\server\port\win32'),
    (Join-Path $PgRoot 'include\server'),
    (Join-Path $PgRoot 'include'),
    (Join-Path $UpstreamDir 'src'),
    $sourcePath,
    $objPath))
$commands.Add('if errorlevel 1 exit /b %errorlevel%')
$commands.Add(('link /nologo /DLL /MACHINE:X64 /OUT:"{0}" /DEF:"{1}" "{2}" "{3}" "{4}"' -f
    $dllPath,
    $defPath,
    $objPath,
    (Join-Path $PgRoot 'lib\postgres.lib'),
    (Join-Path $PgRoot 'lib\libintl.lib')))
$commands.Add('if errorlevel 1 exit /b %errorlevel%')
$commands.Add('dumpbin /nologo /exports "' + $dllPath + '"')
$commands.Add('if errorlevel 1 exit /b %errorlevel%')

$temp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$cmdFile = Join-Path $temp "set_user-pg$PostgreSqlMajor-msvc-build.cmd"
[IO.File]::WriteAllLines($cmdFile, [string[]]$commands.ToArray(), [Text.Encoding]::ASCII)

$output = @(& cmd.exe /d /c $cmdFile)
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $dllPath)) {
    $output | ForEach-Object { Write-Host $_ }
    throw "set_user MSVC compile/link/dumpbin failed for PostgreSQL $PostgreSqlMajor with exit code $LASTEXITCODE."
}

$dump = $output -join [Environment]::NewLine
foreach ($symbol in $exports) {
    if ($dump -notmatch ('(?m)\s' + [regex]::Escape($symbol) + '\s*$')) {
        throw "Required DLL export missing: $symbol"
    }
}

Write-Host "Built pinned set_user $extVersion for PostgreSQL $PostgreSqlMajor; verified $($exports.Count) DLL exports: $($exports -join ', ')"
