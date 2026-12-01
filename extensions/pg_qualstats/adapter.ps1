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

    $env:PG_QUALSTATS_VS_BAT = $BatchPath
    try {
        if ($PassArchAmd64) {
            $envLines = @(& cmd.exe /d /s /c 'call "%PG_QUALSTATS_VS_BAT%" -arch=amd64 -host_arch=amd64 && set')
        } else {
            $envLines = @(& cmd.exe /d /s /c 'call "%PG_QUALSTATS_VS_BAT%" && set')
        }
        $cmdExit = $LASTEXITCODE
    } finally {
        Remove-Item Env:PG_QUALSTATS_VS_BAT -ErrorAction SilentlyContinue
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
                if ($name -notmatch '^[=:]' -and $name -ne 'PG_QUALSTATS_VS_BAT') {
                    [System.Environment]::SetEnvironmentVariable($name, $val, [System.EnvironmentVariableTarget]::Process)
                }
            }
        }
    }
}

$config = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'extension.json') -Raw | ConvertFrom-Json
$expectedCommit = [string]$config.upstream.commit
if ($expectedCommit -cnotmatch '^[a-f0-9]{40}$' -or $config.upstream.repository -cne 'powa-team/pg_qualstats') {
    throw 'Invalid upstream identity'
}
$actualCommit = (& git -C $UpstreamDir rev-parse HEAD).Trim().ToLowerInvariant()
if ($LASTEXITCODE -ne 0 -or $actualCommit -cne $expectedCommit) {
    throw "Upstream commit mismatch: $actualCommit"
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
if ($expectedVersion -cnotmatch '^[0-9]+\.[0-9]+\.[0-9]+$' -or
    [string]$config.upstream.ref -cne $expectedVersion) {
    throw 'Invalid or mismatched pinned pg_qualstats version'
}

$controlPath = Join-Path $UpstreamDir "pg_qualstats.control"
$sourcePath = Join-Path $UpstreamDir "pg_qualstats.c"
if (-not (Test-Path -LiteralPath $controlPath -PathType Leaf)) {
    throw "Control file missing: $controlPath"
}
if (-not (Test-Path -LiteralPath $sourcePath -PathType Leaf)) {
    throw "Source file missing: $sourcePath"
}

$control = Get-Content -LiteralPath $controlPath -Raw
$controlVersion = [regex]::Escape($expectedVersion)
if ($control -cnotmatch "(?m)^default_version\s*=\s*'$controlVersion'\s*$") {
    throw "Upstream control version disagrees with immutable manifest (expected $expectedVersion)."
}

$source = Get-Content -LiteralPath $sourcePath -Raw

# pg_qualstats 2.1.4 added a compatibility macro for PostgreSQL < 19:
#   #define ShmemInitHash(n, nelem, i, f) ...
# Later in pgqs_shmem_startup(), a preprocessor #if/#else appears inside a
# ShmemInitHash() argument list. GCC accepts that layout, but MSVC treats '#'
# as an invalid token while collecting macro arguments. Preserve the exact
# flags while moving the conditional outside the macro invocation in the
# disposable CI checkout.
$hashCallOld = @'
	pgqs_query_examples_hash = ShmemInitHash("pg_qualqueryexamples_hash",
											 pgqs_max,
											 &queryinfo,

/* On PG > 9.5, use the HASH_BLOBS optimization for uint32 keys. */
#if PG_VERSION_NUM >= 90500
											 HASH_ELEM | HASH_BLOBS | HASH_FIXED_SIZE);
#else
											 HASH_ELEM | HASH_FUNCTION | HASH_FIXED_SIZE);
#endif
'@

$hashCallNew = @'
/* On PG > 9.5, use the HASH_BLOBS optimization for uint32 keys. */
#if PG_VERSION_NUM >= 90500
	{
		int query_hash_flags = HASH_ELEM | HASH_BLOBS | HASH_FIXED_SIZE;
#else
	{
		int query_hash_flags = HASH_ELEM | HASH_FUNCTION | HASH_FIXED_SIZE;
#endif

		pgqs_query_examples_hash = ShmemInitHash("pg_qualqueryexamples_hash",
											 pgqs_max,
											 &queryinfo,
											 query_hash_flags);
	}
'@

if (-not $source.Contains($hashCallOld)) {
    throw "Expected pg_qualstats $expectedVersion ShmemInitHash block was not found; review upstream before continuing."
}
$source = $source.Replace($hashCallOld, $hashCallNew)
[IO.File]::WriteAllText($sourcePath, $source, [Text.UTF8Encoding]::new($false))

if ($source -notmatch '\bPG_MODULE_MAGIC\b' -or $source -notmatch '\b_PG_init\s*\(') {
    throw 'Missing PG_MODULE_MAGIC or _PG_init in pg_qualstats.c'
}

$exports = @("Pg_magic_func", "_PG_init")
$functions = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($match in [regex]::Matches($source, 'PG_FUNCTION_INFO_V1\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)')) {
    $functionName = $match.Groups[1].Value
    [void]$functions.Add($functionName)
    $exports += $functionName
    $exports += "pg_finfo_$functionName"
}
$exports = @($exports | Sort-Object -Unique)
if ($functions.Count -lt 1 -or -not $functions.Contains('pg_qualstats_reset') -or -not $functions.Contains('pg_qualstats')) {
    throw 'Unexpected pg_qualstats export inventory'
}

[void][IO.Directory]::CreateDirectory($BuildOutputDir)
$defPath = Join-Path $BuildOutputDir "pg_qualstats.pgextwin.def"
[IO.File]::WriteAllLines($defPath, [string[]](@("LIBRARY pg_qualstats", "EXPORTS") + @($exports | ForEach-Object { "    $_" })), [Text.Encoding]::ASCII)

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

$objPath = Join-Path $BuildOutputDir "pg_qualstats.obj"
$dllPath = Join-Path $BuildOutputDir "pg_qualstats.dll"

$commands = [System.Collections.Generic.List[string]]::new()
$commands.Add('@echo off')
if ($pgMajor -ge 19) {
    $commands.Add('set "CL=/std:c11"')
}
$commands.Add('cd /d "' + $UpstreamDir + '"')
$commands.Add(('cl /nologo /O2 /MD /DWIN32 /DWIN32_NO_STATUS /D_CRT_SECURE_NO_WARNINGS /I"{0}" /I"{1}" /I"{2}" /I"{3}" /c "{4}" /Fo"{5}"' -f
    (Join-Path $PgRoot 'include\server\port\win32_msvc'),
    (Join-Path $PgRoot 'include\server\port\win32'),
    (Join-Path $PgRoot 'include\server'),
    (Join-Path $PgRoot 'include'),
    $sourcePath,
    $objPath))
$commands.Add('if errorlevel 1 exit /b %errorlevel%')
$commands.Add(('link /nologo /DLL /OUT:"{0}" /DEF:"{1}" "{2}" "{3}" "{4}"' -f
    $dllPath,
    $defPath,
    $objPath,
    (Join-Path $PgRoot 'lib\postgres.lib'),
    (Join-Path $PgRoot 'lib\libintl.lib')))
$commands.Add('if errorlevel 1 exit /b %errorlevel%')
$commands.Add('dumpbin /nologo /exports "' + $dllPath + '"')
$commands.Add('if errorlevel 1 exit /b %errorlevel%')

$tempRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$cmdFile = Join-Path $tempRoot "pg_qualstats-pg$PostgreSqlMajor-msvc-build.cmd"
[IO.File]::WriteAllLines($cmdFile, [string[]]$commands.ToArray(), [Text.Encoding]::ASCII)

$output = @(& cmd.exe /d /c $cmdFile)
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $dllPath)) {
    $output | ForEach-Object { Write-Host $_ }
    throw "pg_qualstats MSVC compile/link/dumpbin failed for PostgreSQL $PostgreSqlMajor with exit code $LASTEXITCODE."
}

$exportText = $output -join [Environment]::NewLine
foreach ($requiredExport in $exports) {
    if ($exportText -notmatch ('(?m)\b' + [regex]::Escape($requiredExport) + '\b')) {
        throw "Required DLL export was not found: $requiredExport"
    }
}

Write-Host "Built pinned pg_qualstats $expectedVersion for PostgreSQL $PostgreSqlMajor; verified $($exports.Count) DLL exports: $($exports -join ', ')"
