#Requires -Version 7.0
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

if ($PostgreSqlMajor -notin @(15, 16, 17, 18, 19)) {
    throw "Unsupported PostgreSQL major for central pg_hint_plan build: $PostgreSqlMajor (expected 15-19)."
}

. (Join-Path $PSScriptRoot '..\..\scripts\msvc-direct-build.ps1')

[void](Initialize-MsvcEnvironment -RequiredTools @('cl.exe', 'link.exe', 'dumpbin.exe'))

[void][IO.Directory]::CreateDirectory($BuildOutputDir)

$pgConfig = Join-Path $PgRoot "bin\pg_config.exe"
$pgVersionText = (& $pgConfig --version).Trim()
if ($LASTEXITCODE -ne 0 -or $pgVersionText -notmatch '^PostgreSQL\s+(\d+)\.(\d+)') {
    throw "Could not determine PostgreSQL version from pg_config: '$pgVersionText'"
}

$pgMajor = [int]$Matches[1]
if ($pgMajor -ne $PostgreSqlMajor) {
    throw "pg_config reported PostgreSQL $pgMajor, expected $PostgreSqlMajor ('$pgVersionText')."
}

$pgVersion = "$($Matches[1]).$($Matches[2])"
# PostgreSQL 19 server headers require C11.
$clCStandard = if ($pgMajor -eq 19) { ' /std:c11' } else { '' }

$tempRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$workDir = Join-Path $tempRoot ("pg_hint_plan-pg$pgMajor-build-" + [Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($workDir)

try {
    $queryScanL = Join-Path $UpstreamDir "query_scan.l"
    $queryScanC = Join-Path $workDir "query_scan.c"

    if ($pgMajor -ge 17) {
        if (-not (Test-Path -LiteralPath $queryScanL)) {
            throw "Expected query_scan.l for PostgreSQL $pgMajor was not found: $queryScanL"
        }

        $winFlex = Get-Command win_flex.exe -ErrorAction SilentlyContinue
        if ($null -eq $winFlex) {
            $chocoBin = Join-Path $env:ProgramData "chocolatey\bin"
            $chocoWinFlex = Join-Path $chocoBin "win_flex.exe"
            if (Test-Path -LiteralPath $chocoWinFlex) {
                $winFlex = Get-Command $chocoWinFlex -ErrorAction SilentlyContinue
            }
        }

        if ($null -eq $winFlex) {
            Write-Host "win_flex.exe not found; installing winflexbison3 for PostgreSQL $pgMajor build."
            if ([string]::IsNullOrWhiteSpace($env:ChocolateyInstall)) {
                $env:ChocolateyInstall = Join-Path $env:ProgramData "chocolatey"
            }
            & choco install winflexbison3 --yes --no-progress
            if ($LASTEXITCODE -notin @(0, 1641, 3010)) {
                throw "Chocolatey failed to install winflexbison3 with exit code $LASTEXITCODE."
            }

            $chocoBin = Join-Path $env:ChocolateyInstall "bin"
            if ((Test-Path -LiteralPath $chocoBin) -and ($env:PATH -notlike "*$chocoBin*")) {
                $env:PATH = "$chocoBin;$env:PATH"
            }
            $winFlex = Get-Command win_flex.exe -ErrorAction SilentlyContinue
        }

        if ($null -eq $winFlex) {
            throw "win_flex.exe was not found after installing winflexbison3."
        }

        & $winFlex.Source "--outfile=$queryScanC" $queryScanL
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $queryScanC)) {
            throw "Failed to generate query_scan.c from query_scan.l."
        }
    }
    elseif (Test-Path -LiteralPath $queryScanL) {
        throw "Unexpected query_scan.l present for PostgreSQL ${pgMajor}: $queryScanL"
    }

    $sourcePath = Join-Path $UpstreamDir "pg_hint_plan.c"
    $source = Get-Content -LiteralPath $sourcePath -Raw

    if ($pgMajor -ge 18) {
        if ($source -notmatch '\bPG_MODULE_MAGIC_EXT\s*\(') {
            throw "Expected PG_MODULE_MAGIC_EXT(...) in pg_hint_plan.c for PostgreSQL $pgMajor."
        }
    }
    else {
        if ($source -notmatch '\bPG_MODULE_MAGIC\s*;') {
            throw "Expected PG_MODULE_MAGIC; in pg_hint_plan.c for PostgreSQL $pgMajor."
        }
    }

    $exports = @("_PG_init")
    if ($source -match '(?ms)\bvoid\s+_PG_fini\s*\(\s*void\s*\)\s*\{') {
        $exports += "_PG_fini"
    }
    $exports = @($exports | Sort-Object -Unique)

    $defPath = Join-Path $workDir "pg_hint_plan.pgextwin.def"
    (@("LIBRARY pg_hint_plan", "EXPORTS") + @($exports | ForEach-Object { "    $_" })) |
        Set-Content -LiteralPath $defPath -Encoding ascii

    $pgHintPlanObj = Join-Path $workDir "pg_hint_plan.obj"
    $objects = @($pgHintPlanObj)
    $extraInclude = ""
    $compileQueryJumble = ""

    if ($pgMajor -lt 17) {
        $sourceSha256 = @{
            "14.24" = "a7fa7ed3d558172355f51406097a7bd4f6b473be80f311ef7cda96bf383d8897"
            "15.19" = "e1a64a87a46b825b88c082e4518161a47aab53c45694964f8ba1df28f7859f89"
            "15.20" = "30e65cbbb771a39b553ed2df7e65622e65647aed55dbc19bd0fe853ff0a08442"
            "16.15" = "c1575341fa7bd40f5274ea465b34390f4dc64cdd0770af327005caaeb9f6b7ed"
            "16.16" = "9d5cd8633043b75740d5d59749c6b7365e6aeb53c47098b1a5e80bb18f87881a"
        }

        if (-not $sourceSha256.ContainsKey($pgVersion)) {
            throw "No reviewed PostgreSQL source SHA-256 is configured for $pgVersion."
        }

        $archiveName = "postgresql-$pgVersion.tar.bz2"
        $archivePath = Join-Path $workDir $archiveName
        $sourceParent = Join-Path $workDir "pgextwin-postgresql-source-$pgVersion"
        $sourceRoot = Join-Path $sourceParent "postgresql-$pgVersion"
        $sourceUrl = "https://ftp.postgresql.org/pub/source/v$pgVersion/$archiveName"

        [void][IO.Directory]::CreateDirectory($sourceParent)

        Write-Host "Downloading official PostgreSQL source: $sourceUrl"
        Invoke-WebRequest -Uri $sourceUrl -OutFile $archivePath

        $actualSourceHash = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
        $expectedSourceHash = $sourceSha256[$pgVersion].ToLowerInvariant()
        if ($actualSourceHash -ne $expectedSourceHash) {
            throw "PostgreSQL source SHA-256 mismatch for $archiveName. Expected $expectedSourceHash, got $actualSourceHash."
        }

        & tar.exe -xjf $archivePath -C $sourceParent
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $sourceRoot)) {
            throw "Failed to extract official PostgreSQL source archive: $archivePath"
        }

        if ($pgMajor -le 15) {
            $queryJumbleSource = Join-Path $sourceRoot "src\backend\utils\misc\queryjumble.c"
        }
        else {
            $queryJumbleSource = Join-Path $sourceRoot "src\backend\nodes\queryjumblefuncs.c"
            $queryJumbleNodeDir = Join-Path $sourceRoot "src\backend\nodes"

            foreach ($generated in @("queryjumblefuncs.funcs.c", "queryjumblefuncs.switch.c")) {
                $generatedPath = Join-Path $queryJumbleNodeDir $generated
                if (-not (Test-Path -LiteralPath $generatedPath)) {
                    throw "Official PostgreSQL source archive is missing generated file required for PG16: $generatedPath"
                }
            }

            $extraInclude = '/I"' + $queryJumbleNodeDir + '"'
        }

        if (-not (Test-Path -LiteralPath $queryJumbleSource)) {
            throw "PostgreSQL query-jumble source was not found: $queryJumbleSource"
        }

        $queryJumbleObject = Join-Path $workDir "queryjumble.pgextwin.obj"
        $objects += $queryJumbleObject

        $compileQueryJumble = @"
cl /nologo /O2 /MD /DWIN32 /DWIN32_NO_STATUS /D_CRT_SECURE_NO_WARNINGS ^
  /I"$PgRoot\include\server\port\win32_msvc" ^
  /I"$PgRoot\include\server\port\win32" ^
  /I"$PgRoot\include\server" ^
  /I"$PgRoot\include" ^
  $extraInclude ^
  /c "$queryJumbleSource" /Fo"$queryJumbleObject"
if errorlevel 1 exit /b %errorlevel%
"@
    }

    $compileQueryScan = ""
    if (Test-Path -LiteralPath $queryScanC) {
        $queryScanObj = Join-Path $workDir "query_scan.obj"
        $compileQueryScan = @"
cl /nologo${clCStandard} /O2 /MD /DWIN32 /DWIN32_NO_STATUS /D_CRT_SECURE_NO_WARNINGS ^
  /I"$PgRoot\include\server\port\win32_msvc" ^
  /I"$PgRoot\include\server\port\win32" ^
  /I"$PgRoot\include\server" ^
  /I"$PgRoot\include" ^
  /I"$UpstreamDir" ^
  /c "$queryScanC" /Fo"$queryScanObj"
if errorlevel 1 exit /b %errorlevel%
"@
        $objects += $queryScanObj
    }

    $dllPath = Join-Path $BuildOutputDir "pg_hint_plan.dll"
    $objectArgs = ($objects | ForEach-Object { '"{0}"' -f $_ }) -join " "
    $cmdFile = Join-Path $workDir "pg_hint_plan-pg$pgMajor-build.cmd"

    @"
@echo off
cd /d "$UpstreamDir"

cl /nologo${clCStandard} /O2 /MD /DWIN32 /DWIN32_NO_STATUS /D_CRT_SECURE_NO_WARNINGS ^
  /I"$PgRoot\include\server\port\win32_msvc" ^
  /I"$PgRoot\include\server\port\win32" ^
  /I"$PgRoot\include\server" ^
  /I"$PgRoot\include" ^
  /I"$UpstreamDir" ^
  /c "$sourcePath" /Fo"$pgHintPlanObj"
if errorlevel 1 exit /b %errorlevel%

$compileQueryJumble

$compileQueryScan

link /nologo /DLL /OUT:"$dllPath" /DEF:"$defPath" ^
  $objectArgs ^
  "$PgRoot\lib\postgres.lib" ^
  "$PgRoot\lib\libintl.lib"
if errorlevel 1 exit /b %errorlevel%

dumpbin /nologo /exports "$dllPath"
if errorlevel 1 exit /b %errorlevel%
"@ | Set-Content -LiteralPath $cmdFile -Encoding ascii

    $output = @(& cmd.exe /d /c $cmdFile)
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $dllPath)) {
        $output | ForEach-Object { Write-Host $_ }
        throw "pg_hint_plan MSVC build failed for PostgreSQL $pgVersion with exit code $LASTEXITCODE."
    }

    $dump = $output -join [Environment]::NewLine
    foreach ($symbol in (@("Pg_magic_func") + $exports)) {
        if ($dump -notmatch ('(?m)\s' + [regex]::Escape($symbol) + '\s*$')) {
            $output | ForEach-Object { Write-Host $_ }
            throw "Expected exported symbol '$symbol' was not found in $dllPath."
        }
    }

    Write-Host "Built pg_hint_plan for PostgreSQL $pgVersion with exports: $($exports -join ', ')"
}
finally {
    if (Test-Path -LiteralPath $workDir) {
        Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
