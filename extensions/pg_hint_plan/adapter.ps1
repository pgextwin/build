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
    [int]$PostgreSqlMajor,

    [string]$PinnedWinFlexArchive = $env:PGEXTWIN_PINNED_WINFLEX_ARCHIVE,
    [string]$PinnedPgCoreSourceArchive = $env:PGEXTWIN_PINNED_PG_CORE_SOURCE_ARCHIVE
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
if ($pgMajor -ge 17) {
    if ([string]::IsNullOrWhiteSpace($PinnedWinFlexArchive) -or
        -not [string]::IsNullOrWhiteSpace($PinnedPgCoreSourceArchive)) { throw 'HOLD_HINT_WINFLEX_LOCAL_ORIGINAL' }
} else {
    if ([string]::IsNullOrWhiteSpace($PinnedPgCoreSourceArchive) -or
        -not [string]::IsNullOrWhiteSpace($PinnedWinFlexArchive)) { throw 'HOLD_HINT_CORE_LOCAL_ORIGINAL' }
}
. (Join-Path $PSScriptRoot '..\..\scripts\final-local-tar-original.ps1')
# PostgreSQL 19 server headers require C11.
$clCStandard = if ($pgMajor -eq 19) { ' /std:c11' } else { '' }

$tempRoot = if ($pgMajor -ge 17) { $BuildOutputDir } elseif ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$workDir = Join-Path $tempRoot ("pg_hint_plan-pg$pgMajor-build-" + [Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($workDir)

try {
    $queryScanL = Join-Path $UpstreamDir "query_scan.l"
    $queryScanC = Join-Path $workDir "query_scan.c"

    if ($pgMajor -ge 17) {
        if (-not (Test-Path -LiteralPath $queryScanL)) {
            throw "Expected query_scan.l for PostgreSQL $pgMajor was not found: $queryScanL"
        }

        # Use only the immutable official release already audited for packaging.
        $winFlexArchive = Join-Path $workDir 'win_flex_bison-2.5.24.zip'
        $winFlexRoot = Join-Path $workDir 'winflexbison-2.5.24'
        . (Join-Path $PSScriptRoot '..\..\scripts\winflex-local-original.ps1')
        Assert-LocalFixedOriginalPath $PinnedWinFlexArchive
        [void](Get-WinFlexOriginalStaticReceipt $PinnedWinFlexArchive)
        [IO.File]::Copy($PinnedWinFlexArchive,$winFlexArchive,$false)
        [void](Get-WinFlexOriginalStaticReceipt $winFlexArchive)
        $hash = (Get-FileHash -LiteralPath $winFlexArchive -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($hash -cne '39c6086ce211d5415500acc5ed2d8939861ca1696aee48909c7f6daf5122b505') {
            throw 'Official WinFlexBison release SHA-256 mismatch'
        }
        Expand-Archive -LiteralPath $winFlexArchive -DestinationPath $winFlexRoot
        $winFlex = @(Get-ChildItem -LiteralPath $winFlexRoot -Filter win_flex.exe -File -Recurse)
        if ($winFlex.Count -ne 1 -or
            $winFlex[0].FullName -cne (Join-Path $winFlexRoot 'win_flex.exe') -or
            $winFlex[0].Length -ne 569344 -or
            (Get-FileHash -LiteralPath $winFlex[0].FullName -Algorithm SHA256).Hash.ToLowerInvariant() -cne
                'd370f1880fd7606325aefdf1bc10a0023187d63eb70455630550b609ff06cc46') {
            throw 'Expected one exact checksum-verified root win_flex.exe'
        }
        $version = (& $winFlex[0].FullName --version).Trim()
        if ($LASTEXITCODE -ne 0 -or $version -cnotmatch '(^|\s)2\.6\.4$') { throw 'Unexpected WinFlex scanner version' }

        & $winFlex[0].FullName "--outfile=$queryScanC" $queryScanL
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

        [void][IO.Directory]::CreateDirectory($sourceParent)

        [void](Get-FinalLocalTarReceipt -Archive $PinnedPgCoreSourceArchive -Kind 'pg-core' -PgVersion $pgVersion)
        [IO.File]::Copy($PinnedPgCoreSourceArchive,$archivePath,$false)
        [void](Get-FinalLocalTarReceipt -Archive $archivePath -Kind 'pg-core' -PgVersion $pgVersion)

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
    if ($pgMajor -ge 17) {
        # Required diagnostic evidence: actual generated scanner bytes, exact
        # verified scanner executable/archive and resulting DLL, before owned
        # scratch deletion. Do not upload generated C, archive or raw logs.
        function Get-HintBuildFact([string]$Path) {
            $item=Get-Item -LiteralPath $Path -ErrorAction Stop
            if ($item.PSIsContainer) { throw 'HINT_ACTUAL_BUILD_FILE_REQUIRED' }
            return @{ bytes=$item.Length; sha256=(Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash.ToLowerInvariant() }
        }
        $report=[ordered]@{
            schema='pgextwin.hint-private-build-observation/v1';extension='pg_hint_plan';pgMajor=$pgMajor;
            winFlexArchive=(Get-HintBuildFact -Path $winFlexArchive);winFlexExe=(Get-HintBuildFact -Path ($winFlex[0].FullName));
            winFlexVersion='2.6.4';queryScanInput=(Get-HintBuildFact -Path $queryScanL);
            generatedQueryScan=(Get-HintBuildFact -Path $queryScanC);dll=(Get-HintBuildFact -Path $dllPath);
            requiredExports=@('Pg_magic_func')+@($exports);c11=($pgMajor -eq 19);
            runtimeExecuted=$false;formalBindingCount=0
        }
        $report | ConvertTo-Json -Depth 8 -Compress | Set-Content -LiteralPath (Join-Path $BuildOutputDir 'hint-build-readback.json') -Encoding utf8NoBOM
    }
}
finally {
    if (Test-Path -LiteralPath $workDir) {
        if ($pgMajor -ge 17) { Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction Stop }
        else { Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue }
    }
}
