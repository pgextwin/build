#Requires -Version 7.0
<#
.SYNOPSIS
    Builds the pg_repack Windows package (extension DLL and pg_repack.exe) for one PostgreSQL major.

.DESCRIPTION
    Builds reorg/pg_repack pinned at commit ceda969343edc6884cb7e12af157b1e72eace3d5
    (version 1.5.3 with PostgreSQL 19 support) using direct MSVC (cl.exe / link.exe)
    via the shared D-01 helper scripts/msvc-direct-build.ps1.

    The upstream checkout is copied to a disposable working directory before applying
    the two guarded compatibility substitutions ported from the legacy adapter:
      1. PG18+ PG_MODULE_MAGIC_EXT substitution in lib/repack.c (from upstream commit
         82120316e840773e4521314917a97c26b4b5f520) with exact macro-block and single
         PG_MODULE_MAGIC marker guards.
      2. WIN32 postgres_fe.h include substitution in bin/pgut/pgut.h with idempotent
         and fail-closed guards.

    To link pg_repack.exe and ship the exact PostgreSQL license notice for statically
    linked frontend support code, the adapter shallow-clones postgres/postgres at tag
    REL_<major>_<minor>, copies its COPYRIGHT to POSTGRESQL-COPYRIGHT, and on majors
    where the EDB installation omits libpgport/libpgcommon builds those two static
    archives via Meson/Ninja (with checksum-verified WinFlexBison fallback).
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
$ErrorActionPreference = "Stop"

$script:PinnedName = "pg_repack"
$script:PinnedUpstreamRepository = "reorg/pg_repack"
$script:PinnedUpstreamRef = "ceda969343edc6884cb7e12af157b1e72eace3d5"
$script:PinnedUpstreamVersion = "1.5.3"
$script:PinnedUpstreamCommit = "ceda969343edc6884cb7e12af157b1e72eace3d5"
$script:PinnedSqlVersion = "1.5.3"

# Audited PG_FUNCTION_INFO_V1() declarations for the pinned commit above (10 functions in lib/repack.c).
# Regenerate and review this list together with lib/exports.txt whenever the pin changes.
$script:AuditedFunctions = @(
    "repack_apply",
    "repack_disable_autovacuum",
    "repack_drop",
    "repack_get_order_by",
    "repack_get_table_and_inheritors",
    "repack_index_swap",
    "repack_indexdef",
    "repack_swap",
    "repack_trigger",
    "repack_version"
)

if ($PostgreSqlMajor -notin @(15, 16, 17, 18, 19)) {
    throw "Unsupported PostgreSQL major for central pg_repack build: $PostgreSqlMajor (expected 15-19)."
}

$declarationPath = Join-Path $PSScriptRoot "extension.json"
if (-not (Test-Path -LiteralPath $declarationPath -PathType Leaf)) {
    throw "Extension declaration was not found: $declarationPath"
}
$declaration = Get-Content -LiteralPath $declarationPath -Raw -Encoding utf8 | ConvertFrom-Json
if ($declaration.name -cne $script:PinnedName -or
    $declaration.upstream.repository -cne $script:PinnedUpstreamRepository -or
    $declaration.upstream.ref -cne $script:PinnedUpstreamRef -or
    $declaration.upstream.version -cne $script:PinnedUpstreamVersion -or
    $declaration.upstream.commit -cne $script:PinnedUpstreamCommit -or
    [string]$declaration.packaging.sqlVersion -cne $script:PinnedSqlVersion) {
    throw "extension.json identity does not match the audited pg_repack 1.5.3 pin ($script:PinnedUpstreamCommit)."
}

$actualUpstreamCommit = (& git.exe -C $UpstreamDir rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $actualUpstreamCommit -cne $script:PinnedUpstreamCommit) {
    throw "Upstream checkout commit '$actualUpstreamCommit' does not match pinned commit '$script:PinnedUpstreamCommit'."
}

$metaPath = Join-Path $UpstreamDir "META.json"
$meta = Get-Content -LiteralPath $metaPath -Raw -Encoding utf8 | ConvertFrom-Json
$version = [string]$meta.version
if ($version -cne $script:PinnedUpstreamVersion) {
    throw "Unexpected pg_repack version in META.json: '$version' (expected '$script:PinnedUpstreamVersion')."
}

. (Join-Path $PSScriptRoot "..\..\scripts\msvc-direct-build.ps1")
[void](Initialize-MsvcEnvironment -RequiredTools @("cl.exe", "link.exe", "dumpbin.exe"))

[void][IO.Directory]::CreateDirectory($BuildOutputDir)

$pgConfig = Join-Path $PgRoot "bin\pg_config.exe"
if (-not (Test-Path -LiteralPath $pgConfig -PathType Leaf)) {
    throw "pg_config.exe was not found: $pgConfig"
}

$pgVersionText = (& $pgConfig --version).Trim()
if ($LASTEXITCODE -ne 0 -or $pgVersionText -notmatch '^PostgreSQL\s+(\d+)\.(\d+)') {
    throw "Could not parse PostgreSQL version from pg_config.exe: '$pgVersionText'"
}

$pgMajor = [int]$Matches[1]
$pgMinor = [int]$Matches[2]
if ($pgMajor -ne $PostgreSqlMajor) {
    throw "pg_config.exe reported PostgreSQL $pgMajor, expected $PostgreSqlMajor ('$pgVersionText')."
}

# PostgreSQL 19 headers require C11.
$cStandardArgs = if ($pgMajor -ge 19) { @("/std:c11") } else { @() }

$libpq = Join-Path $PgRoot "lib\libpq.lib"
if (-not (Test-Path -LiteralPath $libpq -PathType Leaf)) {
    throw "Required PostgreSQL libpq import library was not found: $libpq"
}
$postgresLib = Join-Path $PgRoot "lib\postgres.lib"
if (-not (Test-Path -LiteralPath $postgresLib -PathType Leaf)) {
    throw "Required PostgreSQL server import library was not found: $postgresLib"
}

function Invoke-NativeTool {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Executable,

        [Parameter(Mandatory = $true)]
        [string[]]$Arguments,

        [Parameter(Mandatory = $true)]
        [string]$Description
    )
    & $Executable @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$Description failed with exit code $LASTEXITCODE."
    }
}

function Ensure-NinjaOnPath {
    param(
        [Parameter(Mandatory = $true)]
        [string]$PythonPath
    )
    if (Get-Command ninja.exe -ErrorAction SilentlyContinue) {
        return
    }
    $candidateDirs = @(& $PythonPath -c "import os, site, sysconfig; print(sysconfig.get_path('scripts') or ''); print(os.path.join(os.path.dirname(site.getusersitepackages()), 'Scripts'))")
    foreach ($dir in $candidateDirs) {
        $trimmed = "$dir".Trim()
        if (-not [string]::IsNullOrWhiteSpace($trimmed) -and (Test-Path -LiteralPath (Join-Path $trimmed "ninja.exe") -PathType Leaf)) {
            $env:PATH = "$trimmed;$env:PATH"
            return
        }
    }
    if (-not (Get-Command ninja.exe -ErrorAction SilentlyContinue)) {
        throw "ninja.exe was not found on PATH after installing pinned Meson/Ninja."
    }
}

$tempRoot = if ($env:TEMP) { $env:TEMP } else { [IO.Path]::GetTempPath() }
$workDir = Join-Path $tempRoot ("pg_repack-pg$pgMajor-build-" + [Guid]::NewGuid().ToString("N"))
[void][IO.Directory]::CreateDirectory($workDir)

try {
    # Copy upstream sources into a disposable workspace so UpstreamDir stays unmodified.
    $srcDir = Join-Path $workDir "src"
    [void][IO.Directory]::CreateDirectory($srcDir)
    Copy-Item -Path (Join-Path $UpstreamDir "lib") -Destination (Join-Path $srcDir "lib") -Recurse -Force
    Copy-Item -Path (Join-Path $UpstreamDir "bin") -Destination (Join-Path $srcDir "bin") -Recurse -Force

    $libDir = Join-Path $srcDir "lib"
    $binDir = Join-Path $srcDir "bin"
    $objDir = Join-Path $workDir "obj"
    [void][IO.Directory]::CreateDirectory($objDir)

    # Audit PG_FUNCTION_INFO_V1 declarations in lib/repack.c and cross-check with lib/exports.txt.
    $repackSource = Join-Path $libDir "repack.c"
    $repackText = Get-Content -LiteralPath $repackSource -Raw -Encoding utf8

    $v1Matches = [regex]::Matches($repackText, 'PG_FUNCTION_INFO_V1\(\s*([A-Za-z0-9_]+)\s*\)')
    $discoveredFunctions = @($v1Matches | ForEach-Object { $_.Groups[1].Value })
    $uniqueFunctions = @($discoveredFunctions | Sort-Object -Unique)
    if ($discoveredFunctions.Count -eq 0) {
        throw "No PG_FUNCTION_INFO_V1() declarations were found in lib/repack.c."
    }
    if ($uniqueFunctions.Count -ne $discoveredFunctions.Count) {
        throw "Duplicate PG_FUNCTION_INFO_V1() declarations were found in lib/repack.c."
    }
    $missingAudited = @($script:AuditedFunctions | Where-Object { $uniqueFunctions -notcontains $_ })
    $unapprovedAudited = @($uniqueFunctions | Where-Object { $script:AuditedFunctions -notcontains $_ })
    if ($missingAudited.Count -gt 0 -or $unapprovedAudited.Count -gt 0) {
        throw "PG_FUNCTION_INFO_V1() audit mismatch. Missing: [$($missingAudited -join ', ')]; Unapproved: [$($unapprovedAudited -join ', ')]."
    }

    $exports = @()
    foreach ($line in (Get-Content -LiteralPath (Join-Path $libDir "exports.txt") -Encoding utf8)) {
        $trimmed = $line.Trim()
        if ($trimmed.Length -eq 0) { continue }
        $symbol = ($trimmed -split '\s+')[0]
        if (-not [string]::IsNullOrWhiteSpace($symbol)) {
            $exports += $symbol
        }
    }
    if ($exports.Count -eq 0) {
        throw "No DLL exports were found in upstream lib/exports.txt."
    }

    $expectedExports = @(
        @("Pg_magic_func") +
        @($script:AuditedFunctions | ForEach-Object { "pg_finfo_$_" }) +
        @($script:AuditedFunctions)
    ) | Sort-Object -Unique
    $actualExports = @($exports | Sort-Object -Unique)
    $missingDef = @($expectedExports | Where-Object { $actualExports -notcontains $_ })
    $extraDef = @($actualExports | Where-Object { $expectedExports -notcontains $_ })
    if ($missingDef.Count -gt 0 -or $extraDef.Count -gt 0) {
        throw "lib/exports.txt audit mismatch against PG_FUNCTION_INFO_V1(). Missing: [$($missingDef -join ', ')]; Extra: [$($extraDef -join ', ')]."
    }

    # Compatibility Patch A (PG18+ module magic):
    # pg_repack 1.5.3 predates PostgreSQL 18's extended module-magic support.
    # Apply the exact source-level compatibility change introduced upstream by
    # reorg/pg_repack commit 82120316e840773e4521314917a97c26b4b5f520.
    # Re-verify this patch if the upstream pin is updated.
    $nl = if ($repackText.Contains("`r`n")) { "`r`n" } else { "`n" }
    $versionMacroLines = @(
        '#ifdef REPACK_VERSION',
        '/* macro trick to stringify a macro expansion */',
        '#define xstr(s) str(s)',
        '#define str(s) #s',
        '#define LIBRARY_VERSION xstr(REPACK_VERSION)',
        '#else',
        '#define LIBRARY_VERSION "unknown"',
        '#endif'
    )
    $versionMacroBlock = $versionMacroLines -join $nl

    $macroIndex = $repackText.IndexOf($versionMacroBlock, [StringComparison]::Ordinal)
    if ($macroIndex -lt 0) {
        throw "Expected pg_repack 1.5.3 version macro block was not found."
    }
    if ($repackText.IndexOf($versionMacroBlock, $macroIndex + $versionMacroBlock.Length, [StringComparison]::Ordinal) -ge 0) {
        throw "More than one pg_repack 1.5.3 version macro block was found; refusing an ambiguous patch."
    }
    $repackText = $repackText.Substring(0, $macroIndex) + $repackText.Substring($macroIndex + $versionMacroBlock.Length)

    $magicLines = @(
        '#ifdef REPACK_VERSION',
        '/* macro trick to stringify a macro expansion */',
        '#define xstr(s) str(s)',
        '#define str(s) #s',
        '#define LIBRARY_VERSION xstr(REPACK_VERSION)',
        '#else',
        '#define LIBRARY_VERSION "unknown"',
        '#endif',
        '',
        '#if PG_VERSION_NUM >= 180000',
        'PG_MODULE_MAGIC_EXT(',
        '    .name = "pg_repack",',
        '    .version = LIBRARY_VERSION',
        ');',
        '#else',
        'PG_MODULE_MAGIC;',
        '#endif'
    )
    $magicBlock = $magicLines -join $nl

    $magicMarker = "PG_MODULE_MAGIC;"
    $magicIndex = $repackText.IndexOf($magicMarker, [StringComparison]::Ordinal)
    if ($magicIndex -lt 0) {
        throw "Expected pg_repack 1.5.3 PG_MODULE_MAGIC marker was not found."
    }
    if ($repackText.IndexOf($magicMarker, $magicIndex + $magicMarker.Length, [StringComparison]::Ordinal) -ge 0) {
        throw "More than one PG_MODULE_MAGIC marker was found; refusing an ambiguous patch."
    }
    $repackText = $repackText.Substring(0, $magicIndex) + $magicBlock + $repackText.Substring($magicIndex + $magicMarker.Length)
    [IO.File]::WriteAllText($repackSource, $repackText, [Text.UTF8Encoding]::new($false))

    # Compatibility Patch B (pgut.h):
    # pgut.h is shared by backend and frontend code. On Windows the client side
    # must include postgres_fe.h so PostgreSQL's frontend-specific Win32 mappings
    # are selected (notably the native Winsock select path rather than the backend
    # pgwin32_select wrapper).
    $pgutHeader = Join-Path $binDir "pgut\pgut.h"
    $pgutHeaderText = Get-Content -LiteralPath $pgutHeader -Raw -Encoding utf8
    $pgutNl = if ($pgutHeaderText.Contains("`r`n")) { "`r`n" } else { "`n" }
    $plainCHInclude = '#include "c.h"'
    $frontendCHInclude = @(
        '#ifndef WIN32',
        '#include "c.h"',
        '#else',
        '#include "postgres_fe.h"',
        '#endif'
    ) -join $pgutNl
    if ($pgutHeaderText.Contains($plainCHInclude)) {
        $pgutHeaderText = $pgutHeaderText.Replace($plainCHInclude, $frontendCHInclude)
        [IO.File]::WriteAllText($pgutHeader, $pgutHeaderText, [Text.UTF8Encoding]::new($false))
    }
    elseif (-not $pgutHeaderText.Contains('#include "postgres_fe.h"')) {
        throw "Expected pgut.h c.h include was not found; review upstream before continuing."
    }

    # Render control and SQL scripts into BuildOutputDir.
    $controlTemplate = Join-Path $libDir "pg_repack.control.in"
    $sqlTemplate = Join-Path $libDir "pg_repack.sql.in"
    $controlOut = Join-Path $BuildOutputDir "pg_repack.control"
    $sqlOut = Join-Path $BuildOutputDir "pg_repack--$version.sql"

    $controlRendered = (Get-Content -LiteralPath $controlTemplate -Raw -Encoding utf8).Replace("REPACK_VERSION", $version)
    [IO.File]::WriteAllText($controlOut, $controlRendered, [Text.UTF8Encoding]::new($false))

    $sqlRendered = (Get-Content -LiteralPath $sqlTemplate -Raw -Encoding utf8).Replace("REPACK_VERSION", $version)
    $sqlRendered = $sqlRendered.Replace("relhasoids", "false")
    [IO.File]::WriteAllText($sqlOut, $sqlRendered, [Text.UTF8Encoding]::new($false))

    # Generate .def file from audited upstream exports.txt.
    $defPath = Join-Path $workDir "pg_repack.pgextwin.def"
    (@("LIBRARY pg_repack", "EXPORTS") + @($exports | ForEach-Object { "    $_" })) |
        Set-Content -LiteralPath $defPath -Encoding ascii

    # Always shallow-clone official PostgreSQL source at the exact installed minor tag
    # for POSTGRESQL-COPYRIGHT provenance and conditional frontend-support archive builds.
    $pgSourceTag = "REL_{0}_{1}" -f $pgMajor, $pgMinor
    $pgSourceDir = Join-Path $workDir ("postgresql-{0}.{1}-source" -f $pgMajor, $pgMinor)
    $pgSupportBuildDir = Join-Path $workDir ("postgresql-{0}.{1}-frontend-support" -f $pgMajor, $pgMinor)

    Write-Host "Resolving official PostgreSQL source $pgMajor.$pgMinor ($pgSourceTag)."
    Invoke-NativeTool -Executable "git.exe" -Arguments @(
        "clone", "--quiet", "--depth", "1", "--branch", $pgSourceTag,
        "https://github.com/postgres/postgres.git", $pgSourceDir
    ) -Description "Clone official PostgreSQL source tag $pgSourceTag"

    $pgSourceSha = (& git.exe -C $pgSourceDir rev-parse HEAD).Trim()
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($pgSourceSha)) {
        throw "Failed to resolve PostgreSQL source commit for $pgSourceTag."
    }
    Write-Host "PostgreSQL source provenance: postgres/postgres $pgSourceTag @ $pgSourceSha"
    $sourcePins = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'postgresql-sources.json') | ConvertFrom-Json -AsHashtable
    $pgVersionKey = "$pgMajor.$pgMinor"
    if (-not $sourcePins.ContainsKey($pgVersionKey)) { throw "No reviewed PostgreSQL source for $pgVersionKey." }
    $pin = $sourcePins[$pgVersionKey]
    if ($pgSourceTag -cne $pin.tag -or $pgSourceSha -cne $pin.commit) { throw "PostgreSQL source identity differs from the reviewed commit for $pgVersionKey." }

    # pg_repack.exe statically links PostgreSQL frontend support code either from
    # the EDB installation or from the matching official source build. Preserve
    # the PostgreSQL license notice in every package in both cases.
    $postgresCopyright = Join-Path $pgSourceDir "COPYRIGHT"
    if (-not (Test-Path -LiteralPath $postgresCopyright -PathType Leaf)) {
        throw "PostgreSQL COPYRIGHT was not found in the official source checkout."
    }
    $copyrightSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $postgresCopyright).Hash.ToLowerInvariant()
    if ($copyrightSha -cne $pin.copyrightSha256) { throw "PostgreSQL COPYRIGHT bytes differ for $pgVersionKey." }
    $postgresCopyrightOut = Join-Path $BuildOutputDir "POSTGRESQL-COPYRIGHT"
    Copy-Item -LiteralPath $postgresCopyright -Destination $postgresCopyrightOut -Force

    # Modern EDB Windows installers do not ship the internal libpgport/libpgcommon
    # archives. PostgreSQL 16+ has the official Meson Windows build path, so build
    # only those two frontend support archives when needed.
    $pgport = Join-Path $PgRoot "lib\libpgport.lib"
    $pgcommon = Join-Path $PgRoot "lib\libpgcommon.lib"

    if (-not (Test-Path -LiteralPath $pgport -PathType Leaf) -or
        -not (Test-Path -LiteralPath $pgcommon -PathType Leaf)) {
        if ($pgMajor -lt 16) {
            throw "EDB PostgreSQL $pgMajor does not provide libpgport/libpgcommon; a legacy MSVC frontend-support fallback is required."
        }

        Write-Host "EDB install does not contain libpgport/libpgcommon; building frontend support from PostgreSQL $pgMajor.$pgMinor."

        $python = (Get-Command python.exe -ErrorAction Stop).Source
        Invoke-NativeTool -Executable $python -Arguments @(
            "-m", "pip", "install", "--disable-pip-version-check", "--quiet",
            "meson==1.8.3", "ninja==1.11.1.4"
        ) -Description "Install pinned Meson/Ninja build tooling"
        Ensure-NinjaOnPath -PythonPath $python

        if (-not (Get-Command win_bison.exe -ErrorAction SilentlyContinue) -or
            -not (Get-Command win_flex.exe -ErrorAction SilentlyContinue)) {
            $chocoBin = Join-Path $env:ProgramData "chocolatey\bin"
            if ((Test-Path -LiteralPath (Join-Path $chocoBin "win_bison.exe") -PathType Leaf) -and
                (Test-Path -LiteralPath (Join-Path $chocoBin "win_flex.exe") -PathType Leaf)) {
                $env:PATH = "$chocoBin;$env:PATH"
            }
        }

        if (-not (Get-Command win_bison.exe -ErrorAction SilentlyContinue) -or
            -not (Get-Command win_flex.exe -ErrorAction SilentlyContinue)) {
            # Fetch the exact upstream archive used by winflexbison3 2.5.24.20210105
            # and verify its immutable SHA-256 BEFORE extracting/executing.
            $winFlexVersion = "2.5.24"
            $winFlexArchive = Join-Path $workDir "win_flex_bison-$winFlexVersion.zip"
            $winFlexRoot = Join-Path $workDir "winflexbison-$winFlexVersion"
            $winFlexUrl = "https://github.com/lexxmark/winflexbison/releases/download/v$winFlexVersion/win_flex_bison-$winFlexVersion.zip"
            $winFlexSha256 = "39C6086CE211D5415500ACC5ED2D8939861CA1696AEE48909C7F6DAF5122B505"
            Invoke-WebRequest -Uri $winFlexUrl -OutFile $winFlexArchive -ErrorAction Stop
            $actualWinFlexSha = (Get-FileHash -LiteralPath $winFlexArchive -Algorithm SHA256).Hash
            if ($actualWinFlexSha -ine $winFlexSha256) {
                throw "WinFlexBison upstream ZIP SHA-256 mismatch: $actualWinFlexSha"
            }
            Expand-Archive -Path $winFlexArchive -DestinationPath $winFlexRoot -Force
            $winBison = Get-ChildItem -LiteralPath $winFlexRoot -Recurse -Filter win_bison.exe -File | Select-Object -First 1
            $winFlex = Get-ChildItem -LiteralPath $winFlexRoot -Recurse -Filter win_flex.exe -File | Select-Object -First 1
            if ($null -eq $winBison -or $null -eq $winFlex -or $winBison.DirectoryName -ne $winFlex.DirectoryName) {
                throw "Pinned WinFlexBison executables were not found together after verified extraction."
            }
            $env:PATH = "$($winBison.DirectoryName);$env:PATH"
            Write-Host "Using checksum-verified WinFlexBison $winFlexVersion from its original release archive."
        }

        Invoke-NativeTool -Executable $python -Arguments @(
            "-m", "mesonbuild.mesonmain", "setup", $pgSupportBuildDir, $pgSourceDir,
            # PostgreSQL's meson.build defaults prefix to '/usr/local/pgsql'.
            # Meson validates it with os.path.isabs, which on Windows returns
            # False for a drive-less path under Python 3.13 (the legacy True
            # was a bug fixed in 3.13). The signer runs Python 3.13, so the
            # default prefix fails there while CI's preinstalled 3.12 accepts
            # it. Pass an explicit absolute Windows prefix instead; nothing
            # is ever installed, only libpgport/libpgcommon are compiled.
            "--prefix=$pgSupportBuildDir\prefix",
            "--buildtype=release",
            "-Dssl=none", "-Dnls=disabled", "-Dicu=disabled", "-Dldap=disabled",
            "-Dgssapi=disabled", "-Dlibxml=disabled", "-Dlibxslt=disabled",
            "-Dlz4=disabled", "-Dzstd=disabled", "-Dzlib=disabled",
            "-Dreadline=disabled", "-Dllvm=disabled", "-Dplperl=disabled",
            "-Dplpython=disabled", "-Dpltcl=disabled", "-Ddocs=disabled", "-Ddtrace=disabled"
        ) -Description "Configure PostgreSQL frontend support build via Meson"

        Invoke-NativeTool -Executable $python -Arguments @(
            "-m", "mesonbuild.mesonmain", "compile", "-C", $pgSupportBuildDir,
            "libpgport", "libpgcommon"
        ) -Description "Compile PostgreSQL libpgport and libpgcommon via Meson"

        # PostgreSQL's Meson targets may use .a names even with the MSVC toolchain.
        # Both .a and .lib outputs here are COFF static archives.
        $pgportItem = Get-ChildItem -LiteralPath $pgSupportBuildDir -Recurse -File |
            Where-Object { $_.Name -in @("libpgport.a", "libpgport.lib") } |
            Select-Object -First 1
        $pgcommonItem = Get-ChildItem -LiteralPath $pgSupportBuildDir -Recurse -File |
            Where-Object { $_.Name -in @("libpgcommon.a", "libpgcommon.lib") } |
            Select-Object -First 1
        if ($null -eq $pgportItem -or $null -eq $pgcommonItem) {
            throw "Meson completed but libpgport/libpgcommon static archives were not found in the PostgreSQL build tree."
        }

        $pgport = $pgportItem.FullName
        $pgcommon = $pgcommonItem.FullName
        Write-Host "Built PostgreSQL frontend support archives: $pgport ; $pgcommon"
    }
    else {
        Write-Host "Using PostgreSQL frontend support libraries supplied by the installation: $pgport ; $pgcommon"
    }

    $pgIncludes = @(
        "/I$PgRoot\include\server\port\win32_msvc",
        "/I$PgRoot\include\server\port\win32",
        "/I$PgRoot\include\server",
        "/I$PgRoot\include\internal",
        "/I$PgRoot\include"
    )
    $commonClFlags = @("/nologo", "/O2", "/MD") + $cStandardArgs + @(
        "/DWIN32", "/DWIN32_NO_STATUS", "/D_CRT_SECURE_NO_WARNINGS"
    )

    $repackObj = Join-Path $objDir "repack.obj"
    $pgutSpiObj = Join-Path $objDir "pgut-spi.obj"
    $pgRepackObj = Join-Path $objDir "pg_repack.obj"
    $pgutObj = Join-Path $objDir "pgut.obj"
    $pgutFeObj = Join-Path $objDir "pgut-fe.obj"

    $dllPath = Join-Path $BuildOutputDir "pg_repack.dll"
    $exePath = Join-Path $BuildOutputDir "pg_repack.exe"

    # Build server extension DLL (pg_repack.dll).
    Invoke-NativeTool -Executable "cl.exe" -Arguments (
        $commonClFlags + @("/DREPACK_VERSION=$version") + $pgIncludes + @(
            "/I$libDir", "/I$libDir\pgut",
            "/c", (Join-Path $libDir "repack.c"), "/Fo$repackObj"
        )
    ) -Description "Compile lib/repack.c"

    Invoke-NativeTool -Executable "cl.exe" -Arguments (
        $commonClFlags + $pgIncludes + @(
            "/I$libDir", "/I$libDir\pgut",
            "/c", (Join-Path $libDir "pgut\pgut-spi.c"), "/Fo$pgutSpiObj"
        )
    ) -Description "Compile lib/pgut/pgut-spi.c"

    Invoke-NativeTool -Executable "link.exe" -Arguments @(
        "/nologo", "/DLL", "/OUT:$dllPath", "/DEF:$defPath",
        $repackObj, $pgutSpiObj, $postgresLib
    ) -Description "Link pg_repack.dll"

    # Build client executable (pg_repack.exe).
    Invoke-NativeTool -Executable "cl.exe" -Arguments (
        $commonClFlags + @("/DFRONTEND", "/DREPACK_VERSION=$version") + $pgIncludes + @(
            "/I$binDir", "/I$binDir\pgut",
            "/c", (Join-Path $binDir "pg_repack.c"), "/Fo$pgRepackObj"
        )
    ) -Description "Compile bin/pg_repack.c"

    Invoke-NativeTool -Executable "cl.exe" -Arguments (
        $commonClFlags + $pgIncludes + @(
            "/I$binDir", "/I$binDir\pgut",
            "/c", (Join-Path $binDir "pgut\pgut.c"), "/Fo$pgutObj"
        )
    ) -Description "Compile bin/pgut/pgut.c"

    Invoke-NativeTool -Executable "cl.exe" -Arguments (
        $commonClFlags + $pgIncludes + @(
            "/I$binDir", "/I$binDir\pgut",
            "/c", (Join-Path $binDir "pgut\pgut-fe.c"), "/Fo$pgutFeObj"
        )
    ) -Description "Compile bin/pgut/pgut-fe.c"

    $optionalClientLibs = @(
        (Join-Path $PgRoot "lib\libintl.lib")
    ) | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf }

    $clientLibs = @($libpq, $pgport, $pgcommon) + @($optionalClientLibs)
    Write-Host ("PostgreSQL frontend link libraries: " + ($clientLibs -join ", "))

    Invoke-NativeTool -Executable "link.exe" -Arguments (
        @("/nologo", "/OUT:$exePath", $pgRepackObj, $pgutObj, $pgutFeObj) +
        $clientLibs +
        @("advapi32.lib", "ws2_32.lib")
    ) -Description "Link pg_repack.exe"

    # Audit DLL exports via dumpbin /EXPORTS.
    $dumpOutput = @(& dumpbin.exe /nologo /EXPORTS $dllPath 2>&1)
    if ($LASTEXITCODE -ne 0) {
        $dumpOutput | ForEach-Object { Write-Host $_ }
        throw "dumpbin /EXPORTS failed for $dllPath with exit code $LASTEXITCODE."
    }
    $dllExports = @()
    foreach ($line in $dumpOutput) {
        $match = [regex]::Match("$line", '^\s*\d+\s+[0-9A-Fa-f]+\s+[0-9A-Fa-f]+\s+(\S+)\s*$')
        if ($match.Success) {
            $dllExports += $match.Groups[1].Value
        }
    }
    $dllExportsUnique = @($dllExports | Sort-Object -Unique)
    $missingDll = @($expectedExports | Where-Object { $dllExportsUnique -notcontains $_ })
    $extraDll = @($dllExportsUnique | Where-Object { $expectedExports -notcontains $_ })
    if ($missingDll.Count -gt 0 -or $extraDll.Count -gt 0) {
        $dumpOutput | ForEach-Object { Write-Host $_ }
        throw "Built pg_repack.dll export audit mismatch. Missing: [$($missingDll -join ', ')]; Extra: [$($extraDll -join ', ')]."
    }

    foreach ($path in @($dllPath, $exePath, $controlOut, $sqlOut, $postgresCopyrightOut)) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "Expected pg_repack build output was not produced: $path"
        }
    }

    # Verify built pg_repack.exe runs with PostgreSQL's libpq.dll on PATH.
    $savedPath = $env:PATH
    try {
        $env:PATH = "$(Join-Path $PgRoot 'bin');$env:PATH"
        $exeVersion = (& $exePath --version).Trim()
        if ($LASTEXITCODE -ne 0 -or $exeVersion -cne "pg_repack $version") {
            throw "Built pg_repack.exe failed its --version check (exit=$LASTEXITCODE, output='$exeVersion')."
        }
        Write-Host "Built pg_repack ($exeVersion) for PostgreSQL $pgMajor.$pgMinor with $($dllExportsUnique.Count) audited DLL exports."
    }
    finally {
        $env:PATH = $savedPath
    }
}
finally {
    if (Test-Path -LiteralPath $workDir) {
        Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
