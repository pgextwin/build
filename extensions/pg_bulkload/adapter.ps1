#Requires -Version 7.0
[CmdletBinding()]
param(
 [Parameter(Mandatory)][string]$PgRoot,
 [Parameter(Mandatory)][string]$UpstreamDir,
 [Parameter(Mandatory)][string]$BuildOutputDir,
 [Parameter(Mandatory)][int]$PostgreSqlMajor
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if ($PostgreSqlMajor -ne 18 -or -not [OperatingSystem]::IsWindows()) { throw 'Only PG18 Windows exploratory lane' }
. (Join-Path $PSScriptRoot '../../scripts/msvc-direct-build.ps1')
[void](Initialize-MsvcEnvironment -RequiredTools @('cl.exe','link.exe','dumpbin.exe'))
$pgConfig = Join-Path $PgRoot 'bin/pg_config.exe'
$pgv = (& $pgConfig --version).Trim()
if ($LASTEXITCODE -or $pgv -cne 'PostgreSQL 18.7') { throw 'Wrong official PG18.7 installer' }
$pgMajor=18
$pgMinor=7
if ((& git -C $UpstreamDir rev-parse HEAD).Trim() -cne '7e12cbee7afabf3a0fbdf12d62d6989e294d160e' -or $LASTEXITCODE) { throw 'Wrong official pg_bulkload source' }
$spec=Get-Content -Raw (Join-Path $PSScriptRoot 'build-inputs.json') | ConvertFrom-Json
$workDir=[IO.Directory]::CreateTempSubdirectory('pgbulkload-msvc-').FullName
$pgSqlImport=Join-Path $PgRoot 'lib/postgres.lib'
$libpq=Join-Path $PgRoot 'lib/libpq.lib'
if (-not (Test-Path -LiteralPath $pgSqlImport -PathType Leaf) -or -not (Test-Path -LiteralPath $libpq -PathType Leaf)) { throw 'Original standard PostgreSQL import libraries missing' }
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

try {
    New-Item -ItemType Directory -Force -Path $BuildOutputDir | Out-Null
    $cpy=Join-Path $workDir 'source'
    New-Item -ItemType Directory -Path $cpy | Out-Null
    foreach ($p in @('bin','lib','include')) { Copy-Item -Recurse -LiteralPath (Join-Path $UpstreamDir $p) -Destination $cpy }
    $h=Join-Path $cpy 'lib/pgut/pgut-be.h'
    if ((Get-FileHash -LiteralPath $h).Hash.ToLowerInvariant() -cne $spec.legacyHeaderOriginalSHA256) { throw 'Original legacy export header changed' }
    $raw=[IO.File]::ReadAllText($h)
    $a="#undef PG_MODULE_MAGIC`n"
    $z="extern int no_such_variable`n`n#endif`n"
    if ([regex]::Matches($raw,[regex]::Escape($a)).Count -ne 1 -or [regex]::Matches($raw,[regex]::Escape($z)).Count -ne 1) {throw 'Ambiguous legacy export macro block'}
    [IO.File]::WriteAllText($h,$raw.Replace($a,"#if PG_VERSION_NUM < 150000`n"+$a).Replace($z,"extern int no_such_variable`n#endif /* PG_VERSION_NUM < 150000 */`n`n#endif`n"),[Text.UTF8Encoding]::new($false))
    if ((Get-FileHash -LiteralPath $h).Hash.ToLowerInvariant() -cne $spec.legacyHeaderPatchedSHA256) { throw 'Unexpected compatibility patch bytes' }
    Write-Host 'BULKLOAD_COMPAT_PATCH_EXACT=1'

    # Patch only three format declarations in the isolated copy. On GNU tools
    # leave the upstream dialect and indexes alone; on MSVC use PostgreSQL c.h.
    $formatPatch=Join-Path $PSScriptRoot 'patches/msvc-format-attributes.patch'
    if ((Get-FileHash -LiteralPath $formatPatch -Algorithm SHA256).Hash.ToLowerInvariant() -cne '7f34a34438fc8ed99b5d69e4d02b90dbba573b9dcc8763ffbfc414bb0515f5e9') {
        throw 'Unexpected pg_bulkload Windows format patch bytes'
    }
    $formatHeaders=@(
        [pscustomobject]@{ Path='include/logger.h'; Original='5a15d04097f1cbc4f5302b5ffde0562e6b235a1a51949f012367c53235168c12'; Fixed='ae71b2e3b3fbd546e1349cd283da0bccc6d012fe24c1507262b0c0436fe3cf37' }
        [pscustomobject]@{ Path='bin/pgut/pgut.h'; Original='73d819176d016532a0f41a8224f55ebe840286c409becc4bd50a2216edccf995'; Fixed='c02c32eda85423bb9453f61ea437a5d6c61c52789371605f640c2627c3ba503d' }
    )
    foreach ($fixedHeader in $formatHeaders) {
        $f=Join-Path $cpy $fixedHeader.Path
        if ((Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash.ToLowerInvariant() -cne $fixedHeader.Original) {
            throw ('Wrong original format header: '+$fixedHeader.Path)
        }
    }
    Invoke-NativeTool -Executable git.exe -Arguments @('-C',$cpy,'apply','--check','--',$formatPatch) -Description 'Check exact pg_bulkload format patch'
    Invoke-NativeTool -Executable git.exe -Arguments @('-C',$cpy,'apply','--',$formatPatch) -Description 'Apply exact pg_bulkload format patch'
    foreach ($fixedHeader in $formatHeaders) {
        $f=Join-Path $cpy $fixedHeader.Path
        if ((Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash.ToLowerInvariant() -cne $fixedHeader.Fixed) {
            throw ('Wrong patched format header: '+$fixedHeader.Path)
        }
    }
    Write-Host 'PG_BULKLOAD_MSVC_FORMAT_ATTRS_OK headers=2 declarations=3'

    # Preprocessor directives cannot interrupt a function-like macro invocation.
    # Preserve every upstream version branch in this build's isolated source.
    $macroPatch=Join-Path $PSScriptRoot 'patches/msvc-macro-arguments.patch'
    $macroReceipt=Join-Path $PSScriptRoot 'patches/msvc-macro-arguments.json'
    if ((Get-FileHash -LiteralPath $macroPatch -Algorithm SHA256).Hash.ToLowerInvariant() -cne 'd0566e93748388075a719d815213788cb2e2ebc924adce24d701ede44e43cc07' -or
        (Get-FileHash -LiteralPath $macroReceipt -Algorithm SHA256).Hash.ToLowerInvariant() -cne '02b18517ac45d1b965561582d200ca8215f8597c3f372931a39615459b21393c') {
        throw 'Unexpected pg_bulkload macro compatibility patch or input pins'
    }
    $macroInputs=Get-Content -Raw -LiteralPath $macroReceipt | ConvertFrom-Json
    if ($macroInputs.files.Count -ne 8 -or $macroInputs.sites -ne 9) {
        throw 'Wrong pg_bulkload macro compatibility patch scope'
    }
    foreach ($fixedSource in $macroInputs.files) {
        $f=Join-Path $cpy $fixedSource.path
        if ((Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash.ToLowerInvariant() -cne $fixedSource.original) {
            throw ('Wrong original macro source: '+$fixedSource.path)
        }
    }
    Invoke-NativeTool -Executable git.exe -Arguments @('-C',$cpy,'apply','--check','--',$macroPatch) -Description 'Check exact pg_bulkload macro argument patch'
    Invoke-NativeTool -Executable git.exe -Arguments @('-C',$cpy,'apply','--',$macroPatch) -Description 'Apply exact pg_bulkload macro argument patch'
    foreach ($fixedSource in $macroInputs.files) {
        $f=Join-Path $cpy $fixedSource.path
        if ((Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash.ToLowerInvariant() -cne $fixedSource.fixed) {
            throw ('Wrong patched macro source: '+$fixedSource.path)
        }
    }
    Write-Host 'PG_BULKLOAD_MSVC_MACRO_ARGS_OK files=8 sites=9'

    # PostgreSQL 14+ supplies struct iovec on Windows. Select the official
    # header once, independent of whether another server header loaded it first.
    $iovPatch=Join-Path $PSScriptRoot 'patches/msvc-iovec-owner.patch'
    $iovHeader=Join-Path $cpy 'lib/pgut/pgut-ipc.h'
    if ((Get-FileHash -LiteralPath $iovPatch -Algorithm SHA256).Hash.ToLowerInvariant() -cne 'ffb93f68e035cb4165172967beb08ecaf96808bef423c1358d9650c1ca40fd9a' -or
        (Get-FileHash -LiteralPath $iovHeader -Algorithm SHA256).Hash.ToLowerInvariant() -cne '33fb87ba0e75b45612256ca978ed88aba75dc0c259b69a0f5f57eccd2864ce05') {
        throw 'Unexpected original pgut-ipc header or MSVC iovec patch bytes'
    }
    Invoke-NativeTool -Executable git.exe -Arguments @('-C',$cpy,'apply','--check','--',$iovPatch) -Description 'Check exact pg_bulkload iovec patch'
    Invoke-NativeTool -Executable git.exe -Arguments @('-C',$cpy,'apply','--',$iovPatch) -Description 'Apply exact pg_bulkload iovec patch'
    if ((Get-FileHash -LiteralPath $iovHeader -Algorithm SHA256).Hash.ToLowerInvariant() -cne '17ae652dd324ef08e1b6405d8ab763d17edb674a444b324ae8fb9c20c7d8a2d3') {
        throw 'Unexpected patched pgut-ipc header bytes'
    }
    Write-Host 'PG_BULKLOAD_MSVC_IOVEC_OWNER_OK source=postgresql-port'

    # Eliminate directives inside every remaining parenthesized call/declarator
    # or control condition regardless of how an SDK implements that name.
    $callsPatch=Join-Path $PSScriptRoot 'patches/msvc-call-conditional-directives.patch'
    $callsReceipt=Join-Path $PSScriptRoot 'patches/msvc-call-conditional-directives.json'
    if ((Get-FileHash -LiteralPath $callsPatch -Algorithm SHA256).Hash.ToLowerInvariant() -cne '68174427957195770bca54258a864b3ed240b9acfb1ff747407285f0d8544ca9' -or
        (Get-FileHash -LiteralPath $callsReceipt -Algorithm SHA256).Hash.ToLowerInvariant() -cne '5eab7c54963754756a1ce7f0decde93e36297043a306570e2f114582be1a05bd') {
        throw 'Unexpected pg_bulkload conditional portability patch or input pins'
    }
    $calls=Get-Content -Raw -LiteralPath $callsReceipt | ConvertFrom-Json
    if ($calls.files.Count -ne 9 -or $calls.sites -ne 23) {
        throw 'Wrong pg_bulkload conditional portability patch scope'
    }
    foreach ($fixedSource in $calls.files) {
        $f=Join-Path $cpy $fixedSource.path
        if ((Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash.ToLowerInvariant() -cne $fixedSource.original) {
            throw ('Wrong v5 source for conditional portability: '+$fixedSource.path)
        }
    }
    Invoke-NativeTool -Executable git.exe -Arguments @('-C',$cpy,'apply','--check','--',$callsPatch) -Description 'Check exact pg_bulkload call conditional patch'
    Invoke-NativeTool -Executable git.exe -Arguments @('-C',$cpy,'apply','--',$callsPatch) -Description 'Apply exact pg_bulkload call conditional patch'
    foreach ($fixedSource in $calls.files) {
        $f=Join-Path $cpy $fixedSource.path
        if ((Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash.ToLowerInvariant() -cne $fixedSource.fixed) {
            throw ('Wrong patched call source: '+$fixedSource.path)
        }
    }
    Write-Host 'PG_BULKLOAD_MSVC_CALL_DIRECTIVES_OK files=9 sites=23'

    # Keep the native Win32 file-mapped queue; do not compile SysV includes.
    $ipcPatch=Join-Path $PSScriptRoot 'patches/msvc-native-ipc.patch'
    $ipcSource=Join-Path $cpy 'lib/pgut/pgut-ipc.c'
    if ((Get-FileHash -LiteralPath $ipcPatch -Algorithm SHA256).Hash.ToLowerInvariant() -cne '4a958b159e604799d190b26d77d4d3fee32d8fab427da5767efba74e43979930' -or
        (Get-FileHash -LiteralPath $ipcSource -Algorithm SHA256).Hash.ToLowerInvariant() -cne 'dada8d93a6fd59aaa708be2fcb39970900a2c8f3462f582fb5c92b817bfe9e3a') {
        throw 'Unexpected v6 IPC input or Windows IPC patch bytes'
    }
    Invoke-NativeTool -Executable git.exe -Arguments @('-C',$cpy,'apply','--check','--',$ipcPatch) -Description 'Check exact pg_bulkload IPC patch'
    Invoke-NativeTool -Executable git.exe -Arguments @('-C',$cpy,'apply','--',$ipcPatch) -Description 'Apply exact pg_bulkload IPC patch'
    if ((Get-FileHash -LiteralPath $ipcSource -Algorithm SHA256).Hash.ToLowerInvariant() -cne '04a8ea3a9c338c7a8ddc257ef56ccd52f744c8166b1ef45dda5bad1fb23a6868') {
        throw 'Unexpected patched pgut-ipc source bytes'
    }
    Write-Host 'PG_BULKLOAD_MSVC_NATIVE_IPC_OK windows=file-mapping unix=sysv'

    # Preserve Win32 wait meaning in both the thread shim and CLI recovery.
    $waitPatch=Join-Path $PSScriptRoot 'patches/msvc-wait-results.patch'
    $waitFiles=@(
        [pscustomobject]@{ Path='lib/pgut/pgut-pthread.c'; Original='abe3f92df87fb353b5dc4f21d77c7064021e04dcaa08062d7b5e4be599aabcb8'; Fixed='707e509322e7fa3c104ac65e1e2fa6b2e1eaf1784ba3b0dd854c60021145036c' },
        [pscustomobject]@{ Path='bin/pg_bulkload_win32.c'; Original='0f6f6b58dfea7a5c2932ad5263cf2a841b3acc67cb4f5b803df9d730d7c1fe0a'; Fixed='b2ba65b5157b91ec69e896eef48dcb737951dc6184f6ebc31a6680b450404e96' }
    )
    if ((Get-FileHash -LiteralPath $waitPatch -Algorithm SHA256).Hash.ToLowerInvariant() -cne 'ce529d61c9bdb6da647831af75f76965a2ae6be86ad513fda1f5fdae55de8923') {
        throw 'Unexpected pg_bulkload wait-result patch bytes'
    }
    foreach ($waitSource in $waitFiles) {
        $f=Join-Path $cpy $waitSource.Path
        if ((Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash.ToLowerInvariant() -cne $waitSource.Original) {
            throw ('Wrong original Win32 wait source: '+$waitSource.Path)
        }
    }
    Invoke-NativeTool -Executable git.exe -Arguments @('-C',$cpy,'apply','--check','--',$waitPatch) -Description 'Check exact pg_bulkload wait-result patch'
    Invoke-NativeTool -Executable git.exe -Arguments @('-C',$cpy,'apply','--',$waitPatch) -Description 'Apply exact pg_bulkload wait-result patch'
    foreach ($waitSource in $waitFiles) {
        $f=Join-Path $cpy $waitSource.Path
        if ((Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash.ToLowerInvariant() -cne $waitSource.Fixed) {
            throw ('Wrong patched Win32 wait source: '+$waitSource.Path)
        }
    }
    # Map the Winsock error to PostgreSQL's reviewed ENOTSOCK alias.
    $errnoPatch=Join-Path $PSScriptRoot 'patches/msvc-winsock-errno.patch'
    $errnoSource=Join-Path $cpy 'bin/pg_bulkload_win32.c'
    if ((Get-FileHash -LiteralPath $errnoPatch -Algorithm SHA256).Hash.ToLowerInvariant() -cne '33fcc72458e62dcc2367303ffa376534fe45ac244e28b14c52feca3ca4709f16' -or
        (Get-FileHash -LiteralPath $errnoSource -Algorithm SHA256).Hash.ToLowerInvariant() -cne 'b2ba65b5157b91ec69e896eef48dcb737951dc6184f6ebc31a6680b450404e96') {
        throw 'Unexpected v8 CLI source or Winsock errno patch bytes'
    }
    Invoke-NativeTool -Executable git.exe -Arguments @('-C',$cpy,'apply','--check','--',$errnoPatch) -Description 'Check exact pg_bulkload Winsock errno patch'
    Invoke-NativeTool -Executable git.exe -Arguments @('-C',$cpy,'apply','--',$errnoPatch) -Description 'Apply exact pg_bulkload Winsock errno patch'
    if ((Get-FileHash -LiteralPath $errnoSource -Algorithm SHA256).Hash.ToLowerInvariant() -cne '23975192a8e9fcf23a40b536da40e5baeff7071b75e0536827c39134f467af02') {
        throw 'Unexpected post-patch pg_bulkload CLI source bytes'
    }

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


    $incs=@('include/server/port/win32_msvc','include/server/port/win32','include/server','include/internal','include') | ForEach-Object {'/I'+(Join-Path $PgRoot $_)}
    # Form complete native tokens before comma-separated array construction.
    # PowerShell evaluates commas before + inside the old array expression.
    $sourceInclude=(Resolve-Path -LiteralPath (Join-Path $cpy 'include') -ErrorAction Stop).ProviderPath
    $pgutInclude=(Resolve-Path -LiteralPath (Join-Path $cpy 'lib/pgut') -ErrorAction Stop).ProviderPath
    $entryHeader=Join-Path $sourceInclude 'pg_bulkload.h'
    if (-not (Test-Path -LiteralPath $entryHeader -PathType Leaf) -or
        (Get-FileHash -LiteralPath $entryHeader -Algorithm SHA256).Hash.ToLowerInvariant() -cne
          '3a1b549bf28eadd63e0b9fdf326a14432f4993a5e56fcdce30f61a9e3fe43956') {
        throw 'Missing or mismatched pinned pg_bulkload.h in the copied source'
    }
    $pgutHeader=Join-Path $pgutInclude 'pgut-be.h'
    if (-not (Test-Path -LiteralPath $pgutHeader -PathType Leaf) -or
        (Get-FileHash -LiteralPath $pgutHeader -Algorithm SHA256).Hash.ToLowerInvariant() -cne $spec.legacyHeaderPatchedSHA256) {
        throw 'Missing or mismatched reviewed pgut-be.h in the copied source'
    }
    $sourceIncludeArg="/I$sourceInclude"
    $pgutIncludeArg="/I$pgutInclude"
    # PG18.7 owns include order via UMDF_USING_NTSTATUS; WIN32_NO_STATUS
    # would also suppress ntstatus.h and leave WinBase.h's wait aliases dangling.
    $flags=@('/nologo','/O2','/MD','/TC','/DWIN32','/D_CRT_SECURE_NO_WARNINGS') + @($incs) + @($sourceIncludeArg,$pgutIncludeArg)
    if ($flags -cnotcontains $sourceIncludeArg -or $flags -cnotcontains $pgutIncludeArg) {
        throw 'pg_bulkload source includes were not distinct native compiler arguments'
    }
    Write-Host 'PG_BULKLOAD_LOCKED_INCLUDE_ARGS_OK headers=2 sourceRoots=2'
    function Build-Units($paths,[string]$unit,[string[]]$extra) {
        foreach($p in $paths){
          $obj=Join-Path $workDir ($unit+'-'+$p.Replace('/','-')+'.obj')
          Invoke-NativeTool -Executable cl.exe -Arguments ($flags + $extra + @('/c',(Join-Path $cpy $p),"/Fo$obj")) -Description "Compile $unit $p" | Out-Host
          if (-not (Test-Path -LiteralPath $obj -PathType Leaf)) {throw "Missing built object $unit $p"}
          $obj
        }
    }
    function Test-PgWin32WaitAliases([string]$header,[string[]]$mode) {
        $src=Join-Path $workDir "wait-check-$header.c"
        $code=@'
#if defined(WIN32_NO_STATUS)
#error This build relies on the PostgreSQL Win32 status-header policy.
#endif
#include "PGHEADER"
typedef char wait_object_is_zero[(WAIT_OBJECT_0 == (DWORD)0UL) ? 1 : -1];
typedef char wait_timeout_is_258[(WAIT_TIMEOUT == (DWORD)258UL) ? 1 : -1];
typedef char wait_failed_is_distinct[(WAIT_FAILED == (DWORD)0xffffffffUL) ? 1 : -1];
typedef char wait_io_completion_is_192[(WAIT_IO_COMPLETION == (DWORD)192UL) ? 1 : -1];
typedef char wait_abandoned_is_128[(WAIT_ABANDONED == (DWORD)128UL) ? 1 : -1];
/* Names used by the fixed Windows server and CLI source closure. */
enum {
  bulkload_errno_EACCES = EACCES, bulkload_errno_EAFNOSUPPORT = EAFNOSUPPORT,
  bulkload_errno_EAGAIN = EAGAIN, bulkload_errno_ECONNREFUSED = ECONNREFUSED,
  bulkload_errno_EEXIST = EEXIST, bulkload_errno_EINTR = EINTR,
  bulkload_errno_EINVAL = EINVAL, bulkload_errno_EIO = EIO,
  bulkload_errno_EMFILE = EMFILE, bulkload_errno_ENOBUFS = ENOBUFS,
  bulkload_errno_ENOENT = ENOENT, bulkload_errno_ENOMEM = ENOMEM,
  bulkload_errno_ENOSPC = ENOSPC, bulkload_errno_ENOTDIR = ENOTDIR,
  bulkload_errno_ENOTSOCK = ENOTSOCK, bulkload_errno_EOPNOTSUPP = EOPNOTSUPP,
  bulkload_errno_EPERM = EPERM, bulkload_errno_EPROTONOSUPPORT = EPROTONOSUPPORT,
  bulkload_errno_ERANGE = ERANGE, bulkload_errno_ESRCH = ESRCH,
  bulkload_errno_ETIMEDOUT = ETIMEDOUT, bulkload_errno_EWOULDBLOCK = EWOULDBLOCK
};
typedef char errno_not_socket_uses_postgres_winsock[(ENOTSOCK == WSAENOTSOCK) ? 1 : -1];
'@
        [IO.File]::WriteAllText($src,$code.Replace('PGHEADER',$header),[Text.UTF8Encoding]::new($false))
        Invoke-NativeTool -Executable cl.exe -Arguments ($flags + $mode + @('/Zs',$src)) -Description ("Check actual PG18.7 Windows SDK wait aliases via "+$header) | Out-Host
    }
    $serverFlags=@('/std:c17')
    $clientFlags=@('/std:c17','/DFRONTEND')
    Test-PgWin32WaitAliases 'postgres.h' $serverFlags
    Test-PgWin32WaitAliases 'postgres_fe.h' $clientFlags
    Write-Host 'PG_BULKLOAD_MSVC_WIN_WAIT_ALIASES_OK server=postgres.h client=postgres_fe.h'
    Write-Host 'PG_BULKLOAD_MSVC_WINSOCK_ERRNO_OK server=postgres.h client=postgres_fe.h'
    $s=@(Build-Units $spec.serverUnits server $serverFlags)
    $c=@(Build-Units $spec.clientUnits client $clientFlags)
    $def=Join-Path $workDir 'pg_bulkload.def'
    (@('LIBRARY pg_bulkload','EXPORTS')+@($spec.exports|ForEach-Object{'  '+$_})) | Set-Content -LiteralPath $def -Encoding ascii
    $dll=Join-Path $BuildOutputDir 'pg_bulkload.dll'
    $exe=Join-Path $BuildOutputDir 'pg_bulkload.exe'
    Invoke-NativeTool -Executable link.exe -Arguments (@('/nologo','/DLL','/MACHINE:X64',"/OUT:$dll","/DEF:$def")+$s+@($pgSqlImport,$libpq,'ws2_32.lib','advapi32.lib')) -Description 'Link server DLL'
    $intl=@(@('libintl.lib','libintl-8.lib')|ForEach-Object { Join-Path $PgRoot ('lib/'+$_) }|Where-Object {Test-Path -LiteralPath $_ -PathType Leaf})
    if ($intl.Count -gt 1) { throw 'Ambiguous libintl import inputs; choose one only after reviewing' }
    Invoke-NativeTool -Executable link.exe -Arguments (@('/nologo','/MACHINE:X64',"/OUT:$exe")+$c+@($libpq,$pgport,$pgcommon,'ws2_32.lib','advapi32.lib','shell32.lib')+$intl) -Description 'Link matching CLI'
    $out=(& dumpbin.exe /nologo /exports $dll) -join "`n"
    if ($LASTEXITCODE) { throw 'DLL export readback failed' }
    foreach($n in $spec.exports) { if ($out -cnotmatch ('(?m)\s'+[regex]::Escape($n)+'\s*$')) { throw "Missing export $n" } }
    foreach($image in @($dll,$exe)) {
        & dumpbin.exe /nologo /dependents $image
        if ($LASTEXITCODE) { throw 'Dependency readback failed' }
    }
    Write-Host 'ADMISSION_NATIVE_EXPORTS_OK extension=pg_bulkload pg=18 exports=3'
} finally {
    Remove-Item -LiteralPath $workDir -Recurse -Force
}
