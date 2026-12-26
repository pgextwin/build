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

    [string]$PinnedCurlSourceArchive = $env:PGEXTWIN_PINNED_CURL_SOURCE_ARCHIVE
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$adapterPhase='LOAD_MSVC_HELPER'; $nativeExitCode=$null; $nativeStage=$null
$script:httpObservationOperation='NONE'; $script:httpObservationMember='NONE'; $script:httpObservationPathKind='OTHER'
try {
. (Join-Path $PSScriptRoot '..\..\scripts\msvc-direct-build.ps1')

$adapterPhase='UPSTREAM_IDENTITY'
$config = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'extension.json') -Raw | ConvertFrom-Json
$expected = [string]$config.upstream.commit
if ($expected -cnotmatch '^[a-f0-9]{40}$' -or $config.upstream.repository -cne 'pramsey/pgsql-http') {
    throw 'Invalid upstream identity'
}
$nativeStage='GIT_HEAD'
$actual = (& git -C $UpstreamDir rev-parse HEAD).Trim().ToLowerInvariant()
if ($LASTEXITCODE -ne 0) { $nativeExitCode=[long]$LASTEXITCODE }
if ($LASTEXITCODE -ne 0 -or $actual -cne $expected) {
    throw "Upstream commit mismatch: $actual"
}

$adapterPhase='SDK_VERSION'; $nativeStage=$null
if ($PostgreSqlMajor -notin @(15, 16, 17, 18, 19)) {
    throw "Unsupported PostgreSQL major: $PostgreSqlMajor"
}
$nativeStage='PG_CONFIG'
$pgVersion = (& (Join-Path $PgRoot 'bin/pg_config.exe') --version).Trim()
if ($LASTEXITCODE -ne 0) { $nativeExitCode=[long]$LASTEXITCODE }
if ($LASTEXITCODE -ne 0 -or $pgVersion -notmatch '^PostgreSQL\s+(15|16|17|18|19)(?:\.|\s)') {
    throw "Unsupported PostgreSQL version: $pgVersion"
}
$pgMajor = [int]$Matches[1]
if ($pgMajor -ne $PostgreSqlMajor) {
    throw "PostgreSQL major mismatch: pg_config reports $pgMajor, expected $PostgreSqlMajor"
}

$adapterPhase='VERSION_AND_CONTROL'; $nativeStage=$null
$expectedVersion = [string]$config.upstream.version
if ($expectedVersion -cnotmatch '^[0-9]+\.[0-9]+\.[0-9]+$' -or
    [string]$config.upstream.ref -cne "v$expectedVersion") {
    throw 'Invalid or mismatched pinned pgsql-http version'
}
$expectedSqlVersion = [string]$config.packaging.sqlVersion
if ([string]::IsNullOrWhiteSpace($expectedSqlVersion)) {
    throw 'Missing packaging.sqlVersion in extension.json'
}
$control = Get-Content -LiteralPath (Join-Path $UpstreamDir 'http.control') -Raw
$controlVersion = [regex]::Escape($expectedSqlVersion)
if ($control -cnotmatch "(?m)^default_version\s*=\s*'$controlVersion'\s*$") {
    throw "Upstream control version disagrees with packaging.sqlVersion ($expectedSqlVersion)"
}

# Pinned official curl/curl source release (never uses releases/latest).
$curlVersion = '8.24.0'
$curlTag = 'curl-8_24_0'
$curlAssetName = "curl-$curlVersion.tar.gz"
$curlAssetSha256 = '879678355aba249bff88332d297dae28c606dbd435720faa52d166c2abf15ef4'
$curlLicenseSha256 = '82f2f4427d6545ee5aaac4f0b80428da6cc8ba41c2cf5da3a03680ec327b9681'

$adapterPhase='CURL_WORKSPACE'
$temp = $BuildOutputDir # Adapter-owned diagnostics are inside the dedicated driver workspace.
$curlWorkDir = Join-Path $temp ("curl-$curlVersion-pg$PostgreSqlMajor-" + [Guid]::NewGuid().ToString('N'))
$curlArchivePath = Join-Path $curlWorkDir $curlAssetName
$curlExtractDir = Join-Path $curlWorkDir 'src'
$curlBuildDir = Join-Path $curlWorkDir 'build'
$curlInstallDir = Join-Path $curlWorkDir 'install'
[void][IO.Directory]::CreateDirectory($curlExtractDir)
[void][IO.Directory]::CreateDirectory($curlBuildDir)
[void][IO.Directory]::CreateDirectory($curlInstallDir)

try {
    $adapterPhase='CURL_LOCAL_ORIGINAL'
    if ([string]::IsNullOrWhiteSpace($PinnedCurlSourceArchive)) { throw 'HOLD_HTTP_CURL_LOCAL_ORIGINAL' }
    . (Join-Path $PSScriptRoot '..\..\scripts\final-local-tar-original.ps1')
    [void](Get-FinalLocalTarReceipt -Archive $PinnedCurlSourceArchive -Kind 'curl')
    [IO.File]::Copy($PinnedCurlSourceArchive,$curlArchivePath,$false)
    [void](Get-FinalLocalTarReceipt -Archive $curlArchivePath -Kind 'curl')

    $actualHash = (Get-FileHash -LiteralPath $curlArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -cne $curlAssetSha256) {
        throw "Pinned curl $curlVersion SHA-256 mismatch: expected $curlAssetSha256, got $actualHash"
    }
    Write-Host "Verified curl $curlVersion tarball SHA-256: $actualHash"

    $adapterPhase='CURL_EXTRACT'; $nativeStage='TAR_EXTRACT'
    & tar.exe -xzf $curlArchivePath -C $curlExtractDir
    if ($LASTEXITCODE -ne 0) {
        $nativeExitCode=[long]$LASTEXITCODE
        throw "Failed to extract $curlArchivePath (exit code $LASTEXITCODE)"
    }

    $adapterPhase='CURL_COPYING'; $nativeStage=$null
    $curlSrcRoot = Join-Path $curlExtractDir "curl-$curlVersion"
    $curlCopyingPath = Join-Path $curlSrcRoot 'COPYING'
    if (-not (Test-Path -LiteralPath $curlCopyingPath -PathType Leaf)) {
        throw "Expected COPYING file missing from pinned curl $curlVersion archive"
    }
    $actualLicenseHash = (Get-FileHash -LiteralPath $curlCopyingPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualLicenseHash -cne $curlLicenseSha256) {
        throw "Pinned curl $curlVersion COPYING SHA-256 mismatch: expected $curlLicenseSha256, got $actualLicenseHash"
    }

    $adapterPhase='MSVC_ENVIRONMENT'
    $vs=Initialize-MsvcEnvironment -RequiredTools @('cl.exe', 'link.exe', 'dumpbin.exe')

    $adapterPhase='CMAKE_DISCOVERY'
    $cmakeCmd = Get-Command cmake -ErrorAction SilentlyContinue
    if ($null -eq $cmakeCmd) {
        throw 'cmake was not found on PATH.'
    }
    $ninjaCmd = Get-Command ninja -ErrorAction SilentlyContinue
    $cmakeGenerator = if ($null -ne $ninjaCmd) { 'Ninja' } else { 'NMake Makefiles' }
    Write-Host "Building static libcurl $curlVersion with CMake ($cmakeGenerator, MSVC x64, Windows Schannel)"

    $cmakeArgs = @(
        '-S', $curlSrcRoot,
        '-B', $curlBuildDir,
        '-G', $cmakeGenerator,
        '-DCMAKE_BUILD_TYPE=Release',
        "-DCMAKE_INSTALL_PREFIX=$curlInstallDir",
        '-DBUILD_SHARED_LIBS=OFF',
        '-DBUILD_STATIC_LIBS=ON',
        '-DBUILD_CURL_EXE=OFF',
        '-DBUILD_TESTING=OFF',
        '-DBUILD_EXAMPLES=OFF',
        '-DBUILD_LIBCURL_DOCS=OFF',
        '-DBUILD_MISC_DOCS=OFF',
        '-DENABLE_CURL_MANUAL=OFF',
        '-DCURL_STATIC_CRT=OFF',
        '-DCURL_USE_SCHANNEL=ON',
        '-DCURL_USE_OPENSSL=OFF',
        '-DCURL_USE_MBEDTLS=OFF',
        '-DCURL_USE_WOLFSSL=OFF',
        '-DCURL_USE_GNUTLS=OFF',
        '-DCURL_USE_RUSTLS=OFF',
        '-DCURL_USE_GSASL=OFF',
        '-DCURL_USE_GSSAPI=OFF',
        '-DENABLE_ARES=OFF',
        '-DUSE_QUICHE=OFF',
        '-DCURL_DISABLE_HTTPSIG=ON',
        '-DUSE_WIN32_IDN=ON',
        '-DUSE_LIBIDN2=OFF',
        '-DCURL_USE_LIBPSL=OFF',
        '-DCURL_USE_LIBSSH2=OFF',
        '-DCURL_USE_LIBSSH=OFF',
        '-DCURL_ZLIB=OFF',
        '-DCURL_BROTLI=OFF',
        '-DCURL_ZSTD=OFF',
        '-DUSE_NGHTTP2=OFF',
        '-DCURL_DISABLE_LDAP=ON',
        '-DCURL_DISABLE_LDAPS=ON',
        '-DCURL_DISABLE_FTP=ON',
        '-DCURL_DISABLE_TELNET=ON',
        '-DCURL_DISABLE_DICT=ON',
        '-DCURL_DISABLE_FILE=ON',
        '-DCURL_DISABLE_TFTP=ON',
        '-DCURL_DISABLE_IMAP=ON',
        '-DCURL_DISABLE_POP3=ON',
        '-DCURL_DISABLE_SMTP=ON',
        '-DCURL_DISABLE_GOPHER=ON',
        '-DCURL_DISABLE_RTSP=ON',
        '-DCURL_DISABLE_MQTT=ON',
        '-DCURL_DISABLE_SMB=ON',
        '-DCURL_DISABLE_WEBSOCKETS=ON',
        '-DPICKY_COMPILER=OFF'
    )

    $adapterPhase='CMAKE_CONFIGURE'; $nativeStage='CMAKE_CONFIGURE'
    & cmake @cmakeArgs
    if ($LASTEXITCODE -ne 0) {
        $nativeExitCode=[long]$LASTEXITCODE
        throw "CMake configure for static libcurl $curlVersion failed (exit code $LASTEXITCODE)"
    }

    $adapterPhase='CMAKE_PROFILE'; $nativeStage=$null
    $curlCache = Get-Content -LiteralPath (Join-Path $curlBuildDir 'CMakeCache.txt') -Raw
    $curlOn = @('BUILD_STATIC_LIBS', 'CURL_USE_SCHANNEL', 'USE_WIN32_IDN')
    $curlOff = @('BUILD_SHARED_LIBS', 'CURL_USE_OPENSSL', 'CURL_USE_MBEDTLS', 'CURL_USE_WOLFSSL',
        'CURL_USE_GNUTLS', 'CURL_USE_RUSTLS', 'CURL_USE_GSASL', 'CURL_USE_GSSAPI', 'ENABLE_ARES',
        'USE_QUICHE', 'USE_LIBIDN2', 'CURL_USE_LIBPSL', 'CURL_USE_LIBSSH2', 'CURL_USE_LIBSSH', 'USE_NGHTTP2')
    foreach ($on in $curlOn) {
        if ($curlCache -cnotmatch ('(?m)^' + [regex]::Escape($on) + ':BOOL=ON\r?$')) {
            throw "curl build dependency profile expected $on=ON"
        }
    }
    foreach ($off in $curlOff) {
        if ($curlCache -cnotmatch ('(?m)^' + [regex]::Escape($off) + ':(?:BOOL|INTERNAL)=OFF\r?$')) {
            throw "curl build dependency profile expected $off=OFF"
        }
    }

    $adapterPhase='CMAKE_BUILD'; $nativeStage='CMAKE_BUILD'
    & cmake --build $curlBuildDir --parallel
    if ($LASTEXITCODE -ne 0) {
        $nativeExitCode=[long]$LASTEXITCODE
        throw "CMake build for static libcurl $curlVersion failed (exit code $LASTEXITCODE)"
    }

    $adapterPhase='CMAKE_INSTALL'; $nativeStage='CMAKE_INSTALL'
    & cmake --install $curlBuildDir
    if ($LASTEXITCODE -ne 0) {
        $nativeExitCode=[long]$LASTEXITCODE
        throw "CMake install for static libcurl $curlVersion failed (exit code $LASTEXITCODE)"
    }

    $adapterPhase='CURL_STATIC_OUTPUT'; $nativeStage=$null
    $curlIncludeDir = Join-Path $curlInstallDir 'include'
    if (-not (Test-Path -LiteralPath (Join-Path $curlIncludeDir 'curl\curl.h') -PathType Leaf)) {
        throw "Installed curl/curl.h not found under $curlIncludeDir"
    }

    $curlLibPath = $null
    foreach ($libCandidate in @('lib\libcurl.lib', 'lib\libcurl_a.lib')) {
        $p = Join-Path $curlInstallDir $libCandidate
        if (Test-Path -LiteralPath $p -PathType Leaf) {
            $curlLibPath = $p
            break
        }
    }
    if ($null -eq $curlLibPath) {
        throw "Installed static libcurl library not found under $(Join-Path $curlInstallDir 'lib')"
    }
    Write-Host "Built static libcurl: $curlLibPath"

    $adapterPhase='PATCH_EXACT'
    $patchPath = Join-Path $PSScriptRoot 'patches\win32-msvc-compat.patch'
    if (-not (Test-Path -LiteralPath $patchPath -PathType Leaf)) {
        throw "Patch missing: $patchPath"
    }
    $nativeStage='GIT_PATCH'
    & git -C $UpstreamDir apply --ignore-space-change $patchPath
    if ($LASTEXITCODE -ne 0) {
        $nativeExitCode=[long]$LASTEXITCODE
        throw "Could not apply patch: win32-msvc-compat.patch"
    }

    $adapterPhase='HTTP_SOURCE_EXPORTS'; $nativeStage=$null
    $srcFile = Join-Path $UpstreamDir 'http.c'
    if (-not (Test-Path -LiteralPath $srcFile -PathType Leaf)) {
        throw 'Source missing: http.c'
    }

    $code = Get-Content -LiteralPath $srcFile -Raw
    $functions = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($match in [regex]::Matches($code, '\bPG_FUNCTION_INFO_V1\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)')) {
        [void]$functions.Add($match.Groups[1].Value)
    }

    $expectedFunctions = @(
        'http_reset_curlopt',
        'http_list_curlopt',
        'http_set_curlopt',
        'http_request',
        'urlencode',
        'urlencode_jsonb',
        'bytea_to_text',
        'text_to_bytea'
    )
    if ($functions.Count -ne $expectedFunctions.Count) {
        throw "Unexpected http export count: expected $($expectedFunctions.Count), found $($functions.Count)"
    }
    foreach ($fn in $expectedFunctions) {
        if (-not $functions.Contains($fn)) {
            throw "Expected PG_FUNCTION_INFO_V1 missing: $fn"
        }
    }

    if (($code -notmatch '\bPG_MODULE_MAGIC\b' -and $code -notmatch '\bPG_MODULE_MAGIC_EXT\b') -or
        $code -notmatch '\b_PG_init\s*\(' -or $code -notmatch '\b_PG_fini\s*\(') {
        throw 'Missing magic, _PG_init, or _PG_fini in http.c'
    }

    $exports = @('Pg_magic_func', '_PG_init', '_PG_fini')
    foreach ($f in $functions) {
        $exports += $f
        $exports += "pg_finfo_$f"
    }
    $exports = @($exports | Sort-Object -Unique)

    [void][IO.Directory]::CreateDirectory($BuildOutputDir)
    $defPath = Join-Path $BuildOutputDir 'pgextwin-exports.def'
    [IO.File]::WriteAllLines(
        $defPath,
        [string[]](@('LIBRARY http', 'EXPORTS') + @($exports | ForEach-Object { "    $_" })),
        [Text.Encoding]::ASCII
    )

    $objPath = Join-Path $BuildOutputDir 'http.obj'
    $dllPath = Join-Path $BuildOutputDir 'http.dll'

    $adapterPhase='NATIVE_COMMAND_PREPARATION'
    # Use the exact same imported developer environment, not a later
    # PowerShell command-discovery result. The installed x64 trio is the
    # successful #719 final-ten route, here bound to HTTP's own invocations.
    $vsRoot=[string]$vs.Root
    $vcRoot=[string]$env:VCToolsInstallDir
    $vcVersion=([string]$env:VCToolsVersion -replace '[\\/]+$','')
    if (-not [IO.Path]::IsPathFullyQualified($vsRoot) -or
        -not [IO.Path]::IsPathFullyQualified($vcRoot) -or
        $vcVersion -cnotmatch '^[0-9]+(\.[0-9]+){1,3}$') { throw 'MSVC same-toolset x64 compiler/linker discovery mismatch' }
    $vc=([IO.Path]::GetFullPath($vcRoot) -replace '[\\/]+$','')
    $prefix=([IO.Path]::GetFullPath((Join-Path $vsRoot 'VC\Tools\MSVC')) -replace '[\\/]+$','')+[IO.Path]::DirectorySeparatorChar
    if (!$vc.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase) -or
        $vc.Substring($prefix.Length) -cne $vcVersion) { throw 'MSVC same-toolset x64 compiler/linker discovery mismatch' }
    foreach ($n in @('VSCMD_ARG_TGT_ARCH','VSCMD_ARG_HOST_ARCH')) {
        $arch=[Environment]::GetEnvironmentVariable($n)
        if (-not [string]::IsNullOrWhiteSpace($arch) -and $arch -notin @('x64','amd64')) { throw 'MSVC same-toolset x64 compiler/linker discovery mismatch' }
    }
    $bin=Join-Path $vc 'bin\Hostx64\x64'
    $cl=[IO.Path]::GetFullPath((Join-Path $bin 'cl.exe'))
    $link=[IO.Path]::GetFullPath((Join-Path $bin 'link.exe'))
    $dump=[IO.Path]::GetFullPath((Join-Path $bin 'dumpbin.exe'))
    if (!(Test-Path -LiteralPath $cl -PathType Leaf)) { throw 'MSVC_X64_CL_NOT_FOUND' }
    if (!(Test-Path -LiteralPath $link -PathType Leaf)) { throw 'MSVC_X64_LINK_NOT_FOUND' }
    if (!(Test-Path -LiteralPath $dump -PathType Leaf)) { throw 'MSVC_X64_DUMPBIN_NOT_FOUND' }
    if (($cl -notmatch '(?i)[\\/]Hostx64[\\/]x64[\\/]cl\.exe$') -or
        ((Split-Path -Parent $cl) -ine (Split-Path -Parent $link)) -or
        ((Split-Path -Parent $cl) -ine (Split-Path -Parent $dump))) { throw 'MSVC same-toolset x64 compiler/linker discovery mismatch' }
    $script:httpObservationMember='NONE'; $script:httpObservationPathKind='OTHER'
    # Track only the fixed member label and a bounded shape of the supplied
    # reference. Do not resolve a different executable or publish a path.
    function Get-HttpBuildFileFact([string]$Path,[string]$Member) {
        $script:httpObservationOperation='NONE'
        $script:httpObservationMember=$Member
        $script:httpObservationPathKind='OTHER'
        if ([string]::IsNullOrWhiteSpace($Path)) { $script:httpObservationPathKind='EMPTY' }
        elseif ($Path -match '[\x00-\x1f\x7f]') { $script:httpObservationPathKind='CONTROL_CHAR' }
        elseif ($Path.StartsWith('"') -or $Path.EndsWith('"') -or $Path.StartsWith("'") -or $Path.EndsWith("'")) { $script:httpObservationPathKind='QUOTED' }
        elseif ($Path -cne $Path.Trim()) { $script:httpObservationPathKind='EDGE_WHITESPACE' }
        elseif ([IO.Path]::IsPathFullyQualified($Path)) { $script:httpObservationPathKind='FULL_PATH' }
        elseif ($Path -match '^[A-Za-z0-9_.-]+$') {
            $script:httpObservationPathKind='BARE_OTHER'
            switch -Regex ($Path.ToLowerInvariant()) {
                '^cl(?:\.exe)?$' { $script:httpObservationPathKind='BARE_CL' }
                '^ninja(?:\.exe)?$' { $script:httpObservationPathKind='BARE_NINJA' }
                '^nmake(?:\.exe)?$' { $script:httpObservationPathKind='BARE_NMAKE' }
                '^cmake(?:\.exe)?$' { $script:httpObservationPathKind='BARE_CMAKE' }
                '^link(?:\.exe)?$' { $script:httpObservationPathKind='BARE_LINK' }
                '^dumpbin(?:\.exe)?$' { $script:httpObservationPathKind='BARE_DUMPBIN' }
            }
        } else { $script:httpObservationPathKind='RELATIVE' }
        # Retain the exact literal lookup context across *any* terminating
        # Get-Item exception. Clear immediately on success; later errors must
        # not inherit the failed-lookup label. Never substitute a path.
        $script:httpObservationOperation='GET_ITEM'
        $item=Get-Item -LiteralPath $Path -ErrorAction Stop
        $script:httpObservationOperation='NONE'
        if ($item.PSIsContainer) { throw 'HTTP_BUILD_FILE_REQUIRED' }
        return @{ name=$item.Name; bytes=$item.Length; sha256=(Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash.ToLowerInvariant() }
    }
    $msvcBefore=[ordered]@{
        'cl.exe'=(Get-HttpBuildFileFact -Path $cl -Member 'MSVC_CL')
        'link.exe'=(Get-HttpBuildFileFact -Path $link -Member 'MSVC_LINK')
        'dumpbin.exe'=(Get-HttpBuildFileFact -Path $dump -Member 'MSVC_DUMPBIN')
    }
    $commands = [System.Collections.Generic.List[string]]::new()
    $commands.Add('@echo off')
    if ($pgMajor -ge 19) {
        $commands.Add('set "CL=/std:c17"')
    }
    $commands.Add('cd /d "' + $UpstreamDir + '"')
    $commands.Add('echo PGEXTWIN_HTTP_NATIVE_STAGE_V1 MSVC_COMPILE')
    $commands.Add(('"{8}" /nologo /O2 /MD /TC /DWIN32 /DWIN32_NO_STATUS /D__WINDOWS__ /DCURL_STATICLIB /D_CRT_SECURE_NO_WARNINGS /D_CRT_NONSTDC_NO_WARNINGS /I"{0}" /I"{1}" /I"{2}" /I"{3}" /I"{4}" /I"{5}" /c "{6}" /Fo"{7}"' -f
        (Join-Path $PgRoot 'include\server\port\win32_msvc'),
        (Join-Path $PgRoot 'include\server\port\win32'),
        (Join-Path $PgRoot 'include\server'),
        (Join-Path $PgRoot 'include'),
        $curlIncludeDir,
        $UpstreamDir,
        $srcFile,
        $objPath,
        $cl))
    $commands.Add('if errorlevel 1 exit /b %errorlevel%')
    $commands.Add('echo PGEXTWIN_HTTP_NATIVE_STAGE_V1 MSVC_LINK')
    $commands.Add(('"{5}" /nologo /DLL /MACHINE:X64 /OUT:"{0}" /DEF:"{1}" "{2}" "{3}" "{4}" ws2_32.lib advapi32.lib crypt32.lib normaliz.lib bcrypt.lib secur32.lib iphlpapi.lib user32.lib' -f
        $dllPath,
        $defPath,
        $objPath,
        (Join-Path $PgRoot 'lib\postgres.lib'),
        $curlLibPath,
        $link))
    $commands.Add('if errorlevel 1 exit /b %errorlevel%')
    $commands.Add('echo PGEXTWIN_HTTP_NATIVE_STAGE_V1 DLL_EXPORTS')
    $commands.Add('"' + $dump + '" /nologo /exports "' + $dllPath + '"')
    $commands.Add('if errorlevel 1 exit /b %errorlevel%')
    $commands.Add('echo PGEXTWIN_HTTP_NATIVE_STAGE_V1 DLL_IMPORTS')
    $commands.Add('"' + $dump + '" /nologo /dependents "' + $dllPath + '"')
    $commands.Add('if errorlevel 1 exit /b %errorlevel%')

    $cmd = Join-Path $curlWorkDir "http-pg$PostgreSqlMajor-msvc-build.cmd"
    [IO.File]::WriteAllLines($cmd, [string[]]$commands.ToArray(), [Text.Encoding]::ASCII)

    $adapterPhase='NATIVE_COMPILE_LINK'; $nativeStage='CMD_WRAPPER'
    $output = @(& cmd.exe /d /c $cmd)
    $cmdExit=$LASTEXITCODE
    if ($cmdExit -ne 0) {
        $nativeExitCode=[long]$cmdExit
        $stageMarkers=@($output | Where-Object { $_ -cmatch '^PGEXTWIN_HTTP_NATIVE_STAGE_V1 (MSVC_COMPILE|MSVC_LINK|DLL_EXPORTS|DLL_IMPORTS)$' })
        if ($stageMarkers.Count -gt 0) { $nativeStage=($stageMarkers[-1] -split ' ')[1] }
    }
    if ($cmdExit -ne 0 -or -not (Test-Path -LiteralPath $dllPath)) {
        $output | ForEach-Object { Write-Host $_ }
        throw "http MSVC compile/link/dumpbin failed for PostgreSQL $PostgreSqlMajor with exit code $cmdExit."
    }

    $adapterPhase='DLL_EXPORT_CHECK'; $nativeStage=$null
    # Preserve $dump as the exact executed dumpbin.exe path for post-build SHA.
    $dumpText = $output -join [Environment]::NewLine
    foreach ($symbol in $exports) {
        if ($dumpText -notmatch ('(?m)\s' + [regex]::Escape($symbol) + '\s*$')) {
            throw "Required DLL export missing: $symbol"
        }
    }

    $dependents = @(
        [regex]::Matches($dumpText, '(?m)^\s+([A-Za-z0-9_.+-]+\.(?:dll|exe))\s*$') |
            ForEach-Object { $_.Groups[1].Value } |
            Sort-Object -Unique
    )
    Write-Host "Verified DLL dependents: $($dependents -join ', ')"
    Write-Host "Built pinned pgsql-http $expectedVersion (SQL $expectedSqlVersion, static libcurl $curlVersion with Schannel) for PostgreSQL $PostgreSqlMajor; verified $($exports.Count) DLL exports."
    # Bounded actual build evidence required by the fixed HTTP comparison row.
    # No raw compiler/cache text or absolute host paths leave this workspace.
    $adapterPhase='BUILD_OBSERVATION'
    $script:httpObservationMember='NONE'; $script:httpObservationPathKind='OTHER'
    $cacheFacts=@{}
    foreach ($key in @('CMAKE_C_COMPILER','CMAKE_MAKE_PROGRAM')) {
        $hit=[regex]::Match($curlCache,('(?m)^'+$key+':(?:FILEPATH|STRING)=(.+?)\r?$'))
        if (-not $hit.Success) { throw 'HTTP_CMAKE_TOOL_OBSERVATION_REQUIRED' }
        $cacheFacts[$key]=Get-HttpBuildFileFact -Path ($hit.Groups[1].Value) -Member $key
    }
    # Rehash the exact paths embedded in the native command script. Never
    # replace a disappeared file with another discovery result.
    $tools=[ordered]@{
        'cl.exe'=(Get-HttpBuildFileFact -Path $cl -Member 'MSVC_CL')
        'link.exe'=(Get-HttpBuildFileFact -Path $link -Member 'MSVC_LINK')
        'dumpbin.exe'=(Get-HttpBuildFileFact -Path $dump -Member 'MSVC_DUMPBIN')
    }
    foreach ($key in $msvcBefore.Keys) {
        if ($msvcBefore[$key].bytes -ne $tools[$key].bytes -or $msvcBefore[$key].sha256 -cne $tools[$key].sha256) {
            throw 'Compiler toolchain changed during build'
        }
    }
    $report=[ordered]@{
        schema='pgextwin.http-private-build-observation/v1'; extension='http'; pgMajor=$pgMajor;
        upstreamCommit=$actual; curlVersion=$curlVersion; curlArchiveSha256=$actualHash;
        curlCopyingSha256=$actualLicenseHash; cmakeGenerator=$cmakeGenerator;
        cmake=(Get-HttpBuildFileFact -Path ($cmakeCmd.Source) -Member 'CMAKE_EXE'); cmakeTools=$cacheFacts; msvcTools=$tools;
        msvcToolBinding='SAME_IMPORTED_DEVELOPER_ENV_ABSOLUTE_TRIO'; msvcToolBytesUnchanged=$true;
        curlStaticLibrary=(Get-HttpBuildFileFact -Path $curlLibPath -Member 'CURL_STATIC_LIB'); httpDll=(Get-HttpBuildFileFact -Path $dllPath -Member 'HTTP_DLL');
        requiredExports=@($exports); schannelBuildProfileVerified=$true;
        runtimeExecuted=$false; formalBindingCount=0
    }
    $report | ConvertTo-Json -Depth 8 -Compress | Set-Content -LiteralPath (Join-Path $BuildOutputDir 'http-build-readback.json') -Encoding utf8NoBOM
}
finally {
    $phaseBeforeCleanup=$adapterPhase
    $stageBeforeCleanup=$nativeStage; $exitBeforeCleanup=$nativeExitCode
    $adapterPhase='CURL_CLEANUP'; $nativeStage=$null; $nativeExitCode=$null
    if (Test-Path -LiteralPath $curlWorkDir) {
        try { Remove-Item -LiteralPath $curlWorkDir -Recurse -Force }
        catch { throw 'HTTP_OWNED_CURL_WORK_CLEANUP_FAILED' }
    }
    $adapterPhase=$phaseBeforeCleanup; $nativeStage=$stageBeforeCleanup; $nativeExitCode=$exitBeforeCleanup
}
} catch {
    $caught=$_
    $msg=[string]$caught.Exception.Message
    $reason='UNCLASSIFIED_HTTP_EXCEPTION'
    switch -CaseSensitive ($msg) {
        'Invalid upstream identity' { $reason='INVALID_UPSTREAM_IDENTITY' }
        'Invalid or mismatched pinned pgsql-http version' { $reason='PINNED_HTTP_VERSION' }
        'Missing packaging.sqlVersion in extension.json' { $reason='MISSING_SQL_VERSION' }
        'HOLD_HTTP_CURL_LOCAL_ORIGINAL' { $reason='HOLD_HTTP_CURL_LOCAL_ORIGINAL' }
        'cmake was not found on PATH.' { $reason='CMAKE_NOT_FOUND' }
        'Could not apply patch: win32-msvc-compat.patch' { $reason='HTTP_PATCH_FAILED' }
        'Source missing: http.c' { $reason='HTTP_SOURCE_MISSING' }
        'Missing magic, _PG_init, or _PG_fini in http.c' { $reason='HTTP_MAGIC_INIT_FINI_MISSING' }
        'HTTP_BUILD_FILE_REQUIRED' { $reason='HTTP_BUILD_FILE_REQUIRED' }
        'HTTP_CMAKE_TOOL_OBSERVATION_REQUIRED' { $reason='HTTP_CMAKE_TOOL_OBSERVATION_REQUIRED' }
        'HTTP_OWNED_CURL_WORK_CLEANUP_FAILED' { $reason='HTTP_OWNED_CURL_WORK_CLEANUP_FAILED' }
        'MSVC same-toolset x64 compiler/linker discovery mismatch' { $reason='MSVC_X64_TOOLS' }
        'MSVC_X64_CL_NOT_FOUND' { $reason='MSVC_X64_CL_NOT_FOUND' }
        'MSVC_X64_LINK_NOT_FOUND' { $reason='MSVC_X64_LINK_NOT_FOUND' }
        'MSVC_X64_DUMPBIN_NOT_FOUND' { $reason='MSVC_X64_DUMPBIN_NOT_FOUND' }
        'Compiler toolchain changed during build' { $reason='MSVC_TOOLCHAIN_CHANGED' }
    }
    # Only fixed labels or one of the already declared fixed CMake option names.
    if ($adapterPhase -ceq 'CMAKE_PROFILE' -and $msg -cmatch '^curl build dependency profile expected (BUILD_STATIC_LIBS|CURL_USE_SCHANNEL|USE_WIN32_IDN|BUILD_SHARED_LIBS|CURL_USE_OPENSSL|CURL_USE_MBEDTLS|CURL_USE_WOLFSSL|CURL_USE_GNUTLS|CURL_USE_RUSTLS|CURL_USE_GSASL|CURL_USE_GSSAPI|ENABLE_ARES|USE_QUICHE|USE_LIBIDN2|CURL_USE_LIBPSL|CURL_USE_LIBSSH2|CURL_USE_LIBSSH|USE_NGHTTP2)=(ON|OFF)$') {
        $reason='CMAKE_PROFILE_'+$Matches[1]+'_'+$Matches[2]
    } elseif ($adapterPhase -ceq 'MSVC_ENVIRONMENT' -and $msg.StartsWith('Failed to initialize Visual Studio developer environment and locate required tools ')) {
        $reason='MSVC_ENVIRONMENT_NOT_FOUND'
    } elseif ($adapterPhase -ceq 'UPSTREAM_IDENTITY' -and $msg.StartsWith('Upstream commit mismatch:')) {
        $reason='UPSTREAM_COMMIT_MISMATCH'
    } elseif ($adapterPhase -ceq 'VERSION_AND_CONTROL' -and $msg.StartsWith('Upstream control version disagrees')) {
        $reason='CONTROL_VERSION_MISMATCH'
    } elseif ($adapterPhase -ceq 'CURL_COPYING' -and $msg.StartsWith('Pinned curl 8.24.0 COPYING SHA-256 mismatch:')) {
        $reason='CURL_COPYING_SHA_MISMATCH'
    } elseif ($adapterPhase -ceq 'CURL_LOCAL_ORIGINAL' -and $msg.StartsWith('Pinned curl 8.24.0 SHA-256 mismatch:')) {
        $reason='CURL_SHA_MISMATCH'
    } elseif ($adapterPhase -ceq 'CURL_STATIC_OUTPUT' -and $msg.StartsWith('Installed static libcurl library not found')) {
        $reason='CURL_STATIC_LIBRARY_MISSING'
    } elseif ($adapterPhase -ceq 'DLL_EXPORT_CHECK' -and $msg.StartsWith('Required DLL export missing:')) {
        $reason='HTTP_REQUIRED_EXPORT_MISSING'
    } elseif ($null -ne $nativeExitCode -and $nativeExitCode -ne 0 -and $reason -ceq 'UNCLASSIFIED_HTTP_EXCEPTION') {
        $reason='NATIVE_NONZERO_EXIT'
    }
    $kind=$caught.Exception.GetType().Name
    $getItemCategory=$null
    if ($adapterPhase -cin @('NATIVE_COMMAND_PREPARATION','BUILD_OBSERVATION') -and
        $script:httpObservationMember -cin @('CMAKE_C_COMPILER','CMAKE_MAKE_PROGRAM','MSVC_CL','MSVC_LINK','MSVC_DUMPBIN','CMAKE_EXE','CURL_STATIC_LIB','HTTP_DLL') -and
        $script:httpObservationPathKind -cin @('EMPTY','CONTROL_CHAR','QUOTED','EDGE_WHITESPACE','FULL_PATH','BARE_CL','BARE_NINJA','BARE_NMAKE','BARE_CMAKE','BARE_LINK','BARE_DUMPBIN','BARE_OTHER','RELATIVE','OTHER')) {
        if ($script:httpObservationOperation -ceq 'GET_ITEM') {
            $prefix=if ($kind -ceq 'ItemNotFoundException') { 'HTTP_MEMBER_PATH_NOT_FOUND_' } else { 'HTTP_MEMBER_GET_ITEM_FAILED_' }
            $reason=$prefix+$script:httpObservationMember+'_'+$script:httpObservationPathKind
            # ErrorCategory is an enum, not exception text or a file path.
            $getItemCategory='OTHER'
            if ($null -ne $caught.CategoryInfo) { $getItemCategory=[string]$caught.CategoryInfo.Category }
            if ($getItemCategory -cnotin @('ObjectNotFound','InvalidArgument','InvalidData','InvalidOperation','PermissionDenied','SecurityError','ResourceUnavailable','ReadError','OpenError','NotSpecified','InvalidType','MetadataError','LimitsExceeded','OperationStopped','OTHER')) { $getItemCategory='OTHER' }
        } elseif ($kind -ceq 'ItemNotFoundException') {
            # Preserve the previous bounded classification for a subsequent fact lookup.
            $reason='HTTP_MEMBER_PATH_NOT_FOUND_'+$script:httpObservationMember+'_'+$script:httpObservationPathKind
        }
    }
    if ($kind -cnotin @('RuntimeException','CmdletInvocationException','ActionPreferenceStopException','ParameterBindingException','CommandNotFoundException','ItemNotFoundException','IOException','UnauthorizedAccessException','InvalidOperationException','ArgumentException','FileNotFoundException','DirectoryNotFoundException','NativeCommandExitException','MethodInvocationException','PropertyNotFoundException','ParseException','OTHER')) { $kind='OTHER' }
    if ($kind -ceq 'NativeCommandExitException' -and $null -ne $nativeStage -and $null -eq $nativeExitCode -and $null -ne $caught.Exception.PSObject.Properties['ExitCode']) {
        $nativeExitCode=[long]$caught.Exception.ExitCode
    }
    if ($null -ne $nativeExitCode -and $nativeExitCode -eq 0) { $nativeExitCode=$null }
    if ($null -eq $nativeExitCode) { $nativeStage=$null }
    elseif ($reason -ceq 'UNCLASSIFIED_HTTP_EXCEPTION') { $reason='NATIVE_NONZERO_EXIT' }
    $id=[string]$caught.FullyQualifiedErrorId
    if ($id -cnotin @('PropertyNotFoundStrict','MethodNotFound','PropertyAssignmentException','ParameterBindingFailed','ParameterBindingValidationException','ParameterBindingException','CommandNotFoundException','NativeCommandExitException','RuntimeException','InvalidOperation','ItemNotFoundException','PathNotFound','PathNotFound,Microsoft.PowerShell.Commands.GetContentCommand','PathNotFound,Microsoft.PowerShell.Commands.ResolvePathCommand','PathNotFound,Microsoft.PowerShell.Commands.GetItemCommand','PathNotFound,Microsoft.PowerShell.Commands.RemoveItemCommand','OTHER')) { $id='OTHER' }
    $line=0; $scriptClass='OTHER'
    if ($null -ne $caught.InvocationInfo) {
        $line=[int]$caught.InvocationInfo.ScriptLineNumber
        if (-not [string]::IsNullOrWhiteSpace($caught.InvocationInfo.ScriptName)) {
            $name=[IO.Path]::GetFileName($caught.InvocationInfo.ScriptName)
            if ($name -cin @('adapter.ps1','msvc-direct-build.ps1','final-local-tar-original.ps1')) { $scriptClass=$name }
        }
    }
    $obs=[ordered]@{adapterPhase=$adapterPhase;reason=$reason;exceptionType=$kind;errorId=$id;scriptClass=$scriptClass;scriptLine=$line;nativeStage=$nativeStage;nativeExitCode=$nativeExitCode}
    if ($null -ne $getItemCategory) { $obs['errorCategory']=$getItemCategory }
    [Console]::Out.WriteLine('PGEXTWIN_HTTP_ADAPTER_FAILURE_V1 '+($obs|ConvertTo-Json -Compress))
    throw
}
