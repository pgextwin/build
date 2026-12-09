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

. (Join-Path $PSScriptRoot '..\..\scripts\msvc-direct-build.ps1')

$config = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'extension.json') -Raw | ConvertFrom-Json
$expected = [string]$config.upstream.commit
if ($expected -cnotmatch '^[a-f0-9]{40}$' -or $config.upstream.repository -cne 'pramsey/pgsql-http') {
    throw 'Invalid upstream identity'
}
$actual = (& git -C $UpstreamDir rev-parse HEAD).Trim().ToLowerInvariant()
if ($LASTEXITCODE -ne 0 -or $actual -cne $expected) {
    throw "Upstream commit mismatch: $actual"
}

if ($PostgreSqlMajor -notin @(15, 16, 17, 18, 19)) {
    throw "Unsupported PostgreSQL major: $PostgreSqlMajor"
}
$pgVersion = (& (Join-Path $PgRoot 'bin/pg_config.exe') --version).Trim()
if ($LASTEXITCODE -ne 0 -or $pgVersion -notmatch '^PostgreSQL\s+(15|16|17|18|19)(?:\.|\s)') {
    throw "Unsupported PostgreSQL version: $pgVersion"
}
$pgMajor = [int]$Matches[1]
if ($pgMajor -ne $PostgreSqlMajor) {
    throw "PostgreSQL major mismatch: pg_config reports $pgMajor, expected $PostgreSqlMajor"
}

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
$curlAssetUrl = "https://github.com/curl/curl/releases/download/$curlTag/$curlAssetName"
$curlAssetSha256 = '879678355aba249bff88332d297dae28c606dbd435720faa52d166c2abf15ef4'
$curlLicenseSha256 = '82f2f4427d6545ee5aaac4f0b80428da6cc8ba41c2cf5da3a03680ec327b9681'

$temp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$curlWorkDir = Join-Path $temp ("curl-$curlVersion-pg$PostgreSqlMajor-" + [Guid]::NewGuid().ToString('N'))
$curlArchivePath = Join-Path $curlWorkDir $curlAssetName
$curlExtractDir = Join-Path $curlWorkDir 'src'
$curlBuildDir = Join-Path $curlWorkDir 'build'
$curlInstallDir = Join-Path $curlWorkDir 'install'
[void][IO.Directory]::CreateDirectory($curlExtractDir)
[void][IO.Directory]::CreateDirectory($curlBuildDir)
[void][IO.Directory]::CreateDirectory($curlInstallDir)

try {
    Write-Host "Downloading pinned curl $curlVersion source tarball from $curlAssetUrl"
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest -Uri $curlAssetUrl -OutFile $curlArchivePath -UseBasicParsing

    $actualHash = (Get-FileHash -LiteralPath $curlArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -cne $curlAssetSha256) {
        throw "Pinned curl $curlVersion SHA-256 mismatch: expected $curlAssetSha256, got $actualHash"
    }
    Write-Host "Verified curl $curlVersion tarball SHA-256: $actualHash"

    & tar.exe -xzf $curlArchivePath -C $curlExtractDir
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to extract $curlArchivePath (exit code $LASTEXITCODE)"
    }

    $curlSrcRoot = Join-Path $curlExtractDir "curl-$curlVersion"
    $curlCopyingPath = Join-Path $curlSrcRoot 'COPYING'
    if (-not (Test-Path -LiteralPath $curlCopyingPath -PathType Leaf)) {
        throw "Expected COPYING file missing from pinned curl $curlVersion archive"
    }
    $actualLicenseHash = (Get-FileHash -LiteralPath $curlCopyingPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualLicenseHash -cne $curlLicenseSha256) {
        throw "Pinned curl $curlVersion COPYING SHA-256 mismatch: expected $curlLicenseSha256, got $actualLicenseHash"
    }

    [void](Initialize-MsvcEnvironment -RequiredTools @('cl.exe', 'link.exe', 'dumpbin.exe'))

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

    & cmake @cmakeArgs
    if ($LASTEXITCODE -ne 0) {
        throw "CMake configure for static libcurl $curlVersion failed (exit code $LASTEXITCODE)"
    }

    & cmake --build $curlBuildDir --parallel
    if ($LASTEXITCODE -ne 0) {
        throw "CMake build for static libcurl $curlVersion failed (exit code $LASTEXITCODE)"
    }

    & cmake --install $curlBuildDir
    if ($LASTEXITCODE -ne 0) {
        throw "CMake install for static libcurl $curlVersion failed (exit code $LASTEXITCODE)"
    }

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

    $patchPath = Join-Path $PSScriptRoot 'patches\win32-msvc-compat.patch'
    if (-not (Test-Path -LiteralPath $patchPath -PathType Leaf)) {
        throw "Patch missing: $patchPath"
    }
    & git -C $UpstreamDir apply --ignore-space-change $patchPath
    if ($LASTEXITCODE -ne 0) {
        throw "Could not apply patch: win32-msvc-compat.patch"
    }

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

    $commands = [System.Collections.Generic.List[string]]::new()
    $commands.Add('@echo off')
    if ($pgMajor -ge 19) {
        $commands.Add('set "CL=/std:c17"')
    }
    $commands.Add('cd /d "' + $UpstreamDir + '"')
    $commands.Add(('cl /nologo /O2 /MD /TC /DWIN32 /DWIN32_NO_STATUS /D__WINDOWS__ /DCURL_STATICLIB /D_CRT_SECURE_NO_WARNINGS /D_CRT_NONSTDC_NO_WARNINGS /I"{0}" /I"{1}" /I"{2}" /I"{3}" /I"{4}" /I"{5}" /c "{6}" /Fo"{7}"' -f
        (Join-Path $PgRoot 'include\server\port\win32_msvc'),
        (Join-Path $PgRoot 'include\server\port\win32'),
        (Join-Path $PgRoot 'include\server'),
        (Join-Path $PgRoot 'include'),
        $curlIncludeDir,
        $UpstreamDir,
        $srcFile,
        $objPath))
    $commands.Add('if errorlevel 1 exit /b %errorlevel%')
    $commands.Add(('link /nologo /DLL /MACHINE:X64 /OUT:"{0}" /DEF:"{1}" "{2}" "{3}" "{4}" ws2_32.lib advapi32.lib crypt32.lib normaliz.lib bcrypt.lib secur32.lib iphlpapi.lib user32.lib' -f
        $dllPath,
        $defPath,
        $objPath,
        (Join-Path $PgRoot 'lib\postgres.lib'),
        $curlLibPath))
    $commands.Add('if errorlevel 1 exit /b %errorlevel%')
    $commands.Add('dumpbin /nologo /exports "' + $dllPath + '"')
    $commands.Add('if errorlevel 1 exit /b %errorlevel%')
    $commands.Add('dumpbin /nologo /dependents "' + $dllPath + '"')
    $commands.Add('if errorlevel 1 exit /b %errorlevel%')

    $cmd = Join-Path $temp "http-pg$PostgreSqlMajor-msvc-build.cmd"
    [IO.File]::WriteAllLines($cmd, [string[]]$commands.ToArray(), [Text.Encoding]::ASCII)

    $output = @(& cmd.exe /d /c $cmd)
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $dllPath)) {
        $output | ForEach-Object { Write-Host $_ }
        throw "http MSVC compile/link/dumpbin failed for PostgreSQL $PostgreSqlMajor with exit code $LASTEXITCODE."
    }

    $dump = $output -join [Environment]::NewLine
    foreach ($symbol in $exports) {
        if ($dump -notmatch ('(?m)\s' + [regex]::Escape($symbol) + '\s*$')) {
            throw "Required DLL export missing: $symbol"
        }
    }

    $dependents = @(
        [regex]::Matches($dump, '(?m)^\s+([A-Za-z0-9_.+-]+\.(?:dll|exe))\s*$') |
            ForEach-Object { $_.Groups[1].Value } |
            Sort-Object -Unique
    )
    Write-Host "Verified DLL dependents: $($dependents -join ', ')"
    Write-Host "Built pinned pgsql-http $expectedVersion (SQL $expectedSqlVersion, static libcurl $curlVersion with Schannel) for PostgreSQL $PostgreSqlMajor; verified $($exports.Count) DLL exports."
}
finally {
    if (Test-Path -LiteralPath $curlWorkDir) {
        try { Remove-Item -LiteralPath $curlWorkDir -Recurse -Force }
        catch { Write-Warning "Failed to clean up temporary curl directory: $_" }
    }
}
