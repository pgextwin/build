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
if ($expected -cnotmatch '^[a-f0-9]{40}$' -or $config.upstream.repository -cne 'EnterpriseDB/sslutils') {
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
$expectedRef = 'v' + $expectedVersion
if ($expectedVersion -cnotmatch '^[0-9]+\.[0-9]+\.[0-9]+$' -or
    [string]$config.upstream.ref -cne $expectedRef) {
    throw 'Invalid or mismatched pinned sslutils version'
}
$expectedSqlVersion = [string]$config.packaging.sqlVersion
if ([string]::IsNullOrWhiteSpace($expectedSqlVersion)) {
    throw 'Missing packaging.sqlVersion in extension.json'
}
$control = Get-Content -LiteralPath (Join-Path $UpstreamDir 'sslutils.control') -Raw
$controlVersion = [regex]::Escape($expectedSqlVersion)
if ($control -cnotmatch "(?m)^default_version\s*=\s*'$controlVersion'\s*$") {
    throw "Upstream control version disagrees with packaging.sqlVersion ($expectedSqlVersion)"
}

foreach ($patchName in @('win32-msvc-compat.patch')) {
    $patchPath = Join-Path $PSScriptRoot ("patches\$patchName")
    if (-not (Test-Path -LiteralPath $patchPath -PathType Leaf)) {
        throw "Patch missing: $patchPath"
    }
    & git -C $UpstreamDir apply --ignore-space-change $patchPath
    if ($LASTEXITCODE -ne 0) {
        throw "Could not apply patch: $patchName"
    }
}

$src = @('sslutils.c')
$functions = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($file in $src) {
    $path = Join-Path $UpstreamDir $file
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "Source missing: $file"
    }
    $code = Get-Content -LiteralPath $path -Raw
    foreach ($match in [regex]::Matches($code, '\bPG_FUNCTION_INFO_V1\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)')) {
        [void]$functions.Add($match.Groups[1].Value)
    }
}

$expectedFunctions = @(
    'openssl_rsa_generate_key',
    'openssl_rsa_key_to_csr',
    'openssl_csr_to_crt',
    'openssl_rsa_generate_crl',
    'sslutils_version',
    'openssl_is_crt_expire_on',
    'openssl_revoke_certificate',
    'openssl_get_crt_expiry_date'
)
if ($functions.Count -ne $expectedFunctions.Count) {
    throw "Unexpected sslutils export count: expected $($expectedFunctions.Count), found $($functions.Count)"
}
foreach ($fn in $expectedFunctions) {
    if (-not $functions.Contains($fn)) {
        throw "Expected PG_FUNCTION_INFO_V1 missing: $fn"
    }
}

$module = Get-Content -LiteralPath (Join-Path $UpstreamDir 'sslutils.c') -Raw
if (($module -notmatch '\bPG_MODULE_MAGIC\b' -and $module -notmatch '\bPG_MODULE_MAGIC_EXT\b') -or
    $module -notmatch '\b_PG_init\s*\(') {
    throw 'Missing PG_MODULE_MAGIC or _PG_init in sslutils.c'
}

$exports = @('Pg_magic_func', '_PG_init')
foreach ($f in $functions) {
    $exports += $f
    $exports += "pg_finfo_$f"
}
$exports = @($exports | Sort-Object -Unique)

# Locate PostgreSQL-bundled OpenSSL headers and import libraries
$sslHeader = Join-Path $PgRoot 'include\openssl\ssl.h'
if (-not (Test-Path -LiteralPath $sslHeader -PathType Leaf)) {
    Write-Host "Listing $PgRoot\include:"
    Get-ChildItem -LiteralPath (Join-Path $PgRoot 'include') -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "  $($_.Name)" }
    throw "PostgreSQL bundled OpenSSL header not found at $sslHeader"
}

$libSsl = $null
$libCrypto = $null
foreach ($sub in @('lib\libssl.lib', 'lib\VC\libssl64MD.lib', 'lib\ssleay32.lib')) {
    $candidate = Join-Path $PgRoot $sub
    if (Test-Path -LiteralPath $candidate -PathType Leaf) { $libSsl = $candidate; break }
}
foreach ($sub in @('lib\libcrypto.lib', 'lib\VC\libcrypto64MD.lib', 'lib\libeay32.lib')) {
    $candidate = Join-Path $PgRoot $sub
    if (Test-Path -LiteralPath $candidate -PathType Leaf) { $libCrypto = $candidate; break }
}
if ($null -eq $libSsl -or $null -eq $libCrypto) {
    Write-Host "Listing $PgRoot\lib:"
    Get-ChildItem -LiteralPath (Join-Path $PgRoot 'lib') -Recurse -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "  $($_.FullName)" }
    Write-Host "Listing $PgRoot\bin (*ssl*, *crypto*):"
    Get-ChildItem -LiteralPath (Join-Path $PgRoot 'bin') -Filter '*ssl*' -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "  $($_.Name)" }
    Get-ChildItem -LiteralPath (Join-Path $PgRoot 'bin') -Filter '*crypto*' -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "  $($_.Name)" }
    throw "PostgreSQL bundled OpenSSL import libraries (libssl.lib / libcrypto.lib) not found under $PgRoot\lib"
}
Write-Host "Using PostgreSQL bundled OpenSSL: header=$sslHeader, libssl=$libSsl, libcrypto=$libCrypto"

[void][IO.Directory]::CreateDirectory($BuildOutputDir)
$defPath = Join-Path $BuildOutputDir 'pgextwin-exports.def'
[IO.File]::WriteAllLines(
    $defPath,
    [string[]](@('LIBRARY sslutils', 'EXPORTS') + @($exports | ForEach-Object { "    $_" })),
    [Text.Encoding]::ASCII
)

[void](Initialize-MsvcEnvironment -RequiredTools @("cl.exe", "link.exe", "dumpbin.exe"))

$commands = [System.Collections.Generic.List[string]]::new()
$commands.Add('@echo off')
if ($pgMajor -ge 19) {
    $commands.Add('set "CL=/std:c17"')
}
$commands.Add('cd /d "' + $UpstreamDir + '"')

$source = Join-Path $UpstreamDir 'sslutils.c'
$obj = Join-Path $BuildOutputDir 'sslutils.obj'
$commands.Add(('cl /nologo /O2 /MD /TC /DWIN32 /DWIN32_NO_STATUS /D__WINDOWS__ /DUNSAFE_STAT_OK /D_CRT_SECURE_NO_WARNINGS /D_CRT_NONSTDC_NO_WARNINGS /I"{0}" /I"{1}" /I"{2}" /I"{3}" /I"{4}" /c "{5}" /Fo"{6}"' -f
    (Join-Path $PgRoot 'include\server\port\win32_msvc'),
    (Join-Path $PgRoot 'include\server\port\win32'),
    (Join-Path $PgRoot 'include\server'),
    (Join-Path $PgRoot 'include'),
    $UpstreamDir,
    $source,
    $obj))
$commands.Add('if errorlevel 1 exit /b %errorlevel%')

$dllPath = Join-Path $BuildOutputDir 'sslutils.dll'
$commands.Add(('link /nologo /DLL /MACHINE:X64 /OUT:"{0}" /DEF:"{1}" "{2}" "{3}" "{4}" "{5}" user32.lib netapi32.lib advapi32.lib shell32.lib ws2_32.lib secur32.lib' -f
    $dllPath,
    $defPath,
    $obj,
    (Join-Path $PgRoot 'lib\postgres.lib'),
    $libSsl,
    $libCrypto))
$commands.Add('if errorlevel 1 exit /b %errorlevel%')
$commands.Add('dumpbin /nologo /exports "' + $dllPath + '"')
$commands.Add('if errorlevel 1 exit /b %errorlevel%')
$commands.Add('dumpbin /nologo /dependents "' + $dllPath + '"')
$commands.Add('if errorlevel 1 exit /b %errorlevel%')

$temp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$cmd = Join-Path $temp "sslutils-pg$PostgreSqlMajor-msvc-build.cmd"
[IO.File]::WriteAllLines($cmd, [string[]]$commands.ToArray(), [Text.Encoding]::ASCII)

$output = @(& cmd.exe /d /c $cmd)
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $dllPath)) {
    $output | ForEach-Object { Write-Host $_ }
    throw "sslutils MSVC compile/link/dumpbin failed for PostgreSQL $PostgreSqlMajor with exit code $LASTEXITCODE."
}

$dump = $output -join [Environment]::NewLine
foreach ($symbol in $exports) {
    if ($dump -notmatch ('(?m)\s' + [regex]::Escape($symbol) + '\s*$')) {
        throw "Required DLL export missing: $symbol"
    }
}
Write-Host $dump

Write-Host "Built pinned sslutils $expectedVersion (SQL $expectedSqlVersion) for PostgreSQL $PostgreSqlMajor; verified $($exports.Count) DLL exports."
