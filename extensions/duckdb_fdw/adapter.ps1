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
if ($expected -cnotmatch '^[a-f0-9]{40}$' -or $config.upstream.repository -cne 'alitrack/duckdb_fdw') {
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
    throw 'Invalid or mismatched pinned duckdb_fdw version'
}
$expectedSqlVersion = [string]$config.packaging.sqlVersion
if ([string]::IsNullOrWhiteSpace($expectedSqlVersion)) {
    throw 'Missing packaging.sqlVersion in extension.json'
}
$control = Get-Content -LiteralPath (Join-Path $UpstreamDir 'duckdb_fdw.control') -Raw
$controlVersion = [regex]::Escape($expectedSqlVersion)
if ($control -cnotmatch "(?m)^default_version\s*=\s*'$controlVersion'\s*$") {
    throw "Upstream control version disagrees with packaging.sqlVersion ($expectedSqlVersion)"
}

# Pinned DuckDB 2.0.x shared library release (never uses releases/latest).
$duckdbVersion = '2.0.1'
$duckdbTag = "v$duckdbVersion"
$duckdbAssetName = 'duckdb-shared-libs-windows-amd64.tar.gz'
$duckdbAssetUrl = "https://github.com/duckdb/duckdb/releases/download/$duckdbTag/$duckdbAssetName"
$duckdbAssetSha256 = 'd51f23831423b82418ee1d5bae324484f9fbe4a2c2424fa5b6be3392453c62ce'

$temp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$duckdbWorkDir = Join-Path $temp ("duckdb-lib-$duckdbVersion-pg$PostgreSqlMajor-" + [Guid]::NewGuid().ToString('N'))
$duckdbArchivePath = Join-Path $duckdbWorkDir $duckdbAssetName
$duckdbExtractDir = Join-Path $duckdbWorkDir 'extracted'
[void][IO.Directory]::CreateDirectory($duckdbExtractDir)

try {
    Write-Host "Downloading pinned DuckDB $duckdbTag shared library from $duckdbAssetUrl"
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest -Uri $duckdbAssetUrl -OutFile $duckdbArchivePath -UseBasicParsing

    $actualHash = (Get-FileHash -LiteralPath $duckdbArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -cne $duckdbAssetSha256) {
        throw "Pinned DuckDB $duckdbTag SHA-256 mismatch: expected $duckdbAssetSha256, got $actualHash"
    }
    Write-Host "Verified DuckDB $duckdbTag archive SHA-256: $actualHash"

    & tar.exe -xzf $duckdbArchivePath -C $duckdbExtractDir
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to extract $duckdbArchivePath (exit code $LASTEXITCODE)"
    }

    foreach ($requiredDuckdbFile in @('duckdb.h', 'duckdb.lib', 'duckdb.dll')) {
        $candidate = Join-Path $duckdbExtractDir $requiredDuckdbFile
        if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) {
            throw "Expected file missing from pinned DuckDB $duckdbTag archive: $requiredDuckdbFile"
        }
    }

    foreach ($patchName in @('pg19-compat.patch', 'win32-delayload-duckdb.patch', 'win32-pgdllexport.patch')) {
        $patchPath = Join-Path $PSScriptRoot ("patches\$patchName")
        if (-not (Test-Path -LiteralPath $patchPath -PathType Leaf)) {
            throw "Patch missing: $patchPath"
        }
        & git -C $UpstreamDir apply --ignore-space-change $patchPath
        if ($LASTEXITCODE -ne 0) {
            throw "Could not apply patch: $patchName"
        }
    }

    # Matches upstream Makefile OBJS (nanoarrow.c is intentionally excluded by upstream).
    $src = @(
        'connection.c',
        'option.c',
        'deparse.c',
        'duckdb_fdw.c',
        'import.c',
        'sql_utils.c',
        'runtime_guard.c'
    )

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
        'duckdb_fdw_handler',
        'duckdb_fdw_validator',
        'duckdb_fdw_version',
        'duckdb_fdw_runtime_compatibility_status',
        'duckdb_fdw_runtime_fingerprint',
        'duckdb_fdw_preflight',
        'duckdb_execute',
        'duckdb_create_s3_secret'
    )
    if ($functions.Count -ne $expectedFunctions.Count) {
        throw "Unexpected duckdb_fdw export count: expected $($expectedFunctions.Count), found $($functions.Count)"
    }
    foreach ($fn in $expectedFunctions) {
        if (-not $functions.Contains($fn)) {
            throw "Expected PG_FUNCTION_INFO_V1 missing: $fn"
        }
    }

    $module = Get-Content -LiteralPath (Join-Path $UpstreamDir 'duckdb_fdw.c') -Raw
    if (($module -notmatch '\bPG_MODULE_MAGIC\b' -and $module -notmatch '\bPG_MODULE_MAGIC_EXT\b') -or
        $module -notmatch '\b_PG_init\s*\(') {
        throw 'Missing magic or _PG_init in duckdb_fdw.c'
    }

    $exports = @('Pg_magic_func', '_PG_init')
    foreach ($f in $functions) {
        $exports += $f
        $exports += "pg_finfo_$f"
    }
    $exports = @($exports | Sort-Object -Unique)

    [void][IO.Directory]::CreateDirectory($BuildOutputDir)
    $defPath = Join-Path $BuildOutputDir 'pgextwin-exports.def'
    [IO.File]::WriteAllLines(
        $defPath,
        [string[]](@('LIBRARY duckdb_fdw', 'EXPORTS') + @($exports | ForEach-Object { "    $_" })),
        [Text.Encoding]::ASCII
    )

    [void](Initialize-MsvcEnvironment -RequiredTools @('cl.exe', 'link.exe', 'dumpbin.exe'))

    $commands = [System.Collections.Generic.List[string]]::new()
    $commands.Add('@echo off')
    if ($pgMajor -ge 19) {
        $commands.Add('set "CL=/std:c17"')
    }
    $commands.Add('cd /d "' + $UpstreamDir + '"')

    $objects = [System.Collections.Generic.List[string]]::new()
    foreach ($file in $src) {
        $source = Join-Path $UpstreamDir $file
        $obj = Join-Path $BuildOutputDir (($file -replace '[/\\]', '_') -replace '\.c$', '.obj')
        $objects.Add('"' + $obj + '"')
        $commands.Add(('cl /nologo /O2 /MD /TC /DWIN32 /DWIN32_NO_STATUS /D__WINDOWS__ /D_CRT_SECURE_NO_WARNINGS /D_CRT_NONSTDC_NO_WARNINGS /I"{0}" /I"{1}" /I"{2}" /I"{3}" /I"{4}" /I"{5}" /c "{6}" /Fo"{7}"' -f
            (Join-Path $PgRoot 'include\server\port\win32_msvc'),
            (Join-Path $PgRoot 'include\server\port\win32'),
            (Join-Path $PgRoot 'include\server'),
            (Join-Path $PgRoot 'include'),
            $duckdbExtractDir,
            $UpstreamDir,
            $source,
            $obj))
        $commands.Add('if errorlevel 1 exit /b %errorlevel%')
    }

    $dllPath = Join-Path $BuildOutputDir 'duckdb_fdw.dll'
    $commands.Add(('link /nologo /DLL /MACHINE:X64 /OUT:"{0}" /DEF:"{1}" /DELAYLOAD:duckdb.dll {2} "{3}" "{4}" delayimp.lib' -f
        $dllPath,
        $defPath,
        ($objects -join ' '),
        (Join-Path $PgRoot 'lib\postgres.lib'),
        (Join-Path $duckdbExtractDir 'duckdb.lib')))
    $commands.Add('if errorlevel 1 exit /b %errorlevel%')
    $commands.Add('dumpbin /nologo /exports "' + $dllPath + '"')
    $commands.Add('if errorlevel 1 exit /b %errorlevel%')

    $cmd = Join-Path $temp "duckdb_fdw-pg$PostgreSqlMajor-msvc-build.cmd"
    [IO.File]::WriteAllLines($cmd, [string[]]$commands.ToArray(), [Text.Encoding]::ASCII)

    $output = @(& cmd.exe /d /c $cmd)
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $dllPath)) {
        $output | ForEach-Object { Write-Host $_ }
        throw "duckdb_fdw MSVC compile/link/dumpbin failed for PostgreSQL $PostgreSqlMajor with exit code $LASTEXITCODE."
    }

    $dump = $output -join [Environment]::NewLine
    foreach ($symbol in $exports) {
        if ($dump -notmatch ('(?m)\s' + [regex]::Escape($symbol) + '\s*$')) {
            throw "Required DLL export missing: $symbol"
        }
    }

    Copy-Item -LiteralPath (Join-Path $duckdbExtractDir 'duckdb.dll') -Destination (Join-Path $BuildOutputDir 'duckdb.dll') -Force

    Write-Host "Built pinned duckdb_fdw $expectedVersion (SQL $expectedSqlVersion, DuckDB $duckdbTag) for PostgreSQL $PostgreSqlMajor; verified $($exports.Count) DLL exports."
}
finally {
    if (Test-Path -LiteralPath $duckdbWorkDir) {
        try { Remove-Item -LiteralPath $duckdbWorkDir -Recurse -Force }
        catch { Write-Warning "Failed to clean up temporary DuckDB directory: $_" }
    }
}
