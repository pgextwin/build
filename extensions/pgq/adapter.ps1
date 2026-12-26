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
if ($expected -cnotmatch '^[a-f0-9]{40}$' -or $config.upstream.repository -cne 'pgq/pgq') {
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
if ($expectedVersion -cnotmatch '^[0-9]+\.[0-9]+(?:\.[0-9]+)?$' -or
    [string]$config.upstream.ref -cne $expectedRef) {
    throw 'Invalid or mismatched pinned pgq version'
}
$expectedSqlVersion = [string]$config.packaging.sqlVersion
if ([string]::IsNullOrWhiteSpace($expectedSqlVersion)) {
    throw 'Missing packaging.sqlVersion in extension.json'
}

$controlPath = Join-Path $UpstreamDir 'pgq.control'
if (-not (Test-Path -LiteralPath $controlPath -PathType Leaf)) {
    throw "Control file missing: $controlPath"
}
$controlText = Get-Content -LiteralPath $controlPath -Raw
$controlVersion = [regex]::Escape($expectedSqlVersion)
if ($controlText -cnotmatch "(?m)^default_version\s*=\s*'$controlVersion'\s*$") {
    throw "Upstream control default_version disagrees with packaging.sqlVersion ($expectedSqlVersion)"
}
if ($controlText -cnotmatch "(?m)^relocatable\s*=\s*false\s*$") {
    throw "Upstream control relocatable does not match expected 'false'"
}
if ($controlText -cnotmatch "(?m)^superuser\s*=\s*true\s*$") {
    throw "Upstream control superuser does not match expected 'true'"
}
if ($controlText -cnotmatch "(?m)^schema\s*=\s*'pg_catalog'\s*$") {
    throw "Upstream control schema does not match expected 'pg_catalog'"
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

$modules = @(
    @{
        Name = 'pgq_lowlevel'
        IncludeDir = (Join-Path $UpstreamDir 'lowlevel')
        Sources = @(
            'lowlevel/insert_event.c'
        )
        ExpectedFunctions = @(
            'pgq_insert_event_raw'
        )
    },
    @{
        Name = 'pgq_triggers'
        IncludeDir = (Join-Path $UpstreamDir 'triggers')
        Sources = @(
            'triggers/logtriga.c',
            'triggers/logutriga.c',
            'triggers/sqltriga.c',
            'triggers/jsontriga.c',
            'triggers/common.c',
            'triggers/makesql.c',
            'triggers/stringutil.c',
            'triggers/parsesql.c',
            'triggers/qbuilder.c'
        )
        ExpectedFunctions = @(
            'pgq_jsontriga',
            'pgq_logtriga',
            'pgq_logutriga',
            'pgq_sqltriga'
        )
    }
)

foreach ($mod in $modules) {
    $hasMagic = $false
    $foundFunctions = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($file in $mod.Sources) {
        $path = Join-Path $UpstreamDir $file
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "Source missing: $file"
        }
        $code = Get-Content -LiteralPath $path -Raw
        if ($code -match '\bPG_MODULE_MAGIC\b' -or $code -match '\bPG_MODULE_MAGIC_EXT\b') {
            $hasMagic = $true
        }
        foreach ($m in [regex]::Matches($code, '\bPG_FUNCTION_INFO_V1\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)')) {
            [void]$foundFunctions.Add($m.Groups[1].Value)
        }
    }
    if (-not $hasMagic) {
        throw "Missing PG_MODULE_MAGIC in module $($mod.Name)"
    }
    foreach ($fn in $mod.ExpectedFunctions) {
        if (-not $foundFunctions.Contains($fn)) {
            throw "Expected PG_FUNCTION_INFO_V1($fn) not found in module $($mod.Name)"
        }
    }
    if ($foundFunctions.Count -ne $mod.ExpectedFunctions.Count) {
        throw "Unexpected PG_FUNCTION_INFO_V1 count in $($mod.Name): expected $($mod.ExpectedFunctions.Count), found $($foundFunctions.Count)"
    }
}

[void][IO.Directory]::CreateDirectory($BuildOutputDir)
[void](Initialize-MsvcEnvironment -RequiredTools @("cl.exe", "link.exe", "dumpbin.exe"))

$cStd = if ($pgMajor -ge 19) { '/std:c17' } else { '/std:c11' }
$temp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }

foreach ($mod in $modules) {
    $modName = $mod.Name
    $exports = @('Pg_magic_func')
    foreach ($f in $mod.ExpectedFunctions) {
        $exports += $f
        $exports += "pg_finfo_$f"
    }
    $exports = @($exports | Sort-Object -Unique)

    $defPath = Join-Path $BuildOutputDir ("$modName-exports.def")
    [IO.File]::WriteAllLines(
        $defPath,
        [string[]](@("LIBRARY $modName", 'EXPORTS') + @($exports | ForEach-Object { "    $_" })),
        [Text.Encoding]::ASCII
    )

    $commands = [System.Collections.Generic.List[string]]::new()
    $commands.Add('@echo off')
    $commands.Add('cd /d "' + $UpstreamDir + '"')

    $objects = [System.Collections.Generic.List[string]]::new()
    foreach ($file in $mod.Sources) {
        $source = Join-Path $UpstreamDir $file
        $obj = Join-Path $BuildOutputDir (($file -replace '[/\\]', '_') -replace '\.c$', '.obj')
        $objects.Add('"' + $obj + '"')
        $commands.Add(('cl /nologo /O2 /MD /TC {0} /DWIN32 /DWIN32_NO_STATUS /D__WINDOWS__ /D_CRT_SECURE_NO_WARNINGS /D_CRT_NONSTDC_NO_WARNINGS /I"{1}" /I"{2}" /I"{3}" /I"{4}" /I"{5}" /I"{6}" /c "{7}" /Fo"{8}"' -f
            $cStd,
            (Join-Path $PgRoot 'include\server\port\win32_msvc'),
            (Join-Path $PgRoot 'include\server\port\win32'),
            (Join-Path $PgRoot 'include\server'),
            (Join-Path $PgRoot 'include'),
            $mod.IncludeDir,
            $UpstreamDir,
            $source,
            $obj))
        $commands.Add('if errorlevel 1 exit /b %errorlevel%')
    }

    $dllPath = Join-Path $BuildOutputDir ("$modName.dll")
    $commands.Add(('link /nologo /DLL /MACHINE:X64 /OUT:"{0}" /DEF:"{1}" {2} "{3}"' -f
        $dllPath,
        $defPath,
        ($objects -join ' '),
        (Join-Path $PgRoot 'lib\postgres.lib')))
    $commands.Add('if errorlevel 1 exit /b %errorlevel%')
    $commands.Add('dumpbin /nologo /exports "' + $dllPath + '"')
    $commands.Add('if errorlevel 1 exit /b %errorlevel%')

    $cmd = Join-Path $temp ("$modName-pg$PostgreSqlMajor-msvc-build.cmd")
    [IO.File]::WriteAllLines($cmd, [string[]]$commands.ToArray(), [Text.Encoding]::ASCII)

    $output = @(& cmd.exe /d /c $cmd)
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $dllPath)) {
        $output | ForEach-Object { Write-Host $_ }
        throw "$modName MSVC compile/link/dumpbin failed for PostgreSQL $PostgreSqlMajor with exit code $LASTEXITCODE."
    }

    $dump = $output -join [Environment]::NewLine
    foreach ($symbol in $exports) {
        if ($dump -notmatch ('(?m)\s' + [regex]::Escape($symbol) + '\s*$')) {
            throw "Required DLL export missing in ${modName}.dll: $symbol"
        }
    }
    Write-Host "Built $modName.dll for PostgreSQL $PostgreSqlMajor; verified $($exports.Count) DLL exports."
}

# Generate pgq extension SQL scripts using upstream mk/grantfu.py and mk/catsql.py
$python = (Get-Command python.exe -ErrorAction Stop).Source
$sqlOutDir = Join-Path $BuildOutputDir 'sql'
[void][IO.Directory]::CreateDirectory($sqlOutDir)

$sqlGenScript = @'
import os
import pathlib
import shutil
import subprocess
import sys

upstream = pathlib.Path(sys.argv[1]).resolve()
out_dir = pathlib.Path(sys.argv[2]).resolve()
ext_version = sys.argv[3]
old_versions = ['3.2', '3.2.3', '3.2.6', '3.3.1', '3.4', '3.4.1', '3.4.2', '3.5', '3.5.1', '3.5.2']

env = os.environ.copy()
env['PYTHONUTF8'] = '1'
env['PYTHONIOENCODING'] = 'utf-8'

def run_capture(args, dest):
    proc = subprocess.run(
        [sys.executable, '-X', 'utf8'] + args,
        cwd=str(upstream),
        env=env,
        capture_output=True,
        check=True,
    )
    dest.write_bytes(proc.stdout)

stage = out_dir / '_stage'
stage.mkdir(parents=True, exist_ok=True)
newgrants = stage / 'newgrants_pgq.sql'
pgq_sql = stage / 'pgq.sql'
pgq_upgrade_sql = stage / 'pgq.upgrade.sql'

run_capture(['mk/grantfu.py', '-r', '-d', 'structure/grants.ini'], newgrants)
run_capture(['mk/catsql.py', 'structure/install.sql', str(newgrants)], pgq_sql)
run_capture(['mk/catsql.py', 'structure/upgrade.sql', str(newgrants)], pgq_upgrade_sql)

install_out = out_dir / f'pgq--{ext_version}.sql'
unpackaged_out = out_dir / f'pgq--unpackaged--{ext_version}.sql'
run_capture(['mk/catsql.py', str(pgq_sql), 'structure/ext_postproc.sql'], install_out)
run_capture(
    ['mk/catsql.py', str(pgq_upgrade_sql), 'structure/ext_unpackaged.sql', 'structure/ext_postproc.sql'],
    unpackaged_out,
)

for old_ver in old_versions:
    shutil.copyfile(pgq_upgrade_sql, out_dir / f'pgq--{old_ver}--{ext_version}.sql')

shutil.rmtree(stage)
'@

$sqlGenPath = Join-Path $temp "pgq-pg$PostgreSqlMajor-sqlgen.py"
[IO.File]::WriteAllText($sqlGenPath, $sqlGenScript, [Text.UTF8Encoding]::new($false))

& $python -X utf8 $sqlGenPath $UpstreamDir $sqlOutDir $expectedSqlVersion
if ($LASTEXITCODE -ne 0) {
    throw "pgq SQL script generation failed with exit code $LASTEXITCODE"
}

$generatedSql = @(Get-ChildItem -LiteralPath $sqlOutDir -Filter 'pgq--*.sql' -File)
if ($generatedSql.Count -ne 12) {
    throw "Unexpected generated pgq SQL file count: expected 12, found $($generatedSql.Count)"
}

Write-Host "Built pinned pgq $expectedVersion (SQL $expectedSqlVersion) for PostgreSQL $PostgreSqlMajor (pgq_lowlevel.dll, pgq_triggers.dll, $($generatedSql.Count) SQL scripts)."
