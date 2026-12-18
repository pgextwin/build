[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$PgRoot,
    [Parameter(Mandatory)] [string]$UpstreamDir,
    [Parameter(Mandatory)] [string]$BuildOutputDir,
    [Parameter(Mandatory)] [int]$PostgreSqlMajor
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../../scripts/msvc-direct-build.ps1')

$config = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'extension.json') | ConvertFrom-Json
if ($PostgreSqlMajor -notin $config.postgresql.majors) { throw "Unexpected PostgreSQL major: $PostgreSqlMajor" }
$meta = Get-Content -Raw -LiteralPath (Join-Path $UpstreamDir 'META.json') | ConvertFrom-Json
if ($meta.name -cne 'semver' -or $meta.version -cne $config.upstream.version -or $meta.version -cnotmatch '^[0-9]+\.[0-9]+\.[0-9]+$') {
    throw 'Upstream semver distribution metadata does not match the pin.'
}
$source = Join-Path $UpstreamDir 'src/semver.c'
$control = Join-Path $UpstreamDir 'semver.control'
$sql = Join-Path $UpstreamDir 'sql/semver.sql'
$controlContents = Get-Content -Raw -LiteralPath $control
$expect = [regex]::Escape([string]$config.packaging.sqlVersion)
if ($controlContents -cnotmatch "(?m)^default_version\s*=\s*'$expect'\s*$" -or
    $controlContents -cnotmatch "(?m)^module_pathname\s*=\s*'semver'\s*$") { throw 'Unexpected semver.control.' }

$symbols = @([regex]::Matches((Get-Content -Raw -LiteralPath $source), '(?m)^PG_FUNCTION_INFO_V1\(([a-zA-Z_][a-zA-Z0-9_]*)\);') |
    ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
if ($symbols.Count -ne 28) { throw "Unexpected semver PG_FUNCTION_INFO_V1 count: $($symbols.Count)" }
$required = @('Pg_magic_func') + $symbols + @($symbols | ForEach-Object { "pg_finfo_$_" })
[void][IO.Directory]::CreateDirectory($BuildOutputDir)

# Match upstream Makefile rules without editing either the C or SQL input.
[IO.File]::WriteAllText((Join-Path $BuildOutputDir 'version.h'),
    ('#define SEMVER_VERSION "' + $meta.version + '"' + "`n"), [Text.Encoding]::ASCII)
Copy-Item -LiteralPath $sql -Destination (Join-Path $BuildOutputDir "semver--$($config.packaging.sqlVersion).sql")
$def = Join-Path $BuildOutputDir 'semver.def'
[IO.File]::WriteAllLines($def, [string[]](@('LIBRARY semver', 'EXPORTS') + $required), [Text.Encoding]::ASCII)

[void](Initialize-MsvcEnvironment -RequiredTools @('cl.exe', 'link.exe', 'dumpbin.exe'))
$obj = Join-Path $BuildOutputDir 'semver.obj'
$dll = Join-Path $BuildOutputDir 'semver.dll'
$includes = @($BuildOutputDir) + @('include/server/port/win32_msvc','include/server/port/win32','include/server','include' |
    ForEach-Object { Join-Path $PgRoot $_ })
$std = if ($PostgreSqlMajor -ge 19) { '/std:c17' } else { '/std:c11' }
# PostgreSQL 18+ win32_port.h maps POSIX strtok_r to the three-argument MSVC
# strtok_s. Use that same CRT mapping on PG15-17, without modifying upstream.
$legacyCrtFlags = if ($PostgreSqlMajor -le 17) { @('/Dstrtok_r=strtok_s') } else { @() }
$clArgs = @('/nologo','/O2','/MD','/TC',$std,'/DWIN32','/DWIN32_NO_STATUS','/D__WINDOWS__','/D_CRT_SECURE_NO_WARNINGS','/D_CRT_NONSTDC_NO_WARNINGS') +
    @($legacyCrtFlags | Where-Object { $_ }) + @($includes | ForEach-Object { "/I$_" }) + @('/c',$source,"/Fo$obj")
& cl.exe @clArgs
if ($LASTEXITCODE -ne 0) { throw "semver cl.exe failed: $LASTEXITCODE" }
$pgLib = Join-Path $PgRoot 'lib/postgres.lib'
$implib = Join-Path $BuildOutputDir 'semver.lib'
& link.exe /nologo /DLL /MACHINE:X64 "/OUT:$dll" "/IMPLIB:$implib" "/DEF:$def" $obj $pgLib
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $dll -PathType Leaf)) { throw 'semver link.exe failed.' }
$dump = (& dumpbin.exe /nologo /exports $dll) -join "`n"
if ($LASTEXITCODE -ne 0) { throw 'semver dumpbin threw an error.' }
foreach ($symbol in $required) {
    if ($dump -notmatch ('(?m)\s' + [regex]::Escape($symbol) + '\s*$')) { throw "Missing semver export: $symbol" }
}
