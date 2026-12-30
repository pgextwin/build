[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$PgRoot,
    [Parameter(Mandatory = $true)][string]$UpstreamDir,
    [Parameter(Mandatory = $true)][string]$BuildOutputDir,
    [Parameter(Mandatory = $true)][ValidateSet(18)][int]$PostgreSqlMajor
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$config = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'pg18-pins.json') -Raw | ConvertFrom-Json
if ($config.pgMajor -ne 18 -or $PostgreSqlMajor -ne 18) { throw 'pg_statsinfo PG18 required' }
$pg = $PgRoot
$up = $UpstreamDir
$out = $BuildOutputDir
$head = (& git -C $up rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $head -cne $config.upstreamCommit) { throw 'upstream commit differs' }
$tree = (& git -C $up rev-parse 'HEAD^{tree}').Trim()
if ($LASTEXITCODE -ne 0 -or $tree -cne $config.upstreamTree) { throw 'upstream tree differs' }
$version = (& (Join-Path $pg 'bin\pg_config.exe') --version).Trim()
if ($LASTEXITCODE -ne 0 -or $version -cne "PostgreSQL $($config.postgresqlVersion)") { throw 'PostgreSQL SDK minor mismatch' }
$archive = [Environment]::GetEnvironmentVariable('PGEXTWIN_PINNED_PG_CORE_SOURCE_ARCHIVE')
if (!$archive -or !(Test-Path -LiteralPath $archive -PathType Leaf)) { throw 'HOLD_REQUIRED_LOCAL_ORIGINAL_PROVISIONING: pg-core' }
$srcSha = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
if ($srcSha -cne $config.pgSourceSha256 -or (Get-Item -LiteralPath $archive).Length -ne $config.pgSourceBytes) { throw 'PostgreSQL source archive pin mismatch' }
$patch = Join-Path $PSScriptRoot 'patches/win32-port.patch'
if ((Get-FileHash -LiteralPath $patch -Algorithm SHA256).Hash.ToLowerInvariant() -cne $config.patchSha256) { throw 'port patch bytes differ' }
$upLicense = (Get-FileHash -LiteralPath (Join-Path $up 'LICENSE') -Algorithm SHA256).Hash.ToLowerInvariant()
if ($upLicense -cne $config.upstreamLicenseSha256) { throw 'fixed upstream license preimage differs' }
& git -C $up apply --check $patch
if ($LASTEXITCODE -ne 0) { throw 'win32 patch preimage differs' }
& git -C $up apply $patch
if ($LASTEXITCODE -ne 0) { throw 'win32 patch apply failed' }
& git -C $up apply --reverse --check $patch
if ($LASTEXITCODE -ne 0) { throw 'win32 patch reverse preimage differs' }
. (Join-Path $PSScriptRoot '../../scripts/msvc-direct-build.ps1')
[void](Initialize-MsvcEnvironment -RequiredTools @("cl.exe","link.exe","dumpbin.exe"))
[void][IO.Directory]::CreateDirectory($out)
$srcWork = Join-Path $out 'pg-core-owned'
if (Test-Path -LiteralPath $srcWork) { throw 'Nonfresh pg_statsinfo PostgreSQL source workspace' }
[void][IO.Directory]::CreateDirectory($srcWork)
try {
    & tar.exe -xzf $archive -C $srcWork
    if ($LASTEXITCODE -ne 0) { throw 'PostgreSQL source tar extraction failed' }
    $pgsrcRoot = Join-Path $srcWork "postgresql-$($config.postgresqlVersion)"
    $pgLicense = (Get-FileHash -LiteralPath (Join-Path $pgsrcRoot 'COPYRIGHT') -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($pgLicense -cne $config.pgCopyrightSha256) { throw 'PostgreSQL license preimage differs' }
    $srvIncs = @('include/server/port/win32_msvc','include/server/port/win32','include/server','include') |
                 ForEach-Object { '/I' + (Join-Path $pg $_) }
    $feIncs = @($srvIncs)
    $feIncs += "/I$pgsrcRoot\src\include"
    $feIncs += "/I$pgsrcRoot\src\interfaces\libpq"
    $script:failed = @()
    function Compile-Set([string]$label, [string[]]$srcs, [string[]]$incs, [string[]]$defs, [string[]]$extraIncs) {
      $objs = @()
      foreach ($s in $srcs) {
        $obj = Join-Path $out ($label + '_' + [IO.Path]::GetFileNameWithoutExtension($s) + '.obj')
        $text = & cl.exe /nologo /O2 /MD /TC /std:c17 /W1 /DWIN32 /D__WINDOWS__ /D_CRT_SECURE_NO_WARNINGS @defs @incs @extraIncs /c $s "/Fo$obj" 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0) {
          Write-Host "COMPILE_FAIL $label $s"
          Write-Host $text
          $script:failed += "$label/$([IO.Path]::GetFileName($s))"
        } else { $objs += $obj }
      }
      return $objs
    }
    # agent/lib -> pg_statsinfo.dll (backend)
    $libSrcs = @('libstatsinfo.c','last_xact_activity.c','wait_sampling.c','pg_control.c','port.c','pgut\pgut-spi.c') |
               ForEach-Object { Join-Path "$up\agent\lib" $_ }
    $libObjs = Compile-Set 'lib' $libSrcs $srvIncs @() @("/I$up\agent", "/I$up\agent\lib")
    # agent/bin -> pg_statsinfod.exe (frontend, threaded)
    $binSrcs = @('pg_statsinfod.c','autovacuum.c','checkpoint.c','collector.c','collector_wait_sampling.c','logger.c','logger_send.c','logger_common.c','logger_in.c','logger_out.c','maintenance.c','snapshot.c','writer.c','pg_control.c','pgut\pgut.c','pgut\pgut-pthread.c','pgut\pgut-list.c') |
               ForEach-Object { Join-Path "$up\agent\bin" $_ }
    $binObjs = Compile-Set 'bin' $binSrcs $feIncs @('/DFRONTEND','/DPGUT_MULTI_THREADED','/DPGUT_OVERRIDE_ELOG') @("/I$up\agent", "/I$up\agent\bin")
    # reporter -> pg_statsinfo.exe (frontend)
    $repSrcs = @('pg_statsinfo.c','snapshot.c','report.c','control.c','pgut\pgut.c','pgut\pgut-fe.c','pgut\pgut-list.c') |
               ForEach-Object { Join-Path "$up\reporter" $_ }
    $repObjs = Compile-Set 'rep' $repSrcs $feIncs @('/DFRONTEND') @("/I$up\reporter")
    # PG18.7 source subset from exact same original as #1790 successful PG18.
    $pgsrc = Join-Path $pgsrcRoot 'src'
    $portSrcs = @($config.portSources | ForEach-Object { Join-Path $pgsrc $_ })
    foreach ($source in $portSrcs) { if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { throw 'pinned port source missing' } }
    $portSrcs += Join-Path $PSScriptRoot 'patches/win32-compat.c'
    $genInc = "$out\geninc"
    New-Item -ItemType Directory -Path $genInc -Force | Out-Null
    @('#define PGSHAREDIR "share"','#define SYSCONFDIR "etc"','#define INCLUDEDIR "include"','#define PKGINCLUDEDIR "include"','#define INCLUDEDIRSERVER "include/server"','#define LIBDIR "lib"','#define PKGLIBDIR "lib"','#define LOCALEDIR "share/locale"','#define DOCDIR "doc"','#define HTMLDIR "doc"','#define MANDIR "man"','#define BINDIR "bin"','#define PGBINDIR "bin"','#define DATADIR "share"') | Set-Content "$genInc\pg_config_paths.h" -Encoding ascii
    $portObjs = Compile-Set 'port' $portSrcs $feIncs @('/DFRONTEND') @("/I$genInc")
    Write-Host "FAILED_COUNT $($failed.Count)"
    $failed | ForEach-Object { Write-Host "FAILED $_" }
    if ($failed.Count -gt 0) { throw "compile failures: $($failed -join ', ')" }
    # link DLL with exports discovered from PG_FUNCTION_INFO_V1
    $exports = @('Pg_magic_func','_PG_init')
    Get-ChildItem "$up\agent\lib" -Recurse -Filter *.c | ForEach-Object {
      Select-String -Path $_.FullName -Pattern 'PG_FUNCTION_INFO_V1\((\w+)\)' -AllMatches |
        ForEach-Object { $_.Matches | ForEach-Object { $exports += $_.Groups[1].Value; $exports += ('pg_finfo_' + $_.Groups[1].Value) } }
    }
    $exports = $exports | Sort-Object -Unique
    @('LIBRARY pg_statsinfo','EXPORTS') + @($exports | ForEach-Object { "  $_" }) |
      Set-Content -LiteralPath "$out\pg_statsinfo.def" -Encoding ascii
    & link.exe /nologo /DLL /MACHINE:X64 "/DEF:$out\pg_statsinfo.def" "/OUT:$out\pg_statsinfo.dll" @libObjs "$pg\lib\postgres.lib" "$pg\lib\libintl.lib" ws2_32.lib advapi32.lib pdh.lib psapi.lib
    if ($LASTEXITCODE -ne 0) { throw "DLL link failed ($LASTEXITCODE)" }
    Write-Host 'DLL_LINK_OK'
    & link.exe /nologo /MACHINE:X64 "/OUT:$out\pg_statsinfod.exe" @binObjs @portObjs "$pg\lib\libpq.lib" "$pg\lib\libintl.lib" ws2_32.lib advapi32.lib secur32.lib crypt32.lib wldap32.lib
    if ($LASTEXITCODE -ne 0) { throw "daemon link failed ($LASTEXITCODE)" }
    Write-Host 'DAEMON_LINK_OK'
    & link.exe /nologo /MACHINE:X64 "/OUT:$out\pg_statsinfo.exe" @repObjs @portObjs "$pg\lib\libpq.lib" "$pg\lib\libintl.lib" ws2_32.lib advapi32.lib secur32.lib crypt32.lib wldap32.lib
    if ($LASTEXITCODE -ne 0) { throw "reporter link failed ($LASTEXITCODE)" }
    Write-Host 'REPORTER_LINK_OK'
    # Windows CPU time excludes iowait. Keep the reported delta NULL, but
    # omit the absent component from both totals in the two tendency queries.
    $repo = [IO.File]::ReadAllText((Join-Path $up 'agent/bin/pg_statsrepo.sql'))
    $current = 'CASE WHEN overflow_iowait = 1 THEN cpu_iowait + 4294967296 ELSE cpu_iowait END) -'
    $previous = 'pg_catalog.lag(cpu_iowait) OVER w) AS total'
    $waitRatio = 'statsrepo.div(t.iowait, t.total)'
    foreach ($term in @($current, $previous, $waitRatio)) {
        if ([regex]::Matches($repo, [regex]::Escape($term)).Count -ne 2) { throw 'Unexpected CPU denominator SQL' }
    }
    $repo = $repo.Replace($current, 'COALESCE(CASE WHEN overflow_iowait = 1 THEN cpu_iowait + 4294967296 ELSE cpu_iowait END, 0)) -')
    $repo = $repo.Replace($previous, 'COALESCE(pg_catalog.lag(cpu_iowait) OVER w, 0)) AS total')
    # statsrepo.div returns zero on a nonpositive denominator, even for NULL input.
    $repo = $repo.Replace($waitRatio, 'CASE WHEN t.iowait IS NOT NULL THEN statsrepo.div(t.iowait, t.total) END')
    [IO.File]::WriteAllText((Join-Path $out 'pg_statsrepo.sql'), $repo)

    $ddl = [IO.File]::ReadAllText((Join-Path $up 'agent/lib/pg_statsinfo.sql.in'))
    foreach ($line in @('SET search_path = public;', 'BEGIN;', 'COMMIT;')) {
        $pattern = '(?m)^' + [regex]::Escape($line) + '\r?$'
        if ([regex]::Matches($ddl,$pattern).Count -ne 1) { throw 'Unexpected upstream SQL envelope' }
        $ddl = $ddl -creplace $pattern,''
    }
    $ddl | Set-Content (Join-Path $out 'pg_statsinfo--18.0.sql') -Encoding utf8NoBOM
    @"
default_version = '18.0'
module_pathname = '`$libdir/pg_statsinfo'
relocatable = false
superuser = true
"@ | Set-Content (Join-Path $out 'pg_statsinfo.control') -Encoding ascii
    'CREATE EXTENSION IF NOT EXISTS pg_statsinfo WITH SCHEMA public;' | Set-Content (Join-Path $out 'pg_statsinfo.sql') -Encoding ascii
    [void][IO.Directory]::CreateDirectory((Join-Path $out 'licenses'))
    [IO.File]::Copy((Join-Path $pgsrcRoot 'COPYRIGHT'), (Join-Path $out 'licenses/POSTGRESQL-COPYRIGHT'), $false)
    [ordered]@{
        pgMajor=18;upstreamCommit=$config.upstreamCommit;upstreamTag=$config.upstreamTag;upstreamDeclaredSupport=$true
        upstreamLicenseSHA256=$upLicense;postgresCopyrightSHA256=$pgLicense;postgresSourceSHA256=$srcSha
        patchSHA256=$config.patchSha256;pgConfigVersion=$version
        agentBuild=$true;daemonBuild=$true;reporterBuild=$true
    } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $out 'statsinfo-build-observation.json') -Encoding utf8NoBOM
} finally {
    # This is the fresh source directory owned by this adapter only.
    if (Test-Path -LiteralPath $srcWork) { Remove-Item -LiteralPath $srcWork -Recurse -Force }
}
