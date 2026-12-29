param(
  [Parameter(Mandatory)][string]$PgRoot,
  [Parameter(Mandatory)][int]$PgPort,
  [Parameter(Mandatory)][int]$PostgreSqlMajor,
  [Parameter(Mandatory)][string]$FixtureRoot
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if ($PostgreSqlMajor -notin @(15,16,17,18,19)) { throw 'Unsupported fixture major' }
$fixture=Join-Path $FixtureRoot 'functional'
New-Item -ItemType Directory -Path $fixture | Out-Null
$ready=Join-Path $fixture 'ready.json'
$stop=Join-Path $fixture 'stop'
$metrics=Join-Path $fixture 'metrics.json'
$local=Join-Path $fixture 'local.parquet'
$sqlPath=Join-Path $fixture 'fixture.sql'
$stdout=Join-Path $fixture 'sql.stdout'
$stderr=Join-Path $fixture 'sql.stderr'
$python=(Get-Command python -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
function Join-Args([string[]]$Values) {
  if (@($Values | Where-Object {$_.Contains('"')}).Count) {throw 'Unexpected quoted fixture argument'}
  return ($Values | ForEach-Object {'"' + $_ + '"'}) -join ' '
}
$http=$null
$checks=@()
$facts=$null
$fixtureStopped=$false
try {
  $httpArgs=Join-Args @('-B',(Join-Path $PSScriptRoot 'http_fixture.py'),'--ready',$ready,'--stop',$stop,'--metrics',$metrics)
  $http=Start-Process -FilePath $python -ArgumentList $httpArgs -PassThru -NoNewWindow -RedirectStandardOutput (Join-Path $fixture 'http.stdout') -RedirectStandardError (Join-Path $fixture 'http.stderr')
  $timer=[Diagnostics.Stopwatch]::StartNew()
  while (!(Test-Path -LiteralPath $ready)) {
    if ($http.HasExited -or $timer.Elapsed.TotalSeconds -gt 10) { throw 'HTTP_FIXTURE_NOT_READY' }
    Start-Sleep -Milliseconds 100
  }
  $port=(Get-Content -LiteralPath $ready -Raw | ConvertFrom-Json).port
  if ($port -isnot [long] -and $port -isnot [int]) { throw 'HTTP_FIXTURE_PORT_INVALID' }
  if ($port -lt 1 -or $port -gt 65535) { throw 'HTTP_FIXTURE_PORT_INVALID' }
  $uri="http://127.0.0.1:$port/fixture.parquet"
  $localSql=$local.Replace('\','/').Replace("'","''")
  $sql=(Get-Content -LiteralPath (Join-Path $PSScriptRoot 'fixture.sql') -Raw).Replace('__LOCAL_FILE__',$localSql).Replace('__HTTP_URI__',$uri)
  Set-Content -LiteralPath $sqlPath -Value $sql -Encoding utf8NoBOM
  $psql=Start-Process -FilePath (Join-Path $PgRoot 'bin\psql.exe') -ArgumentList (Join-Args @('-X','-h','127.0.0.1','-p',"$PgPort",'-U','postgres','-d','postgres','-v','ON_ERROR_STOP=1','-A','-t','-q','-f',$sqlPath)) -PassThru -NoNewWindow -RedirectStandardOutput $stdout -RedirectStandardError $stderr
  try {
    if (!$psql.WaitForExit(120000)) { $psql.Kill($true); $psql.WaitForExit(); throw 'FUNCTIONAL_SQL_TIMEOUT' }
    if ($psql.ExitCode -ne 0) {
      # SQL diagnostics are from the synthetic bounded fixture, not an external source.
      Get-Content -LiteralPath $stderr -Tail 25 | Out-Host
      throw "FUNCTIONAL_SQL_FAILED:$($psql.ExitCode)"
    }
  } finally { $psql.Dispose() }
  $expected=@('local-mixed-types-null-roundtrip','local-file-metadata','local-schema','local-row-groups-gzip','local-null-statistics','local-column-statistics','local-arrow-metadata','http-mixed-types-null-roundtrip','http-file-metadata','http-row-groups-snappy')
  $checks=@(Get-Content -LiteralPath $stdout | Where-Object { $_ -match '^PQ_ASSERT:' } | ForEach-Object {$_.Substring(10)})
  if ($checks.Count -ne $expected.Count -or (Compare-Object $checks $expected -CaseSensitive)) {
    throw 'FUNCTIONAL_SQL_ASSERTIONS_MISSING'
  }
  $checks | ForEach-Object { Write-Host "FUNCTIONAL_SQL_PASS $_" }
} finally {
  try {
    if ($null -ne $http) {
    try {
      if (!$http.HasExited) { New-Item -ItemType File -Path $stop | Out-Null }
      if (!$http.WaitForExit(10000)) {
        $http.Kill($true); $http.WaitForExit()
        throw 'HTTP_FIXTURE_STOP_TIMEOUT'
      }
      if ($http.ExitCode -ne 0) { throw 'HTTP_FIXTURE_EXIT_FAILURE' }
      $fixtureStopped=$true
      if (Test-Path -LiteralPath $metrics) { $facts=Get-Content -LiteralPath $metrics -Raw | ConvertFrom-Json }
    } finally { $http.Dispose() }
    }
  } finally {
    # Remove only known files created by this invocation, including on assertion failure.
    foreach ($member in @($ready,$stop,$metrics,$local,$sqlPath,$stdout,$stderr,(Join-Path $fixture 'ready.tmp'),(Join-Path $fixture 'http.stdout'),(Join-Path $fixture 'http.stderr'))) {
      if (Test-Path -LiteralPath $member -PathType Leaf) { Remove-Item -LiteralPath $member -Force }
    }
    if (@(Get-ChildItem -LiteralPath $fixture -Force).Count -ne 0) { throw 'FUNCTIONAL_SCRATCH_UNEXPECTED_MEMBER' }
    Remove-Item -LiteralPath $fixture -ErrorAction Stop
  }
}
if (!$fixtureStopped -or !$facts -or $facts.put -lt 1 -or $facts.get -lt 1 -or $facts.range -lt 1 -or
    $facts.rejected -ne 0 -or !$facts.parquetMagic -or $facts.objectBytes -lt 12 -or $facts.objectBytes -gt 1048576) {
  throw 'FUNCTIONAL_HTTP_WITNESS_MISSING'
}
[pscustomobject]@{assertions=$checks; http=$facts; fixtureProcessStopped=$fixtureStopped; fixtureScratchRemoved=(!(Test-Path -LiteralPath $fixture))}
