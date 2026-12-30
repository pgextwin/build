[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$PgRoot,
    [Parameter(Mandatory = $true)][ValidateRange(1,65535)][int]$PgPort,
    [Parameter(Mandatory = $true)][ValidateSet(18)][int]$PostgreSqlMajor
)
$ErrorActionPreference = 'Stop'
$receiptPath = Join-Path $env:TEMP ('statsinfo-central-summary-' + [Guid]::NewGuid().ToString('N') + '.json')
$summaryPath = Join-Path $PSScriptRoot '../build/statsinfo-summary-result.json'
if (Test-Path -LiteralPath $summaryPath) { throw 'Summary result path is not fresh.' }
try {
    & python -B (Join-Path $PSScriptRoot 'test_summary_probe.py')
    if ($LASTEXITCODE -ne 0) { throw 'Summary probe tests failed.' }
    & python -B (Join-Path $PSScriptRoot 'summary_probe.py') --pg-root $PgRoot --major $PostgreSqlMajor --port $PgPort --receipt $receiptPath --build-observation (Join-Path $PSScriptRoot '../build/statsinfo-build-observation.json')
    $summaryExit = $LASTEXITCODE
    # Keep the bounded native fields in the fresh Build workspace so the
    # unsigned candidate receipt can distinguish placement from Summary.
    if (Test-Path -LiteralPath $receiptPath -PathType Leaf) {
        $result = Get-Content -LiteralPath $receiptPath -Raw | ConvertFrom-Json
        $metrics = $result.windowsMetrics
        if ($null -ne $metrics) {
            $metrics = $metrics | Select-Object memoryKB,initialQueue,loadStarted,loadTicks,load,cpu,measuredDevices,unavailableDevices,walResolved,iowait,maintenanceEmpty,deviceDiag
            $metrics.deviceDiag = $metrics.deviceDiag | Select-Object ioctlOk,pdhStage,pdhStatus,instances,counter,dosDeviceError,deviceNames,physicalDrives,accessDenied,invalidFunction,notSupported,missing,otherError
        }
        $bounded = [ordered]@{status=$result.status;phase=$result.phase;pgMajor=$result.pgMajor;restartPids=$result.restartPids;daemonSpawn=$result.daemonSpawn;extensionOid=$result.extensionOid;memoryVerified=$result.memoryVerified;windowsMetrics=$metrics;snapshotIds=$result.snapshotIds;sameInstance=$result.sameInstance;summarySQLRows=$result.summarySQLRows;summaryFieldsMatched=$result.summaryFieldsMatched;reporterListRowsMatched=$result.reporterListRowsMatched;reporterExit=$result.reporterExit;cleanup=$result.cleanup}
        $summaryJson = $bounded | ConvertTo-Json -Depth 5 -Compress
        [IO.File]::WriteAllText($summaryPath, $summaryJson, [Text.UTF8Encoding]::new($false))
        $summaryJson
    }
    if ($summaryExit -ne 0 -or !(Test-Path -LiteralPath $summaryPath -PathType Leaf)) { throw 'pg_statsinfo native Summary probe failed.' }
} finally {
    if (Test-Path -LiteralPath $receiptPath -PathType Leaf) { Remove-Item -LiteralPath $receiptPath -Force }
}
