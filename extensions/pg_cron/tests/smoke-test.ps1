#Requires -Version 7.0
<#
.SYNOPSIS
    Smoke test for the pg_cron Windows package.

.DESCRIPTION
    Initializes an isolated temporary PostgreSQL cluster, starts it with
    pg_cron preloaded, creates the extension, schedules a one-second job
    that inserts a row into a probe table, and polls until the row appears.
    The extension version is verified to be 1.6. The server is stopped and
    the temporary cluster removed in a finally cleanup path.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string] $PgRoot,

    [Parameter(Mandatory = $true)]
    [ValidateRange(15, 19)]
    [int] $PostgreSqlMajor,

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string] $PackageRoot
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Fail {
    param(
        [Parameter(Mandatory = $true)]
        [string] $Message
    )
    throw $Message
}

function Show-LogTail {
    param(
        [Parameter(Mandatory = $true)]
        [string] $LogPath
    )
    if (Test-Path -LiteralPath $LogPath -PathType Leaf) {
        Write-Host '--- PostgreSQL log tail ---'
        Get-Content -LiteralPath $LogPath -Tail 100
        Write-Host '--- End of PostgreSQL log tail ---'
    }
}

$binPath = Join-Path -Path $PgRoot -ChildPath 'bin'
$initdbPath = Join-Path -Path $binPath -ChildPath 'initdb.exe'
$pgCtlPath = Join-Path -Path $binPath -ChildPath 'pg_ctl.exe'
$psqlPath = Join-Path -Path $binPath -ChildPath 'psql.exe'
foreach ($toolPath in @($initdbPath, $pgCtlPath, $psqlPath)) {
    if (-not (Test-Path -LiteralPath $toolPath -PathType Leaf)) {
        Fail "Required PostgreSQL tool was not found at '$toolPath'."
    }
}

$tempRoot = Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath ('pg-cron-smoke-' + [Guid]::NewGuid().ToString('N'))
$dataDirectory = Join-Path -Path $tempRoot -ChildPath 'data'
$socketDirectory = Join-Path -Path $tempRoot -ChildPath 'sockets'
$logPath = Join-Path -Path $tempRoot -ChildPath 'server.log'
$serverStarted = $false
$jobName = 'pg-cron-smoke-probe'

$listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
$listener.Start()
$port = $listener.LocalEndpoint.Port
$listener.Stop()

try {
    New-Item -ItemType Directory -Force -Path $socketDirectory | Out-Null

    $initdbArguments = @('-D', $dataDirectory, '--no-instructions', '--auth=trust')
    & $initdbPath @initdbArguments
    if ($LASTEXITCODE -ne 0) {
        Fail "initdb failed with exit code $LASTEXITCODE."
    }

    $serverOptions = '-p ' + $port + ' -c shared_preload_libraries=pg_cron -c cron.database_name=postgres -c cron.use_background_workers=on -c max_worker_processes=20 -c listen_addresses=127.0.0.1 -k ' + $socketDirectory
    $startArguments = @('start', '-D', $dataDirectory, '-l', $logPath, '-o', $serverOptions, '-w')
    & $pgCtlPath @startArguments
    if ($LASTEXITCODE -ne 0) {
        Show-LogTail -LogPath $logPath
        Fail "pg_ctl start failed with exit code $LASTEXITCODE."
    }
    $serverStarted = $true

    $psqlBaseArguments = @('-h', '127.0.0.1', '-p', $port.ToString(), '-d', 'postgres', '-v', 'ON_ERROR_STOP=1', '-X', '-q', '-t', '-A')

    $createExtension = "CREATE EXTENSION pg_cron;"
    $createExtensionOutput = & $psqlPath @psqlBaseArguments -c $createExtension 2>&1
    if ($LASTEXITCODE -ne 0) {
        Show-LogTail -LogPath $logPath
        Fail "CREATE EXTENSION pg_cron failed: $($createExtensionOutput -join [Environment]::NewLine)"
    }

    $versionOutput = & $psqlPath @psqlBaseArguments -c "SELECT extversion FROM pg_extension WHERE extname = 'pg_cron';" 2>&1
    if ($LASTEXITCODE -ne 0) {
        Show-LogTail -LogPath $logPath
        Fail "Reading pg_extension.extversion failed: $($versionOutput -join [Environment]::NewLine)"
    }
    $extensionVersion = ($versionOutput | Out-String).Trim()
    if ($extensionVersion -ne '1.6') {
        Show-LogTail -LogPath $logPath
        Fail "pg_cron extversion is '$extensionVersion', expected '1.6'."
    }

    $createTable = 'CREATE TABLE cron_probe (id integer PRIMARY KEY);'
    $createTableOutput = & $psqlPath @psqlBaseArguments -c $createTable 2>&1
    if ($LASTEXITCODE -ne 0) {
        Show-LogTail -LogPath $logPath
        Fail "Creating the probe table failed: $($createTableOutput -join [Environment]::NewLine)"
    }

    $scheduleJob = "SELECT cron.schedule('$jobName', '1 second', 'INSERT INTO cron_probe (id) VALUES (1) ON CONFLICT (id) DO NOTHING');"
    $scheduleOutput = & $psqlPath @psqlBaseArguments -c $scheduleJob 2>&1
    if ($LASTEXITCODE -ne 0) {
        Show-LogTail -LogPath $logPath
        Fail "Scheduling the probe job failed: $($scheduleOutput -join [Environment]::NewLine)"
    }

    $rowSeen = $false
    for ($attempt = 1; $attempt -le 30; $attempt++) {
        Start-Sleep -Seconds 2
        $countOutput = & $psqlPath @psqlBaseArguments -c 'SELECT count(*) FROM cron_probe WHERE id = 1;' 2>&1
        if ($LASTEXITCODE -ne 0) {
            Show-LogTail -LogPath $logPath
            Fail "Polling the probe table failed: $($countOutput -join [Environment]::NewLine)"
        }
        $rowCount = ($countOutput | Out-String).Trim()
        if ($rowCount -eq '1') {
            $rowSeen = $true
            break
        }
    }
    if (-not $rowSeen) {
        Show-LogTail -LogPath $logPath
        Fail 'The pg_cron probe job did not insert a row within 60 seconds.'
    }

    $unscheduleJob = "SELECT cron.unschedule('$jobName');"
    $unscheduleOutput = & $psqlPath @psqlBaseArguments -c $unscheduleJob 2>&1
    if ($LASTEXITCODE -ne 0) {
        Show-LogTail -LogPath $logPath
        Fail "Unscheduling the probe job failed: $($unscheduleOutput -join [Environment]::NewLine)"
    }

    $dropTable = 'DROP TABLE cron_probe;'
    $dropTableOutput = & $psqlPath @psqlBaseArguments -c $dropTable 2>&1
    if ($LASTEXITCODE -ne 0) {
        Show-LogTail -LogPath $logPath
        Fail "Dropping the probe table failed: $($dropTableOutput -join [Environment]::NewLine)"
    }

    $dropExtension = 'DROP EXTENSION pg_cron;'
    $dropExtensionOutput = & $psqlPath @psqlBaseArguments -c $dropExtension 2>&1
    if ($LASTEXITCODE -ne 0) {
        Show-LogTail -LogPath $logPath
        Fail "DROP EXTENSION pg_cron failed: $($dropExtensionOutput -join [Environment]::NewLine)"
    }

    Write-Host 'pg_cron smoke test passed.'
}
finally {
    if ($serverStarted) {
        & $pgCtlPath stop -D $dataDirectory -m immediate 2>&1 | Out-Null
    }
    if (Test-Path -LiteralPath $tempRoot) {
        Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
