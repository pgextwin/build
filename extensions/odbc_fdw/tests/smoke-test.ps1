[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$PgRoot,

    [Parameter(Mandatory = $true)]
    [int]$PgPort,

    [Parameter(Mandatory = $true)]
    [int]$PostgreSqlMajor
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($PostgreSqlMajor -notin @(15, 16, 17, 18, 19)) {
    throw 'Only PG15-19 are allowed'
}

$config = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../extension.json') -Raw | ConvertFrom-Json
$expectedSqlVersion = [string]$config.packaging.sqlVersion
if ([string]::IsNullOrWhiteSpace($expectedSqlVersion)) {
    throw 'Untrusted odbc_fdw SQL version for functional test'
}

$bin = Join-Path $PgRoot 'bin'
$version = (& (Join-Path $bin 'pg_config.exe') --version).Trim()
if ($LASTEXITCODE -ne 0 -or $version -notmatch ('^PostgreSQL\s+' + $PostgreSqlMajor + '(?:\.|\s)')) {
    throw "Wrong PostgreSQL distribution: $version"
}

$driver = Get-OdbcDriver -Name 'ODBC Driver * for SQL Server' -Platform '64-bit' |
    Sort-Object Name -Descending | Select-Object -First 1
if (-not $driver) {
    throw 'The runner has no 64-bit Microsoft ODBC Driver for SQL Server'
}

$temp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$root = Join-Path $temp ('odbc_fdw-smoke-' + [Guid]::NewGuid().ToString('N'))
$data = Join-Path $root 'data'
$log = Join-Path $root 'server.log'
$sqlFile = Join-Path $root 'functional.sql'
$pgCtl = Join-Path $bin 'pg_ctl.exe'
$psql = Join-Path $bin 'psql.exe'
$instance = "odbc_fdw_pg$PostgreSqlMajor"

$localDbCreated = $false
$started = $false
$passed = $false
New-Item -Path $root -ItemType Directory -Force | Out-Null

function Write-LocalDbDiagnostics {
    param(
        [Parameter(Mandatory = $true)]
        [string]$InstanceName
    )

    try {
        Write-Host "----- LocalDB diagnostics [1/4]: environment ($InstanceName) -----"
        $envNames = @(
            'LOCALAPPDATA', 'USERPROFILE', 'APPDATA', 'HOME',
            'HOMEDRIVE', 'HOMEPATH', 'TEMP', 'TMP',
            'USERNAME', 'USERDOMAIN', 'COMPUTERNAME', 'PROGRAMDATA'
        )
        foreach ($name in $envNames) {
            $value = [Environment]::GetEnvironmentVariable($name)
            if ([string]::IsNullOrEmpty($value)) {
                Write-Host "$name=<unset>"
            }
            else {
                Write-Host "$name=$value"
            }
        }
    }
    catch {
        Write-Host "LocalDB diagnostics [1/4] failed: $_"
    }

    try {
        Write-Host "----- LocalDB diagnostics [2/4]: SqlLocalDB.exe info $InstanceName -----"
        $prevErrorAction = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            $infoLines = @(& SqlLocalDB.exe info $InstanceName 2>&1)
            $infoExitCode = $LASTEXITCODE
        }
        finally {
            $ErrorActionPreference = $prevErrorAction
        }
        foreach ($line in $infoLines) {
            Write-Host "$line"
        }
        Write-Host "SqlLocalDB.exe info exit code: $infoExitCode"
    }
    catch {
        Write-Host "LocalDB diagnostics [2/4] failed: $_"
    }

    try {
        Write-Host "----- LocalDB diagnostics [3/4]: instance directory & error*.log ($InstanceName) -----"
        $regDataDirectory = $null
        $regPath = 'HKCU:\SOFTWARE\Microsoft\Microsoft SQL Server\UserInstances'
        if (Test-Path -LiteralPath $regPath) {
            $matchedKey = $false
            foreach ($subkey in @(Get-ChildItem -LiteralPath $regPath -ErrorAction SilentlyContinue)) {
                $props = Get-ItemProperty -LiteralPath $subkey.PSPath -ErrorAction SilentlyContinue
                if ($null -eq $props) { continue }
                $instProp = $props.PSObject.Properties['InstanceName']
                if ($null -eq $instProp -or [string]$instProp.Value -ine $InstanceName) { continue }
                $matchedKey = $true
                $verProp = $props.PSObject.Properties['Version']
                $dataDirProp = $props.PSObject.Properties['DataDirectory']
                $verVal = if ($null -ne $verProp) { [string]$verProp.Value } else { '<unset>' }
                $dataDirVal = if ($null -ne $dataDirProp) { [string]$dataDirProp.Value } else { '' }
                $dataDirDisplay = if ([string]::IsNullOrWhiteSpace($dataDirVal)) { '<unset>' } else { $dataDirVal }
                Write-Host "Registry match: Key=$($subkey.PSChildName), Version=$verVal, DataDirectory=$dataDirDisplay"
                if (-not [string]::IsNullOrWhiteSpace($dataDirVal) -and [string]::IsNullOrWhiteSpace($regDataDirectory)) {
                    $regDataDirectory = $dataDirVal
                }
            }
            if (-not $matchedKey) {
                Write-Host "No UserInstances registry subkey matched InstanceName '$InstanceName'."
            }
        }
        else {
            Write-Host "Registry path not found: $regPath"
        }

        $candidates = [System.Collections.Generic.List[string]]::new()
        $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

        $rawCandidates = [System.Collections.Generic.List[string]]::new()
        if (-not [string]::IsNullOrWhiteSpace($regDataDirectory)) {
            $rawCandidates.Add($regDataDirectory)
        }
        $localAppData = [Environment]::GetEnvironmentVariable('LOCALAPPDATA')
        if (-not [string]::IsNullOrWhiteSpace($localAppData)) {
            $rawCandidates.Add((Join-Path $localAppData "Microsoft\Microsoft SQL Server Local DB\Instances\$InstanceName"))
        }
        $userProfile = [Environment]::GetEnvironmentVariable('USERPROFILE')
        if (-not [string]::IsNullOrWhiteSpace($userProfile)) {
            $rawCandidates.Add((Join-Path $userProfile "AppData\Local\Microsoft\Microsoft SQL Server Local DB\Instances\$InstanceName"))
        }

        foreach ($cand in $rawCandidates) {
            if (-not [string]::IsNullOrWhiteSpace($cand) -and $seen.Add($cand)) {
                $candidates.Add($cand)
            }
        }

        if ($candidates.Count -eq 0) {
            Write-Host 'No candidate LocalDB instance directories available.'
        }

        foreach ($dir in $candidates) {
            if (-not (Test-Path -LiteralPath $dir -PathType Container)) {
                Write-Host "Candidate directory not found: $dir"
                continue
            }
            Write-Host "Candidate directory found: $dir"
            $entries = @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction SilentlyContinue)
            if ($entries.Count -eq 0) {
                Write-Host '  (directory is empty)'
            }
            else {
                foreach ($entry in $entries) {
                    $sizeText = if ($entry.PSIsContainer) { '<DIR>' } else { [string]$entry.Length }
                    Write-Host ("  {0}  Length={1}  LastWriteTimeUtc={2:o}" -f $entry.Name, $sizeText, $entry.LastWriteTimeUtc)
                }
            }

            $errorLogs = @(Get-ChildItem -LiteralPath $dir -Filter 'error*.log' -File -ErrorAction SilentlyContinue)
            if ($errorLogs.Count -eq 0) {
                Write-Host "  No error*.log files found in: $dir"
            }
            else {
                foreach ($logFile in $errorLogs) {
                    try {
                        Write-Host "----- LocalDB error log: $($logFile.FullName) (tail 200) -----"
                        Get-Content -LiteralPath $logFile.FullName -Tail 200 | ForEach-Object { Write-Host $_ }
                    }
                    catch {
                        Write-Host "Failed to read $($logFile.FullName): $_"
                    }
                }
            }
        }
    }
    catch {
        Write-Host "LocalDB diagnostics [3/4] failed: $_"
    }

    try {
        Write-Host '----- LocalDB diagnostics [4/4]: Application event log (last 10m, LocalDB|SQL, top 20) -----'
        $events = @(
            Get-WinEvent -FilterHashtable @{
                LogName   = 'Application'
                StartTime = (Get-Date).AddMinutes(-10)
            } -ErrorAction SilentlyContinue |
            Where-Object { $null -ne $_.ProviderName -and $_.ProviderName -match 'LocalDB|SQL' } |
            Sort-Object TimeCreated -Descending |
            Select-Object -First 20
        )
        if ($events.Count -eq 0) {
            Write-Host 'No matching Application event log entries in the last 10 minutes.'
        }
        else {
            foreach ($ev in $events) {
                $timeText = if ($null -ne $ev.TimeCreated) { $ev.TimeCreated.ToString('o') } else { '<null>' }
                $msg = if ($null -ne $ev.Message) { ($ev.Message -replace "(\r?\n)+", ' | ').Trim() } else { '<empty>' }
                Write-Host ("[{0}] Id={1} Level={2} Provider={3} Message={4}" -f $timeText, $ev.Id, $ev.LevelDisplayName, $ev.ProviderName, $msg)
            }
        }
    }
    catch {
        Write-Host "LocalDB diagnostics [4/4] failed: $_"
    }
}

try {
    & SqlLocalDB.exe create $instance
    if ($LASTEXITCODE -ne 0) { throw 'Could not create the LocalDB instance' }
    $localDbCreated = $true
    & SqlLocalDB.exe start $instance
    if ($LASTEXITCODE -ne 0) { throw 'Could not start the LocalDB instance' }

    & (Join-Path $bin 'initdb.exe') -D $data -U postgres -A trust --encoding=UTF8 --no-locale
    if ($LASTEXITCODE -ne 0) { throw 'initdb failed' }
    & $pgCtl -D $data -l $log -o "-p $PgPort -c listen_addresses=127.0.0.1" -w start
    if ($LASTEXITCODE -ne 0) { throw 'PostgreSQL startup failed' }
    $started = $true

    $sqlBody = @'
SET statement_timeout = '30s';
SHOW server_version;
CREATE EXTENSION odbc_fdw;
CREATE SERVER ci_odbc FOREIGN DATA WRAPPER odbc_fdw
    OPTIONS (odbc_driver :'odbc_driver', odbc_server :'odbc_endpoint',
             odbc_trusted_connection 'yes', odbc_trustservercertificate 'yes',
             odbc_database 'master');
CREATE USER MAPPING FOR CURRENT_USER SERVER ci_odbc;
CREATE FOREIGN TABLE ci_odbc_rows (id integer, label text) SERVER ci_odbc
    OPTIONS (sql_query 'SELECT 1 AS id, CAST(''first'' AS varchar(16)) AS label UNION ALL SELECT 2, NULL');
DO $$
BEGIN
    IF (SELECT extversion FROM pg_extension WHERE extname = 'odbc_fdw')
        IS DISTINCT FROM '@@EXPECTED_SQL_VERSION@@' THEN
        RAISE EXCEPTION 'Expected odbc_fdw SQL version @@EXPECTED_SQL_VERSION@@';
    END IF;
    IF (SELECT array_agg(id ORDER BY id) FROM ci_odbc_rows) IS DISTINCT FROM ARRAY[1, 2]
        OR (SELECT array_agg(label ORDER BY id) FROM ci_odbc_rows)
           IS DISTINCT FROM ARRAY['first', NULL]::text[] THEN
        RAISE EXCEPTION 'ODBC scan returned unexpected rows';
    END IF;
END
$$;
'@
    $sqlBody.Replace('@@EXPECTED_SQL_VERSION@@', $expectedSqlVersion) |
        Set-Content -Path $sqlFile -Encoding utf8

    $psqlArgs = @(
        '-h', '127.0.0.1', '-p', $PgPort, '-U', 'postgres', '-d', 'postgres',
        '-X', '-w', '-v', 'ON_ERROR_STOP=1',
        '-v', "odbc_driver={$($driver.Name)}",
        '-v', "odbc_endpoint=(localdb)\$instance",
        '-f', $sqlFile
    )
    & $psql @psqlArgs
    if ($LASTEXITCODE -ne 0) { throw 'odbc_fdw LocalDB query failed' }
    $passed = $true
    Write-Host "PASS: odbc_fdw PG$PostgreSqlMajor functional smoke test"
}
catch {
    Write-LocalDbDiagnostics -InstanceName $instance
    if (Test-Path $log) {
        Write-Host '----- PostgreSQL test log -----'
        Get-Content $log -Tail 250 | ForEach-Object { Write-Host $_ }
    }
    throw
}
finally {
    try {
        if ($started -or (Test-Path (Join-Path $data 'postmaster.pid'))) {
            try { & $pgCtl -D $data -m immediate -w stop | Out-Null }
            catch { Write-Warning "Failed to stop temporary PostgreSQL: $_" }
        }
    }
    finally {
        if ($localDbCreated) {
            try {
                & SqlLocalDB.exe stop $instance -i | Out-Null
                & SqlLocalDB.exe delete $instance | Out-Null
            }
            catch { Write-Warning "Failed to clean up LocalDB instance ${instance}: $_" }
        }
        if (Test-Path $root) {
            try { Remove-Item $root -Recurse -Force }
            catch { Write-Warning "Failed to remove temporary PostgreSQL data: $_" }
        }
    }
}
