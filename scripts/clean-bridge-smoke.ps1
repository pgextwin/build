#Requires -Version 7.0
# The trusted host supplies a validated same-major dependency stage.
function Get-CleanBridgeReceipt {
    param([string]$Consumer, [int]$PostgreSqlMajor)
    $stage = $env:PGEXTWIN_BRIDGE_STAGE
    $expected = $env:PGEXTWIN_BRIDGE_RECEIPT_SHA256
    if ([string]::IsNullOrWhiteSpace($stage) -or -not [IO.Path]::IsPathFullyQualified($stage) -or
        $expected -cnotmatch '^[a-f0-9]{64}$') {
        throw 'DEPENDENCY_RUNTIME_HOLD: reviewed local bridge stage required.'
    }
    $path = Join-Path $stage 'BRIDGE-DEPENDENCIES.json'
    if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $expected) {
        throw 'Dependency receipt bytes differ from trusted host observation.'
    }
    $receipt = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json -AsHashtable
    $expectedNames = switch ($Consumer) {
        'pgfr_record' { @('pg_cron') }
        'pgfr_analyze' { @('pg_cron','pgfr_record') }
        'timeseries' { @('pg_cron','pg_partman') }
        default { throw 'Unexpected bridge consumer.' }
    }
    if ($receipt.consumer -cne $Consumer -or $receipt.pgMajor -ne $PostgreSqlMajor -or
        $receipt.publicationAuthorized -ne $false -or
        @($receipt.providers.Keys).Count -ne @($expectedNames).Count) { throw 'Wrong bridge receipt identity.' }
    foreach ($name in $expectedNames) {
        if (-not $receipt.providers.Contains($name)) { throw 'Wrong bridge provider roster.' }
    }
    return $receipt
}
function Install-CleanBridgeProvider {
    param([string]$Consumer, [string]$Name, [string]$PgRoot, [int]$PostgreSqlMajor,
          [Collections.Generic.List[string]]$InstalledFiles)
    $receipt = Get-CleanBridgeReceipt -Consumer $Consumer -PostgreSqlMajor $PostgreSqlMajor
    $provider = $receipt.providers[$Name]
    $native = switch ($Name) {
        'pg_cron' { 'lib/pg_cron.dll' }
        'pg_partman' { 'lib/pg_partman_bgw.dll' }
        'pgfr_record' { '' }
        default { throw 'Unexpected bridge provider.' }
    }
    $requiredCount = switch ($Name) {
        'pg_cron' { 10 }
        'pg_partman' { 104 }
        'pgfr_record' { 2 }
    }
    if ($provider.files.Count -ne $requiredCount -or
        -not $provider.files.Contains("share/extension/$Name.control") -or
        ($native -and -not $provider.files.Contains($native))) {
        throw 'Unexpected bridge provider install roster.'
    }
    foreach ($p in $provider.files.Keys) {
        $shape = '^share/extension/' + [regex]::Escape($Name) + '(?:[.]control|--[0-9A-Za-z._-]+[.]sql)$'
        if ($p -cne $native -and $p -cnotmatch $shape) { throw 'Unexpected dependency path.' }
        $source = Get-Item -LiteralPath (Join-Path (Join-Path $env:PGEXTWIN_BRIDGE_STAGE $Name) $p)
        if ($source.PSIsContainer -or ($source.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            (Get-FileHash -LiteralPath $source.FullName -Algorithm SHA256).Hash.ToLowerInvariant() -cne $provider.files[$p]) {
            throw 'Dependency source bytes differ.'
        }
        $dest = Join-Path $PgRoot $p
        if (Test-Path -LiteralPath $dest) { throw 'Dependency path exists before smoke.' }
        $InstalledFiles.Add($dest)
        Copy-Item -LiteralPath $source.FullName -Destination $dest
        if ((Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash.ToLowerInvariant() -cne $provider.files[$p]) {
            throw 'Installed dependency bytes differ.'
        }
    }
}
