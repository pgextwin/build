[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [int]$Major,

    [Parameter(Mandatory = $true)][string]$EdbZipVersion,
    [Parameter(Mandatory = $true)][string]$EdbZipUrl,
    [Parameter(Mandatory = $true)][string]$EdbZipSha256,

    [Parameter(Mandatory = $true)]
    [int]$TestPort
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$PSNativeCommandUseErrorActionPreference = $false

# Production: fixed, reviewed EDB ZIP and independently pinned SHA.
# Reuse existing resolver's exact override-version and mandatory sidecar.
if ($TestPort -lt 1024 -or $TestPort -ge 49152) { throw 'PGPORT outside admitted static test range' }
if ($EdbZipVersion -cnotmatch ('^' + $Major + '\.[0-9]+-[1-9][0-9]*$') -or $EdbZipSha256 -cnotmatch '^[a-f0-9]{64}$') { throw 'Invalid EDB pin' }
$expectedName = "postgresql-$EdbZipVersion-windows-x64-binaries.zip"
if ($EdbZipUrl -cne "https://get.enterprisedb.com/postgresql/$expectedName") { throw 'EDB URL differs from fixed version' }
$minor = $EdbZipVersion.Split('-')[0]
$metadata = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\metadata\postgresql.json') -Raw | ConvertFrom-Json
$pin = @($metadata.postgresql | Where-Object { [int]$_.major -eq $Major })
if ($pin.Count -ne 1 -or $pin[0].supported -ne $true -or $pin[0].edbZipVersion -cne $EdbZipVersion -or $pin[0].edbZipUrl -cne $EdbZipUrl -or $pin[0].edbZipSha256 -cne $EdbZipSha256 -or $pin[0].minor -cne $minor) { throw 'PostgreSQL pin missing, unsupported, or differs from admitted metadata' }
$resolver = Join-Path $PSScriptRoot 'resolve-postgresql.ps1'
if (-not (Test-Path -LiteralPath $resolver -PathType Leaf)) {
    throw "resolve-postgresql.ps1 not found next to install-postgresql.ps1."
}

$baseTemp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$dest = Join-Path $baseTemp ("pg-auto-$Major-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $dest -Force | Out-Null
$receiptPath = Join-Path $dest 'receipt.json'

& $resolver download --override-version $EdbZipVersion --override-sha256 $EdbZipSha256 --dest-dir $dest --receipt $receiptPath
if ($LASTEXITCODE -ne 0) {
    throw "PostgreSQL PG$Major auto-resolution/download failed with exit code $LASTEXITCODE."
}
if (-not (Test-Path -LiteralPath $receiptPath -PathType Leaf)) {
    throw "Expected resolution receipt not found: $receiptPath"
}

Write-Host "=== PostgreSQL PG$Major resolution receipt ==="
Get-Content -LiteralPath $receiptPath | ForEach-Object { Write-Host $_ }

$zips = @(Get-ChildItem -LiteralPath $dest -Filter '*.zip' -File)
if ($zips.Count -ne 1) {
    throw "Expected exactly one verified EDB ZIP in $dest, found $($zips.Count)."
}

$sdkDir = Join-Path $dest 'sdk'
if ($zips[0].Name -cne $expectedName -or (Get-FileHash -LiteralPath $zips[0].FullName -Algorithm SHA256).Hash.ToLowerInvariant() -cne $EdbZipSha256) { throw 'Verified ZIP differs from fixed pin' }
Write-Host "EDB ZIP $EdbZipVersion sha256=$EdbZipSha256"
Expand-Archive -LiteralPath $zips[0].FullName -DestinationPath $sdkDir -Force
$pgRoot = Join-Path $sdkDir 'pgsql'

if (-not (Test-Path -LiteralPath (Join-Path $pgRoot 'include\server\postgres.h') -PathType Leaf)) {
    throw "PostgreSQL server headers were not found: $pgRoot\include\server\postgres.h"
}
if (-not (Test-Path -LiteralPath (Join-Path $pgRoot 'lib\postgres.lib') -PathType Leaf)) {
    throw "PostgreSQL import library was not found: $pgRoot\lib\postgres.lib"
}
foreach ($relative in @('bin\postgres.exe', 'bin\pg_config.exe', 'bin\initdb.exe',
                        'bin\pg_ctl.exe', 'bin\pg_isready.exe', 'bin\psql.exe',
                        'share\extension\plpgsql.control')) {
    if (-not (Test-Path -LiteralPath (Join-Path $pgRoot $relative) -PathType Leaf)) {
        throw "Required PostgreSQL component missing after EDB ZIP extraction: $relative"
    }
}

$postgresVer = (& (Join-Path $pgRoot 'bin\postgres.exe') -V).Trim()
if ($LASTEXITCODE -ne 0 -or $postgresVer -notmatch ('^postgres \(PostgreSQL\)\s+' + [regex]::Escape($minor) + '(?:\s|$)')) {
    throw "Unexpected postgres.exe -V output for PG${Major}: $postgresVer"
}
Write-Host "Verified binary: $postgresVer"

$version = (& (Join-Path $pgRoot 'bin\pg_config.exe') --version).Trim()
if ($LASTEXITCODE -ne 0 -or $version -notmatch ('^PostgreSQL\s+' + [regex]::Escape($minor) + '(?:\s|$)')) {
    throw "Unexpected pg_config.exe --version output for PG${Major}: $version"
}
Write-Host "Verified pg_config: $version"

"PGROOT=$pgRoot" >> $env:GITHUB_ENV
"PGPORT=$TestPort" >> $env:GITHUB_ENV
"$pgRoot\bin" >> $env:GITHUB_PATH

Write-Host "PGROOT=$pgRoot"
Write-Host "PGPORT=$TestPort"
Write-Host "Added PostgreSQL bin directory to subsequent-step PATH: $pgRoot\bin"
