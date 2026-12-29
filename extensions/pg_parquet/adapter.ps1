#Requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PgRoot,
    [Parameter(Mandatory)][string]$UpstreamDir,
    [Parameter(Mandatory)][string]$BuildOutputDir,
    [Parameter(Mandatory)][int]$PostgreSqlMajor
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if ($PostgreSqlMajor -notin @(15,16,17,18,19)) { throw 'Unsupported PostgreSQL major' }
$inputFact=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'input.json') -Raw | ConvertFrom-Json
$pin='65c5cef62a63c67a0852352f6cf78a9837320ea3'
$source=(Resolve-Path -LiteralPath $UpstreamDir).Path
$pgConfig=Join-Path $PgRoot 'bin\pg_config.exe'
$version=(& $pgConfig --version).Trim()
if ($LASTEXITCODE -ne 0 -or $version -cne ("PostgreSQL " + (@{15='15.20';16='16.16';17='17.12';18='18.7';19='19.0'}[[int]$PostgreSqlMajor]))) { throw 'Central version mismatch' }
$actual=(& git -C $source rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $actual -cne $pin -or $inputFact.upstreamCommit -cne $pin) { throw 'Upstream pin mismatch' }
$lock=Join-Path $source 'Cargo.lock'
$expectedLock='64b64f4662053def6b2187c873b91bb64e35530f8e47b8f85a5914b15d11f351'
if ((Get-FileHash -LiteralPath $lock -Algorithm SHA256).Hash.ToLowerInvariant() -cne $expectedLock) { throw 'Pinned upstream Cargo.lock mismatch' }
$patch=Join-Path $PSScriptRoot 'windows-port.patch'
if ((Get-FileHash -LiteralPath $patch -Algorithm SHA256).Hash.ToLowerInvariant() -cne '363c8dbbb3dcf049eb31a95425c417e81003495e6efe351069ca2da3a00755bd') { throw 'Reviewed Windows port patch mismatch' }
& git -C $source apply --check --whitespace=error-all $patch
if ($LASTEXITCODE -ne 0) { throw 'Windows port patch preimage differs' }
& git -C $source apply --whitespace=error-all $patch
if ($LASTEXITCODE -ne 0) { throw 'Windows port patch apply failed' }

# The central trusted host supplies the declared pgrx toolchain through its
# existing credential-free adapter environment. No download or installer here.
. (Join-Path $PSScriptRoot '../../scripts/msvc-direct-build.ps1')
Initialize-MsvcEnvironment
if ($PostgreSqlMajor -eq 15 -and -not (Test-Path -LiteralPath (Join-Path $PgRoot 'include\server\parser\gram.h'))) {
    if ([string]::IsNullOrWhiteSpace($env:BINDGEN_EXTRA_CLANG_ARGS)) {
        $env:BINDGEN_EXTRA_CLANG_ARGS = '-DGRAMPARSE_H'
    } elseif ($env:BINDGEN_EXTRA_CLANG_ARGS -notmatch '(^|\s)-DGRAMPARSE_H(\s|$)') {
        $env:BINDGEN_EXTRA_CLANG_ARGS = "$($env:BINDGEN_EXTRA_CLANG_ARGS) -DGRAMPARSE_H"
    }

    if ([string]::IsNullOrWhiteSpace($env:CFLAGS)) {
        $env:CFLAGS = '-DGRAMPARSE_H'
    } elseif ($env:CFLAGS -notmatch '(^|\s)[-/]DGRAMPARSE_H(\s|$)') {
        $env:CFLAGS = "$($env:CFLAGS) -DGRAMPARSE_H"
    }
}

$cargoBin=Join-Path $env:CARGO_HOME 'bin'
if (($env:PATH -split ';') -notcontains $cargoBin) { $env:PATH="$cargoBin;$env:PATH" }
$cargo=Join-Path $cargoBin 'cargo.exe'
if (!(Test-Path -LiteralPath $cargo -PathType Leaf) -or
    !(Test-Path -LiteralPath (Join-Path $env:LIBCLANG_PATH 'libclang.dll') -PathType Leaf)) { throw 'Declared pgrx toolchain missing' }
$pgrxVersion=(& $cargo pgrx --version 2>&1 | Out-String).Trim()
if ($LASTEXITCODE -ne 0 -or $pgrxVersion -cnotmatch '\bcargo-pgrx\s+0\.19\.3\b') { throw 'Declared cargo-pgrx version mismatch' }

$work=[IO.Directory]::CreateTempSubdirectory('pg-parquet-central-build-').FullName
$pkg=Join-Path $work 'package'
$env:PGRX_HOME=Join-Path $work 'pgrx-home'
$env:CARGO_TARGET_DIR=Join-Path $work 'target'
try {
    New-Item -ItemType Directory -Path $env:PGRX_HOME | Out-Null
    Push-Location -LiteralPath $source
    try {
        & $cargo pgrx init "--pg${PostgreSqlMajor}=$pgConfig" | Out-Host
        if ($LASTEXITCODE -ne 0) { throw 'pgrx init failed' }
        if ($PostgreSqlMajor -eq 19) {
            & (Join-Path $PSScriptRoot 'package-pg19.ps1')
        } else {
            # pgrx 0.19.3 package.rs forwards repeatable --cargo flags to cargo
            # metadata and build; unlike install, package writes into scratch.
            & $cargo pgrx package --pg-config $pgConfig --out-dir $pkg --features "pg$PostgreSqlMajor" --no-default-features --cargo=--locked | Out-Host
            if ($LASTEXITCODE -ne 0) { throw 'Locked pgrx package failed' }
        }
    } finally { Pop-Location }
    if ((Get-FileHash -LiteralPath $lock -Algorithm SHA256).Hash.ToLowerInvariant() -cne $expectedLock) { throw 'Cargo.lock changed' }
    $lib=Join-Path $pkg 'lib'
    $ext=Join-Path $pkg 'share\extension'
    $sqlNames=@(Get-ChildItem -LiteralPath $ext -File -Filter 'pg_parquet--*.sql' | ForEach-Object Name)
    $expectedSqlNames=@('pg_parquet--0.6.2.sql')+@($inputFact.upgrades | ForEach-Object name)
    if ($expectedSqlNames.Count -ne 14 -or $sqlNames.Count -ne 14 -or (Compare-Object $expectedSqlNames $sqlNames -CaseSensitive)) { throw 'Actual SQL member roster differs' }
    foreach ($entry in $inputFact.upgrades) {
        $member=Join-Path $ext $entry.name
        $actualBlob=(& git hash-object --no-filters -- $member).Trim()
        if ($LASTEXITCODE -ne 0 -or $actualBlob -cne $entry.blob) { throw 'Upstream upgrade SQL byte mismatch' }
    }
    $control=Get-Content -LiteralPath (Join-Path $ext 'pg_parquet.control') -Raw
    if ($control -match '@CARGO_VERSION@' -or $control -notmatch "(?m)^\s*default_version\s*=\s*'0\.6\.2'\s*$") { throw 'Generated control version mismatch' }
    $dll=Join-Path $lib 'pg_parquet.dll'
    $exports=(& (Get-Command dumpbin.exe -ErrorAction Stop).Source /exports $dll | Out-String)
    if ($LASTEXITCODE -ne 0 -or $exports -notmatch '\bPg_magic_func\b' -or $exports -notmatch '\b_PG_init\b') { throw 'Required native exports missing' }
    $members=@('pg_parquet.dll','pg_parquet.control')+$expectedSqlNames
    if ($members.Count -ne 16 -or (Compare-Object $members @($inputFact.buildOutputNames) -CaseSensitive)) { throw 'Package manifest member roster differs' }
    New-Item -ItemType Directory -Force -Path $BuildOutputDir | Out-Null
    foreach ($name in $members) {
        $member=Join-Path $(if ($name -ceq 'pg_parquet.dll') {$lib} else {$ext}) $name
        if (!(Test-Path -LiteralPath $member -PathType Leaf) -or (Get-Item -LiteralPath $member).Length -eq 0) { throw 'Generated package member missing or empty' }
        Copy-Item -LiteralPath $member -Destination (Join-Path $BuildOutputDir $name)
    }
    # Owner-accepted redistribution notice preparation: observe the exact same
    # locked Windows build graph and reuse only its cached original crates.
    # Keep this distinct from the existing unsigned central package result.
    $noticeDir=Join-Path $BuildOutputDir 'notice-collection'
    $noticeReason='cargo-metadata-not-observed'
    try {
        $metadata=Join-Path $work 'notice-metadata.json'
        $tree=Join-Path $work 'notice-tree.txt'
        Push-Location -LiteralPath $source
        try {
            & $cargo metadata --format-version 1 --locked --offline --filter-platform x86_64-pc-windows-msvc --no-default-features --features "pg$PostgreSqlMajor" --color never |
                Set-Content -LiteralPath $metadata -Encoding utf8NoBOM
            if ($LASTEXITCODE -ne 0) {throw 'Locked target metadata failed'}
            $noticeReason='cargo-tree-not-observed'
            & $cargo tree --locked --offline --target x86_64-pc-windows-msvc --no-default-features --features "pg$PostgreSqlMajor" --edges normal,no-proc-macro --prefix none --format '{p}' --color never |
                Set-Content -LiteralPath $tree -Encoding utf8NoBOM
            if ($LASTEXITCODE -ne 0) {throw 'Locked target normal tree failed'}
        } finally { Pop-Location }
        $noticeReason='source-notice-collection-failed'
        & python -B (Join-Path $PSScriptRoot 'collect-redistribution-notice.py') --feature "pg$PostgreSqlMajor" --metadata $metadata --tree $tree --lock $lock --cargo-home $env:CARGO_HOME --output $noticeDir --fallback (Join-Path $PSScriptRoot 'licenses/upstream-notice-fallback.json')
        if ($LASTEXITCODE -ne 0) {throw 'Original notice collection failed'}
        if ((Get-FileHash -LiteralPath $lock -Algorithm SHA256).Hash.ToLowerInvariant() -cne $expectedLock) {throw 'NOTICE observation changed Cargo.lock'}
    } catch {
        if ((Get-FileHash -LiteralPath $lock -Algorithm SHA256).Hash.ToLowerInvariant() -cne $expectedLock) {throw 'Cargo.lock changed'}
        if (!(Test-Path -LiteralPath $noticeDir)) {New-Item -ItemType Directory -Path $noticeDir | Out-Null}
        foreach ($name in @('THIRD-PARTY-NOTICES.md','THIRD-PARTY-NOTICES.partial.md')) {
            $known=Join-Path $noticeDir $name
            if (Test-Path -LiteralPath $known -PathType Leaf) {Remove-Item -LiteralPath $known -Force}
        }
        [ordered]@{schemaVersion=1;target='x86_64-pc-windows-msvc';feature="pg$PostgreSqlMajor";lockSha256=$expectedLock;status='HOLD';reason=$noticeReason;originalTextCollectionComplete=$false;licenseAlternativesSelected=$false;permanentReferenceInstalled=$false;redistributionNoticeComplete=$false;rawSourceArchivesUploaded=$false;rawPackageUploaded=$false} |
            ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $noticeDir 'notice-collection.json') -Encoding utf8NoBOM
        Write-Host "PG_PARQUET_NOTICE_COLLECTION_HOLD $noticeReason"
    }
    # K4 origin=build compares this regenerated byte-for-byte with the
    # permanently committed reference. No partial body can become a package member.
    $notice=Join-Path $noticeDir 'THIRD-PARTY-NOTICES.md'
    if (!(Test-Path -LiteralPath $notice -PathType Leaf) -or (Get-FileHash -LiteralPath $notice -Algorithm SHA256).Hash.ToLowerInvariant() -cne 'af75f36c85469b0f787d4088f9e93aaed8752d2e3a816723d0f7a907c3fffea0') {throw 'Fixed redistribution NOTICE is unavailable or differs'}
    Copy-Item -LiteralPath $notice -Destination (Join-Path $BuildOutputDir 'THIRD-PARTY-NOTICES.md')
    Write-Host 'PG_PARQUET_CENTRAL_BUILD_PASS:16;UPGRADE_BLOBS:13;LOCK:UNCHANGED'
} finally {
    # This directory was created by this invocation and owns only its package/target/home.
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction Stop
}
