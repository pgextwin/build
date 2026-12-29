# Backport only the three PG19 root-alias casts from upstream pgrx #2524.
# Use the exact published crate from the fixed original Cargo.lock and a scratch path override.
# This does not rewrite the Cargo registry or change dependency manifests/versions.
$aliasFix = $inputFact.windowsPg19PgrxAliasBackport
$actualLockBlob = (& git hash-object --no-filters $lock).Trim()
if ($LASTEXITCODE -ne 0 -or $actualLockBlob -cne $aliasFix.crate.lockBlob) { throw 'Original Cargo.lock blob mismatch' }
& $cargo metadata --format-version 1 --locked --filter-platform x86_64-pc-windows-msvc --no-default-features --features pg19 | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'PG19 locked metadata failed' }
$archives=@(Get-ChildItem -Path (Join-Path $env:CARGO_HOME 'registry/cache/*/pgrx-pg-sys-0.19.3.crate') -File)
if ($archives.Count -ne 1) { throw 'Expected one cached pgrx-pg-sys archive' }
$crateFile=$archives[0].FullName
$pgrxCrateHash = (Get-FileHash -LiteralPath $crateFile -Algorithm SHA256).Hash.ToLowerInvariant()
if ($pgrxCrateHash -cne $aliasFix.crate.sha256) { throw 'Locked pgrx-pg-sys crate SHA mismatch' }
& tar.exe -xzf $crateFile -C $work
if ($LASTEXITCODE -ne 0) { throw 'PG19 archive extraction failed' }
$crateRoot = Join-Path $work 'pgrx-pg-sys-0.19.3'
$includeRs = Join-Path $crateRoot 'src\include.rs'
$pgrxIncludeBefore = (Get-FileHash -LiteralPath $includeRs -Algorithm SHA256).Hash.ToLowerInvariant()
$includeBlob = (& git hash-object --no-filters $includeRs).Trim()
if ($LASTEXITCODE -ne 0 -or $includeBlob -cne $aliasFix.include.preimageBlob -or $pgrxIncludeBefore -cne $aliasFix.include.preimageSha256) { throw 'pgrx include.rs preimage mismatch' }
$utf8 = [Text.UTF8Encoding]::new($false,$true)
$includeText = [IO.File]::ReadAllText($includeRs,$utf8)
$oldAliases = @(
    '        pub const BUFFER_LOCK_UNLOCK: u32 = crate::pg19::BufferLockMode::BUFFER_LOCK_UNLOCK;',
    '        pub const BUFFER_LOCK_SHARE: u32 = crate::pg19::BufferLockMode::BUFFER_LOCK_SHARE;',
    '        pub const BUFFER_LOCK_EXCLUSIVE: u32 = crate::pg19::BufferLockMode::BUFFER_LOCK_EXCLUSIVE;'
) -join "`n"
$newAliases = @(
    '        pub const BUFFER_LOCK_UNLOCK: u32 = crate::pg19::BufferLockMode::BUFFER_LOCK_UNLOCK as u32;',
    '        pub const BUFFER_LOCK_SHARE: u32 = crate::pg19::BufferLockMode::BUFFER_LOCK_SHARE as u32;',
    '        pub const BUFFER_LOCK_EXCLUSIVE: u32 =',
    '            crate::pg19::BufferLockMode::BUFFER_LOCK_EXCLUSIVE as u32;'
) -join "`n"
$firstAlias = $includeText.IndexOf($oldAliases,[StringComparison]::Ordinal)
if ($firstAlias -lt 0 -or $firstAlias -ne $includeText.LastIndexOf($oldAliases,[StringComparison]::Ordinal)) { throw 'pgrx alias preimage not unique' }
[IO.File]::WriteAllText($includeRs,$includeText.Replace($oldAliases,$newAliases),$utf8)
$pgrxIncludeAfter = (Get-FileHash -LiteralPath $includeRs -Algorithm SHA256).Hash.ToLowerInvariant()
$patchedBlob = (& git hash-object --no-filters $includeRs).Trim()
if ($LASTEXITCODE -ne 0 -or $patchedBlob -cne $aliasFix.include.postimageBlob -or $pgrxIncludeAfter -cne $aliasFix.include.postimageSha256) { throw 'pgrx include.rs postimage mismatch' }

$cargoDir=Join-Path $source '.cargo'
[IO.Directory]::CreateDirectory($cargoDir) | Out-Null
$cfg=Join-Path $cargoDir 'config.toml'
$hadConfig=Test-Path -LiteralPath $cfg
$prior=''
if ($hadConfig) {
    $original=[IO.File]::ReadAllBytes($cfg)
    $prior=[IO.File]::ReadAllText($cfg,$utf8)
}
$key='CFLAGS_x86_64-pc-windows-msvc'
$saved=[Environment]::GetEnvironmentVariable($key,'Process')
try {
    $paths=ConvertTo-Json -InputObject @($crateRoot.Replace('\','/')) -Compress
    [IO.File]::WriteAllText($cfg,"paths = $paths`n$prior",$utf8)
    [Environment]::SetEnvironmentVariable($key,"$saved /W4 /std:c11".Trim(),'Process')
    & $cargo pgrx package --pg-config $pgConfig --out-dir $pkg --features pg19 --no-default-features --cargo=--locked | Out-Host
    if ($LASTEXITCODE -ne 0) { throw 'PG19 locked pgrx package failed' }
} finally {
    [Environment]::SetEnvironmentVariable($key,$saved,'Process')
    if ($hadConfig) { [IO.File]::WriteAllBytes($cfg,$original) }
    else { Remove-Item -LiteralPath $cfg -Force }
}
