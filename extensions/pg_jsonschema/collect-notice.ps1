#Requires -Version 7.0
[CmdletBinding()]
param(
 [Parameter(Mandatory=$true)][string]$UpstreamDir,
 [Parameter(Mandatory=$true)][string]$OutputDir,
 [Parameter(Mandatory=$true)][int]$PostgreSqlMajor,
 [switch]$ProvisionTools,
 [switch]$ReplayHistoricalPaths
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$c=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'central-input.json') -Raw | ConvertFrom-Json
if ($PostgreSqlMajor -notin @(15,16,17,18)) {throw 'Unsupported PostgreSQL major'}
$feature='pg'+$PostgreSqlMajor
if (-not $env:CARGO_HOME) {throw 'Missing owned or trusted CARGO_HOME'}
if (Test-Path -LiteralPath $OutputDir) {throw 'NOTICE output must be new'}
function N([string]$Exe,[string[]]$Argv) {
 & $Exe @Argv | Out-Host
 if ($LASTEXITCODE -ne 0) {throw "$Exe exit $LASTEXITCODE"}
}
function Digest($p) {(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant()}
function Blob($p,$expected) {
 if ((git hash-object -- $p).Trim() -cne $expected -or $LASTEXITCODE -ne 0) {throw 'Fixed source blob mismatch'}
}
$work=[IO.Directory]::CreateTempSubdirectory('pg-jsonschema-notice-').FullName
$oldOffline=$env:CARGO_NET_OFFLINE
$oldPath=$env:PATH
$oldTarget=$env:CARGO_TARGET_DIR
Push-Location -LiteralPath $UpstreamDir
try {
 if ((git rev-parse HEAD).Trim() -cne $c.sourceCommit -or $LASTEXITCODE -ne 0) {throw 'Fixed upstream source commit mismatch'}
 Blob 'Cargo.toml' $c.manifestBlob
 Blob 'Cargo.lock' $c.lockBlob
 Blob 'LICENSE' $c.rootLicenseBlob
 $lock=Digest 'Cargo.lock'
 if ($lock -cne $c.lockSha256 -or (Get-Item -LiteralPath 'Cargo.lock').Length -ne $c.lockBytes -or @(Select-String -LiteralPath 'Cargo.lock' -Pattern '^\[\[package\]\]$').Count -ne 269) {throw 'Fixed Cargo.lock identity differs'}
 if ((& rustc --version | Out-String).Trim() -notmatch ('^rustc '+[regex]::Escape($c.rust)+'\b') -or $LASTEXITCODE -ne 0) {throw 'Wrong pinned Rust version'}
 if ($ProvisionTools) {
  # Same locked, fixed-version tools as the successful historical probe.
  # A separately owned tool installation root is removed after use.
  $env:CARGO_NET_OFFLINE=$null
  $toolRoot=Join-Path $work 'tools'
  $env:CARGO_TARGET_DIR=Join-Path $work 'tool-target'
  N cargo @('install','--locked','--root',$toolRoot,'cargo-about','--version',$c.cargoAbout,'--features','cli')
  N cargo @('install','--locked','--root',$toolRoot,'cargo-deny','--version',$c.cargoDeny)
  $env:PATH="$(Join-Path $toolRoot 'bin');$env:PATH"
 }
 foreach ($item in @(@{name='about';version=$c.cargoAbout},@{name='deny';version=$c.cargoDeny})) {
  $v=(& cargo $item.name --version | Out-String).Trim()
  if ($LASTEXITCODE -ne 0 -or $v -notmatch ('\b'+[regex]::Escape($item.version)+'\b')) {throw "Wrong fixed notice tool $($item.name)"}
 }
 $env:CARGO_NET_OFFLINE=$null
 N cargo @('fetch','--locked')
 if ((Digest 'Cargo.lock') -cne $lock) {throw 'Cargo.lock changed after fetch'}
 $env:CARGO_NET_OFFLINE='true'
 # Exact historical candidate scope and license allowlist. No new SPDX choice.
 $accept=@('MIT','MIT-0','Apache-2.0','BSD-2-Clause','BSD-3-Clause','ISC','Zlib','Unicode-3.0','Unicode-DFS-2016','BSL-1.0','CC0-1.0','Unlicense','0BSD','MPL-2.0','PostgreSQL','OpenSSL','NCSA')
 $quoted=($accept | ForEach-Object { '"'+$_+'"' }) -join ', '
 $aboutCfg=Join-Path $work 'about.toml'
 ('accepted = ['+$quoted+"]") | Set-Content -LiteralPath $aboutCfg -Encoding utf8
 $denyCfg=Join-Path $work 'deny.toml'
 ("[licenses]"+[Environment]::NewLine+'allow = ['+$quoted+"]") | Set-Content -LiteralPath $denyCfg -Encoding utf8
 $aboutJson=Join-Path $work 'about.json'
 $target='x86_64-pc-windows-msvc'
 N cargo @('about','generate','--locked','--offline','--fail','--manifest-path','Cargo.toml','--config',$aboutCfg,'--target',$target,'--no-default-features','--features',$feature,'--format','json','--output-file',$aboutJson)
 N cargo @('deny','--manifest-path','Cargo.toml','--target',$target,'--no-default-features','--features',$feature,'--exclude-dev','--locked','--offline','--config',$denyCfg,'check','licenses')
 $rawAboutSha=Digest $aboutJson
 if ($ReplayHistoricalPaths) {
  # Retain the raw digest separately. Only cargo-about's known absolute
  # path fields are replayed; the original complete JSON SHA remains required.
  $replayedJson=Join-Path $work 'about-historical-paths.json'
  N python @('-B',(Join-Path $PSScriptRoot 'replay_notice_paths.py'),'--raw',$aboutJson,'--output',$replayedJson,'--source-dir',(Resolve-Path -LiteralPath $UpstreamDir).Path,'--cargo-home',(Resolve-Path -LiteralPath $env:CARGO_HOME).Path)
  $aboutJson=$replayedJson
 }
 $about=Get-Content -LiteralPath $aboutJson -Raw | ConvertFrom-Json
 $actualAboutCount=@($about.licenses).Count
 $actualAboutSha=Digest $aboutJson
 if ($actualAboutCount -ne $c.notice.licenseTexts -or $actualAboutSha -cne $c.notice.aboutJsonSha256) {
  # Bounded diagnostic only: never print the JSON or absolute package paths.
  throw "Historical about JSON bytes or count differ: count=$actualAboutCount expected=$($c.notice.licenseTexts) sha256=$actualAboutSha expected=$($c.notice.aboutJsonSha256)"
 }
 New-Item -ItemType Directory -Path $OutputDir | Out-Null
 $notice=Join-Path $OutputDir 'THIRD_PARTY_NOTICES.txt'
 foreach ($lic in $about.licenses) {
  if (-not $lic.text) {throw 'empty dependency license text'}
  ($lic.id+" "+($lic.used_by | ConvertTo-Json -Depth 10 -Compress)+[Environment]::NewLine+$lic.text+[Environment]::NewLine) | Add-Content -LiteralPath $notice -Encoding utf8
 }
 $actualAggregateSha=Digest $notice
 if ($actualAggregateSha -cne $c.notice.aggregateSha256) {
  throw "Historical aggregate NOTICE bytes differ: sha256=$actualAggregateSha expected=$($c.notice.aggregateSha256)"
 }
 # Exact digest above also prevents exposing runner-specific paths in the retained text.
 $metadata=(& cargo metadata --locked --offline --format-version 1 --manifest-path 'Cargo.toml' --no-default-features --features $feature --filter-platform $target | Out-String)
 if ($LASTEXITCODE -ne 0) {throw 'cargo metadata failed'}
 $meta=$metadata | ConvertFrom-Json
 $ids=@($meta.resolve.nodes | ForEach-Object id)
 $pins=@{}
 foreach ($pin in $c.inventory.possibleNamedPins) {$pins[$pin.name]=$pin}
 $observed=[Collections.Generic.List[object]]::new()
 foreach ($pkg in @($meta.packages | Where-Object {$_.id -in $ids})) {
  $dir=Split-Path -Parent $pkg.manifest_path
  foreach ($file in @(Get-ChildItem -LiteralPath $dir -File | Where-Object Name -Match '^(NOTICE|COPYRIGHT)([.]|$)')) {
   $name=$pkg.name+'-'+$pkg.version+'-'+$file.Name
   if (!$pins.ContainsKey($name) -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {throw 'Unexpected named notice member'}
   $pin=$pins[$name]
   if ($pin.source -cne ('registry:'+$pkg.name+'@'+$pkg.version) -or $file.Name -cne $pin.path -or $file.Length -ne $pin.bytes -or (Digest $file.FullName) -cne $pin.sha256) {throw 'Fixed named notice bytes differ'}
   $archiveName=$pkg.name+'-'+$pkg.version+'.crate'
   $cacheRoot=Join-Path $env:CARGO_HOME 'registry/cache'
   $matches=@(Get-ChildItem -LiteralPath $cacheRoot -Directory | ForEach-Object {
     $p=Join-Path $_.FullName $archiveName
     if ((Test-Path -LiteralPath $p -PathType Leaf) -and (Digest $p) -ceq $pin.archiveSha256) {$p}
   })
   if ($matches.Count -lt 1) {throw 'Locked named notice crate archive not found'}
   $dest=Join-Path $OutputDir $name
   if (Test-Path -LiteralPath $dest) {throw 'Duplicate named notice'}
   Copy-Item -LiteralPath $file.FullName -Destination $dest
   if ((Digest $dest) -cne $pin.sha256) {throw 'Named notice copy differs'}
   $observed.Add($pin)
  }
 }
 if ($observed.Count -ne ($c.priorNative.licenseMembers - 2)) {throw 'Historical named notice roster count differs'}
 $rootLicense=Join-Path $OutputDir 'UPSTREAM-LICENSE'
 Copy-Item -LiteralPath 'LICENSE' -Destination $rootLicense
 if ((Digest $rootLicense) -cne $c.rootLicenseSha256 -or (Digest 'Cargo.lock') -cne $lock) {throw 'Source license or locked graph differs'}
 $facts=[ordered]@{
  schemaVersion=1;candidateOnly=$true;noticeOnlyOrAdapter=$true;pgMajor=$PostgreSqlMajor;target=$target;feature=$feature
  sourceCommit=$c.sourceCommit;lockSha256=$lock;lockPackages=$c.lockPackages;rust=$c.rust;about=$c.cargoAbout;deny=$c.cargoDeny
  licenseTextCount=@($about.licenses).Count;rawAboutJsonSha256=$rawAboutSha;historicalPathReplay=[bool]$ReplayHistoricalPaths;aboutJsonSha256=(Digest $aboutJson);aggregateSha256=(Digest $notice)
  aggregateBytes=(Get-Item -LiteralPath $notice).Length;rootLicenseSha256=$c.rootLicenseSha256;namedNoticeCount=$observed.Count
  namedNotices=@($observed.ToArray() | Sort-Object name);candidatePolicyOnly=$true;formalInclusion=$false;rawArchiveUploaded=$false;packageUploaded=$false
 }
 $facts | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath (Join-Path $OutputDir 'notice-evidence.json') -Encoding utf8NoBOM
 Write-Host "PG_JSONSCHEMA_NOTICE_PASS: $($facts.licenseTextCount) texts, $($facts.namedNoticeCount) named"
} finally {
 Pop-Location
 $env:CARGO_NET_OFFLINE=$oldOffline
 $env:PATH=$oldPath
 $env:CARGO_TARGET_DIR=$oldTarget
 Remove-Item -LiteralPath $work -Recurse -Force
}
