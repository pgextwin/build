[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$PgRoot,
    [Parameter(Mandatory=$true)][string]$UpstreamDir,
    [Parameter(Mandatory=$true)][string]$BuildOutputDir,
    [Parameter(Mandatory=$true)][int]$PostgreSqlMajor
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$c=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'central-input.json') -Raw | ConvertFrom-Json
function N([string]$Exe,[string[]]$Argv) {
    & $Exe @Argv 2>&1 | ForEach-Object { [regex]::Replace([string]$_, '[^\x00-\x7F]', '?') } | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "$Exe exit $LASTEXITCODE" }
}
function Digest([string]$p) { (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant() }
function Blob([string]$path,[string]$expected) {
    if ((git -C $UpstreamDir hash-object -- (Join-Path $UpstreamDir $path)).Trim() -cne $expected -or $LASTEXITCODE -ne 0) { throw "Pinned source blob mismatch: $path" }
}
if ($PostgreSqlMajor -notin $c.majors) { throw 'PG major outside the verified PG15-18 candidate range' }
if ((git -C $UpstreamDir rev-parse HEAD).Trim() -cne $c.sourceCommit -or $LASTEXITCODE -ne 0) { throw 'Wrong upstream commit' }
Blob 'Cargo.toml' $c.manifestGitBlob
Blob 'Cargo.lock' $c.lockGitBlob
Blob 'LICENSE' $c.licenseGitBlob
Blob 'pg_graphql.control' $c.controlGitBlob
$lockPath=Join-Path $UpstreamDir 'Cargo.lock'
if ((Digest $lockPath) -cne $c.lockSha256 -or @(Select-String -LiteralPath $lockPath -Pattern '^\[\[package\]\]$').Count -ne $c.lockPackages) { throw 'Fixed Cargo.lock mismatch' }
$pgConfig=Join-Path $PgRoot 'bin/pg_config.exe'
$pgVersion=(& $pgConfig --version).Trim()
$majorKey=[string]$PostgreSqlMajor
$minor=$c.pgMinor.PSObject.Properties[$majorKey].Value
if ($LASTEXITCODE -ne 0 -or $pgVersion -cne ("PostgreSQL "+$minor)) { throw 'Wrong pinned PG version' }
$rust=(& rustc --version).Trim()
if ($LASTEXITCODE -ne 0 -or $rust -notmatch ('^rustc '+[regex]::Escape($c.rust)+'\b')) { throw 'Wrong Rust toolchain' }
$pgrx=(& cargo pgrx --version | Out-String).Trim()
if ($LASTEXITCODE -ne 0 -or $pgrx -notmatch ('\b'+[regex]::Escape($c.pgrx)+'\b')) { throw 'Wrong cargo-pgrx version' }
. (Join-Path $PSScriptRoot '../../scripts/msvc-direct-build.ps1')
Initialize-MsvcEnvironment -RequiredTools @('dumpbin.exe') | Out-Host
if (-not $env:LIBCLANG_PATH) { $env:LIBCLANG_PATH=Join-Path $env:ProgramFiles 'LLVM\bin' }
if (-not (Test-Path -LiteralPath (Join-Path $env:LIBCLANG_PATH 'libclang.dll'))) { throw 'libclang missing' }
$env:Path="$(Join-Path $PgRoot 'bin');$env:Path"
$work=[IO.Directory]::CreateTempSubdirectory('pgextwin-pg-graphql-pgrx-').FullName
$out=Join-Path $work 'package'
$oldPgrx=$env:PGRX_HOME
$oldTarget=$env:CARGO_TARGET_DIR
$oldOffline=$env:CARGO_NET_OFFLINE
$env:PGRX_HOME=Join-Path $work 'pgrx'
$env:CARGO_TARGET_DIR=Join-Path $work 'target'
New-Item -ItemType Directory -Path $env:PGRX_HOME,$out | Out-Null
$feature="pg$PostgreSqlMajor"
Push-Location -LiteralPath $UpstreamDir
try {
    # The real central host provisions pgrx; candidate-specific license tools
    # must also be exact when this adapter is entered through that host.
    foreach ($tool in @(
        @{name='cargo-about';sub='about';version=$c.cargoAbout;extra=@('--features','cli')},
        @{name='cargo-deny';sub='deny';version=$c.cargoDeny;extra=@()}
    )) {
        $available=$false
        if (Get-Command ($tool.name+'.exe') -ErrorAction SilentlyContinue) {
            $outVersion=(& cargo $tool.sub --version | Out-String).Trim()
            $available=($LASTEXITCODE -eq 0 -and $outVersion -match ('\b'+[regex]::Escape($tool.version)+'\b'))
        }
        if (-not $available) {
            N cargo (@('install','--locked',$tool.name,'--version',$tool.version,'--force')+$tool.extra)
        }
        $outVersion=(& cargo $tool.sub --version | Out-String).Trim()
        if ($LASTEXITCODE -ne 0 -or $outVersion -notmatch ('\b'+[regex]::Escape($tool.version)+'\b')) { throw 'Wrong fixed license tool version' }
    }
    N cargo @('pgrx','init',"--$feature",$pgConfig,'--no-run')
    N cargo @('fetch','--locked')
    if ((Digest $lockPath) -cne $c.lockSha256) { throw 'Lock changed after fetch' }
    $env:CARGO_NET_OFFLINE='true'
    N cargo @('pgrx','package','--manifest-path','Cargo.toml','--package',$c.extension,'--pg-config',$pgConfig,'--out-dir',$out,'--target',$c.target,'--no-default-features','--features',$feature)
    if ((Digest $lockPath) -cne $c.lockSha256) { throw 'Lock changed after package' }
    $dlls=@(Get-ChildItem -LiteralPath $out -Recurse -File -Filter 'pg_graphql.dll')
    $ctls=@(Get-ChildItem -LiteralPath $out -Recurse -File -Filter 'pg_graphql.control')
    $sqls=@(Get-ChildItem -LiteralPath $out -Recurse -File -Filter 'pg_graphql--*.sql')
    if ($dlls.Count -ne 1 -or $ctls.Count -ne 1 -or $sqls.Count -ne 1 -or $sqls[0].Name -cne ('pg_graphql--'+$c.version+'.sql')) { throw 'Expected exactly one DLL, control and versioned SQL' }
    $controlText=Get-Content -LiteralPath $ctls[0].FullName -Raw
    if ($controlText -notmatch ("(?m)^\s*default_version\s*=\s*'"+[regex]::Escape($c.version)+"'\s*$")) { throw 'Control default_version mismatch' }
    $image=(& dumpbin /headers $dlls[0].FullName | Out-String)
    if ($LASTEXITCODE -ne 0 -or $image -notmatch '8664 machine [(]x64[)]') { throw 'DLL not x64' }
    New-Item -ItemType Directory -Force -Path (Join-Path $BuildOutputDir 'lib'),(Join-Path $BuildOutputDir 'share\extension') | Out-Null
    Copy-Item -LiteralPath $dlls[0].FullName -Destination (Join-Path $BuildOutputDir 'lib')
    Copy-Item -LiteralPath $ctls[0].FullName -Destination (Join-Path $BuildOutputDir 'share\extension')
    Copy-Item -LiteralPath $sqls[0].FullName -Destination (Join-Path $BuildOutputDir 'share\extension')
    # Generated K4 build-origin references must be adapter outputs.
    # Reproduce the measured dependency license closure; keep the exact supplied original in packaging.
    $env:CARGO_TARGET_DIR=$oldTarget
    $env:PGRX_HOME=$oldPgrx
    $payload=$BuildOutputDir
    $src=$UpstreamDir
    $noticeWork=Join-Path $BuildOutputDir 'notice-observation'
    New-Item -ItemType Directory -Path $noticeWork | Out-Null
 $env:CARGO_NET_OFFLINE='true'
 New-Item -ItemType Directory -Path (Join-Path $payload 'licenses') | Out-Null
 Copy-Item -LiteralPath 'LICENSE' -Destination (Join-Path $payload 'licenses\UPSTREAM-LICENSE')
 foreach ($f in @(Get-ChildItem -LiteralPath $src -File | Where-Object Name -Match '^(NOTICE|COPYRIGHT)([.]|$)')) { Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $payload 'licenses') }
 $accept=@('MIT','Apache-2.0','BSD-2-Clause','BSD-3-Clause','ISC','Zlib','Unicode-3.0','Unicode-DFS-2016','BSL-1.0','CC0-1.0','Unlicense','0BSD','MPL-2.0','PostgreSQL','OpenSSL','NCSA')
 $quoted=($accept | ForEach-Object { '"'+$_+'"' }) -join ', '
 $aboutCfg=Join-Path $noticeWork 'about.toml'
 ('accepted = ['+$quoted+"]") | Set-Content -LiteralPath $aboutCfg -Encoding utf8
 $denyCfg=Join-Path $noticeWork 'deny.toml'
 ("[licenses]"+[Environment]::NewLine+'allow = ['+$quoted+"]") | Set-Content -LiteralPath $denyCfg -Encoding utf8
 $aboutJson=Join-Path $noticeWork 'about.json'
 N cargo @('about','generate','--locked','--offline','--fail','--manifest-path','Cargo.toml','--config',$aboutCfg,'--target',$c.target,'--no-default-features','--features',$feature,'--format','json','--output-file',$aboutJson)
 N cargo @('deny','--manifest-path','Cargo.toml','--target',$c.target,'--no-default-features','--features',$feature,'--exclude-dev','--locked','--offline','--config',$denyCfg,'check','licenses')
 $about=Get-Content -Raw -LiteralPath $aboutJson | ConvertFrom-Json
 if (@($about.licenses).Count -lt 1) { throw 'license text missing' }
 $notice=Join-Path $payload 'licenses\THIRD_PARTY_NOTICES.txt'
 foreach ($lic in $about.licenses) {
  if (-not $lic.text) { throw 'empty dependency license text' }
  ($lic.id+" "+($lic.used_by | ConvertTo-Json -Depth 10 -Compress)+[Environment]::NewLine+$lic.text+[Environment]::NewLine) | Add-Content -LiteralPath $notice -Encoding utf8
 }
 # Compare content and crate identities, not absolute runner-path metadata.
 N python.exe @('-B',(Join-Path $PSScriptRoot 'compare-notice-closure.py'),(Join-Path $PSScriptRoot 'licenses/THIRD_PARTY_NOTICES.txt'),$notice)
 $notices=@{licenseTexts=@($about.licenses).Count;licenseJsonSha256=(Digest $aboutJson);noticeSha256=(Digest $notice);candidatePolicyOnly=$true}
 $metaText=(& cargo metadata --locked --offline --format-version 1 --manifest-path 'Cargo.toml' --no-default-features --features $feature --filter-platform $c.target | Out-String)
 if ($LASTEXITCODE -ne 0) { throw 'cargo metadata failed' }
 $meta=$metaText | ConvertFrom-Json
 $ids=@($meta.resolve.nodes | ForEach-Object id)
 foreach ($pkg in @($meta.packages | Where-Object { $_.id -in $ids })) {
  $dir=Split-Path -Parent $pkg.manifest_path
  foreach ($f in @(Get-ChildItem -LiteralPath $dir -File | Where-Object Name -Match '^(NOTICE|COPYRIGHT)([.]|$)')) {
   Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $payload ('licenses\'+$pkg.name+'-'+$pkg.version+'-'+$f.Name))
  }
 }
 if ((Digest (Join-Path $src 'Cargo.lock')) -cne $c.lockSha256) { throw 'lock changed after license inspection' }
    $notices | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $noticeWork 'receipt.json') -Encoding utf8NoBOM
} finally {
    Pop-Location
    $env:PGRX_HOME=$oldPgrx
    $env:CARGO_TARGET_DIR=$oldTarget
    $env:CARGO_NET_OFFLINE=$oldOffline
    Remove-Item -LiteralPath $work -Recurse -Force
}
