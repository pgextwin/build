[CmdletBinding()]
param(
 [Parameter(Mandatory=$true)][string]$PgRoot,
 [Parameter(Mandatory=$true)][string]$UpstreamDir,
 [Parameter(Mandatory=$true)][string]$BuildOutputDir,
 [Parameter(Mandatory=$true)][int]$PostgreSqlMajor
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
# adapter extracted from the successful #1874 PG18 probe; existing source and pins remain exact.
$c=Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'adapter-input.json') | ConvertFrom-Json
if ($PostgreSqlMajor -cnotin @($c.pgMajors) -or $c.architecture -cne 'x64') { throw 'Unsupported vectorscale PG major or architecture' }
$feature='pg'+$PostgreSqlMajor
# Existing invoke-central-build.ps1 precreates its empty build directory.
# Accept that exact contract, never reuse stale output or a reparse point.
if (Test-Path -LiteralPath $BuildOutputDir) {
 $dir=Get-Item -LiteralPath $BuildOutputDir -Force
 if (-not $dir.PSIsContainer -or ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
     @(Get-ChildItem -LiteralPath $BuildOutputDir -Force).Count -ne 0) { throw 'build output must be an ordinary empty directory' }
} else { $dir=New-Item -ItemType Directory -Path $BuildOutputDir }
$root=$dir.FullName
$src=(Resolve-Path -LiteralPath $UpstreamDir).Path
$pgHome=(Resolve-Path -LiteralPath $PgRoot).Path
$pgBin=Join-Path $pgHome 'bin'
$pgConfig=Join-Path $pgBin 'pg_config.exe'
if (-not (Test-Path -LiteralPath $pgConfig -PathType Leaf)) { throw 'PG SDK pg_config missing' }
$r=[ordered]@{}
function N([string]$Exe,[string[]]$Argv) {
 & $Exe @Argv | Out-Host
 if ($LASTEXITCODE -ne 0) { throw "$Exe exit $LASTEXITCODE" }
}
function Get-ProbeSha256($p) { (Get-FileHash -Algorithm SHA256 -LiteralPath $p).Hash.ToLowerInvariant() }
function Blob($p,$expected) { if ((git hash-object -- $p).Trim() -cne $expected -or $LASTEXITCODE -ne 0) { throw "source blob mismatch: $p" } }
Push-Location $src
try {
 if ((git rev-parse HEAD).Trim() -cne $c.commit -or $LASTEXITCODE -ne 0) { throw 'source commit mismatch' }
 $r.pgVersion=(& $pgConfig --version).Trim()
 if ($LASTEXITCODE -ne 0 -or $r.pgVersion -notmatch ('^PostgreSQL '+$PostgreSqlMajor+'[.]')) { throw 'PG version mismatch' }
 # Upstream distance/mod.rs and distance_x86.rs explicitly require AVX2 and FMA.
 $r.simdHost=@{processArchitecture=[System.Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture.ToString();avx2=[System.Runtime.Intrinsics.X86.Avx2]::IsSupported;fma=[System.Runtime.Intrinsics.X86.Fma]::IsSupported;unsupportedHostExecuted=$false}
 if ($r.simdHost.processArchitecture -cne 'X64' -or -not $r.simdHost.avx2 -or -not $r.simdHost.fma) { throw 'upstream-required x64 AVX2/FMA unavailable in runner' }
 # The common host intentionally does not inherit the parent's VS dev environment.
 . (Join-Path $PSScriptRoot '../../scripts/msvc-direct-build.ps1')
 [void](Initialize-MsvcEnvironment -RequiredTools @('dumpbin.exe'))
 $env:LIBCLANG_PATH=Join-Path $env:ProgramFiles 'LLVM\bin'
 if (-not (Test-Path (Join-Path $env:LIBCLANG_PATH 'libclang.dll'))) { throw 'libclang missing' }
 $env:Path="$pgBin;$env:Path"
 Blob 'Cargo.toml' $c.rootManifestGitBlob
 Blob $c.manifestPath $c.manifestGitBlob
 Blob $c.licensePath $c.licenseGitBlob
 Blob $c.controlPath $c.controlGitBlob
 Blob '.cargo/config.toml' '335fd839b36396b934f9d4d29073f2f6032efcbd'
 Blob 'pgvectorscale/src/access_method/distance/mod.rs' 'e4fb41054c4a649cc4eea874d72d67afc12b65ed'
 Blob 'pgvectorscale/src/access_method/distance/distance_x86.rs' '00a0dbd7f9127fdd9cdbd660877c0bd0b4cf39b9'
 # Windows PG17 pgrx bindgen relopt_kind::Type (i32) differs from bits32 (u32).
 # Only the six add_*_reloption kinds arguments observed in Run 52311425142 need conversion.
 $optionsRel='pgvectorscale/src/access_method/options.rs'
 Blob $optionsRel '9a23c392bb70b177393b80ef559aa3f12a154223'
 $optionsPath=Join-Path $src $optionsRel
 $options=[System.IO.File]::ReadAllText($optionsPath)
 $pattern='(pg_sys::add_(?:string|int|real)_reloption\(\r?\n[ \t]*)RELOPT_KIND_TSV,'
 if ([regex]::Matches($options,$pattern).Count -ne 6) { throw 'fixed reloption preimage mismatch' }
 $patchedOptions=[regex]::Replace($options,$pattern,'$1RELOPT_KIND_TSV as pg_sys::bits32,')
 if ($patchedOptions.Replace('RELOPT_KIND_TSV as pg_sys::bits32,','RELOPT_KIND_TSV,') -cne $options) { throw 'reloption patch inverse mismatch' }
 [System.IO.File]::WriteAllText($optionsPath,$patchedOptions,[System.Text.UTF8Encoding]::new($false))
 $r.windowsReloptionPatch=@{sourceBlob='9a23c392bb70b177393b80ef559aa3f12a154223';arguments=6;sha256=(Get-ProbeSha256 $optionsPath);sourceRun=52311425142}
 if ($c.lockMode -eq 'upstream-lock') { Blob 'Cargo.lock' $c.lockGitBlob }
 elseif (Test-Path Cargo.lock) { throw 'unexpected upstream lock' }
 $r.stage='toolchain'
 $env:CARGO_HOME=Join-Path $root 'cargo';$env:PGRX_HOME=Join-Path $root 'pgrx'
 New-Item -ItemType Directory -Path $env:CARGO_HOME,$env:PGRX_HOME | Out-Null
 $env:Path="$(Join-Path $env:CARGO_HOME 'bin');$env:Path"
 # The runner host provisions the pinned Rust toolchain before the isolated
 # adapter sets its own CARGO_HOME; rustup self-update requires its installed home.
 $env:RUSTUP_TOOLCHAIN=$c.tools.rust
 $r.rust=(& rustc --version).Trim()
 if ($LASTEXITCODE -ne 0 -or $r.rust -notmatch ('^rustc '+[regex]::Escape($c.tools.rust)+' \(')) { throw 'Pinned Rust toolchain unavailable inside isolated adapter' }
 N cargo @('install','--locked','cargo-pgrx','--version',$c.pgrxVersion)
 N cargo @('install','--locked','cargo-about','--version',$c.tools.cargoAbout,'--features','cli')
 N cargo @('install','--locked','cargo-deny','--version',$c.tools.cargoDeny)
 N cargo @('pgrx','init',('--pg'+$PostgreSqlMajor),$pgConfig,'--no-run')
 $r.stage='dependency-resolution'
 if ($c.lockMode -eq 'generate-and-freeze-in-run') { N cargo @('generate-lockfile') }
 $lock=Get-ProbeSha256 (Join-Path $src 'Cargo.lock');$count=@(Select-String -LiteralPath Cargo.lock -Pattern '^\[\[package\]\]$').Count
 $initialLockSha256=$lock
 $historicalBitflagsRestored=$false
 # Run52433379047 stopped here. The repeated #1859 regeneration with the
 # fixed Rust1.96.0 and upstream produced 72935B/306, with bitflags 2.13.3
 # instead of historical 2.13.2 (all other 305 identities/checksums equal).
 # Only that independently reproduced entire lock may use this exact
 # offline Cargo correction; the existing historical hash remains authority.
 if ($lock -ceq '7ec185fb4bfcefa28b01c48c7b3f6b4960348c6b3e7ef7adaa1995667d70cc91' -and
     $count -eq $c.expectedLockPackages -and (Get-Item -LiteralPath (Join-Path $src 'Cargo.lock')).Length -eq $c.expectedGeneratedLockBytes) {
  N cargo @('update','--offline','-p','bitflags@2.13.3','--precise','2.13.2')
  $lock=Get-ProbeSha256 (Join-Path $src 'Cargo.lock')
  $count=@(Select-String -LiteralPath Cargo.lock -Pattern '^\[\[package\]\]$').Count
  $historicalBitflagsRestored=$true
 }
 if ($null -ne $c.expectedLockPackages -and $count -ne $c.expectedLockPackages) { throw 'lock package count mismatch' }
 if ($lock -cne $c.expectedGeneratedLockSha256 -or (Get-Item -LiteralPath (Join-Path $src 'Cargo.lock')).Length -ne $c.expectedGeneratedLockBytes) { throw "generated lock differs from exact historical #1859 inventory: observed SHA256=$lock, packages=$count, bytes=$((Get-Item -LiteralPath (Join-Path $src 'Cargo.lock')).Length)" }
 $r.lock=@{sha256=$lock;packages=$count;bytes=(Get-Item -LiteralPath (Join-Path $src 'Cargo.lock')).Length;mode=$c.lockMode;inventoryPr=1859;historicalMatch=$true;initialSha256=$initialLockSha256;historicalBitflagsRestored=$historicalBitflagsRestored}
 Remove-Item Env:CARGO_NET_OFFLINE -ErrorAction SilentlyContinue
 N cargo @('fetch','--locked')
 $env:CARGO_NET_OFFLINE='true'
 # The fixed upstream SQL tree contains 58 aliases. Git on Windows may check out
 # symlinks as pointer strings; pgrx copies files. Materialize exact target bytes
 # in this owned checkout without claiming old-version upgrade coverage.
 $aliasReceipt=Join-Path $root 'upgrade-aliases.json'
 N python.exe @('-B',(Join-Path $PSScriptRoot 'materialize-upgrade-aliases.py'),'--source',$src,'--result',$aliasReceipt)
 $r.upgradeAliases=Get-Content -Raw -LiteralPath $aliasReceipt | ConvertFrom-Json
 $r.stage='build';$out=Join-Path $root 'packages'
 New-Item -ItemType Directory -Path $out | Out-Null
 N cargo @('pgrx','package','--manifest-path',$c.manifestPath,'--package',$c.extension,'--pg-config',$pgConfig,'--out-dir',$out,'--target',$c.target,'--no-default-features','--features',$feature)
 if ((Get-ProbeSha256 (Join-Path $src 'Cargo.lock')) -cne $lock) { throw 'lock changed' }
 $dllName=$c.extension+'-'+$c.packageVersion+'.dll'
 $dlls=@(Get-ChildItem -LiteralPath $out -Recurse -File -Filter $dllName)
 $ctls=@(Get-ChildItem -LiteralPath $out -Recurse -File -Filter ($c.extension+'.control'))
 $sqls=@(Get-ChildItem -LiteralPath $out -Recurse -File -Filter ($c.extension+'--*.sql'))
 if ($dlls.Count -ne 1 -or $ctls.Count -ne 1 -or $sqls.Count -lt 1 -or @($sqls.Name | Sort-Object -Unique).Count -ne $sqls.Count) { throw 'payload missing/ambiguous' }
 $image=(& dumpbin /headers $dlls[0].FullName | Out-String)
 if ($LASTEXITCODE -ne 0 -or $image -notmatch '8664 machine [(]x64[)]') { throw 'DLL not x64' }
 $payload=Join-Path $root 'Release'
 New-Item -ItemType Directory -Path (Join-Path $payload 'lib'),(Join-Path $payload 'share\extension'),(Join-Path $payload 'licenses') | Out-Null
 Copy-Item -LiteralPath $dlls[0].FullName -Destination (Join-Path $payload 'lib')
 Copy-Item -LiteralPath $ctls[0].FullName -Destination (Join-Path $payload 'share\extension')
 foreach ($f in $sqls) {
  if ($f.Name -cne ($c.extension+'--'+$c.packageVersion+'.sql')) {
   $fixed=Join-Path $src ('pgvectorscale/sql/'+$f.Name)
   if (-not (Test-Path -LiteralPath $fixed -PathType Leaf) -or
       (Get-ProbeSha256 $fixed) -cne (Get-ProbeSha256 $f.FullName)) { throw "Packaged update SQL differs from upstream: $($f.Name)" }
  }
  Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $payload 'share\extension')
 }
 # PG18 upstream upgrade test supports 0.9.0 only as the preceding version.
 # Confirm the exact packaged update SQL; do not claim an old binary upgrade.
 $upgradeRel='pgvectorscale/sql/vectorscale--0.9.0--0.9.1.sql'
 Blob $upgradeRel '7afc9520c46c4684284eccc90ce4ee4c78ad6ec8'
 $upgradePackaged=Join-Path $payload 'share\extension\vectorscale--0.9.0--0.9.1.sql'
 if (-not (Test-Path -LiteralPath $upgradePackaged -PathType Leaf) -or (Get-ProbeSha256 $upgradePackaged) -cne 'f6319685f750aa81d0b94a3c33d285054a11ff53340b8c71f11a8902ad719de5' -or (Get-Item -LiteralPath $upgradePackaged).Length -ne 9080) { throw 'packaged PG18 update SQL absent or differs from pinned original' }
 $r.upgrade=@{source='0.9.0';target='0.9.1';scriptBytes=9080;scriptSha256=(Get-ProbeSha256 $upgradePackaged);actualOldBinaryUpgrade=$false}
 $r.stage='licenses'
 # Both local crates inherit the fixed upstream root PostgreSQL LICENSE.
 # Make that exact file discoverable to cargo-about/deny without changing the text or manifests.
 Blob 'pgvectorscale/Cargo.toml' '214454530edf863a60a9d68734765895bd982799'
 Blob 'pgvectorscale/pgvectorscale_derive/Cargo.toml' '7887db3e7236e6626ae30863bec194aa8ba3d799'
 Blob 'LICENSE' '96649f79774026ea468940e6957955db7ab97c82'
 $rootLicenseSha=Get-ProbeSha256 (Join-Path $src 'LICENSE')
 foreach ($crateLicense in @('pgvectorscale/LICENSE','pgvectorscale/pgvectorscale_derive/LICENSE')) {
  $targetLicense=Join-Path $src $crateLicense
  if (Test-Path -LiteralPath $targetLicense) { throw 'unexpected existing crate license' }
  Copy-Item -LiteralPath (Join-Path $src 'LICENSE') -Destination $targetLicense
  if ((Get-ProbeSha256 $targetLicense) -cne $rootLicenseSha) { throw 'crate license byte mismatch' }
 }
 $r.localCrateLicenseBinding=@{sourceGitBlob='96649f79774026ea468940e6957955db7ab97c82';sha256=$rootLicenseSha;copies=2;sourceRun=52317457628}
 # The fixed root terms and #1763 classify these two local crates as PostgreSQL.
 # cargo-about's text-only matcher incorrectly returned Cornell-Lossless-JPEG (Run 52320315867).
 # Connect authoritative SPDX metadata without changing dependency sections or the frozen lock.
 foreach ($manifestRel in @('pgvectorscale/Cargo.toml','pgvectorscale/pgvectorscale_derive/Cargo.toml')) {
  $manifestPath=Join-Path $src $manifestRel
  $manifestText=[System.IO.File]::ReadAllText($manifestPath)
  $manifestPattern='(?m)^\[package\](\r?\n)'
  if ([regex]::Matches($manifestText,$manifestPattern).Count -ne 1 -or $manifestText -match '(?m)^license\s*=') { throw 'local manifest metadata preimage mismatch' }
  $metaPatched=[regex]::Replace($manifestText,$manifestPattern,'[package]$1license = "PostgreSQL"$1')
  if ([regex]::Replace($metaPatched,'(?m)^license = "PostgreSQL"\r?\n','') -cne $manifestText) { throw 'manifest metadata inverse mismatch' }
  [System.IO.File]::WriteAllText($manifestPath,$metaPatched,[System.Text.UTF8Encoding]::new($false))
 }
 if ((Get-ProbeSha256 (Join-Path $src 'Cargo.lock')) -cne $lock) { throw 'local license metadata changed the lock' }
 $r.localCrateLicenseBinding.clarificationSourceRun=52320315867
 Copy-Item -LiteralPath $c.licensePath -Destination (Join-Path $payload 'licenses\UPSTREAM-LICENSE')
 foreach ($f in @(Get-ChildItem -LiteralPath $src -File | Where-Object Name -Match '^(NOTICE|COPYRIGHT)([.]|$)')) { Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $payload 'licenses') }
 $accept=@('MIT','Apache-2.0','BSD-2-Clause','BSD-3-Clause','ISC','Zlib','Unicode-3.0','Unicode-DFS-2016','BSL-1.0','CC0-1.0','Unlicense','0BSD','MPL-2.0','PostgreSQL','OpenSSL','NCSA')
 $quoted=($accept | ForEach-Object { '"'+$_+'"' }) -join ', '
 $aboutCfg=Join-Path $root 'about.toml'
 ('accepted = ['+$quoted+"]") | Set-Content -LiteralPath $aboutCfg -Encoding utf8
 # cargo-about clarification is limited to exact copied license bytes and the two pinned local crates.
 foreach ($crate in @('vectorscale','pgvectorscale_derive')) {
  @("[$crate.clarify]",'license = "PostgreSQL"',('[['+$crate+'.clarify.files]]'),'path = "LICENSE"',('checksum = "'+$rootLicenseSha+'"')) | Add-Content -LiteralPath $aboutCfg -Encoding utf8
 }
 $denyCfg=Join-Path $root 'deny.toml'
 ("[licenses]"+[Environment]::NewLine+'allow = ['+$quoted+"]") | Set-Content -LiteralPath $denyCfg -Encoding utf8
 $aboutJson=Join-Path $root 'about.json'
 N cargo @('about','generate','--locked','--offline','--fail','--manifest-path',$c.manifestPath,'--config',$aboutCfg,'--target',$c.target,'--no-default-features','--features',$feature,'--format','json','--output-file',$aboutJson)
 N cargo @('deny','--manifest-path',$c.manifestPath,'--target',$c.target,'--no-default-features','--features',$feature,'--exclude-dev','--locked','--offline','--config',$denyCfg,'check','licenses')
 $about=Get-Content -Raw -LiteralPath $aboutJson | ConvertFrom-Json
 if (@($about.licenses).Count -lt 1) { throw 'license text missing' }
 $notice=Join-Path $payload 'licenses\THIRD_PARTY_NOTICES.txt'
 foreach ($lic in $about.licenses) {
  if (-not $lic.text) { throw 'empty dependency license text' }
  ($lic.id+" "+($lic.used_by | ConvertTo-Json -Depth 10 -Compress)+[Environment]::NewLine+$lic.text+[Environment]::NewLine) | Add-Content -LiteralPath $notice -Encoding utf8
 }
 $r.notices=@{licenseTexts=@($about.licenses).Count;licenseJsonSha256=(Get-ProbeSha256 $aboutJson);noticeSha256=(Get-ProbeSha256 $notice)}
 $fixedNotice=Join-Path $PSScriptRoot 'licenses/THIRD_PARTY_NOTICES.txt'
 if ((Get-ProbeSha256 $fixedNotice) -cne $c.persistentNoticeSha256) { throw 'Persistent aggregate byte mismatch' }
 N python.exe @('-B',(Join-Path $PSScriptRoot 'compare-notice-closure.py'),$fixedNotice,$notice)
 $metaText=(& cargo metadata --locked --offline --format-version 1 --manifest-path $c.manifestPath --no-default-features --features $feature --filter-platform $c.target | Out-String)
 if ($LASTEXITCODE -ne 0) { throw 'cargo metadata failed' }
 $meta=$metaText | ConvertFrom-Json
 $ids=@($meta.resolve.nodes | ForEach-Object id)
 foreach ($pkg in @($meta.packages | Where-Object { $_.id -in $ids })) {
  $dir=Split-Path -Parent $pkg.manifest_path
  foreach ($f in @(Get-ChildItem -LiteralPath $dir -File | Where-Object Name -Match '^(NOTICE|COPYRIGHT)([.]|$)')) {
   Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $payload ('licenses\'+$pkg.name+'-'+$pkg.version+'-'+$f.Name))
  }
 }
 $actualNamed=@(Get-ChildItem -LiteralPath (Join-Path $payload 'licenses') -File | Where-Object { $_.Name -cnotin @('UPSTREAM-LICENSE','NOTICE','THIRD_PARTY_NOTICES.txt') } | ForEach-Object Name)
 if ($actualNamed.Count -ne @($c.namedNoticeFiles).Count -or @($actualNamed | Where-Object { $_ -cnotin @($c.namedNoticeFiles) }).Count) { throw 'Named dependency notice placement differs from fixed package source' }
 if ((Get-ProbeSha256 (Join-Path $src 'Cargo.lock')) -cne $lock) { throw 'lock changed after license inspection' }
 # The public, exact same-major pgvector dependency is staged only into the
 # central runner-owned SDK used by smoke, never into the vectorscale package.
 $dep=$c.vectorDependencies.([string]$PostgreSqlMajor)
 $vZip=Join-Path $root 'vector-prerequisite.zip';$vd=Join-Path $root 'vector-prerequisite'
 Invoke-WebRequest -UseBasicParsing -Uri $dep.url -OutFile $vZip
 if ((Get-ProbeSha256 $vZip) -cne $dep.sha256 -or (Get-Item -LiteralPath $vZip).Length -ne $dep.bytes) { throw 'pgvector prerequisite digest/bytes mismatch' }
 Expand-Archive -LiteralPath $vZip -DestinationPath $vd
 $vDll=@(Get-ChildItem -LiteralPath $vd -Recurse -File -Filter vector.dll)
 $vCtl=@(Get-ChildItem -LiteralPath $vd -Recurse -File -Filter vector.control)
 $vSql=@(Get-ChildItem -LiteralPath $vd -Recurse -File -Filter 'vector--*.sql')
 if ($vDll.Count -ne 1 -or $vCtl.Count -ne 1 -or $vSql.Count -lt 1) { throw 'pgvector prerequisite incomplete' }
 Copy-Item -LiteralPath $vDll[0].FullName -Destination (Join-Path $pgHome 'lib')
 Copy-Item -LiteralPath $vCtl[0].FullName -Destination (Join-Path $pgHome 'share/extension')
 foreach ($f in $vSql) { Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $pgHome 'share/extension') }

 $r.dllName=$dllName
 $r.toolchain=@{rust=$c.tools.rust;pgrx=$c.pgrxVersion;cargoAbout=$c.tools.cargoAbout;cargoDeny=$c.tools.cargoDeny;target=$c.target}
 # Only the boundary requests a machine result; ordinary direct callers retain the object.
 return $r
} finally { Pop-Location }
