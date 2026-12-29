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
function N([string]$Exe,[string[]]$Argv) { & $Exe @Argv | Out-Host; if ($LASTEXITCODE -ne 0) { throw "$Exe exit $LASTEXITCODE" } }
function Digest($p) { (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant() }
function Blob($p,$expected) { if ((git hash-object -- $p).Trim() -cne $expected -or $LASTEXITCODE -ne 0) { throw "source blob mismatch: $p" } }
if ($PostgreSqlMajor -notin @(15,16,17,18)) { throw 'unsupported pg_jsonschema PostgreSQL major' }
$feature='pg'+$PostgreSqlMajor
$expectedPg=$c.pgVersions.PSObject.Properties[[string]$PostgreSqlMajor].Value
$pgConfig=Join-Path $PgRoot 'bin/pg_config.exe'
if ((& $pgConfig --version).Trim() -cne $expectedPg -or $LASTEXITCODE -ne 0) { throw 'wrong pinned PostgreSQL version' }
if (-not $env:CARGO_HOME) { throw 'candidate CARGO_HOME not supplied' }
$cargoBin=Join-Path $env:CARGO_HOME 'bin'
if ((Test-Path -LiteralPath $cargoBin) -and (($env:PATH -split ';') -notcontains $cargoBin)) { $env:PATH="$cargoBin;$env:PATH" }
if ((& rustc --version | Out-String).Trim() -notmatch ('^rustc '+[regex]::Escape($c.rust)+'\b') -or $LASTEXITCODE -ne 0) { throw 'wrong Rust toolchain' }
# Existing common host supplies the pinned pgrx toolchain; NOTICE tools are provisioned separately in owned scratch.
$tools=@{pgrx=$c.pgrx}
foreach ($tool in $tools.Keys) {
 $v=(& cargo $tool --version | Out-String).Trim()
 if ($LASTEXITCODE -ne 0 -or $v -notmatch ('\b'+[regex]::Escape($tools[$tool])+'\b')) { throw "wrong cargo tool: $tool" }
}
. (Join-Path $PSScriptRoot '../../scripts/msvc-direct-build.ps1')
[void](Initialize-MsvcEnvironment -RequiredTools @('dumpbin.exe'))
if (-not (Get-Command dumpbin -ErrorAction SilentlyContinue) -or -not $env:LIBCLANG_PATH -or
    -not (Test-Path -LiteralPath (Join-Path $env:LIBCLANG_PATH 'libclang.dll'))) { throw 'candidate compiler context not supplied' }
if (Test-Path -LiteralPath (Join-Path $BuildOutputDir 'Release')) { throw 'candidate Release output must be new' }
$work=[IO.Directory]::CreateTempSubdirectory('pgextwin-jsonschema-central-').FullName
$oldOffline=$env:CARGO_NET_OFFLINE
$oldPgrx=$env:PGRX_HOME
$oldTarget=$env:CARGO_TARGET_DIR
$env:PGRX_HOME=Join-Path $work 'pgrx-home'
$env:CARGO_TARGET_DIR=Join-Path $work 'target'
New-Item -ItemType Directory -Path $env:PGRX_HOME | Out-Null
Push-Location -LiteralPath $UpstreamDir
try {
 if ((git rev-parse HEAD).Trim() -cne $c.sourceCommit -or $LASTEXITCODE -ne 0) { throw 'source commit mismatch' }
 Blob 'Cargo.toml' $c.manifestBlob
 Blob 'pg_jsonschema.control' $c.controlBlob
 Blob 'LICENSE' $c.rootLicenseBlob
 Blob 'Cargo.lock' $c.lockBlob
 $lock=Digest 'Cargo.lock'
 $count=@(Select-String -LiteralPath 'Cargo.lock' -Pattern '^\[\[package\]\]$').Count
 if ($lock -cne $c.lockSha256 -or $count -ne $c.lockPackages -or (Get-Item -LiteralPath 'Cargo.lock').Length -ne $c.lockBytes) { throw 'fixed lock SHA/count/bytes mismatch' }
 N cargo @('pgrx','init',('--'+$feature),$pgConfig,'--no-run')
 N cargo @('fetch','--locked')
 if ((Digest 'Cargo.lock') -cne $lock) { throw 'lock changed after fetch' }
 $env:CARGO_NET_OFFLINE='true'
 $out=Join-Path $work 'packages'
 New-Item -ItemType Directory -Path $out | Out-Null
 # pgrx 0.16.1 package has no direct --locked switch; retain the proven locked fetch, offline build and byte-identical postcheck.
 N cargo @('pgrx','package','--manifest-path','Cargo.toml','--package','pg_jsonschema','--pg-config',$pgConfig,'--out-dir',$out,'--target','x86_64-pc-windows-msvc','--no-default-features','--features',$feature)
 if ((Digest 'Cargo.lock') -cne $lock) { throw 'lock changed after package' }
 $dlls=@(Get-ChildItem -LiteralPath $out -Recurse -File -Filter 'pg_jsonschema.dll')
 $ctls=@(Get-ChildItem -LiteralPath $out -Recurse -File -Filter 'pg_jsonschema.control')
 $sqls=@(Get-ChildItem -LiteralPath $out -Recurse -File -Filter 'pg_jsonschema--*.sql')
 if ($dlls.Count -ne 1 -or $ctls.Count -ne 1 -or $sqls.Count -ne 1 -or $sqls[0].Name -cne 'pg_jsonschema--0.3.4.sql') { throw 'fixed three-file release payload missing/ambiguous' }
 $image=(& dumpbin /headers $dlls[0].FullName | Out-String)
 if ($LASTEXITCODE -ne 0 -or $image -notmatch '8664 machine [(]x64[)]') { throw 'DLL not x64' }
 $releaseDir=Join-Path $BuildOutputDir 'Release'
 New-Item -ItemType Directory -Path $releaseDir | Out-Null
 foreach ($f in @($dlls[0],$ctls[0],$sqls[0])) {
  $destination=Join-Path $releaseDir $f.Name
  Copy-Item -LiteralPath $f.FullName -Destination $destination
  if ((Digest $destination) -cne (Digest $f.FullName)) { throw 'adapter output byte mismatch' }
 }
 # Existing target-specific NOTICE generation uses the same locked source/cache.
 # Real generated texts must subsequently match the permanently supplied K4 references.
 & (Join-Path $PSScriptRoot 'collect-notice.ps1') -UpstreamDir $UpstreamDir -OutputDir (Join-Path $BuildOutputDir 'licenses') -PostgreSqlMajor $PostgreSqlMajor -ProvisionTools -ReplayHistoricalPaths
 $result=[ordered]@{lock=@{sha256=$lock;packages=$count;bytes=$c.lockBytes;mode='upstream-lock'};adapterOutputMembers=3;adapterOutputExact=3;adapterDllX64=$true}
 # The production adapter has only the existing common four-argument entry.
 # The isolated common host serializes the actual result, rather than PowerShell table formatting.
 Write-Output ('PGEXTWIN_CENTRAL_RESULT='+($result | ConvertTo-Json -Depth 8 -Compress))
} finally {
 Pop-Location
 $env:CARGO_NET_OFFLINE=$oldOffline
 $env:PGRX_HOME=$oldPgrx
 $env:CARGO_TARGET_DIR=$oldTarget
 Remove-Item -LiteralPath $work -Recurse -Force
}
