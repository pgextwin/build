#Requires -Version 7.0
<#
.SYNOPSIS
    Unified central Windows build, isolated adapter/smoke-test, and finalization entry point.

.DESCRIPTION
    Shared by both `.github/workflows/build-extension.yml` (central route) and
    `.github/workflows/central-extension-attested.yml` so both workflows enforce
    the exact same license verification, optional declared toolchain provisioning,
    credential-free isolated adapter execution (`central-package.py`), smoke test,
    staging, and finalization sequence.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$BuildInfraDir,

    [Parameter(Mandatory = $true)]
    [string]$SourceDir,

    [Parameter(Mandatory = $true)]
    [string]$UpstreamDir,

    [Parameter(Mandatory = $true)]
    [string]$ExtensionPath,

    [Parameter(Mandatory = $true)]
    [string]$ExtensionConfigPath,

    [Parameter(Mandatory = $true)]
    [string]$ExtensionName,

    [Parameter(Mandatory = $true)]
    [string]$UpstreamRepository,

    [Parameter(Mandatory = $true)]
    [string]$MatrixJson,

    [Parameter(Mandatory = $true)]
    [string]$PackagingRepository,

    [Parameter(Mandatory = $true)]
    [string]$BuildRepository,

    [Parameter(Mandatory = $true)]
    [string]$BuildCommit,

    [Parameter(Mandatory = $true)]
    [ValidateSet("normal", "release-attested")]
    [string]$BuildMode,

    [Parameter(Mandatory = $true)]
    [string]$ReusableWorkflow,

    [string]$BridgeStage = "",

    [string]$BridgeReceiptSha256 = "",

    [Parameter(Mandatory = $false)]
    [bool]$VerifyLicense = $true,

    [Parameter(Mandatory = $false)]
    [string]$ExpectedUpstreamCommit = "",

    [Parameter(Mandatory = $false)]
    [string]$EmbedIntentPath = "",

    [Parameter(Mandatory = $false)]
    [switch]$ValidateMetadata,

    [Parameter(Mandatory = $false)]
    [string]$VersionOutputFile = "",

    [Parameter(Mandatory = $false)]
    [string]$PinnedWinFlexArchivePath = "",

    [Parameter(Mandatory = $false)]
    [string]$PinnedPgCoreSourceArchivePath = "",

    [Parameter(Mandatory = $false)]
    [string]$PinnedCurlSourceArchivePath = "",

    [string]$Q3CControlLockPath = "",
    [string]$Q3CControlLockSha256 = "",
    [string]$Q3CFramePath = "",
    [string]$Q3CFrameSha256 = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Preserve the standalone hold unless the trusted host supplied the existing
# reviewed same-major provider stage and its receipt digest.
$dependencyExtensions = @('pgfr_record', 'pgfr_analyze', 'timeseries')
$dependencyPath = $ExtensionPath.Trim().Replace('\', '/').TrimEnd('/')
$bridgeRequired = $dependencyExtensions -contains $ExtensionName.Trim() -or $dependencyPath -match '(?:^|/)(pgfr_record|pgfr_analyze|timeseries)$'
if ($bridgeRequired) {
    if ($ExtensionName -cnotin $dependencyExtensions -or
        $dependencyPath -cne "extensions/$ExtensionName" -or
        [string]::IsNullOrWhiteSpace($BridgeStage) -or -not [IO.Path]::IsPathFullyQualified($BridgeStage) -or
        $BridgeReceiptSha256 -cnotmatch '^[a-f0-9]{64}$') {
        throw 'DEPENDENCY_RUNTIME_HOLD: reviewed bridge inputs not supplied.'
    }
    $bridgeReceiptPath = Join-Path $BridgeStage 'BRIDGE-DEPENDENCIES.json'
    if ((Get-FileHash -LiteralPath $bridgeReceiptPath -Algorithm SHA256).Hash.ToLowerInvariant() -cne $BridgeReceiptSha256) {
        throw 'DEPENDENCY_RUNTIME_HOLD: bridge receipt mismatch.'
    }
} elseif ($BridgeStage -or $BridgeReceiptSha256) {
    throw 'Bridge inputs supplied to an unrelated extension.'
}

$infraRoot = (Resolve-Path -LiteralPath $BuildInfraDir).Path
$infraScripts = Join-Path $infraRoot "scripts"
. (Join-Path $infraScripts "windows-package.ps1")

$row = ConvertFrom-Json -InputObject $MatrixJson
if (-not $VerifyLicense -or [string]::IsNullOrWhiteSpace([string]$row.upstreamCommit)) {
    throw "Central package route requires a pinned upstream commit and upstream license verification."
}
if (-not [string]::IsNullOrWhiteSpace($ExpectedUpstreamCommit) -and
    $row.upstreamCommit -cne $ExpectedUpstreamCommit) {
    throw "Upstream pin changed: expected '$ExpectedUpstreamCommit', got '$($row.upstreamCommit)'."
}

$normExtPath = $ExtensionPath.Trim().Replace('\', '/').TrimEnd('/')
if ($normExtPath.StartsWith('./')) { $normExtPath = $normExtPath.Substring(2) }
$extension = Join-Path $SourceDir $normExtPath
$build = Join-Path $extension "build"
$configFile = if ([IO.Path]::IsPathRooted($ExtensionConfigPath)) {
    $ExtensionConfigPath
} else {
    Join-Path $SourceDir $ExtensionConfigPath
}
$declaration = Get-Content -LiteralPath $configFile -Raw | ConvertFrom-Json -AsHashtable
# Bind the exact approved monitoring set to its own name/path and original PG18 slot.
if ($ExtensionName -ceq 'pg_statsinfo' -or $declaration["name"] -ceq 'pg_statsinfo' -or $normExtPath -ceq 'extensions/pg_statsinfo') {
    if ($ExtensionName -cne 'pg_statsinfo' -or $declaration["name"] -cne 'pg_statsinfo' -or
        $normExtPath -cne 'extensions/pg_statsinfo' -or [int]$row.major -ne 18 -or
        [string]$row.minor -cne '18.7' -or $row.upstreamCommit -cne 'add354cc3ad2ef9ad0cb2bca9ac0beba026c81d7' -or
        !$declaration["build"].ContainsKey("toolchain") -or
        $declaration["build"]["toolchain"]["kind"] -cne 'pg-statsinfo-pg18-local-original') {
        throw 'Invalid pg_statsinfo PG18 monitoring-set declaration'
    }
}
$localOriginalMode = ""
$declaredToolchain = ""
if ($declaration["build"] -and $declaration["build"].ContainsKey("toolchain")) {
    $declaredToolchain = [string]$declaration["build"]["toolchain"]["kind"]
}
switch -CaseSensitive ($declaredToolchain) {
    "winflexbison-local" {
        if ($ExtensionName -cne "pg_tle" -or $declaration["name"] -cne "pg_tle" -or
            $declaration["build"]["toolchain"]["version"] -cne "2.5.24") {
            throw "Local WinFlexBison intake requires the exact pg_tle toolchain declaration."
        }
        $localOriginalMode = "winflex"
    }
    "pg-hint-plan-local-original" {
        if ($ExtensionName -cne "pg_hint_plan" -or $declaration["name"] -cne "pg_hint_plan" -or
            $declaration["build"]["toolchain"]["winFlexVersion"] -cne "2.5.24" -or
            $declaration["build"]["toolchain"]["coreSourceMode"] -cne "pinned-exact-pg-config" -or
            [int]$row.major -notin @(15,16,17,18,19)) { throw "Invalid hint local-source declaration" }
        $localOriginalMode = if ([int]$row.major -ge 17) { "winflex" } else { "pg-core" }
    }
    "pg-statsinfo-pg18-local-original" {
        if ($ExtensionName -cne 'pg_statsinfo' -or $declaration["name"] -cne 'pg_statsinfo' -or
            $normExtPath -cne 'extensions/pg_statsinfo' -or [int]$row.major -ne 18 -or
            [string]$row.minor -cne '18.7' -or $declaration["build"]["toolchain"]["version"] -cne '18.7') {
            throw "Invalid pg_statsinfo pinned PostgreSQL original declaration"
        }
        $localOriginalMode = "pg-core"
    }
    "http-curl-local-original" {
        if ($ExtensionName -cne 'http' -or $declaration["name"] -cne 'http' -or
            $declaration["build"]["toolchain"]["version"] -cne '8.24.0' -or
            [int]$row.major -notin @(15,16,17,18,19)) { throw "Invalid HTTP local-source declaration" }
        $localOriginalMode = "curl"
    }
}
$provided = [ordered]@{winflex=$PinnedWinFlexArchivePath;'pg-core'=$PinnedPgCoreSourceArchivePath;curl=$PinnedCurlSourceArchivePath}
foreach ($mode in $provided.Keys) {
    $hasPath = -not [string]::IsNullOrWhiteSpace($provided[$mode])
    if ($mode -ceq $localOriginalMode) {
        if (-not $hasPath) {
            if ($declaredToolchain -ceq "winflexbison-local") { throw "HOLD_WIN_FLEX_ORIGINAL_PROVISIONING" }
            throw "HOLD_REQUIRED_LOCAL_ORIGINAL_PROVISIONING: $mode"
        }
    } elseif ($hasPath) {
        throw "An undeclared local original was supplied for this slot: $mode"
    }
}
$tokens = Get-PackageTokens $ExtensionName $UpstreamRepository $row $UpstreamDir
$work = [IO.Directory]::CreateTempSubdirectory('pgextwin-central-package-').FullName
$noticeObserve = $env:PGEXTWIN_NOTICE_OBSERVE -ceq 'true' -and $BuildMode -ceq 'normal'
if ($noticeObserve) {
    [IO.File]::Copy($configFile, (Join-Path $work 'notice-consumed-manifest.json'), $false)
    if ($declaration['adapter']) {
        [IO.File]::Copy((Join-Path $extension $declaration['adapter']['path']), (Join-Path $work 'notice-consumed-adapter.ps1'), $false)
    }
    $MatrixJson | Set-Content -LiteralPath (Join-Path $work 'notice-consumed-matrix.json') -Encoding utf8NoBOM
}

# License paths in the declaration are extension-relative. Git reads use
# repository-relative paths, then the placement map consumes verified bytes
# under the extension's license root.
foreach ($entry in $row.licenseFiles) { $entry.repositoryPath = "$normExtPath/$($entry.repositoryPath)" }
$licenses = Invoke-PackageLicenseVerification $row $SourceDir $UpstreamDir $work
foreach ($entry in $licenses.verified.licenses) {
    $entry.repositoryPath = $entry.repositoryPath.Substring($normExtPath.Length + 1)
}

# Provision declared build toolchain on the trusted host (outside the isolated
# adapter boundary) and collect explicit non-secret extra_values for adapter.ps1.
$adapterExtraEnvFile = ""
$winFlexStage = $null
$tarStage = $null
try {
if ($declaration["build"] -and $declaration["build"].ContainsKey("toolchain")) {
    $toolchain = $declaration["build"]["toolchain"]
    if ($toolchain["kind"] -ceq "pgrx") {
        . (Join-Path $infraScripts "pgrx-build.ps1")
        $rustToolchain = if ($toolchain.ContainsKey("rustToolchain")) { [string]$toolchain["rustToolchain"] } else { "" }
        $toolchainEnv = Initialize-PgrxToolchain -PgrxVersion ([string]$toolchain["pgrxVersion"]) -RustToolchain $rustToolchain
        $adapterExtraEnvFile = Join-Path $work "adapter-extra-env.json"
        $toolchainEnv | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $adapterExtraEnvFile -Encoding utf8NoBOM
    } elseif ($localOriginalMode -ceq "winflex") {
        . (Join-Path $infraScripts "winflex-local-original.ps1")
        if ($declaredToolchain -ceq "pg-hint-plan-local-original") {
            . (Join-Path $infraScripts "final-local-tar-original.ps1")
            Assert-LocalFixedOriginalPath $PinnedWinFlexArchivePath
        }
        $winFlexStage = Initialize-WinFlexLocalOriginal -OriginalArchive $PinnedWinFlexArchivePath -OwnedWorkRoot $work
        $adapterExtraEnvFile = Join-Path $work "adapter-extra-env.json"
        $winFlexStage.extra | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $adapterExtraEnvFile -Encoding utf8NoBOM
    } elseif ($localOriginalMode -cin @("pg-core","curl")) {
        . (Join-Path $infraScripts "final-local-tar-original.ps1")
        $pgSourceVersion = if ($localOriginalMode -ceq "pg-core") { [string]$row.minor } else { "" }
        $tarStage = Initialize-FinalLocalTarOriginal -OriginalArchive $provided[$localOriginalMode] -OwnedWorkRoot $work -Kind $localOriginalMode -PgVersion $pgSourceVersion
        $adapterExtraEnvFile = Join-Path $work "adapter-extra-env.json"
        $tarStage.extra | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $adapterExtraEnvFile -Encoding utf8NoBOM
    } else {
        throw "Unsupported declared build.toolchain.kind: '$($toolchain["kind"])'"
    }
}

$q3cOwned = ""
if ($ExtensionName -ceq 'q3c') {
    # Preserve the independently reviewed, same-slot identities. Never create
    # the lock or the frame here or send their contents to the artifact.
    foreach ($reviewed in @(
        @{ Path = $Q3CControlLockPath; Sha = $Q3CControlLockSha256 },
        @{ Path = $Q3CFramePath; Sha = $Q3CFrameSha256 }
    )) {
        if (-not (Test-Path -LiteralPath $reviewed.Path -PathType Leaf) -or
            $reviewed.Sha -cnotmatch '^[a-f0-9]{64}$' -or
            (Get-FileHash -LiteralPath $reviewed.Path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $reviewed.Sha) {
            throw 'Q3C existing reviewed inputs not supplied or mismatched'
        }
    }
    $q3cFrame = Get-Content -LiteralPath $Q3CFramePath -Raw | ConvertFrom-Json
    $q3cLock = Get-Content -LiteralPath $Q3CControlLockPath -Raw | ConvertFrom-Json
    if ($q3cFrame.candidate_source_head -cne $BuildCommit -or $q3cLock.candidateSourceHead -cne $BuildCommit -or
        $q3cFrame.slot_key -cne "q3c|$($row.major)") { throw 'Q3C reviewed frame/lock not for this build' }
    $q3cOwned = Join-Path $work 'q3c-same-build'
    [void][IO.Directory]::CreateDirectory($q3cOwned)
    $adapterExtraEnvFile = Join-Path $work 'adapter-extra-env.json'
    [ordered]@{
        PGEXTWIN_Q3C_CONTROL_LOCK = (Resolve-Path -LiteralPath $Q3CControlLockPath).Path
        PGEXTWIN_Q3C_CONTROL_LOCK_SHA256 = $Q3CControlLockSha256
        PGEXTWIN_Q3C_FRAME_PATH = (Resolve-Path -LiteralPath $Q3CFramePath).Path
        PGEXTWIN_Q3C_FRAME_SHA256 = $Q3CFrameSha256
        PGEXTWIN_Q3C_OWNED_ROOT = $q3cOwned
    } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $adapterExtraEnvFile -Encoding utf8NoBOM
}

$runScript = @'
import importlib
import json
import sys
from pathlib import Path

infra_scripts, extra_env_file, script, root, *args = sys.argv[1:]
sys.path.insert(0, str(Path(infra_scripts).resolve()))
package = importlib.import_module("central-package")
extra_values = None
if extra_env_file:
    extra_values = json.loads(Path(extra_env_file).read_text(encoding="utf-8"))
result = package.run_adapter_script(
    script,
    args,
    extension_root=root,
    extra_values=extra_values,
    timeout=1800,
)
sys.stdout.write(result.stdout)
sys.stderr.write(result.stderr)
sys.exit(result.returncode)
'@
$scriptFile = Join-Path $work "run-script.py"
Set-Content -LiteralPath $scriptFile -Value $runScript -Encoding utf8NoBOM

if ($declaration["adapter"]) {
    [void][IO.Directory]::CreateDirectory($build)
    python $scriptFile $infraScripts $adapterExtraEnvFile (Join-Path $extension $declaration["adapter"]["path"]) $extension `
        -PgRoot $env:PGROOT -UpstreamDir $UpstreamDir -BuildOutputDir $build -PostgreSqlMajor $row.major
    if ($LASTEXITCODE -ne 0) { throw "Central Windows adapter failed." }
}
} finally {
    if ($null -ne $winFlexStage) {
        try {
            # Post-use verification before removing only the owned temporary original.
            [void](Get-WinFlexOriginalStaticReceipt $winFlexStage.archive)
        } finally {
            try { Remove-WinFlexLocalStage $winFlexStage }
            finally {
                if ($adapterExtraEnvFile -and (Test-Path -LiteralPath $adapterExtraEnvFile)) {
                    Remove-Item -LiteralPath $adapterExtraEnvFile -Force -ErrorAction Stop
                }
            }
        }
    }
    if ($null -ne $tarStage) {
        try {
            [void](Get-FinalLocalTarReceipt -Archive $tarStage.archive -Kind $tarStage.kind -PgVersion $tarStage.pgVersion)
        } finally {
            try { Remove-FinalLocalTarStage $tarStage }
            finally {
                if ($adapterExtraEnvFile -and (Test-Path -LiteralPath $adapterExtraEnvFile)) {
                    Remove-Item -LiteralPath $adapterExtraEnvFile -Force -ErrorAction Stop
                }
            }
        }
    }
}

$map = Join-Path $work "package.json"
$declaration["packaging"]["schemaVersion"] = 1
$declaration["packaging"]["distribution"] = $declaration["build"]["distribution"]
$declaration["packaging"] | ConvertTo-Json -Depth 16 | Set-Content -LiteralPath $map -Encoding utf8NoBOM
$licensesRoot = Join-Path $licenses.stage $normExtPath
$plan = Resolve-WindowsPackage $map $extension $UpstreamDir $build $licensesRoot $licenses.verified $tokens `
    -LicenseSourceStage $licenses.sourceStage

# #651 compares this reviewed notice to the fixed upstream Git blob, not
# Windows checkout filters. Use the original blob for this exact v2.12.1
# ZIP-only README member; leave the checkout, manifest and other files intact.
if ($tokens.extensionName -ceq 'plpgsql_check' -and
    $tokens.upstreamRepository -ceq 'okbob/plpgsql_check' -and
    $tokens.upstreamCommit -ceq '12c9e748218eac6c04a5dd57b4a6974826fbbf6d') {
    $readmePlan = @($plan.files | Where-Object { $_.destination -ceq 'UPSTREAM-README.md' })
    if ($readmePlan.Count -ne 1) { throw 'Expected the existing plpgsql_check README package-map entry.' }
    $rawReadme = Join-Path $work 'plpgsql-check-readme.raw'
    $readmeScript = @'
from pathlib import Path
import subprocess
import sys

repo, commit, output = sys.argv[1:]
raw = subprocess.check_output(["git", "-C", repo, "cat-file", "blob", f"{commit}:README.md"])
Path(output).write_bytes(raw)
'@
    $readmeScriptFile = Join-Path $work 'stage-plpgsql-check-readme.py'
    Set-Content -LiteralPath $readmeScriptFile -Value $readmeScript -Encoding utf8NoBOM
    python $readmeScriptFile $UpstreamDir $tokens.upstreamCommit $rawReadme
    if ($LASTEXITCODE -ne 0) { throw 'Could not stage the pinned plpgsql_check README blob.' }
    $readmePlan[0]['source'] = $rawReadme
}
Copy-PackageFiles $plan $env:PGROOT install

if (-not $declaration["tests"]) { throw "Central packages require a declared smoke test." }
# Only reviewed provider stage paths and digest cross the credential-free smoke boundary.
$smokeExtra = ""
if ($bridgeRequired) {
    $smokeExtra = Join-Path $work 'bridge-smoke-extra.json'
    [ordered]@{
        PGEXTWIN_BRIDGE_STAGE = $BridgeStage
        PGEXTWIN_BRIDGE_RECEIPT_SHA256 = $BridgeReceiptSha256
    } | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath $smokeExtra -Encoding utf8NoBOM
}
python $scriptFile $infraScripts $smokeExtra (Join-Path $extension $declaration["tests"]["smokeTest"]) $extension `
    -PgRoot $env:PGROOT -PgPort $env:PGPORT -PostgreSqlMajor $row.major
if ($LASTEXITCODE -ne 0) { throw "Central smoke test failed." }

$stage = Join-Path $work "stage"
$licenseList = Join-Path $work "licenses.json"
Write-WindowsPackageStage $plan $stage $licenseList

if (-not [string]::IsNullOrWhiteSpace($EmbedIntentPath)) {
    $embeddedIntent = Join-Path $stage "central-signed-main-intent.json"
    if (Test-Path -LiteralPath $embeddedIntent) { throw "Package map used the reserved intent filename." }
    $embedScript = @'
import importlib
import json
import sys
from pathlib import Path

infra_scripts, src_path, dst_path = sys.argv[1:]
sys.path.insert(0, str(Path(infra_scripts).resolve()))
auth = importlib.import_module("central-signing-auth")
intent = auth.load_intent(Path(src_path))
Path(dst_path).write_text(
    json.dumps(intent, indent=2, sort_keys=True, allow_nan=False) + "\n",
    encoding="utf-8",
    newline="\n",
)
'@
    $embedScriptFile = Join-Path $work "embed-intent.py"
    Set-Content -LiteralPath $embedScriptFile -Value $embedScript -Encoding utf8NoBOM
    python $embedScriptFile $infraScripts $EmbedIntentPath $embeddedIntent
    if ($LASTEXITCODE -ne 0) { throw "Failed to validate and canonically embed central signing intent." }
}

$finalizer = Get-PackageFinalizerInputs $tokens $SourceDir $UpstreamDir $PackagingRepository `
    $BuildRepository $BuildCommit $BuildMode $ReusableWorkflow
$asset = Get-WindowsPackageAssetName $tokens
& (Join-Path $infraScripts "finalize-package.ps1") @finalizer -StageDir $stage -AssetName $asset -VerifiedLicenseList $licenseList

if ($noticeObserve) {
    # Observation only: no change to the normal build verdict or accepted inputs.
    try {
        $noticePlan = [ordered]@{}
        foreach ($item in @($plan.files | Where-Object { 'zip' -cin $_.targets -and 'install' -cnotin $_.targets })) {
            $noticePlan[$item.destination] = (Get-FileHash -LiteralPath (Join-Path $stage $item.destination) -Algorithm SHA256).Hash.ToLowerInvariant()
        }
        $noticePlanPath = Join-Path $work 'notice-plan.json'
        $noticePlan | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $noticePlanPath -Encoding utf8NoBOM
        python (Join-Path $infraScripts 'capture-notice-producer.py') capture `
            --plan $noticePlanPath --licenses $licenseList --zip "dist/$asset" `
            --manifest (Join-Path $work 'notice-consumed-manifest.json') --matrix (Join-Path $work 'notice-consumed-matrix.json') `
            --adapter (Join-Path $work 'notice-consumed-adapter.ps1') `
            --root $infraRoot --upstream $UpstreamDir --slot "$ExtensionName|$($row.major)" `
            --out (Join-Path $env:RUNNER_TEMP 'notice-observations.json')
        if ($LASTEXITCODE -ne 0) { Write-Warning 'NOTICE observation was not produced.' }
    } catch { Write-Warning "NOTICE observation unavailable: $_" }
}

if ($ExtensionName -ceq 'q3c') {
    # Copy actual finalized outputs into the same owned context as the
    # compiler checkpoint; compare their bytes against the installed DLL.
    $q3cSource = Join-Path $q3cOwned 'q3c-2.0.6-corresponding-source.zip'
    $q3cZip = Join-Path $q3cOwned $asset
    $q3cDll = Join-Path $q3cOwned 'q3c.dll'
    [IO.File]::Copy((Join-Path $build 'q3c-2.0.6-corresponding-source.zip'), $q3cSource, $false)
    [IO.File]::Copy((Resolve-Path -LiteralPath "dist/$asset").Path, $q3cZip, $false)
    [IO.File]::Copy((Join-Path $build 'q3c.dll'), $q3cDll, $false)
    $receipt = python (Join-Path $infraScripts 'q3c-source-byte-join.py') post-finalize `
        --root $infraRoot --manifest (Join-Path $extension 'corresponding-source.json') `
        --control-lock $Q3CControlLockPath --control-lock-sha $Q3CControlLockSha256 `
        --private-frame $Q3CFramePath --private-frame-sha $Q3CFrameSha256 --upstream $UpstreamDir `
        --owned-work $q3cOwned --generated-dir (Join-Path $q3cOwned 'q3c-generated') `
        --checkpoint (Join-Path $q3cOwned 'q3c-checkpoint.json') --source-zip $q3cSource `
        --final-zip $q3cZip --built-dll $q3cDll --pg-root $env:PGROOT
    if ($LASTEXITCODE -ne 0) { throw 'Q3C same-build source/DLL join failed' }
    $receipt | Set-Content -LiteralPath 'dist/q3c-source-byte-join.json' -Encoding utf8NoBOM
}

if ($ValidateMetadata) {
    python (Join-Path $infraScripts "validate-package-metadata.py") `
        --schema (Join-Path $infraRoot "schema/package-info.schema.json") `
        --zip "dist/$asset"
    if ($LASTEXITCODE -ne 0) { throw "Invalid central package metadata." }
}

if (-not [string]::IsNullOrWhiteSpace($VersionOutputFile)) {
    "version=$($tokens.version)" >> $VersionOutputFile
}
