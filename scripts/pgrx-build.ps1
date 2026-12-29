#Requires -Version 7.0
<#
.SYNOPSIS
    Shared Rust / cargo-pgrx build helpers for central Windows extensions.

.DESCRIPTION
    Provides two entry points:
      1. Initialize-PgrxToolchain: runs in the trusted workflow host (outside the
         isolated adapter) to verify/install cargo-pgrx at the declared version
         and locate RUSTUP_HOME, CARGO_HOME, and LIBCLANG_PATH, returning an
         explicit non-secret environment map for central-package.py extra_values.
      2. Invoke-PgrxBuild: runs inside an extension's isolated adapter.ps1 to
         initialize MSVC, run `cargo pgrx init` + `cargo pgrx package`, verify
         control/SQL/DLL outputs and required DLL exports, and copy artifacts to
         BuildOutputDir.
#>
Set-StrictMode -Version Latest

function Resolve-LibclangPath {
    $candidates = [Collections.Generic.List[string]]::new()
    if (-not [string]::IsNullOrWhiteSpace($env:LIBCLANG_PATH)) {
        $candidates.Add($env:LIBCLANG_PATH)
    }
    foreach ($dir in @(
        "C:\Program Files\LLVM\bin",
        "C:\Program Files (x86)\LLVM\bin",
        "C:\ProgramData\chocolatey\lib\llvm\tools\llvm\bin"
    )) {
        $candidates.Add($dir)
    }
    foreach ($vsRoot in @(
        "C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Tools\Llvm\x64\bin",
        "C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Tools\Llvm\x64\bin",
        "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\Llvm\x64\bin",
        "C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Tools\Llvm\x64\bin"
    )) {
        $candidates.Add($vsRoot)
    }

    foreach ($candidate in $candidates) {
        if (-not [string]::IsNullOrWhiteSpace($candidate) -and
            (Test-Path -LiteralPath (Join-Path $candidate "libclang.dll"))) {
            return $candidate
        }
    }
    throw "Could not locate libclang.dll for pgrx build. Checked LIBCLANG_PATH and standard LLVM/VS locations."
}

function Initialize-PgrxToolchain {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$PgrxVersion,

        [Parameter(Mandatory = $false)]
        [string]$RustToolchain = ""
    )

    if ($PgrxVersion -cnotmatch '^[0-9]+\.[0-9]+\.[0-9]+$') {
        throw "Invalid declared pgrxVersion: '$PgrxVersion'"
    }

    $cargoHome = if (-not [string]::IsNullOrWhiteSpace($env:CARGO_HOME)) {
        $env:CARGO_HOME
    } else {
        Join-Path $env:USERPROFILE ".cargo"
    }
    $rustupHome = if (-not [string]::IsNullOrWhiteSpace($env:RUSTUP_HOME)) {
        $env:RUSTUP_HOME
    } else {
        Join-Path $env:USERPROFILE ".rustup"
    }

    if (-not (Test-Path -LiteralPath $cargoHome)) {
        throw "CARGO_HOME does not exist at '$cargoHome'."
    }
    if (-not (Test-Path -LiteralPath $rustupHome)) {
        throw "RUSTUP_HOME does not exist at '$rustupHome'."
    }

    $cargoBin = Join-Path $cargoHome "bin"
    if (-not (Test-Path -LiteralPath (Join-Path $cargoBin "cargo.exe"))) {
        throw "cargo.exe not found under '$cargoBin'."
    }
    if (($env:PATH -split ';') -notcontains $cargoBin) {
        $env:PATH = "$cargoBin;$env:PATH"
    }

    if (-not [string]::IsNullOrWhiteSpace($RustToolchain)) {
        $rustupOut = & rustup toolchain install $RustToolchain --profile minimal 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "rustup toolchain install '$RustToolchain' failed: $($rustupOut -join ' ')"
        }
        $rustupOut | ForEach-Object { Write-Host $_ }
    }

    $needInstall = $true
    $pgrxExe = Join-Path $cargoBin "cargo-pgrx.exe"
    if (Test-Path -LiteralPath $pgrxExe) {
        $verOut = (& cargo pgrx --version 2>&1) -join " "
        if ($LASTEXITCODE -eq 0 -and $verOut -match ('cargo-pgrx\s+' + [regex]::Escape($PgrxVersion) + '\b')) {
            $needInstall = $false
            Write-Host "Using installed cargo-pgrx $PgrxVersion ($pgrxExe)"
        }
    }

    if ($needInstall) {
        Write-Host "Installing cargo-pgrx $PgrxVersion..."
        $cargoInstallOut = & cargo install cargo-pgrx --version $PgrxVersion --locked --force 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to install cargo-pgrx ${PgrxVersion}: $($cargoInstallOut -join ' ')"
        }
        $cargoInstallOut | ForEach-Object { Write-Host $_ }
    }

    $libclangPath = Resolve-LibclangPath
    Write-Host "Resolved pgrx toolchain: CARGO_HOME=$cargoHome RUSTUP_HOME=$rustupHome LIBCLANG_PATH=$libclangPath"

    $extra = [ordered]@{
        CARGO_HOME    = $cargoHome
        RUSTUP_HOME   = $rustupHome
        LIBCLANG_PATH = $libclangPath
    }
    if (-not [string]::IsNullOrWhiteSpace($RustToolchain)) {
        $extra["RUSTUP_TOOLCHAIN"] = $RustToolchain
    }
    return $extra
}

function Invoke-PgrxBuild {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ExtensionName,

        [Parameter(Mandatory = $true)]
        [string]$PgRoot,

        [Parameter(Mandatory = $true)]
        [string]$UpstreamDir,

        [Parameter(Mandatory = $true)]
        [string]$BuildOutputDir,

        [Parameter(Mandatory = $true)]
        [int]$PostgreSqlMajor,

        [Parameter(Mandatory = $true)]
        [string]$ExpectedVersion,

        [Parameter(Mandatory = $false)]
        [string[]]$RequiredExports = @("Pg_magic_func", "_PG_init"),

        [Parameter(Mandatory = $false)]
        [string[]]$ExtraFeatures = @(),

        [Parameter(Mandatory = $false)]
        [bool]$NoDefaultFeatures = $true,

        [Parameter(Mandatory = $false)]
        [int]$VerifySqlDeterminismRuns = 0,

        [Parameter(Mandatory = $false)]
        [scriptblock]$ValidateGeneratedSql = $null,

        [Parameter(Mandatory = $false)]
        [scriptblock]$NormalizeGeneratedSql = $null
    )

    . (Join-Path $PSScriptRoot "msvc-direct-build.ps1")
    Initialize-MsvcEnvironment

    if (-not [string]::IsNullOrWhiteSpace($env:CARGO_HOME)) {
        $cargoBin = Join-Path $env:CARGO_HOME "bin"
        if ((Test-Path -LiteralPath $cargoBin) -and (($env:PATH -split ';') -notcontains $cargoBin)) {
            $env:PATH = "$cargoBin;$env:PATH"
        }
    }

    $pgConfig = Join-Path $PgRoot "bin\pg_config.exe"
    if (-not (Test-Path -LiteralPath $pgConfig)) {
        throw "pg_config.exe not found at '$pgConfig'."
    }
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
        throw "cargo is not available on PATH inside the isolated adapter environment."
    }

    if ([string]::IsNullOrWhiteSpace($env:LIBCLANG_PATH) -or
        -not (Test-Path -LiteralPath (Join-Path $env:LIBCLANG_PATH "libclang.dll"))) {
        throw "LIBCLANG_PATH is missing or does not contain libclang.dll: '$env:LIBCLANG_PATH'"
    }

    $pgFeature = "pg$PostgreSqlMajor"
    $featureList = @($pgFeature) + @($ExtraFeatures | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    $workRoot = [IO.Directory]::CreateTempSubdirectory("pgextwin-$ExtensionName-pgrx-").FullName

    try {
        $env:PGRX_HOME = Join-Path $workRoot "pgrx-home"
        $env:CARGO_TARGET_DIR = Join-Path $workRoot "target"
        $pkgRoot = Join-Path $workRoot "package-out"
        New-Item -Path $env:PGRX_HOME -ItemType Directory -Force | Out-Null

        Push-Location -LiteralPath $UpstreamDir
        try {
            # Probe cargo-pgrx from the pinned upstream checkout (outside target-main)
            # so Cargo/rustup parent-directory config discovery never walks into source/.
            $pgrxVer = (& cargo pgrx --version 2>&1) -join " "
            if ($LASTEXITCODE -ne 0) {
                throw "cargo-pgrx is not available inside the isolated adapter environment: $pgrxVer"
            }
            Write-Host "Adapter pgrx version: $pgrxVer"

            & cargo pgrx init "--$pgFeature=$pgConfig"
            if ($LASTEXITCODE -ne 0) {
                throw "cargo pgrx init failed for $pgFeature."
            }

            $pkgArgs = @("pgrx", "package", "--pg-config", $pgConfig, "--out-dir", $pkgRoot)
            if ($NoDefaultFeatures) {
                $pkgArgs += "--no-default-features"
            }
            $pkgArgs += @("--features", ($featureList -join ","))

            & cargo @pkgArgs
            if ($LASTEXITCODE -ne 0) {
                throw "cargo pgrx package failed for $ExtensionName ($pgFeature)."
            }
        } finally {
            Pop-Location
        }

        if (-not (Test-Path -LiteralPath $pkgRoot)) {
            throw "Expected cargo pgrx package output directory not found: '$pkgRoot'"
        }

        $dllName = "$ExtensionName.dll"
        $controlName = "$ExtensionName.control"
        $sqlName = "$ExtensionName--$ExpectedVersion.sql"

        $dll = Get-ChildItem -LiteralPath $pkgRoot -Recurse -Filter $dllName -File | Select-Object -First 1
        $control = Get-ChildItem -LiteralPath $pkgRoot -Recurse -Filter $controlName -File | Select-Object -First 1
        $sql = Get-ChildItem -LiteralPath $pkgRoot -Recurse -Filter $sqlName -File | Select-Object -First 1

        if (-not $dll) { throw "Generated $dllName not found under '$pkgRoot'" }
        if (-not $control) { throw "Generated $controlName not found under '$pkgRoot'" }
        if (-not $sql) { throw "Generated $sqlName not found under '$pkgRoot'" }

        $getCanonicalLinesHash = {
            param([string]$FilePath)
            $lines = [IO.File]::ReadAllLines($FilePath, [Text.UTF8Encoding]::new($false))
            [Array]::Sort($lines, [StringComparer]::Ordinal)
            $joined = [string]::Join("`n", $lines)
            $bytes = [Text.UTF8Encoding]::new($false).GetBytes($joined)
            $sha = [Security.Cryptography.SHA256]::Create()
            try {
                return ([BitConverter]::ToString($sha.ComputeHash($bytes)) -replace '-', '').ToLowerInvariant()
            } finally {
                $sha.Dispose()
            }
        }

        if ($null -ne $NormalizeGeneratedSql) {
            & $NormalizeGeneratedSql $sql.FullName 0
        }

        if ($null -ne $ValidateGeneratedSql) {
            & $ValidateGeneratedSql $sql.FullName 0
        }

        if ($VerifySqlDeterminismRuns -gt 0) {
            $primaryRawHash = (Get-FileHash -LiteralPath $sql.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
            $primaryCanonicalHash = & $getCanonicalLinesHash $sql.FullName
            $rawMatches = 0
            Push-Location -LiteralPath $UpstreamDir
            try {
                for ($runIdx = 1; $runIdx -le $VerifySqlDeterminismRuns; $runIdx++) {
                    $repeatRoot = Join-Path $workRoot ("package-repeat-" + $runIdx)
                    $repeatArgs = @("pgrx", "package", "--pg-config", $pgConfig, "--out-dir", $repeatRoot)
                    if ($NoDefaultFeatures) {
                        $repeatArgs += "--no-default-features"
                    }
                    $repeatArgs += @("--features", ($featureList -join ","))
                    & cargo @repeatArgs
                    if ($LASTEXITCODE -ne 0) {
                        throw "Repeated SQL determinism run #$runIdx failed for $ExtensionName ($pgFeature)."
                    }
                    $repeatSql = Get-ChildItem -LiteralPath $repeatRoot -Recurse -Filter $sqlName -File | Select-Object -First 1
                    if (-not $repeatSql) {
                        throw "Repeated SQL determinism run #$runIdx did not produce $sqlName."
                    }
                    if ($null -ne $NormalizeGeneratedSql) {
                        & $NormalizeGeneratedSql $repeatSql.FullName $runIdx
                    }
                    if ($null -ne $ValidateGeneratedSql) {
                        & $ValidateGeneratedSql $repeatSql.FullName $runIdx
                    }
                    $repeatCanonicalHash = & $getCanonicalLinesHash $repeatSql.FullName
                    if ($repeatCanonicalHash -cne $primaryCanonicalHash) {
                        throw "Repeated SQL content drift detected for $ExtensionName ($pgFeature) on run #${runIdx}: expected canonical SHA256 $primaryCanonicalHash, got $repeatCanonicalHash"
                    }
                    $repeatRawHash = (Get-FileHash -LiteralPath $repeatSql.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
                    if ($repeatRawHash -ceq $primaryRawHash) {
                        $rawMatches++
                    }
                }
            } finally {
                Pop-Location
            }
            Write-Host "Verified repeated SQL generation for $ExtensionName ($pgFeature) across $($VerifySqlDeterminismRuns + 1) runs (canonical_lines_sha256=$primaryCanonicalHash, raw_byte_matches=$rawMatches/$VerifySqlDeterminismRuns)."
        }

        $controlText = Get-Content -LiteralPath $control.FullName -Raw
        if ($controlText -match '@CARGO_VERSION@') {
            throw "$controlName still contains unsubstituted @CARGO_VERSION@ placeholder."
        }
        if ($controlText -notmatch ("default_version\s*=\s*'" + [regex]::Escape($ExpectedVersion) + "'")) {
            throw "$controlName default_version does not match expected '$ExpectedVersion'."
        }

        New-Item -Path $BuildOutputDir -ItemType Directory -Force | Out-Null
        $outDll = Join-Path $BuildOutputDir $dllName
        Copy-Item -LiteralPath $dll.FullName -Destination $outDll -Force
        Copy-Item -LiteralPath $control.FullName -Destination (Join-Path $BuildOutputDir $controlName) -Force
        Copy-Item -LiteralPath $sql.FullName -Destination (Join-Path $BuildOutputDir $sqlName) -Force

        $dumpbin = Get-Command dumpbin.exe -ErrorAction SilentlyContinue
        if (-not $dumpbin) {
            throw "dumpbin.exe not found on PATH after Initialize-MsvcEnvironment."
        }
        $exports = & $dumpbin.Source /exports $outDll
        if ($LASTEXITCODE -ne 0) {
            throw "dumpbin /exports failed on $outDll."
        }
        $exportText = $exports -join "`n"
        foreach ($sym in $RequiredExports) {
            if ($exportText -notmatch [regex]::Escape($sym)) {
                throw "Expected symbol '$sym' not exported by $dllName."
            }
        }
    } finally {
        if (Test-Path -LiteralPath $workRoot) {
            Remove-Item -LiteralPath $workRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
