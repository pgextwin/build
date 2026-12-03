# pg_ivm Windows アダプタ
#
# sraoss/pg_ivm v1.17（コミット 678c37861080aa221b859cefaca98725646dbf7c）を
# MSVC x64 + Meson 1.8.3 + Ninja 1.11.1.4 でビルドし、pg_ivm.dll を作る。
# 対象 PostgreSQL メジャーは 15、16、17、18、19。PG19 のみ Meson へ -Dc_std=c11 を渡す。
# 生成する .def ファイルは PG_FUNCTION_INFO_V1 宣言から導出した SQL 呼び出し可能関数と
# Pg_magic_func / _PG_init をエクスポートする。ビルド済み DLL のエクスポートと依存関係も検査する。
# 変更はすべて使い捨ての取得済みソース／ビルドツリー内に限定する。
# PG14 専用の互換性修正（createas.c や生成済み ruleutils_14.c への編集）は中央収容の対象外
# （PG15〜19 のみ）のため、このアダプタでは一切行わない。
# meson.build への vs_module_defs 挿入は、shared_module(module_name, ...) ブロック内の
# `dependencies: postgres_lib,` 行の直後に固定する。

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$PgRoot,
    [Parameter(Mandatory = $true)][string]$UpstreamDir,
    [Parameter(Mandatory = $true)][string]$BuildOutputDir,
    [Parameter(Mandatory = $true)][ValidateRange(15, 19)][int]$PostgreSqlMajor
)

$ErrorActionPreference = 'Stop'

$script:PinnedSqlVersion = '1.17'
$script:UpstreamDir = $UpstreamDir
$script:ModuleName = 'pg_ivm'

# 監査済みの SQL 呼び出し可能関数一覧（PG_FUNCTION_INFO_V1 宣言から導出）。
# pg_ivm.c に 5 個（create_immv、restore_immv、refresh_immv、IVM_prevent_immv_change、
# get_immv_def）、matview.c に 3 個（IVM_immediate_before、IVM_immediate_maintenance、
# ivm_visible_in_prestate）。ruleutils_13.c / ruleutils_14.c は ruleutils.c から
# #include される生成ファイルで、PG_FUNCTION_INFO_V1 宣言を含まない。
$script:ExpectedSqlCallableFunctions = @(
    'create_immv',
    'get_immv_def',
    'IVM_immediate_before',
    'IVM_immediate_maintenance',
    'IVM_prevent_immv_change',
    'ivm_visible_in_prestate',
    'refresh_immv',
    'restore_immv'
)

function Assert-FileExists {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Description
    )
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "$Description が見つかりません: $Path"
    }
}

function Assert-Command {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$Description
    )
    if (-not (Get-Command $Name -ErrorAction SilentlyContinue)) {
        throw "$Description ($Name) が見つかりません。"
    }
}

function Get-SqlCallableFunctions {
    param(
        [Parameter(Mandatory = $true)][string]$SourceDir
    )
    $functionNames = New-Object System.Collections.Generic.HashSet[string]
    # pg_ivm の C ソースは上流リポジトリのルート直下にある（src/ サブディレクトリは無い）。
    $sourceFiles = Get-ChildItem -Path $SourceDir -Filter '*.c' -File
    foreach ($sourceFile in $sourceFiles) {
        foreach ($line in (Get-Content -LiteralPath $sourceFile.FullName)) {
            if ($line -match 'PG_FUNCTION_INFO_V1\((?<name>[A-Za-z_][A-Za-z0-9_]*)\)') {
                $functionNames.Add($matches.name) | Out-Null
            }
        }
    }
    return @($functionNames | Sort-Object)
}

function Confirm-SqlCallableFunctions {
    param(
        [Parameter(Mandatory = $true)][string]$SourceDir
    )
    $discovered = Get-SqlCallableFunctions -SourceDir $SourceDir
    $expected = @($script:ExpectedSqlCallableFunctions | Sort-Object)
    $differences = Compare-Object -ReferenceObject $expected -DifferenceObject $discovered
    if ($null -ne $differences) {
        $differenceText = ($differences | ForEach-Object { "$($_.SideIndicator) $($_.InputObject)" } | Sort-Object) -join ', '
        throw "SQL 呼び出し可能関数の監査済み一覧が上流ソースと一致しません: $differenceText"
    }
    Write-Host "SQL 呼び出し可能関数を確認しました: $($discovered -join ', ')"
    return $discovered
}

function Confirm-SqlEntryPoints {
    param(
        [Parameter(Mandatory = $true)][string[]]$SqlPaths,
        [Parameter(Mandatory = $true)][string[]]$SqlCallableFunctions
    )
    # restore_immv は 1.14→1.15 のアップグレードスクリプトで導入されるため、
    # インストールスクリプト（1.0 / 1.10）だけでは全関数を確認できない。
    # 梱包する 19 本の SQL ファイル全体を対象にする。
    $sqlText = ($SqlPaths | ForEach-Object { Get-Content -LiteralPath $_ -Raw }) -join "`n"
    $missingSqlFunctions = @()
    foreach ($sqlFunction in $SqlCallableFunctions) {
        if ($sqlText -notmatch [regex]::Escape($sqlFunction)) {
            $missingSqlFunctions += $sqlFunction
        }
    }
    if ($missingSqlFunctions.Count -gt 0) {
        throw "次の SQL 呼び出し可能関数が SQL ファイルに見つかりません: $($missingSqlFunctions -join ', ')"
    }
}

function Add-MesonModuleDefs {
    param(
        [Parameter(Mandatory = $true)][string]$MesonBuildFile,
        [Parameter(Mandatory = $true)][string]$DefPath
    )
    $mesonText = Get-Content -LiteralPath $MesonBuildFile -Raw
    if ($mesonText -match 'vs_module_defs') {
        throw "meson.build に既に vs_module_defs があります: $MesonBuildFile"
    }
    $mesonLines = $mesonText -split "`r?`n"
    $moduleMatches = @($mesonLines | Select-String -Pattern '^\s*shared_module\s*\(\s*module_name\s*,\s*$')
    if ($moduleMatches.Count -ne 1) {
        throw "meson.build に shared_module(module_name, ...) の行が 1 件見つかりませんでした。"
    }
    $dependencyMatches = @($mesonLines | Select-String -Pattern '^\s*dependencies:\s*postgres_lib,\s*$')
    if ($dependencyMatches.Count -ne 1) {
        throw "meson.build に dependencies: postgres_lib, の行が 1 件見つかりませんでした。"
    }
    if ($dependencyMatches[0].LineNumber -le $moduleMatches[0].LineNumber) {
        throw "dependencies: postgres_lib, の行が shared_module ブロック内にありません。"
    }
    $dependencyIndex = $dependencyMatches[0].LineNumber - 1
    $defLine = "  vs_module_defs: '$DefPath',"
    $newLines = @()
    for ($i = 0; $i -lt $mesonLines.Count; $i++) {
        $newLines += $mesonLines[$i]
        if ($i -eq $dependencyIndex) {
            $newLines += $defLine
        }
    }
    $newLines -join "`r`n" | Set-Content -LiteralPath $MesonBuildFile -Encoding utf8 -NoNewline
    Write-Host "meson.build に vs_module_defs を挿入しました: $defLine"
}

function Get-DllExports {
    param(
        [Parameter(Mandatory = $true)][string]$DllPath
    )
    $dumpbinOutput = & dumpbin.exe /exports $DllPath
    if ($LASTEXITCODE -ne 0) {
        throw "dumpbin.exe /exports が失敗しました: $DllPath"
    }
    $exports = New-Object System.Collections.Generic.HashSet[string]
    foreach ($line in $dumpbinOutput) {
        if ($line -match '^\s*\d+\s+[0-9A-Fa-f]+\s+[0-9A-Fa-f]+\s+(?<name>[A-Za-z_][A-Za-z0-9_]*)(\s|$)') {
            $exports.Add($matches.name) | Out-Null
        }
    }
    return @($exports | Sort-Object)
}

function Test-ExportSet {
    param(
        [Parameter(Mandatory = $true)][string]$DllPath,
        [Parameter(Mandatory = $true)][string[]]$SqlCallableFunctions
    )
    $expectedExports = New-Object System.Collections.Generic.HashSet[string]
    $expectedExports.Add('Pg_magic_func') | Out-Null
    $expectedExports.Add('_PG_init') | Out-Null
    foreach ($sqlFunction in $SqlCallableFunctions) {
        $expectedExports.Add($sqlFunction) | Out-Null
        $expectedExports.Add("pg_finfo_$sqlFunction") | Out-Null
    }
    $actualExports = Get-DllExports -DllPath $DllPath
    $missingExports = @($expectedExports | Where-Object { $actualExports -notcontains $_ })
    if ($missingExports.Count -gt 0) {
        throw "pg_ivm.dll に必要なエクスポートがありません: $($missingExports -join ', ')"
    }
    $unexpectedExports = @($actualExports | Where-Object { $expectedExports -notcontains $_ })
    if ($unexpectedExports.Count -gt 0) {
        throw "pg_ivm.dll に想定外のエクスポートがあります: $($unexpectedExports -join ', ')"
    }
    Write-Host "pg_ivm.dll のエクスポートを確認しました: $($actualExports -join ', ')"
}

function Test-DllDependencies {
    param(
        [Parameter(Mandatory = $true)][string]$DllPath
    )
    $dumpbinOutput = & dumpbin.exe /dependents $DllPath
    if ($LASTEXITCODE -ne 0) {
        throw "dumpbin.exe /dependents が失敗しました: $DllPath"
    }
    $dependencies = @($dumpbinOutput | Where-Object { $_ -match '^\s+[A-Za-z0-9_.-]+\.dll\s*$' } | ForEach-Object { $_.Trim() } | Sort-Object -Unique)
    $unexpectedDependencies = @($dependencies | Where-Object { $_ -notin @('KERNEL32.dll', 'MSVCRT.dll', 'postgres.exe') })
    if ($unexpectedDependencies.Count -gt 0) {
        throw "pg_ivm.dll に想定外の依存関係があります: $($unexpectedDependencies -join ', ')"
    }
    Write-Host "pg_ivm.dll の依存関係を確認しました: $($dependencies -join ', ')"
}

# メイン処理
try {
    $helperPath = Join-Path $PSScriptRoot '..\scripts\msvc-direct-build.ps1'
    . $helperPath
    Initialize-MsvcEnvironment -RequiredTools @('cl.exe', 'link.exe', 'dumpbin.exe')

    $pgBin = Join-Path $PgRoot 'bin'
    $pgConfig = Join-Path $pgBin 'pg_config.exe'
    Assert-FileExists -Path $pgConfig -Description 'pg_config.exe'
    $pgConfigVersion = & $pgConfig --version
    if ($pgConfigVersion -notmatch "PostgreSQL $PostgreSqlMajor\.") {
        throw "pg_config のバージョンが要求された PostgreSQL $PostgreSqlMajor と一致しません: $pgConfigVersion"
    }
    $env:PATH = "$pgBin;$env:PATH"

    Assert-Command -Name 'python' -Description 'Python (Meson/Ninja 用)'
    python -m pip install --disable-pip-version-check 'meson==1.8.3' 'ninja==1.11.1.4'
    if ($LASTEXITCODE -ne 0) {
        throw "Meson/Ninja のインストールに失敗しました。"
    }
    $mesonVersion = python -c "import importlib.metadata; print(importlib.metadata.version('meson'))"
    if ($mesonVersion -ne '1.8.3') {
        throw "Meson 1.8.3 が必要です。検出されたバージョン: $mesonVersion"
    }
    $ninjaVersion = python -c "import importlib.metadata; print(importlib.metadata.version('ninja'))"
    if ($ninjaVersion -ne '1.11.1.4') {
        throw "Ninja 1.11.1.4 が必要です。検出されたバージョン: $ninjaVersion"
    }

    $temporaryRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('pg-ivm-' + [guid]::NewGuid().ToString())
    $sourceCopy = Join-Path $temporaryRoot 'src'
    $buildDir = Join-Path $temporaryRoot 'build'
    New-Item -ItemType Directory -Force -Path $BuildOutputDir | Out-Null
    try {
        New-Item -ItemType Directory -Force -Path $sourceCopy | Out-Null
        Copy-Item -Path (Join-Path $UpstreamDir '*') -Destination $sourceCopy -Recurse -Force

        $controlPath = Join-Path $sourceCopy 'pg_ivm.control'
        Assert-FileExists -Path $controlPath -Description 'pg_ivm.control'
        $controlText = Get-Content -LiteralPath $controlPath -Raw
        if ($controlText -notmatch "(?m)^\s*default_version\s*=\s*'$([regex]::Escape($script:PinnedSqlVersion))'\s*$") {
            throw "pg_ivm.control の default_version が $($script:PinnedSqlVersion) ではありません。"
        }

        $sqlFiles = @(Get-ChildItem -Path $sourceCopy -Filter 'pg_ivm--*.sql' -File)
        if ($sqlFiles.Count -ne 19) {
            throw "SQL ファイルが 19 件ではありません: $($sqlFiles.Count) 件"
        }
        foreach ($installSqlFile in @('pg_ivm--1.0.sql', 'pg_ivm--1.10.sql')) {
            Assert-FileExists -Path (Join-Path $sourceCopy $installSqlFile) -Description $installSqlFile
        }

        $sqlCallableFunctions = Confirm-SqlCallableFunctions -SourceDir $sourceCopy
        Confirm-SqlEntryPoints -SqlPaths @($sqlFiles | ForEach-Object { $_.FullName }) -SqlCallableFunctions $sqlCallableFunctions

        $defLines = @('EXPORTS')
        $defLines += 'Pg_magic_func'
        $defLines += '_PG_init'
        foreach ($sqlFunction in $sqlCallableFunctions) {
            $defLines += $sqlFunction
            $defLines += "pg_finfo_$sqlFunction"
        }
        $defPath = Join-Path $sourceCopy 'pg_ivm.def'
        $defLines | Set-Content -LiteralPath $defPath -Encoding ascii

        Add-MesonModuleDefs -MesonBuildFile (Join-Path $sourceCopy 'meson.build') -DefPath $defPath

        $setupArgs = @('setup', $buildDir, $sourceCopy, '--buildtype=release', '--backend', 'ninja', '--wipe')
        if ($PostgreSqlMajor -eq 19) {
            $setupArgs += '-Dc_std=c11'
        }
        Write-Host "実行中: python -m mesonbuild.mesonmain $($setupArgs -join ' ')"
        python -m mesonbuild.mesonmain @setupArgs
        if ($LASTEXITCODE -ne 0) {
            throw "Meson の setup が失敗しました。"
        }
        python -m mesonbuild.mesonmain compile -C $buildDir
        if ($LASTEXITCODE -ne 0) {
            throw "Meson の compile が失敗しました。"
        }
        $builtDll = Join-Path $buildDir 'pg_ivm.dll'
        Assert-FileExists -Path $builtDll -Description 'pg_ivm.dll (ビルド成果物)'
        $dllDestination = Join-Path $BuildOutputDir 'pg_ivm.dll'
        Copy-Item -LiteralPath $builtDll -Destination $dllDestination -Force
        Test-ExportSet -DllPath $dllDestination -SqlCallableFunctions $sqlCallableFunctions
        Test-DllDependencies -DllPath $dllDestination
        Write-Host "pg_ivm.dll をビルドしました: $dllDestination"
    }
    finally {
        if (Test-Path -LiteralPath $temporaryRoot) {
            Remove-Item -LiteralPath $temporaryRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
catch {
    throw
}
