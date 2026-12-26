[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$PgRoot,

    [Parameter(Mandatory = $true)]
    [string]$UpstreamDir,

    [Parameter(Mandatory = $true)]
    [string]$BuildOutputDir,

    [Parameter(Mandatory = $true)]
    [int]$PostgreSqlMajor
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot '..\..\scripts\msvc-direct-build.ps1')

$config = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'extension.json') -Raw | ConvertFrom-Json
$expectedCommit = [string]$config.upstream.commit
if ($expectedCommit -cnotmatch '^[a-f0-9]{40}$' -or $config.upstream.repository -cne 'timescale/pg_textsearch') {
    throw 'Invalid upstream identity'
}
$actualCommit = (& git -C $UpstreamDir rev-parse HEAD).Trim().ToLowerInvariant()
if ($LASTEXITCODE -ne 0 -or $actualCommit -cne $expectedCommit) {
    throw "Upstream commit mismatch: $actualCommit"
}

if ($PostgreSqlMajor -notin @(17, 18, 19)) {
    throw "Unsupported PostgreSQL major: $PostgreSqlMajor (pg_textsearch supports PostgreSQL 17, 18, and 19 only)"
}
$pgVersion = (& (Join-Path $PgRoot 'bin\pg_config.exe') --version).Trim()
if ($LASTEXITCODE -ne 0 -or $pgVersion -notmatch '^PostgreSQL\s+(17|18|19)(?:\.|\s)') {
    throw "Unsupported PostgreSQL version: $pgVersion (pg_textsearch supports PostgreSQL 17, 18, and 19 only)"
}
$pgMajor = [int]$Matches[1]
if ($pgMajor -ne $PostgreSqlMajor) {
    throw "PostgreSQL major mismatch: pg_config reports $pgMajor, expected $PostgreSqlMajor"
}

$expectedVersion = [string]$config.upstream.version
if ($expectedVersion -cnotmatch '^[0-9]+\.[0-9]+\.[0-9]+$' -or
    [string]$config.upstream.ref -cne "v$expectedVersion") {
    throw 'Invalid or mismatched pinned pg_textsearch version'
}

$makefilePath = Join-Path $UpstreamDir 'Makefile'
$controlPath = Join-Path $UpstreamDir 'pg_textsearch.control'
$srcDir = Join-Path $UpstreamDir 'src'
$installSqlPath = Join-Path $UpstreamDir "sql\pg_textsearch--$expectedVersion.sql"
foreach ($required in @($makefilePath, $controlPath, $installSqlPath)) {
    if (-not (Test-Path -LiteralPath $required -PathType Leaf)) {
        throw "Required upstream file missing: $required"
    }
}
if (-not (Test-Path -LiteralPath $srcDir -PathType Container)) {
    throw "Required upstream source directory missing: $srcDir"
}

$control = Get-Content -LiteralPath $controlPath -Raw
$escapedVersion = [regex]::Escape($expectedVersion)
if ($control -cnotmatch "(?m)^default_version\s*=\s*'$escapedVersion'\s*$") {
    throw "Upstream control default_version disagrees with pinned manifest version '$expectedVersion'"
}

function Get-MakefileVariable {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $true)]
        [string]$Name
    )
    $lines = @(Get-Content -LiteralPath $Path)
    $assigns = @($lines | Select-String -Pattern ('^\s*' + [regex]::Escape($Name) + '\s*[:+?]?='))
    if ($assigns.Count -ne 1) {
        throw "Expected exactly one assignment for $Name in $Path, found $($assigns.Count)"
    }
    $buffer = [System.Collections.Generic.List[string]]::new()
    for ($i = $assigns[0].LineNumber - 1; $i -lt $lines.Count; $i++) {
        $line = $lines[$i]
        $continues = ($line.TrimEnd() -match '\\$')
        $buffer.Add(($line -replace '\\\s*$', ''))
        if (-not $continues) { break }
    }
    $joined = ($buffer -join ' ') -replace ('^\s*' + [regex]::Escape($Name) + '\s*=\s*'), ''
    $values = @($joined -split '\s+' | Where-Object { $_ -ne '' })
    if ($values.Count -eq 0) {
        throw "Variable $Name is empty in $Path"
    }
    return $values
}

function Write-AsciiResponseFile {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $true)]
        [string[]]$Lines
    )
    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
    [System.IO.File]::WriteAllText($Path, (($Lines -join "`r`n") + "`r`n"), $utf8NoBom)
}

function Invoke-ClGroup {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Tag,

        [Parameter(Mandatory = $true)]
        [string]$RspDir,

        [Parameter(Mandatory = $true)]
        [string]$ObjDir,

        [Parameter(Mandatory = $true)]
        [string[]]$Flags,

        [Parameter(Mandatory = $true)]
        [string[]]$Sources
    )
    [void][IO.Directory]::CreateDirectory($ObjDir)
    $lines = [System.Collections.Generic.List[string]]::new()
    foreach ($flag in $Flags) { $lines.Add($flag) }
    $lines.Add('/Fo"' + $ObjDir + '\\"')
    foreach ($source in $Sources) { $lines.Add('"' + $source + '"') }

    $rspName = "cl-$Tag.rsp"
    Write-AsciiResponseFile -Path (Join-Path $RspDir $rspName) -Lines $lines.ToArray()

    Push-Location -LiteralPath $RspDir
    try {
        & cl.exe "@$rspName"
        if ($LASTEXITCODE -ne 0) {
            throw "cl.exe failed for $Tag with exit code $LASTEXITCODE"
        }
    }
    finally {
        Pop-Location
    }
}

$sourceGroups = [ordered]@{}
$layoutCheckRelative = 'src\layout_check.c'
$haveLayoutCheck = $false
$sourceCount = 0
foreach ($obj in (Get-MakefileVariable -Path $makefilePath -Name 'OBJS')) {
    if ($obj -cnotmatch '\.o$') {
        throw "Unexpected OBJS entry in Makefile: $obj"
    }
    $relative = ($obj -replace '\.o$', '.c') -replace '/', '\'
    $fullSource = Join-Path $UpstreamDir $relative
    if (-not (Test-Path -LiteralPath $fullSource -PathType Leaf)) {
        throw "Source file listed in Makefile OBJS is missing: $relative"
    }
    if ($relative -ieq $layoutCheckRelative) {
        $haveLayoutCheck = $true
    }
    $dir = Split-Path -Parent $relative
    if (-not $sourceGroups.Contains($dir)) {
        $sourceGroups[$dir] = [System.Collections.Generic.List[string]]::new()
    }
    $sourceGroups[$dir].Add($relative)
    $sourceCount++
}
if (-not $haveLayoutCheck) {
    throw "Makefile OBJS does not include $layoutCheckRelative; refusing to skip struct layout checks."
}

$dataFiles = @(Get-MakefileVariable -Path $makefilePath -Name 'DATA')
$wantedExports = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($sym in @('Pg_magic_func', '_PG_init', 'tp_parallel_build_worker_main')) {
    [void]$wantedExports.Add($sym)
}
foreach ($data in $dataFiles) {
    $dataPath = Join-Path $UpstreamDir ($data -replace '/', '\')
    if (-not (Test-Path -LiteralPath $dataPath -PathType Leaf)) {
        throw "SQL file listed in Makefile DATA is missing: $data"
    }
    $sqlText = Get-Content -LiteralPath $dataPath -Raw
    $matched = [regex]::Matches($sqlText, "MODULE_PATHNAME'\s*,\s*'([A-Za-z0-9_]+)'")
    $mentions = ([regex]::Matches($sqlText, 'MODULE_PATHNAME')).Count
    if ($mentions -ne $matched.Count) {
        throw "$data has $mentions MODULE_PATHNAME mentions but $($matched.Count) explicit symbol bindings"
    }
    foreach ($match in $matched) {
        [void]$wantedExports.Add($match.Groups[1].Value)
    }
}

[void](Initialize-MsvcEnvironment -RequiredTools @('cl.exe', 'link.exe', 'dumpbin.exe'))

[void][IO.Directory]::CreateDirectory($BuildOutputDir)
$dllPath = Join-Path $BuildOutputDir 'pg_textsearch.dll'
if (Test-Path -LiteralPath $dllPath) {
    Remove-Item -LiteralPath $dllPath -Force
}

$tempBase = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$workDir = Join-Path $tempBase ("pg_textsearch-pg$PostgreSqlMajor-" + [Guid]::NewGuid().ToString('N'))
$objRoot = Join-Path $workDir 'obj'
$rspDir = Join-Path $workDir 'rsp'
[void][IO.Directory]::CreateDirectory($objRoot)
[void][IO.Directory]::CreateDirectory($rspDir)

try {
    $flags = @(
        '/nologo'
        '/c'
        '/MD'
        '/O2'
        '/std:c11'
        '/utf-8'
        '/W3'
        '/wd4244'
        '/wd4267'
        '/wd4305'
        '/DWIN32'
        '/D_WINDOWS'
        '/D_CRT_SECURE_NO_WARNINGS'
        '/D_CRT_NONSTDC_NO_DEPRECATE'
        ('/DPG_TEXTSEARCH_VERSION=\"' + $expectedVersion + '\"')
        ('/I"' + $srcDir + '"')
        ('/I"' + (Join-Path $PgRoot 'include\server\port\win32_msvc') + '"')
        ('/I"' + (Join-Path $PgRoot 'include\server\port\win32') + '"')
        ('/I"' + (Join-Path $PgRoot 'include\server') + '"')
        ('/I"' + (Join-Path $PgRoot 'include') + '"')
    )

    $objectFiles = [System.Collections.Generic.List[string]]::new()

    # Compile layout_check.c first so on-disk struct layout assertions fail standalone.
    Invoke-ClGroup -Tag 'layout-check' -RspDir $rspDir -ObjDir (Join-Path $objRoot 'src') `
        -Flags $flags -Sources @((Join-Path $UpstreamDir $layoutCheckRelative))
    $objectFiles.Add((Join-Path $objRoot ($layoutCheckRelative -replace '\.c$', '.obj')))

    foreach ($dir in $sourceGroups.Keys) {
        $relatives = @($sourceGroups[$dir] | Where-Object { $_ -ine $layoutCheckRelative })
        if ($relatives.Count -eq 0) { continue }
        $sources = @($relatives | ForEach-Object { Join-Path $UpstreamDir $_ })
        Invoke-ClGroup -Tag ($dir -replace '\\', '_') -RspDir $rspDir -ObjDir (Join-Path $objRoot $dir) `
            -Flags $flags -Sources $sources
        foreach ($relative in $relatives) {
            $objectFiles.Add((Join-Path $objRoot ($relative -replace '\.c$', '.obj')))
        }
    }

    $pgLib = Join-Path $PgRoot 'lib\postgres.lib'
    if (-not (Test-Path -LiteralPath $pgLib -PathType Leaf)) {
        throw "Missing PostgreSQL import library: $pgLib"
    }

    $linkLines = [System.Collections.Generic.List[string]]::new()
    $linkLines.Add('/nologo')
    $linkLines.Add('/DLL')
    $linkLines.Add('/MACHINE:X64')
    $linkLines.Add('/OUT:"' + $dllPath + '"')
    $linkLines.Add('/IMPLIB:"' + (Join-Path $objRoot 'pg_textsearch.lib') + '"')
    $linkLines.Add('/EXPORT:_PG_init')
    $linkLines.Add('"' + $pgLib + '"')
    foreach ($obj in $objectFiles) {
        if (-not (Test-Path -LiteralPath $obj -PathType Leaf)) {
            throw "Missing compiled object file: $obj"
        }
        $linkLines.Add('"' + $obj + '"')
    }
    Write-AsciiResponseFile -Path (Join-Path $rspDir 'link.rsp') -Lines $linkLines.ToArray()

    Push-Location -LiteralPath $rspDir
    try {
        & link.exe '@link.rsp'
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $dllPath -PathType Leaf)) {
            throw "link.exe failed for pg_textsearch on PostgreSQL $PostgreSqlMajor with exit code $LASTEXITCODE"
        }
    }
    finally {
        Pop-Location
    }

    $exportLines = @(& dumpbin.exe /nologo /exports $dllPath)
    if ($LASTEXITCODE -ne 0) {
        throw "dumpbin /exports failed for $dllPath with exit code $LASTEXITCODE"
    }
    $exported = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($line in $exportLines) {
        $match = [regex]::Match($line, '^\s+\d+\s+[0-9A-Fa-f]+\s+[0-9A-Fa-f]{8}\s+(\S+)')
        if ($match.Success) {
            [void]$exported.Add($match.Groups[1].Value)
        }
    }
    $missing = @($wantedExports | Where-Object { -not $exported.Contains($_) } | Sort-Object)
    if ($missing.Count -gt 0) {
        throw "Required DLL exports missing from pg_textsearch.dll: $($missing -join ', ')"
    }

    $dependents = @(& dumpbin.exe /nologo /dependents $dllPath)
    if ($LASTEXITCODE -ne 0) {
        throw "dumpbin /dependents failed for $dllPath with exit code $LASTEXITCODE"
    }
    $dependentsText = $dependents -join [Environment]::NewLine
    if ($dependentsText -notmatch 'postgres\.exe' -and $dependentsText -notmatch 'postgres\.dll') {
        throw 'Built pg_textsearch.dll does not depend on postgres.exe or postgres.dll'
    }

    Write-Host "Built pinned pg_textsearch $expectedVersion for PostgreSQL $PostgreSqlMajor ($sourceCount sources); verified $($wantedExports.Count) required exports ($($exported.Count) total exports)."
}
finally {
    if (Test-Path -LiteralPath $workDir) {
        Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
