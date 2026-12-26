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
$ErrorActionPreference = "Stop"

. (Join-Path $PSScriptRoot '..\..\scripts\msvc-direct-build.ps1')

$config = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'extension.json') -Raw | ConvertFrom-Json
$expected = [string]$config.upstream.commit
if ($expected -cnotmatch '^[a-f0-9]{40}$' -or $config.upstream.repository -cne 'postgrespro/rum') {
    throw 'Invalid upstream identity'
}
$actual = (& git -C $UpstreamDir rev-parse HEAD).Trim().ToLowerInvariant()
if ($LASTEXITCODE -ne 0 -or $actual -cne $expected) {
    throw "Upstream commit mismatch: $actual"
}

if ($PostgreSqlMajor -notin @(15, 16, 17, 18, 19)) {
    throw "Unsupported PostgreSQL major: $PostgreSqlMajor"
}
$pgVersion = (& (Join-Path $PgRoot 'bin\pg_config.exe') --version).Trim()
if ($LASTEXITCODE -ne 0 -or $pgVersion -notmatch '^PostgreSQL\s+(15|16|17|18|19)(?:\.|\s)') {
    throw "Unsupported PostgreSQL version: $pgVersion"
}
$pgMajor = [int]$Matches[1]
if ($pgMajor -ne $PostgreSqlMajor) {
    throw "PostgreSQL major mismatch: pg_config reports $pgMajor, expected $PostgreSqlMajor"
}

$expectedVersion = [string]$config.upstream.version
if ($expectedVersion -cnotmatch '^[0-9]+\.[0-9]+\.[0-9]+$' -or
    [string]$config.upstream.ref -cne $expectedVersion) {
    throw 'Invalid or mismatched pinned rum version'
}
$expectedSqlVersion = [string]$config.packaging.sqlVersion
if ([string]::IsNullOrWhiteSpace($expectedSqlVersion)) {
    throw 'Missing packaging.sqlVersion in extension.json'
}
$control = Get-Content -LiteralPath (Join-Path $UpstreamDir 'rum.control') -Raw
$controlVersion = [regex]::Escape($expectedSqlVersion)
if ($control -cnotmatch "(?m)^default_version\s*=\s*'$controlVersion'\s*$") {
    throw "Upstream control version disagrees with packaging.sqlVersion ($expectedSqlVersion)"
}

# Rehearsal transplant of #550/#553/#564-567; cannot certify a final output.
. (Join-Path $PSScriptRoot '..\..\scripts\final-ten-msvc.ps1')
$recipe = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'final-ten-input-lock.json') -Raw | ConvertFrom-Json -AsHashtable
Assert-FinalTenInput $recipe $PgRoot $pgMajor $expected
$patchResult = Invoke-FinalTenPatch $PSScriptRoot $UpstreamDir $pgMajor
$flags = @('/nologo','/O2','/MD','/TC')
if ($pgMajor -eq 19) { $flags += '/std:c17' }
$flags += @('/W3','/we4013','/we4024','/we4047','/we4133','/DWIN32','/DWIN32_NO_STATUS','/D__WINDOWS__','/D_CRT_SECURE_NO_WARNINGS','/D_CRT_NONSTDC_NO_WARNINGS')
$includes = @((Join-Path $PgRoot 'include\server\port\win32_msvc'),(Join-Path $PgRoot 'include\server\port\win32'),(Join-Path $PgRoot 'include\server'),(Join-Path $PgRoot 'include'),$UpstreamDir,(Join-Path $UpstreamDir 'src'))
if ($recipe.translationUnits.Count -ne 15 -or $recipe.exports.Count -ne 306) { throw 'Locked RUM recipe roster mismatch' }
$verified = Invoke-FinalTenPatchedVerification $PSScriptRoot $UpstreamDir $pgMajor
$result = Invoke-FinalTenCompile -Extension rum -PgRoot $PgRoot -UpstreamDir $UpstreamDir -BuildOutputDir $BuildOutputDir -Recipe $recipe -Flags $flags -Includes $includes -UseExplicitImportLibrary
Write-FinalTenBuildReport $BuildOutputDir ([ordered]@{extension='rum';pgMajor=$pgMajor;patch=$patchResult;sourceVerification=$verified;compile=$result;runtimeExecuted=$false;formalBindingCount=0})
