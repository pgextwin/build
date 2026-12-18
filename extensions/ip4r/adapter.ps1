[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$PgRoot,
    [Parameter(Mandatory = $true)][string]$UpstreamDir,
    [Parameter(Mandatory = $true)][string]$BuildOutputDir,
    [Parameter(Mandatory = $true)][int]$PostgreSqlMajor
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\..\scripts\msvc-direct-build.ps1')
if ($PostgreSqlMajor -notin @(15, 16, 17, 18, 19)) { throw 'Unexpected PostgreSQL major' }
$name = 'ip4r'
$compiler = 'clang-cl.exe'
$sources = @('src/ip4r_module.c', 'src/ip4r.c', 'src/ip6r.c', 'src/ipaddr.c', 'src/iprange.c', 'src/raw_io.c')
$pgVersion = (& (Join-Path $PgRoot 'bin\pg_config.exe') --version).Trim()
if ($LASTEXITCODE -ne 0 -or $pgVersion -notmatch ('^PostgreSQL\s+' + $PostgreSqlMajor + '\.[0-9]+(?:\s|$)')) {
    throw "Unexpected PostgreSQL build: $pgVersion"
}
[void][IO.Directory]::CreateDirectory($BuildOutputDir)
$msvc = Initialize-MsvcEnvironment -RequiredTools @('link.exe', 'dumpbin.exe')
# Windows runners can expose VS LLVM and standalone LLVM at once. Prefer
# the compiler from the initialized VS installation, never an array of paths.
$compilerPath = Join-Path $msvc.Root 'VC\Tools\Llvm\x64\bin\clang-cl.exe'
if (-not (Test-Path -LiteralPath $compilerPath -PathType Leaf)) {
    $command = Get-Command -Name $compiler -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $command) { throw "Required compiler is unavailable: $compiler" }
    $compilerPath = $command.Source
}
Write-Host "Using ClangCL compiler: $compilerPath"
$includes = @('include\server\port\win32_msvc', 'include\server\port\win32', 'include\server', 'include') |
    ForEach-Object { '/I' + (Join-Path $PgRoot $_) }
$cstd = if ($PostgreSqlMajor -ge 19) { '/std:c17' } else { '/std:c11' }
$objects = @()
$defined = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($relative in $sources) {
    $path = Join-Path $UpstreamDir $relative
    $obj = Join-Path $BuildOutputDir ([IO.Path]::GetFileNameWithoutExtension($path) + '.obj')
    & $compilerPath /nologo /O2 /fp:strict /MD /TC $cstd /DWIN32 /DWIN32_NO_STATUS /D__WINDOWS__ /D_CRT_SECURE_NO_WARNINGS /D_CRT_NONSTDC_NO_WARNINGS @includes /c $path "/Fo$obj"
    if ($LASTEXITCODE -ne 0) { throw "Failed to compile $relative for PostgreSQL $PostgreSqlMajor" }
    $objects += $obj
    # Inspect defined external COFF symbols, not C text. The disabled
    # code and platform guards must not add nonexistent symbols to the DEF.
    $objectSymbols = @(& dumpbin.exe /nologo /symbols $obj)
    if ($LASTEXITCODE -ne 0) { throw "dumpbin /symbols failed for $relative" }
    foreach ($line in $objectSymbols) {
        if ($line -match '^\s*[0-9A-F]+\s+[0-9A-F]+\s+SECT[0-9A-F]+\s+.*?\bExternal\s+\|\s+([A-Za-z_][A-Za-z0-9_]*)\s*$') {
            [void]$defined.Add($Matches[1])
        }
    }
}
if (-not $defined.Contains('Pg_magic_func')) { throw 'The x64 objects did not define Pg_magic_func' }
$finfo = @($defined | Where-Object { $_ -cmatch '^pg_finfo_[A-Za-z0-9_]+$' } | Sort-Object)
if ($finfo.Count -eq 0) { throw 'The x64 objects did not define PostgreSQL function information exports' }
$symbols = @('Pg_magic_func')
foreach ($infoSymbol in $finfo) {
    $function = $infoSymbol.Substring('pg_finfo_'.Length)
    if (-not $defined.Contains($function)) { throw "No function definition for $infoSymbol" }
    $symbols += @($function, $infoSymbol)
}
$defPath = Join-Path $BuildOutputDir "$name.def"
[IO.File]::WriteAllLines($defPath, [string[]](@("LIBRARY $name", 'EXPORTS') + $symbols), [Text.Encoding]::ASCII)
$dll = Join-Path $BuildOutputDir "$name.dll"
$lib = Join-Path $PgRoot 'lib\postgres.lib'
& link.exe /nologo /DLL /MACHINE:X64 "/OUT:$dll" "/DEF:$defPath" @objects $lib
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $dll -PathType Leaf)) { throw 'DLL link failed' }
$dump = @(& dumpbin.exe /nologo /exports $dll) -join [Environment]::NewLine
if ($LASTEXITCODE -ne 0) { throw 'dumpbin /exports failed' }
foreach ($symbol in $symbols) {
    if ($dump -notmatch ('(?m)\s' + [regex]::Escape($symbol) + '\s*$')) { throw "Missing DLL export: $symbol" }
}
Write-Host "Built $name for PostgreSQL $PostgreSqlMajor; verified $($symbols.Count) exports."
