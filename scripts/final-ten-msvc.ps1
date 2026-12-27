# Rehearsal final-ten compile helper, transplant of exact successful bounded recipes.
# Does not fetch tools, invoke PostgreSQL, admit/pack/sign, or change expected files.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$script:FinalTenPatchHelper = Join-Path $PSScriptRoot 'apply-final-ten-exact.py'

function Get-FinalTenFact {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw 'Required fixed input/output not found' }
    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Unexpected reparse-point input' }
    return [ordered]@{bytes=[long]$item.Length;sha256=(Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()}
}
function Assert-FinalTenFact {
    param([string]$Path,[System.Collections.IDictionary]$Expected)
    $actual=Get-FinalTenFact $Path
    if ($actual.bytes -ne [long]$Expected.bytes -or $actual.sha256 -cne [string]$Expected.sha256) {
        throw 'Fixed raw input size/SHA mismatch'
    }
}
function Invoke-FinalTenNative {
    param([string]$File,[string[]]$Arguments,[string]$Stage)
    # No shell, no injected flags, no raw compiler text in the exception.
    $ou=@(& $File @Arguments 2>&1)
    $status=$LASTEXITCODE
    if ($status -ne 0) { throw "$Stage failed (exit $status)" }
    return ($ou -join [Environment]::NewLine)
}
function Assert-FinalTenInput {
    param([System.Collections.IDictionary]$Recipe,[string]$PgRoot,[int]$PgMajor,[string]$ExpectedCommit)
    if ($Recipe.schema -cne 'pgextwin.final-ten-adapter-input-lock/v1' -or $ExpectedCommit -cne $Recipe.sourceCommit) { throw 'Locked source identity mismatch' }
    $pg = $Recipe.pgSdk[[string]$PgMajor]
    if (-not $pg) { throw 'Absent same-major SDK lock' }
    $v = (Invoke-FinalTenNative (Join-Path $PgRoot 'bin\pg_config.exe') @('--version') 'PG_VERSION').Trim()
    if ($v -cne ("PostgreSQL "+$pg.version)) { throw 'SDK version mismatch' }
    Assert-FinalTenFact (Join-Path $PgRoot 'bin\postgres.exe') $pg.postgresExe
    Assert-FinalTenFact (Join-Path $PgRoot 'lib\postgres.lib') $pg.importLibrary
    # The whole SDK archive and actual headers must also be proven by the
    # central intake receipt. Checking these two members is not that proof.
}
function Invoke-FinalTenPatch {
    param([string]$ExtensionDir,[string]$UpstreamDir,[int]$PgMajor)
    $py=(Get-Command python.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
    $scriptPath=$script:FinalTenPatchHelper
    $raw=Invoke-FinalTenNative $py @($scriptPath,'--extension-dir',$ExtensionDir,'--source',$UpstreamDir,'--pg',[string]$PgMajor,'--apply') 'PATCH_EXACT'
    return ($raw | ConvertFrom-Json -AsHashtable)
}
function Invoke-FinalTenPatchedVerification {
    param([string]$ExtensionDir,[string]$UpstreamDir,[int]$PgMajor)
    $py=(Get-Command python.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
    $scriptPath=$script:FinalTenPatchHelper
    $raw=Invoke-FinalTenNative $py @($scriptPath,'--extension-dir',$ExtensionDir,'--source',$UpstreamDir,'--pg',[string]$PgMajor,'--verify-applied') 'PATCH_SOURCE_VERIFY'
    return ($raw | ConvertFrom-Json -AsHashtable)
}
function Get-FinalTenExports {
    param([string]$Text)
    $o=[System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($m in [regex]::Matches($Text,'(?m)^\s+\d+\s+[0-9A-Fa-f]+\s+[0-9A-Fa-f]{4,16}\s+([_A-Za-z][_A-Za-z0-9]*)\s*(?:=.+)?$')) {
        [void]$o.Add($m.Groups[1].Value)
    }
    return ,$o
}
function Get-FinalTenPostgresImports {
    param([string]$Text)
    $o=[System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $inside=$false
    foreach ($line in ($Text -split '\r?\n')) {
        $m=[regex]::Match($line,'^\s+([^\s]+\.(?:dll|exe))\s*$', [Text.RegularExpressions.RegexOptions]::IgnoreCase)
        if ($m.Success) { $inside=($m.Groups[1].Value -ieq 'postgres.exe');continue }
        if ($line -match '^\s*Summary\s*$') { $inside=$false }
        if ($inside) {
            $x=[regex]::Match($line,'^\s+[0-9A-Fa-f]+\s+([_A-Za-z][_A-Za-z0-9]*)\s*$')
            if ($x.Success) { [void]$o.Add($x.Groups[1].Value) }
        }
    }
    return ,$o
}
function Invoke-FinalTenCompile {
    [CmdletBinding()]
    param(
        [ValidateSet('rum','pg_tle')][string]$Extension,
        [string]$PgRoot,[string]$UpstreamDir,[string]$BuildOutputDir,
        [System.Collections.IDictionary]$Recipe,
        [string[]]$Flags,[string[]]$Includes,
        [switch]$UseExplicitImportLibrary
    )
    $vs=Initialize-MsvcEnvironment -RequiredTools @('cl.exe','link.exe','dumpbin.exe')
    # Explicit compile flags; ambient CL/LINK additions are not equivalent to
    # the accepted test recipe and must be resolved deliberately.
    foreach ($n in @('CL','_CL_','LINK','_LINK_')) {
        if (-not [string]::IsNullOrEmpty([Environment]::GetEnvironmentVariable($n))) { throw 'Unexpected ambient compiler/linker flags' }
    }
    # Resolve all roles from the same imported developer environment, not
    # independently from PATH. This is the installed-tool route used by the
    # successful #551/#567 preflight/rebuild; do not select another toolset
    # while retaining this developer environment's INCLUDE/LIB.
    $vsRoot=[string]$vs.Root
    $vcRoot=[string]$env:VCToolsInstallDir
    $vcVersion=([string]$env:VCToolsVersion -replace '[\\/]+$','')
    if (-not [IO.Path]::IsPathFullyQualified($vsRoot) -or
        -not [IO.Path]::IsPathFullyQualified($vcRoot) -or
        $vcVersion -cnotmatch '^[0-9]+(\.[0-9]+){1,3}$') { throw 'MSVC same-toolset x64 compiler/linker discovery mismatch' }
    $vc=([IO.Path]::GetFullPath($vcRoot) -replace '[\\/]+$','')
    $prefix=([IO.Path]::GetFullPath((Join-Path $vsRoot 'VC\Tools\MSVC')) -replace '[\\/]+$','')+[IO.Path]::DirectorySeparatorChar
    if (!$vc.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase) -or
        $vc.Substring($prefix.Length) -cne $vcVersion) { throw 'MSVC same-toolset x64 compiler/linker discovery mismatch' }
    foreach ($n in @('VSCMD_ARG_TGT_ARCH','VSCMD_ARG_HOST_ARCH')) {
        $arch=[Environment]::GetEnvironmentVariable($n)
        if (-not [string]::IsNullOrWhiteSpace($arch) -and $arch -notin @('x64','amd64')) { throw 'MSVC same-toolset x64 compiler/linker discovery mismatch' }
    }
    $bin=Join-Path $vc 'bin\Hostx64\x64'
    $cl=[IO.Path]::GetFullPath((Join-Path $bin 'cl.exe'))
    $link=[IO.Path]::GetFullPath((Join-Path $bin 'link.exe'))
    $dump=[IO.Path]::GetFullPath((Join-Path $bin 'dumpbin.exe'))
    if (!(Test-Path -LiteralPath $cl -PathType Leaf) -or
        !(Test-Path -LiteralPath $link -PathType Leaf) -or
        !(Test-Path -LiteralPath $dump -PathType Leaf) -or
        ($cl -notmatch '(?i)[\\/]Hostx64[\\/]x64[\\/]cl\.exe$') -or
        ((Split-Path -Parent $cl) -ine (Split-Path -Parent $link)) -or
        ((Split-Path -Parent $cl) -ine (Split-Path -Parent $dump))) { throw 'MSVC same-toolset x64 compiler/linker discovery mismatch' }
    $before=[ordered]@{cl=(Get-FinalTenFact $cl);link=(Get-FinalTenFact $link);dumpbin=(Get-FinalTenFact $dump)}
    [void][IO.Directory]::CreateDirectory($BuildOutputDir)
    $def = Join-Path $BuildOutputDir 'pgextwin-exports.def'
    $dll = Join-Path $BuildOutputDir "$Extension.dll"
    $importLibOut=Join-Path $BuildOutputDir "$Extension.lib"
    foreach ($p in @($def,$dll,$importLibOut)) { if (Test-Path -LiteralPath $p) { throw 'Nonfresh build output' } }
    [IO.File]::WriteAllLines($def,[string[]](@("LIBRARY $Extension",'EXPORTS')+@($Recipe.exports | ForEach-Object {"    $_"})),[Text.Encoding]::ASCII)
    $objects=[System.Collections.Generic.List[string]]::new()
    $sourceFacts=[ordered]@{}
    $incArgs=@($Includes | ForEach-Object { '/I'+$_ })
    Push-Location -LiteralPath $UpstreamDir
    try {
        foreach ($n in $Recipe.translationUnits) {
            $file=Join-Path $UpstreamDir $n
            $obj=Join-Path $BuildOutputDir (($n -replace '[/\\]','_') -replace '\.c$','.obj')
            if (Test-Path -LiteralPath $obj) { throw 'Nonfresh object' }
            $sourceFacts[$n]=Get-FinalTenFact $file
            [void](Invoke-FinalTenNative $cl ($Flags+$incArgs+@('/c',$file,("/Fo"+$obj))) 'MSVC_COMPILE')
            $objectFact=Get-FinalTenFact $obj
            if ($objectFact.bytes -le 0 -or $objectFact.bytes -gt (64MB)) { throw 'Invalid native object size' }
            [void]$objects.Add($obj)
        }
        $sdkLib=Join-Path $PgRoot 'lib\postgres.lib'
        $linkArgs=@('/nologo','/DLL','/MACHINE:X64',("/OUT:"+$dll),("/DEF:"+$def))
        if ($UseExplicitImportLibrary) { $linkArgs += "/IMPLIB:$importLibOut" }
        $linkArgs += @($objects.ToArray()) + @($sdkLib)
        [void](Invoke-FinalTenNative $link $linkArgs 'MSVC_LINK')
    } finally { Pop-Location }
    $dllFact=Get-FinalTenFact $dll
    if ($dllFact.bytes -le 0 -or $dllFact.bytes -gt (64MB)) { throw 'Invalid DLL size' }
    $actual=Get-FinalTenExports (Invoke-FinalTenNative $dump @('/nologo','/exports',$dll) 'DLL_EXPORTS')
    $expected = [System.Collections.Generic.HashSet[string]]::new([string[]]$Recipe.exports,[StringComparer]::Ordinal)
    if (-not $actual.SetEquals($expected)) { throw 'Exact DLL export roster mismatch' }
    $hdr=Invoke-FinalTenNative $dump @('/nologo','/headers',$dll) 'DLL_HEADERS'
    if ($hdr -notmatch '(?im)^\s+8664\s+machine\s+\(x64\)') { throw 'DLL machine mismatch' }
    $importsText=Invoke-FinalTenNative $dump @('/nologo','/imports',$dll) 'DLL_IMPORTS'
    $imports=Get-FinalTenPostgresImports $importsText
    $pgExe=Join-Path $PgRoot 'bin\postgres.exe'
    $pgExports=Get-FinalTenExports (Invoke-FinalTenNative $dump @('/nologo','/exports',$pgExe) 'POSTGRES_EXPORTS')
    if ($imports.Count -eq 0 -or -not $imports.IsSubsetOf($pgExports)) { throw 'PostgreSQL import/export mismatch' }
    foreach ($n in $Recipe.translationUnits) {
        Assert-FinalTenFact (Join-Path $UpstreamDir $n) $sourceFacts[$n]
    }
    $after=[ordered]@{cl=(Get-FinalTenFact $cl);link=(Get-FinalTenFact $link);dumpbin=(Get-FinalTenFact $dump)}
    foreach ($n in $before.Keys) {
        if ($before[$n].bytes -ne $after[$n].bytes -or $before[$n].sha256 -cne $after[$n].sha256) { throw 'Compiler toolchain changed during build' }
    }
    return [ordered]@{flags=$Flags;translationUnits=$sourceFacts;toolchain=$before;dll=$dllFact;exports=@($Recipe.exports);postgresImportCount=$imports.Count;postgresExportCount=$pgExports.Count;sourceProposalCompiled=$true;actualSdkArchiveBoundByAdapter=$false;formalBindingCount=0}
}
function Write-FinalTenBuildReport {
    param([string]$BuildOutputDir,[System.Collections.IDictionary]$Report)
    $path=Join-Path $BuildOutputDir 'final-ten-recipe-readback.json'
    if (Test-Path -LiteralPath $path) { throw 'Nonfresh build report' }
    [IO.File]::WriteAllText($path,($Report|ConvertTo-Json -Depth 30),[Text.UTF8Encoding]::new($false))
}
