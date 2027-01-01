[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$PgRoot,[Parameter(Mandatory=$true)][string]$UpstreamDir,[Parameter(Mandatory=$true)][string]$BuildOutputDir,[Parameter(Mandatory=$true)][int]$PostgreSqlMajor)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if($PostgreSqlMajor -ne 17){throw 'PG17 fixed candidate only'}
$pg=$PgRoot
$pin='a8b8a2739bab1f7a07445b1c911e2bd1abf67784'
$sodiumPin='b31e16007ab367999aa20228e6e47bb069dd0693'
if((& git -C $UpstreamDir rev-parse HEAD).Trim() -cne $pin -or $LASTEXITCODE -ne 0){throw 'Upstream pin mismatch'}
$root=Join-Path $BuildOutputDir 'work'
New-Item -ItemType Directory -Path $root | Out-Null
function Run([string]$Exe,[string[]]$ArgsList){
 & $Exe @ArgsList | Out-Host
 if($LASTEXITCODE -ne 0){throw "$Exe failed ($LASTEXITCODE)"}
}
function Clone-Pinned([string]$Url,[string]$Dir,[string]$Commit) {
 Run 'git' @('-c','core.autocrlf=false','clone','--no-checkout','--quiet',$Url,$Dir)
 Run 'git' @('-C',$Dir,'-c','core.autocrlf=false','checkout','--detach','--quiet',$Commit)
 $actual=(& git -C $Dir rev-parse HEAD).Trim()
 if($LASTEXITCODE -ne 0 -or $actual -cne $Commit){throw 'Source pin mismatch'}
}

 $vswhere=Join-Path ([Environment]::GetEnvironmentVariable('ProgramFiles(x86)')) 'Microsoft Visual Studio\Installer\vswhere.exe'
 $vs=(& $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath | Select-Object -First 1)
 if(!$vs){throw 'MSVC installation missing'}
 $vcvars=Join-Path $vs 'VC\Auxiliary\Build\vcvars64.bat'
 $envDump=cmd /c ('"' + $vcvars + '" >nul 2>&1 && set')
 if($LASTEXITCODE -ne 0){throw 'vcvars64 failed'}
 foreach($line in $envDump){if($line -match '^([^=]+)=(.*)$'){Set-Item -Path "Env:$($matches[1])" -Value $matches[2]}}
 $src=Join-Path $root 'pgsodium'
 $sodium=Join-Path $root 'libsodium'
 Clone-Pinned $UpstreamDir $src $pin
 Clone-Pinned 'https://github.com/jedisct1/libsodium.git' $sodium $sodiumPin
 # Scratch-only adjustment: match PostgreSQL/extension dynamic CRT.
 $props=Join-Path $sodium 'builds\msvc\properties\ReleaseLIB.props'
 $propsText=[IO.File]::ReadAllText($props)
 $old='<RuntimeLibrary>MultiThreaded</RuntimeLibrary>'
 if(([regex]::Matches($propsText,[regex]::Escape($old))).Count -ne 1){throw 'Unexpected libsodium CRT preimage'}
 [IO.File]::WriteAllText($props,$propsText.Replace($old,'<RuntimeLibrary>MultiThreadedDLL</RuntimeLibrary>'))
 $solution=Join-Path $sodium 'builds\msvc\vs2022\libsodium.sln'
 Run 'msbuild.exe' @($solution,'/m','/p:Configuration=StaticRelease','/p:Platform=x64','/verbosity:minimal')
 $libs=@(Get-ChildItem (Join-Path $sodium 'bin') -Recurse -File -Filter 'libsodium.lib')
 if($libs.Count -ne 1){throw 'Static libsodium.lib not uniquely found'}
 $sodiumLib=$libs[0].FullName
 $incSodium=Join-Path $sodium 'src\libsodium\include'
 if(!(Test-Path (Join-Path $incSodium 'sodium.h'))){throw 'sodium.h missing'}
 # Upstream provides Windows access/getline support; replace only POSIX header.
 $header=Join-Path $src 'src\pgsodium.h'
 $headerText=[IO.File]::ReadAllText($header)
 $headerOld='#include <unistd.h>'
 if(([regex]::Matches($headerText,[regex]::Escape($headerOld))).Count -ne 1){throw 'Unexpected pgsodium header preimage'}
 $headerNew="#ifdef _WIN32" + [char]10 + '#include <io.h>' + [char]10 + '#else' + [char]10 + '#include <unistd.h>' + [char]10 + '#endif'
 [IO.File]::WriteAllText($header,$headerText.Replace($headerOld,$headerNew))
 $build=Join-Path $root 'build'
 New-Item -ItemType Directory -Path $build | Out-Null
 $incs=@('include/server/port/win32_msvc','include/server/port/win32','include/server','include') | ForEach-Object {'/I'+(Join-Path $pg $_)}
 $incs += '/I'+$incSodium
 $sources=@(Get-ChildItem (Join-Path $src 'src') -File -Filter '*.c' | Sort-Object Name)
 if(!$sources.Count){throw 'Extension sources missing'}
 $objects=@()
 $exports=@('Pg_magic_func','_PG_init')
 foreach($source in $sources){
  $obj=Join-Path $build ($source.BaseName+'.obj')
  Run 'cl.exe' (@('/nologo','/O2','/MD','/TC','/std:c17','/utf-8','/DWIN32','/D__WINDOWS__','/D_CRT_SECURE_NO_WARNINGS','/DSODIUM_STATIC')+$incs+@('/c',$source.FullName,"/Fo$obj"))
  $objects += $obj
  foreach($m in [regex]::Matches([IO.File]::ReadAllText($source.FullName),'PG_FUNCTION_INFO_V1\s*\(\s*(\w+)\s*\)')){
   $exports += @($m.Groups[1].Value,('pg_finfo_'+$m.Groups[1].Value))
  }
 }
 $exports=@($exports | Sort-Object -Unique)
 $def=Join-Path $build 'pgsodium.def'
 @('LIBRARY pgsodium','EXPORTS')+@($exports | ForEach-Object {"  $_"}) | Set-Content $def -Encoding ascii
 $dll=Join-Path $build 'pgsodium.dll'
 Run 'link.exe' (@('/nologo','/DLL','/MACHINE:X64',"/DEF:$def","/OUT:$dll")+$objects+@($sodiumLib,(Join-Path $pg 'lib\postgres.lib'),'advapi32.lib','bcrypt.lib','ws2_32.lib'))
 $deps=(& dumpbin.exe /DEPENDENTS $dll | Out-String)
 if($LASTEXITCODE -ne 0 -or $deps -match '(?im)^\s*libsodium\.dll\s*$'){throw 'Static libsodium dependency check failed'}
 $sqlFiles=@(Get-ChildItem (Join-Path $src 'extension') -File -Filter 'pgsodium--*.sql')
 if(!$sqlFiles.Count){throw 'Extension SQL missing'}

$release=Join-Path $BuildOutputDir 'Release'
New-Item -ItemType Directory -Path (Join-Path $release 'lib'),(Join-Path $release 'share/extension'),(Join-Path $release 'licenses') | Out-Null
Copy-Item -LiteralPath $dll -Destination (Join-Path $release 'lib/pgsodium.dll')
Copy-Item -LiteralPath (Join-Path $src 'pgsodium.control') -Destination (Join-Path $release 'share/extension/pgsodium.control')
$roster=Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'sql-inventory.json') | ConvertFrom-Json
if ($sqlFiles.Count -ne $roster.Count){throw 'SQL roster differs'}
foreach ($entry in $roster) {
 $source=Join-Path $src $entry.path
 if ((& git -C $src hash-object -- $entry.path).Trim() -cne $entry.sha -or $LASTEXITCODE -ne 0 -or (Get-Item -LiteralPath $source).Length -ne $entry.size){throw "SQL source mismatch: $($entry.path)"}
 Copy-Item -LiteralPath $source -Destination (Join-Path $release ('share/extension/'+(Split-Path -Leaf $entry.path)))
}
$license=Join-Path $sodium 'LICENSE'
if ((& git -C $sodium hash-object -- LICENSE).Trim() -cne '95c22fbadfa457cd7898ebe96aaa05147589b655' -or $LASTEXITCODE -ne 0){throw 'libsodium LICENSE blob mismatch'}
Copy-Item -LiteralPath $license -Destination (Join-Path $release 'licenses/libsodium-LICENSE')
Write-Output 'PGSODIUM_CENTRAL_ADAPTER_PASS'
