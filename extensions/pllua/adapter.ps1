#Requires -Version 7.0
[CmdletBinding()]
param(
 [Parameter(Mandatory)][string]$PgRoot,
 [Parameter(Mandatory)][string]$UpstreamDir,
 [Parameter(Mandatory)][string]$BuildOutputDir,
 [Parameter(Mandatory)][int]$PostgreSqlMajor
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '../../scripts/msvc-direct-build.ps1')
if ($PostgreSqlMajor -ne 16 -or -not [OperatingSystem]::IsWindows()) {throw 'Only Windows PG16.16'}
$pv=(& (Join-Path $PgRoot 'bin/pg_config.exe') --version).Trim()
if ($LASTEXITCODE -or $pv -cne 'PostgreSQL 16.16') {throw 'Expected installed PG16.16'}
if ((& git -C $UpstreamDir rev-parse HEAD).Trim() -cne '92fe71f07a1ce82e0b75d61167f22b502e758cce' -or $LASTEXITCODE) {throw 'Unexpected PL/Lua source'}
# The reviewed upstream checkout has already passed the original-file gate.
# MSVC requires the DLL export to be on the first declaration. Preserve the
# noreturn annotation and the symbol used by external transform modules.
$declSource=Join-Path $UpstreamDir 'src/pllua.h'
$declPatch=Join-Path $PSScriptRoot 'patches/msvc-export-pending-error.patch'
if ((Get-FileHash -LiteralPath $declSource -Algorithm SHA256).Hash.ToLowerInvariant() -cne '9d40a29c2dfa14aec1df4ca078c7189d6aaab2525d7ba487a9f6129931d78bf3' -or
    (Get-FileHash -LiteralPath $declPatch -Algorithm SHA256).Hash.ToLowerInvariant() -cne '491b2908779aaf062dd0d8795e00fd6fe16c51baca222953509552792eac353c') {
  throw 'Unexpected upstream pllua.h or MSVC export patch bytes'
}
& git -C $UpstreamDir apply --check -- $declPatch
if ($LASTEXITCODE) {throw 'MSVC PL/Lua export patch cannot apply cleanly'}
& git -C $UpstreamDir apply -- $declPatch
if ($LASTEXITCODE -or (Get-FileHash -LiteralPath $declSource -Algorithm SHA256).Hash.ToLowerInvariant() -cne '25dd9517bfe3a3f93257572e19c550014615731cdb558a36ff81016d3617d406') {
  throw 'Unexpected patched pllua.h bytes'
}
Write-Host 'PL_LUA_MSVC_LINKAGE_PATCH_OK declarations=1'
[void](Initialize-MsvcEnvironment -RequiredTools @('cl.exe','link.exe','dumpbin.exe'))
$spec=Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'build-inputs.json') | ConvertFrom-Json
$py=(Get-Command python.exe -ErrorAction Stop).Source
$script=Join-Path $PSScriptRoot 'prepare-inputs.py'
$conf=Join-Path $PSScriptRoot 'build-inputs.json'
$notice=Join-Path $PSScriptRoot 'licenses/LUA-5.4.9-COPYRIGHT'
$err=Join-Path $PSScriptRoot 'dependency/postgresql-16.16-errcodes.txt'
if ((Get-FileHash -LiteralPath $err).Hash.ToLowerInvariant() -cne $spec.postgresql.errcodesSHA256) {throw 'Official PG errcodes bytes mismatch'}
$work=[IO.Directory]::CreateTempSubdirectory('pgextwin-pllua-').FullName
function Run-Native([string]$program,[string[]]$argv) {
 & $program @argv | Out-Host
 if ($LASTEXITCODE) {throw "Command failed: $program exit=$LASTEXITCODE"}
}
New-Item -ItemType Directory -Path $BuildOutputDir -Force | Out-Null
try {
 $tgz=Join-Path $work 'lua.tar.gz'
 Invoke-WebRequest -Uri $spec.lua.archiveURL -TimeoutSec 60 -MaximumRedirection 3 -OutFile $tgz
 $lua=Join-Path $work 'lua'
 Run-Native $py @($script,'extract-lua','--archive',$tgz,'--output',$lua,'--pins',$conf,'--notice',$notice)
 Write-Host 'ORIGINAL_LUA_SOURCE_AND_LICENSE_OK version=5.4.9'
 # prepare-inputs.py flattens lua-5.4.9/src into this exact directory.
 $luaInclude=(Resolve-Path -LiteralPath $lua -ErrorAction Stop).ProviderPath
 foreach ($header in @('lua.h','lauxlib.h','lualib.h','luaconf.h')) {
   $headerPath=Join-Path $luaInclude $header
   if (-not (Test-Path -LiteralPath $headerPath -PathType Leaf) -or
       (Get-FileHash -LiteralPath $headerPath -Algorithm SHA256).Hash.ToLowerInvariant() -cne
         $spec.lua.filesSHA256.PSObject.Properties[$header].Value) {
     throw "Pinned Lua header is missing or mismatched: $header"
   }
 }
 # Construct each native /I token before forming the argument list. PowerShell's
 # comma binds more tightly than +, so @('/I'+$lua,'/I'+$work) is not two tokens.
 $luaIncludeArg="/I$luaInclude"
 $generatedIncludeArg="/I$work"
 $common=@('/nologo','/O2','/MD','/TC','/std:c17','/D_CRT_SECURE_NO_WARNINGS')
 $luaflags=$common+@($luaIncludeArg,'/DLUA_COMPAT_5_3')
 $lo=@(foreach($q in $spec.lua.sources) {
   $o=Join-Path $work ('lua-'+[IO.Path]::GetFileNameWithoutExtension($q)+'.obj')
   Run-Native cl.exe ($luaflags+@('/c',(Join-Path $lua $q),"/Fo$o"))
   $o
 })
 function Lua-Tool([string]$file) {
   $o=Join-Path $work ($file+'.obj');$x=Join-Path $work ($file+'.exe')
   Run-Native cl.exe ($luaflags+@('/c',(Join-Path $lua ($file+'.c')),"/Fo$o"))
   Run-Native link.exe (@('/nologo','/MACHINE:X64',"/OUT:$x",$o)+$lo)
   $x
 }
 $luaExe=Lua-Tool 'lua'
 $luacExe=Lua-Tool 'luac'
 $lv=(& $luaExe '-e' 'print(_VERSION)' | Out-String).Trim()
 if ($LASTEXITCODE -or $lv -cne 'Lua 5.4') {throw 'Wrong compiled Lua interpreter'}
 $chunk=Join-Path $work 'compat.luac'
 Run-Native $luacExe @('-o',$chunk,(Join-Path $UpstreamDir 'src/compat.lua'))
 $coff=Join-Path $work 'compat.obj'
 Run-Native $py @($script,'coff','--chunk',$chunk,'--output',$coff)
 $sources=@($spec.translationUnits|ForEach-Object{Join-Path $UpstreamDir $_})
 $fl=Join-Path $work 'pllua_functable.h'
 $er=Join-Path $work 'plerrcodes.h'
 $data=(& $luaExe (Join-Path $UpstreamDir 'tools/functable.lua') @sources) -join "`n"
 if ($LASTEXITCODE -or [string]::IsNullOrWhiteSpace($data)) {throw 'Upstream table generation failed'}
 [IO.File]::WriteAllText($fl,$data+"`n",[Text.UTF8Encoding]::new($false))
 $data=(& $luaExe (Join-Path $UpstreamDir 'tools/errcodes.lua') $err) -join "`n"
 if ($LASTEXITCODE -or [string]::IsNullOrWhiteSpace($data)) {throw 'Upstream errcodes generation failed'}
 [IO.File]::WriteAllText($er,$data+"`n",[Text.UTF8Encoding]::new($false))
 $incs=@('include/server/port/win32_msvc','include/server/port/win32','include/server','include/internal','include') | ForEach-Object{'/I'+(Join-Path $PgRoot $_)}
 $flags=$common+@('/DWIN32','/DWIN32_NO_STATUS','/D__WINDOWS__','/DLUA_COMPAT_5_3')+@($incs)+@($luaIncludeArg,$generatedIncludeArg)
 if ($luaflags -cnotcontains $luaIncludeArg -or $luaflags -cnotcontains '/DLUA_COMPAT_5_3' -or
     $flags -cnotcontains $luaIncludeArg -or $flags -cnotcontains $generatedIncludeArg) {
   throw 'Lua or generated-header include arguments were not distinct native tokens'
 }
 Write-Host 'PL_LUA_LOCKED_INCLUDE_ARGS_OK version=5.4.9 verifiedHeaders=4'
 $objects=@(foreach($q in $sources) {
   $o=Join-Path $work ('pllua-'+[IO.Path]::GetFileNameWithoutExtension($q)+'.obj')
   Run-Native cl.exe ($flags+@('/c',$q,"/Fo$o"))
   $o
 })
 $pg=Join-Path $PgRoot 'lib/postgres.lib'
 if (-not (Test-Path -LiteralPath $pg -PathType Leaf)) {throw 'Missing standard PostgreSQL import library'}
 $dll=Join-Path $BuildOutputDir 'pllua.dll'
 $def=Join-Path $work 'pllua.def'
 (@('LIBRARY pllua','EXPORTS')+@($spec.exports|ForEach-Object{'  '+$_})) | Set-Content -LiteralPath $def -Encoding ascii
 Run-Native link.exe (@('/nologo','/DLL','/MACHINE:X64',"/DEF:$def","/OUT:$dll",$pg,$coff)+$objects+$lo)
 $got=(& dumpbin.exe /nologo /exports $dll) -join "`n"
 if ($LASTEXITCODE) {throw 'Cannot read DLL exports'}
 foreach($symbol in $spec.exports){if($got -cnotmatch ('(?m)\s'+[regex]::Escape($symbol)+'\s*$')){throw "Missing export $symbol"}}
 if ($got -cnotmatch '(?m)\s+pllua_pending_error_violation\s*$') {throw 'Missing preserved transform export: pllua_pending_error_violation'}
 Write-Host 'PL_LUA_MSVC_TRANSFORM_EXPORT_OK symbol=pllua_pending_error_violation'
 Write-Host 'ADMISSION_NATIVE_EXPORTS_OK extension=pllua pg=16 exports=14'
} finally {
 Remove-Item -LiteralPath $work -Recurse -Force
}
