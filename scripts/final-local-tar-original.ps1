# Trusted Windows host, local original admission. No download or executable run.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$script:FinalLocalTarVerifier = Join-Path $PSScriptRoot 'verify-final-local-tar-original.py'

function Assert-LocalFixedOriginalPath {
    param([Parameter(Mandatory=$true)][string]$Archive)
    # Drive-qualified, regular, non-reparse local file, not UNC/device/ADS.
    if ($Archive -cnotmatch '^[A-Za-z]:[\\/][^:]+$' -or
        -not [IO.Path]::IsPathFullyQualified($Archive)) { throw 'HOLD_LOCAL_ORIGINAL_PATH' }
    $full=[IO.Path]::GetFullPath($Archive)
    $root=[IO.Path]::GetPathRoot($full)
    if ([IO.DriveInfo]::new($root).DriveType -ne [IO.DriveType]::Fixed) {
        throw 'HOLD_LOCAL_ORIGINAL_NOT_FIXED_DRIVE'
    }
    $item=Get-Item -LiteralPath $full -Force -ErrorAction Stop
    if ($item.PSIsContainer) { throw 'HOLD_LOCAL_ORIGINAL_FILE' }
    while ($null -ne $item) {
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'HOLD_LOCAL_ORIGINAL_REPARSE'
        }
        if ($item -is [IO.FileInfo]) { $item=$item.Directory }
        else { $item=$item.Parent }
    }
}
function Get-FinalLocalTarReceipt {
    param([string]$Archive,[ValidateSet('curl','pg-core')][string]$Kind,[string]$PgVersion='')
    Assert-LocalFixedOriginalPath $Archive
    $py=(Get-Command python.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
    $argsList=@($script:FinalLocalTarVerifier,'--original',$Archive,'--kind',$Kind)
    if ($PgVersion) { $argsList+=@('--pg-version',$PgVersion) }
    $raw=@(& $py @argsList 2>&1)
    if ($LASTEXITCODE -ne 0) { throw 'HOLD_LOCAL_SOURCE_STATIC_IDENTITY' }
    $result=($raw -join "`n") | ConvertFrom-Json -AsHashtable
    if ($result.status -cne 'LOCAL_SOURCE_STATIC_IDENTITY_ONLY' -or
        $result.kind -cne $Kind -or [string]$result.pgVersion -cne $PgVersion -or
        $result.executed -ne $false -or $result.formalBindingCount -ne 0 -or
        $result.archive.sha256 -cnotmatch '^[a-f0-9]{64}$' -or $result.archive.bytes -le 0) {
        throw 'Unexpected local source receipt'
    }
    return $result
}
function Remove-FinalLocalTarStage {
    param([System.Collections.IDictionary]$Stage)
    if ($null -eq $Stage) { return }
    $dir=$Stage.dir
    $archive=$Stage.archive
    if ([IO.Path]::GetDirectoryName($archive) -cne $dir -or
        [IO.Path]::GetFileName($archive) -cne $Stage.name) { throw 'Unexpected owned local-source stage path' }
    if ((Test-Path -LiteralPath $dir) -and ((Get-Item -LiteralPath $dir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Local-source stage became a reparse point'
    }
    if (Test-Path -LiteralPath $archive) {
        Assert-LocalFixedOriginalPath $archive
        (Get-Item -LiteralPath $archive -Force).IsReadOnly=$false
        Remove-Item -LiteralPath $archive -Force -ErrorAction Stop
    }
    if (Test-Path -LiteralPath $dir) { [IO.Directory]::Delete($dir,$false) }
}
function Initialize-FinalLocalTarOriginal {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$OriginalArchive,
          [Parameter(Mandatory=$true)][string]$OwnedWorkRoot,
          [Parameter(Mandatory=$true)][ValidateSet('curl','pg-core')][string]$Kind,
          [string]$PgVersion='')
    if (-not (Test-Path -LiteralPath $OwnedWorkRoot -PathType Container)) { throw 'Missing owned build work root' }
    $item=Get-Item -LiteralPath $OwnedWorkRoot -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Reparse-point work root' }
    $before=Get-FinalLocalTarReceipt -Archive $OriginalArchive -Kind $Kind -PgVersion $PgVersion
    $dir=[IO.Path]::GetFullPath((Join-Path $OwnedWorkRoot "$Kind-local-original"))
    $path=Join-Path $dir $before.archiveName
    $stage=[ordered]@{dir=$dir;archive=$path;name=$before.archiveName;kind=$Kind;pgVersion=$PgVersion}
    if (Test-Path -LiteralPath $dir) { throw 'Nonfresh local-source stage path' }
    [void][IO.Directory]::CreateDirectory($dir)
    try {
        [IO.File]::Copy($OriginalArchive,$path,$false)
        $copied=Get-FinalLocalTarReceipt -Archive $path -Kind $Kind -PgVersion $PgVersion
        if ($copied.archive.bytes -ne $before.archive.bytes -or
            $copied.archive.sha256 -cne $before.archive.sha256 -or
            $copied.memberCount -ne $before.memberCount -or
            ($copied.requiredMembers | ConvertTo-Json -Depth 8 -Compress) -cne
                ($before.requiredMembers | ConvertTo-Json -Depth 8 -Compress)) { throw 'Local-source staged bytes changed' }
        (Get-Item -LiteralPath $path -Force).IsReadOnly=$true
        $key=if ($Kind -ceq 'curl') {'PGEXTWIN_PINNED_CURL_SOURCE_ARCHIVE'} else {'PGEXTWIN_PINNED_PG_CORE_SOURCE_ARCHIVE'}
        $stage['extra']=[ordered]@{}
        $stage['extra'][$key]=$path
        $stage['receipt']=$copied
        return $stage
    } catch {
        Remove-FinalLocalTarStage $stage
        throw
    }
}
