# Trusted-host local intake only. No fetch, environment scanning, or executable run.
# The delivered ZIP is already an approved upstream public original, not a credential.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$script:WinFlexOriginalVerifier = Join-Path $PSScriptRoot 'verify-winflex-local-original.py'

function Get-WinFlexOriginalStaticReceipt {
    param([string]$Archive)
    $py=(Get-Command python.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
    $raw=@(& $py $script:WinFlexOriginalVerifier '--original' $Archive 2>&1)
    if ($LASTEXITCODE -ne 0) { throw 'HOLD_WIN_FLEX_ORIGINAL_IDENTITY' }
    $result=($raw -join "`n") | ConvertFrom-Json -AsHashtable
    if ($result.status -cne 'LOCAL_ORIGINAL_STATIC_IDENTITY_ONLY' -or $result.executed -ne $false -or $result.formalBindingCount -ne 0) { throw 'Unexpected WinFlex original receipt' }
    return $result
}
function Remove-WinFlexLocalStage {
    param([System.Collections.IDictionary]$Stage)
    if ($null -eq $Stage) { return }
    $dir=$Stage.dir
    $archive=$Stage.archive
    if ([IO.Path]::GetDirectoryName($archive) -cne $dir -or [IO.Path]::GetFileName($archive) -cne 'win_flex_bison-2.5.24.zip') { throw 'Unexpected owned WinFlex stage path' }
    if ((Test-Path -LiteralPath $dir) -and ((Get-Item -LiteralPath $dir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'WinFlex stage became a reparse point' }
    if (Test-Path -LiteralPath $archive) {
        $file=Get-Item -LiteralPath $archive -Force
        if (($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or $file.PSIsContainer) { throw 'WinFlex staged archive is not the owned regular file' }
        $file.IsReadOnly=$false
        Remove-Item -LiteralPath $archive -Force -ErrorAction Stop
    }
    # Delete exactly the now-empty, owned directory, not a recursive tree.
    if (Test-Path -LiteralPath $dir) { [IO.Directory]::Delete($dir,$false) }
}
function Initialize-WinFlexLocalOriginal {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$OriginalArchive,
          [Parameter(Mandatory=$true)][string]$OwnedWorkRoot)
    if ([string]::IsNullOrWhiteSpace($OriginalArchive) -or -not [IO.Path]::IsPathFullyQualified($OriginalArchive)) { throw 'HOLD_WIN_FLEX_ORIGINAL_PROVISIONING' }
    if (-not (Test-Path -LiteralPath $OwnedWorkRoot -PathType Container)) { throw 'Missing owned build work root' }
    $item=Get-Item -LiteralPath $OwnedWorkRoot -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Reparse-point work root' }
    $before=Get-WinFlexOriginalStaticReceipt $OriginalArchive
    $stageDir=[IO.Path]::GetFullPath((Join-Path $OwnedWorkRoot 'winflex-local-original'))
    $stagePath=Join-Path $stageDir 'win_flex_bison-2.5.24.zip'
    $stage=[ordered]@{dir=$stageDir;archive=$stagePath}
    if (Test-Path -LiteralPath $stageDir) { throw 'Nonfresh WinFlex stage path' }
    [void][IO.Directory]::CreateDirectory($stageDir)
    try {
        [IO.File]::Copy($OriginalArchive,$stagePath,$false)
        $copied=Get-WinFlexOriginalStaticReceipt $stagePath
        if ($copied.archive.bytes -ne $before.archive.bytes -or $copied.archive.sha256 -cne $before.archive.sha256 -or
            $copied.member.sha256 -cne $before.member.sha256 -or $copied.memberCount -ne $before.memberCount) { throw 'WinFlex staged bytes changed' }
        # Accidental-write protection only; the executing token/ACL and egress
        # isolation must be established by the approved actual run.
        (Get-Item -LiteralPath $stagePath -Force).IsReadOnly=$true
        $stage['extra']=[ordered]@{PGEXTWIN_PINNED_WINFLEX_ARCHIVE=$stagePath}
        $stage['receipt']=$copied
        return $stage
    } catch {
        Remove-WinFlexLocalStage $stage
        throw
    }
}
