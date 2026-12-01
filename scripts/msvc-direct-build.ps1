Set-StrictMode -Version Latest

function Get-MsvcFixedInstallRoots {
    return @(
        "C:\Program Files\Microsoft Visual Studio\18\Enterprise",
        "C:\Program Files\Microsoft Visual Studio\18\Professional",
        "C:\Program Files\Microsoft Visual Studio\18\Community",
        "C:\Program Files\Microsoft Visual Studio\18\BuildTools",
        "C:\Program Files\Microsoft Visual Studio\2022\Enterprise",
        "C:\Program Files\Microsoft Visual Studio\2022\Professional",
        "C:\Program Files\Microsoft Visual Studio\2022\Community",
        "C:\Program Files\Microsoft Visual Studio\2022\BuildTools"
    )
}

function Get-VswhereExecutablePath {
    $programFilesX86 = [Environment]::GetEnvironmentVariable("ProgramFiles(x86)")
    if ([string]::IsNullOrWhiteSpace($programFilesX86)) {
        return ""
    }
    return (Join-Path $programFilesX86 "Microsoft Visual Studio\Installer\vswhere.exe")
}

function Invoke-VswhereQuery {
    param(
        [Parameter(Mandatory = $true)]
        [string]$VswherePath,

        [Parameter(Mandatory = $true)]
        [string[]]$Arguments,

        [Parameter(Mandatory = $true)]
        [string]$Label
    )

    if ([string]::IsNullOrWhiteSpace($VswherePath) -or -not (Test-Path -LiteralPath $VswherePath)) {
        Write-Host "[diag] vswhere query '$Label': skipped (not-found)"
        return ""
    }

    $prevErrorAction = $ErrorActionPreference
    try {
        $ErrorActionPreference = "Continue"
        $rawLines = @(& $VswherePath @Arguments 2>$null)
        $exitCode = $LASTEXITCODE
    } catch {
        Write-Host "[diag] vswhere query '$Label': exception=$($_.Exception.Message)"
        return ""
    } finally {
        $ErrorActionPreference = $prevErrorAction
    }

    Write-Host "[diag] vswhere query '$Label': exit=$exitCode lines=$($rawLines.Count)"
    if ($exitCode -ne 0) {
        return ""
    }

    foreach ($line in $rawLines) {
        if ($null -ne $line) {
            $trimmed = "$line".Trim()
            if (-not [string]::IsNullOrWhiteSpace($trimmed)) {
                return $trimmed
            }
        }
    }

    return ""
}

function Resolve-VswhereProperty {
    param(
        [Parameter(Mandatory = $false)]
        [string]$Property = "installationPath"
    )

    $vswhere = Get-VswhereExecutablePath
    $vswhereExists = (-not [string]::IsNullOrWhiteSpace($vswhere)) -and (Test-Path -LiteralPath $vswhere)
    if (-not $vswhereExists) {
        Write-Host "[diag] vswhere not found at '$vswhere'; skipping vswhere lookup for '$Property'."
        return ""
    }

    $queries = @(
        @{
            Label = "default"
            Args  = @("-latest", "-products", "*", "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property", $Property)
        },
        @{
            Label = "prerelease"
            Args  = @("-latest", "-prerelease", "-products", "*", "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property", $Property)
        },
        @{
            Label = "unfiltered"
            Args  = @("-latest", "-property", $Property)
        },
        @{
            Label = "unfiltered-prerelease"
            Args  = @("-latest", "-prerelease", "-products", "*", "-property", $Property)
        }
    )

    foreach ($query in $queries) {
        $value = Invoke-VswhereQuery -VswherePath $vswhere -Arguments $query.Args -Label $query.Label
        if (-not [string]::IsNullOrWhiteSpace($value)) {
            return $value
        }
    }

    return ""
}

function Get-VswhereAllDiagnostics {
    $vswhere = Get-VswhereExecutablePath
    if ([string]::IsNullOrWhiteSpace($vswhere) -or -not (Test-Path -LiteralPath $vswhere)) {
        return [pscustomobject]@{
            ExitCode = -1
            Summary  = "NOT-FOUND ('$vswhere')"
        }
    }

    $prevErrorAction = $ErrorActionPreference
    try {
        $ErrorActionPreference = "Continue"
        $rawLines = @(& $vswhere -all -format json 2>&1)
        $exitCode = $LASTEXITCODE
    } catch {
        return [pscustomobject]@{
            ExitCode = -1
            Summary  = "EXCEPTION: $($_.Exception.Message)"
        }
    } finally {
        $ErrorActionPreference = $prevErrorAction
    }

    $joined = (@($rawLines | Where-Object { $null -ne $_ } | ForEach-Object { "$_" }) -join "`n").Trim()
    $summary = if ([string]::IsNullOrWhiteSpace($joined)) {
        "EMPTY"
    } elseif ($joined.Length -gt 2000) {
        $joined.Substring(0, 2000)
    } else {
        $joined
    }

    Write-Host "[diag] vswhere -all -format json (exit=$exitCode, len=$($joined.Length)): $summary"
    return [pscustomobject]@{
        ExitCode = $exitCode
        Summary  = $summary
    }
}

function Import-VsDevEnvironment {
    param(
        [Parameter(Mandatory = $true)]
        [string]$BatchPath,

        [Parameter(Mandatory = $false)]
        [bool]$PassArchAmd64 = $false
    )

    $env:PGEXTWIN_VS_BAT = $BatchPath
    $prevErrorAction = $ErrorActionPreference
    try {
        $ErrorActionPreference = "Continue"
        if ($PassArchAmd64) {
            $envLines = @(& cmd.exe /d /s /c 'call "%PGEXTWIN_VS_BAT%" -arch=amd64 -host_arch=amd64 && set')
        } else {
            $envLines = @(& cmd.exe /d /s /c 'call "%PGEXTWIN_VS_BAT%" && set')
        }
        $cmdExit = $LASTEXITCODE
    } catch {
        Write-Host "[diag] Failed to invoke VS dev env batch '$BatchPath' (archFlag=$PassArchAmd64): $($_.Exception.Message)"
        return $false
    } finally {
        $ErrorActionPreference = $prevErrorAction
        Remove-Item Env:PGEXTWIN_VS_BAT -ErrorAction SilentlyContinue
    }

    Write-Host "[diag] Imported VS dev env via '$BatchPath' (archFlag=$PassArchAmd64): exit=$cmdExit lines=$($envLines.Count)"
    if ($cmdExit -ne 0) {
        return $false
    }

    foreach ($line in $envLines) {
        if ($null -ne $line) {
            $text = "$line"
            $eqIdx = $text.IndexOf('=')
            if ($eqIdx -gt 0) {
                $name = $text.Substring(0, $eqIdx)
                $val = $text.Substring($eqIdx + 1)
                if ($name -notmatch '^[=:]' -and $name -ne 'PGEXTWIN_VS_BAT') {
                    [System.Environment]::SetEnvironmentVariable($name, $val, [System.EnvironmentVariableTarget]::Process)
                }
            }
        }
    }

    return $true
}

function Test-MsvcRequiredTools {
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$RequiredTools
    )

    $missing = @()
    $resolved = @{}
    foreach ($tool in $RequiredTools) {
        $cmd = Get-Command $tool -ErrorAction SilentlyContinue
        if ($null -eq $cmd) {
            $missing += $tool
        } else {
            $resolved[$tool] = $cmd.Source
        }
    }

    return [pscustomobject]@{
        Success  = ($missing.Count -eq 0)
        Missing  = $missing
        Resolved = $resolved
    }
}

function Invoke-MsvcRootCandidate {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Root,

        [Parameter(Mandatory = $true)]
        [string]$Source,

        [Parameter(Mandatory = $true)]
        [string[]]$ToolsToVerify,

        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [System.Collections.Generic.List[string]]$CheckedCandidates
    )

    $scripts = @(
        @{ Path = (Join-Path $Root "Common7\Tools\VsDevCmd.bat"); PassArchAmd64 = $true },
        @{ Path = (Join-Path $Root "VC\Auxiliary\Build\vcvars64.bat"); PassArchAmd64 = $false }
    )

    foreach ($entry in $scripts) {
        $batPath = $entry.Path
        if (-not (Test-Path -LiteralPath $batPath)) {
            $CheckedCandidates.Add("${Source}:'$batPath'=not-found")
            continue
        }

        Write-Host "[diag] Trying $Source VS dev script: '$batPath' (archFlag=$($entry.PassArchAmd64))"
        $imported = Import-VsDevEnvironment -BatchPath $batPath -PassArchAmd64 $entry.PassArchAmd64
        if (-not $imported) {
            $CheckedCandidates.Add("${Source}:'$batPath'=import-failed")
            continue
        }

        $toolCheck = Test-MsvcRequiredTools -RequiredTools $ToolsToVerify
        if ($toolCheck.Success) {
            foreach ($tool in $ToolsToVerify) {
                Write-Host "[diag] $tool after VS dev env init: $($toolCheck.Resolved[$tool])"
            }
            return [pscustomobject]@{
                Root      = $Root
                BatchPath = $batPath
                Source    = $Source
                ClPath    = $toolCheck.Resolved["cl.exe"]
            }
        }

        $CheckedCandidates.Add("${Source}:'$batPath'=missing-tools($($toolCheck.Missing -join ','))")
    }

    return $null
}

function Initialize-MsvcEnvironment {
    param(
        [Parameter(Mandatory = $false)]
        [string[]]$RequiredTools = @("cl.exe")
    )

    $toolsToVerify = @("cl.exe")
    foreach ($tool in $RequiredTools) {
        if (-not [string]::IsNullOrWhiteSpace($tool) -and ($toolsToVerify -notcontains $tool)) {
            $toolsToVerify += $tool
        }
    }

    $checkedCandidates = [System.Collections.Generic.List[string]]::new()
    $triedRoots = [System.Collections.Generic.List[string]]::new()

    # 1. Fixed paths first (VS 18 Enterprise VsDevCmd.bat -> vcvars64.bat, then remaining roots newest-first).
    foreach ($root in (Get-MsvcFixedInstallRoots)) {
        $triedRoots.Add($root)
        $result = Invoke-MsvcRootCandidate -Root $root -Source "fixed-path" -ToolsToVerify $toolsToVerify -CheckedCandidates $checkedCandidates
        if ($null -ne $result) {
            return $result
        }
    }

    # 2. Fallback to vswhere only if all fixed paths failed.
    $vswhereRoot = Resolve-VswhereProperty -Property "installationPath"
    if (-not [string]::IsNullOrWhiteSpace($vswhereRoot)) {
        if ($triedRoots -notcontains $vswhereRoot) {
            $result = Invoke-MsvcRootCandidate -Root $vswhereRoot -Source "vswhere" -ToolsToVerify $toolsToVerify -CheckedCandidates $checkedCandidates
            if ($null -ne $result) {
                return $result
            }
        } else {
            $checkedCandidates.Add("vswhere:'$vswhereRoot'=already-tried")
        }
    } else {
        $checkedCandidates.Add("vswhere=no-instance")
    }

    # 3. All candidates failed: gather vswhere -all diagnostics without throwing and raise one diagnostic error.
    $vswhereDiag = Get-VswhereAllDiagnostics
    throw "Failed to initialize Visual Studio developer environment and locate required tools ($($toolsToVerify -join ', ')) (checked: $($checkedCandidates -join '; ')). vswhere -all -format json (exit=$($vswhereDiag.ExitCode)): $($vswhereDiag.Summary)"
}

function Get-MsvcCompilerCandidates {
    $candidates = [System.Collections.Generic.List[string]]::new()

    # 1. Fixed paths first (newest first, starting with VS 18 Enterprise).
    foreach ($root in (Get-MsvcFixedInstallRoots)) {
        $toolsRoot = Join-Path $root "VC\Tools\MSVC"
        $toolRoots = @(Get-ChildItem -Path $toolsRoot -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending)
        foreach ($toolRoot in $toolRoots) {
            $candidate = Join-Path $toolRoot.FullName "bin\Hostx64\x64\cl.exe"
            if (Test-Path -LiteralPath $candidate) {
                $candidates.Add($candidate)
            }
        }
    }

    # 2. Fallback to vswhere only if fixed paths yielded no cl.exe.
    if ($candidates.Count -eq 0) {
        $installation = Resolve-VswhereProperty -Property "installationPath"
        if (-not [string]::IsNullOrWhiteSpace($installation)) {
            $toolsRoot = Join-Path $installation.Trim() "VC\Tools\MSVC"
            $toolRoots = @(Get-ChildItem -Path $toolsRoot -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending)
            foreach ($toolRoot in $toolRoots) {
                $candidate = Join-Path $toolRoot.FullName "bin\Hostx64\x64\cl.exe"
                if (Test-Path -LiteralPath $candidate) {
                    $candidates.Add($candidate)
                }
            }
        }
    }

    return @($candidates)
}
