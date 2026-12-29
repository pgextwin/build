[CmdletBinding()]
param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$ResolverArgs
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$PSNativeCommandUseErrorActionPreference = $false

# Thin Windows-CI wrapper around resolve_postgresql.py (single source of
# truth, stdlib only). Owner-approved 2026-12-29 1A/3A/4A: auto-resolution
# for staging candidate/probe CI and local tests; formal production stays
# fixed-pin (2A deferred). Examples:
#   ./scripts/resolve-postgresql.ps1 resolve --major 18
#   ./scripts/resolve-postgresql.ps1 download --major 18 --dest-dir $env:RUNNER_TEMP\pg
#   ./scripts/resolve-postgresql.ps1 diff --metadata metadata/postgresql.json
$script = Join-Path $PSScriptRoot 'resolve_postgresql.py'
if (-not (Test-Path -LiteralPath $script -PathType Leaf)) {
    throw "resolve_postgresql.py not found next to this wrapper."
}
$python = $null
foreach ($candidate in @('python', 'python3', 'py')) {
    $cmd = Get-Command $candidate -ErrorAction SilentlyContinue
    if ($cmd) { $python = $cmd.Source; break }
}
if (-not $python) { throw 'Python 3 is required for resolve_postgresql.py.' }
& $python $script @ResolverArgs
exit $LASTEXITCODE
