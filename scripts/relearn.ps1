# Ask the profiling engine to re-learn one device (or all of them) while the
# testbed keeps running. Only that device goes back to namespace-confined
# access for one learning window; everyone else keeps their current policy.
# Quarantined devices are refused (release them first).
#
# Run from PowerShell:  .\scripts\relearn.ps1 plug1
#                       .\scripts\relearn.ps1 all
param([Parameter(Mandatory = $true)][string]$Device)

$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
New-Item -ItemType Directory -Force -Path shared/control | Out-Null
New-Item -ItemType File -Force -Path "shared/control/relearn-$Device.req" | Out-Null
Write-Host "Re-learn requested for $Device - watch the dashboard events for relearn_started / profile_updated."
