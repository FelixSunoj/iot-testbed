# Resets the testbed to its initial state (AT2 2.1 "ability to reset the
# testbed to its initial state before each test"): stops all containers,
# clears learned profiles / logs / the events database, restores the
# learning-mode ACL, and leaves it ready for `docker compose up -d --build`.
#
# Run from PowerShell: .\scripts\reset.ps1

$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")

Write-Host "Stopping containers..."
docker compose down

Write-Host "Clearing profiles, database and logs..."
Remove-Item -Force -ErrorAction SilentlyContinue shared/profiles/*.json, shared/profiles/*.txt
Remove-Item -Force -ErrorAction SilentlyContinue shared/profiles/history/*.json, shared/analysis/*.json, shared/control/*.req, shared/control/*.json
Remove-Item -Force -ErrorAction SilentlyContinue shared/data/testbed.db, shared/data/testbed.db-wal, shared/data/testbed.db-shm
New-Item -ItemType File -Force -Path mosquitto/log/mosquitto.log | Out-Null

Write-Host "Restoring credentials + learning-mode ACL..."
& (Join-Path $PSScriptRoot "setup_credentials.ps1")

Write-Host "Reset complete. Start again with: docker compose up -d --build"
