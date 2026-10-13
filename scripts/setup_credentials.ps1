# One-time (or post-reset) setup: generates the Mosquitto password file
# and resets the ACL to learning mode, using the mosquitto image itself so
# nothing needs to be installed on the host besides Docker.
#
# NOTE: these are fixed demo credentials for an isolated, offline student
# testbed only (AT2 3.2 "Out of Scope" excludes production hardening).
#
# Run from PowerShell: .\scripts\setup_credentials.ps1
# (If PowerShell blocks the script, run once as admin:
#  Set-ExecutionPolicy -Scope CurrentUser RemoteSigned)

$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")

docker compose build mosquitto
if ($LASTEXITCODE -ne 0) { throw "docker compose build failed" }

$cmd = @'
set -e
rm -f /mosquitto/config/passwd
touch /mosquitto/config/passwd
mosquitto_passwd -b /mosquitto/config/passwd plug1   plug1-demo-pass
mosquitto_passwd -b /mosquitto/config/passwd camera1 camera1-demo-pass
mosquitto_passwd -b /mosquitto/config/passwd sensor1 sensor1-demo-pass
mosquitto_passwd -b /mosquitto/config/passwd plug2   plug2-demo-pass
mosquitto_passwd -b /mosquitto/config/passwd sensor2 sensor2-demo-pass
cp /mosquitto/config/acl.conf.learning-mode /mosquitto/config/acl.conf
echo "credentials + learning-mode ACL written"
'@

docker compose run --rm --entrypoint sh mosquitto -c $cmd
if ($LASTEXITCODE -ne 0) { throw "credential setup failed" }

Write-Host "Done. Next: docker compose up -d --build"
