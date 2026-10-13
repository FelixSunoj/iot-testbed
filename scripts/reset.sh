#!/usr/bin/env bash
# Resets the testbed to its initial state (AT2 2.1 "ability to reset the
# testbed to its initial state before each test"): stops all containers,
# clears learned profiles / logs / the events database, restores the
# learning-mode ACL, and leaves it ready for `docker compose up -d --build`.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "Stopping containers..."
docker compose down

echo "Clearing profiles, database and logs..."
rm -f shared/profiles/*.json shared/profiles/*.txt
rm -f shared/profiles/history/*.json shared/analysis/*.json shared/control/*.req shared/control/*.json
rm -f shared/data/testbed.db shared/data/testbed.db-wal shared/data/testbed.db-shm
: > mosquitto/log/mosquitto.log

echo "Restoring credentials + learning-mode ACL..."
./scripts/setup_credentials.sh

echo "Reset complete. Start again with: docker compose up -d --build"
