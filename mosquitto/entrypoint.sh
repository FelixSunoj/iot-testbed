#!/bin/sh
# Runs mosquitto in the foreground process group, but also watches
# acl.conf for changes written by the profiling-engine / enforcement-
# gateway containers (via the shared mosquitto/config volume) and sends
# SIGHUP so the broker reloads the password + ACL files WITHOUT dropping
# already-connected devices. Docker containers don't share a PID
# namespace, so this has to live inside the mosquitto container itself
# rather than the writer containers trying to signal it directly.
set -e

/usr/sbin/mosquitto -c /mosquitto/config/mosquitto.conf &
MOSQ_PID=$!

(
  while inotifywait -e close_write,move,create,modify /mosquitto/config/acl.conf 2>/dev/null; do
    echo "[mosquitto-entrypoint] acl.conf changed -> reloading (SIGHUP)"
    kill -HUP "$MOSQ_PID" 2>/dev/null || true
  done
) &

wait "$MOSQ_PID"
