#!/usr/bin/env bash
# Ask the profiling engine to re-learn one device (or all of them) while the
# testbed keeps running. Only that device goes back to namespace-confined
# access for one learning window; everyone else keeps their current policy.
# Quarantined devices are refused (release them first).
#
#   ./scripts/relearn.sh plug1
#   ./scripts/relearn.sh all
set -euo pipefail
cd "$(dirname "$0")/.."
target="${1:?usage: $0 <device_id|all>}"
mkdir -p shared/control
: > "shared/control/relearn-${target}.req"
echo "Re-learn requested for ${target} - watch the dashboard events for relearn_started / profile_updated."
