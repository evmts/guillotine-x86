#!/usr/bin/env bash
# Run inside cf_run.sh with NEED_HILLCLIMB=1 (and optionally PEER_BINS=guillotine-cpp):
# the 214-workload evm-hillclimb fleet benchmark for guillotine-x86 against Zig
# Guillotine, with every peer binary found in /tmp/bins timed in the same box.
#   FLEET_MODES=warm,cold  FLEET_TIER=full  FLEET_FILTER=<substr>  FLEET_WORST=25
set -euo pipefail
ENGINES="guillotine"
for peer in guillotine-cpp guillotine-c; do
  [[ -x /tmp/bins/$peer-bench ]] && ENGINES+=",$peer"
done
ENGINES+=",guillotine-x86"
EXTRA=()
[[ -n "${FLEET_FILTER:-}" ]] && EXTRA+=(--filter "$FLEET_FILTER")
PIN=""
if command -v taskset >/dev/null 2>&1 && taskset -c 0 true 2>/dev/null; then PIN="taskset -c 0"; fi
$PIN python3 -u /tmp/hillclimb/runner/hillclimb.py \
  --workloads-dir /tmp/hillclimb/workloads/dev --bins-dir /tmp/bins \
  --engines "$ENGINES" \
  --engine-bin guillotine-x86=/work/zig-out/bin/guillotine-x86-bench:guillotine-x86 \
  --reference guillotine --candidate guillotine-x86 \
  --modes "${FLEET_MODES:-warm,cold}" --tier "${FLEET_TIER:-full}" \
  --json-out /tmp/fleet.json "${EXTRA[@]}" > /tmp/fleet.log 2>&1 || { tail -40 /tmp/fleet.log; exit 1; }
grep -E "HILLCLIMB COMPOSITE|OVERALL SCORE|^  guillotine|Category Breakdown|^    [a-z_0-9]+ *: " /tmp/fleet.log || true
python3 "$(dirname "$0")/fleet_report.py" /tmp/fleet.json "${FLEET_WORST:-25}"
