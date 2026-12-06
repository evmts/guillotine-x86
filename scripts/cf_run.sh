#!/usr/bin/env bash
# Run Zig 0.17.1 + raw x86-64 assembly EVM builds, unit tests, EEST, and benchmarks on Cloudflare (cfbox).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CFBOX="$HOME/.vibe-orch/bin/cfbox"

NEED_EEST="${NEED_EEST:-0}"
NEED_BENCH="${NEED_BENCH:-0}"
USE_BUILD_CACHE="${USE_BUILD_CACHE:-0}"
CMD="${*:-zig version && zig build -Dcpu=x86_64_v3 && ./zig-out/bin/guillotine-x86-tests}"

ZIG_URL=$("$CFBOX" sign --hours 24 cache/guillotine-zig-toolchain.tzst)
DEPS_URL=$("$CFBOX" sign --hours 24 cache/guillotine-cc-deps.tzst)
EEST_URL=$("$CFBOX" sign --hours 24 cache/guillotine-eest-v21.0.3.tzst)
GUIL_URL=$("$CFBOX" sign --hours 24 cache/evm2-turbo-guillotine-bins.tzst)
W45_URL=$("$CFBOX" sign --hours 24 cache/evm2-turbo-workloads-45.tzst)
BUILD_URL=$("$CFBOX" sign --hours 24 cache/guillotine-x86-build.tzst)

"$CFBOX" run --cpu 4 --r2 \
  --env "ZIG_URL=$ZIG_URL" \
  --env "DEPS_URL=$DEPS_URL" \
  --env "EEST_URL=$EEST_URL" \
  --env "GUIL_URL=$GUIL_URL" \
  --env "W45_URL=$W45_URL" \
  --env "BUILD_URL=$BUILD_URL" \
  --env "NEED_EEST=$NEED_EEST" \
  --env "NEED_BENCH=$NEED_BENCH" \
  --env "USE_BUILD_CACHE=$USE_BUILD_CACHE" \
  --env "CMD=$CMD" \
  "$REPO_ROOT" -- bash -euo pipefail -c '
export DEBIAN_FRONTEND=noninteractive
if ! command -v zstd >/dev/null 2>&1 || ! dpkg -s libgmp-dev libssl-dev >/dev/null 2>&1; then
  apt-get update -qq && apt-get install -y -qq zstd libgmp-dev libssl-dev python3 binutils > /dev/null
fi
mkdir -p /opt /tmp/bins /tmp/workloads /tmp/eest
PIDS=()
curl -fsS "$ZIG_URL" | zstd -dcq | tar --warning=no-unknown-keyword -xf - -C / &
PIDS+=($!)
curl -fsS "$DEPS_URL" | zstd -dcq | tar --warning=no-unknown-keyword -xf - -C /opt &
PIDS+=($!)
if [[ "$NEED_EEST" == "1" ]]; then
  curl -fsS "$EEST_URL" | zstd -dcq | tar --warning=no-unknown-keyword -xf - -C /tmp/eest &
  PIDS+=($!)
fi
if [[ "$NEED_BENCH" == "1" ]]; then
  curl -fsS "$GUIL_URL" | zstd -dcq | tar --warning=no-unknown-keyword -xf - -C /tmp/bins &
  PIDS+=($!)
  curl -fsS "$W45_URL" | zstd -dcq | tar --warning=no-unknown-keyword -xf - -C /tmp &
  PIDS+=($!)
fi
if [[ "$USE_BUILD_CACHE" == "1" ]]; then
  (curl -fsS "$BUILD_URL" 2>/dev/null | zstd -dcq | tar --warning=no-unknown-keyword -xf - -C /work || true) &
  PIDS+=($!)
fi
for p in "${PIDS[@]}"; do wait "$p"; done

export PATH="/opt/zig:$PATH"
export EVM_DEPS=/opt/evm-deps
export EEST_DIR=/tmp/eest/fixtures/state_tests
cd /work
eval "$CMD"
'
