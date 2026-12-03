#!/usr/bin/env bash
# Isolate all signing and temporary validator traffic on a new loopback network.
set -euo pipefail
cd -- "$(dirname -- "$0")"
umask 077
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
unshare --user --map-root-user --net bash -eu -o pipefail -s -- "$scratch" <<'LOCAL'
ip link set lo up
export SUI_CONFIG_DIR="$1/config" TMPDIR="$1/tmp"
mkdir -p "$SUI_CONFIG_DIR" "$TMPDIR"
RUST_LOG=warn sui start --force-regenesis --committee-size 1 --epoch-duration-ms 600000 \
    --with-faucet=127.0.0.1:9123 >"$1/validator.log" 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true' EXIT
for ((i=0; i<60; i++)); do
    if curl -s --max-time 1 -o /dev/null http://127.0.0.1:9123; then break; fi
    kill -0 "$pid"
    sleep 1
done
mkdir "$1/build-config"
echo '[]' > "$1/build-config/empty.keystore"
cat > "$1/build-config/client.yaml" <<CONFIG
keystore:
  File: $1/build-config/empty.keystore
envs:
  - alias: local
    rpc: "http://127.0.0.1:9000"
    chain_id: "00000000"
active_env: local
active_address: null
CONFIG
SUI_CONFIG_DIR="$1/build-config" bun rehearsal.ts
LOCAL
