#!/usr/bin/env bash
# Build first, then run the proof with a private loopback interface and a fresh genesis.
set -euo pipefail
cd -- "$(dirname -- "$0")"
umask 077
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
go test -c -o "$scratch/passkey.test" .
bun test wallet.test.ts oauth-memory.test.ts
# Use the local build profile even when the developer has other Sui environments configured.
mkdir "$scratch/move-config"
printf '[]\n' > "$scratch/move-config/empty.keystore"
cat > "$scratch/move-config/client.yaml" <<CONFIG
keystore:
  File: $scratch/move-config/empty.keystore
envs:
  - alias: local
    rpc: "http://127.0.0.1:9000"
    chain_id: "00000000"
active_env: local
active_address: null
CONFIG
SUI_CONFIG_DIR="$scratch/move-config" sui move build --path move --build-env local
unshare --user --map-root-user --net bash -eu -o pipefail -s -- "$scratch" <<'LOCAL'
ip link set lo up
scratch=$1
SUI_CONFIG_DIR="$scratch/move-config" sui move test --path move --build-env local
"$scratch/passkey.test" -test.v -test.run '^TestLocalOAuthMCP$'
export SUI_CONFIG_DIR="$scratch/config" TMPDIR="$scratch/tmp"
mkdir -p "$SUI_CONFIG_DIR" "$TMPDIR"
RUST_LOG=warn sui start --force-regenesis --committee-size 1 --epoch-duration-ms 600000 \
  --fullnode-rpc-port 9000 --with-faucet=127.0.0.1:9123 >"$scratch/node.log" 2>&1 &
node_pid=$!
trap 'kill "$node_pid" 2>/dev/null || true; wait "$node_pid" 2>/dev/null || true' EXIT
ready() { curl --noproxy '*' --silent --output /dev/null --max-time 1 "http://127.0.0.1:$1/"; }
for ((i=0; i<60; i++)); do
  if ready 9000 && ready 9123; then break; fi
  if ! kill -0 "$node_pid"; then echo 'Disposable Sui node exited during startup' >&2; exit 1; fi
  sleep 1
done
ready 9000 && ready 9123 || { echo 'Local RPC or faucet did not start in time' >&2; exit 1; }
"$scratch/passkey.test" -test.v -test.run '^TestBrowserPasskeySignIn$' -brickhouse-local-ledger
LOCAL
