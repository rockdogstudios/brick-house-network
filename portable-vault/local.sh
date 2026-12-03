#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
umask 077
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
printf '[]\n' > "$scratch/empty.keystore"
cat > "$scratch/client.yaml" <<CONFIG
keystore:
  File: $scratch/empty.keystore
envs:
  - alias: local
    rpc: "http://127.0.0.1:9000"
    chain_id: "00000000"
active_env: local
active_address: null
CONFIG
export SUI_CONFIG_DIR="$scratch"
go build -o "$scratch/sponsor" ./sponsor
go test -c -o "$scratch/sponsor.test" ./sponsor
export LOCAL_VAULT_SPONSOR="$scratch/sponsor"
export LOCAL_VAULT_TEST="$scratch/sponsor.test"
sui move build --path move --build-env local
unshare --user --map-root-user --net bash -ec '
  ip link set lo up
  sui move test --path move --build-env local
  "$LOCAL_VAULT_TEST" -test.v
  bun test
'
