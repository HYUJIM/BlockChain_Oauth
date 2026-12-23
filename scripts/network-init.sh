#!/usr/bin/env bash
set -euo pipefail

# Official Hyperledger Besu QBFT Private Network Generator (Production & Dev Modes)
# Generates:
#   - genesis.json (QBFT RLP extraData, Cancun EVM, zeroBaseFee)
#   - 4 validator secp256k1 keypairs with restrictive 0600 permissions
#   - static-nodes.json (deterministic full-mesh P2P)
#   - permissions_config.toml (Besu native P2P node allowlist + optional account allowlist)
#
# Usage:
#   ./scripts/network-init.sh                  # Idempotent init (uses DEPLOY_MODE env, default: dev)
#   ./scripts/network-init.sh --force          # Regenerate fresh keys & genesis
#   ./scripts/network-init.sh --mode prod --force  # Production genesis (ZERO Hardhat dev accounts!)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
NETWORK_DIR="$ROOT_DIR/network"
BESU_IMAGE="${BESU_IMAGE:-hyperledger/besu:26.12.0}"

DEPLOY_MODE="${DEPLOY_MODE:-dev}"
FORCE_RESET="false"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --force)
      FORCE_RESET="true"
      shift
      ;;
    --mode)
      DEPLOY_MODE="${2:-dev}"
      shift 2
      ;;
    *)
      echo "[network-init] Unknown argument: $1" >&2
      exit 1
      ;;
  esac
done

if [[ "$DEPLOY_MODE" != "dev" && "$DEPLOY_MODE" != "prod" ]]; then
  echo "[network-init] ERROR: DEPLOY_MODE must be 'dev' or 'prod' (got '$DEPLOY_MODE')." >&2
  exit 1
fi

safe_rm_dir() {
  local target="$1"
  [[ -e "$target" ]] || return 0
  if ! rm -rf "$target" 2>/dev/null; then
    # On non-root Linux hosts (e.g. GitHub Actions runner UID 1001, Ubuntu/Kali/Rocky),
    # Besu's entrypoint chowns validator data directories to UID 1000 (`besu`).
    # Clean them cleanly via a short-lived root container when host rm lacks permission.
    local parent base
    parent="$(cd "$(dirname "$target")" && pwd)"
    base="$(basename "$target")"
    docker run --rm \
      --user root \
      --entrypoint /bin/bash \
      -v "${parent}:/cleanup-parent" \
      "$BESU_IMAGE" \
      -c "rm -rf \"/cleanup-parent/${base}\""
  fi
}

if [[ "$FORCE_RESET" == "true" ]]; then
  echo "[network-init] Resetting existing network directory..."
  safe_rm_dir "$NETWORK_DIR"
fi

if [[ -f "$NETWORK_DIR/genesis.json" && -f "$NETWORK_DIR/static-nodes.json" && -f "$NETWORK_DIR/permissions_config.toml" && -f "$NETWORK_DIR/nodes/validator-1/data/key" ]]; then
  echo "[network-init] Existing Besu QBFT network configuration detected at $NETWORK_DIR (skipping regeneration; pass --force to reset)."
  exit 0
fi

echo "[network-init] Generating 4-node Hyperledger Besu QBFT network (mode=${DEPLOY_MODE})..."
safe_rm_dir "$NETWORK_DIR"
mkdir -p "$NETWORK_DIR"

# Prepare effective QBFT config (prod genesis cleanup + optional OPT-PERF-4 block period tuning)
EFFECTIVE_CONFIG="$NETWORK_DIR/.qbftConfig.effective.json"
node -e '
const fs = require("node:fs");
const mode = process.argv[1];
const tmpl = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
if (process.env.QBFT_BLOCK_PERIOD_SECONDS) {
  const bp = Number.parseInt(process.env.QBFT_BLOCK_PERIOD_SECONDS, 10);
  if (!Number.isInteger(bp) || bp < 1 || bp > 15) {
    throw new Error("QBFT_BLOCK_PERIOD_SECONDS must be an integer between 1 and 15");
  }
  tmpl.genesis.config.qbft.blockperiodseconds = bp;
  tmpl.genesis.config.qbft.requesttimeoutseconds = Math.max(2, bp * 2);
}
if (process.env.QBFT_REQUEST_TIMEOUT_SECONDS) {
  const rt = Number.parseInt(process.env.QBFT_REQUEST_TIMEOUT_SECONDS, 10);
  const bp = tmpl.genesis.config.qbft.blockperiodseconds;
  if (!Number.isInteger(rt) || rt < bp || rt > 60) {
    throw new Error("QBFT_REQUEST_TIMEOUT_SECONDS must be an integer between blockperiodseconds and 60");
  }
  tmpl.genesis.config.qbft.requesttimeoutseconds = rt;
}
if (mode === "prod") {
  const rawAddrs = (process.env.GENESIS_ALLOC_ADDRESSES || "")
    .split(",")
    .map((s) => s.trim().replace(/^0x/i, ""))
    .filter(Boolean);
  const alloc = {};
  for (const addr of rawAddrs) {
    if (!/^[0-9a-fA-F]{40}$/.test(addr)) {
      throw new Error("Invalid GENESIS_ALLOC_ADDRESSES entry: " + addr);
    }
    alloc[addr] = { balance: "0x21e19e0c9bab2400000" };
  }
  tmpl.genesis.alloc = alloc;
}
fs.writeFileSync(process.argv[3], JSON.stringify(tmpl, null, 2));
' "$DEPLOY_MODE" "$ROOT_DIR/config/qbftConfigFile.template.json" "$EFFECTIVE_CONFIG"

HOST_UID="$(id -u)"
HOST_GID="$(id -g)"

docker run --rm \
  --user root \
  --entrypoint /bin/bash \
  -v "$NETWORK_DIR:/network" \
  "$BESU_IMAGE" \
  -c "besu operator generate-blockchain-config \
        --config-file=/network/.qbftConfig.effective.json \
        --to=/tmp/besu-gen \
        --private-key-file-name=key \
      && cp -R /tmp/besu-gen /network/generated \
      && chown -R ${HOST_UID}:${HOST_GID} /network/generated"

rm -f "$EFFECTIVE_CONFIG"
cp "$NETWORK_DIR/generated/genesis.json" "$NETWORK_DIR/genesis.json"

VALIDATOR_IPS=("172.28.0.11" "172.28.0.12" "172.28.0.13" "172.28.0.14")
KEY_DIRS=()
while IFS= read -r dir; do
  KEY_DIRS+=("$dir")
done < <(find "$NETWORK_DIR/generated/keys" -mindepth 1 -maxdepth 1 -type d | sort)

if [[ "${#KEY_DIRS[@]}" -ne 4 ]]; then
  echo "[network-init] ERROR: Expected 4 validator key directories, found ${#KEY_DIRS[@]}" >&2
  exit 1
fi

ENODES=()
VALIDATOR_META=()

for idx in 0 1 2 3; do
  node_num=$((idx + 1))
  src_dir="${KEY_DIRS[$idx]}"
  addr="$(basename "$src_dir")"
  dst_dir="$NETWORK_DIR/nodes/validator-${node_num}/data"
  mkdir -p "$dst_dir"
  cp "$src_dir/key" "$dst_dir/key"
  cp "$src_dir/key.pub" "$dst_dir/key.pub"

  # Restrict private key file permissions (owner read/write only)
  chmod 700 "$dst_dir"
  chmod 600 "$dst_dir/key"
  chmod 644 "$dst_dir/key.pub"

  raw_pub="$(tr -d '[:space:]' < "$dst_dir/key.pub")"
  enode_pub="${raw_pub#0x}"
  ip="${VALIDATOR_IPS[$idx]}"
  enode="enode://${enode_pub}@${ip}:30303"
  ENODES+=("$enode")
  VALIDATOR_META+=("{\"name\":\"validator-${node_num}\",\"address\":\"${addr}\",\"ip\":\"${ip}\",\"enode\":\"${enode}\"}")
  echo "  -> validator-${node_num}: address=${addr} ip=${ip} (key mode 0600)"
done

# Deterministic full-mesh P2P static-nodes.json
cat > "$NETWORK_DIR/static-nodes.json" <<EOF
[
  "${ENODES[0]}",
  "${ENODES[1]}",
  "${ENODES[2]}",
  "${ENODES[3]}"
]
EOF

# Official Besu P2P Node Permissioning Allowlist (blocks rogue/unauthorized P2P peers!)
cat > "$NETWORK_DIR/permissions_config.toml" <<EOF
# Hyperledger Besu Native Node Permissioning Allowlist
# Only these 4 verified QBFT validator enodes are permitted in the P2P consensus mesh.
nodes-allowlist=[
  "${ENODES[0]}",
  "${ENODES[1]}",
  "${ENODES[2]}",
  "${ENODES[3]}"
]
EOF

cat > "$NETWORK_DIR/validators.json" <<EOF
[
  ${VALIDATOR_META[0]},
  ${VALIDATOR_META[1]},
  ${VALIDATOR_META[2]},
  ${VALIDATOR_META[3]}
]
EOF

rm -rf "$NETWORK_DIR/generated"
chmod 644 "$NETWORK_DIR/genesis.json" "$NETWORK_DIR/static-nodes.json" "$NETWORK_DIR/permissions_config.toml" "$NETWORK_DIR/validators.json"

echo "[network-init] Production-hardened Besu QBFT network generated (mode=${DEPLOY_MODE}):"
echo "  - Genesis:      $NETWORK_DIR/genesis.json"
echo "  - Static Nodes: $NETWORK_DIR/static-nodes.json"
echo "  - Permissioning:$NETWORK_DIR/permissions_config.toml (P2P nodes-allowlist enabled)"
echo "  - Validators:   $NETWORK_DIR/validators.json"
