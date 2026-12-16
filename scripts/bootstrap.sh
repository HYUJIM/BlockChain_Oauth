#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Production-Hardened 100% On-Chain OAuth 2.0 on Besu QBFT — One-Command Bootstrap
#
# Usage:
#   ./scripts/bootstrap.sh                       # Idempotent dev setup + live E2E
#   ./scripts/bootstrap.sh --reset               # Wipe & re-initialize fresh (dev)
#   ./scripts/bootstrap.sh --mode prod --reset   # Production setup (reads .env, zero dev keys)
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

export CI=true
cd "$ROOT_DIR"

# Auto-load .env if present
if [[ -f "$ROOT_DIR/.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "$ROOT_DIR/.env"
  set +a
fi

DEPLOY_MODE="${DEPLOY_MODE:-dev}"
RESET_FLAG="false"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --reset)
      RESET_FLAG="true"
      shift
      ;;
    --mode)
      DEPLOY_MODE="${2:-dev}"
      shift 2
      ;;
    *)
      echo "[bootstrap] Unknown argument: $1" >&2
      exit 1
      ;;
  esac
done

export DEPLOY_MODE

echo "========================================================================"
echo "  Production On-Chain OAuth 2.0 + Besu QBFT Bootstrap (mode=${DEPLOY_MODE})"
echo "========================================================================"

for bin in docker node npm openssl; do
  if ! command -v "$bin" >/dev/null 2>&1; then
    echo "[bootstrap] ERROR: Required tool '$bin' is not installed." >&2
    exit 1
  fi
done
if ! docker info >/dev/null 2>&1; then
  echo "[bootstrap] ERROR: Docker daemon is not running." >&2
  exit 1
fi

if [[ "$RESET_FLAG" == "true" ]]; then
  echo "[bootstrap] --reset requested: tearing down Besu cluster, gateway & state..."
  docker compose down -v >/dev/null 2>&1 || true
  if ! rm -rf "$ROOT_DIR/network" 2>/dev/null; then
    docker run --rm --user root --entrypoint /bin/bash \
      -v "$ROOT_DIR:/cleanup-root" \
      "${BESU_IMAGE:-hyperledger/besu:latest}" \
      -c "rm -rf /cleanup-root/network"
  fi
  rm -rf "$ROOT_DIR/deployments/besu-qbft.json" "$ROOT_DIR/dashboard/deployment.js"
fi

if [[ ! -d "$ROOT_DIR/node_modules" ]]; then
  echo "[bootstrap] Installing npm dependencies..."
  npm install
fi

echo "[bootstrap] Step 1/5: Initializing Besu QBFT network, P2P Permissioning & TLS certs..."
if [[ "$RESET_FLAG" == "true" ]]; then
  bash "$ROOT_DIR/scripts/network-init.sh" --mode "$DEPLOY_MODE" --force
else
  bash "$ROOT_DIR/scripts/network-init.sh" --mode "$DEPLOY_MODE"
fi
bash "$ROOT_DIR/scripts/gen-tls-certs.sh"

echo "[bootstrap] Step 2/5: Starting 4-validator QBFT cluster + Nginx HA RPC Gateway..."
docker compose up -d validator-1 validator-2 validator-3 validator-4 rpc-gateway

echo "[bootstrap] Step 3/5: Waiting for QBFT consensus finality via HA RPC Gateway..."
node "$ROOT_DIR/scripts/wait-for-network.mjs"

echo "[bootstrap] Step 4/5: Compiling & deploying UUPS OAuth 2.0 Suite + Multisig + Timelock..."
npx hardhat compile
npx hardhat run deploy/deploy-oauth.ts --network besu

if [[ "$DEPLOY_MODE" == "dev" && -f "$ROOT_DIR/test/e2e/live-oauth.e2e.ts" ]]; then
  echo "[bootstrap] Step 5/5: Running live production security & HA/BFT E2E verification..."
  npx tsx "$ROOT_DIR/test/e2e/live-oauth.e2e.ts"
else
  echo "[bootstrap] Step 5/5: Skipping dev E2E suite in DEPLOY_MODE=${DEPLOY_MODE}."
fi

echo ""
echo "========================================================================"
echo "  READY! Production-Hardened On-Chain OAuth 2.0 Network is LIVE"
echo "========================================================================"
echo "  Nginx HA RPC (HTTP):   http://127.0.0.1:8545 (Rate-Limited + 4-Node Failover)"
echo "  Nginx HTTPS Dashboard: https://127.0.0.1:8443/dashboard/ (Strict CSP + AES-256-GCM)"
echo "  Nginx HTTPS RPC / WSS: https://127.0.0.1:8443/rpc | wss://127.0.0.1:8444"
echo "  Besu Native Metrics:   Prometheus exporter enabled on validators (:9545)"
echo "  Security Hardening:    P2P Node Permissioning ON | ADMIN/TXPOOL Disabled"
echo "  Governance:            UUPS Proxies owned by Multisig + Timelock (Deployer Renounced)"
echo "  Manifest (Zero Keys):  $ROOT_DIR/deployments/besu-qbft.json"
echo ""
echo "  Commands:"
echo "    npm run audit:security    # Run static security analyzer + unit + fuzz test suite"
echo "    npm run ops:monitor       # Start real-time breach/governance alerter + /metrics (:9100)"
echo "    npm run ops:gc            # Start permissionless storage garbage collection worker"
echo "    npm run ops:monitoring:up # Start Prometheus (:9090) + Grafana (:3000) observability"
echo "    npm run adapter:start     # Start optional stateless HTTP RFC 8414/7662 adapter (:8080)"
echo "    npm run demo:cli          # Run CLI demo (dev mode)"
echo "========================================================================"
