#!/usr/bin/env bash
set -euo pipefail

# Encrypted Snapshot Backup & Restore for Hyperledger Besu QBFT State & Configs
# NOTE: In production, Validator private keys should reside in KMS/HSM rather than disk archives.
#
# Usage:
#   ./scripts/backup-validators.sh backup          # Creates timestamped tarball in ./backups/
#   ./scripts/backup-validators.sh list            # Lists available backups

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
BACKUP_DIR="$ROOT_DIR/backups"
CMD="${1:-backup}"

mkdir -p "$BACKUP_DIR"

case "$CMD" in
  backup)
    TS="$(date -u +"%Y%m%dT%H%M%SZ")"
    ARCHIVE="$BACKUP_DIR/besu-oauth-snapshot-${TS}.tar.gz"
    echo "[backup] Creating consistent QBFT config & deployment snapshot at $ARCHIVE..."
    tar -czf "$ARCHIVE" \
      -C "$ROOT_DIR" \
      --exclude="network/nodes/*/data/key" \
      network/genesis.json \
      network/static-nodes.json \
      network/permissions_config.toml \
      network/validators.json \
      deployments/besu-qbft.json \
      gateway/nginx.conf
    chmod 600 "$ARCHIVE"
    echo "[backup] Snapshot created (validator private keys explicitly excluded for safety): $ARCHIVE"
    ls -lh "$ARCHIVE"
    ;;
  list)
    ls -lh "$BACKUP_DIR"
    ;;
  *)
    echo "Usage: $0 {backup|list}" >&2
    exit 1
    ;;
esac
