#!/usr/bin/env bash
set -euo pipefail

# Encrypted Snapshot Backup & Restore for Hyperledger Besu QBFT State & Configs
# NOTE: In production, Validator private keys should reside in KMS/HSM rather than disk archives.
#
# Usage:
#   ./scripts/backup-validators.sh backup                                 # Creates tarball (or AES-256-CBC .enc if BACKUP_PASSPHRASE is set)
#   BACKUP_PASSPHRASE=... ./scripts/backup-validators.sh backup           # Creates PBKDF2 (210k iter) AES-256-CBC encrypted archive
#   BACKUP_PASSPHRASE=... ./scripts/backup-validators.sh decrypt <in> [out] # Decrypts an encrypted archive
#   ./scripts/backup-validators.sh list                                   # Lists available backups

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
    if [[ -n "${BACKUP_PASSPHRASE:-}" ]]; then
      ENC_ARCHIVE="${ARCHIVE}.enc"
      openssl enc -aes-256-cbc -pbkdf2 -iter 210000 -salt \
        -pass env:BACKUP_PASSPHRASE \
        -in "$ARCHIVE" \
        -out "$ENC_ARCHIVE"
      rm -f "$ARCHIVE"
      chmod 600 "$ENC_ARCHIVE"
      echo "[backup] AES-256-CBC (PBKDF2 210k) encrypted snapshot created (validator keys excluded): $ENC_ARCHIVE"
      ls -lh "$ENC_ARCHIVE"
    else
      echo "[backup] Snapshot created (validator private keys excluded; set BACKUP_PASSPHRASE for AES-256 encryption): $ARCHIVE"
      ls -lh "$ARCHIVE"
    fi
    ;;
  decrypt)
    SRC="${2:-}"
    if [[ -z "$SRC" || ! -f "$SRC" ]]; then
      echo "[backup] ERROR: Provide an existing .tar.gz.enc file to decrypt." >&2
      exit 1
    fi
    if [[ -z "${BACKUP_PASSPHRASE:-}" ]]; then
      echo "[backup] ERROR: BACKUP_PASSPHRASE environment variable is required to decrypt." >&2
      exit 1
    fi
    DST="${3:-${SRC%.enc}}"
    if [[ "$DST" == "$SRC" ]]; then
      DST="${SRC}.decrypted.tar.gz"
    fi
    openssl enc -d -aes-256-cbc -pbkdf2 -iter 210000 \
      -pass env:BACKUP_PASSPHRASE \
      -in "$SRC" \
      -out "$DST"
    chmod 600 "$DST"
    echo "[backup] Decrypted snapshot written to: $DST"
    ls -lh "$DST"
    ;;
  list)
    ls -lh "$BACKUP_DIR"
    ;;
  *)
    echo "Usage: $0 {backup|decrypt <archive.tar.gz.enc> [output.tar.gz]|list}" >&2
    exit 1
    ;;
esac
