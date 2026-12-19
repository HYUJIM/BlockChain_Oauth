# Operations & Deployment

This runbook covers production consortium bootstrap, environment configuration, observability, encrypted backups, storage garbage collection, and HA/BFT failover procedures.

---

## Dev vs Production Deployment Modes

| Setting | `DEPLOY_MODE=dev` (default) | `DEPLOY_MODE=prod` |
|---|---|---|
| Genesis `alloc` | 6 pre-funded local test accounts | **ZERO test accounts** (only explicit `GENESIS_ALLOC_ADDRESSES`) |
| `MULTISIG_OWNERS` / `GUARDIAN_ADDRESS` | Local dev defaults | **Mandatory env vars** (deployment aborts if omitted) |
| `TIMELOCK_MIN_DELAY` | `60` seconds | `86400` seconds (24 hours) |
| `MIN_RECOVERY_DELAY` | `60` seconds | `86400` seconds (24 hours) |
| `OPEN_REGISTRATION` (Clients) | `false` | `false` |
| `OPEN_IDENTITY_REGISTRATION` (Handles) | `true` | **`false`** (blocks handle squatting) |
| Embedded private keys in manifests | **0** | **0** |

### Production Bootstrap

```bash
cp .env.example .env
# Edit .env:
#   DEPLOY_MODE=prod
#   DEPLOYER_PRIVATE_KEY=<KMS/HSM bootstrap key — all admin roles renounced after deploy>
#   MULTISIG_OWNERS=0xOwner1,0xOwner2,0xOwner3
#   MULTISIG_THRESHOLD=2
#   TIMELOCK_MIN_DELAY=86400
#   GUARDIAN_ADDRESS=0xIncidentResponseGuardian
#   OPEN_REGISTRATION=false
#   OPEN_IDENTITY_REGISTRATION=false
#   BACKUP_PASSPHRASE=<strong random passphrase>

./scripts/bootstrap.sh --mode prod --reset
```

---

## Environment Variables Reference (`.env.example`)

| Variable | Default | Purpose |
|---|---|---|
| `DEPLOY_MODE` | `dev` | `dev` or `prod` (controls genesis allocs, delays, and identity registration policy) |
| `QBFT_BLOCK_PERIOD_SECONDS` | `2` | QBFT block time (`1–15` seconds; `1` for ultra-low-latency logins) |
| `QBFT_REQUEST_TIMEOUT_SECONDS` | `max(2, bp * 2)` | QBFT round-change timeout (`bp..60` seconds) |
| `BESU_RPC_URL` | `http://127.0.0.1:8545` | Primary JSON-RPC endpoint for SDK / CLI / Hardhat |
| `BESU_RPC_URLS` | `BESU_RPC_URL` | Comma-separated multi-validator pool for Rust services |
| `BESU_WS_URL` | `ws://127.0.0.1:8546` | WebSocket RPC endpoint for Rust `eth_subscribe("newHeads")` (`off` to disable) |
| `ADAPTER_HOST` / `ADAPTER_PORT` | `127.0.0.1` / `8080` (`8081` Rust) | Stateless HTTP OIDC/OAuth adapter bind address |
| `ALLOW_UNSIGNED_INTERNAL_LOOKUP` | `false` | Keep `false`! Only enable in isolated private networks without internet access |
| `ALERT_WEBHOOK_URL` | *(unset)* | JSON HTTP webhook (Slack / PagerDuty / SIEM) for real-time security alerts |
| `BACKUP_PASSPHRASE` | *(unset)* | Enables AES-256-CBC (PBKDF2 210k iter) encryption in `backup-validators.sh` |

---

## Observability (Prometheus & Grafana)

Start the pre-provisioned Prometheus (`:9090`) and Grafana (`:3000`) monitoring stack:

```bash
npm run ops:monitoring:up
```

Monitored endpoints:
- **Besu Validators 1–4**: Native Prometheus metrics on internal `:9545/metrics` (block height, QBFT rounds, peer count, JVM heap).
- **Security Monitor**: `npm run ops:monitor` (`:9100/metrics`) or `npm run rust:monitor` (`:9101/metrics`) tracking `oauth_tokens_issued_total`, `oauth_refresh_breaches_total`, `oauth_governance_events_total`, `oauth_auth_logins_total`, `oauth_auth_recoveries_total`, `oauth_auth_frozen_alerts_total`, `oauth_security_alerts_total`, and `oauth_alert_webhooks_dispatched_total`.
- **Rust Adapter**: `:8081/metrics` tracking `rust_adapter_requests_total`, `rust_adapter_cache_hits_total`, `rust_adapter_pop_direct_total`, and `rust_adapter_ws_heads_total`.

---

## Automated Storage Garbage Collection (Zero-Gas)

Run periodically via Kubernetes `CronJob`, `systemd` timer, or daemon mode to prune expired/consumed AuthCodes, DeviceCodes, DeviceCommits, Tokens (preserving unexpired consumed Refresh Tokens for RFC 9700 detection), and Login Sessions:

```bash
# Pure-Rust 0-ETH worker (recommended — 3.8 MB binary, ~6 MB RAM)
npm run rust:gc -- --once

# Or TypeScript worker
npm run ops:gc -- --once
```

---

## Encrypted Backups & Restore (`DOCKER-SEC-1`)

`scripts/backup-validators.sh` explicitly excludes `network/nodes/*/data/key` (validator private keys must live in HSM/KMS) and restricts output archives to `chmod 600`:

```bash
# Create PBKDF2 (210,000 iter) AES-256-CBC encrypted snapshot (.tar.gz.enc)
BACKUP_PASSPHRASE="your-strong-passphrase" ./scripts/backup-validators.sh backup

# Decrypt an encrypted snapshot for disaster recovery
BACKUP_PASSPHRASE="your-strong-passphrase" \
  ./scripts/backup-validators.sh decrypt backups/besu-oauth-snapshot-<TS>.tar.gz.enc restored.tar.gz
```

---

## HA / BFT Failover Verification

With 4 QBFT validators and Nginx 4-node failover pools (`besu_http_pool` and `besu_ws_pool`), stopping `besu-validator-1` leaves a 3/4 quorum active:
- Nginx automatically routes HTTP `:8545`/`:8443` and WebSocket `:8546`/`:8444` traffic to `validator-2..4`.
- Blocks continue finalizing without interruption; emergency Guardian revocations/freezes execute normally.
- When `besu-validator-1` restarts, wait until `eth_syncing` returns `false` and `net_peerCount >= 3` before routing write traffic back to it (automated in `test/e2e/live-oauth.e2e.ts` Step 9).
