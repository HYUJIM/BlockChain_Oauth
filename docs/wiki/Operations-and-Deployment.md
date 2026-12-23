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

## Kubernetes Helm Chart & ArgoCD GitOps Deployment (`OPS-SEC-4`)

Production Kubernetes deployments are managed declaratively via the hardened Helm chart under `charts/blockchain-oauth/` and ArgoCD GitOps manifests under `gitops/argocd/`:

- **Pod Security Standards (`restricted`) & CIS Kubernetes Benchmark**:
  - `gitops/argocd/namespace-pss.yaml` enforces `pod-security.kubernetes.io/enforce: restricted` across `blockchain-oauth-dev`, `blockchain-oauth-staging`, and `blockchain-oauth-prod`.
  - Every ServiceAccount sets `automountServiceAccountToken: false`; every Pod/Container sets `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, and `seccompProfile.type: RuntimeDefault`.
  - 4-validator Besu StatefulSet is protected by `PodDisruptionBudget` (`minAvailable: 3`) to preserve QBFT $3f+1$ quorum during node maintenance.
- **Zero-Trust `NetworkPolicy`**:
  - Default-deny all ingress and egress, allowing only Besu P2P (`30303`), internal RPC (`8545`/`8546`), Prometheus scrapes (`:9545`/`:8081`/`:9101`), and monitor HTTPS (`443`) webhooks while explicitly blocking Cloud IMDS (`169.254.169.254/32`) and RFC1918 egress.
- **ArgoCD `AppProject` & Multi-Env `ApplicationSet`**:
  - `gitops/argocd/project.yaml` locks `sourceRepos`, restricts destinations, blocks cluster-admin drift, and blacklists raw Kubernetes `Secret` / `RoleBinding` commits (secrets injected via `ExternalSecrets` + Vault/KMS).
  - Sync waves orchestrate safe rollouts: `-1` NetworkPolicies/ExternalSecrets → `0` Besu QBFT StatefulSet → `1` Nginx HA Gateway → `2` Rust Edge Services & GC CronJob → `3` `ServiceMonitor`, `PrometheusRule`, and Grafana Dashboard `ConfigMap`.

```bash
# Strict Helm lint & render verification (dev / prod)
helm lint charts/blockchain-oauth --strict
helm lint charts/blockchain-oauth -f charts/blockchain-oauth/values-prod.yaml --strict
helm template blockchain-oauth-prod charts/blockchain-oauth -n blockchain-oauth-prod -f charts/blockchain-oauth/values-prod.yaml

# Bootstrap ArgoCD GitOps stack
kubectl apply -f gitops/argocd/namespace-pss.yaml
kubectl apply -f gitops/argocd/project.yaml
kubectl apply -f gitops/argocd/monitoring-stack-app.yaml
kubectl apply -f gitops/argocd/application-prod.yaml
```

---

## Observability (Hardened Prometheus v3.2.1 & Grafana 11.5.2)

Start the hardened Prometheus (`:9090`) and Grafana (`:3000`) monitoring stack (set a strong `GRAFANA_ADMIN_PASSWORD` in `.env` — hardcoded default `admin` is removed via `OPS-SEC-1`):

```bash
GRAFANA_ADMIN_PASSWORD="StrongRandomPassword123!" npm run ops:monitoring:up
```

Monitored endpoints & alerting (`ops/prometheus/alerts.yml` — 13 `promtool`-verified rules):
- **Besu Validators 1–4** (`:9545/metrics`): QBFT block height, validator liveness/quorum (`< 3` critical alert), block stall (`> 30s`), peer count, JVM G1GC heap usage.
- **Rust Security Monitor** (`:9101/metrics`): `oauth_tokens_issued_total`, `oauth_refresh_breaches_total`, `oauth_governance_events_total`, `oauth_auth_logins_total`, `oauth_auth_frozen_alerts_total`, `oauth_vc_anchored_total`, `oauth_vc_revoked_total`, `oauth_trusted_issuer_updates_total`, and `oauth_alert_webhooks_dispatched_total`.
- **Rust Edge Gateway** (`:8081/metrics`): `rust_adapter_requests_total`, `rust_adapter_cache_hits_total`, `rust_adapter_singleflight_coalesced_total`, `rust_adapter_pop_direct_total`, `rust_adapter_did_resolutions_total`, `rust_adapter_vc_verifications_total`, `rust_adapter_vp_verifications_total`, and `rust_adapter_ws_heads_total`.
- **Grafana Hardening**: `read_only` rootfs, `GF_AUTH_ANONYMOUS_ENABLED=false`, `GF_USERS_ALLOW_SIGN_UP=false`, `GF_SECURITY_CONTENT_SECURITY_POLICY=true`, `GF_SECURITY_COOKIE_SAMESITE=strict`, `GF_SECURITY_ALLOW_EMBEDDING=false`, and Kubernetes `existingSecret` credential injection.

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
