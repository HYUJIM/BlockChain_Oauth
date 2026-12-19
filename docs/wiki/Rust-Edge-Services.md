# Rust Edge Services

The `rust-services/` workspace provides **3 production-grade, ultra-lightweight Rust binaries** (`axum` + `tokio` + `alloy-sol-types` + `rustls` + `k256`) that replace or complement the Node.js HTTP adapter, security monitor, and storage garbage collector with **>10x higher throughput** and **>12x lower RAM footprint**.

---

## Binaries Overview

| Binary | Size (Stripped) | Default Port | Purpose |
|---|---:|---:|---|
| **`rust-oauth-adapter`** | ~4.7 MB | `:8081` | 100% stateless HTTP OIDC/OAuth 2.0 gateway with JSON-RPC micro-batching, multi-validator failover, WebSocket `newHeads` cache sync, and direct uncached atomic PoP verification. |
| **`rust-security-monitor`** | ~4.2 MB | `:9101` | 24/7 security event watcher scanning 2,000-block chunks, exporting Prometheus `/metrics`, writing NDJSON audit logs, and dispatching async `ALERT_WEBHOOK_URL` notifications. |
| **`rust-storage-gc`** | ~3.8 MB | CLI / Cron | Pure-Rust 0-ETH permissionless on-chain storage garbage collector generating an ephemeral RAM-only secp256k1 key and signing EIP-155 legacy zero-gas pruning transactions (`gasPrice = 0`). |

---

## `rust-oauth-adapter` Architecture

### Key Engineering Optimizations
1. **JSON-RPC Micro-Batching (`rust-services/src/lib.rs`)**: Coalesces concurrent `eth_call` invocations into JSON-RPC batch arrays (`<= 64` calls, `2 ms` flush window), preventing Nginx per-IP rate limits from throttling under high concurrency.
2. **Multi-Validator Failover Pool (`BESU_RPC_URLS`)**: Accepts comma-separated RPC endpoints with round-robin balancing and automatic failover on HTTP transport or 5xx errors.
3. **WebSocket `eth_subscribe("newHeads")` Cache Sync (`OPT-PERF-3`)**: Subscribes directly to Besu WebSocket (`BESU_WS_URL`, default `ws://127.0.0.1:8546`) via pure-Rust `tokio-tungstenite` (`rustls`, zero OpenSSL C linking) and flushes the block-tagged `DashMap` within ~1–2 ms of every finalized QBFT block — guaranteeing **zero stale reads** on `/.well-known/*` and `/oauth/introspect`.
4. **Strict Uncached Atomic PoP Verification (`RUST-SEC-1` + `OPT-PERF-2`)**:
   - `/oauth/verify-pop`, `/oauth/userinfo` (PoP), and `/auth/verify-session` (PoP) **never touch `block_cache`**.
   - `/oauth/userinfo` invokes the single-RPC atomic contract views `verifyOAuthPopAndGetOidcClaims` and `verifySessionPopAndGetOidcClaims`, cutting RPC round-trips by 50% and eliminating cross-block TOCTOU races.

### HTTP Endpoints

| Method & Path | Standard | PoP Required | Cached (Block-Synced) |
|---|---|---:|---:|
| `GET /health` | Liveness + QBFT & WS Sync status | No | No |
| `GET /metrics` | Prometheus metrics (`requests`, `cache_hits`, `pop_direct`, `ws_heads`, `current_block`) | No | No |
| `GET /.well-known/oauth-authorization-server` | RFC 8414 Metadata | No | Yes |
| `GET /.well-known/openid-configuration` | OpenID Connect Discovery 1.0 | No | Yes |
| `POST /oauth/introspect` | RFC 7662 Token Introspection | No | Yes |
| `POST /oauth/verify-pop` | RFC 9449 OAuth DPoP Verification | **Yes** | **No** |
| `GET\|POST /oauth/userinfo` | OIDC Core §5.3 UserInfo | **Yes** (`AUTH-SEC-6`) | **No** |
| `POST /auth/verify-session` | On-Chain Session PoP Verification | **Yes** (`AUTH-SEC-6`) | **No** |

---

## Live Benchmark (Node.js/TS vs Rust on 4-Node Besu QBFT)

Measured live via `npm run bench:adapter` (`200` requests/endpoint @ concurrency `16` against live Hyperledger Besu QBFT + Nginx HA Gateway):

| Engine | RSS Memory | `POST /oauth/introspect` | `GET /.well-known/openid-configuration` | Relative RPS |
|---|---:|---:|---:|---:|
| **Node.js/TS (`adapter/server.ts`)** | 85.9 MB | 674.4 req/s (`p50=22.9ms`) | 709.4 req/s (`p50=21.8ms`) | `1.00x` |
| **Rust (`CACHE_MODE=off`, direct RPC)** | 7.5 MB | 1,842.6 req/s (`p50=8.07ms`) | 1,846.8 req/s (`p50=8.23ms`) | **`2.73x`** |
| **Rust (`CACHE_MODE=block`, WS-synced)** | **6.9 MB** | **8,026.4 req/s** (`p50=1.77ms`) | **13,383.7 req/s** (`p50=1.00ms`) | **`11.90x`** |

---

## Running from Source or Multi-Arch Docker

```bash
# Build all 3 release binaries locally
npm run rust:build

# Run individually
BESU_RPC_URLS="http://127.0.0.1:8545" BESU_WS_URL="ws://127.0.0.1:8546" npm run rust:adapter
ALERT_WEBHOOK_URL="https://hooks.example.com/..." npm run rust:monitor -- --once
npm run rust:gc -- --once

# Or run from GHCR multi-arch container (linux/amd64 + linux/arm64, non-root UID 10001)
docker run --rm --network host \
  -v "$(pwd)/deployments:/app/deployments:ro" \
  -e BESU_RPC_URLS=http://127.0.0.1:8545 \
  -e BESU_WS_URL=ws://127.0.0.1:8546 \
  ghcr.io/hyujim/blockchain-oauth-rust-services:1.0.0
```
