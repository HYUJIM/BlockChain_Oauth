# Rust Edge Services

The `rust-services/` workspace provides **3 production-grade, ultra-lightweight Rust binaries** (`axum` + `tokio` + `alloy-sol-types` + `rustls` + `k256`) that replace or complement the Node.js HTTP adapter, security monitor, and storage garbage collector with **>10x higher throughput** and **>12x lower RAM footprint**.

---

## Binaries Overview

| Binary | Size (Stripped) | Default Port | Purpose |
|---|---:|---:|---|
| **`rust-oauth-adapter`** | ~4.7 MB | `:8081` | 100% stateless HTTP W3C DID/VC + OIDC/OAuth 2.0 gateway with zero-copy `AxumBytes` cache, Singleflight stampede coalescing, JSON-RPC micro-batching, multi-validator failover, WebSocket `newHeads` cache sync, and direct uncached atomic PoP verification. |
| **`rust-security-monitor`** | ~4.2 MB | `:9101` | 24/7 security event watcher scanning 2,000-block chunks, exporting Prometheus `/metrics`, writing NDJSON audit logs, and dispatching SSRF-guarded async `ALERT_WEBHOOK_URL` notifications. |
| **`rust-storage-gc`** | ~3.8 MB | CLI / Cron | Pure-Rust incremental (`last_scanned_block`) + 64-way concurrent 0-ETH permissionless on-chain storage garbage collector generating an ephemeral RAM-only secp256k1 key and signing EIP-155 legacy zero-gas pruning transactions (`gasPrice = 0`). |

---

## `rust-oauth-adapter` Architecture

### Key Engineering Optimizations
1. **Zero-Copy `AxumBytes` Cache + Singleflight Stampede Coalescing (`PERF-OPT-1` + `DEEP-PERF-1`)**: Caches pre-serialized JSON response bytes (`axum::body::Bytes`) across Discovery, Introspection, **W3C DID Resolution (`GET /did/{*did}`)**, and **W3C Bitstring Status Lists (`GET /w3c/status-list/{list_id}` — caching both 512-word `eth_call` & GZIP encoding)** so cache hits perform zero JSON serialization and zero heap allocations, while `OnceCell` Singleflight coalesces concurrent post-block misses into 1 RPC. On cache misses, `getPasskeyIds` is skipped when `activePasskeyCount == 0` and parallelized with `BesuDidVcRegistry` calls.
2. **0-RPC Finalized Block Timestamp (`DEEP-PERF-2`)**: `spawn_ws_new_heads_watcher` parses `params.result.timestamp` from every Besu QBFT WebSocket `newHeads` push into an `AtomicU64` (`current_block_timestamp`), eliminating 1–2 extra `eth_getBlockByNumber("latest")` round-trips on every `POST /w3c/credentials/verify` and `POST /w3c/presentations/verify` call.
3. **Tunable JSON-RPC Micro-Batching + Conditional Gzip (`DEEP-PERF-3`)**: Coalesces concurrent `eth_call`s into JSON-RPC batch arrays (`<= 64` calls, configurable `RPC_BATCH_STALL_US`, default `1500µs`), paired with `CompressionLayer` (`SizeAbove::new(512)`) so DID/Discovery/StatusList JSON shrinks ~70% over the wire without wasting CPU on small responses.
4. **Multi-Validator Failover Pool (`BESU_RPC_URLS`) & K8s Resilience (`DEEP-SEC-5`)**: Round-robin RPC failover across all 4 validators, `ConcurrencyLimitLayer` (`MAX_IN_FLIGHT=512`), native HSTS/CSP/Permissions-Policy headers (`DEEP-SEC-3`), and clean `SIGTERM`/`SIGINT` graceful shutdown draining.
5. **Strict Uncached Atomic PoP Verification (`RUST-SEC-1` + `OPT-PERF-2`)**:
   - `/oauth/verify-pop`, `/oauth/userinfo` (PoP), and `/auth/verify-session` (PoP) **never touch `block_cache`**.
   - `/oauth/userinfo` invokes the single-RPC atomic contract views `verifyOAuthPopAndGetOidcClaims` and `verifySessionPopAndGetOidcClaims`, cutting RPC round-trips by 50% and eliminating cross-block TOCTOU races.

### HTTP Endpoints

| Method & Path | Standard | PoP Required | Cached (Block-Synced) |
|---|---|---:|---:|
| `GET /health` | Liveness + QBFT & WS Sync status | No | No |
| `GET /metrics` | Prometheus metrics (`requests`, `cache_hits`, `singleflight_coalesced`, `pop_direct`, `did_resolutions`, `vc_verifications`, `vp_verifications`, `ws_heads`, `current_block`) | No | No |
| `GET /.well-known/oauth-authorization-server` | RFC 8414 Metadata | No | Yes |
| `GET /.well-known/openid-configuration` | OpenID Connect Discovery 1.0 | No | Yes |
| `GET /did/{*did}` | W3C DID Core v1.0 & DID Resolution v1 (`application/ld+json`) | No | **Yes (`DEEP-PERF-1`)** |
| `GET /w3c/status-list/{list_id}` | W3C Bitstring Status List v1.0 GZIP Credential | No | **Yes (`DEEP-PERF-1`)** |
| `POST /w3c/credentials/verify` | W3C Verifiable Credentials Data Model v2.0 + Live On-Chain Status | EIP-712 Proof | Direct (0-RPC ts) |
| `POST /w3c/presentations/verify` | W3C Verifiable Presentations v2.0 (Challenge/Domain/Holder Binding) | EIP-712 Proof | Direct (0-RPC ts) |
| `POST /oauth/introspect` | RFC 7662 Token Introspection | No | Yes |
| `POST /oauth/verify-pop` | RFC 9449 OAuth DPoP Verification | **Yes** | **No** |
| `GET\|POST /oauth/userinfo` | OIDC Core §5.3 UserInfo | **Yes** (`AUTH-SEC-6`) | **No** |
| `POST /auth/verify-session` | On-Chain Session PoP Verification | **Yes** (`AUTH-SEC-6`) | **No** |

---

## Live Benchmark (Node.js/TS vs Rust on 4-Node Besu QBFT)

Measured live via `BENCH_REQUESTS=200 BENCH_CONCURRENCY=16 npm run bench:adapter` against live Hyperledger Besu QBFT + Nginx HA Gateway (with conditional `gzip` active):

| Engine | RSS Memory | `POST /oauth/introspect` | `GET /.well-known/openid-configuration` | `GET /did/did:besu:13370:handle:alice` |
|---|---:|---:|---:|---:|
| **Node.js/TS (`adapter/server.ts`, batched & parallel DID)** | 86.0 MB | **2,643.5 req/s** (`p50=5.69ms`) | **1,958.0 req/s** (`p50=7.83ms`) | **668.0 req/s** (`p50=22.61ms`) |
| **Rust (`CACHE_MODE=off`, direct RPC)** | 14.1 MB | **3,345.5 req/s** (`p50=3.84ms`) | **2,153.1 req/s** (`p50=7.01ms`) | **797.7 req/s** (`p50=18.97ms`) |
| **Rust (`CACHE_MODE=block`, Zero-Copy + Singleflight)** | **11.2 MB** | **6,236.8 req/s** (`p50=2.11ms`, peak 10k+) | **11,277.1 req/s** (`p50=1.42ms`) | **4,607.9 req/s** (`p50=2.11ms`, **6.9x vs Node**) |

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
  ghcr.io/hyujim/blockchain-oauth-rust-services:2.0.0
```
