# Architecture

BlockChain OAuth eliminates centralized identity providers, token databases, and session stores by moving **all authoritative state and cryptographic verification onto a private Hyperledger Besu QBFT blockchain**, paired with stateless edge gateways and an optional zero-state HTTP translation layer.

---

## System Topology

```mermaid
flowchart TB
    subgraph Clients["Clients & Relying Parties"]
        Dash["Strict-CSP HTTPS Dashboard<br/>Hardware FIDO2 / Web Crypto P-256 + AES-256-GCM"]
        SDK["TypeScript SDK / CLI<br/>(@hyujim/blockchain-oauth-sdk)"]
        HTTP["Legacy HTTP OIDC/OAuth Apps"]
    end

    subgraph Edge["Stateless Edge Tier (Zero DB, Zero Private Keys)"]
        Rust["Rust Edge Services (axum + alloy)<br/>rust-oauth-adapter (:8081)<br/>rust-security-monitor (:9101)<br/>rust-storage-gc (0-ETH)"]
        Nginx["Nginx TLS 1.3 HA Gateway<br/>:8443 HTTPS + Dashboard<br/>:8444 WSS (CSWSH Protected)<br/>:8545 HTTP RPC / :8546 WS"]
    end

    subgraph Besu["4-Validator Hyperledger Besu QBFT Mesh (172.28.0.0/24 · Chain ID 13370)"]
        V1["validator-1 (172.28.0.11)<br/>HTTP :8545 · WS :8546 · Metrics :9545"]
        V2["validator-2 (172.28.0.12)<br/>HTTP :8545 · WS :8546 · Metrics :9545"]
        V3["validator-3 (172.28.0.13)<br/>HTTP :8545 · WS :8546 · Metrics :9545"]
        V4["validator-4 (172.28.0.14)<br/>HTTP :8545 · WS :8546 · Metrics :9545"]
    end

    subgraph Contracts["On-Chain UUPS Smart Contract Suite (Osaka EVM + EIP-7951)"]
        Gov["Governance<br/>OAuthMultisig + OAuthTimelock"]
        Auth["Login & OIDC Layer<br/>OnChainIdentityRegistry<br/>WebAuthnP256Verifier (0x100)<br/>OnChainSessionManager"]
        OAuth["OAuth 2.0 Core<br/>OAuthScopeRegistry<br/>OAuthClientRegistry<br/>OAuthTokenManager<br/>OAuthAuthorizationServer"]
        Vault["Resource Server<br/>OAuthResourceGuard<br/>SampleResourceVault (Zero-PII)"]
    end

    Dash -->|"HTTPS :8443"| Nginx
    SDK -->|"HTTP/WS JSON-RPC"| Nginx
    HTTP -->|"OIDC/OAuth HTTP"| Rust
    Rust -->|"Micro-Batched RPC + WS newHeads"| Nginx
    Nginx -->|"4-Node HA Failover"| V1
    Nginx -.->|"Auto Backup"| V2
    Nginx -.->|"Auto Backup"| V3
    Nginx -.->|"Auto Backup"| V4
    V1 <--> V2
    V2 <--> V3
    V3 <--> V4
    V4 <--> V1
    V1 --> Contracts
    Gov -->|"Upgrades & Policy"| Auth
    Gov -->|"Upgrades & Policy"| OAuth
    Auth <-->|"Live Freeze / OIDC Bridge"| OAuth
    OAuth --> Vault
```

---

## Layer-by-Layer Design

### 1. Hyperledger Besu QBFT Consortium Mesh (`Chain ID 13370`)
- **Consensus**: **QBFT** (Quorum Byzantine Fault Tolerant) across 4 validators (`172.28.0.11`–`172.28.0.14`). With $N = 4$ validators, consensus tolerates $f = \lfloor (N - 1)/3 \rfloor = 1$ simultaneous validator outage with instant finality and zero forks.
- **Zero-Gas Model**: Configured with `"zeroBaseFee": true` in genesis and `--min-gas-price=0` on all validators. Ephemeral client keys (`cnfKey`), IoT devices, relayers, and permissionless GC workers submit transactions with `0 ETH` balance.
- **EVM Fork & EIP-7951 Precompile (`OPT-PERF-1`)**: Genesis enables `"berlinBlock": 0`, `"londonBlock": 0`, `"shanghaiTime": 0`, `"cancunTime": 0`, `"pragueTime": 0`, and `"osakaTime": 0`. On Besu `v26.12+`, this activates the native **EIP-7951 `P256VERIFY` precompile at `0x100`**, accelerating on-chain WebAuthn/Passkey `secp256r1` verification from ~250,000 gas (Solidity fallback) down to **~6,900 gas** (verified live: direct `0x100` `estimateGas = 30,787`, full `loginWithPasskey = 292,208` gas).
- **Network Isolation & Permissioning**:
  - Static full-mesh P2P (`static-nodes.json`) with `--discovery-enabled=false`.
  - Besu native P2P node allowlist (`--permissions-nodes-config-file-enabled` + `permissions_config.toml`) blocks rogue nodes from joining consensus.
  - Validators are bound solely to the internal Docker bridge (`172.28.0.0/24`) with **only `ETH,NET,QBFT,WEB3` APIs** enabled (`ADMIN`, `TXPOOL`, `DEBUG`, `MINER` are strictly disabled).

### 2. Nginx TLS 1.3 HA & Security Gateway (`gateway/nginx.conf`)
All external traffic enters through `besu-rpc-gateway` (`172.28.0.10`), exposing loopback ports:
- **`:8545` (HTTP JSON-RPC)**: Rate-limited (`40r/s`, burst `80`), `64 KB` max body size, `POST`/`OPTIONS` only, strict `Origin` allowlist, automatic failover across all 4 validators (`proxy_next_upstream_tries 4`).
- **`:8546` (WebSocket RPC)** and **`:8444` (WSS TLS 1.3)**: 4-validator `besu_ws_pool` failover, connection cap (`16/IP`), **CSWSH `Origin` allowlist** returning HTTP `403` for disallowed browser origins or `Origin: null`, and `proxy_set_header Origin ""`.
- **`:8443` (HTTPS TLS 1.3 + HTTP/2)**: Serves `/rpc` and the static `/dashboard/` under strict security headers:
  - `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; ... frame-ancestors 'none';`
  - `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy`, `Permissions-Policy`.

### 3. Container Least-Privilege Hardening (`DOCKER-SEC-1`)
Every container in `docker-compose.yml` enforces:
- `security_opt: ["no-new-privileges:true"]`
- `cap_drop: ["ALL"]` with only the minimal `cap_add` required for initial entrypoint UID drop on Besu/Nginx (zero capabilities on `prometheus`, `grafana`, `oauth-deployer`).
- Published GHCR images (`blockchain-oauth-rust-services` and `blockchain-oauth-deployer`) execute as dedicated non-root users (`UID 10001` / `node`).

### 4. Stateless Verification & Client Layer
- **On-Chain Resource Servers**: Inherit `OAuthResourceGuard` to verify sender-constrained tokens or EIP-712 Proof-of-Possession directly inside EVM transactions.
- **HTTP OIDC / OAuth Consumers**: Call the 100% stateless **Rust `rust-oauth-adapter`** (`:8081`) or TypeScript `adapter/server.ts` (`:8080`), which translates standard HTTP OIDC/OAuth endpoints into zero-gas `eth_call` views with zero database state.
