# BlockChain OAuth — 100% On-Chain OIDC Login & OAuth 2.0 on Hyperledger Besu QBFT

Welcome to the official **BlockChain OAuth** Wiki (`v2.0.0`).

**BlockChain OAuth** is a production-hardened, **100% on-chain OAuth 2.0 and OpenID Connect (OIDC) authentication & authorization platform** built exclusively on a self-contained **4-Validator Hyperledger Besu QBFT private blockchain** (`Chain ID 13370`, Zero-Gas, Osaka EVM with native EIP-7951 P-256 precompile) and **ERC-1967 UUPS upgradeable smart contracts** — with **zero centralized identity database, zero server-side token store, and zero embedded private keys**.

---

## Key Capabilities

| Layer | Production Capabilities |
|---|---|
| **Private Blockchain Mesh** | Automated 4-validator Hyperledger Besu QBFT consensus, native P2P node permissioning (`permissions_config.toml`), `ADMIN`/`TXPOOL`/`DEBUG` RPC disabled, Osaka EVM (**EIP-7951 `P256VERIFY` at `0x100`**), low-pause JVM `G1GC` (`MaxGCPauseMillis=50`), configurable block period (`1–15s`). |
| **Edge TLS & HA Gateway** | Nginx TLS 1.3 gateway (`:8545`, `:8546`, `:8443`, `:8444`) with 4-node HTTP & WebSocket automatic failover, per-IP rate limiting, Slowloris socket timeouts, static `gzip`, strict CSP (`script-src 'self'`), WebSocket CSWSH `Origin` enforcement (`403`), and `Origin: null` bypass rejection. |
| **On-Chain OAuth 2.0 Core** | All 4 RFC grant types: **Auth Code + Mandatory PKCE S256** (direct & EIP-712/ERC-1271, RFC 6749 §3.1.2 HTTPS/loopback fragment-free `redirectUri`), **Client Credentials (M2M)**, **Refresh Token Rotation + RFC 9700 No-Revert Reuse Detection**, and **1-Block Commit-Reveal Privacy Device Flow (RFC 8628)**. |
| **W3C Blockchain Standards, Login & OIDC** | Full **W3C DID Core v1.0 & DID Resolution v1** (`GET /did/...`, CAIP-10 `blockchainAccountId`, RFC 7517 P-256 Passkey `JsonWebKey2020`, §7.1.2 `deactivated:true`), **W3C Verifiable Credentials v2.0** (`POST /w3c/credentials/verify` with live on-chain revocation), **W3C WebAuthn Level 3 §7.2** (`secp256r1` P-256, `rpIdHash`, `UV=1`, `crossOrigin:false`, HTTPS/loopback `origin`), **SIWE/EIP-712**, **Dual-Factor MFA (`AAL3`)**, **O(1) Global Logout**, **M-of-N Social Recovery + Timelock**, and single-RPC atomic OIDC UserInfo. |
| **Governance & Privacy** | All 6 core UUPS proxies owned by M-of-N `OAuthMultisig` + self-administered `OAuthTimelock`; deployer EOA permanently renounced. Emergency `GUARDIAN_ROLE` for immediate pause/freeze/revoke. Zero-PII `SampleResourceVault` with **AES-256-GCM**, bounded 1,000-slot telemetry ring buffer & GDPR `eraseOwnData()`. |
| **Rust Edge Services** | Ultra-lightweight (`~4 MB` binaries, `~7 MB` RSS) **Rust `axum` + `alloy`** suite: stateless W3C DID/VC + OIDC/OAuth HTTP adapter (zero-copy `AxumBytes` cache, **Singleflight** stampede coalescing, WS `newHeads` push sync, multi-RPC failover, uncached PoP), 24/7 SSRF-hardened security monitor, and incremental 64-way concurrent 0-ETH storage GC. |
| **Distribution & Multi-Distro CI** | Verified across **Ubuntu 22.04/24.04, Debian 12, Kali Linux Rolling, and Rocky Linux 9**. Published as GitHub Release [`v2.0.0`](https://github.com/HYUJIM/BlockChain_Oauth/releases/tag/v2.0.0), npm SDK `@hyujim/blockchain-oauth-sdk@2.0.0`, Helm chart `blockchain-oauth-2.0.0`, and multi-arch (`linux/amd64`, `linux/arm64`) GHCR Docker images. |

---

## Quick Start

```bash
# 1. Clone the repository
git clone https://github.com/HYUJIM/BlockChain_Oauth.git
cd BlockChain_Oauth
npm ci

# 2. One-command local bootstrap (4-node Besu QBFT + TLS HA Gateway + UUPS deploy + 9/9 live E2E)
./scripts/bootstrap.sh --reset

# 3. Open the Strict-CSP HTTPS Console (supports Hardware FIDO2 Passkeys & AES-256-GCM Vault)
open https://localhost:8443/dashboard/
```

For production consortium deployments (zero pre-funded dev accounts, hardware Multisig owners, 24h Timelock):

```bash
cp .env.example .env
# Populate MULTISIG_OWNERS, GUARDIAN_ADDRESS, TIMELOCK_MIN_DELAY, DEPLOYER_PRIVATE_KEY
./scripts/bootstrap.sh --mode prod --reset
```

---

## Documentation Index

- **[Architecture](Architecture)** — System topology, Besu QBFT mesh, Osaka EIP-7951 precompile, Nginx TLS/WS HA gateway, and container hardening.
- **[Smart Contracts](Smart-Contracts)** — All 12 Solidity `0.8.28` contracts, UUPS proxy layout, bytecode budgets, and Multisig/Timelock governance.
- **[Blockchain Login & OIDC](Blockchain-Login-and-OIDC)** — W3C DID Core v1.0, W3C Verifiable Credentials v2.0, Hardware FIDO2 & Web Crypto Passkeys (W3C WebAuthn L3 §7.2 P-256), SIWE, Dual-Factor MFA (AAL3), Social Recovery, and atomic OIDC Claims.
- **[OAuth 2.0 Flows](OAuth-2.0-Flows)** — Complete RFC 6749/7636/7662/7009/8414/8628/9449/9700 on-chain flows and Zero-PII GDPR Vault.
- **[Security & Threat Model](Security-and-Threat-Model)** — Full red-team hardening log (`SEC-1..6`, `AUTH-SEC-1..9`, `INFRA-SEC-1..2`, `RUST-SEC-1`, `CONTRACT-SEC-1`, `DOCKER-SEC-1`, `AUDIT-SEC-1..5`, `OPS-SEC-1..4`), 208 static invariants, and 75-trial fuzzing.
- **[Rust Edge Services](Rust-Edge-Services)** — `rust-oauth-adapter`, `rust-security-monitor`, `rust-storage-gc`, and live Besu benchmarks vs Node.js.
- **[Operations & Deployment](Operations-and-Deployment)** — Production Kubernetes Helm Chart, ArgoCD GitOps (`AppProject`/`ApplicationSet`), PSS `restricted`, Zero-Trust NetworkPolicies, hardened Prometheus/Grafana, AES-256-CBC backups, and HA/BFT failover runbook.
- **[SDK, Packages & CI](SDK-Packages-and-CI)** — Using `@hyujim/blockchain-oauth-sdk`, GHCR Docker images, Strict-CSP Dashboard, and Multi-Distro Linux CI.
