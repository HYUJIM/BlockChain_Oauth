# SDK, GitHub Packages & Multi-Distro CI

All release artifacts and packages are published automatically via GitHub Actions with `GITHUB_TOKEN` and verified across 5 Linux distributions.

---

## 1. TypeScript SDK Package (`@hyujim/blockchain-oauth-sdk`)

Published to **GitHub Packages npm Registry** (`sdk/package.json`). Includes compiled JS, TypeScript `.d.ts` declarations, full W3C DID/VC/VP & Bitstring Status List v1.0 support (`w3c.ts`), and ABI JSON files for all 13 smart contracts (**zero dev private keys** — `devKeyring.ts` and `cli.ts` are excluded and verified at build time).

### Installation

Add to `.npmrc`:
```ini
@hyujim:registry=https://npm.pkg.github.com
//npm.pkg.github.com/:_authToken=${GITHUB_TOKEN}
```

Install:
```bash
npm install @hyujim/blockchain-oauth-sdk ethers
```

### Usage Example

```ts
import {
  OnChainOAuthClient,
  OnChainAuthClient,
  loadDeploymentManifest,
  generatePkcePair,
  generatePasskeyKeyPair,
} from "@hyujim/blockchain-oauth-sdk";

const manifest = loadDeploymentManifest("./deployments/besu-qbft.json");
const oauth = new OnChainOAuthClient(manifest, "http://127.0.0.1:8545");
const auth = new OnChainAuthClient(oauth);

const health = await oauth.getNetworkHealth();
const pkce = generatePkcePair();
const passkey = generatePasskeyKeyPair("sso.example.com");
console.log({ chainId: health.chainId, pkceChallenge: pkce.codeChallenge, passkeyId: passkey.credentialIdHash });
```

Importing contract ABIs directly:
```ts
import sessionManagerAbi from "@hyujim/blockchain-oauth-sdk/abis/OnChainSessionManager.abi.json";
```

---

## 2. Multi-Arch Docker Images (`ghcr.io`)

Both images are built natively on `ubuntu-24.04` (`linux/amd64`) and `ubuntu-24.04-arm` (`linux/arm64`) with zero QEMU emulation and merged into OCI multi-architecture image indexes:

| Image | Architectures | Runtime User | Contents |
|---|---|---|---|
| `ghcr.io/hyujim/blockchain-oauth-rust-services:2.0.0` (`:latest`) | `linux/amd64`, `linux/arm64` | `oauth` (`UID 10001`) | `rust-oauth-adapter`, `rust-security-monitor`, `rust-storage-gc` |
| `ghcr.io/hyujim/blockchain-oauth-deployer:2.0.0` (`:latest`) | `linux/amd64`, `linux/arm64` | `node` (`UID 1000`) | Pre-compiled Solidity `0.8.28` UUPS deployer (incl. `BesuDidVcRegistry`) + `wait-for-network.mjs` |

```bash
docker pull ghcr.io/hyujim/blockchain-oauth-rust-services:2.0.0
docker pull ghcr.io/hyujim/blockchain-oauth-deployer:2.0.0
```

---

## 3. Strict-CSP HTTPS Static Dashboard (`dashboard/`)

Served over HTTPS at `https://localhost:8443/dashboard/` with zero inline scripts, zero inline event handlers, zero `innerHTML`, and zero embedded private keys:
- **Wallet Connectors**: MetaMask / EIP-1193 injection, RAM-only ephemeral 0-ETH session wallet generator, or memory-only manual signer.
- **Hardware FIDO2 Passkey Mode (`OPT-PERF-5`)**: Choose between real **Hardware FIDO2 (`navigator.credentials.create/get` — TouchID, FaceID, Windows Hello, YubiKey)** with SPKI P-256 public key extraction & ASN.1 DER low-`s` normalization, or **Web Crypto P-256 RAM mode** for headless/automated testing. *(Note: Browsers require a domain such as `https://localhost:8443/dashboard/` rather than a raw IP like `127.0.0.1` for Hardware FIDO2 `rp.id`.)*
- **Vault Privacy Modes**: Browser-native **PBKDF2 (210k SHA-256) + AES-256-GCM** encryption or strict GDPR **Commitment-Only** (0 ciphertext bytes on-chain).

---

## 4. GitHub Releases & Workflows

| Workflow | File | Triggers | What It Verifies / Publishes |
|---|---|---|---|
| **Multi-Distro Linux CI & Live Besu E2E** | `.github/workflows/ci.yml` | Push / PR to `main` | 5 Linux containers (**Ubuntu 22.04**, **Ubuntu 24.04**, **Debian 12**, **Kali Rolling**, **Rocky Linux 9**): bash syntax, OpenSSL ECDSA P-256 TLS certs, plain + AES-256-CBC encrypted backup roundtrip, `solc 0.8.28`, `tsc --noEmit`, 208 static checks, 27 unit/fuzz/red-team/W3C tests + **2 Live Besu QBFT E2E hosts** (`ubuntu-22.04`, `ubuntu-24.04`) incl. HA/BFT failover, Helm `lint --strict`, `promtool` validation, Rocky/Kali live TLS 1.3 interop, CLI demo, Rust 3-binary build/GC/monitor/benchmark, and `DEPLOY_MODE=prod` genesis validation. |
| **Publish GitHub Packages** | `.github/workflows/packages.yml` | Release published / manual `workflow_dispatch` | Publishes `@hyujim/blockchain-oauth-sdk` (npm) + native `amd64`/`arm64` `blockchain-oauth-rust-services` & `blockchain-oauth-deployer` images to GHCR. |
| **Sync Wiki** | `.github/workflows/wiki-sync.yml` | Push to `docs/wiki/**` on `main` / manual `workflow_dispatch` | Automatically mirrors `docs/wiki/` Markdown pages to the GitHub Repository Wiki. |
