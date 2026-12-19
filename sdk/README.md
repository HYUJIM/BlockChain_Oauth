# `@hyujim/blockchain-oauth-sdk`

TypeScript SDK & compiled contract ABIs for the **100% On-Chain OIDC Login, WebAuthn Passkey (P-256), Social Recovery & OAuth 2.0** platform on Hyperledger Besu QBFT.

- **Zero private keys** embedded (`devKeyring` and CLI are excluded from published artifacts)
- Full **OAuth 2.0** client (`OnChainOAuthClient`: PKCE S256, Client Credentials, Refresh Rotation + RFC 9700, Commit-Reveal Device Flow, EIP-712 PoP, Storage GC)
- Full **On-Chain Auth / OIDC** client (`OnChainAuthClient`: DID, WebAuthn P-256 Passkey assertions, Dual-Factor MFA AAL3, O(1) Global Logout, Social Recovery)
- Compiled ABI JSONs for all 12 smart contracts (`@hyujim/blockchain-oauth-sdk/abis/<ContractName>.abi.json`)

## Installation (GitHub Packages)

Configure `.npmrc` in your consuming project:

```ini
@hyujim:registry=https://npm.pkg.github.com
//npm.pkg.github.com/:_authToken=${GITHUB_TOKEN}
```

Then install:

```bash
npm install @hyujim/blockchain-oauth-sdk ethers
```

## Quick Example

```ts
import {
  OnChainOAuthClient,
  OnChainAuthClient,
  loadDeploymentManifest,
  generatePasskeyKeyPair,
} from "@hyujim/blockchain-oauth-sdk";

const manifest = loadDeploymentManifest("./deployments/besu-qbft.json");
const oauth = new OnChainOAuthClient(manifest, "http://127.0.0.1:8545");
const auth = new OnChainAuthClient(oauth);

const passkey = generatePasskeyKeyPair("sso.example.com");
console.log("Ready:", (await oauth.getNetworkHealth()).chainId, passkey.credentialIdHash);
```
