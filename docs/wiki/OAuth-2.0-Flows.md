# OAuth 2.0 Flows

BlockChain OAuth implements the full production OAuth 2.0 standards suite directly in Solidity smart contracts with sender-constrained tokens and zero centralized server state.

| RFC / Standard | On-Chain Implementation |
|---|---|
| **RFC 6749** (OAuth 2.0 Core) | Authorization Code, Client Credentials, and Refresh Token grants in `OAuthAuthorizationServer` |
| **RFC 7636** (PKCE S256) | Mandatory `code_challenge = SHA-256(code_verifier)` (43–128 chars) verified on-chain via EVM `sha256` precompile (`0x02`) |
| **RFC 7662** (Token Introspection) | Zero-gas `OAuthTokenManager.introspect(tokenId)` dynamically filtering revoked global/client scopes and frozen identities |
| **RFC 7009** (Token Revocation) | Immediate per-token `revokeToken`, family kill-switch, and O(1) bulk `revokeAllClientTokens` via `clientRevocationEpoch++` |
| **RFC 8414** (Server Metadata) | On-chain `getServerMetadata()` + stateless HTTP `/.well-known/oauth-authorization-server` & `/.well-known/openid-configuration` |
| **RFC 8628** (Device Authorization) | Privacy-hardened hash-only `userCodeHash` + mandatory 1-block Commit-Reveal anti-front-running approval |
| **RFC 9449** (DPoP / Sender-Constrained) | Every token is bound to `cnfKey`; verified via direct `msg.sender == cnfKey` or EIP-712/ERC-1271 `PopAssertion` with single-use nonce |
| **RFC 9700** (OAuth 2.0 Security BCP) | Single-use Refresh Token rotation with **No-Revert Reuse Breach Detection** permanently locking down the entire token family |

---

## Grant 1: Authorization Code + Mandatory PKCE S256

1. **Client generates PKCE & ephemeral `cnfKey`**:
   - `code_verifier`: 43–128 URL-safe chars (`48` random bytes base64url)
   - `code_challenge = sha256(code_verifier)`
2. **Resource Owner consents** (fails fast if identity is frozen/deactivated via `CONTRACT-SEC-1`):
   - **Grant 1A (Direct)**: Resource Owner calls `authServer.authorize({ clientId, cnfKey, redirectUri, codeChallenge, scopeIds, stateHash })`.
   - **Grant 1B (Gasless EIP-712 / ERC-1271)**: Resource Owner signs `AuthorizeConsent` off-chain; any 0-ETH relayer calls `authServer.authorizeWithSig(params, signature)`.
3. **Code Exchange**:
   - Confidential clients call from their registered `authKey`; Public clients call from the bound `cnfKey`.
   - `authServer.exchangeAuthorizationCode(authCodeId, codeVerifier, redirectUri)` verifies `sha256(bytes(codeVerifier)) == code.codeChallenge`, single-use flag, expiry, and live scope validity, then mints a sender-constrained `TokenPair` (Access Token + optional Refresh Token if `offline_access` was granted).

---

## Grant 2: Client Credentials (M2M)

- Confidential clients call `authServer.issueClientCredentialsToken(clientId, scopeIds, cnfKey)` from their registered `authKey`.
- Issues a sender-constrained Access Token (no Refresh Token) for machine-to-machine operations such as `SampleResourceVault.recordServiceMetric`.

---

## Grant 3: Refresh Token Rotation & RFC 9700 No-Revert Breach Detection

```mermaid
sequenceDiagram
    participant Client as Legitimate Client
    participant Attacker as Token Thief
    participant AS as OAuthAuthorizationServer
    participant TM as OAuthTokenManager

    Client->>AS: refreshAccessToken(RT_1, narrowedScopes, newCnfKey)
    AS->>TM: rotateRefreshToken(RT_1, ...)
    TM-->>Client: RefreshStatus.OK -> (AT_2, RT_2) [RT_1 marked consumed]

    Note over Attacker: Attacker replays stolen consumed RT_1
    Attacker->>AS: refreshAccessToken(RT_1, ...)
    AS->>TM: rotateRefreshToken(RT_1, ...)
    TM->>TM: Detect reuse -> _revokedFamilies[familyId] = true (NO REVERT!)
    TM-->>Attacker: RefreshStatus.COMPROMISED + emit TokenFamilyCompromised
    Note over TM: AT_2 and RT_2 are IMMEDIATELY dead!
```

- **Why No-Revert?**: In Ethereum/EVM, reverting rolls back state changes. `rotateRefreshToken` intentionally returns `RefreshStatus.COMPROMISED` **without reverting** so the family tombstone `_revokedFamilies[familyId] = true` persists permanently on-chain, immediately invalidating both the attacker's and victim's tokens.
- **Observer Griefing Protection**: Only the legitimate token presenter (`authKey` for Confidential clients, `cnfKey` for Public clients) can trigger rotation, preventing random third-party observers from DoS-ing families by replaying public `tokenId` values.
- **Inherited Scope Re-Validation (`SEC-1`)**: Even when `requestedScopeIds` is empty (inherit prior scopes), every inherited scope is re-validated against both `OAuthScopeRegistry.isScopeActive` and `OAuthClientRegistry.isScopeAllowed`.

---

## Grant 4: Front-Run-Proof Privacy Device Flow (RFC 8628)

Standard on-chain Device Flows suffer from two fatal flaws: plaintext `userCode` leaks in public logs, and malicious validators can front-run approval transactions in the mempool. BlockChain OAuth eliminates both:

1. **Hash-Only Registration**: The IoT/CLI device generates a 60-bit entropy code (`XXXX-XXXX-XXXX`) locally and computes a domain-separated hash:
   ```solidity
   userCodeHash = keccak256(abi.encodePacked(block.chainid, address(authServer), clientId, userCode))
   ```
   Only `userCodeHash` is submitted to `requestDeviceCode(...)` and emitted in `DeviceCodeRequested`. Plaintext `userCode` never hits chain storage.
2. **1-Block Commit-Reveal Approval**:
   - **Block $N$**: User calls `commitDeviceDecision(keccak256(abi.encodePacked(msg.sender, userCodeHash, clientId, scopesHash, salt, approve)))`.
   - **Block $\ge N + 1$**: User calls `revealDeviceDecision(userCode, expectedClientId, expectedScopesHash, salt, approve)`. The contract verifies `block.number > commitBlock`, validates `expectedClientId` & `expectedScopesHash` (anti-phishing), and approves/denies the device code.
3. **Device Token Exchange**: The IoT device calls `pollDeviceCode` or `exchangeDeviceCode` to mint its sender-constrained token pair.

---

## Zero-PII Encrypted Vault & GDPR Right-to-Erasure

`SampleResourceVault` demonstrates production resource-server integration via `OAuthResourceGuard`:
- **Profile Commitments**: Stores only `bytes32 profileHash` and an encrypted off-chain URI pointer (`ipfs://...`).
- **Encrypted Entries**: Stores client-side **Web Crypto PBKDF2 (210,000 SHA-256 iterations) + AES-256-GCM (96-bit IV + 128-bit auth tag)** ciphertexts (or strict GDPR **Commitment-Only** off-chain pointers with 0 ciphertext bytes on-chain).
- **Two Access Paths**: Direct (`getProfileWithOAuth`, `appendEncryptedEntryWithOAuth` where `msg.sender == cnfKey`) and Gasless Relayed PoP (`appendEncryptedEntryWithPop` consuming an EIP-712 `PopAssertion`).
- **GDPR Erasure**: Resource owners can invoke `eraseOwnData()` at any time to wipe active profile commitments and encrypted entries from live contract state.
