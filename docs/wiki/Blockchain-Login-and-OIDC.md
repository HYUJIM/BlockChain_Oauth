# Blockchain Login & OpenID Connect (OIDC)

BlockChain OAuth provides a complete **passwordless, serverless blockchain login and OIDC SSO layer** directly integrated with the OAuth 2.0 smart contract suite.

---

## Identity Model, W3C DID Core v1.0 & W3C Verifiable Credentials v2.0

Every registered user receives:
- A deterministic `bytes32 identityId`
- A unique lowercase handle (`3–32` chars, `[a-z0-9._-]`, reserved handles like `admin`, `root`, `system`, `security` blocked from self-registration via `AUTH-SEC-1`)
- A **W3C Decentralized Identifier (DID Core v1.0)** resolvable in 3 forms via `resolveDidDocument()` (`sdk/src/w3c.ts`) and `GET /did/<did>` on both TS and Rust HTTP gateways (`Content-Type: application/ld+json; profile="https://w3id.org/did-resolution"`):
  - `did:besu:13370:0x<address>` (Canonical EVM Controller DID + `did:pkh:eip155:13370:...` & **CAIP-10** `blockchainAccountId`)
  - `did:besu:13370:handle:<handle>` (Human-readable handle resolution)
  - `did:besu:13370:id:0x<bytes32>` (Immutable identity record ID resolution)
  - Includes live **RFC 7517 `JsonWebKey2020` (`kty: "EC", crv: "P-256"`)** entries for all active FIDO2 Passkeys, service endpoints, and W3C DID Core §7.1.2 `didDocumentMetadata.deactivated: true` upon account freeze or GDPR deactivation.
- **W3C Verifiable Credentials Data Model v2.0 (`https://www.w3.org/ns/credentials/v2`), Bitstring Status List v1.0 & Verifiable Presentations v2.0 (`BesuDidVcRegistry.sol`)**:
  - `BesuDidVcRegistry` (UUPS proxy governed by `OAuthTimelock` + `GUARDIAN_ROLE`) stores zero-PII on-chain DID Core extensions (custom `VerificationMethod` multikeys + 1-tx bulk emergency `revokeAllVerificationMethods` + `ServiceEndpoint`s), **Trusted Issuer accreditations**, **packed 256-bit W3C Bitstring Status Lists** (irreversible revocation bits), and **zero-PII `credentialHash` anchors** with suspension/reinstatement/revocation lifecycle and permissionless `pruneExpiredCredentials` GC (preserving `STATUS_REVOKED` tombstones permanently).
  - **Zero-Gas Anti-Spam & Freeze-Reset Guarantees (`DEEP-SEC-1/2`)**: All DID/VC storage-allocating writes require a registered, usable identity; `requireAccreditedIssuerForAnchoring` defaults to `true` in `DEPLOY_MODE=prod` (restricting StatusList/VC anchoring to accredited Trusted Issuers); `verifyCredentialAnchor()` checks `min(anchoredAt, validFrom)` so post-dated VCs anchored prior to an account freeze+unfreeze can never bypass `lastSecurityResetAt`.
  - `issueOnChainVerifiableCredential({ anchorOnChain: true, statusListId, statusListIndex })` mints & anchors EIP-712 signed JSON-LD credentials (`EthereumEip712Signature2021`).
  - `verifyOnChainVerifiableCredential()` & `POST /w3c/credentials/verify` verify JSON-LD context, validity window, EIP-712 proof, live `OnChainIdentityRegistry` status, AND live `BesuDidVcRegistry.verifyCredentialAnchor()` (anchor, revocation, suspension, Bitstring bit, Trusted Issuer accreditation).
  - `createVerifiablePresentation()` / `verifyVerifiablePresentation()` & `POST /w3c/presentations/verify` verify W3C Verifiable Presentations bound to verifier `challenge` + `domain` + holder binding.
  - `GET /w3c/status-list/<listId>` (TS & Rust gateways; block-synced Zero-Copy cached in Rust) synthesizes live GZIP + multibase `u` Base64URL W3C `BitstringStatusListCredential` documents directly from Hyperledger Besu state.
- **Bitmask RBAC Roles** (`ROLE_USER = 1 << 0`, `ROLE_OPERATOR = 1 << 1`, `ROLE_AUDITOR = 1 << 2`, `ROLE_ADMIN = 1 << 3`, extensible up to 256 roles) evaluated live with zero gas on every session check
- **Zero-PII Metadata**: Only `bytes32 metadataHash` and an encrypted off-chain URI pointer (`ipfs://...` or `https://...`) are stored on-chain
- **Production Registration Policy**: `openIdentityRegistration` defaults to `false` when `DEPLOY_MODE=prod` (preventing zero-gas handle squatting; admins provision identities via `provisionIdentity`).

---

## Authentication Methods & Assurance Levels (ACR / AMR)

| Method | Contract Call | Cryptographic Proof | OIDC `acr` | OIDC `amr` |
|---|---|---|---|---|
| **1A. Direct Wallet** | `loginWithWallet` | Direct `msg.sender` secp256k1 tx | `urn:besu:acr:aal1:wallet` | `["wallet_eip712"]` |
| **1B. SIWE / EIP-712** | `loginWithSignature` | Off-chain EIP-712 / ERC-1271 signature (0-ETH relayer compatible) | `urn:besu:acr:aal1:wallet` | `["wallet_eip712"]` |
| **2. WebAuthn Passkey** | `loginWithPasskey` | Real W3C WebAuthn Level 3 §7.2 `secp256r1` (P-256) assertion verified via OpenZeppelin `WebAuthn.sol` + EIP-7951 `0x100` precompile (`rpIdHash`, `UV=1`, `crossOrigin:false`, HTTPS/loopback `origin`, low-`s`, 0-ETH relayer compatible) | `urn:besu:acr:aal2:passkey` | `["webauthn_p256"]` |
| **3. Dual-Factor MFA** | `loginWithMfa` | **Both** Wallet EIP-712/ERC-1271 signature **AND** WebAuthn P-256 Passkey over the same typed digest | `urn:besu:acr:aal3:mfa` | `["mfa_wallet_passkey"]` |
| **OAuth 2.0 OIDC Bridge** | `verifyOAuthPopAndGetOidcClaims` | Sender-constrained OAuth 2.0 Access Token (`openid` scope) + EIP-712 DPoP signature | `urn:besu:acr:aal2:oauth-dpop` | `["oauth_dpop"]` |

When `mfaRequired == true` is enabled on an identity, single-factor methods (`loginWithWallet`, `loginWithSignature`, `loginWithPasskey`) revert with `MfaRequired`, and the owner cannot revoke their last active Passkey while MFA is active.

---

## Passkey Login & Hardware FIDO2 Flow

```mermaid
sequenceDiagram
    participant User as User Device (TouchID / YubiKey / Browser)
    participant Relayer as 0-ETH Relayer
    participant SM as OnChainSessionManager
    participant IR as OnChainIdentityRegistry
    participant V as WebAuthnP256Verifier (0x100)

    User->>SM: getLoginNonce(identityId) & computeWebAuthnLoginChallenge(...)
    SM-->>User: 32-byte domain-bound challenge
    User->>User: navigator.credentials.get() (UV=1, rpId bound, ASN.1 DER -> low-s)
    User->>Relayer: Send LoginWithPasskeyParams (ephemeral sessionKey + WebAuthnAuth)
    Relayer->>SM: loginWithPasskey(params) [gasPrice = 0]
    SM->>IR: verifyPasskeyAssertion(identityId, credentialIdHash, challenge, auth)
    IR->>V: verifyAssertion(challenge, auth, qx, qy, rpIdHash)
    V->>V: Verify rpIdHash, UP/UV flags, clientDataJSON & staticcall 0x100 (EIP-7951)
    V-->>IR: true (~6,900 gas precompile)
    SM->>SM: loginNonces[identityId]++ & mint domain-isolated SessionRecord
    SM-->>Relayer: SessionCreated(sessionId, identityId, owner, sessionKey, domainHash, PASSKEY)
```

---

## Session Security, O(1) Global Logout & Atomic OIDC Claims

- **Domain Isolation**: Every session is bound to `domainHash = keccak256(domain)`. Presenting a session from `app-a.local` against `app-b.local` fails `verifySession`.
- **Sender-Constrained Session PoP**: Public `sessionId` values cannot be replayed by observers. Callers sign an EIP-712 `SessionPopAssertion(sessionId, domainHash, actionHash, nonce, deadline)` using the device's ephemeral `sessionKey`.
- **Single-RPC Atomic Verification (`OPT-PERF-2`)**:
  - `verifySessionPopAndGetOidcClaims(pop, signature)` validates the Session PoP and returns full `OidcClaims` in **one atomic `eth_call`** (zero cross-block TOCTOU window).
  - `verifyOAuthPopAndGetOidcClaims(pop, signature)` validates the OAuth 2.0 DPoP assertion (`openid` scope) and returns full `OidcClaims` in **one atomic `eth_call`**.
- **O(1) Global Logout**: `logoutAllSessions(identityId)` increments `_sessionEpoch[identityId]++`, invalidating every active device session in constant gas regardless of device count.
- **Bounded Ring-Buffer + Permissionless GC**: Session history uses a fixed-capacity ring buffer (`MAX_SESSIONS_PER_IDENTITY_HISTORY = 200`), and anyone can call `pruneExpiredSessions` to reclaim storage for expired, revoked, or epoch-invalidated sessions.

---

## Social Recovery & Cross-Layer Account Freeze

1. **M-of-N Social Recovery + Timelock**:
   - Owner configures up to 10 guardians, a threshold $M$, and a mandatory delay ($\ge 60\text{s}$ dev / $\ge 24\text{h}$ prod).
   - Guardians call `initiateRecovery` (rate-limited to 1 per guardian per epoch via `AUTH-SEC-9`, expires after `executeAfter + 7 days`) and `approveRecovery`.
   - Approval counts are evaluated **dynamically against the current guardian set** so removed guardians cannot approve stale requests.
   - Upon `executeRecovery`:
     - Ownership transfers to `proposedOwner`
     - **ALL existing/backdoor passkeys are atomically wiped** and `mfaRequired` is reset (`AUTH-SEC-2`)
     - All sessions are invalidated via `revokeAllSessionsFromRegistry`
     - Pre-recovery OAuth tokens bound to the old owner are immediately invalidated via `_ownerRevokedBefore` (`AUTH-SEC-7`).
2. **Cross-Layer Kill-Switch (`AUTH-SEC-3/4/8` & `CONTRACT-SEC-1`)**:
   - Freezing an identity (`setAccountFrozen(id, true)`) or GDPR deactivation (`deactivateAccount()`) **immediately kills all active login sessions, OIDC UserInfo claims, and existing OAuth 2.0 Access/Refresh tokens**, AND causes `OAuthAuthorizationServer` to fail fast on new `authorize()` / `revealDeviceDecision(approve=true)` calls.
