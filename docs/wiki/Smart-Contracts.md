# Smart Contracts

All smart contracts are compiled with **Solidity `^0.8.28`** (`evmVersion: "cancun"`, `viaIR: true`, `optimizer.runs: 1`) and stay strictly below the **EIP-170 24,576-byte** deployed bytecode limit.

---

## Contract Inventory & Bytecode Sizes

| Contract | Pattern | Deployed Size | Responsibility |
|---|---|---:|---|
| **`OAuthScopeRegistry`** | UUPS Proxy | ~8 KB | Canonical OAuth 2.0 scope catalog (`openid`, `profile:read`, `vault:read`, `vault:write`, `offline_access`, `service:metrics`) with instant global scope kill-switch (`setScopeActive`). |
| **`OAuthClientRegistry`** | UUPS Proxy | ~12 KB | Confidential & Public OAuth client registry (`openRegistration = false` by default), redirect URI allowlists, grant bitmasks, per-client scope allowlists, confidential `authKey` rotation, and bounded pagination. |
| **`OAuthTokenManager`** | UUPS Proxy | 19,530 B | Sender-constrained Access & Refresh Token ledger, RFC 7662 dynamic `introspect()`, RFC 9449 EIP-712/ERC-1271 `verifyPopView` & `verifyAndConsumePop`, RFC 9700 No-Revert Refresh Token Reuse Detection, O(1) client epoch revocation, live `OnChainIdentityRegistry` freeze/deactivation kill-switch, and permissionless `pruneExpiredTokens`. |
| **`OAuthAuthorizationServer`** | UUPS Proxy | 21,438 B | Implements all 4 OAuth 2.0 grants (`authorize`, `authorizeWithSig`, `exchangeAuthorizationCode`, `issueClientCredentialsToken`, `refreshAccessToken`, `requestDeviceCode`, `commitDeviceDecision`, `revealDeviceDecision`, `pollDeviceCode`, `exchangeDeviceCode`), fail-fast `OnChainIdentityRegistry` consent guard (`CONTRACT-SEC-1`), RFC 8414 `getServerMetadata()`, and auth/device code GC. |
| **`WebAuthnP256Verifier`** | Stateless Library Contract | 4,413 B | Dedicated OpenZeppelin `WebAuthn.sol` + `P256.sol` verifier enforcing curve validation (`P256.isValidPublicKey`), `rpIdHash` anti-phishing binding, `UV=1`, and low-`s` normalization. Automatically calls native EIP-7951 `0x100` precompile on Besu Osaka with transparent Solidity fallback. |
| **`OnChainIdentityRegistry`** | UUPS Proxy | 24,333 B | Passwordless W3C DID & handle registry (`openIdentityRegistration = false` in prod + reserved handle blocking), up to 8 P-256 Passkeys per identity, RBAC bitmask roles, Dual-Factor MFA flag, Guardian/Owner account freeze, M-of-N Social Recovery + Timelock (atomically wipes all passkeys on recovery), EIP-712 key rotation, and GDPR `deactivateAccount()` with `_ownerRevokedBefore` tracking. |
| **`OnChainSessionManager`** | UUPS Proxy | 20,463 B | Multi-device session lifecycle (`loginWithWallet`, `loginWithSignature`, `loginWithPasskey`, `loginWithMfa`), domain-bound `verifySession`, sender-constrained `SessionPopAssertion`, O(1) Global Logout (`sessionEpoch++`), ring-buffered session history, OIDC Claims bridge (`getOidcClaims`, `getOidcClaimsForOAuthToken`), single-RPC atomic `verifyOAuthPopAndGetOidcClaims` & `verifySessionPopAndGetOidcClaims`, and permissionless `pruneExpiredSessions`. |
| **`OAuthMultisig`** | Immutable | ~6 KB | M-of-N threshold Multisig with `ReentrancyGuard`, dynamic current-owner confirmation counting (removing a compromised owner immediately invalidates their pending confirmations), and self-governing owner/threshold updates. |
| **`OAuthTimelock`** | Immutable (`TimelockController`) | ~10 KB | Self-administered timelock (`admin = address(0)`, zero EOA backdoor) with `OAuthMultisig` as sole proposer & executor (`86400s` delay in prod, `60s` in dev). |
| **`OAuthProxy`** | ERC-1967 Proxy | ~0.5 KB | Standard OpenZeppelin `ERC1967Proxy` wrapper for all 6 upgradeable core contracts. |
| **`OAuthResourceGuard`** | Abstract Base | — | Reusable modifier/helper for on-chain resource servers enforcing token validity, scope checks, `cnfKey` binding, or EIP-712 PoP consumption. |
| **`SampleResourceVault`** | Immutable | ~9 KB | Zero-PII encrypted profile commitment & ciphertext vault supporting direct OAuth (`msg.sender == cnfKey`), relayed EIP-712 PoP, M2M service metrics, and GDPR `eraseOwnData()`. |

---

## Governance & Upgradeability Invariants

Every UUPS upgradeable contract enforces all three OpenZeppelin upgrade safety invariants (verified automatically by `scripts/static-security-check.mjs`):

1. **Implementation Lock**: `constructor() { _disableInitializers(); }` prevents uninitialized implementation takeover.
2. **Role-Gated Upgrades**: `_authorizeUpgrade(address newImplementation)` requires `onlyRole(UPGRADER_ROLE)` and rejects `address(0)`.
3. **Storage Gap**: Every UUPS contract declares an explicit `uint256[N] private __gap;` slot reservation adjusted accurately whenever a storage variable is added.

### Role Separation Matrix

| Role | Holder after `deploy-oauth.ts` | Capabilities | Restrictions |
|---|---|---|---|
| `DEFAULT_ADMIN_ROLE` / `*_ADMIN_ROLE` | `OAuthTimelock` (sole holder) | Parameter updates, scope/client governance, unpausing, unfreezing Guardian freezes, identity provisioning. | Requires M-of-N `OAuthMultisig` approval + Timelock delay. |
| `UPGRADER_ROLE` | `OAuthTimelock` (sole holder) | UUPS `upgradeToAndCall` on all 6 proxies. | Requires M-of-N `OAuthMultisig` + Timelock delay. |
| `GUARDIAN_ROLE` | Incident-response EOA / Multisig | Immediate `pause()`, emergency token/client revocation, emergency `setAccountFrozen(id, true)` without timelock. | **Cannot** `unpause()`, **cannot** upgrade contracts, **cannot** grant roles, and compromised account owners **cannot** undo a Guardian freeze. |
| Bootstrap Deployer EOA | **ZERO roles** | None after deployment completes. | All admin, upgrader, and service admin roles are renounced atomically before `deploy-oauth.ts` exits. |
