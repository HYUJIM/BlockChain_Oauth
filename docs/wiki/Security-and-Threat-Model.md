# Security & Threat Model

BlockChain OAuth has undergone multiple iterative red-team audits across smart contracts, consensus networking, Nginx edge routing, Rust services, Docker containers, Kubernetes Helm/ArgoCD manifests, Prometheus/Grafana monitoring, and the browser dashboard. Every finding below is locked in by **213 automated static security invariants** (`npm run audit:static`), **29 unit/red-team/W3C/75-trial property-fuzzing tests** (`npm test`), **2 Rust SSRF/DNS-rebinding unit tests** (`cargo test`), **Trivy CVE/Secret/IaC + `npm audit` zero-HIGH/CRITICAL CI gate**, and **9 live Besu QBFT E2E checks** (`npm run test:e2e`).

---

## Complete Security Patch Ledger

### OAuth 2.0 & Governance Hardening (`SEC-1` – `SEC-6`)
| ID | Threat Mitigated | Mitigation Implemented |
|---|---|---|
| **SEC-1** | Revoked global/client scope surviving refresh rotation when `requestedScopeIds` is empty | `OAuthTokenManager.rotateRefreshToken` explicitly re-validates every inherited scope against `OAuthScopeRegistry` and `OAuthClientRegistry`. |
| **SEC-2** | Revoked scope remaining usable on already-issued active Access Tokens | `verifyAccess`, `verifyPopView`, `verifyAndConsumePop`, and `introspect` dynamically verify live global and per-client scope status on every call. |
| **SEC-3** | Removed compromised `OAuthMultisig` owner's prior votes counting toward threshold | `executeTransaction` counts confirmations dynamically via `getValidConfirmationCount(txId)` checking live `isOwner[addr]` + `nonReentrant`. |
| **SEC-4** | Mempool front-running & offline GPU cracking of RFC 8628 Device Flow `userCode` | 60-bit domain-separated `userCodeHash` (`chainId + authServer + clientId + userCode`) + mandatory 1-block `commitDeviceDecision` → `revealDeviceDecision`. |
| **SEC-5** | Privilege confusion via `rotateAuthKey` on PUBLIC clients | `OAuthClientRegistry.rotateAuthKey` reverts if `clientType != ClientType.CONFIDENTIAL`. |
| **SEC-6** | Gas DoS on unbounded client/scope array views | Added bounded `MAX_PAGE_SIZE = 100` paginated views across registries and session history. |

### Blockchain Login & OIDC Layer Hardening (`AUTH-SEC-1` – `AUTH-SEC-9`)
| ID | Threat Mitigated | Mitigation Implemented |
|---|---|---|
| **AUTH-SEC-1** | Zero-gas handle squatting & brand/admin impersonation (`admin`, `root`, `security`) | `openIdentityRegistration = false` in `prod` mode + on-chain reserved handle deny list + admin-only `provisionIdentity`. |
| **AUTH-SEC-2** | Attacker-planted backdoor Passkey surviving Social Recovery | `OnChainIdentityRegistry.executeRecovery` atomically revokes **all** existing passkeys (`_revokeAllPasskeysInternal`) and resets `mfaRequired`. |
| **AUTH-SEC-3** | Frozen account continuing to use existing OAuth 2.0 Access/Refresh Tokens | `OAuthTokenManager` cross-checks `identityRegistry.isOwnerUsableForIssuedAt(subject, issuedAt)` on `introspect`, `verifyAccess`, `verifyPop`, and `rotateRefreshToken`. |
| **AUTH-SEC-4** | GDPR-deactivated identity falling back to "pseudonymous unregistered OAuth wallet" on OIDC UserInfo | `deactivateAccount()` stamps `_ownerRevokedBefore[owner] = block.timestamp`; `getOidcClaimsForOAuthToken` checks `isOwnerUsableForIssuedAt` before any fallback. |
| **AUTH-SEC-5** | Compromised owner unfreezing a Guardian emergency freeze | `frozenByGuardian` flag ensures only `IDENTITY_ADMIN_ROLE` (Timelock) or successful Social Recovery can unfreeze a Guardian-triggered freeze. |
| **AUTH-SEC-6** | Scraped public `tokenId`/`sessionId` from blockchain events used as Bearer tokens on HTTP Adapter | Both TypeScript and Rust HTTP adapters **require cryptographic PoP by default** on `/oauth/userinfo` and `/auth/verify-session` (returns HTTP `401 pop_required` for unsigned requests). |
| **AUTH-SEC-7** | Stale OAuth tokens bound to previous wallet remaining usable after key rotation or recovery | `rotateOwnerKey` and `executeRecovery` update `_ownerRevokedBefore[oldOwner]`, permanently invalidating prior owner tokens and making them GC-prunable. |
| **AUTH-SEC-8** | Frozen/deactivated identity minting fresh OAuth tokens | `OAuthTokenManager.mintTokenSet` blocks minting whenever `!identityRegistry.isOwnerUsableForIssuedAt(subject, block.timestamp)`. |
| **AUTH-SEC-9** | Malicious guardian spamming recovery requests or stale recovery requests lingering indefinitely | Rate-limited to 1 active initiation per guardian per recovery epoch + automatic `RECOVERY_REQUEST_EXPIRY = 7 days` after `executeAfter`. |

### Infrastructure, Rust, Contract & Container Hardening (`INFRA-SEC`, `RUST-SEC`, `CONTRACT-SEC`, `DOCKER-SEC`)
| ID | Threat Mitigated | Mitigation Implemented |
|---|---|---|
| **INFRA-SEC-1** | Cross-Site WebSocket Hijacking (CSWSH) & single-node WS SPOF | Nginx `:8546` (WS) and `:8444` (WSS) enforce strict `Origin` allowlist (`403` on disallowed origins), clear upstream `Origin`, and fail over across all 4 validators. |
| **INFRA-SEC-2** | Sandboxed `<iframe sandbox>` sending `Origin: null` to bypass CORS | Removed `"null" "null"` from Nginx `$cors_origin` map (verified live HTTP `403`). |
| **RUST-SEC-1** | Cache-eviction DoS & stale consumed-nonce window from caching unique signed PoP payloads | All PoP endpoints (`/oauth/verify-pop`, `/oauth/userinfo` PoP, `/auth/verify-session` PoP) bypass `block_cache` and execute direct micro-batched `eth_call`s. |
| **CONTRACT-SEC-1** | Frozen identity polluting `OAuthAuthorizationServer` with unexchangeable AuthCodes / Device approvals | Wired `OAuthAuthorizationServer.identityRegistry` so `_createAuthorizationCode` and `revealDeviceDecision(approve=true)` revert immediately for frozen/deactivated subjects. |
| **DOCKER-SEC-1** | Container privilege escalation, plaintext snapshot backups, and silent Rust monitor alerts | All containers enforce `no-new-privileges:true` + `cap_drop: [ALL]`; `backup-validators.sh` adds OpenSSL AES-256-CBC (PBKDF2 210k) encryption + `decrypt`; `rust-security-monitor` adds async `ALERT_WEBHOOK_URL` delivery. |

### Deep W3C Compliance & Edge Audit Hardening (`AUDIT-SEC-1` – `AUDIT-SEC-5`)
| ID | Threat Mitigated | Mitigation Implemented |
|---|---|---|
| **AUDIT-SEC-1** | Pre-freeze stolen OAuth Access/Refresh tokens resurrecting after an **Owner self-freeze & unfreeze** cycle | `OnChainIdentityRegistry.setAccountFrozen(id, true)` unconditionally stamps `rec.lastSecurityResetAt = uint64(block.timestamp)` on **all** freezes (Owner, Guardian, or Admin). |
| **AUDIT-SEC-2** | Cross-origin `<iframe allow="publickey-credentials-get">` WebAuthn hijacking, plaintext HTTP origin spoofing, or `clientDataJSON` gas DoS (W3C WebAuthn Level 3 §7.2) | `WebAuthnP256Verifier.verifyAssertion` enforces `MAX_AUTH_DATA_BYTES = 512`, `MAX_CLIENT_DATA_JSON_BYTES = 1024`, rejects `"crossOrigin":true`, and requires HTTPS or loopback (`http://localhost` / `http://127.0.0.1`) `"origin"` on-chain. |
| **AUDIT-SEC-3** | Malicious/open-redirect or XSS `redirectUri` (`javascript:`, plaintext `http://`, or `#fragment` token leakage per RFC 6749 §3.1.2) | `OAuthClientRegistry._validateRedirectUri` enforces `https://` or explicit loopback `http://localhost` / `http://127.0.0.1` and rejects `#` (`0x23`) and ASCII control/whitespace bytes on registration & update. |
| **AUDIT-SEC-4** | Unbounded M2M telemetry array growth & inability to revoke leaked off-chain EIP-712 signatures prior to submission | Bounded `SampleResourceVault._metrics` via `MAX_SERVICE_METRICS_HISTORY = 1000` ring buffer; added `OAuthAuthorizationServer.invalidateConsentNonce()` and `OnChainSessionManager.invalidateLoginNonce()`. |
| **AUDIT-SEC-5** | Webhook SSRF to cloud metadata / RFC1918 IPs, Slowloris socket exhaustion, and non-object JSON (`null`) HTTP 500s | `rust-security-monitor` validates `ALERT_WEBHOOK_URL` (`validate_webhook_url` blocks `169.254.*`, `metadata.google.internal`, and non-HTTPS hosts); `nginx.conf` enforces `10s` Slowloris timeouts + `reset_timedout_connection on`; TS/Rust adapters validate JSON object roots (`400`). |

### Kubernetes, Helm, ArgoCD & Observability Hardening (`OPS-SEC-1` – `OPS-SEC-4`)
| ID | Threat Mitigated | Mitigation Implemented |
|---|---|---|
| **OPS-SEC-1** | Weak default Grafana `admin:admin` password & hardcoded Hardhat deployer private key in `docker-compose.yml` | Removed hardcoded defaults; enabled Grafana `GF_AUTH_ANONYMOUS_ENABLED=false`, `GF_USERS_ALLOW_SIGN_UP=false`, `GF_SECURITY_CONTENT_SECURITY_POLICY=true`, `SameSite=strict`, `read_only` rootfs; ArgoCD Grafana uses `existingSecret`. |
| **OPS-SEC-2** | Supply-chain drift from floating `:latest` container tags & unbounded Prometheus TSDB disk growth | Pinned `hyperledger/besu:26.12.0`, `nginx:1.27-alpine`, `prom/prometheus:v3.2.1`, `grafana/grafana:11.5.2`; enforced `read_only: true` and Prometheus `--storage.tsdb.retention.time=15d` / `2GB` with Admin API disabled. |
| **OPS-SEC-3** | Blind spots in Besu QBFT quorum loss, Rust edge WS stall, and W3C Trusted Issuer changes | Added 13 `promtool`-verified Prometheus Alerting Rules (`ops/prometheus/alerts.yml` + Helm `PrometheusRule`), scraped Rust adapter (`:8081`) & monitor (`:9101`), and upgraded Grafana to a 12-panel dashboard. |
| **OPS-SEC-4** | Pod escape, lateral movement, IMDS SSRF, and GitOps privilege escalation in Kubernetes | Helm chart enforces **Pod Security Standards (`restricted`)**, `automountServiceAccountToken: false`, Zero-Trust default-deny `NetworkPolicy` blocking `169.254.169.254/32`, Besu `minAvailable: 3` PDB, and ArgoCD `AppProject` blacklisting raw `Secret` / `RoleBinding` commits. |

### Post-v2.0 Deep Service Security & Optimization Hardening (`DEEP-SEC-1` – `DEEP-SEC-5`)
| ID | Threat Mitigated | Mitigation Implemented |
|---|---|---|
| **DEEP-SEC-1** | Post-dated `validFrom` W3C VC anchored before an account freeze+unfreeze resurrecting once `validFrom` arrives | `BesuDidVcRegistry.verifyCredentialAnchor` evaluates `isOwnerUsableForIssuedAt` at `effectiveTs = min(cred.anchoredAt, cred.validFrom)` for both issuer & subject; TS SDK & Rust verifier also check `min(proof.created, validFrom)` for unanchored VCs. |
| **DEEP-SEC-2** | Zero-gas anonymous 0-ETH storage-bloat DoS on `BesuDidVcRegistry` (`createStatusList`, `anchorCredential`, custom DID keys/services) | Enforced `_requireRegisteredUsableIdentity` on all controller/issuer mutations; added `requireAccreditedIssuerForAnchoring` (enabled by default when `DEPLOY_MODE=prod`), `revokeAllVerificationMethods` 1-tx emergency wipe, and permissionless `pruneExpiredCredentials` GC (preserving `STATUS_REVOKED` tombstones permanently). |
| **DEEP-SEC-3** | CVE-2025-1974 (IngressNightmare) config-injection surface via `nginx.ingress.kubernetes.io/configuration-snippet` | Removed all `configuration-snippet`/`server-snippet` annotations from Helm Ingress; enabled safe native ingress-nginx HSTS annotations and enforced `Strict-Transport-Security`, `Content-Security-Policy`, and `Permissions-Policy` natively in both Rust and TypeScript HTTP adapters. |
| **DEEP-SEC-4** | Webhook HTTP 302 redirect SSRF to Cloud IMDS & RFC1918/CGNAT/ULA/IPv4-mapped IPv6 literal bypass | Configured `reqwest::redirect::Policy::none()` on `rust-security-monitor` webhook client and parsed URLs via `reqwest::Url` + `IpAddr` to block `169.254/16`, `10/8`, `172.16/12`, `192.168/16`, `100.64/10`, `0.0.0.0`, `::1`, `fc00::/7`, `fe80::/10`, and `::ffff:169.254.169.254` (unit-tested via `cargo test`). |
| **DEEP-SEC-5** | Weak TLS 1.2 ciphers / ticket-key PFS degradation on Nginx & abrupt in-flight drops during Kubernetes RollingUpdates | Hardened `gateway/nginx.conf` with AEAD-only `ssl_ciphers` + `ssl_session_tickets off`; added `ConcurrencyLimitLayer` (`MAX_IN_FLIGHT=512`) and `SIGTERM`/`SIGINT` graceful shutdown (`with_graceful_shutdown`) to `rust-oauth-adapter` and `rust-security-monitor`. |

### Residual & Supply-Chain Hardening (`FINAL-SEC-1` – `FINAL-SEC-6`)
| ID | Threat Mitigated | Mitigation Implemented |
|---|---|---|
| **FINAL-SEC-1** | Accidental W3C Bitstring Status List index collision causing revocation of one VC to silently revoke a second VC sharing the same bit index | Added packed 256-bit `_statusSlotAllocated` bitmap + `isStatusSlotAllocated()` in `BesuDidVcRegistry`; `anchorCredential()` reverts with `status_slot_already_allocated` on duplicate slot reuse. |
| **FINAL-SEC-2** | Connect-time DNS Rebinding SSRF on webhook hostnames & missing SSRF/timeout guards in Node.js `ops/security-monitor.ts` | Implemented `SsrfSafeDnsResolver` (`reqwest::dns::Resolve`) validating every resolved `IpAddr` before TCP SYN in `rust-security-monitor` (+ unit test); hardened `ops/security-monitor.ts` with `validateWebhookUrlSafe` (`dns.lookup`), `redirect: "error"`, `5s` timeout, HTTP security headers, Slowloris timeouts, and `BesuDidVcRegistry` event watching. |
| **FINAL-SEC-3** | HTTP `500` error leakage of internal Besu cluster IPs/URLs or ABI stack details & unhandled `BigInt` throws | Masked all `500` responses in both `rust-oauth-adapter` (`internal_err`) and `adapter/server.ts` to generic `"Internal upstream verification error"` while logging full details server-side; added `parseUnsignedBigInt` (`400`) & `413 Payload Too Large` handling. |
| **FINAL-SEC-4** | Unbounded pending-set RAM growth & abrupt mid-tx termination in long-running `rust-storage-gc` daemon | Added `MAX_TRACKED_PENDING = 50_000` cap per pending set and `tokio::select!` graceful `SIGTERM`/`SIGINT` shutdown between pruning sweeps. |
| **FINAL-SEC-5** | High-severity dependency CVE (`ws` `CVE-2026-140009` unbounded Pong DoS) & missing Docker CIS `HEALTHCHECK` | Overrode `ws >= 8.23.0` (`npm audit --omit=dev` & Trivy: **0 HIGH / 0 CRITICAL CVEs**) and added native `/dev/tcp` `HEALTHCHECK` to `Dockerfile.rust-services`. |
| **FINAL-SEC-6** | Regression risk for dependency CVEs, leaked secrets, or Helm/Docker misconfigurations on future PRs | Added dedicated `security-supply-chain-scan` CI job running `npm audit --omit=dev --audit-level=high`, `cargo test --locked`, and `aquasec/trivy:0.59.1 fs --scanners vuln,secret,misconfig --severity HIGH,CRITICAL --exit-code 1`. |

---

## Automated Verification Suite

- **Static Security Analyzer (`npm run audit:static`)**: **213 deterministic checks** verifying Solidity invariants (`^0.8.28`, zero `tx.origin`, zero `selfdestruct`, zero raw `ecrecover`/`delegatecall`, UUPS `_disableInitializers` / `__gap` / `UPGRADER_ROLE`), W3C DID Core v1.0 / VCDM v2.0 / VP v2.0 / Bitstring Status List v1.0 / WebAuthn §7.2 checks, `DEEP-SEC-1..5` & `FINAL-SEC-1..6` (post-dated freeze guard, zero-gas DoS policy, Status List slot-collision guard, zero Ingress snippet, redirect+DNS-rebinding SSRF guards, 500 error masking, bounded GC + graceful shutdown, `ws` CVE patch & Dockerfile `HEALTHCHECK`), Rust Singleflight & PoP cache bypass, Nginx TLS/CSWSH/CORS/CSP/Slowloris rules, Docker pinned images & hardened Prometheus/Grafana, Kubernetes Helm PSS `restricted` / Zero-Trust NetworkPolicy / ArgoCD `AppProject`, Osaka EIP-7951 config, Strict-CSP dashboard (`0` inline `<script>`, `0` inline handlers, `0` `innerHTML`), and zero leaked private keys in manifests.
- **Property-Based Fuzzing (`test/unit/OAuth2Fuzz.test.ts`)**: 75 randomized trials across PKCE S256 bounds & mutation rejection, multi-depth Refresh Token scope narrowing & breach lockdown, and GC pruning timing safety.
- **Production Security Advisories**:
  - For real multi-organization production deployments, distribute the 4+ validators across independent hosts/AZs, keep validator keys in HSM/KMS (HashiCorp Vault, AWS KMS, GCP Cloud KMS), terminate public TLS with CA-issued certificates, and perform an independent external smart-contract audit prior to securing high-value assets.
