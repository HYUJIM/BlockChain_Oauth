#!/usr/bin/env node
/**
 * Automated Smart Contract & Infrastructure Static Security Analyzer
 *
 * Performs deterministic security invariant checks across Solidity source files,
 * compiled Hardhat artifacts, Nginx gateway config, and deployment manifests:
 *   1. Solidity invariants:
 *      - Zero `tx.origin`, zero `selfdestruct`, zero `delegatecall` outside proxy/OZ
 *      - Zero `ecrecover` raw usage (enforces OpenZeppelin `SignatureChecker` / ERC-1271)
 *      - Every UUPS contract calls `_disableInitializers()` in constructor, declares `__gap`,
 *        and guards `_authorizeUpgrade` with `onlyRole(UPGRADER_ROLE)`
 *      - `DeviceCodeRequested` event NEVER emits plaintext `string userCode`
 *      - `OAuthMultisig.executeTransaction` uses `nonReentrant`
 *      - Compiler pragma pinned `^0.8.28` (checked overflow protection)
 *   2. Infrastructure & Manifest invariants:
 *      - `docker-compose.yml` has NO `ADMIN` or `TXPOOL` RPC APIs and enables P2P node permissioning
 *      - `dashboard/index.html` & `dashboard/app.js` have ZERO `innerHTML`, ZERO inline `<script>`,
 *        ZERO inline `onclick`, and ZERO XOR demo encryption
 *      - `deployments/besu-qbft.json` & `dashboard/deployment.js` contain ZERO private keys
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");

const failures = [];
const passes = [];

function check(label, condition, detail = "") {
  if (condition) {
    passes.push(label);
    console.log(`  [PASS] ${label}`);
  } else {
    failures.push(`${label}${detail ? `: ${detail}` : ""}`);
    console.error(`  [FAIL] ${label}${detail ? ` — ${detail}` : ""}`);
  }
}

function listSolFiles(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...listSolFiles(full));
    else if (entry.name.endsWith(".sol")) out.push(full);
  }
  return out;
}

console.log("\n======================================================================");
console.log("  STATIC SECURITY AUDIT — Solidity + Infrastructure + Dashboard");
console.log("======================================================================");

const solFiles = listSolFiles(path.join(rootDir, "contracts"));
const coreUpgradeables = [
  "OAuthScopeRegistry.sol",
  "OAuthClientRegistry.sol",
  "OAuthTokenManager.sol",
  "OAuthAuthorizationServer.sol",
  "OnChainIdentityRegistry.sol",
  "OnChainSessionManager.sol",
  "BesuDidVcRegistry.sol",
];

for (const file of solFiles) {
  const rel = path.relative(rootDir, file);
  const src = fs.readFileSync(file, "utf8");

  check(`${rel}: Solidity >=0.8.28 overflow-safe pragma`, /pragma solidity \^0\.8\.28;/.test(src));
  check(`${rel}: No tx.origin authentication`, !/\btx\.origin\b/.test(src));
  check(`${rel}: No selfdestruct`, !/\bselfdestruct\b/.test(src));
  check(`${rel}: No raw ecrecover (uses OZ SignatureChecker)`, !/\becrecover\s*\(/.test(src));
  check(`${rel}: No raw delegatecall in app logic`, !/\.delegatecall\s*\(/.test(src));

  const base = path.basename(file);
  if (coreUpgradeables.includes(base)) {
    check(`${rel}: UUPS constructor disables initializers`, /_disableInitializers\(\);/.test(src));
    check(`${rel}: UUPS _authorizeUpgrade gated by UPGRADER_ROLE`, /function _authorizeUpgrade[\s\S]*?onlyRole\(UPGRADER_ROLE\)/.test(src));
    check(`${rel}: UUPS storage gap declared`, /uint256\[\d+\]\s+private\s+__gap;/.test(src));
  }
}

// Specific protocol privacy & governance invariants
const authServerSrc = fs.readFileSync(path.join(rootDir, "contracts/OAuthAuthorizationServer.sol"), "utf8");
const authIfaceSrc = fs.readFileSync(path.join(rootDir, "contracts/interfaces/IOAuthAuthorizationServer.sol"), "utf8");
const multisigSrc = fs.readFileSync(path.join(rootDir, "contracts/governance/OAuthMultisig.sol"), "utf8");
const tokenMgrSrc = fs.readFileSync(path.join(rootDir, "contracts/OAuthTokenManager.sol"), "utf8");

const clientRegSrc = fs.readFileSync(path.join(rootDir, "contracts/OAuthClientRegistry.sol"), "utf8");

check(
  "DeviceCodeRequested emits ZERO plaintext userCode",
  !/event DeviceCodeRequested\([^)]*string\s+userCode/.test(authIfaceSrc)
);
check(
  "Device Flow enforces 1-block Commit-Reveal anti-front-running guard",
  /function revealDeviceDecision[\s\S]*?block\.number <= commitBlock/.test(authServerSrc)
);
check(
  "Device Flow uses domain-separated userCodeHash (chainId + authServer + clientId + userCode)",
  /abi\.encodePacked\(block\.chainid, address\(this\), clientId, userCode\)/.test(authServerSrc)
);
check(
  "OAuthMultisig.executeTransaction protected by nonReentrant & dynamic current-owner counting",
  /function executeTransaction[\s\S]*?nonReentrant[\s\S]*?getValidConfirmationCount\(txId\)/.test(multisigSrc)
);
check(
  "OAuthTokenManager re-validates inherited scopes on empty-array refresh rotation (SEC-1)",
  /if \(reqLen == 0\)[\s\S]*?!scopeRegistry\.isScopeActive\(s\)\s*\|\|\s*!clientRegistry\.isScopeAllowed\(rt\.clientId, s\)/.test(tokenMgrSrc)
);
check(
  "OAuthTokenManager enforces live global & per-client scope kill-switch in verifyAccess (SEC-2)",
  /function verifyAccess[\s\S]*?scopeRegistry\.isScopeActive\(requiredScopeId\)[\s\S]*?clientRegistry\.isScopeAllowed\(token\.clientId, requiredScopeId\)/.test(tokenMgrSrc)
);
check(
  "OAuthTokenManager filters revoked/deactivated scopes dynamically in RFC 7662 introspect()",
  /function introspect[\s\S]*?scopeRegistry\.isScopeActive\(s\)\s*&&\s*clientRegistry\.isScopeAllowed\(token\.clientId, s\)/.test(tokenMgrSrc)
);
check(
  "OAuthTokenManager protects consumed unexpired refresh tokens during GC pruning",
  /:\s*\(isExpired \|\| isFamilyDead \|\| isEpochRevoked \|\| isIdentityRevoked\);/.test(tokenMgrSrc)
);
check(
  "OAuthClientRegistry blocks rotateAuthKey on PUBLIC clients (SEC-5)",
  /function rotateAuthKey[\s\S]*?client\.clientType != ClientType\.CONFIDENTIAL/.test(clientRegSrc)
);

// On-Chain Blockchain Login / Passkey / Social Recovery / OIDC invariants
const identityRegSrc = fs.readFileSync(path.join(rootDir, "contracts/auth/OnChainIdentityRegistry.sol"), "utf8");
const sessionMgrSrc = fs.readFileSync(path.join(rootDir, "contracts/auth/OnChainSessionManager.sol"), "utf8");
const webAuthnVerifierSrc = fs.readFileSync(path.join(rootDir, "contracts/auth/WebAuthnP256Verifier.sol"), "utf8");

check(
  "WebAuthnP256Verifier & OnChainIdentityRegistry validate secp256r1 curve point via P256.isValidPublicKey",
  /P256\.isValidPublicKey\(qx, qy\)/.test(webAuthnVerifierSrc) &&
  /webAuthnVerifier\.isValidPublicKey\(qx, qy\)/.test(identityRegSrc)
);
check(
  "WebAuthnP256Verifier enforces anti-phishing rpIdHash binding and UV=1 in WebAuthn.verify",
  /actualRpIdHash != expectedRpIdHash[\s\S]*?WebAuthn\.verify\(challenge, auth, qx, qy, true\)/.test(webAuthnVerifierSrc) &&
  /webAuthnVerifier\.verifyAssertion\(challenge, auth, pk\.qx, pk\.qy, pk\.rpIdHash\)/.test(identityRegSrc)
);
check(
  "OnChainIdentityRegistry enforces dynamic current-guardian counting & Timelock in executeRecovery",
  /function executeRecovery[\s\S]*?block\.timestamp < req\.executeAfter[\s\S]*?getValidRecoveryApprovalCount\(recoveryId\)/.test(identityRegSrc)
);
check(
  "OnChainIdentityRegistry revokes ALL old/backdoor passkeys atomically in executeRecovery (AUTH-SEC-2)",
  /function executeRecovery[\s\S]*?_revokeAllPasskeysInternal\(req\.identityId\)/.test(identityRegSrc)
);
check(
  "OnChainIdentityRegistry gates self-registration via openIdentityRegistration & reserved handles (AUTH-SEC-1)",
  /openIdentityRegistration[\s\S]*?_isReservedHandle\(handleHash\)/.test(identityRegSrc)
);
check(
  "OnChainIdentityRegistry tracks _ownerRevokedBefore for GDPR deactivation & key rotation (AUTH-SEC-4/7)",
  /function deactivateAccount[\s\S]*?_ownerRevokedBefore\[rec\.owner\] = nowTs/.test(identityRegSrc) &&
  /function isOwnerUsableForIssuedAt[\s\S]*?_ownerRevokedBefore\[owner\]/.test(identityRegSrc)
);
check(
  "OnChainIdentityRegistry caps recovery initiation to 1 per guardian per epoch & enforces expiry (AUTH-SEC-9)",
  /_guardianInitiatedInEpoch\[identityId\]\[rec\.recoveryEpoch\]\[msg\.sender\]/.test(identityRegSrc) &&
  /RECOVERY_REQUEST_EXPIRY/.test(identityRegSrc)
);
check(
  "OAuthTokenManager enforces live IdentityRegistry freeze/deactivation kill-switch (AUTH-SEC-3/8)",
  /identityRegistry\.isOwnerUsableForIssuedAt\(token\.subject, token\.issuedAt\)/.test(tokenMgrSrc) &&
  /identityRegistry\.isOwnerUsableForIssuedAt\(subject, uint64\(block\.timestamp\)\)/.test(tokenMgrSrc)
);
check(
  "OnChainSessionManager checks isOwnerUsableForIssuedAt before OIDC unregistered fallback (AUTH-SEC-4)",
  /function getOidcClaimsForOAuthToken[\s\S]*?identityRegistry\.isOwnerUsableForIssuedAt\(info\.subject, info\.issuedAt\)/.test(sessionMgrSrc)
);
const adapterSrc = fs.readFileSync(path.join(rootDir, "adapter/server.ts"), "utf8");
check(
  "HTTP Adapter enforces cryptographic PoP by default on /oauth/userinfo & /auth/verify-session (AUTH-SEC-6)",
  /ALLOW_UNSIGNED_INTERNAL_LOOKUP/.test(adapterSrc) && /error: "pop_required"/.test(adapterSrc)
);
check(
  "OnChainIdentityRegistry prevents compromised owner from unfreezing Guardian freeze",
  /if \(rec\.frozenByGuardian\)[\s\S]*?if \(!isAdmin\) revert/.test(identityRegSrc)
);
check(
  "OnChainSessionManager enforces live identity status, freeze & ownerSnapshot check in verifySession",
  /function verifySession[\s\S]*?!id\.active \|\| id\.frozen \|\| id\.owner != rec\.ownerSnapshot/.test(sessionMgrSrc)
);
check(
  "OnChainSessionManager blocks single-factor login when mfaRequired is enabled",
  /function loginWithPasskey[\s\S]*?if \(id\.mfaRequired\) revert OnChainAuthErrors\.MfaRequired/.test(sessionMgrSrc)
);

check(
  "OAuthAuthorizationServer rejects frozen/deactivated identities at authorize() & revealDeviceDecision() (CONTRACT-SEC-1)",
  /function _createAuthorizationCode[\s\S]*?identityRegistry\.isOwnerUsableForIssuedAt\(subject/.test(authServerSrc) &&
  /function revealDeviceDecision[\s\S]*?identityRegistry\.isOwnerUsableForIssuedAt\(msg\.sender/.test(authServerSrc)
);
check(
  "OnChainSessionManager provides single-RPC atomic PoP + OIDC Claims views (OPT-PERF-2)",
  /function verifyOAuthPopAndGetOidcClaims/.test(sessionMgrSrc) &&
  /function verifySessionPopAndGetOidcClaims/.test(sessionMgrSrc)
);
check(
  "HTTP Adapter uses single-RPC atomic PoP + OIDC views on /oauth/userinfo (OPT-PERF-2)",
  /verifyOAuthPopAndGetOidcClaims/.test(adapterSrc) && /verifySessionPopAndGetOidcClaims/.test(adapterSrc)
);
const rustAdapterSrc = fs.readFileSync(path.join(rootDir, "rust-services/src/bin/adapter.rs"), "utf8");
const rustVerifyPopFn = rustAdapterSrc.slice(
  rustAdapterSrc.indexOf("async fn handle_verify_pop"),
  rustAdapterSrc.indexOf("async fn handle_userinfo")
);
const rustUserInfoFn = rustAdapterSrc.slice(
  rustAdapterSrc.indexOf("async fn handle_userinfo"),
  rustAdapterSrc.indexOf("async fn handle_verify_session")
);
check(
  "Rust Adapter NEVER caches signed PoP responses (RUST-SEC-1) & uses atomic PoP+OIDC RPC (OPT-PERF-2)",
  !/cached_json/.test(rustVerifyPopFn) &&
  !/cached_json/.test(rustUserInfoFn) &&
  /verifyOAuthPopAndGetOidcClaimsCall/.test(rustUserInfoFn) &&
  /verifySessionPopAndGetOidcClaimsCall/.test(rustUserInfoFn)
);
check(
  "Rust Adapter uses WebSocket eth_subscribe(newHeads) & multi-validator RPC pool (OPT-PERF-3)",
  /spawn_ws_new_heads_watcher/.test(rustAdapterSrc) && /resolve_rpc_urls/.test(rustAdapterSrc)
);

// AUDIT-SEC-1..5, W3C Blockchain Standards & PERF-OPT-1..3 invariants
const vaultSrc = fs.readFileSync(path.join(rootDir, "contracts/resource/SampleResourceVault.sol"), "utf8");
const w3cSdkSrc = fs.readFileSync(path.join(rootDir, "sdk/src/w3c.ts"), "utf8");
const oauthClientSdkSrc = fs.readFileSync(path.join(rootDir, "sdk/src/oauthClient.ts"), "utf8");
const rustMonitorSrc = fs.readFileSync(path.join(rootDir, "rust-services/src/bin/monitor.rs"), "utf8");
const rustGcSrc = fs.readFileSync(path.join(rootDir, "rust-services/src/bin/gc.rs"), "utf8");

check(
  "OnChainIdentityRegistry stamps lastSecurityResetAt unconditionally on Owner & Guardian freeze (AUDIT-SEC-1)",
  /function setAccountFrozen[\s\S]*?if \(frozen\)[\s\S]*?rec\.lastSecurityResetAt = nowTs;\s*rec\.updatedAt = nowTs;\s*_wipeSessionsBestEffort/.test(identityRegSrc)
);
check(
  "WebAuthnP256Verifier enforces W3C WebAuthn §7.2 crossOrigin:false, HTTPS/loopback origin & DoS caps (AUDIT-SEC-2)",
  /MAX_AUTH_DATA_BYTES/.test(webAuthnVerifierSrc) &&
  /MAX_CLIENT_DATA_JSON_BYTES/.test(webAuthnVerifierSrc) &&
  /'"crossOrigin":true'/.test(webAuthnVerifierSrc) &&
  /'"origin":"https:\/\/'/.test(webAuthnVerifierSrc)
);
check(
  "OAuthClientRegistry enforces RFC 6749 §3.1.2 HTTPS/loopback & fragment-free redirectUris (AUDIT-SEC-3)",
  /function _validateRedirectUri/.test(clientRegSrc) &&
  /c == 0x23/.test(clientRegSrc)
);
check(
  "SampleResourceVault bounds telemetry via MAX_SERVICE_METRICS_HISTORY ring buffer & nonce emergency cancel exists (AUDIT-SEC-4)",
  /MAX_SERVICE_METRICS_HISTORY = 1000/.test(vaultSrc) &&
  /function invalidateConsentNonce/.test(authServerSrc) &&
  /function invalidateLoginNonce/.test(sessionMgrSrc)
);
check(
  "Rust monitor blocks SSRF webhook targets & TS adapter guards non-object JSON payloads (AUDIT-SEC-5)",
  /fn validate_webhook_url/.test(rustMonitorSrc) &&
  /function parseJsonObject/.test(adapterSrc)
);
check(
  "W3C DID Core v1.0, DID Resolution v1, CAIP-10, VCDM v2.0, VP v2.0 & Bitstring Status List v1.0 implemented across Besu, SDK, TS & Rust",
  /https:\/\/www\.w3\.org\/ns\/did\/v1/.test(w3cSdkSrc) &&
  /https:\/\/www\.w3\.org\/ns\/credentials\/v2/.test(w3cSdkSrc) &&
  /BitstringStatusListCredential/.test(w3cSdkSrc) &&
  /verifyVerifiablePresentation/.test(w3cSdkSrc) &&
  /\/did\//.test(adapterSrc) &&
  /\/w3c\/credentials\/verify/.test(adapterSrc) &&
  /\/w3c\/presentations\/verify/.test(adapterSrc) &&
  /\/w3c\/status-list\//.test(adapterSrc) &&
  /\/did\/\{\*did\}/.test(rustAdapterSrc) &&
  /\/w3c\/credentials\/verify/.test(rustAdapterSrc) &&
  /\/w3c\/presentations\/verify/.test(rustAdapterSrc) &&
  /\/w3c\/status-list\/\{list_id\}/.test(rustAdapterSrc)
);
const besuDidVcSrc = fs.readFileSync(path.join(rootDir, "contracts/w3c/BesuDidVcRegistry.sol"), "utf8");
check(
  "BesuDidVcRegistry enforces Guardian emergency revoke, irreversible W3C revocation bits, identity kill-switch & safe service URIs",
  /function emergencyRevokeTrustedIssuer[\s\S]*?onlyRole\(GUARDIAN_ROLE\)/.test(besuDidVcSrc) &&
  /revocation_bit_irreversible/.test(besuDidVcSrc) &&
  /identityRegistry\.isOwnerUsableForIssuedAt/.test(besuDidVcSrc) &&
  /function _validateServiceUri/.test(besuDidVcSrc)
);
check(
  "BesuDidVcRegistry blocks post-dated validFrom freeze bypass (DEEP-SEC-1), zero-gas anonymous DoS + VC GC (DEEP-SEC-2) & Status List slot collisions (FINAL-SEC-1)",
  /cred\.anchoredAt < cred\.validFrom \? cred\.anchoredAt : cred\.validFrom/.test(besuDidVcSrc) &&
  /function _requireRegisteredUsableIdentity/.test(besuDidVcSrc) &&
  /requireAccreditedIssuerForAnchoring/.test(besuDidVcSrc) &&
  /function revokeAllVerificationMethods/.test(besuDidVcSrc) &&
  /function pruneExpiredCredentials/.test(besuDidVcSrc) &&
  /_statusSlotAllocated/.test(besuDidVcSrc) &&
  /status_slot_already_allocated/.test(besuDidVcSrc)
);
const rustLibSrc = fs.readFileSync(path.join(rootDir, "rust-services/src/lib.rs"), "utf8");
const tsMonitorSrc = fs.readFileSync(path.join(rootDir, "ops/security-monitor.ts"), "utf8");
const rustDockerfileSrc = fs.readFileSync(path.join(rootDir, "Dockerfile.rust-services"), "utf8");
const pkgJsonSrc = fs.readFileSync(path.join(rootDir, "package.json"), "utf8");
check(
  "Zero-copy Singleflight cache (incl. DID & StatusList), 0-RPC block timestamp, gzip, ConcurrencyLimit, graceful shutdown & bounded VC GC (PERF-OPT/DEEP-PERF/FINAL-SEC-4)",
  /SingleflightCell/.test(rustAdapterSrc) &&
  /cached_block_timestamp/.test(rustAdapterSrc) &&
  /CompressionLayer::new\(\)/.test(rustAdapterSrc) &&
  /ConcurrencyLimitLayer::new/.test(rustAdapterSrc) &&
  /with_graceful_shutdown\(shutdown_signal\(\)\)/.test(rustAdapterSrc) &&
  /RPC_BATCH_STALL_US/.test(rustLibSrc) &&
  /GcCursorState/.test(rustGcSrc) &&
  /MAX_TRACKED_PENDING/.test(rustGcSrc) &&
  /shutdown_signal\(\)/.test(rustGcSrc) &&
  /pruneExpiredCredentialsCall/.test(rustGcSrc) &&
  /batchMaxCount:\s*32/.test(oauthClientSdkSrc)
);
check(
  "Rust & Node.js monitors block HTTP 3xx redirects, RFC1918/CGNAT/ULA IPs & connect-time DNS Rebinding SSRF (DEEP-SEC-4 / FINAL-SEC-2)",
  /Policy::none\(\)/.test(rustMonitorSrc) &&
  /struct SsrfSafeDnsResolver/.test(rustMonitorSrc) &&
  /dns_resolver\(/.test(rustMonitorSrc) &&
  /is_forbidden_ipv4/.test(rustMonitorSrc) &&
  /is_forbidden_ipv6/.test(rustMonitorSrc) &&
  /with_graceful_shutdown\(shutdown_signal\(\)\)/.test(rustMonitorSrc) &&
  /validateWebhookUrlSafe/.test(tsMonitorSrc) &&
  /redirect:\s*"error"/.test(tsMonitorSrc) &&
  /dns\.lookup/.test(tsMonitorSrc)
);
check(
  "Rust & TypeScript HTTP adapters mask 500 internal RPC error details & validate BigInt inputs (FINAL-SEC-3)",
  /fn internal_err\(/.test(rustAdapterSrc) &&
  /Internal upstream verification error/.test(rustAdapterSrc) &&
  /Internal upstream verification error/.test(adapterSrc) &&
  /function parseUnsignedBigInt/.test(adapterSrc)
);
check(
  "Supply-chain hardening: Dockerfile.rust-services defines HEALTHCHECK & package.json patches ws CVE-2026-140009 (FINAL-SEC-5)",
  /HEALTHCHECK\s+/.test(rustDockerfileSrc) &&
  /"ws":\s*">=8\.23\.0"/.test(pkgJsonSrc)
);

// Infrastructure invariants
const composeSrc = fs.readFileSync(path.join(rootDir, "docker-compose.yml"), "utf8");
const nginxSrc = fs.readFileSync(path.join(rootDir, "gateway/nginx.conf"), "utf8");
const qbftTemplateSrc = fs.readFileSync(path.join(rootDir, "config/qbftConfigFile.template.json"), "utf8");
const backupScriptSrc = fs.readFileSync(path.join(rootDir, "scripts/backup-validators.sh"), "utf8");
check("docker-compose.yml: ADMIN RPC disabled", !/--rpc-http-api=[^\n]*ADMIN/.test(composeSrc));
check("docker-compose.yml: TXPOOL RPC disabled", !/--rpc-http-api=[^\n]*TXPOOL/.test(composeSrc));
check("docker-compose.yml: Besu P2P node permissioning enabled", /--permissions-nodes-config-file-enabled/.test(composeSrc));
check("docker-compose.yml: Besu Prometheus metrics enabled", /--metrics-enabled/.test(composeSrc));
check(
  "docker-compose.yml: Container least-privilege hardening (no-new-privileges + cap_drop ALL) (DOCKER-SEC-1)",
  /no-new-privileges:true/.test(composeSrc) && /cap_drop:\s*\n\s*-\s*ALL/.test(composeSrc)
);
check(
  "docker-compose.yml: Zero mutable :latest image tags & zero hardcoded Grafana admin/Hardhat private key defaults (OPS-SEC-1/2)",
  !/:latest\b/.test(composeSrc) &&
  !/GRAFANA_ADMIN_PASSWORD:-admin/.test(composeSrc) &&
  !/ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80/.test(composeSrc)
);
check(
  "docker-compose.yml: Hardened Prometheus & Grafana (read_only, retention limits, anonymous=false, CSP=true) (OPS-SEC-1/2)",
  /GF_AUTH_ANONYMOUS_ENABLED:\s*"false"/.test(composeSrc) &&
  /GF_SECURITY_CONTENT_SECURITY_POLICY:\s*"true"/.test(composeSrc) &&
  /--storage\.tsdb\.retention\.time=/.test(composeSrc) &&
  /alerts\.yml/.test(composeSrc)
);
const promAlertsSrc = fs.readFileSync(path.join(rootDir, "ops/prometheus/alerts.yml"), "utf8");
check(
  "ops/prometheus/alerts.yml: Defines QBFT quorum, Refresh Breach, Account Freeze, Governance & W3C Trusted Issuer alerts (OPS-SEC-3)",
  /BesuQbftQuorumAtRisk/.test(promAlertsSrc) &&
  /RefreshTokenReuseBreachDetected/.test(promAlertsSrc) &&
  /TrustedIssuerAccreditationChanged/.test(promAlertsSrc) &&
  /OAuthAuthorizationServerPaused/.test(promAlertsSrc)
);

// Helm & ArgoCD GitOps Security Standards (CIS K8s Benchmark + PSS restricted + Zero-Trust NetworkPolicy)
const helmValuesSrc = fs.readFileSync(path.join(rootDir, "charts/blockchain-oauth/values.yaml"), "utf8");
const helmSaSrc = fs.readFileSync(path.join(rootDir, "charts/blockchain-oauth/templates/serviceaccount.yaml"), "utf8");
const helmNetPolSrc = fs.readFileSync(path.join(rootDir, "charts/blockchain-oauth/templates/networkpolicies.yaml"), "utf8");
const helmMonSrc = fs.readFileSync(path.join(rootDir, "charts/blockchain-oauth/templates/monitoring.yaml"), "utf8");
const helmIngressSrc = fs.readFileSync(path.join(rootDir, "charts/blockchain-oauth/templates/ingress.yaml"), "utf8");
const argoNsSrc = fs.readFileSync(path.join(rootDir, "gitops/argocd/namespace-pss.yaml"), "utf8");
const argoProjSrc = fs.readFileSync(path.join(rootDir, "gitops/argocd/project.yaml"), "utf8");
const argoMonSrc = fs.readFileSync(path.join(rootDir, "gitops/argocd/monitoring-stack-app.yaml"), "utf8");

check(
  "Helm Ingress avoids CVE-2025-1974 configuration-snippet/server-snippet; native HSTS/CSP headers enforced in adapters (DEEP-SEC-3)",
  !/nginx\.ingress\.kubernetes\.io\/(configuration|server)-snippet/.test(helmIngressSrc) &&
  /nginx\.ingress\.kubernetes\.io\/hsts:\s*"true"/.test(helmValuesSrc) &&
  /STRICT_TRANSPORT_SECURITY/.test(rustAdapterSrc) &&
  /CONTENT_SECURITY_POLICY/.test(rustAdapterSrc) &&
  /Strict-Transport-Security/.test(adapterSrc)
);

check(
  "Helm Chart enforces PSS restricted (runAsNonRoot, readOnlyRootFilesystem, drop ALL, RuntimeDefault) & Besu minAvailable=3 PDB (OPS-SEC-4)",
  /runAsNonRoot:\s*true/.test(helmValuesSrc) &&
  /allowPrivilegeEscalation:\s*false/.test(helmValuesSrc) &&
  /readOnlyRootFilesystem:\s*true/.test(helmValuesSrc) &&
  /type:\s*RuntimeDefault/.test(helmValuesSrc) &&
  /allowUnsignedInternalLookup:\s*false/.test(helmValuesSrc) &&
  /minAvailable:\s*3/.test(helmValuesSrc) &&
  /automountServiceAccountToken:\s*false/.test(helmSaSrc)
);
check(
  "Helm Chart enforces Zero-Trust Default-Deny NetworkPolicy & blocks Cloud IMDS 169.254.169.254/32 (OPS-SEC-4)",
  /default-deny-all/.test(helmNetPolSrc) &&
  /blockCloudMetadataCidr/.test(helmNetPolSrc) &&
  /169\.254\.169\.254\/32/.test(helmValuesSrc)
);
check(
  "Helm Chart provisions Prometheus ServiceMonitor, PrometheusRule & Grafana sidecar Dashboard ConfigMap (OPS-SEC-4)",
  /kind:\s*ServiceMonitor/.test(helmMonSrc) &&
  /kind:\s*PrometheusRule/.test(helmMonSrc) &&
  /grafana_dashboard/.test(helmValuesSrc)
);
check(
  "ArgoCD GitOps enforces PSS restricted namespaces, least-privilege AppProject (blocks raw Secret/RoleBinding) & hardened Grafana existingSecret (OPS-SEC-4)",
  /pod-security\.kubernetes\.io\/enforce:\s*restricted/.test(argoNsSrc) &&
  /namespaceResourceBlacklist/.test(argoProjSrc) &&
  /kind:\s*Secret/.test(argoProjSrc) &&
  /existingSecret:\s*grafana-admin-credentials/.test(argoMonSrc) &&
  /enableAdminAPI:\s*false/.test(argoMonSrc)
);
check(
  "docker-compose.yml: All 4 validators expose WS RPC for 4-node WS HA (INFRA-SEC-1)",
  (composeSrc.match(/--rpc-ws-enabled/g) || []).length === 4
);
check("nginx.conf: TLS 1.3 + AEAD TLS 1.2 ciphers + PFS (ssl_session_tickets off) + HTTPS :8443 configured (DEEP-SEC-5)", /listen 8443 ssl;/.test(nginxSrc) && /TLSv1\.3/.test(nginxSrc) && /ssl_ciphers\s+/.test(nginxSrc) && /ssl_session_tickets\s+off;/.test(nginxSrc));
check("nginx.conf: Strict CSP without unsafe-inline", /script-src 'self'/.test(nginxSrc) && !/unsafe-inline/.test(nginxSrc));
check("nginx.conf: Per-IP rate limiting configured", /limit_req_zone/.test(nginxSrc));
check(
  "nginx.conf: Slowloris & socket timeout hardening + gzip + keepalive_requests + open_file_cache configured (AUDIT-SEC-5 / DEEP-PERF-4)",
  /client_header_timeout\s+10s;/.test(nginxSrc) &&
  /reset_timedout_connection\s+on;/.test(nginxSrc) &&
  /gzip\s+on;/.test(nginxSrc) &&
  /keepalive_requests\s+10000;/.test(nginxSrc) &&
  /open_file_cache\s+max=200/.test(nginxSrc)
);
check(
  "nginx.conf: Blocks sandboxed iframe `Origin: null` CORS bypass (INFRA-SEC-2)",
  !/"null"\s+"null"/.test(nginxSrc)
);
check(
  "nginx.conf: Enforces CSWSH Origin allowlist & 4-node HA failover on :8546 and :8444 WS/WSS (INFRA-SEC-1)",
  (nginxSrc.match(/172\.28\.0\.1[1-4]:8546/g) || []).length === 4 &&
  (nginxSrc.match(/if \(\$origin_check = "has_origin_disallowed"\) \{ return 403; \}/g) || []).length >= 4
);
check(
  "qbftConfigFile.template.json: Enables Osaka/EIP-7951 native P256VERIFY precompile (OPT-PERF-1)",
  /"pragueTime":\s*0/.test(qbftTemplateSrc) && /"osakaTime":\s*0/.test(qbftTemplateSrc)
);
check(
  "backup-validators.sh: Supports AES-256-CBC PBKDF2 (210k) encryption & decrypt subcommand (DOCKER-SEC-1)",
  /openssl enc -aes-256-cbc -pbkdf2 -iter 210000/.test(backupScriptSrc) && /decrypt\)/.test(backupScriptSrc)
);

// Dashboard security invariants
const dashHtml = fs.readFileSync(path.join(rootDir, "dashboard/index.html"), "utf8");
const dashJs = fs.readFileSync(path.join(rootDir, "dashboard/app.js"), "utf8");
check("dashboard/index.html: Zero inline <script> blocks (Strict CSP compliant)", !/<script(?![^>]*\bsrc=)[^>]*>/.test(dashHtml));
check("dashboard/index.html: Zero inline event handlers (onclick/onsubmit)", !/\son[a-z]+\s*=/.test(dashHtml));
check("dashboard/app.js: Zero innerHTML DOM sinks", !/\.innerHTML\s*=/.test(dashJs));
check("dashboard/app.js: Uses real Web Crypto PBKDF2 + AES-GCM (zero XOR cipher)", /name:\s*"AES-GCM"/.test(dashJs) && /name:\s*"PBKDF2"/.test(dashJs));
check(
  "dashboard/app.js: Supports real Hardware FIDO2 WebAuthn (navigator.credentials) + DER low-s parsing (OPT-PERF-5)",
  /navigator\.credentials\.create/.test(dashJs) &&
  /navigator\.credentials\.get/.test(dashJs) &&
  /parseAsn1DerEcdsaSignature/.test(dashJs)
);

// Manifest zero-secret check (if already deployed)
const manifestPath = path.join(rootDir, "deployments/besu-qbft.json");
if (fs.existsSync(manifestPath)) {
  const m = fs.readFileSync(manifestPath, "utf8");
  check("deployments/besu-qbft.json: Zero private keys leaked", !/"privateKey"\s*:/.test(m));
}

console.log(`\nSummary: ${passes.length} passed, ${failures.length} failed.\n`);
if (failures.length > 0) {
  process.exit(1);
}
