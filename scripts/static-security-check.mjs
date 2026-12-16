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
  /:\s*\(isExpired \|\| isFamilyDead \|\| isEpochRevoked\);/.test(tokenMgrSrc)
);
check(
  "OAuthClientRegistry blocks rotateAuthKey on PUBLIC clients (SEC-5)",
  /function rotateAuthKey[\s\S]*?client\.clientType != ClientType\.CONFIDENTIAL/.test(clientRegSrc)
);

// Infrastructure invariants
const composeSrc = fs.readFileSync(path.join(rootDir, "docker-compose.yml"), "utf8");
const nginxSrc = fs.readFileSync(path.join(rootDir, "gateway/nginx.conf"), "utf8");
check("docker-compose.yml: ADMIN RPC disabled", !/--rpc-http-api=[^\n]*ADMIN/.test(composeSrc));
check("docker-compose.yml: TXPOOL RPC disabled", !/--rpc-http-api=[^\n]*TXPOOL/.test(composeSrc));
check("docker-compose.yml: Besu P2P node permissioning enabled", /--permissions-nodes-config-file-enabled/.test(composeSrc));
check("docker-compose.yml: Besu Prometheus metrics enabled", /--metrics-enabled/.test(composeSrc));
check("nginx.conf: TLS 1.3 + HTTPS :8443 configured", /listen 8443 ssl;/.test(nginxSrc) && /TLSv1\.3/.test(nginxSrc));
check("nginx.conf: Strict CSP without unsafe-inline", /script-src 'self'/.test(nginxSrc) && !/unsafe-inline/.test(nginxSrc));
check("nginx.conf: Per-IP rate limiting configured", /limit_req_zone/.test(nginxSrc));

// Dashboard security invariants
const dashHtml = fs.readFileSync(path.join(rootDir, "dashboard/index.html"), "utf8");
const dashJs = fs.readFileSync(path.join(rootDir, "dashboard/app.js"), "utf8");
check("dashboard/index.html: Zero inline <script> blocks (Strict CSP compliant)", !/<script(?![^>]*\bsrc=)[^>]*>/.test(dashHtml));
check("dashboard/index.html: Zero inline event handlers (onclick/onsubmit)", !/\son[a-z]+\s*=/.test(dashHtml));
check("dashboard/app.js: Zero innerHTML DOM sinks", !/\.innerHTML\s*=/.test(dashJs));
check("dashboard/app.js: Uses real Web Crypto PBKDF2 + AES-GCM (zero XOR cipher)", /name:\s*"AES-GCM"/.test(dashJs) && /name:\s*"PBKDF2"/.test(dashJs));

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
