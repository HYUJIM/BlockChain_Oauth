#!/usr/bin/env tsx
/**
 * Real-Time On-Chain OAuth 2.0 Security Monitor, Webhook Alerter & Prometheus Exporter
 *
 * Monitors Hyperledger Besu QBFT consensus health AND critical OAuth 2.0 security events:
 *   - CRITICAL: `TokenFamilyCompromised` (RFC 9700 refresh token reuse breach!)
 *   - HIGH:     `Paused` / `Unpaused`, `ClientStatusUpdated(false)`, `ClientAllTokensRevoked`
 *   - GOV:      `OAuthMultisig` & `OAuthTimelock` schedule/execute/upgrade activity
 *   - HEALTH:   Block production stalls (> 10s) & QBFT validator/peer drops
 *
 * Exposes Prometheus metrics at `http://127.0.0.1:9100/metrics` and writes structured
 * audit logs to `ops/logs/security-alerts.ndjson` (+ optional `ALERT_WEBHOOK_URL`).
 *
 * Usage:
 *   npm run ops:monitor              # Continuous daemon + Prometheus /metrics on :9100
 *   npm run ops:monitor -- --once    # Single scan pass and exit (CI / verification)
 */
import fs from "node:fs";
import path from "node:path";
import http from "node:http";
import net from "node:net";
import dns from "node:dns/promises";
import { ethers } from "ethers";
import { OnChainOAuthClient } from "../sdk/src/oauthClient";

const METRICS_HOST = process.env.MONITOR_HOST ?? "127.0.0.1";
const METRICS_PORT = Number(process.env.MONITOR_PORT ?? "9100");
const POLL_MS = Number(process.env.MONITOR_POLL_MS ?? "3000");
const WEBHOOK_URL = (process.env.ALERT_WEBHOOK_URL ?? "").trim();
const WEBHOOK_BEARER = (process.env.ALERT_WEBHOOK_BEARER_TOKEN ?? "").trim();
const ALLOW_PRIVATE_WEBHOOK = process.env.ALLOW_PRIVATE_WEBHOOK === "true";
const ONCE_MODE = process.argv.includes("--once");

const rootDir = path.resolve(__dirname, "..");
const logsDir = path.join(rootDir, "ops", "logs");
const alertLogPath = path.join(logsDir, "security-alerts.ndjson");

interface SecurityAlert {
  timestamp: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "INFO";
  event: string;
  blockNumber: number;
  txHash?: string;
  details: Record<string, unknown>;
}

const metrics = {
  blockHeight: 0,
  peerCount: 0,
  validatorCount: 0,
  serverPaused: 0,
  tokensIssuedTotal: 0,
  tokensRevokedTotal: 0,
  refreshBreachesTotal: 0,
  governanceEventsTotal: 0,
  prunedRecordsTotal: 0,
  alertsEmittedTotal: 0,
  authLoginsTotal: 0,
  authRecoveriesTotal: 0,
  authFrozenAlertsTotal: 0,
  vcAnchoredTotal: 0,
  vcRevokedTotal: 0,
  trustedIssuerUpdatesTotal: 0,
  lastBlockAdvancedAtMs: Date.now(),
};

function isForbiddenIpv4(ip: string, allowPrivate: boolean): boolean {
  const parts = ip.split(".").map((x) => Number(x));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 0 || a === 169 && b === 254 || a >= 224) return true; // 0.0.0.0/8, IMDS 169.254/16, multicast/broadcast
  const isPrivate = a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
  const isCgnat = a === 100 && b >= 64 && b <= 127;
  if (!allowPrivate && (isPrivate || isCgnat)) return true;
  return false;
}

function isForbiddenIp(rawIp: string, allowPrivate: boolean, allowLoopback: boolean): boolean {
  const ip = rawIp.toLowerCase().replace(/^\[|\]$/g, "");
  const mapped = ip.startsWith("::ffff:") ? ip.slice(7) : null;
  if (mapped && net.isIPv4(mapped)) {
    return mapped === "127.0.0.1" ? !allowLoopback : isForbiddenIpv4(mapped, allowPrivate);
  }
  if (net.isIPv4(ip)) {
    if (ip.startsWith("127.")) return !allowLoopback;
    return isForbiddenIpv4(ip, allowPrivate);
  }
  if (net.isIPv6(ip)) {
    if (ip === "::1" || ip === "::" || ip.startsWith("fe80:") || ip.startsWith("ff")) return true;
    if (!allowPrivate && (ip.startsWith("fc") || ip.startsWith("fd"))) return true;
    return false;
  }
  return true;
}

/**
 * FINAL-SEC-2: Full SSRF + DNS Rebinding guard for Node.js security monitor webhook delivery.
 * Blocks non-HTTPS remote URLs, IMDS/RFC1918/CGNAT/ULA literals, DNS records resolving to forbidden IPs,
 * and HTTP 3xx redirects (`redirect: "error"`).
 */
async function validateWebhookUrlSafe(rawUrl: string): Promise<void> {
  const parsed = new URL(rawUrl);
  const host = parsed.hostname.toLowerCase();
  if (host === "metadata.google.internal" || host === "metadata.goog" || host.endsWith(".internal") || host.includes("169.254.")) {
    throw new Error(`ALERT_WEBHOOK_URL targets forbidden metadata host: ${rawUrl}`);
  }
  const isLoopback = host === "localhost" || host === "127.0.0.1";
  if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && isLoopback)) {
    throw new Error(`ALERT_WEBHOOK_URL must use https:// (or loopback http://127.0.0.1 / http://localhost)`);
  }
  const unbracketed = host.replace(/^\[|\]$/g, "");
  if (net.isIP(unbracketed)) {
    if (isForbiddenIp(unbracketed, ALLOW_PRIVATE_WEBHOOK, isLoopback)) {
      throw new Error(`ALERT_WEBHOOK_URL targets forbidden IP: ${unbracketed}`);
    }
    return;
  }
  const resolved = await dns.lookup(unbracketed, { all: true });
  if (!resolved.length) {
    throw new Error(`ALERT_WEBHOOK_URL host did not resolve: ${unbracketed}`);
  }
  for (const entry of resolved) {
    if (isForbiddenIp(entry.address, ALLOW_PRIVATE_WEBHOOK, isLoopback)) {
      throw new Error(`ALERT_WEBHOOK_URL DNS rebinding blocked: ${unbracketed} -> ${entry.address}`);
    }
  }
}

function appendAuditLog(alert: SecurityAlert) {
  fs.mkdirSync(logsDir, { recursive: true });
  fs.appendFileSync(
    alertLogPath,
    JSON.stringify(alert, (_k, v) => (typeof v === "bigint" ? v.toString() : v)) + "\n",
    "utf8"
  );
}

async function emitAlert(alert: SecurityAlert) {
  metrics.alertsEmittedTotal += 1;
  appendAuditLog(alert);
  const tag = `[${alert.severity}] ${alert.event} (block #${alert.blockNumber})`;
  console.log(`[security-monitor] ${tag} -> ${JSON.stringify(alert.details)}`);

  if (WEBHOOK_URL) {
    try {
      await validateWebhookUrlSafe(WEBHOOK_URL);
      const headers: Record<string, string> = { "Content-Type": "application/json" };
      if (WEBHOOK_BEARER) headers.Authorization = `Bearer ${WEBHOOK_BEARER}`;
      await fetch(WEBHOOK_URL, {
        method: "POST",
        redirect: "error",
        signal: AbortSignal.timeout(5000),
        headers,
        body: JSON.stringify({
          text: `${tag}\n\`\`\`${JSON.stringify(alert.details, null, 2)}\`\`\``,
          alert,
        }),
      });
    } catch (err) {
      console.error("[security-monitor] Webhook delivery failed:", err instanceof Error ? err.message : String(err));
    }
  }
}

function renderPrometheusMetrics(): string {
  const stallSeconds = Math.floor((Date.now() - metrics.lastBlockAdvancedAtMs) / 1000);
  return [
    "# HELP oauth_chain_block_height Latest finalized QBFT block height",
    "# TYPE oauth_chain_block_height gauge",
    `oauth_chain_block_height ${metrics.blockHeight}`,
    "# HELP oauth_chain_peer_count Active Besu P2P peer count",
    "# TYPE oauth_chain_peer_count gauge",
    `oauth_chain_peer_count ${metrics.peerCount}`,
    "# HELP oauth_chain_validator_count Active QBFT validator set size",
    "# TYPE oauth_chain_validator_count gauge",
    `oauth_chain_validator_count ${metrics.validatorCount}`,
    "# HELP oauth_chain_stall_seconds Seconds since last block height advance",
    "# TYPE oauth_chain_stall_seconds gauge",
    `oauth_chain_stall_seconds ${stallSeconds}`,
    "# HELP oauth_server_paused Whether OAuthAuthorizationServer is emergency paused (1=paused)",
    "# TYPE oauth_server_paused gauge",
    `oauth_server_paused ${metrics.serverPaused}`,
    "# HELP oauth_tokens_issued_total Total on-chain OAuth tokens issued observed",
    "# TYPE oauth_tokens_issued_total counter",
    `oauth_tokens_issued_total ${metrics.tokensIssuedTotal}`,
    "# HELP oauth_tokens_revoked_total Total on-chain token revocations observed",
    "# TYPE oauth_tokens_revoked_total counter",
    `oauth_tokens_revoked_total ${metrics.tokensRevokedTotal}`,
    "# HELP oauth_refresh_breaches_total Total RFC 9700 refresh token reuse breaches detected",
    "# TYPE oauth_refresh_breaches_total counter",
    `oauth_refresh_breaches_total ${metrics.refreshBreachesTotal}`,
    "# HELP oauth_governance_events_total Total Multisig/Timelock governance actions observed",
    "# TYPE oauth_governance_events_total counter",
    `oauth_governance_events_total ${metrics.governanceEventsTotal}`,
    "# HELP oauth_pruned_records_total Total expired/consumed records pruned by storage GC",
    "# TYPE oauth_pruned_records_total counter",
    `oauth_pruned_records_total ${metrics.prunedRecordsTotal}`,
    "# HELP oauth_security_alerts_total Total security alerts emitted",
    "# TYPE oauth_security_alerts_total counter",
    `oauth_security_alerts_total ${metrics.alertsEmittedTotal}`,
    "# HELP oauth_auth_logins_total Total on-chain blockchain login sessions created",
    "# TYPE oauth_auth_logins_total counter",
    `oauth_auth_logins_total ${metrics.authLoginsTotal}`,
    "# HELP oauth_auth_recoveries_total Total social recovery events observed",
    "# TYPE oauth_auth_recoveries_total counter",
    `oauth_auth_recoveries_total ${metrics.authRecoveriesTotal}`,
    "# HELP oauth_auth_frozen_alerts_total Total account freeze alerts observed",
    "# TYPE oauth_auth_frozen_alerts_total counter",
    `oauth_auth_frozen_alerts_total ${metrics.authFrozenAlertsTotal}`,
    "# HELP oauth_vc_anchored_total Total W3C Verifiable Credentials anchored on Besu",
    "# TYPE oauth_vc_anchored_total counter",
    `oauth_vc_anchored_total ${metrics.vcAnchoredTotal}`,
    "# HELP oauth_vc_revoked_total Total W3C Verifiable Credentials revoked on Besu",
    "# TYPE oauth_vc_revoked_total counter",
    `oauth_vc_revoked_total ${metrics.vcRevokedTotal}`,
    "# HELP oauth_trusted_issuer_updates_total Total W3C Trusted Issuer accreditation updates",
    "# TYPE oauth_trusted_issuer_updates_total counter",
    `oauth_trusted_issuer_updates_total ${metrics.trustedIssuerUpdatesTotal}`,
    "",
  ].join("\n");
}

async function main() {
  if (WEBHOOK_URL) {
    await validateWebhookUrlSafe(WEBHOOK_URL);
  }
  const sdk = new OnChainOAuthClient();
  const watchedContracts = [
    { name: "OAuthTokenManager", address: sdk.manifest.contracts.OAuthTokenManager, iface: sdk.tokenManager.interface },
    { name: "OAuthAuthorizationServer", address: sdk.manifest.contracts.OAuthAuthorizationServer, iface: sdk.authServer.interface },
    { name: "OAuthClientRegistry", address: sdk.manifest.contracts.OAuthClientRegistry, iface: sdk.clientRegistry.interface },
    { name: "OAuthMultisig", address: sdk.manifest.governance.OAuthMultisig, iface: sdk.multisig.interface },
    { name: "OAuthTimelock", address: sdk.manifest.governance.OAuthTimelock, iface: sdk.timelock.interface },
    { name: "OnChainIdentityRegistry", address: sdk.manifest.contracts.OnChainIdentityRegistry, iface: sdk.identityRegistry.interface },
    { name: "OnChainSessionManager", address: sdk.manifest.contracts.OnChainSessionManager, iface: sdk.sessionManager.interface },
  ];
  if (sdk.didVcRegistry && sdk.manifest.contracts.BesuDidVcRegistry) {
    watchedContracts.push({
      name: "BesuDidVcRegistry",
      address: sdk.manifest.contracts.BesuDidVcRegistry,
      iface: sdk.didVcRegistry.interface,
    });
  }
  const byAddress = new Map(watchedContracts.map((c) => [c.address.toLowerCase(), c]));
  const addresses = watchedContracts.map((c) => c.address);

  let lastProcessedBlock = -1;

  async function scanOnce() {
    const [health, isPaused] = await Promise.all([
      sdk.getNetworkHealth(),
      sdk.authServer.paused() as Promise<boolean>,
    ]);

    if (health.blockNumber > metrics.blockHeight) {
      metrics.lastBlockAdvancedAtMs = Date.now();
    }
    metrics.blockHeight = health.blockNumber;
    metrics.peerCount = health.peerCount;
    metrics.validatorCount = health.validators.length;
    metrics.serverPaused = isPaused ? 1 : 0;

    if (health.validators.length < 4 || health.peerCount < 2) {
      await emitAlert({
        timestamp: new Date().toISOString(),
        severity: "HIGH",
        event: "QBFTQuorumDegraded",
        blockNumber: health.blockNumber,
        details: { validators: health.validators.length, peers: health.peerCount },
      });
    }

    const fromBlock = lastProcessedBlock < 0 ? 0 : lastProcessedBlock + 1;
    const toBlock = health.blockNumber;
    if (fromBlock > toBlock) return;

    // Chunk eth_getLogs into <= 2000-block windows to respect Besu's 5000-block RPC range cap at any chain height
    const MAX_LOG_RANGE = 2000;
    const logs: ethers.Log[] = [];
    for (let start = fromBlock; start <= toBlock; start += MAX_LOG_RANGE) {
      const end = Math.min(start + MAX_LOG_RANGE - 1, toBlock);
      const batch = await sdk.provider.getLogs({ address: addresses, fromBlock: start, toBlock: end });
      logs.push(...batch);
    }
    for (const log of logs) {
      const target = byAddress.get(log.address.toLowerCase());
      if (!target) continue;
      let parsed: ethers.LogDescription | null = null;
      try {
        parsed = target.iface.parseLog(log);
      } catch {
        continue;
      }
      if (!parsed) continue;

      const name = parsed.name;
      if (name === "TokenIssued") {
        metrics.tokensIssuedTotal += 1;
      } else if (name === "TokenRevoked" || name === "ClientAllTokensRevoked" || name === "UserClientGrantsRevoked") {
        metrics.tokensRevokedTotal += 1;
        if (name === "ClientAllTokensRevoked") {
          await emitAlert({
            timestamp: new Date().toISOString(),
            severity: "HIGH",
            event: name,
            blockNumber: log.blockNumber,
            txHash: log.transactionHash,
            details: { clientId: parsed.args.clientId, newEpoch: parsed.args.newEpoch?.toString() },
          });
        }
      } else if (name === "TokenFamilyCompromised") {
        metrics.refreshBreachesTotal += 1;
        await emitAlert({
          timestamp: new Date().toISOString(),
          severity: "CRITICAL",
          event: "TokenFamilyCompromised",
          blockNumber: log.blockNumber,
          txHash: log.transactionHash,
          details: {
            familyId: parsed.args.familyId,
            reusedRefreshTokenId: parsed.args.reusedRefreshTokenId,
            clientId: parsed.args.clientId,
            subject: parsed.args.subject,
            presenter: parsed.args.presenter,
          },
        });
      } else if (name === "Paused" || name === "Unpaused") {
        await emitAlert({
          timestamp: new Date().toISOString(),
          severity: name === "Paused" ? "CRITICAL" : "HIGH",
          event: `OAuthServer${name}`,
          blockNumber: log.blockNumber,
          txHash: log.transactionHash,
          details: { account: parsed.args.account },
        });
      } else if (name === "ClientStatusUpdated" && parsed.args.active === false) {
        await emitAlert({
          timestamp: new Date().toISOString(),
          severity: "HIGH",
          event: "ClientDeactivated",
          blockNumber: log.blockNumber,
          txHash: log.transactionHash,
          details: { clientId: parsed.args.clientId },
        });
      } else if (
        name === "TransactionSubmitted" ||
        name === "TransactionExecuted" ||
        name === "CallScheduled" ||
        name === "CallExecuted" ||
        name === "Upgraded"
      ) {
        metrics.governanceEventsTotal += 1;
        await emitAlert({
          timestamp: new Date().toISOString(),
          severity: name === "Upgraded" ? "CRITICAL" : "MEDIUM",
          event: `${target.name}.${name}`,
          blockNumber: log.blockNumber,
          txHash: log.transactionHash,
          details: { contract: target.address },
        });
      } else if (
        name === "TokensPruned" ||
        name === "ExpiredAuthCodesPruned" ||
        name === "ExpiredDeviceCodesPruned" ||
        name === "SessionsPruned"
      ) {
        metrics.prunedRecordsTotal += Number(parsed.args.count ?? 0);
      } else if (name === "SessionCreated") {
        metrics.authLoginsTotal += 1;
      } else if (name === "AccountFrozen") {
        metrics.authFrozenAlertsTotal += 1;
        await emitAlert({
          timestamp: new Date().toISOString(),
          severity: parsed.args.frozen ? "CRITICAL" : "HIGH",
          event: parsed.args.frozen ? "IdentityAccountFrozen" : "IdentityAccountUnfrozen",
          blockNumber: log.blockNumber,
          txHash: log.transactionHash,
          details: { identityId: parsed.args.identityId, triggeredBy: parsed.args.triggeredBy },
        });
      } else if (name === "RecoveryInitiated" || name === "RecoveryExecuted") {
        metrics.authRecoveriesTotal += 1;
        await emitAlert({
          timestamp: new Date().toISOString(),
          severity: "CRITICAL",
          event: `Identity.${name}`,
          blockNumber: log.blockNumber,
          txHash: log.transactionHash,
          details: {
            recoveryId: parsed.args.recoveryId,
            identityId: parsed.args.identityId,
          },
        });
      } else if (name === "RecoveryConfigured" || name === "OwnerKeyRotated") {
        metrics.authRecoveriesTotal += 1;
        await emitAlert({
          timestamp: new Date().toISOString(),
          severity: "CRITICAL",
          event: `Identity.${name}`,
          blockNumber: log.blockNumber,
          txHash: log.transactionHash,
          details: { identityId: parsed.args.identityId },
        });
      } else if (name === "PasskeyAdded" || name === "PasskeyRevoked" || name === "AccountDeactivated") {
        await emitAlert({
          timestamp: new Date().toISOString(),
          severity: "HIGH",
          event: `Identity.${name}`,
          blockNumber: log.blockNumber,
          txHash: log.transactionHash,
          details: { identityId: parsed.args.identityId },
        });
      } else if (name === "GlobalLogoutExecuted") {
        await emitAlert({
          timestamp: new Date().toISOString(),
          severity: "MEDIUM",
          event: "GlobalLogoutExecuted",
          blockNumber: log.blockNumber,
          txHash: log.transactionHash,
          details: {
            identityId: parsed.args.identityId,
            newEpoch: parsed.args.newEpoch?.toString(),
          },
        });
      } else if (name === "CredentialAnchored") {
        metrics.vcAnchoredTotal += 1;
      } else if (name === "CredentialRevoked") {
        metrics.vcRevokedTotal += 1;
        await emitAlert({
          timestamp: new Date().toISOString(),
          severity: "HIGH",
          event: "BesuDidVcRegistry.CredentialRevoked",
          blockNumber: log.blockNumber,
          txHash: log.transactionHash,
          details: { credentialHash: parsed.args.credentialHash, revokedBy: parsed.args.revokedBy },
        });
      } else if (name === "TrustedIssuerUpdated" || name === "AnchoringPolicyUpdated") {
        if (name === "TrustedIssuerUpdated") metrics.trustedIssuerUpdatesTotal += 1;
        await emitAlert({
          timestamp: new Date().toISOString(),
          severity: "CRITICAL",
          event: `BesuDidVcRegistry.${name}`,
          blockNumber: log.blockNumber,
          txHash: log.transactionHash,
          details: { updatedBy: parsed.args.updatedBy },
        });
      }
    }

    lastProcessedBlock = toBlock;
  }

  await scanOnce();

  if (ONCE_MODE) {
    console.log("[security-monitor] --once scan complete. Prometheus metrics snapshot:\n");
    console.log(renderPrometheusMetrics());
    return;
  }

  const metricsServer = http.createServer((req, res) => {
    const baseHeaders = {
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
    };
    if (req.url === "/metrics") {
      res.writeHead(200, { ...baseHeaders, "Content-Type": "text/plain; version=0.0.4; charset=utf-8" });
      res.end(renderPrometheusMetrics());
      return;
    }
    if (req.url === "/health") {
      res.writeHead(200, { ...baseHeaders, "Content-Type": "application/json" });
      res.end(JSON.stringify({ status: "ok", blockHeight: metrics.blockHeight, breaches: metrics.refreshBreachesTotal }));
      return;
    }
    res.writeHead(404, baseHeaders);
    res.end("not found");
  });
  metricsServer.headersTimeout = 10_000;
  metricsServer.requestTimeout = 15_000;

  metricsServer.listen(METRICS_PORT, METRICS_HOST, () => {
    console.log(`[security-monitor] Running continuous watch (poll=${POLL_MS}ms)`);
    console.log(`  - Prometheus /metrics: http://${METRICS_HOST}:${METRICS_PORT}/metrics`);
    console.log(`  - Audit Log NDJSON:    ${alertLogPath}`);
    console.log(`  - Webhook Alerts:      ${WEBHOOK_URL ? "ENABLED" : "stdout + file only (set ALERT_WEBHOOK_URL)"}`);
  });

  setInterval(() => {
    scanOnce().catch((err) => {
      console.error("[security-monitor] Poll error:", err instanceof Error ? err.message : String(err));
    });
  }, POLL_MS);
}

main().catch((err) => {
  console.error("[security-monitor] Fatal error:", err);
  process.exit(1);
});
