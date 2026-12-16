#!/usr/bin/env tsx
/**
 * Automated Permissionless On-Chain Storage Garbage Collection (GC) Worker
 *
 * Prevents long-term EVM state bloat on the Zero-Gas Hyperledger Besu QBFT network by:
 *   1. Scanning `AuthorizationCodeIssued`, `DeviceCodeRequested`, and `TokenIssued` events
 *   2. Checking which records are expired, consumed, or revoked (without touching active tokens
 *      or unexpired consumed Refresh Tokens needed for RFC 9700 breach detection)
 *   3. Submitting zero-gas batched (<= 50) transactions via a 0-ETH ephemeral permissionless signer
 *      to `pruneExpiredAuthCodes`, `pruneExpiredDeviceCodes`, and `pruneExpiredTokens`
 *
 * Usage:
 *   npm run ops:gc -- --once    # Execute single GC sweep (ideal for Kubernetes CronJob / systemd timer)
 *   npm run ops:gc              # Continuous background GC daemon (GC_INTERVAL_SECONDS=30)
 */
import { ethers, Contract } from "ethers";
import { OnChainOAuthClient, TX_OPTS } from "../sdk/src/oauthClient";

const ONCE_MODE = process.argv.includes("--once");
const INTERVAL_SEC = Number(process.env.GC_INTERVAL_SECONDS ?? "30");
const BATCH_SIZE = 50;

function chunk<T>(arr: T[], size: number): T[][] {
  const out: T[][] = [];
  for (let i = 0; i < arr.length; i += size) out.push(arr.slice(i, i + size));
  return out;
}

async function runGcSweep(sdk: OnChainOAuthClient, prunerWallet: ethers.HDNodeWallet) {
  const latestBlock = await sdk.provider.getBlock("latest");
  const nowTs = latestBlock?.timestamp ?? Math.floor(Date.now() / 1000);
  const toBlock = latestBlock?.number ?? 0;

  const [authLogs, deviceLogs, commitLogs, tokenLogs] = await Promise.all([
    sdk.provider.getLogs({
      address: sdk.manifest.contracts.OAuthAuthorizationServer,
      topics: [sdk.authServer.interface.getEvent("AuthorizationCodeIssued")!.topicHash],
      fromBlock: 0,
      toBlock,
    }),
    sdk.provider.getLogs({
      address: sdk.manifest.contracts.OAuthAuthorizationServer,
      topics: [sdk.authServer.interface.getEvent("DeviceCodeRequested")!.topicHash],
      fromBlock: 0,
      toBlock,
    }),
    sdk.provider.getLogs({
      address: sdk.manifest.contracts.OAuthAuthorizationServer,
      topics: [sdk.authServer.interface.getEvent("DeviceDecisionCommitted")!.topicHash],
      fromBlock: 0,
      toBlock,
    }),
    sdk.provider.getLogs({
      address: sdk.manifest.contracts.OAuthTokenManager,
      topics: [sdk.tokenManager.interface.getEvent("TokenIssued")!.topicHash],
      fromBlock: 0,
      toBlock,
    }),
  ]);

  // Identify prunable Auth Codes (used OR expired)
  const prunableAuthCodes: string[] = [];
  for (const log of authLogs) {
    const parsed = sdk.authServer.interface.parseLog(log);
    if (!parsed) continue;
    const authCodeId: string = parsed.args.authCodeId;
    try {
      const code = await sdk.authServer.getAuthorizationCode(authCodeId);
      if (code.used || nowTs > Number(code.expiresAt)) {
        prunableAuthCodes.push(authCodeId);
      }
    } catch {
      // Already pruned (NotFound)
    }
  }

  // Identify prunable Device Codes (CONSUMED=4, DENIED=3, OR expired)
  const prunableDeviceCodes: string[] = [];
  for (const log of deviceLogs) {
    const parsed = sdk.authServer.interface.parseLog(log);
    if (!parsed) continue;
    const deviceCode: string = parsed.args.deviceCode;
    try {
      const rec = await sdk.authServer.getDeviceAuthorization(deviceCode);
      const status = Number(rec.status);
      if (status === 3 || status === 4 || nowTs > Number(rec.expiresAt)) {
        prunableDeviceCodes.push(deviceCode);
      }
    } catch {
      // Already pruned (NotFound)
    }
  }

  // Identify prunable Tokens (expired OR revoked ACCESS OR revoked family)
  const prunableTokens: string[] = [];
  for (const log of tokenLogs) {
    const parsed = sdk.tokenManager.interface.parseLog(log);
    if (!parsed) continue;
    const tokenId: string = parsed.args.tokenId;
    const info = await sdk.tokenManager.introspect(tokenId);
    if (info.tokenId === ethers.ZeroHash) continue; // Already pruned
    const isExpired = Number(info.expiresAt) <= nowTs;
    const isAccess = Number(info.tokenType) === 0;
    const isFamilyDead: boolean = await sdk.tokenManager.isFamilyRevoked(info.familyId);
    if ((isAccess && (!info.active || isExpired || info.revoked || isFamilyDead)) || (!isAccess && (isExpired || isFamilyDead))) {
      prunableTokens.push(tokenId);
    }
  }

  const prunableCommits: string[] = [];
  for (const log of commitLogs) {
    const parsed = sdk.authServer.interface.parseLog(log);
    if (!parsed) continue;
    if (toBlock > Number(parsed.args.commitBlock) + 100) {
      prunableCommits.push(parsed.args.commitment);
    }
  }

  let totalPruned = 0;

  for (const batch of chunk(prunableCommits, BATCH_SIZE)) {
    const tx = await (sdk.authServer.connect(prunerWallet) as Contract).pruneExpiredDeviceCommits(batch, TX_OPTS);
    const rc = await tx.wait();
    totalPruned += batch.length;
    console.log(`[storage-gc] Pruned ${batch.length} expired device commitment(s) (tx ${rc!.hash})`);
  }

  for (const batch of chunk(prunableAuthCodes, BATCH_SIZE)) {
    const tx = await (sdk.authServer.connect(prunerWallet) as Contract).pruneExpiredAuthCodes(batch, TX_OPTS);
    const rc = await tx.wait();
    totalPruned += batch.length;
    console.log(`[storage-gc] Pruned ${batch.length} auth code(s) (tx ${rc!.hash})`);
  }

  for (const batch of chunk(prunableDeviceCodes, BATCH_SIZE)) {
    const tx = await (sdk.authServer.connect(prunerWallet) as Contract).pruneExpiredDeviceCodes(batch, TX_OPTS);
    const rc = await tx.wait();
    totalPruned += batch.length;
    console.log(`[storage-gc] Pruned ${batch.length} device code(s) (tx ${rc!.hash})`);
  }

  for (const batch of chunk(prunableTokens, BATCH_SIZE)) {
    const tx = await (sdk.tokenManager.connect(prunerWallet) as Contract).pruneExpiredTokens(batch, TX_OPTS);
    const rc = await tx.wait();
    totalPruned += batch.length;
    console.log(`[storage-gc] Pruned ${batch.length} expired/revoked token(s) (tx ${rc!.hash})`);
  }

  console.log(
    `[storage-gc] Sweep complete @ block #${toBlock}: candidates={auth:${prunableAuthCodes.length}, device:${prunableDeviceCodes.length}, token:${prunableTokens.length}}, pruned=${totalPruned}`
  );
  return totalPruned;
}

async function main() {
  const sdk = new OnChainOAuthClient();
  // Zero-balance ephemeral wallet — zero privileges, zero ETH needed on Zero-Gas Besu QBFT!
  const prunerWallet = ethers.Wallet.createRandom().connect(sdk.provider);
  console.log(`[storage-gc] Permissionless Storage GC Worker started (pruner=${prunerWallet.address}, 0 ETH)`);

  await runGcSweep(sdk, prunerWallet);
  if (ONCE_MODE) return;

  console.log(`[storage-gc] Scheduled every ${INTERVAL_SEC}s...`);
  setInterval(() => {
    runGcSweep(sdk, prunerWallet).catch((err) => {
      console.error("[storage-gc] Sweep error:", err instanceof Error ? err.message : String(err));
    });
  }, INTERVAL_SEC * 1000);
}

main().catch((err) => {
  console.error("[storage-gc] Fatal error:", err);
  process.exit(1);
});
