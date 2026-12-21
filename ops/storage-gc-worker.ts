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

// PERF-OPT-2: Incremental block cursor + active in-memory pending trackers (eliminates O(genesis..head) full rescans)
let lastScannedBlock = -1;
const pendingAuthCodes = new Set<string>();
const pendingDeviceCodes = new Set<string>();
const pendingCommits = new Map<string, number>();
const pendingTokens = new Set<string>();
const pendingSessions = new Set<string>();

function chunk<T>(arr: T[], size: number): T[][] {
  const out: T[][] = [];
  for (let i = 0; i < arr.length; i += size) out.push(arr.slice(i, i + size));
  return out;
}

async function getLogsChunked(
  provider: ethers.JsonRpcProvider,
  address: string,
  topics: string[],
  fromBlock: number,
  toBlock: number,
  chunkSize = 2000
): Promise<ethers.Log[]> {
  const out: ethers.Log[] = [];
  for (let start = fromBlock; start <= toBlock; start += chunkSize) {
    const end = Math.min(start + chunkSize - 1, toBlock);
    const batch = await provider.getLogs({ address, topics, fromBlock: start, toBlock: end });
    out.push(...batch);
  }
  return out;
}

async function runGcSweep(sdk: OnChainOAuthClient, prunerWallet: ethers.HDNodeWallet) {
  const latestBlock = await sdk.provider.getBlock("latest");
  const nowTs = latestBlock?.timestamp ?? Math.floor(Date.now() / 1000);
  const toBlock = latestBlock?.number ?? 0;
  const fromBlock = lastScannedBlock + 1;

  if (fromBlock <= toBlock) {
    const [authLogs, deviceLogs, commitLogs, tokenLogs, sessionLogs] = await Promise.all([
      getLogsChunked(
        sdk.provider,
        sdk.manifest.contracts.OAuthAuthorizationServer,
        [sdk.authServer.interface.getEvent("AuthorizationCodeIssued")!.topicHash],
        fromBlock,
        toBlock
      ),
      getLogsChunked(
        sdk.provider,
        sdk.manifest.contracts.OAuthAuthorizationServer,
        [sdk.authServer.interface.getEvent("DeviceCodeRequested")!.topicHash],
        fromBlock,
        toBlock
      ),
      getLogsChunked(
        sdk.provider,
        sdk.manifest.contracts.OAuthAuthorizationServer,
        [sdk.authServer.interface.getEvent("DeviceDecisionCommitted")!.topicHash],
        fromBlock,
        toBlock
      ),
      getLogsChunked(
        sdk.provider,
        sdk.manifest.contracts.OAuthTokenManager,
        [sdk.tokenManager.interface.getEvent("TokenIssued")!.topicHash],
        fromBlock,
        toBlock
      ),
      getLogsChunked(
        sdk.provider,
        sdk.manifest.contracts.OnChainSessionManager,
        [sdk.sessionManager.interface.getEvent("SessionCreated")!.topicHash],
        fromBlock,
        toBlock
      ),
    ]);

    for (const log of authLogs) {
      const parsed = sdk.authServer.interface.parseLog(log);
      if (parsed) pendingAuthCodes.add(parsed.args.authCodeId);
    }
    for (const log of deviceLogs) {
      const parsed = sdk.authServer.interface.parseLog(log);
      if (parsed) pendingDeviceCodes.add(parsed.args.deviceCode);
    }
    for (const log of commitLogs) {
      const parsed = sdk.authServer.interface.parseLog(log);
      if (parsed) pendingCommits.set(parsed.args.commitment, Number(parsed.args.commitBlock));
    }
    for (const log of tokenLogs) {
      const parsed = sdk.tokenManager.interface.parseLog(log);
      if (parsed) pendingTokens.add(parsed.args.tokenId);
    }
    for (const log of sessionLogs) {
      const parsed = sdk.sessionManager.interface.parseLog(log);
      if (parsed) pendingSessions.add(parsed.args.sessionId);
    }
    lastScannedBlock = toBlock;
  }

  // Evaluate pending candidates concurrently in micro-batched groups
  const prunableAuthCodes: string[] = [];
  await Promise.all(
    Array.from(pendingAuthCodes).map(async (authCodeId) => {
      try {
        const code = await sdk.authServer.getAuthorizationCode(authCodeId);
        if (code.used || nowTs > Number(code.expiresAt)) {
          prunableAuthCodes.push(authCodeId);
          pendingAuthCodes.delete(authCodeId);
        }
      } catch {
        pendingAuthCodes.delete(authCodeId);
      }
    })
  );

  const prunableDeviceCodes: string[] = [];
  await Promise.all(
    Array.from(pendingDeviceCodes).map(async (deviceCode) => {
      try {
        const rec = await sdk.authServer.getDeviceAuthorization(deviceCode);
        const status = Number(rec.status);
        if (status === 3 || status === 4 || nowTs > Number(rec.expiresAt)) {
          prunableDeviceCodes.push(deviceCode);
          pendingDeviceCodes.delete(deviceCode);
        }
      } catch {
        pendingDeviceCodes.delete(deviceCode);
      }
    })
  );

  const prunableTokens: string[] = [];
  await Promise.all(
    Array.from(pendingTokens).map(async (tokenId) => {
      const info = await sdk.tokenManager.introspect(tokenId);
      if (info.tokenId === ethers.ZeroHash) {
        pendingTokens.delete(tokenId);
        return;
      }
      const isExpired = Number(info.expiresAt) <= nowTs;
      const isAccess = Number(info.tokenType) === 0;
      const isFamilyDead: boolean = await sdk.tokenManager.isFamilyRevoked(info.familyId);
      if ((isAccess && (!info.active || isExpired || info.revoked || isFamilyDead)) || (!isAccess && (isExpired || isFamilyDead))) {
        prunableTokens.push(tokenId);
        pendingTokens.delete(tokenId);
      }
    })
  );

  const prunableCommits: string[] = [];
  for (const [commitment, commitBlock] of pendingCommits.entries()) {
    if (toBlock > commitBlock + 100) {
      prunableCommits.push(commitment);
      pendingCommits.delete(commitment);
    }
  }

  const prunableSessions: string[] = [];
  await Promise.all(
    Array.from(pendingSessions).map(async (sessionId) => {
      try {
        const s = await sdk.sessionManager.getSession(sessionId);
        const currentEpoch = Number(await sdk.sessionManager.getSessionEpoch(s.identityId));
        if (s.revoked || nowTs >= Number(s.expiresAt) || Number(s.epoch) < currentEpoch) {
          prunableSessions.push(sessionId);
          pendingSessions.delete(sessionId);
        }
      } catch {
        pendingSessions.delete(sessionId);
      }
    })
  );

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

  for (const batch of chunk(prunableSessions, BATCH_SIZE)) {
    const tx = await (sdk.sessionManager.connect(prunerWallet) as Contract).pruneExpiredSessions(batch, TX_OPTS);
    const rc = await tx.wait();
    totalPruned += batch.length;
    console.log(`[storage-gc] Pruned ${batch.length} expired/revoked login session(s) (tx ${rc!.hash})`);
  }

  console.log(
    `[storage-gc] Sweep complete @ block #${toBlock}: candidates={auth:${prunableAuthCodes.length}, device:${prunableDeviceCodes.length}, token:${prunableTokens.length}, session:${prunableSessions.length}}, pruned=${totalPruned}`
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
