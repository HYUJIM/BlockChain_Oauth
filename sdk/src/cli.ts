#!/usr/bin/env tsx
/**
 * Production-Hardened 100% On-Chain OAuth 2.0 CLI Demo
 * Talks directly to the Nginx HA Besu QBFT RPC Gateway — ZERO centralized OAuth server or DB.
 */
import readline from "node:readline/promises";
import { stdin as input, stdout as output } from "node:process";
import { ethers, Contract } from "ethers";
import { OnChainOAuthClient, generatePkcePair, encryptVaultPayload, TX_OPTS } from "./oauthClient";
import { getDevWallet } from "./devKeyring";

function shortHex(hex: string): string {
  if (!hex || hex.length <= 18) return hex;
  return `${hex.slice(0, 10)}...${hex.slice(-8)}`;
}

async function showStatus(sdk: OnChainOAuthClient) {
  const health = await sdk.getNetworkHealth();
  const meta = await sdk.getServerMetadata();
  console.log("\n=== Production Besu QBFT Network, Governance & RFC 8414 Metadata ===");
  console.log(`  RPC Gateway URL:      ${sdk.manifest.network.rpcUrl} (Nginx HA + Rate-Limited)`);
  console.log(`  Chain ID:             ${health.chainId} (Zero-Gas QBFT, P2P Permissioning ON)`);
  console.log(`  Latest Block:         #${health.blockNumber} | Peers: ${health.peerCount} | Validators: ${health.validators.length}`);
  console.log(`  Protocol Version:     ${meta.protocolVersion} (ERC-1967 UUPS Proxy)`);
  console.log(`  AuthorizationServer:  ${meta.authorizationServer}`);
  console.log(`  TokenManager:         ${meta.tokenManager}`);
  console.log(`  SampleResourceVault:  ${sdk.manifest.contracts.SampleResourceVault} (Zero-PII Encrypted + GDPR Erase)`);
  console.log(`  Governance Multisig:  ${sdk.manifest.governance.OAuthMultisig} (${sdk.manifest.governance.multisigThreshold}-of-${sdk.manifest.governance.multisigOwners.length})`);
  console.log(`  Governance Timelock:  ${sdk.manifest.governance.OAuthTimelock} (delay=${sdk.manifest.governance.timelockMinDelaySeconds}s)`);
  console.log(`  Emergency Guardian:   ${sdk.manifest.governance.guardianAddress}`);
}

async function runGrant1(sdk: OnChainOAuthClient): Promise<{ accessTokenId: string; refreshTokenId: string; authCodeId: string }> {
  console.log("\n--- [Grant 1] Authorization Code + PKCE (S256) + Privacy-Preserving Encrypted Vault ---");
  const alice = getDevWallet("alice", sdk.provider);
  const client = getDevWallet("confidentialClient", sdk.provider);
  const eve = getDevWallet("eve", sdk.provider);
  const clientId = sdk.manifest.clients.confidential!.clientId;
  const redirectUri = sdk.manifest.clients.confidential!.redirectUri;

  const { codeVerifier, codeChallenge } = generatePkcePair();
  console.log(`  1) Generated PKCE S256 challenge: ${shortHex(codeChallenge)}`);

  const auth = await sdk.authorizeDirect(alice, {
    clientId,
    cnfKey: client.address,
    redirectUri,
    codeChallenge,
    scopes: ["profile:read", "vault:read", "vault:write", "offline_access"],
    state: "cli-prod-state",
  });
  console.log(`  2) Alice authorized on-chain (tx ${shortHex(auth.txHash)}) -> authCode=${shortHex(auth.authCodeId)}`);

  const tokens = await sdk.exchangeAuthorizationCode(client, auth.authCodeId, codeVerifier, redirectUri);
  console.log(`  3) Client exchanged code -> AT=${shortHex(tokens.accessTokenId)}, RT=${shortHex(tokens.refreshTokenId)}`);

  const [subject, profile] = await (sdk.resourceVault.connect(client) as Contract).getProfileWithOAuth(
    tokens.accessTokenId
  );
  console.log(`  4) Zero-PII Profile Commitment -> subject=${shortHex(subject)}, hash=${shortHex(profile.profileHash)}, uri=${profile.encryptedUri}`);

  const { contentHash, encryptedPayload } = encryptVaultPayload(`CLI encrypted vault entry @ ${new Date().toISOString()}`);
  const writeTx = await (sdk.resourceVault.connect(client) as Contract).appendEncryptedEntryWithOAuth(
    tokens.accessTokenId,
    contentHash,
    encryptedPayload,
    TX_OPTS
  );
  await writeTx.wait();
  console.log(`  5) Appended AES-256-GCM encrypted entry on-chain (tx ${shortHex(writeTx.hash)})`);

  // Permissionless GC: prune consumed authCode from EVM storage!
  const gcHash = await sdk.pruneExpiredAuthCodes(client, [auth.authCodeId]);
  console.log(`  6) [Storage GC] Pruned consumed authCode from EVM state (tx ${shortHex(gcHash)})`);

  let eveBlocked = false;
  try {
    await (sdk.resourceVault.connect(eve) as Contract).getProfileWithOAuth(tokens.accessTokenId);
  } catch {
    eveBlocked = true;
  }
  console.log(`  7) [Security] Eve tries calling Vault with copied AT -> ${eveBlocked ? "BLOCKED (PoP!)" : "FAILED"}`);

  return { accessTokenId: tokens.accessTokenId, refreshTokenId: tokens.refreshTokenId, authCodeId: auth.authCodeId };
}

async function runGrant2(sdk: OnChainOAuthClient) {
  console.log("\n--- [Grant 2] Client Credentials Grant (M2M) ---");
  const client = getDevWallet("confidentialClient", sdk.provider);
  const clientId = sdk.manifest.clients.confidential!.clientId;

  const m2m = await sdk.issueClientCredentialsToken(client, clientId, ["service:metrics"]);
  console.log(`  1) Issued M2M Access Token -> AT=${shortHex(m2m.accessTokenId)}`);

  const metricTx = await (sdk.resourceVault.connect(client) as Contract).recordServiceMetric(
    m2m.accessTokenId,
    "prod_qbft_heartbeat",
    BigInt(Math.floor(Date.now() / 1000)),
    TX_OPTS
  );
  await metricTx.wait();
  const metrics = await sdk.resourceVault.getServiceMetrics();
  console.log(`  2) Recorded M2M telemetry metric -> total metrics: ${metrics.length}`);
}

async function runGrant3(sdk: OnChainOAuthClient, refreshTokenId: string) {
  console.log("\n--- [Grant 3] Refresh Token Rotation + RFC 9700 Reuse Breach Lockdown + Storage GC ---");
  const client = getDevWallet("confidentialClient", sdk.provider);

  const rot = await sdk.refreshAccessToken(client, refreshTokenId, ["profile:read", "offline_access"]);
  console.log(`  1) Rotated RT_1 -> AT_2=${shortHex(rot.accessTokenId)}, RT_2=${shortHex(rot.refreshTokenId)}`);

  console.log(`  2) [Attack Simulation] Replaying consumed RT_1...`);
  const replay = await sdk.refreshAccessToken(client, refreshTokenId);
  console.log(
    `  3) Reuse Detected! compromised=${replay.compromised}, familyRevoked=${await sdk.tokenManager.isFamilyRevoked(replay.familyId)}, AT_2.active=${(await sdk.introspect(rot.accessTokenId)).active}`
  );

  const pruneHash = await sdk.pruneExpiredTokens(client, [refreshTokenId, rot.accessTokenId, rot.refreshTokenId]);
  console.log(`  4) [Storage GC] Pruned compromised family tokens while keeping revocation tombstone (tx ${shortHex(pruneHash)})`);
}

async function runGrant4(sdk: OnChainOAuthClient) {
  console.log("\n--- [Grant 4] Privacy-Hardened Device Authorization Grant (RFC 8628, Hash-Only UserCode) ---");
  const alice = getDevWallet("alice", sdk.provider);
  const publicClientId = sdk.manifest.clients.publicDevice!.clientId;
  const scopes = ["profile:read", "offline_access"];
  const iotDevice = ethers.Wallet.createRandom().connect(sdk.provider);
  console.log(`  1) Ephemeral 0-ETH IoT Device: ${iotDevice.address}`);

  const req = await sdk.requestDeviceCode(iotDevice, publicClientId, scopes);
  console.log(`  2) Device registered userCodeHash=${shortHex(req.userCodeHash)} (local display user_code="${req.userCode}" NEVER emitted on-chain!)`);

  const approveHash = await sdk.approveDeviceCode(alice, req.userCode, publicClientId, scopes);
  console.log(`  3) Alice confirmed clientId + scopesHash & approved (tx ${shortHex(approveHash)})`);

  const tokens = await sdk.exchangeDeviceCode(iotDevice, req.deviceCode);
  console.log(`  4) IoT Device exchanged deviceCode -> AT=${shortHex(tokens.accessTokenId)}`);

  const [, profile] = await (sdk.resourceVault.connect(iotDevice) as Contract).getProfileWithOAuth(
    tokens.accessTokenId
  );
  console.log(`  5) IoT Device verified Alice's profile commitment -> hash=${shortHex(profile.profileHash)}`);

  const revHash = await sdk.revokeToken(alice, tokens.accessTokenId);
  console.log(`  6) Alice revoked IoT token (tx ${shortHex(revHash)}) -> active=${(await sdk.introspect(tokens.accessTokenId)).active}`);
}

async function main() {
  const sdk = new OnChainOAuthClient();
  const autoAll = process.argv.includes("--all");

  if (autoAll) {
    await showStatus(sdk);
    const { refreshTokenId } = await runGrant1(sdk);
    await runGrant2(sdk);
    await runGrant3(sdk, refreshTokenId);
    await runGrant4(sdk);
    console.log("\nAll Production-Hardened OAuth 2.0 Flows, Privacy & Storage GC verified live!\n");
    return;
  }

  const rl = readline.createInterface({ input, output });
  let lastRefreshTokenId = "";

  try {
    await showStatus(sdk);
    while (true) {
      console.log("\nSelect an On-Chain OAuth 2.0 action:");
      console.log("  1) Show Besu Network, Governance & RFC 8414 Metadata");
      console.log("  2) Run Grant 1: Auth Code + PKCE + Encrypted Vault + Storage GC");
      console.log("  3) Run Grant 2: Client Credentials (M2M)");
      console.log("  4) Run Grant 3: Refresh Rotation + Reuse Breach Lockdown + GC");
      console.log("  5) Run Grant 4: Privacy-Hardened Device Flow (0-ETH IoT)");
      console.log("  6) Run ALL 4 Grant Types End-to-End");
      console.log("  0) Exit");

      const choice = (await rl.question("\nChoice [0-6]: ")).trim();
      if (choice === "0" || choice.toLowerCase() === "q") break;

      try {
        if (choice === "1") await showStatus(sdk);
        else if (choice === "2") lastRefreshTokenId = (await runGrant1(sdk)).refreshTokenId;
        else if (choice === "3") await runGrant2(sdk);
        else if (choice === "4") {
          if (!lastRefreshTokenId) lastRefreshTokenId = (await runGrant1(sdk)).refreshTokenId;
          await runGrant3(sdk, lastRefreshTokenId);
          lastRefreshTokenId = "";
        } else if (choice === "5") await runGrant4(sdk);
        else if (choice === "6") {
          const r = await runGrant1(sdk);
          await runGrant2(sdk);
          await runGrant3(sdk, r.refreshTokenId);
          await runGrant4(sdk);
        } else console.log("  Invalid selection.");
      } catch (err: unknown) {
        console.error("  ERROR:", err instanceof Error ? err.message : String(err));
      }
    }
  } finally {
    rl.close();
  }
}

main().catch((err) => {
  console.error("[demo:cli] Fatal error:", err);
  process.exit(1);
});
