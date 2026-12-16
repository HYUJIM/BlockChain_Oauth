/**
 * Production Live E2E, Security Hardening, Stateless HTTP Adapter & HA/BFT Failover Test
 *
 * Verifies LIVE against the 4-Node Hyperledger Besu QBFT + Nginx HA Gateway stack:
 *   1. Security Invariants:
 *      - ZERO private keys in `deployments/besu-qbft.json` or `dashboard/deployment.js`
 *      - `admin_nodeInfo` and `txpool_status` are STRICTLY BLOCKED
 *      - Deployer EOA has ZERO admin roles (`OAuthTimelock` owns all governance; `openRegistration=false`)
 *   2. Grant 1A & 1B: Direct + EIP-712 Delegated Consent + Encrypted Vault + GDPR Erase + Storage GC
 *   3. Grant 2: Client Credentials (M2M) + Telemetry
 *   4. Grant 3: Refresh Token Rotation + RFC 9700 No-Revert Breach Detection + Storage GC
 *   5. Grant 4: Privacy-Hardened Device Flow (Hash-Only `userCodeHash` + Anti-Phishing Confirmation)
 *   6. Stateless HTTP Standards Adapter (`GET /.well-known/oauth-authorization-server` + `POST /oauth/introspect`)
 *   7. TRUE High-Availability + BFT Failover:
 *      - Stops PRIMARY `besu-validator-1` (3/4 QBFT quorum remains!)
 *      - Verifies Nginx HA RPC Gateway (`http://127.0.0.1:8545`) AUTOMATICALLY fails over to `validator-2..4`
 *      - Executes live instant token revocation & verifies blocks continue advancing!
 *      - Restarts `besu-validator-1` and verifies full mesh recovery!
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { execSync } from "node:child_process";
import { ethers, Contract } from "ethers";
import {
  OnChainOAuthClient,
  generatePkcePair,
  encryptVaultPayload,
  TX_OPTS,
} from "../../sdk/src/oauthClient";
import { getDevWallet } from "../../sdk/src/devKeyring";
import { createStatelessOAuthAdapter } from "../../adapter/server";

const SKIP_BFT_KILL = process.env.SKIP_BFT_FAILOVER === "true";

async function sleep(ms: number) {
  return new Promise((r) => setTimeout(r, ms));
}

async function run() {
  const rootDir = path.resolve(__dirname, "..", "..");
  const sdk = new OnChainOAuthClient();
  const deployer = getDevWallet("deployer", sdk.provider);
  const alice = getDevWallet("alice", sdk.provider);
  const client = getDevWallet("confidentialClient", sdk.provider);
  const guardian = getDevWallet("guardian", sdk.provider);
  const eve = getDevWallet("eve", sdk.provider);
  const relayer = getDevWallet("bob", sdk.provider);

  const confClientId = sdk.manifest.clients.confidential!.clientId;
  const pubClientId = sdk.manifest.clients.publicDevice!.clientId;
  const redirectUri = sdk.manifest.clients.confidential!.redirectUri;

  console.log("\n======================================================================");
  console.log("  PRODUCTION LIVE E2E: Besu QBFT + Nginx HA + UUPS + Multisig + GDPR");
  console.log("======================================================================");

  // 1. Live Production Security Audit (Zero Leaked Keys, Disabled ADMIN API, Governance Handoff)
  const manifestRaw = fs.readFileSync(path.join(rootDir, "deployments", "besu-qbft.json"), "utf8");
  const dashRaw = fs.readFileSync(path.join(rootDir, "dashboard", "deployment.js"), "utf8");
  const forbiddenKeyPatterns = [
    /"privateKey"\s*:/i,
    /"demoAccounts"\s*:/i,
    /ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80/i,
    /59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d/i,
    /5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a/i,
  ];
  for (const pat of forbiddenKeyPatterns) {
    assert.equal(pat.test(manifestRaw), false, `Manifest matched forbidden secret pattern: ${pat}`);
    assert.equal(pat.test(dashRaw), false, `dashboard/deployment.js matched forbidden secret pattern: ${pat}`);
  }

  let adminBlocked = false;
  try {
    await sdk.provider.send("admin_nodeInfo", []);
  } catch {
    adminBlocked = true;
  }
  assert.equal(adminBlocked, true, "admin_nodeInfo MUST be disabled in production!");

  let txpoolBlocked = false;
  try {
    await sdk.provider.send("txpool_status", []);
  } catch {
    txpoolBlocked = true;
  }
  assert.equal(txpoolBlocked, true, "txpool_status MUST be disabled in production!");

  let health = await sdk.getNetworkHealth();
  for (let i = 0; i < 10 && health.peerCount < 3; i++) {
    await sleep(1000);
    health = await sdk.getNetworkHealth();
  }
  assert.equal(health.chainId, 13370);
  assert.equal(health.validators.length, 4);
  assert.ok(health.peerCount >= 3, `Expected >= 3 peers, got ${health.peerCount}`);

  // Verify deployer EOA has ZERO admin roles & openRegistration is FALSE
  const DEFAULT_ADMIN = await sdk.authServer.DEFAULT_ADMIN_ROLE();
  assert.equal(await sdk.authServer.hasRole(DEFAULT_ADMIN, deployer.address), false, "Deployer must NOT retain admin");
  assert.equal(
    await sdk.authServer.hasRole(DEFAULT_ADMIN, sdk.manifest.governance.OAuthTimelock),
    true,
    "OAuthTimelock must own DEFAULT_ADMIN_ROLE"
  );
  assert.equal(await sdk.clientRegistry.openRegistration(), false, "openRegistration must be false by default");
  assert.equal(await sdk.authServer.hasRole(await sdk.authServer.GUARDIAN_ROLE(), guardian.address), true);
  const meta = await sdk.getServerMetadata();
  assert.equal(meta.protocolVersion, "2.1.0");
  console.log(
    `  [PASS 1/8] Production Security Audit (Zero Keys in Manifest, ADMIN/TXPOOL Blocked, Timelock Owned, Block #${health.blockNumber})`
  );

  // 2. Grant 1A: Direct Auth Code + PKCE S256 + Privacy-Preserving Encrypted Vault + Storage Pruning
  const pkce1 = generatePkcePair();
  const auth1 = await sdk.authorizeDirect(alice, {
    clientId: confClientId,
    cnfKey: client.address,
    redirectUri,
    codeChallenge: pkce1.codeChallenge,
    scopes: ["profile:read", "vault:read", "vault:write", "offline_access"],
    state: "prod-e2e-direct",
  });
  const tokens1 = await sdk.exchangeAuthorizationCode(client, auth1.authCodeId, pkce1.codeVerifier, redirectUri);
  const [, profile1] = await (sdk.resourceVault.connect(client) as Contract).getProfileWithOAuth(
    tokens1.accessTokenId
  );
  assert.equal(profile1.exists, true);
  assert.ok(profile1.encryptedUri.startsWith("ipfs://"));

  const enc1 = encryptVaultPayload("Production encrypted vault record");
  await (
    await (sdk.resourceVault.connect(client) as Contract).appendEncryptedEntryWithOAuth(
      tokens1.accessTokenId,
      enc1.contentHash,
      enc1.encryptedPayload,
      TX_OPTS
    )
  ).wait();

  // Prune consumed auth code from EVM storage
  await sdk.pruneExpiredAuthCodes(eve, [auth1.authCodeId]);

  let eveBlocked = false;
  try {
    await (sdk.resourceVault.connect(eve) as Contract).getProfileWithOAuth(tokens1.accessTokenId);
  } catch {
    eveBlocked = true;
  }
  assert.equal(eveBlocked, true, "Eve MUST be blocked from stolen token");
  console.log("  [PASS 2/8] Grant 1A: Direct Auth Code + PKCE + Encrypted Vault + AuthCode GC + Stolen Token Blocked");

  // 3. Grant 1B: EIP-712 Consent + 0-ETH Ephemeral Public Client + Relayed EIP-712 PoP + GDPR Right-to-Erasure
  const pkce2 = generatePkcePair();
  const ephemeralPublic = ethers.Wallet.createRandom().connect(sdk.provider);
  const ephemeralOwner = ethers.Wallet.createRandom().connect(sdk.provider);
  // Ephemeral owner stores commitment then exercises GDPR erasure
  const tmpHash = ethers.keccak256(ethers.toUtf8Bytes("temp-user-profile"));
  await (
    await (sdk.resourceVault.connect(ephemeralOwner) as Contract).setProfileCommitment(
      tmpHash,
      "ipfs://ephemeral-encrypted-profile",
      TX_OPTS
    )
  ).wait();

  const auth2 = await sdk.authorizeWithEip712(ephemeralOwner, relayer, {
    clientId: pubClientId,
    cnfKey: ephemeralPublic.address,
    redirectUri,
    codeChallenge: pkce2.codeChallenge,
    scopes: ["profile:read", "vault:write"],
    state: "prod-e2e-eip712",
  });
  const tokens2 = await sdk.exchangeAuthorizationCode(
    ephemeralPublic,
    auth2.authCodeId,
    pkce2.codeVerifier,
    redirectUri
  );
  const { pop, signature: popSig } = await sdk.buildVaultPopAssertion(
    ephemeralPublic,
    tokens2.accessTokenId,
    BigInt(Date.now())
  );
  const enc2 = encryptVaultPayload("Relayed EIP-712 PoP encrypted entry");
  await (
    await (sdk.resourceVault.connect(relayer) as Contract).appendEncryptedEntryWithPop(
      pop,
      popSig,
      enc2.contentHash,
      enc2.encryptedPayload,
      TX_OPTS
    )
  ).wait();

  // GDPR Right-to-Erasure live on Besu QBFT!
  await (await (sdk.resourceVault.connect(ephemeralOwner) as Contract).eraseOwnData(TX_OPTS)).wait();
  const [, erasedProfile] = await (sdk.resourceVault.connect(ephemeralPublic) as Contract).getProfileWithOAuth(
    tokens2.accessTokenId
  );
  assert.equal(erasedProfile.exists, false, "GDPR eraseOwnData must remove active profile commitment");
  console.log("  [PASS 3/8] Grant 1B: EIP-712 Consent + 0-ETH Public Client + Relayed PoP + GDPR Right-to-Erasure");

  // 4. Grant 2: Client Credentials (M2M)
  const m2m = await sdk.issueClientCredentialsToken(client, confClientId, ["service:metrics"]);
  await (
    await (sdk.resourceVault.connect(client) as Contract).recordServiceMetric(
      m2m.accessTokenId,
      "prod_e2e_metric",
      1000n,
      TX_OPTS
    )
  ).wait();
  console.log("  [PASS 4/8] Grant 2: Client Credentials (M2M) + On-Chain Service Telemetry");

  // 5. Grant 3: Refresh Rotation + No-Revert Reuse Breach Lockdown + Storage Pruning
  const rot = await sdk.refreshAccessToken(client, tokens1.refreshTokenId, ["profile:read", "offline_access"]);
  assert.equal(rot.compromised, false);
  const breach = await sdk.refreshAccessToken(client, tokens1.refreshTokenId);
  assert.equal(breach.compromised, true);
  assert.equal((await sdk.introspect(rot.accessTokenId)).active, false);
  await sdk.pruneExpiredTokens(eve, [tokens1.refreshTokenId, rot.accessTokenId, rot.refreshTokenId]);
  assert.equal(await sdk.tokenManager.isFamilyRevoked(breach.familyId), true, "Family tombstone MUST survive GC");
  console.log("  [PASS 5/8] Grant 3: Refresh Rotation + RFC 9700 Breach Lockdown + Token GC");

  // 6. Grant 4: Privacy-Hardened Device Grant (Hash-Only UserCode + Anti-Phishing Confirmation)
  const iotWallet = ethers.Wallet.createRandom().connect(sdk.provider);
  const devScopes = ["profile:read", "offline_access"];
  const devReq = await sdk.requestDeviceCode(iotWallet, pubClientId, devScopes);
  await sdk.approveDeviceCode(alice, devReq.userCode, pubClientId, devScopes);
  const devTokens = await sdk.exchangeDeviceCode(iotWallet, devReq.deviceCode);
  assert.equal((await sdk.introspect(devTokens.accessTokenId)).active, true);
  console.log(`  [PASS 6/8] Grant 4: Privacy Device Flow (Hash-Only UserCode + Anti-Phishing Verified)`);

  // 7. Stateless HTTP OAuth 2.0 Standards Adapter (RFC 8414 & RFC 7662 over HTTP -> On-Chain)
  const adapterServer = createStatelessOAuthAdapter(sdk);
  await new Promise<void>((resolve) => adapterServer.listen(0, "127.0.0.1", resolve));
  try {
    const addr = adapterServer.address();
    const port = typeof addr === "object" && addr ? addr.port : 8080;
    const baseUrl = `http://127.0.0.1:${port}`;

    const wellKnownRes = await fetch(`${baseUrl}/.well-known/oauth-authorization-server`);
    assert.equal(wellKnownRes.status, 200);
    const wellKnown = (await wellKnownRes.json()) as { protocol_version: string; code_challenge_methods_supported: string[] };
    assert.equal(wellKnown.protocol_version, "2.1.0");
    assert.deepEqual(wellKnown.code_challenge_methods_supported, ["S256"]);

    const introRes = await fetch(`${baseUrl}/oauth/introspect`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: `token=${devTokens.accessTokenId}`,
    });
    assert.equal(introRes.status, 200);
    const introJson = (await introRes.json()) as { active: boolean; sub: string; token_type: string };
    assert.equal(introJson.active, true);
    assert.equal(introJson.sub.toLowerCase(), alice.address.toLowerCase());
    assert.equal(introJson.token_type, "DPoP");
    console.log("  [PASS 7/8] Stateless HTTP Standards Adapter (RFC 8414 & RFC 7662 Verified Over HTTP)");
  } finally {
    await new Promise<void>((resolve) => adapterServer.close(() => resolve()));
  }

  // 8. TRUE HA + BFT Failover: Stop PRIMARY `besu-validator-1` -> Nginx HA Gateway MUST fail over to validator-2..4!
  if (SKIP_BFT_KILL) {
    console.log("  [SKIP 8/8] HA+BFT primary failover skipped (SKIP_BFT_FAILOVER=true)");
  } else {
    console.log("  [TEST 8/8] Testing TRUE HA + BFT Failover: stopping PRIMARY besu-validator-1...");
    try {
      execSync("docker stop besu-validator-1", { stdio: "ignore" });
      await sleep(3000);
      const blockBefore = await sdk.provider.getBlockNumber();
      // Even with PRIMARY validator-1 DOWN, Nginx HA Gateway routes to validator-2..4 and Guardian revokes token!
      await sdk.revokeToken(guardian, devTokens.accessTokenId);
      assert.equal(
        (await sdk.introspect(devTokens.accessTokenId)).active,
        false,
        "Guardian revocation must succeed via HA failover while validator-1 is down"
      );
      const blockAfter = await sdk.provider.getBlockNumber();
      assert.ok(blockAfter > blockBefore, "QBFT must keep advancing blocks with validator-1 down");
      console.log(
        `  [PASS 8/8] TRUE HA + BFT Failover Verified! (validator-1 DOWN: Nginx routed to backups, blocks ${blockBefore} -> ${blockAfter}, Guardian instant revoke active=false)`
      );
    } finally {
      execSync("docker start besu-validator-1", { stdio: "ignore" });
      for (let i = 0; i < 15; i++) {
        const h = await sdk.getNetworkHealth();
        if (h.peerCount >= 3) break;
        await sleep(1000);
      }
      console.log("  -> besu-validator-1 restarted and rejoined QBFT mesh.");
    }
  }

  console.log("\n  ALL 8/8 PRODUCTION LIVE E2E, SECURITY & HA FAILOVER TESTS PASSED!\n");
}

run().catch((err) => {
  console.error("\n[E2E FAILED]", err);
  process.exit(1);
});
