import { expect } from "chai";
import { ethers } from "hardhat";
import { time } from "@nomicfoundation/hardhat-network-helpers";
import type { BaseContract, TransactionReceipt, Log } from "ethers";
import type {
  OAuthScopeRegistry,
  OAuthClientRegistry,
  OAuthTokenManager,
  OAuthAuthorizationServer,
  OnChainIdentityRegistry,
  OnChainSessionManager,
} from "../../typechain-types";
import crypto from "node:crypto";
import {
  generatePasskeyKeyPair,
  buildWebAuthnAssertion,
  computeDomainHash,
  computeDeviceLabelHash,
} from "../../sdk/src/authClient";
import {
  signLoginWithSig,
  signMfaLoginWalletFactor,
  hashMfaLoginDigest,
  signSessionPopAssertion,
  signRotateOwnerConsent,
  signPopAssertion,
} from "../../sdk/src/eip712";
import type { OnChainOAuthClient } from "../../sdk/src/oauthClient";
import {
  resolveDidDocument,
  issueOnChainVerifiableCredential,
  verifyOnChainVerifiableCredential,
} from "../../sdk/src/w3c";

const GRANT_AUTH_CODE = 1 << 0;
const GRANT_REFRESH_TOKEN = 1 << 2;
const CLIENT_TYPE_PUBLIC = 1;
const ROLE_USER = 1n << 0n;
const ROLE_OPERATOR = 1n << 1n;
const ROLE_ADMIN = 1n << 3n;

async function deployUups<T>(name: string, initArgs: unknown[]): Promise<T> {
  const Factory = await ethers.getContractFactory(name);
  const impl = await Factory.deploy();
  await impl.waitForDeployment();
  const initData = Factory.interface.encodeFunctionData("initialize", initArgs);
  const Proxy = await ethers.getContractFactory("OAuthProxy");
  const proxy = await Proxy.deploy(await impl.getAddress(), initData);
  await proxy.waitForDeployment();
  return (await ethers.getContractAt(name, await proxy.getAddress())) as unknown as T;
}

function parseEventArgs(receipt: TransactionReceipt | null, contract: BaseContract, eventName: string) {
  const parsed = receipt!.logs
    .map((l: Log) => {
      try {
        return contract.interface.parseLog(l);
      } catch {
        return null;
      }
    })
    .find((e) => e?.name === eventName);
  if (!parsed) throw new Error(`Event ${eventName} not found`);
  return parsed.args;
}

describe("Production 100% On-Chain Blockchain Login, Passkey (WebAuthn P-256), Social Recovery & OIDC Suite", function () {
  async function deployFullStackFixture() {
    const [admin, guardian, alice, bob, g1, g2, g3, newOwner, relayer, attacker] =
      await ethers.getSigners();
    const chainId = (await ethers.provider.getNetwork()).chainId;

    // Core OAuth 2.0 UUPS stack
    const scopeRegistry = await deployUups<OAuthScopeRegistry>("OAuthScopeRegistry", [admin.address]);
    const clientRegistry = await deployUups<OAuthClientRegistry>("OAuthClientRegistry", [
      admin.address,
      guardian.address,
      await scopeRegistry.getAddress(),
      false,
    ]);
    const tokenManager = await deployUups<OAuthTokenManager>("OAuthTokenManager", [
      admin.address,
      guardian.address,
      await clientRegistry.getAddress(),
      await scopeRegistry.getAddress(),
    ]);
    const authServer = await deployUups<OAuthAuthorizationServer>("OAuthAuthorizationServer", [
      admin.address,
      guardian.address,
      await scopeRegistry.getAddress(),
      await clientRegistry.getAddress(),
      await tokenManager.getAddress(),
      300,
      3600,
      86400,
      300,
      2,
    ]);
    await tokenManager.connect(admin).grantRole(await tokenManager.AUTHORIZATION_SERVER_ROLE(), await authServer.getAddress());

    // On-Chain Authentication & OIDC Layer (UUPS)
    const VerifierFactory = await ethers.getContractFactory("WebAuthnP256Verifier");
    const webAuthnVerifier = await VerifierFactory.deploy();
    await webAuthnVerifier.waitForDeployment();

    const identityRegistry = await deployUups<OnChainIdentityRegistry>("OnChainIdentityRegistry", [
      admin.address,
      guardian.address,
      await webAuthnVerifier.getAddress(),
      60, // minRecoveryDelay = 60s
      true, // openIdentityRegistration = true for general fixture tests (closed mode explicitly tested in AUTH-SEC-1)
    ]);
    const sessionManager = await deployUups<OnChainSessionManager>("OnChainSessionManager", [
      admin.address,
      guardian.address,
      await identityRegistry.getAddress(),
      await tokenManager.getAddress(),
      3600, // defaultSessionTtl = 3600s
    ]);
    await identityRegistry.connect(admin).setSessionManager(await sessionManager.getAddress());
    await tokenManager.connect(admin).setIdentityRegistry(await identityRegistry.getAddress());
    await authServer.connect(admin).setIdentityRegistry(await identityRegistry.getAddress());

    // Seed OAuth scopes + public client for OIDC bridge testing
    for (const s of ["openid", "profile:read", "offline_access"]) {
      await scopeRegistry.connect(admin).registerScope(s, `Scope ${s}`);
    }
    const openidId = ethers.keccak256(ethers.toUtf8Bytes("openid"));
    const profileId = ethers.keccak256(ethers.toUtf8Bytes("profile:read"));
    const regTx = await clientRegistry.connect(admin).registerClient({
      name: "OIDC Public App",
      authKey: ethers.ZeroAddress,
      clientType: CLIENT_TYPE_PUBLIC,
      allowedGrants: GRANT_AUTH_CODE | GRANT_REFRESH_TOKEN,
      redirectUris: ["https://sso.local/cb"],
      allowedScopeIds: [openidId, profileId],
    });
    const regRc = await regTx.wait();
    const pubClientId = parseEventArgs(regRc, clientRegistry, "ClientRegistered").clientId;

    return {
      chainId,
      admin,
      guardian,
      alice,
      bob,
      g1,
      g2,
      g3,
      newOwner,
      relayer,
      attacker,
      scopeRegistry,
      clientRegistry,
      tokenManager,
      authServer,
      identityRegistry,
      sessionManager,
      openidId,
      profileId,
      pubClientId,
    };
  }

  it("1. Identity Registration, Handle Validation, Pagination & GDPR Deactivation", async function () {
    const { identityRegistry, alice, bob } = await deployFullStackFixture();

    // Reject invalid handles (too short, uppercase, boundary dot/dash)
    await expect(identityRegistry.connect(alice).registerIdentity("ab", ethers.ZeroHash, "")).to.be.reverted;
    await expect(identityRegistry.connect(alice).registerIdentity("Alice", ethers.ZeroHash, "")).to.be.reverted;
    await expect(identityRegistry.connect(alice).registerIdentity("-alice", ethers.ZeroHash, "")).to.be.reverted;

    const metaHash = ethers.keccak256(ethers.toUtf8Bytes("encrypted-meta"));
    await identityRegistry.connect(alice).registerIdentity("alice.eth", metaHash, "ipfs://alice-enc");
    const id = await identityRegistry.getIdentityByOwner(alice.address);
    expect(id.handle).to.equal("alice.eth");
    expect(id.roles).to.equal(ROLE_USER);
    expect(id.active).to.equal(true);
    expect(await identityRegistry.getIdentityCount()).to.equal(1n);

    // Duplicate handle or duplicate owner rejected
    await expect(identityRegistry.connect(bob).registerIdentity("alice.eth", ethers.ZeroHash, "")).to.be.reverted;
    await expect(identityRegistry.connect(alice).registerIdentity("alice2", ethers.ZeroHash, "")).to.be.reverted;

    // GDPR Deactivation clears handle, metadata, releases handle & owner
    await identityRegistry.connect(alice).deactivateAccount();
    const erased = await identityRegistry.getIdentity(id.identityId);
    expect(erased.active).to.equal(false);
    expect(erased.handle).to.equal("");
    expect(erased.encryptedMetadataUri).to.equal("");
    expect(erased.metadataHash).to.equal(ethers.ZeroHash);
    expect(await identityRegistry.getIdentityIdByOwner(alice.address)).to.equal(ethers.ZeroHash);

    // Released handle can be registered cleanly
    await identityRegistry.connect(bob).registerIdentity("alice.eth", ethers.ZeroHash, "");
    expect((await identityRegistry.getIdentityByOwner(bob.address)).owner).to.equal(bob.address);
  });

  it("2. Real WebAuthn/Passkey (secp256r1 P-256) Login + Anti-Phishing rpIdHash, UV=1 & Low-S Red-Team Checks", async function () {
    const { identityRegistry, sessionManager, alice, bob, relayer, attacker } =
      await deployFullStackFixture();

    const passkey = generatePasskeyKeyPair("sso.company.local");
    const domain = "portal.company.local";
    const domainHash = computeDomainHash(domain);
    const deviceHash = computeDeviceLabelHash("MacBook-TouchID");

    // Reject invalid off-curve P-256 public key
    await expect(
      identityRegistry
        .connect(alice)
        .registerIdentityWithPasskey(
          "alice",
          ethers.ZeroHash,
          "",
          passkey.credentialIdHash,
          ethers.ZeroHash,
          ethers.ZeroHash,
          passkey.rpIdHash,
          "bad-key"
        )
    ).to.be.reverted;

    // Register valid identity + Passkey
    await identityRegistry
      .connect(alice)
      .registerIdentityWithPasskey(
        "alice",
        ethers.ZeroHash,
        "",
        passkey.credentialIdHash,
        passkey.qx,
        passkey.qy,
        passkey.rpIdHash,
        "TouchID"
      );
    const identityId = await identityRegistry.getIdentityIdByOwner(alice.address);

    // Attacker cannot hijack the same credentialIdHash on another identity
    await identityRegistry.connect(bob).registerIdentity("bob", ethers.ZeroHash, "");
    await expect(
      identityRegistry
        .connect(bob)
        .addPasskey(passkey.credentialIdHash, passkey.qx, passkey.qy, passkey.rpIdHash, "hijack")
    ).to.be.reverted;

    const sessionWallet = ethers.Wallet.createRandom();
    const nowTs = BigInt(await time.latest());
    const deadline = nowTs + 300n;
    const ttl = 3600n;
    const nonce = await sessionManager.getLoginNonce(identityId);

    const challenge = await sessionManager.computeWebAuthnLoginChallenge(
      identityId,
      passkey.credentialIdHash,
      sessionWallet.address,
      domainHash,
      deviceHash,
      nonce,
      ttl,
      deadline
    );

    // RED-TEAM 1: Phishing RP domain (`evil-phishing.com`) MUST be rejected!
    const phishedAuth = buildWebAuthnAssertion(passkey, challenge, {
      rpIdOverride: "evil-phishing.com",
    });
    await expect(
      sessionManager.connect(relayer).loginWithPasskey({
        identityId,
        credentialIdHash: passkey.credentialIdHash,
        sessionKey: sessionWallet.address,
        domainHash,
        deviceLabelHash: deviceHash,
        ttl,
        deadline,
        auth: phishedAuth,
      })
    ).to.be.reverted;

    // RED-TEAM 2: Missing UV bit (UP=1, UV=0 -> flags 0x01) MUST be rejected!
    const noUvAuth = buildWebAuthnAssertion(passkey, challenge, { flags: 0x01 });
    await expect(
      sessionManager.connect(relayer).loginWithPasskey({
        identityId,
        credentialIdHash: passkey.credentialIdHash,
        sessionKey: sessionWallet.address,
        domainHash,
        deviceLabelHash: deviceHash,
        ttl,
        deadline,
        auth: noUvAuth,
      })
    ).to.be.reverted;

    // RED-TEAM 3: High-s malleable P-256 signature (s > N/2) MUST be rejected!
    const highSAuth = buildWebAuthnAssertion(passkey, challenge, { corruptHighS: true });
    await expect(
      sessionManager.connect(relayer).loginWithPasskey({
        identityId,
        credentialIdHash: passkey.credentialIdHash,
        sessionKey: sessionWallet.address,
        domainHash,
        deviceLabelHash: deviceHash,
        ttl,
        deadline,
        auth: highSAuth,
      })
    ).to.be.reverted;

    // VALID Passkey login submitted by 0-ETH relayer (user needs ZERO crypto wallet/ETH!)
    const validAuth = buildWebAuthnAssertion(passkey, challenge);
    const tx = await sessionManager.connect(relayer).loginWithPasskey({
      identityId,
      credentialIdHash: passkey.credentialIdHash,
      sessionKey: sessionWallet.address,
      domainHash,
      deviceLabelHash: deviceHash,
      ttl,
      deadline,
      auth: validAuth,
    });
    const rc = await tx.wait();
    const sessionId = parseEventArgs(rc, sessionManager, "SessionCreated").sessionId;

    // RED-TEAM 4: Replaying the exact same WebAuthn assertion MUST fail (nonce advanced)!
    await expect(
      sessionManager.connect(attacker).loginWithPasskey({
        identityId,
        credentialIdHash: passkey.credentialIdHash,
        sessionKey: sessionWallet.address,
        domainHash,
        deviceLabelHash: deviceHash,
        ttl,
        deadline,
        auth: validAuth,
      })
    ).to.be.reverted;

    // Verify session & domain isolation
    const ok = await sessionManager.verifySession(sessionId, domainHash);
    expect(ok.active).to.equal(true);
    expect(ok.owner).to.equal(alice.address);
    expect(ok.authMethod).to.equal(1n); // PASSKEY

    const wrongDomain = await sessionManager.verifySession(sessionId, computeDomainHash("other-app.local"));
    expect(wrongDomain.active).to.equal(false);

    const claims = await sessionManager.getOidcClaims(sessionId, domainHash);
    expect(claims.active).to.equal(true);
    expect(claims.handle).to.equal("alice");
    expect(claims.acr).to.equal("urn:besu:acr:aal2:passkey");

    // Revoking passkey blocks future logins with it
    await identityRegistry.connect(alice).revokePasskey(passkey.credentialIdHash);
    const nonce2 = await sessionManager.getLoginNonce(identityId);
    const ch2 = await sessionManager.computeWebAuthnLoginChallenge(
      identityId,
      passkey.credentialIdHash,
      sessionWallet.address,
      domainHash,
      deviceHash,
      nonce2,
      ttl,
      deadline
    );
    await expect(
      sessionManager.connect(relayer).loginWithPasskey({
        identityId,
        credentialIdHash: passkey.credentialIdHash,
        sessionKey: sessionWallet.address,
        domainHash,
        deviceLabelHash: deviceHash,
        ttl,
        deadline,
        auth: buildWebAuthnAssertion(passkey, ch2),
      })
    ).to.be.reverted;
  });

  it("3. SIWE/EIP-712 Login, Sender-Constrained Session PoP Anti-Replay & Dual-Factor MFA (AAL3)", async function () {
    const { chainId, identityRegistry, sessionManager, alice, relayer, attacker } =
      await deployFullStackFixture();

    await identityRegistry.connect(alice).registerIdentity("alice_mfa", ethers.ZeroHash, "");
    const identityId = await identityRegistry.getIdentityIdByOwner(alice.address);

    // Cannot enable MFA without a registered Passkey
    await expect(identityRegistry.connect(alice).setMfaRequired(true)).to.be.reverted;

    // SIWE/EIP-712 delegated wallet login
    const domain = "siwe.company.local";
    const domainHash = computeDomainHash(domain);
    const deviceHash = computeDeviceLabelHash("Chrome-Desktop");
    const deviceKey = ethers.Wallet.createRandom();
    const nowTs = BigInt(await time.latest());
    const deadline = nowTs + 300n;
    const ttl = 3600n;
    const nonce = await sessionManager.getLoginNonce(identityId);

    const sig = await signLoginWithSig(alice, chainId, await sessionManager.getAddress(), {
      identityId,
      sessionKey: deviceKey.address,
      domainHash,
      deviceLabelHash: deviceHash,
      nonce,
      ttl,
      deadline,
    });
    const loginTx = await sessionManager
      .connect(relayer)
      .loginWithSignature(
        { identityId, sessionKey: deviceKey.address, domainHash, deviceLabelHash: deviceHash, ttl, deadline },
        sig
      );
    const loginRc = await loginTx.wait();
    const sessionId = parseEventArgs(loginRc, sessionManager, "SessionCreated").sessionId;

    // Sender-constrained Session PoP + anti-replay
    const pop = {
      sessionId,
      domainHash,
      actionHash: ethers.keccak256(ethers.toUtf8Bytes("POST:/api/transfer")),
      nonce: 1n,
      deadline,
    };
    const popSig = await signSessionPopAssertion(deviceKey, chainId, await sessionManager.getAddress(), pop);
    const popView = await sessionManager.verifySessionPopView(pop, popSig);
    expect(popView.active).to.equal(true);
    expect(popView.owner).to.equal(alice.address);

    // OPT-PERF-2: Single-RPC atomic verifySessionPopAndGetOidcClaims (valid + forged sig)
    const [sessAtomicOk, sessAtomicClaims] = await sessionManager.verifySessionPopAndGetOidcClaims(pop, popSig);
    expect(sessAtomicOk).to.equal(true);
    expect(sessAtomicClaims.active).to.equal(true);
    expect(sessAtomicClaims.handle).to.equal("alice_mfa");

    // Forged PoP signed by attacker fails both views
    const badPopSig = await signSessionPopAssertion(attacker, chainId, await sessionManager.getAddress(), pop);
    expect((await sessionManager.verifySessionPopView(pop, badPopSig)).active).to.equal(false);
    const [badAtomicOk] = await sessionManager.verifySessionPopAndGetOidcClaims(pop, badPopSig);
    expect(badAtomicOk).to.equal(false);

    // Consume PoP once -> replay reverts
    await sessionManager.connect(relayer).verifyAndConsumeSessionPop(pop, popSig);
    await expect(sessionManager.connect(relayer).verifyAndConsumeSessionPop(pop, popSig)).to.be.reverted;

    // Add Passkey and enable Dual-Factor MFA (AAL3)
    const passkey = generatePasskeyKeyPair("siwe.company.local");
    await identityRegistry
      .connect(alice)
      .addPasskey(passkey.credentialIdHash, passkey.qx, passkey.qy, passkey.rpIdHash, "YubiKey");
    await identityRegistry.connect(alice).setMfaRequired(true);

    // Cannot revoke last Passkey while MFA is active
    await expect(identityRegistry.connect(alice).revokePasskey(passkey.credentialIdHash)).to.be.reverted;

    // Single-factor logins MUST be blocked when MFA is enabled
    await expect(
      sessionManager.connect(alice).loginWithWallet(deviceKey.address, domainHash, deviceHash, ttl)
    ).to.be.reverted;

    const mfaNonce = await sessionManager.getLoginNonce(identityId);
    const mfaMsg = {
      identityId,
      credentialIdHash: passkey.credentialIdHash,
      sessionKey: deviceKey.address,
      domainHash,
      deviceLabelHash: deviceHash,
      nonce: mfaNonce,
      ttl,
      deadline,
    };
    const walletSig = await signMfaLoginWalletFactor(alice, chainId, await sessionManager.getAddress(), mfaMsg);
    const mfaDigest = hashMfaLoginDigest(chainId, await sessionManager.getAddress(), mfaMsg);
    const passkeyAuth = buildWebAuthnAssertion(passkey, mfaDigest);

    const mfaTx = await sessionManager.connect(relayer).loginWithMfa(
      {
        identityId,
        credentialIdHash: passkey.credentialIdHash,
        sessionKey: deviceKey.address,
        domainHash,
        deviceLabelHash: deviceHash,
        ttl,
        deadline,
        auth: passkeyAuth,
      },
      walletSig
    );
    const mfaRc = await mfaTx.wait();
    const mfaSessionId = parseEventArgs(mfaRc, sessionManager, "SessionCreated").sessionId;

    const mfaClaims = await sessionManager.getOidcClaims(mfaSessionId, domainHash);
    expect(mfaClaims.active).to.equal(true);
    expect(mfaClaims.acr).to.equal("urn:besu:acr:aal3:mfa");
    expect(mfaClaims.mfaEnabled).to.equal(true);
  });

  it("4. Guardian Emergency Freeze, Live RBAC, O(1) Global Logout & Permissionless Session GC", async function () {
    const { admin, guardian, identityRegistry, sessionManager, alice, relayer } =
      await deployFullStackFixture();

    await identityRegistry.connect(alice).registerIdentity("alice_ops", ethers.ZeroHash, "");
    const identityId = await identityRegistry.getIdentityIdByOwner(alice.address);
    const domainHash = computeDomainHash("ops.local");

    const d1 = ethers.Wallet.createRandom();
    const d2 = ethers.Wallet.createRandom();
    const tx1 = await sessionManager.connect(alice).loginWithWallet(d1.address, domainHash, ethers.ZeroHash, 3600);
    const s1 = parseEventArgs(await tx1.wait(), sessionManager, "SessionCreated").sessionId;
    const tx2 = await sessionManager.connect(alice).loginWithWallet(d2.address, domainHash, ethers.ZeroHash, 3600);
    const s2 = parseEventArgs(await tx2.wait(), sessionManager, "SessionCreated").sessionId;

    // Live RBAC update takes effect immediately on existing sessions
    await identityRegistry.connect(admin).setIdentityRoles(identityId, ROLE_USER | ROLE_OPERATOR | ROLE_ADMIN);
    expect((await sessionManager.verifySession(s1, domainHash)).roles).to.equal(
      ROLE_USER | ROLE_OPERATOR | ROLE_ADMIN
    );

    // Permissionless GC MUST NOT prune active sessions
    await sessionManager.connect(relayer).pruneExpiredSessions([s1, s2]);
    expect((await sessionManager.verifySession(s1, domainHash)).active).to.equal(true);

    // Guardian emergency freeze immediately kills ALL sessions AND prevents compromised owner from unfreezing!
    await identityRegistry.connect(guardian).setAccountFrozen(identityId, true);
    expect((await sessionManager.verifySession(s1, domainHash)).active).to.equal(false);
    expect((await sessionManager.verifySession(s2, domainHash)).active).to.equal(false);
    await expect(identityRegistry.connect(alice).setAccountFrozen(identityId, false)).to.be.reverted;

    // Admin (Timelock) can unfreeze, and old sessions remain dead (epoch bumped!)
    await identityRegistry.connect(admin).setAccountFrozen(identityId, false);
    expect((await sessionManager.verifySession(s1, domainHash)).active).to.equal(false);

    // Permissionless GC can now prune both epoch-invalidated sessions
    await sessionManager.connect(relayer).pruneExpiredSessions([s1, s2]);
    await expect(sessionManager.getSession(s1)).to.be.reverted;
    await expect(sessionManager.getSession(s2)).to.be.reverted;
  });

  it("5. Social Recovery (2-of-3 + Timelock + Dynamic Guardian Anti-Bypass) & EIP-712 Key Rotation", async function () {
    const { chainId, guardian, identityRegistry, sessionManager, alice, g1, g2, g3, newOwner, relayer, attacker } =
      await deployFullStackFixture();

    await identityRegistry.connect(alice).registerIdentity("alice_rec", ethers.ZeroHash, "");
    const identityId = await identityRegistry.getIdentityIdByOwner(alice.address);
    const domainHash = computeDomainHash("bank.local");

    // Configure 2-of-3 Social Recovery with 120s delay
    await identityRegistry.connect(alice).configureRecovery([g1.address, g2.address, g3.address], 2, 120);

    // Create an active session on compromised old wallet
    const oldSessionTx = await sessionManager
      .connect(alice)
      .loginWithWallet(ethers.Wallet.createRandom().address, domainHash, ethers.ZeroHash, 3600);
    const oldSessionId = parseEventArgs(await oldSessionTx.wait(), sessionManager, "SessionCreated").sessionId;

    // Test rogue recovery cancellation by owner
    const rogueTx = await identityRegistry.connect(g1).initiateRecovery(identityId, attacker.address);
    const rogueId = parseEventArgs(await rogueTx.wait(), identityRegistry, "RecoveryInitiated").recoveryId;
    await identityRegistry.connect(alice).cancelRecovery(rogueId);
    await expect(identityRegistry.connect(g2).approveRecovery(rogueId)).to.be.reverted;

    // Test dynamic guardian anti-bypass: rogue g1 is epoch-limited after cancel, while g2 initiates and gets epoch-invalidated when guardians change
    await expect(identityRegistry.connect(g1).initiateRecovery(identityId, newOwner.address)).to.be.reverted;
    const staleTx = await identityRegistry.connect(g2).initiateRecovery(identityId, newOwner.address);
    const staleId = parseEventArgs(await staleTx.wait(), identityRegistry, "RecoveryInitiated").recoveryId;
    await identityRegistry.connect(alice).configureRecovery([g2.address, g3.address], 2, 120);
    expect(await identityRegistry.getValidRecoveryApprovalCount(staleId)).to.equal(0n);

    // Real Emergency: Guardian freezes compromised account -> 2-of-2 recovery rotates owner & unfreezes cleanly!
    await identityRegistry.connect(guardian).setAccountFrozen(identityId, true);
    const recTx = await identityRegistry.connect(g2).initiateRecovery(identityId, newOwner.address);
    const recId = parseEventArgs(await recTx.wait(), identityRegistry, "RecoveryInitiated").recoveryId;

    // Timelock delay not elapsed -> revert
    await expect(identityRegistry.connect(relayer).executeRecovery(recId)).to.be.reverted;

    // Only 1-of-2 approval -> revert even after delay
    await time.increase(125);
    await expect(identityRegistry.connect(relayer).executeRecovery(recId)).to.be.reverted;

    // 2nd guardian approves -> executeRecovery succeeds!
    await identityRegistry.connect(g3).approveRecovery(recId);
    await identityRegistry.connect(relayer).executeRecovery(recId);

    const recovered = await identityRegistry.getIdentity(identityId);
    expect(recovered.owner).to.equal(newOwner.address);
    expect(recovered.frozen).to.equal(false);
    expect(await identityRegistry.getIdentityIdByOwner(alice.address)).to.equal(ethers.ZeroHash);
    expect(await identityRegistry.getIdentityIdByOwner(newOwner.address)).to.equal(identityId);
    // Old compromised session is permanently dead!
    expect((await sessionManager.verifySession(oldSessionId, domainHash)).active).to.equal(false);

    // Voluntary EIP-712 Key Rotation back to alice (requires newOwner consent signature)
    const rotNonce = await identityRegistry.nonces(alice.address);
    const rotDeadline = BigInt(await time.latest()) + 300n;
    const consentSig = await signRotateOwnerConsent(alice, chainId, await identityRegistry.getAddress(), {
      identityId,
      currentOwner: newOwner.address,
      newOwner: alice.address,
      nonce: rotNonce,
      deadline: rotDeadline,
    });
    await identityRegistry.connect(newOwner).rotateOwnerKey(alice.address, rotDeadline, consentSig);
    expect((await identityRegistry.getIdentity(identityId)).owner).to.equal(alice.address);
  });

  it("6. Full OIDC + OAuth 2.0 Integration Bridge & UUPS Upgradeability", async function () {
    const {
      chainId,
      admin,
      guardian,
      alice,
      attacker,
      scopeRegistry,
      tokenManager,
      authServer,
      identityRegistry,
      sessionManager,
      openidId,
      profileId,
      pubClientId,
    } = await deployFullStackFixture();

    await identityRegistry.connect(alice).registerIdentity("alice_oidc", ethers.ZeroHash, "ipfs://enc-oidc");
    const identityId = await identityRegistry.getIdentityIdByOwner(alice.address);
    await identityRegistry.connect(admin).setIdentityRoles(identityId, ROLE_USER | ROLE_OPERATOR);

    // Issue OAuth 2.0 Access Token with `openid` + `profile:read` via Auth Code + PKCE S256
    const verifier = crypto.randomBytes(48).toString("base64url");
    const challenge = "0x" + crypto.createHash("sha256").update(verifier).digest("hex");
    const cnfWallet = ethers.Wallet.createRandom();
    await ethers.provider.send("hardhat_setBalance", [cnfWallet.address, "0xde0b6b3a7640000"]);
    const connectedCnf = cnfWallet.connect(ethers.provider);

    const authTx = await authServer.connect(alice).authorize({
      clientId: pubClientId,
      cnfKey: cnfWallet.address,
      redirectUri: "https://sso.local/cb",
      codeChallenge: challenge,
      scopeIds: [openidId, profileId],
      stateHash: ethers.keccak256(ethers.toUtf8Bytes("oidc-state")),
    });
    const authCodeId = parseEventArgs(await authTx.wait(), authServer, "AuthorizationCodeIssued").authCodeId;

    const exTx = await authServer
      .connect(connectedCnf)
      .exchangeAuthorizationCode(authCodeId, verifier, "https://sso.local/cb");
    const accessTokenId = parseEventArgs(await exTx.wait(), authServer, "AuthorizationCodeExchanged").accessTokenId;

    // OIDC Bridge resolves verified claims from the OAuth 2.0 Access Token!
    const oidc = await sessionManager.getOidcClaimsForOAuthToken(accessTokenId);
    expect(oidc.active).to.equal(true);
    expect(oidc.owner).to.equal(alice.address);
    expect(oidc.handle).to.equal("alice_oidc");
    expect(oidc.roles).to.equal(ROLE_USER | ROLE_OPERATOR);
    expect(oidc.acr).to.equal("urn:besu:acr:aal2:oauth-dpop");

    // OPT-PERF-2: Single-RPC atomic verifyOAuthPopAndGetOidcClaims (valid + forged sig)
    const oauthPop = {
      tokenId: accessTokenId,
      targetResource: await sessionManager.getAddress(),
      targetSelector: "0x12345678",
      nonce: 42n,
      deadline: BigInt(await time.latest()) + 300n,
    };
    const oauthPopSig = await signPopAssertion(connectedCnf, chainId, await tokenManager.getAddress(), oauthPop);
    const [oauthAtomicOk, oauthAtomicClaims] = await sessionManager.verifyOAuthPopAndGetOidcClaims(oauthPop, oauthPopSig);
    expect(oauthAtomicOk).to.equal(true);
    expect(oauthAtomicClaims.active).to.equal(true);
    expect(oauthAtomicClaims.handle).to.equal("alice_oidc");
    const forgedOauthPopSig = await signPopAssertion(attacker, chainId, await tokenManager.getAddress(), oauthPop);
    const [forgedOauthOk] = await sessionManager.verifyOAuthPopAndGetOidcClaims(oauthPop, forgedOauthPopSig);
    expect(forgedOauthOk).to.equal(false);

    // Live Kill-Switch 1 (AUTH-SEC-3 & AUTH-SEC-8): Freezing user account immediately kills BOTH OIDC UserInfo AND OAuthTokenManager!
    await identityRegistry.connect(guardian).setAccountFrozen(identityId, true);
    expect((await sessionManager.getOidcClaimsForOAuthToken(accessTokenId)).active).to.equal(false);
    expect((await tokenManager.introspect(accessTokenId)).active).to.equal(false);
    expect((await tokenManager.verifyAccess(accessTokenId, cnfWallet.address, profileId)).active).to.equal(false);
    await identityRegistry.connect(admin).setAccountFrozen(identityId, false);
    // Pre-freeze token stays permanently dead even after unfreeze (`lastSecurityResetAt`)!
    expect((await tokenManager.introspect(accessTokenId)).active).to.equal(false);

    // Minting a fresh OAuth token AFTER unfreeze succeeds cleanly
    const verifier2 = crypto.randomBytes(48).toString("base64url");
    const challenge2 = "0x" + crypto.createHash("sha256").update(verifier2).digest("hex");
    const authTx2 = await authServer.connect(alice).authorize({
      clientId: pubClientId,
      cnfKey: cnfWallet.address,
      redirectUri: "https://sso.local/cb",
      codeChallenge: challenge2,
      scopeIds: [openidId, profileId],
      stateHash: ethers.keccak256(ethers.toUtf8Bytes("oidc-state-2")),
    });
    const authCodeId2 = parseEventArgs(await authTx2.wait(), authServer, "AuthorizationCodeIssued").authCodeId;
    const exTx2 = await authServer.connect(connectedCnf).exchangeAuthorizationCode(authCodeId2, verifier2, "https://sso.local/cb");
    const accessTokenId2 = parseEventArgs(await exTx2.wait(), authServer, "AuthorizationCodeExchanged").accessTokenId;
    expect((await sessionManager.getOidcClaimsForOAuthToken(accessTokenId2)).active).to.equal(true);

    // Live Kill-Switch 2: Deactivating `openid` scope globally immediately blocks OIDC UserInfo!
    await scopeRegistry.connect(admin).setScopeActive(openidId, false);
    expect((await sessionManager.getOidcClaimsForOAuthToken(accessTokenId2)).active).to.equal(false);
    await scopeRegistry.connect(admin).setScopeActive(openidId, true);
    expect((await sessionManager.getOidcClaimsForOAuthToken(accessTokenId2)).active).to.equal(true);

    // UUPS Upgradeability on OnChainSessionManager
    const V2Factory = await ethers.getContractFactory("OnChainSessionManagerV2Mock");
    const v2Impl = await V2Factory.deploy();
    await v2Impl.waitForDeployment();
    await expect(sessionManager.connect(attacker).upgradeToAndCall(await v2Impl.getAddress(), "0x")).to.be.reverted;
    await sessionManager.connect(admin).upgradeToAndCall(await v2Impl.getAddress(), "0x");
    expect(await sessionManager.contractVersion()).to.equal("2.0.0");
    // State preserved post-upgrade
    expect((await sessionManager.getOidcClaimsForOAuthToken(accessTokenId2)).handle).to.equal("alice_oidc");
  });

  it("7. Red-Team Regressions (AUTH-SEC-1, 2, 4, 7, 8, 9): Recovery Passkey Wipe, GDPR OIDC Block, Closed Registration & Anti-Spam", async function () {
    const {
      admin,
      guardian,
      alice,
      bob,
      g1,
      g2,
      newOwner,
      relayer,
      attacker,
      authServer,
      tokenManager,
      identityRegistry,
      sessionManager,
      openidId,
      profileId,
      pubClientId,
    } = await deployFullStackFixture();

    // AUTH-SEC-1: Reserved handles blocked for self-registration; closed mode blocks public registration
    await expect(identityRegistry.connect(attacker).registerIdentity("admin", ethers.ZeroHash, "")).to.be.reverted;
    await expect(identityRegistry.connect(attacker).registerIdentity("security", ethers.ZeroHash, "")).to.be.reverted;
    await identityRegistry.connect(admin).setOpenIdentityRegistration(false);
    await expect(identityRegistry.connect(alice).registerIdentity("alice_closed", ethers.ZeroHash, "")).to.be.reverted;
    // Admin can provision even reserved handles when openIdentityRegistration == false
    await identityRegistry.connect(admin).provisionIdentity(admin.address, "admin", ethers.ZeroHash, "", ROLE_ADMIN);
    await identityRegistry.connect(admin).setOpenIdentityRegistration(true);

    // AUTH-SEC-2 (CRITICAL): Backdoor Passkey planted before Social Recovery MUST be wiped atomically on executeRecovery!
    const backdoorPk = generatePasskeyKeyPair("sso.local");
    await identityRegistry
      .connect(alice)
      .registerIdentityWithPasskey(
        "alice_sec",
        ethers.ZeroHash,
        "",
        backdoorPk.credentialIdHash,
        backdoorPk.qx,
        backdoorPk.qy,
        backdoorPk.rpIdHash,
        "Attacker-Backdoor"
      );
    const aliceId = await identityRegistry.getIdentityIdByOwner(alice.address);
    await identityRegistry.connect(alice).setMfaRequired(true);
    await identityRegistry.connect(alice).configureRecovery([g1.address, g2.address], 2, 60);

    // Mint an OAuth token for Alice BEFORE recovery
    const ver = crypto.randomBytes(48).toString("base64url");
    const chal = "0x" + crypto.createHash("sha256").update(ver).digest("hex");
    const cnf = ethers.Wallet.createRandom();
    await ethers.provider.send("hardhat_setBalance", [cnf.address, "0xde0b6b3a7640000"]);
    const aTx = await authServer.connect(alice).authorize({
      clientId: pubClientId,
      cnfKey: cnf.address,
      redirectUri: "https://sso.local/cb",
      codeChallenge: chal,
      scopeIds: [openidId, profileId],
      stateHash: ethers.keccak256(ethers.toUtf8Bytes("sec-state")),
    });
    const codeId = parseEventArgs(await aTx.wait(), authServer, "AuthorizationCodeIssued").authCodeId;
    const eTx = await authServer.connect(cnf.connect(ethers.provider)).exchangeAuthorizationCode(codeId, ver, "https://sso.local/cb");
    const preRecoveryAt = parseEventArgs(await eTx.wait(), authServer, "AuthorizationCodeExchanged").accessTokenId;
    expect((await tokenManager.introspect(preRecoveryAt)).active).to.equal(true);

    // AUTH-SEC-9: Single guardian cannot initiate >1 recovery per epoch
    const rTx = await identityRegistry.connect(g1).initiateRecovery(aliceId, newOwner.address);
    const recId = parseEventArgs(await rTx.wait(), identityRegistry, "RecoveryInitiated").recoveryId;
    await expect(identityRegistry.connect(g1).initiateRecovery(aliceId, bob.address)).to.be.reverted;

    // Complete 2-of-2 recovery after delay
    await identityRegistry.connect(g2).approveRecovery(recId);
    await time.increase(65);
    await identityRegistry.connect(relayer).executeRecovery(recId);

    // Verify AUTH-SEC-2: Backdoor passkey was WIPED & MFA reset!
    const postRec = await identityRegistry.getIdentity(aliceId);
    expect(postRec.activePasskeyCount).to.equal(0n);
    expect(postRec.mfaRequired).to.equal(false);
    const domainHash = computeDomainHash("app.local");
    const nonce = await sessionManager.getLoginNonce(aliceId);
    const deadline = BigInt(await time.latest()) + 300n;
    const pkChal = await sessionManager.computeWebAuthnLoginChallenge(
      aliceId,
      backdoorPk.credentialIdHash,
      attacker.address,
      domainHash,
      ethers.ZeroHash,
      nonce,
      3600n,
      deadline
    );
    await expect(
      sessionManager.connect(attacker).loginWithPasskey({
        identityId: aliceId,
        credentialIdHash: backdoorPk.credentialIdHash,
        sessionKey: attacker.address,
        domainHash,
        deviceLabelHash: ethers.ZeroHash,
        ttl: 3600n,
        deadline,
        auth: buildWebAuthnAssertion(backdoorPk, pkChal),
      })
    ).to.be.reverted;

    // Verify AUTH-SEC-7: Pre-recovery OAuth token bound to old owner is IMMEDIATELY dead & prunable!
    expect((await tokenManager.introspect(preRecoveryAt)).active).to.equal(false);
    expect((await sessionManager.getOidcClaimsForOAuthToken(preRecoveryAt)).active).to.equal(false);
    await tokenManager.connect(relayer).pruneExpiredTokens([preRecoveryAt]);

    // AUTH-SEC-4: GDPR deactivateAccount() MUST kill prior OAuth/OIDC tokens (NO unregistered fallback bypass!)
    await identityRegistry.connect(bob).registerIdentity("bob_gdpr", ethers.ZeroHash, "");
    const verB = crypto.randomBytes(48).toString("base64url");
    const chalB = "0x" + crypto.createHash("sha256").update(verB).digest("hex");
    const aTxB = await authServer.connect(bob).authorize({
      clientId: pubClientId,
      cnfKey: cnf.address,
      redirectUri: "https://sso.local/cb",
      codeChallenge: chalB,
      scopeIds: [openidId, profileId],
      stateHash: ethers.keccak256(ethers.toUtf8Bytes("gdpr-state")),
    });
    const codeB = parseEventArgs(await aTxB.wait(), authServer, "AuthorizationCodeIssued").authCodeId;
    const eTxB = await authServer.connect(cnf.connect(ethers.provider)).exchangeAuthorizationCode(codeB, verB, "https://sso.local/cb");
    const bobAt = parseEventArgs(await eTxB.wait(), authServer, "AuthorizationCodeExchanged").accessTokenId;
    expect((await sessionManager.getOidcClaimsForOAuthToken(bobAt)).active).to.equal(true);

    await identityRegistry.connect(bob).deactivateAccount();
    expect((await tokenManager.introspect(bobAt)).active).to.equal(false);
    expect((await sessionManager.getOidcClaimsForOAuthToken(bobAt)).active).to.equal(false);

    // AUTH-SEC-8 + CONTRACT-SEC-1:
    // 1) An auth code issued BEFORE freeze MUST STILL be blocked at exchangeAuthorizationCode() (TokenManager defense-in-depth)
    // 2) Once frozen, NEW authorize() consent calls MUST fail fast immediately (zero orphan authCode storage!)
    const verPre = crypto.randomBytes(48).toString("base64url");
    const chalPre = "0x" + crypto.createHash("sha256").update(verPre).digest("hex");
    const aTxPre = await authServer.connect(newOwner).authorize({
      clientId: pubClientId,
      cnfKey: cnf.address,
      redirectUri: "https://sso.local/cb",
      codeChallenge: chalPre,
      scopeIds: [openidId],
      stateHash: ethers.keccak256(ethers.toUtf8Bytes("pre-freeze-state")),
    });
    const codePre = parseEventArgs(await aTxPre.wait(), authServer, "AuthorizationCodeIssued").authCodeId;

    await identityRegistry.connect(guardian).setAccountFrozen(aliceId, true);
    await expect(
      authServer.connect(cnf.connect(ethers.provider)).exchangeAuthorizationCode(codePre, verPre, "https://sso.local/cb")
    ).to.be.reverted;

    const verF = crypto.randomBytes(48).toString("base64url");
    const chalF = "0x" + crypto.createHash("sha256").update(verF).digest("hex");
    await expect(
      authServer.connect(newOwner).authorize({
        clientId: pubClientId,
        cnfKey: cnf.address,
        redirectUri: "https://sso.local/cb",
        codeChallenge: chalF,
        scopeIds: [openidId],
        stateHash: ethers.keccak256(ethers.toUtf8Bytes("frozen-state")),
      })
    ).to.be.reverted;

    // AUTH-SEC-9: Recovery request expires after executeAfter + 7 days
    const expTx = await identityRegistry.connect(g1).initiateRecovery(aliceId, attacker.address);
    const expId = parseEventArgs(await expTx.wait(), identityRegistry, "RecoveryInitiated").recoveryId;
    await identityRegistry.connect(g2).approveRecovery(expId);
    await time.increase(8 * 24 * 3600); // > 7 days expiry
    await expect(identityRegistry.connect(relayer).executeRecovery(expId)).to.be.reverted;
  });

  it("8. Security Audit & W3C Blockchain Standards Suite (AUDIT-SEC-1 Owner Freeze Reset, AUDIT-SEC-2 WebAuthn §7.2, Login Nonce Cancel, W3C DID Core v1.0 & VCDM v2.0)", async function () {
    const {
      chainId,
      alice,
      bob,
      relayer,
      attacker,
      authServer,
      tokenManager,
      identityRegistry,
      sessionManager,
      openidId,
      profileId,
      pubClientId,
    } = await deployFullStackFixture();

    const pk = generatePasskeyKeyPair("sso.local");
    await identityRegistry
      .connect(alice)
      .registerIdentityWithPasskey(
        "alice_w3c",
        ethers.keccak256(ethers.toUtf8Bytes("enc-meta")),
        "ipfs://w3c-profile",
        pk.credentialIdHash,
        pk.qx,
        pk.qy,
        pk.rpIdHash,
        "YubiKey-W3C"
      );
    const aliceId = await identityRegistry.getIdentityIdByOwner(alice.address);

    // 1) AUDIT-SEC-1: Owner SELF-FREEZES then SELF-UNFREEZES -> pre-freeze OAuth token MUST remain permanently dead!
    const ver = crypto.randomBytes(48).toString("base64url");
    const chal = "0x" + crypto.createHash("sha256").update(ver).digest("hex");
    const cnf = ethers.Wallet.createRandom();
    await ethers.provider.send("hardhat_setBalance", [cnf.address, "0xde0b6b3a7640000"]);
    const aTx = await authServer.connect(alice).authorize({
      clientId: pubClientId,
      cnfKey: cnf.address,
      redirectUri: "https://sso.local/cb",
      codeChallenge: chal,
      scopeIds: [openidId, profileId],
      stateHash: ethers.keccak256(ethers.toUtf8Bytes("owner-freeze-test")),
    });
    const codeId = parseEventArgs(await aTx.wait(), authServer, "AuthorizationCodeIssued").authCodeId;
    const eTx = await authServer.connect(cnf.connect(ethers.provider)).exchangeAuthorizationCode(codeId, ver, "https://sso.local/cb");
    const preOwnerFreezeAt = parseEventArgs(await eTx.wait(), authServer, "AuthorizationCodeExchanged").accessTokenId;
    expect((await tokenManager.introspect(preOwnerFreezeAt)).active).to.equal(true);

    // Alice self-freezes and then self-unfreezes
    await time.increase(2);
    await identityRegistry.connect(alice).setAccountFrozen(aliceId, true);
    expect((await tokenManager.introspect(preOwnerFreezeAt)).active).to.equal(false);
    await identityRegistry.connect(alice).setAccountFrozen(aliceId, false);
    // CRITICAL AUDIT-SEC-1 assertion: pre-freeze stolen token MUST NOT resurrect after owner unfreezes!
    expect((await tokenManager.introspect(preOwnerFreezeAt)).active).to.equal(false);
    expect((await sessionManager.getOidcClaimsForOAuthToken(preOwnerFreezeAt)).active).to.equal(false);

    // 2) AUDIT-SEC-2 / W3C WebAuthn Level 3 §7.2: Reject `crossOrigin:true` & non-HTTPS/non-loopback `origin`
    const domainHash = computeDomainHash("portal.sso.local");
    const pkNonce = await sessionManager.getLoginNonce(aliceId);
    const pkDeadline = BigInt(await time.latest()) + 300n;
    const pkChallenge = await sessionManager.computeWebAuthnLoginChallenge(
      aliceId,
      pk.credentialIdHash,
      bob.address,
      domainHash,
      ethers.ZeroHash,
      pkNonce,
      3600n,
      pkDeadline
    );

    // Attack A: Cross-origin iframe assertion (`"crossOrigin":true`) with valid P-256 signature -> BLOCKED!
    const crossOriginAuth = buildWebAuthnAssertion(pk, pkChallenge, { crossOrigin: true });
    await expect(
      sessionManager.connect(relayer).loginWithPasskey({
        identityId: aliceId,
        credentialIdHash: pk.credentialIdHash,
        sessionKey: bob.address,
        domainHash,
        deviceLabelHash: ethers.ZeroHash,
        ttl: 3600n,
        deadline: pkDeadline,
        auth: crossOriginAuth,
      })
    ).to.be.reverted;

    // Attack B: Plaintext non-loopback HTTP origin (`"origin":"http://sso.local"`) -> BLOCKED!
    const insecureOriginAuth = buildWebAuthnAssertion(pk, pkChallenge, { origin: "http://sso.local" });
    await expect(
      sessionManager.connect(relayer).loginWithPasskey({
        identityId: aliceId,
        credentialIdHash: pk.credentialIdHash,
        sessionKey: bob.address,
        domainHash,
        deviceLabelHash: ethers.ZeroHash,
        ttl: 3600n,
        deadline: pkDeadline,
        auth: insecureOriginAuth,
      })
    ).to.be.reverted;

    // Attack C: Oversized >1024-byte `clientDataJSON` DoS payload -> BLOCKED!
    const bloatedOriginAuth = buildWebAuthnAssertion(pk, pkChallenge, {
      origin: "https://sso.local/" + "a".repeat(1050),
    });
    await expect(
      sessionManager.connect(relayer).loginWithPasskey({
        identityId: aliceId,
        credentialIdHash: pk.credentialIdHash,
        sessionKey: bob.address,
        domainHash,
        deviceLabelHash: ethers.ZeroHash,
        ttl: 3600n,
        deadline: pkDeadline,
        auth: bloatedOriginAuth,
      })
    ).to.be.reverted;

    // Legitimate W3C WebAuthn assertion (`https://sso.local` + `crossOrigin:false`) succeeds!
    const validAuth = buildWebAuthnAssertion(pk, pkChallenge);
    await sessionManager.connect(relayer).loginWithPasskey({
      identityId: aliceId,
      credentialIdHash: pk.credentialIdHash,
      sessionKey: bob.address,
      domainHash,
      deviceLabelHash: ethers.ZeroHash,
      ttl: 3600n,
      deadline: pkDeadline,
      auth: validAuth,
    });

    // 3) AUDIT-SEC-4B: Emergency off-chain EIP-712 login nonce cancellation
    const sigNonce = await sessionManager.getLoginNonce(aliceId);
    const sigDeadline = BigInt(await time.latest()) + 300n;
    const leakedDeviceHash = computeDeviceLabelHash("Leaked-Offchain-Sig");
    const preSignedLogin = await signLoginWithSig(alice, chainId, await sessionManager.getAddress(), {
      identityId: aliceId,
      sessionKey: attacker.address,
      domainHash,
      deviceLabelHash: leakedDeviceHash,
      nonce: sigNonce,
      ttl: 3600n,
      deadline: sigDeadline,
    });
    await sessionManager.connect(alice).invalidateLoginNonce();
    await expect(
      sessionManager
        .connect(attacker)
        .loginWithSignature(
          {
            identityId: aliceId,
            sessionKey: attacker.address,
            domainHash,
            deviceLabelHash: leakedDeviceHash,
            ttl: 3600n,
            deadline: sigDeadline,
          },
          preSignedLogin
        )
    ).to.be.reverted;

    // 4) W3C DID Core v1.0 & W3C Verifiable Credentials Data Model v2.0
    const w3cClientMock = {
      provider: ethers.provider,
      identityRegistry,
      manifest: {
        network: { chainId: Number(chainId) },
        contracts: {
          OAuthAuthorizationServer: await authServer.getAddress(),
          OnChainIdentityRegistry: await identityRegistry.getAddress(),
          OnChainSessionManager: await sessionManager.getAddress(),
        },
      },
    } as unknown as OnChainOAuthClient;

    const didRes = await resolveDidDocument(
      w3cClientMock,
      `did:besu:${chainId}:handle:alice_w3c`,
      "https://oauth.besu.local"
    );
    expect(didRes.didDocument).to.not.equal(null);
    expect(didRes.didDocument!["@context"]).to.include("https://www.w3.org/ns/did/v1");
    expect(didRes.didDocumentMetadata.deactivated).to.equal(false);
    expect(didRes.didDocument!.verificationMethod!.length).to.equal(2); // secp256k1 CAIP-10 + P-256 Passkey JWK!
    expect(didRes.didDocument!.verificationMethod![0].blockchainAccountId).to.equal(
      `eip155:${chainId}:${ethers.getAddress(alice.address)}`
    );
    expect(didRes.didDocument!.verificationMethod![1].publicKeyJwk?.crv).to.equal("P-256");

    await identityRegistry.connect(bob).registerIdentity("bob_vc", ethers.ZeroHash, "");
    const vc = await issueOnChainVerifiableCredential(w3cClientMock, alice, {
      subjectAddress: bob.address,
      ttlSeconds: 3600,
    });
    expect(vc["@context"]).to.include("https://www.w3.org/ns/credentials/v2");

    const okCheck = await verifyOnChainVerifiableCredential(w3cClientMock, vc);
    expect(okCheck.verified).to.equal(true);

    // Tampering with subject roles invalidates EIP-712 proof
    const tamperedVc = { ...vc, credentialSubject: { ...vc.credentialSubject, roles: "999" } };
    const tamperedCheck = await verifyOnChainVerifiableCredential(w3cClientMock, tamperedVc);
    expect(tamperedCheck.verified).to.equal(false);
    expect(tamperedCheck.reason).to.equal("proof_signer_mismatch");

    // On-chain account deactivation IMMEDIATELY revokes the W3C Verifiable Credential AND marks DID deactivated:true!
    await identityRegistry.connect(bob).deactivateAccount();
    const revokedVcCheck = await verifyOnChainVerifiableCredential(w3cClientMock, vc);
    expect(revokedVcCheck.verified).to.equal(false);
    expect(revokedVcCheck.reason).to.equal("subject_revoked_or_frozen_on_chain");

    const bobDeactivatedDid = await resolveDidDocument(
      w3cClientMock,
      `did:besu:${chainId}:${bob.address.toLowerCase()}`
    );
    expect(bobDeactivatedDid.didDocumentMetadata.deactivated).to.equal(true);
  });
});
