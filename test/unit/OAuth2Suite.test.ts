import { expect } from "chai";
import { ethers } from "hardhat";
import { time } from "@nomicfoundation/hardhat-network-helpers";
import crypto from "node:crypto";
import {
  OAuthScopeRegistry,
  OAuthClientRegistry,
  OAuthTokenManager,
  OAuthAuthorizationServer,
  SampleResourceVault,
  OAuthMultisig,
  OAuthTimelock,
} from "../../typechain-types";
import { HardhatEthersSigner } from "@nomicfoundation/hardhat-ethers/signers";

const GRANT_AUTH_CODE = 1 << 0;
const GRANT_CLIENT_CREDENTIALS = 1 << 1;
const GRANT_REFRESH_TOKEN = 1 << 2;
const GRANT_DEVICE_CODE = 1 << 3;
const ALL_GRANTS =
  GRANT_AUTH_CODE | GRANT_CLIENT_CREDENTIALS | GRANT_REFRESH_TOKEN | GRANT_DEVICE_CODE;

const CLIENT_TYPE_CONFIDENTIAL = 0;
const CLIENT_TYPE_PUBLIC = 1;

function scopeId(name: string): string {
  return ethers.keccak256(ethers.toUtf8Bytes(name));
}

function scopesHash(scopeIds: string[]): string {
  return ethers.solidityPackedKeccak256(["bytes32[]"], [scopeIds]);
}

function generatePkce(): { verifier: string; challenge: string } {
  const verifier = crypto.randomBytes(48).toString("base64url");
  const challenge = "0x" + crypto.createHash("sha256").update(verifier).digest("hex");
  return { verifier, challenge };
}

function generateDeviceUserCode(): string {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const raw = crypto.randomBytes(12);
  let p1 = "", p2 = "", p3 = "";
  for (let i = 0; i < 4; i++) p1 += alphabet[raw[i] & 0x1f];
  for (let i = 4; i < 8; i++) p2 += alphabet[raw[i] & 0x1f];
  for (let i = 8; i < 12; i++) p3 += alphabet[raw[i] & 0x1f];
  return `${p1}-${p2}-${p3}`;
}

describe("Production 100% On-Chain OAuth 2.0 Suite (UUPS + Multisig + Timelock + Privacy + GC)", function () {
  let deployer: HardhatEthersSigner;
  let gov1: HardhatEthersSigner;
  let gov2: HardhatEthersSigner;
  let gov3: HardhatEthersSigner;
  let guardian: HardhatEthersSigner;
  let alice: HardhatEthersSigner;
  let bob: HardhatEthersSigner;
  let confClientKey: HardhatEthersSigner;
  let eve: HardhatEthersSigner;
  let relayer: HardhatEthersSigner;

  let multisig: OAuthMultisig;
  let timelock: OAuthTimelock;
  let scopeRegistry: OAuthScopeRegistry;
  let clientRegistry: OAuthClientRegistry;
  let tokenManager: OAuthTokenManager;
  let authServer: OAuthAuthorizationServer;
  let vault: SampleResourceVault;

  let authServerImplAddr: string;
  let confClientId: string;
  let publicClientId: string;

  const TIMELOCK_DELAY = 3600n; // 1 hour governance delay
  const REDIRECT_URI = "https://dapp.local/oauth/callback";
  const SCOPE_PROFILE_READ = scopeId("profile:read");
  const SCOPE_VAULT_READ = scopeId("vault:read");
  const SCOPE_VAULT_WRITE = scopeId("vault:write");
  const SCOPE_OFFLINE_ACCESS = scopeId("offline_access");
  const SCOPE_SERVICE_METRICS = scopeId("service:metrics");

  async function executeViaGovernance(target: string, calldata: string, saltTag: string) {
    const salt = ethers.keccak256(ethers.toUtf8Bytes(saltTag));
    const scheduleData = timelock.interface.encodeFunctionData("schedule", [
      target,
      0n,
      calldata,
      ethers.ZeroHash,
      salt,
      TIMELOCK_DELAY,
    ]);
    const executeData = timelock.interface.encodeFunctionData("execute", [
      target,
      0n,
      calldata,
      ethers.ZeroHash,
      salt,
    ]);

    // 2-of-3 Multisig schedules on Timelock
    const subTx1 = await multisig.connect(gov1).submitTransaction(await timelock.getAddress(), 0n, scheduleData);
    const txId1 = (await subTx1.wait())!.logs
      .map((l) => {
        try {
          return multisig.interface.parseLog(l);
        } catch {
          return null;
        }
      })
      .find((e) => e?.name === "TransactionSubmitted")!.args.txId;
    await multisig.connect(gov2).confirmTransaction(txId1);
    await multisig.connect(gov1).executeTransaction(txId1);

    // Advance past Timelock minDelay
    await time.increase(Number(TIMELOCK_DELAY) + 1);

    // 2-of-3 Multisig executes on Timelock
    const subTx2 = await multisig.connect(gov1).submitTransaction(await timelock.getAddress(), 0n, executeData);
    const txId2 = (await subTx2.wait())!.logs
      .map((l) => {
        try {
          return multisig.interface.parseLog(l);
        } catch {
          return null;
        }
      })
      .find((e) => e?.name === "TransactionSubmitted")!.args.txId;
    await multisig.connect(gov3).confirmTransaction(txId2);
    await multisig.connect(gov2).executeTransaction(txId2);
  }

  async function deployUupsProxy<T>(factoryName: string, initArgs: unknown[]): Promise<{ proxy: T; implAddr: string }> {
    const Factory = await ethers.getContractFactory(factoryName);
    const impl = await Factory.deploy();
    await impl.waitForDeployment();
    const implAddr = await impl.getAddress();
    const initData = Factory.interface.encodeFunctionData("initialize", initArgs);
    const ProxyFactory = await ethers.getContractFactory("OAuthProxy");
    const proxy = await ProxyFactory.deploy(implAddr, initData);
    await proxy.waitForDeployment();
    const attached = Factory.attach(await proxy.getAddress()) as unknown as T;
    return { proxy: attached, implAddr };
  }

  beforeEach(async function () {
    [deployer, gov1, gov2, gov3, guardian, alice, bob, confClientKey, eve, relayer] =
      await ethers.getSigners();

    // 1. Deploy 2-of-3 Multisig & Self-Administered Timelock
    const MultisigFactory = await ethers.getContractFactory("OAuthMultisig");
    multisig = (await MultisigFactory.deploy(
      [gov1.address, gov2.address, gov3.address],
      2
    )) as unknown as OAuthMultisig;

    const TimelockFactory = await ethers.getContractFactory("OAuthTimelock");
    timelock = (await TimelockFactory.deploy(
      TIMELOCK_DELAY,
      [await multisig.getAddress()],
      [await multisig.getAddress()],
      ethers.ZeroAddress // self-administered: NO EOA admin backdoor!
    )) as unknown as OAuthTimelock;
    const timelockAddr = await timelock.getAddress();

    // 2. Deploy UUPS Proxies with temporary bootstrap deployer admin (renounced immediately after seeding)
    const sr = await deployUupsProxy<OAuthScopeRegistry>("OAuthScopeRegistry", [deployer.address]);
    scopeRegistry = sr.proxy;

    // Production default: openRegistration = false!
    const cr = await deployUupsProxy<OAuthClientRegistry>("OAuthClientRegistry", [
      deployer.address,
      guardian.address,
      await scopeRegistry.getAddress(),
      false,
    ]);
    clientRegistry = cr.proxy;

    const tm = await deployUupsProxy<OAuthTokenManager>("OAuthTokenManager", [
      deployer.address,
      guardian.address,
      await clientRegistry.getAddress(),
      await scopeRegistry.getAddress(),
    ]);
    tokenManager = tm.proxy;

    const asRes = await deployUupsProxy<OAuthAuthorizationServer>("OAuthAuthorizationServer", [
      deployer.address,
      guardian.address,
      await scopeRegistry.getAddress(),
      await clientRegistry.getAddress(),
      await tokenManager.getAddress(),
      120,
      900,
      604800,
      300,
      5,
    ]);
    authServer = asRes.proxy;
    authServerImplAddr = asRes.implAddr;

    await tokenManager
      .connect(deployer)
      .grantRole(await tokenManager.AUTHORIZATION_SERVER_ROLE(), await authServer.getAddress());

    const VaultFactory = await ethers.getContractFactory("SampleResourceVault");
    vault = (await VaultFactory.deploy(await tokenManager.getAddress())) as unknown as SampleResourceVault;

    // 3. Seed canonical scopes & vetted clients before transferring governance to Timelock
    await scopeRegistry.connect(deployer).registerScope("profile:read", "Read encrypted profile commitment");
    await scopeRegistry.connect(deployer).registerScope("vault:read", "Read encrypted vault entries");
    await scopeRegistry.connect(deployer).registerScope("vault:write", "Append encrypted vault entries");
    await scopeRegistry.connect(deployer).registerScope("offline_access", "Issue rotatable refresh tokens");
    await scopeRegistry.connect(deployer).registerScope("service:metrics", "Record M2M service metrics");

    const confRc = await (
      await clientRegistry.connect(deployer).registerClient({
        name: "Confidential Web & M2M App",
        authKey: confClientKey.address,
        clientType: CLIENT_TYPE_CONFIDENTIAL,
        allowedGrants: ALL_GRANTS,
        redirectUris: [REDIRECT_URI],
        allowedScopeIds: [
          SCOPE_PROFILE_READ,
          SCOPE_VAULT_READ,
          SCOPE_VAULT_WRITE,
          SCOPE_OFFLINE_ACCESS,
          SCOPE_SERVICE_METRICS,
        ],
      })
    ).wait();
    confClientId = confRc!.logs
      .map((l) => {
        try {
          return clientRegistry.interface.parseLog(l);
        } catch {
          return null;
        }
      })
      .find((e) => e?.name === "ClientRegistered")!.args.clientId;

    const pubRc = await (
      await clientRegistry.connect(deployer).registerClient({
        name: "Public CLI & IoT Device",
        authKey: ethers.ZeroAddress,
        clientType: CLIENT_TYPE_PUBLIC,
        allowedGrants: GRANT_AUTH_CODE | GRANT_REFRESH_TOKEN | GRANT_DEVICE_CODE,
        redirectUris: [REDIRECT_URI],
        allowedScopeIds: [
          SCOPE_PROFILE_READ,
          SCOPE_VAULT_READ,
          SCOPE_VAULT_WRITE,
          SCOPE_OFFLINE_ACCESS,
        ],
      })
    ).wait();
    publicClientId = pubRc!.logs
      .map((l) => {
        try {
          return clientRegistry.interface.parseLog(l);
        } catch {
          return null;
        }
      })
      .find((e) => e?.name === "ClientRegistered")!.args.clientId;

    // 4. Transfer ALL governance roles to OAuthTimelock and RENOUNCE deployer EOA roles (zero backdoor!)
    const DEFAULT_ADMIN = await scopeRegistry.DEFAULT_ADMIN_ROLE();
    const UPGRADER = await scopeRegistry.UPGRADER_ROLE();

    for (const [contract, extraRoles] of [
      [scopeRegistry, [await scopeRegistry.SCOPE_ADMIN_ROLE()]],
      [clientRegistry, [await clientRegistry.CLIENT_ADMIN_ROLE()]],
      [tokenManager, [await tokenManager.REVOKER_ROLE()]],
      [authServer, [await authServer.SERVER_ADMIN_ROLE()]],
    ] as const) {
      await contract.connect(deployer).grantRole(DEFAULT_ADMIN, timelockAddr);
      await contract.connect(deployer).grantRole(UPGRADER, timelockAddr);
      for (const r of extraRoles) {
        await contract.connect(deployer).grantRole(r, timelockAddr);
        await contract.connect(deployer).renounceRole(r, deployer.address);
      }
      await contract.connect(deployer).renounceRole(UPGRADER, deployer.address);
      await contract.connect(deployer).renounceRole(DEFAULT_ADMIN, deployer.address);
    }

    // 5. Seed Alice's Privacy-Preserving Encrypted Commitment (NO plaintext PII on-chain!)
    const profileHash = ethers.keccak256(ethers.toUtf8Bytes("encrypted-alice-profile-v1"));
    await vault.connect(alice).setProfileCommitment(profileHash, "ipfs://bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi");
    const entryHash = ethers.keccak256(ethers.toUtf8Bytes("aes256gcm-genesis-entry"));
    await vault.connect(alice).addOwnEncryptedEntry(entryHash, ethers.toUtf8Bytes("enc:v1:iv:ciphertext0"));
  });

  // ──────────────────────────────────────────────────────────────────────────
  // 1. Governance, UUPS Upgradeability & Emergency Guardian
  // ──────────────────────────────────────────────────────────────────────────
  describe("Governance (Multisig + Timelock), UUPS Upgradeability & Emergency Guardian", function () {
    it("removes all deployer EOA admin rights, disables implementation init, and enforces openRegistration=false", async function () {
      const DEFAULT_ADMIN = await authServer.DEFAULT_ADMIN_ROLE();
      expect(await authServer.hasRole(DEFAULT_ADMIN, deployer.address)).to.equal(false);
      expect(await authServer.hasRole(DEFAULT_ADMIN, await timelock.getAddress())).to.equal(true);
      expect(await clientRegistry.openRegistration()).to.equal(false);

      // Zero-gas spam protection: unvetted caller cannot register clients
      await expect(
        clientRegistry.connect(eve).registerClient({
          name: "Spam Client",
          authKey: eve.address,
          clientType: CLIENT_TYPE_CONFIDENTIAL,
          allowedGrants: GRANT_CLIENT_CREDENTIALS,
          redirectUris: [],
          allowedScopeIds: [SCOPE_SERVICE_METRICS],
        })
      ).to.be.revertedWithCustomError(clientRegistry, "UnauthorizedCaller");

      // Implementation contract itself cannot be initialized (prevents UUPS hijack)
      const impl = await ethers.getContractAt("OAuthAuthorizationServer", authServerImplAddr);
      await expect(
        impl.initialize(
          eve.address,
          eve.address,
          await scopeRegistry.getAddress(),
          await clientRegistry.getAddress(),
          await tokenManager.getAddress(),
          120,
          900,
          604800,
          300,
          5
        )
      ).to.be.revertedWithCustomError(impl, "InvalidInitialization");
    });

    it("enforces 2-of-3 Multisig + Timelock delay for UUPS upgrade and preserves state across V1 -> V2", async function () {
      const V2Factory = await ethers.getContractFactory("OAuthAuthorizationServerV2Mock");
      const v2Impl = await V2Factory.deploy();
      await v2Impl.waitForDeployment();

      // Direct upgrade by deployer or eve MUST revert
      await expect(
        authServer.connect(deployer).upgradeToAndCall(await v2Impl.getAddress(), "0x")
      ).to.be.revertedWithCustomError(authServer, "AccessControlUnauthorizedAccount");

      // Issue a live token set (with 7-day Refresh Token) BEFORE upgrade
      const pkce = generatePkce();
      const authRc = await (
        await authServer.connect(alice).authorize({
          clientId: confClientId,
          cnfKey: confClientKey.address,
          redirectUri: REDIRECT_URI,
          codeChallenge: pkce.challenge,
          scopeIds: [SCOPE_PROFILE_READ, SCOPE_OFFLINE_ACCESS],
          stateHash: ethers.ZeroHash,
        })
      ).wait();
      const codeId = authRc!.logs
        .map((l) => {
          try {
            return authServer.interface.parseLog(l);
          } catch {
            return null;
          }
        })
        .find((e) => e?.name === "AuthorizationCodeIssued")!.args.authCodeId;
      const exRc = await (
        await authServer.connect(confClientKey).exchangeAuthorizationCode(codeId, pkce.verifier, REDIRECT_URI)
      ).wait();
      const exArgs = exRc!.logs
        .map((l) => {
          try {
            return authServer.interface.parseLog(l);
          } catch {
            return null;
          }
        })
        .find((e) => e?.name === "AuthorizationCodeExchanged")!.args;
      const preUpgradeRt = exArgs.refreshTokenId;

      // 1-of-3 multisig confirmation CANNOT execute
      const upgradeCalldata = authServer.interface.encodeFunctionData("upgradeToAndCall", [
        await v2Impl.getAddress(),
        "0x",
      ]);
      const schedData = timelock.interface.encodeFunctionData("schedule", [
        await authServer.getAddress(),
        0n,
        upgradeCalldata,
        ethers.ZeroHash,
        ethers.keccak256(ethers.toUtf8Bytes("premature-test")),
        TIMELOCK_DELAY,
      ]);
      const subRc = await (
        await multisig.connect(gov1).submitTransaction(await timelock.getAddress(), 0n, schedData)
      ).wait();
      const txId = subRc!.logs
        .map((l) => {
          try {
            return multisig.interface.parseLog(l);
          } catch {
            return null;
          }
        })
        .find((e) => e?.name === "TransactionSubmitted")!.args.txId;
      await expect(multisig.connect(gov1).executeTransaction(txId)).to.be.revertedWithCustomError(
        multisig,
        "InsufficientConfirmations"
      );

      // Full 2-of-3 Multisig -> Timelock upgrade succeeds!
      expect((await authServer.getServerMetadata()).protocolVersion).to.equal("2.1.0");
      await executeViaGovernance(await authServer.getAddress(), upgradeCalldata, "uups-upgrade-v2");
      expect((await authServer.getServerMetadata()).protocolVersion).to.equal("2.2.0-upgraded");

      // State & pre-upgrade Refresh Token survive V1 -> V2 seamlessly (even after 1h timelock delay)
      expect((await tokenManager.introspect(preUpgradeRt)).active).to.equal(true);
      await expect(authServer.connect(confClientKey).refreshAccessToken(preUpgradeRt, [], ethers.ZeroAddress)).to.emit(
        tokenManager,
        "RefreshTokenRotated"
      );
    });

    it("allows Guardian immediate emergency pause & client kill-switch, but requires Timelock to unpause", async function () {
      // Guardian immediately pauses without waiting for Timelock!
      await authServer.connect(guardian).pause();
      const pkce = generatePkce();
      await expect(
        authServer.connect(alice).authorize({
          clientId: confClientId,
          cnfKey: confClientKey.address,
          redirectUri: REDIRECT_URI,
          codeChallenge: pkce.challenge,
          scopeIds: [SCOPE_PROFILE_READ],
          stateHash: ethers.ZeroHash,
        })
      ).to.be.revertedWithCustomError(authServer, "EnforcedPause");

      // Guardian CANNOT unpause (must go through Multisig + Timelock)
      await expect(authServer.connect(guardian).unpause()).to.be.revertedWithCustomError(
        authServer,
        "AccessControlUnauthorizedAccount"
      );

      // Governance unpauses after Timelock
      const unpauseData = authServer.interface.encodeFunctionData("unpause");
      await executeViaGovernance(await authServer.getAddress(), unpauseData, "unpause-after-incident");

      // Guardian can deactivate compromised client immediately, cannot reactivate
      await clientRegistry.connect(guardian).setClientActive(confClientId, false);
      expect(await clientRegistry.isClientActive(confClientId)).to.equal(false);
      await expect(clientRegistry.connect(guardian).setClientActive(confClientId, true)).to.be.revertedWithCustomError(
        clientRegistry,
        "UnauthorizedCaller"
      );
    });
  });

  // ──────────────────────────────────────────────────────────────────────────
  // 2. Grant 1 + Privacy-Preserving GDPR Vault + Relayed EIP-712 PoP
  // ──────────────────────────────────────────────────────────────────────────
  describe("Grant 1 + Privacy-Preserving Encrypted Vault & GDPR Right-to-Erasure", function () {
    it("accesses encrypted commitments via OAuth + EIP-712 PoP and supports GDPR eraseOwnData()", async function () {
      const { verifier, challenge } = generatePkce();
      const ephemeralWallet = ethers.Wallet.createRandom().connect(ethers.provider);
      await deployer.sendTransaction({ to: ephemeralWallet.address, value: ethers.parseEther("1") });

      const scopeIds = [SCOPE_PROFILE_READ, SCOPE_VAULT_READ, SCOPE_VAULT_WRITE];
      const stateHash = ethers.keccak256(ethers.toUtf8Bytes("gdpr-state"));
      const deadline = BigInt((await time.latest()) + 300);
      const nonce = await authServer.nonces(alice.address);
      const network = await ethers.provider.getNetwork();

      const sig = await alice.signTypedData(
        {
          name: "OnChainOAuth2",
          version: "1",
          chainId: network.chainId,
          verifyingContract: await authServer.getAddress(),
        },
        {
          AuthorizeConsent: [
            { name: "subject", type: "address" },
            { name: "clientId", type: "bytes32" },
            { name: "cnfKey", type: "address" },
            { name: "redirectUriHash", type: "bytes32" },
            { name: "codeChallenge", type: "bytes32" },
            { name: "scopesHash", type: "bytes32" },
            { name: "stateHash", type: "bytes32" },
            { name: "nonce", type: "uint256" },
            { name: "deadline", type: "uint64" },
          ],
        },
        {
          subject: alice.address,
          clientId: publicClientId,
          cnfKey: ephemeralWallet.address,
          redirectUriHash: ethers.keccak256(ethers.toUtf8Bytes(REDIRECT_URI)),
          codeChallenge: challenge,
          scopesHash: scopesHash(scopeIds),
          stateHash,
          nonce,
          deadline,
        }
      );

      const authRc = await (
        await authServer.connect(relayer).authorizeWithSig(
          {
            subject: alice.address,
            clientId: publicClientId,
            cnfKey: ephemeralWallet.address,
            redirectUri: REDIRECT_URI,
            codeChallenge: challenge,
            scopeIds,
            stateHash,
            deadline,
          },
          sig
        )
      ).wait();
      const authCodeId = authRc!.logs
        .map((l) => {
          try {
            return authServer.interface.parseLog(l);
          } catch {
            return null;
          }
        })
        .find((e) => e?.name === "AuthorizationCodeIssued")!.args.authCodeId;

      const exRc = await (
        await authServer.connect(ephemeralWallet).exchangeAuthorizationCode(authCodeId, verifier, REDIRECT_URI)
      ).wait();
      const accessTokenId = exRc!.logs
        .map((l) => {
          try {
            return authServer.interface.parseLog(l);
          } catch {
            return null;
          }
        })
        .find((e) => e?.name === "AuthorizationCodeExchanged")!.args.accessTokenId;

      // Read encrypted profile commitment
      const [subject, profile] = await vault.connect(ephemeralWallet).getProfileWithOAuth(accessTokenId);
      expect(subject).to.equal(alice.address);
      expect(profile.exists).to.equal(true);
      expect(profile.encryptedUri).to.match(/^ipfs:\/\//);

      // Relayed EIP-712 PoP encrypted write
      const pop = {
        tokenId: accessTokenId,
        targetResource: await vault.getAddress(),
        targetSelector: vault.interface.getFunction("appendEncryptedEntryWithPop").selector,
        nonce: 77n,
        deadline: BigInt((await time.latest()) + 120),
      };
      const popSig = await ephemeralWallet.signTypedData(
        {
          name: "OnChainOAuth2TokenManager",
          version: "1",
          chainId: network.chainId,
          verifyingContract: await tokenManager.getAddress(),
        },
        {
          PopAssertion: [
            { name: "tokenId", type: "bytes32" },
            { name: "targetResource", type: "address" },
            { name: "targetSelector", type: "bytes4" },
            { name: "nonce", type: "uint256" },
            { name: "deadline", type: "uint64" },
          ],
        },
        pop
      );
      const cipherHash = ethers.keccak256(ethers.toUtf8Bytes("cipher-2"));
      await vault
        .connect(relayer)
        .appendEncryptedEntryWithPop(pop, popSig, cipherHash, ethers.toUtf8Bytes("enc:v1:iv:ciphertext2"));

      const [, entriesBefore] = await vault.connect(ephemeralWallet).getEntriesWithOAuth(accessTokenId);
      expect(entriesBefore.length).to.equal(2);

      // GDPR Right-to-Erasure: Alice erases all active on-chain commitments & encrypted payloads
      await expect(vault.connect(alice).eraseOwnData()).to.emit(vault, "UserDataErased");
      const [, profileAfter] = await vault.connect(ephemeralWallet).getProfileWithOAuth(accessTokenId);
      const [, entriesAfter] = await vault.connect(ephemeralWallet).getEntriesWithOAuth(accessTokenId);
      expect(profileAfter.exists).to.equal(false);
      expect(entriesAfter.length).to.equal(0);
    });
  });

  // ──────────────────────────────────────────────────────────────────────────
  // 3. Front-Run-Proof & Privacy-Hardened Device Authorization Grant (RFC 8628)
  // ──────────────────────────────────────────────────────────────────────────
  describe("Grant 4: Front-Run-Proof 1-Block Commit-Reveal Device Grant (RFC 8628)", function () {
    it("emits ONLY domain-separated 60-bit userCodeHash, blocks front-running & phishing, and clears lookup", async function () {
      const deviceWallet = ethers.Wallet.createRandom().connect(ethers.provider);
      await deployer.sendTransaction({ to: deviceWallet.address, value: ethers.parseEther("1") });

      const userCode = generateDeviceUserCode();
      const userCodeHash = await authServer.computeDeviceUserCodeHash(publicClientId, userCode);
      const requestedScopes = [SCOPE_PROFILE_READ, SCOPE_OFFLINE_ACCESS];
      const expectedScopesHash = scopesHash(requestedScopes);

      const reqRc = await (
        await authServer
          .connect(deviceWallet)
          .requestDeviceCode(publicClientId, requestedScopes, deviceWallet.address, userCodeHash)
      ).wait();

      const reqEv = reqRc!.logs
        .map((l) => {
          try {
            return authServer.interface.parseLog(l);
          } catch {
            return null;
          }
        })
        .find((e) => e?.name === "DeviceCodeRequested")!;
      expect(reqEv.args.userCodeHash).to.equal(userCodeHash);
      expect(reqEv.args.length).to.equal(4);

      const salt = ethers.hexlify(crypto.randomBytes(32));

      // SEC-4 Attack 1: Front-runner Eve has NO prior-block commitment -> BLOCKED!
      await expect(
        authServer.connect(eve).revealDeviceDecision(userCode, publicClientId, expectedScopesHash, salt, false)
      ).to.be.revertedWithCustomError(authServer, "InvalidRequest");

      // SEC-4 Attack 2: Phishing (mismatched scopes committed & revealed) -> BLOCKED!
      const badScopesHash = scopesHash([SCOPE_PROFILE_READ]);
      const badCommit = await authServer.computeDeviceDecisionCommitment(
        alice.address,
        userCodeHash,
        publicClientId,
        badScopesHash,
        salt,
        true
      );
      await authServer.connect(alice).commitDeviceDecision(badCommit);
      // Hardhat automine advances 1 block on next tx
      await expect(
        authServer.connect(alice).revealDeviceDecision(userCode, publicClientId, badScopesHash, salt, true)
      ).to.be.revertedWithCustomError(authServer, "InvalidRequest");

      // Legitimate 1-block Commit-Reveal succeeds and immediately clears userCode lookup!
      const goodSalt = ethers.hexlify(crypto.randomBytes(32));
      const goodCommit = await authServer.computeDeviceDecisionCommitment(
        alice.address,
        userCodeHash,
        publicClientId,
        expectedScopesHash,
        goodSalt,
        true
      );
      await authServer.connect(alice).commitDeviceDecision(goodCommit);
      await authServer.connect(alice).revealDeviceDecision(userCode, publicClientId, expectedScopesHash, goodSalt, true);
      expect(await authServer.getDeviceCodeByUserCode(publicClientId, userCode)).to.equal(ethers.ZeroHash);

      const exRc = await (await authServer.connect(deviceWallet).exchangeDeviceCode(reqEv.args.deviceCode)).wait();
      const exEv = exRc!.logs
        .map((l) => {
          try {
            return authServer.interface.parseLog(l);
          } catch {
            return null;
          }
        })
        .find((e) => e?.name === "DeviceCodeExchanged")!;
      expect((await tokenManager.introspect(exEv.args.accessTokenId)).active).to.equal(true);
    });
  });

  // ──────────────────────────────────────────────────────────────────────────
  // 4. Permissionless Storage Pruning (GC) & RFC 9700 Security Preservation
  // ──────────────────────────────────────────────────────────────────────────
  describe("On-Chain Storage Pruning (GC) Without Weakening Security Invariants", function () {
    it("prunes expired/used auth codes, device codes, and expired tokens while protecting active tokens & consumed RTs", async function () {
      const pkce = generatePkce();
      const authRc = await (
        await authServer.connect(alice).authorize({
          clientId: confClientId,
          cnfKey: confClientKey.address,
          redirectUri: REDIRECT_URI,
          codeChallenge: pkce.challenge,
          scopeIds: [SCOPE_PROFILE_READ, SCOPE_OFFLINE_ACCESS],
          stateHash: ethers.ZeroHash,
        })
      ).wait();
      const authCodeId = authRc!.logs
        .map((l) => {
          try {
            return authServer.interface.parseLog(l);
          } catch {
            return null;
          }
        })
        .find((e) => e?.name === "AuthorizationCodeIssued")!.args.authCodeId;

      // Unused & unexpired authCode CANNOT be pruned
      expect(await authServer.connect(eve).pruneExpiredAuthCodes.staticCall([authCodeId])).to.equal(0n);

      // Exchange authCode -> marks authCode used, mints AT_1 and RT_1
      const exRc = await (
        await authServer.connect(confClientKey).exchangeAuthorizationCode(authCodeId, pkce.verifier, REDIRECT_URI)
      ).wait();
      const exEv = exRc!.logs
        .map((l) => {
          try {
            return authServer.interface.parseLog(l);
          } catch {
            return null;
          }
        })
        .find((e) => e?.name === "AuthorizationCodeExchanged")!;
      const at1 = exEv.args.accessTokenId;
      const rt1 = exEv.args.refreshTokenId;

      // Used authCode CAN be pruned permissionlessly!
      await expect(authServer.connect(eve).pruneExpiredAuthCodes([authCodeId]))
        .to.emit(authServer, "ExpiredAuthCodesPruned")
        .withArgs(1n, eve.address);
      await expect(authServer.getAuthorizationCode(authCodeId)).to.be.revertedWithCustomError(authServer, "NotFound");

      // Active AT_1 and RT_1 CANNOT be pruned!
      expect(await tokenManager.connect(eve).pruneExpiredTokens.staticCall([at1, rt1])).to.equal(0n);

      // Rotate RT_1 -> RT_1 becomes consumed (unexpired). Pruning MUST NOT delete RT_1 so reuse detection stays live!
      const rotRc = await (
        await authServer.connect(confClientKey).refreshAccessToken(rt1, [], ethers.ZeroAddress)
      ).wait();
      const rotEv = rotRc!.logs
        .map((l) => {
          try {
            return tokenManager.interface.parseLog(l);
          } catch {
            return null;
          }
        })
        .find((e) => e?.name === "RefreshTokenRotated")!;
      const at2 = rotEv.args.newAccessTokenId;
      const familyId = rotEv.args.familyId;

      expect(await tokenManager.connect(eve).pruneExpiredTokens.staticCall([rt1])).to.equal(0n);

      // Trigger reuse breach on RT_1 -> family is locked down!
      await expect(authServer.connect(confClientKey).refreshAccessToken(rt1, [], ethers.ZeroAddress)).to.emit(
        tokenManager,
        "TokenFamilyCompromised"
      );

      // Now that the family is dead, AT_1, AT_2, RT_1 can ALL be pruned cleanly while `isFamilyRevoked` tombstone persists!
      await expect(tokenManager.connect(eve).pruneExpiredTokens([at1, at2, rt1]))
        .to.emit(tokenManager, "TokensPruned")
        .withArgs(3n, eve.address);
      expect(await tokenManager.isFamilyRevoked(familyId)).to.equal(true);
      expect((await tokenManager.introspect(at2)).tokenId).to.equal(ethers.ZeroHash);
    });

    it("prunes expired device codes and clears orphaned userCode hashes", async function () {
      const userCode = generateDeviceUserCode();
      const userCodeHash = await authServer.computeDeviceUserCodeHash(confClientId, userCode);
      const reqRc = await (
        await authServer
          .connect(confClientKey)
          .requestDeviceCode(confClientId, [SCOPE_PROFILE_READ], confClientKey.address, userCodeHash)
      ).wait();
      const deviceCode = reqRc!.logs
        .map((l) => {
          try {
            return authServer.interface.parseLog(l);
          } catch {
            return null;
          }
        })
        .find((e) => e?.name === "DeviceCodeRequested")!.args.deviceCode;

      await time.increase(301);
      await expect(authServer.connect(eve).pruneExpiredDeviceCodes([deviceCode]))
        .to.emit(authServer, "ExpiredDeviceCodesPruned")
        .withArgs(1n, eve.address);
      expect(await authServer.getDeviceCodeByUserCode(confClientId, userCode)).to.equal(ethers.ZeroHash);
      await expect(authServer.getDeviceAuthorization(deviceCode)).to.be.revertedWithCustomError(
        authServer,
        "NotFound"
      );
    });
  });

  // ──────────────────────────────────────────────────────────────────────────
  // 5. Grant 2 (M2M) & Core Security Checks
  // ──────────────────────────────────────────────────────────────────────────
  describe("Grant 2 (M2M) & RFC 7009 Epoch Bulk Revocation", function () {
    it("issues M2M token, writes service metric, and supports instant O(1) epoch revocation", async function () {
      const tx = await authServer
        .connect(confClientKey)
        .issueClientCredentialsToken(confClientId, [SCOPE_SERVICE_METRICS], confClientKey.address);
      const m2mTokenId = (await tx.wait())!.logs
        .map((l) => {
          try {
            return authServer.interface.parseLog(l);
          } catch {
            return null;
          }
        })
        .find((e) => e?.name === "ClientCredentialsTokenIssued")!.args.accessTokenId;

      await vault.connect(confClientKey).recordServiceMetric(m2mTokenId, "prod_qbft_latency_ms", 2000n);
      expect((await vault.getServiceMetrics()).length).to.equal(1);

      // Guardian can emergency-revoke all tokens of compromised client in O(1)
      await tokenManager.connect(guardian).revokeAllClientTokens(confClientId);
      expect((await tokenManager.introspect(m2mTokenId)).active).to.equal(false);
      // Third-pass fix: epoch-revoked tokens are immediately reclaimable by Storage GC!
      await expect(tokenManager.connect(eve).pruneExpiredTokens([m2mTokenId]))
        .to.emit(tokenManager, "TokensPruned")
        .withArgs(1n, eve.address);
      expect((await tokenManager.introspect(m2mTokenId)).tokenId).to.equal(ethers.ZeroHash);
    });
  });

  // ──────────────────────────────────────────────────────────────────────────
  // 6. Red-Team Attack Resistance Matrix
  // ──────────────────────────────────────────────────────────────────────────
  describe("Red-Team Attack Resistance Matrix", function () {
    it("blocks PKCE mismatch, mempool front-running, code replay, stolen token, scope escalation, and observer RT griefing", async function () {
      const pkce = generatePkce();
      const authRc = await (
        await authServer.connect(alice).authorize({
          clientId: confClientId,
          cnfKey: confClientKey.address,
          redirectUri: REDIRECT_URI,
          codeChallenge: pkce.challenge,
          scopeIds: [SCOPE_PROFILE_READ, SCOPE_OFFLINE_ACCESS],
          stateHash: ethers.ZeroHash,
        })
      ).wait();
      const authCodeId = authRc!.logs
        .map((l) => {
          try {
            return authServer.interface.parseLog(l);
          } catch {
            return null;
          }
        })
        .find((e) => e?.name === "AuthorizationCodeIssued")!.args.authCodeId;

      // 1. Mempool front-running by Eve (even knowing valid codeVerifier!)
      await expect(
        authServer.connect(eve).exchangeAuthorizationCode(authCodeId, pkce.verifier, REDIRECT_URI)
      ).to.be.revertedWithCustomError(authServer, "UnauthorizedCaller");

      // 2. PKCE mismatch
      await expect(
        authServer
          .connect(confClientKey)
          .exchangeAuthorizationCode(authCodeId, "wrong-verifier-longer-than-43-characters-9999999", REDIRECT_URI)
      ).to.be.revertedWithCustomError(authServer, "InvalidCodeVerifier");

      // 3. Redirect URI mismatch
      await expect(
        authServer.connect(confClientKey).exchangeAuthorizationCode(authCodeId, pkce.verifier, "https://evil.attacker/cb")
      ).to.be.revertedWithCustomError(authServer, "InvalidRedirectUri");

      // Legitimate exchange
      const exRc = await (
        await authServer.connect(confClientKey).exchangeAuthorizationCode(authCodeId, pkce.verifier, REDIRECT_URI)
      ).wait();
      const exEv = exRc!.logs
        .map((l) => {
          try {
            return authServer.interface.parseLog(l);
          } catch {
            return null;
          }
        })
        .find((e) => e?.name === "AuthorizationCodeExchanged")!;
      const at1 = exEv.args.accessTokenId;
      const rt1 = exEv.args.refreshTokenId;

      // 4. Auth code replay
      await expect(
        authServer.connect(confClientKey).exchangeAuthorizationCode(authCodeId, pkce.verifier, REDIRECT_URI)
      ).to.be.revertedWithCustomError(authServer, "InvalidGrant");

      // 5. Stolen token copied from chain storage by Eve -> BLOCKED by Sender-Constrained PoP
      await expect(vault.connect(eve).getProfileWithOAuth(at1)).to.be.revertedWithCustomError(vault, "InvalidToken");

      // 6. Insufficient scope (`profile:read` tries `vault:write`)
      await expect(
        vault
          .connect(confClientKey)
          .appendEncryptedEntryWithOAuth(at1, ethers.keccak256(ethers.toUtf8Bytes("x")), ethers.toUtf8Bytes("enc"))
      ).to.be.revertedWithCustomError(vault, "InsufficientScope");

      // 7. Refresh scope escalation (`vault:write` not originally granted)
      await expect(
        authServer.connect(confClientKey).refreshAccessToken(rt1, [SCOPE_VAULT_WRITE], ethers.ZeroAddress)
      ).to.be.revertedWithCustomError(tokenManager, "InvalidScope");

      // 8. Unauthenticated observer (Eve) cannot grief-revoke family by replaying consumed RT
      const rotRc = await (
        await authServer.connect(confClientKey).refreshAccessToken(rt1, [], ethers.ZeroAddress)
      ).wait();
      const rotEv = rotRc!.logs
        .map((l) => {
          try {
            return tokenManager.interface.parseLog(l);
          } catch {
            return null;
          }
        })
        .find((e) => e?.name === "RefreshTokenRotated")!;
      await expect(
        authServer.connect(eve).refreshAccessToken(rt1, [], ethers.ZeroAddress)
      ).to.be.revertedWithCustomError(tokenManager, "UnauthorizedCaller");
      expect(await tokenManager.isFamilyRevoked(rotEv.args.familyId)).to.equal(false);
      expect((await tokenManager.introspect(rotEv.args.newAccessTokenId)).active).to.equal(true);
    });

    it("SEC-1 & SEC-2 Regression: global/client scope revocation IMMEDIATELY blocks active tokens AND empty-array refresh rotation", async function () {
      const pkce = generatePkce();
      const authRc = await (
        await authServer.connect(alice).authorize({
          clientId: confClientId,
          cnfKey: confClientKey.address,
          redirectUri: REDIRECT_URI,
          codeChallenge: pkce.challenge,
          scopeIds: [SCOPE_PROFILE_READ, SCOPE_OFFLINE_ACCESS],
          stateHash: ethers.ZeroHash,
        })
      ).wait();
      const codeId = authRc!.logs
        .map((l) => {
          try {
            return authServer.interface.parseLog(l);
          } catch {
            return null;
          }
        })
        .find((e) => e?.name === "AuthorizationCodeIssued")!.args.authCodeId;
      const exRc = await (
        await authServer.connect(confClientKey).exchangeAuthorizationCode(codeId, pkce.verifier, REDIRECT_URI)
      ).wait();
      const exEv = exRc!.logs
        .map((l) => {
          try {
            return authServer.interface.parseLog(l);
          } catch {
            return null;
          }
        })
        .find((e) => e?.name === "AuthorizationCodeExchanged")!;
      const at1 = exEv.args.accessTokenId;
      const rt1 = exEv.args.refreshTokenId;

      // Active token works before scope kill-switch
      await vault.connect(confClientKey).getProfileWithOAuth(at1);

      // Governance disables SCOPE_PROFILE_READ globally
      const disableScopeData = scopeRegistry.interface.encodeFunctionData("setScopeActive", [SCOPE_PROFILE_READ, false]);
      await executeViaGovernance(await scopeRegistry.getAddress(), disableScopeData, "kill-scope-profile-read");

      // SEC-2: Active token is IMMEDIATELY blocked on verifyAccess, hasScope, AND off-chain RFC 7662 introspect!
      const [activeNow] = await tokenManager.verifyAccess(at1, confClientKey.address, SCOPE_PROFILE_READ);
      expect(activeNow).to.equal(false);
      expect(await tokenManager.hasScope(at1, SCOPE_PROFILE_READ)).to.equal(false);
      const introAfterKill = await tokenManager.introspect(at1);
      expect(introAfterKill.scopeIds).to.not.include(SCOPE_PROFILE_READ);

      // SEC-1: Refreshing with EMPTY scope array (`[]`) MUST NOT bypass deactivated scope!
      await expect(
        authServer.connect(confClientKey).refreshAccessToken(rt1, [], ethers.ZeroAddress)
      ).to.be.revertedWithCustomError(tokenManager, "InvalidScope");
    });

    it("SEC-3 Regression: removing a compromised Multisig owner IMMEDIATELY invalidates their prior pending confirmations", async function () {
      const dummyTarget = await scopeRegistry.getAddress();
      const dummyData = scopeRegistry.interface.encodeFunctionData("setScopeActive", [SCOPE_SERVICE_METRICS, false]);

      // gov1 submits tx0 (1/2); gov2 confirms tx0 (2/2 — ready to execute)
      const subRc = await (await multisig.connect(gov1).submitTransaction(dummyTarget, 0n, dummyData)).wait();
      const tx0 = subRc!.logs
        .map((l) => {
          try {
            return multisig.interface.parseLog(l);
          } catch {
            return null;
          }
        })
        .find((e) => e?.name === "TransactionSubmitted")!.args.txId;
      await multisig.connect(gov2).confirmTransaction(tx0);
      expect(await multisig.getValidConfirmationCount(tx0)).to.equal(2n);

      // gov1 + gov3 remove compromised gov2 via self-call BEFORE tx0 is executed
      const removeData = multisig.interface.encodeFunctionData("removeOwner", [gov2.address, 2n]);
      const remSubRc = await (
        await multisig.connect(gov1).submitTransaction(await multisig.getAddress(), 0n, removeData)
      ).wait();
      const remTxId = remSubRc!.logs
        .map((l) => {
          try {
            return multisig.interface.parseLog(l);
          } catch {
            return null;
          }
        })
        .find((e) => e?.name === "TransactionSubmitted")!.args.txId;
      await multisig.connect(gov3).confirmTransaction(remTxId);
      await multisig.connect(gov1).executeTransaction(remTxId);

      // gov2's previous approval on tx0 is IMMEDIATELY invalidated (validCount drops 2 -> 1)!
      expect(await multisig.getValidConfirmationCount(tx0)).to.equal(1n);
      await expect(multisig.connect(gov1).executeTransaction(tx0)).to.be.revertedWithCustomError(
        multisig,
        "InsufficientConfirmations"
      );
    });

    it("SEC-5 & SEC-6 Regression: blocks PUBLIC rotateAuthKey and serves bounded paginated views", async function () {
      // Governance cannot rotateAuthKey on PUBLIC client
      const badRotate = clientRegistry.interface.encodeFunctionData("rotateAuthKey", [publicClientId, eve.address]);
      const salt = ethers.keccak256(ethers.toUtf8Bytes("pub-rotate-fail"));
      const schedData = timelock.interface.encodeFunctionData("schedule", [
        await clientRegistry.getAddress(),
        0n,
        badRotate,
        ethers.ZeroHash,
        salt,
        TIMELOCK_DELAY,
      ]);
      const execData = timelock.interface.encodeFunctionData("execute", [
        await clientRegistry.getAddress(),
        0n,
        badRotate,
        ethers.ZeroHash,
        salt,
      ]);
      const sRc = await (await multisig.connect(gov1).submitTransaction(await timelock.getAddress(), 0n, schedData)).wait();
      const sId = sRc!.logs.map((l) => { try { return multisig.interface.parseLog(l); } catch { return null; } }).find((e) => e?.name === "TransactionSubmitted")!.args.txId;
      await multisig.connect(gov2).confirmTransaction(sId);
      await multisig.connect(gov1).executeTransaction(sId);
      await time.increase(Number(TIMELOCK_DELAY) + 1);

      const eRc = await (await multisig.connect(gov1).submitTransaction(await timelock.getAddress(), 0n, execData)).wait();
      const eId = eRc!.logs.map((l) => { try { return multisig.interface.parseLog(l); } catch { return null; } }).find((e) => e?.name === "TransactionSubmitted")!.args.txId;
      await multisig.connect(gov2).confirmTransaction(eId);
      await expect(multisig.connect(gov1).executeTransaction(eId)).to.be.revertedWithCustomError(
        multisig,
        "ExecutionFailed"
      );

      // Pagination views return exact slices and enforce MAX_PAGE_SIZE
      expect(await scopeRegistry.getScopeCount()).to.equal(5n);
      const scopePage = await scopeRegistry.getScopeIdsPaginated(1, 2);
      expect(scopePage.length).to.equal(2);
      expect(await clientRegistry.getClientCount()).to.equal(2n);
      const clientPage = await clientRegistry.getClientIdsPaginated(0, 1);
      expect(clientPage.length).to.equal(1);
      await expect(scopeRegistry.getScopeIdsPaginated(0, 101)).to.be.revertedWithCustomError(
        scopeRegistry,
        "LimitExceeded"
      );
    });

    it("AUDIT-SEC-3 & AUDIT-SEC-4 Regression: blocks unsafe/fragment redirectUris, cancels off-chain consent nonces, and bounds metrics history", async function () {
      // Enable open registration via governance temporarily to test _validateRedirectUri directly
      const openRegData = clientRegistry.interface.encodeFunctionData("setOpenRegistration", [true]);
      await executeViaGovernance(await clientRegistry.getAddress(), openRegData, "audit-open-reg");

      const allowedScopes = [SCOPE_PROFILE_READ];
      // Rejects XSS scheme (`javascript:`), non-loopback HTTP, and RFC 6749 §3.1.2 `#` fragments
      await expect(
        clientRegistry.connect(bob).registerClient({
          name: "BadXSS",
          authKey: ethers.ZeroAddress,
          clientType: CLIENT_TYPE_PUBLIC,
          allowedGrants: GRANT_AUTH_CODE,
          redirectUris: ["javascript:alert(1)"],
          allowedScopeIds: allowedScopes,
        })
      ).to.be.revertedWithCustomError(clientRegistry, "InvalidRequest");

      await expect(
        clientRegistry.connect(bob).registerClient({
          name: "BadHttp",
          authKey: ethers.ZeroAddress,
          clientType: CLIENT_TYPE_PUBLIC,
          allowedGrants: GRANT_AUTH_CODE,
          redirectUris: ["http://evil.attacker.com/cb"],
          allowedScopeIds: allowedScopes,
        })
      ).to.be.revertedWithCustomError(clientRegistry, "InvalidRequest");

      await expect(
        clientRegistry.connect(bob).registerClient({
          name: "BadFrag",
          authKey: ethers.ZeroAddress,
          clientType: CLIENT_TYPE_PUBLIC,
          allowedGrants: GRANT_AUTH_CODE,
          redirectUris: ["https://app.example.com/cb#leak"],
          allowedScopeIds: allowedScopes,
        })
      ).to.be.revertedWithCustomError(clientRegistry, "InvalidRequest");

      // Allows RFC 8252 loopback HTTP (`http://localhost` & `http://127.0.0.1`) and standard HTTPS
      await clientRegistry.connect(bob).registerClient({
        name: "GoodLoopback",
        authKey: ethers.ZeroAddress,
        clientType: CLIENT_TYPE_PUBLIC,
        allowedGrants: GRANT_AUTH_CODE,
        redirectUris: ["http://localhost:3000/callback", "http://127.0.0.1:8080/cb", "https://app.example.com/cb"],
        allowedScopeIds: allowedScopes,
      });

      // AUDIT-SEC-4B: Emergency off-chain EIP-712 consent nonce cancellation
      const nonceBefore = await authServer.nonces(alice.address);
      await authServer.connect(alice).invalidateConsentNonce();
      expect(await authServer.nonces(alice.address)).to.equal(nonceBefore + 1n);

      // AUDIT-SEC-4A: Telemetry ring buffer cap is active
      expect(await vault.MAX_SERVICE_METRICS_HISTORY()).to.equal(1000n);
    });
  });
});
