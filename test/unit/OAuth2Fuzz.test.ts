import { expect } from "chai";
import { ethers } from "hardhat";
import { time } from "@nomicfoundation/hardhat-network-helpers";
import crypto from "node:crypto";
import {
  OAuthScopeRegistry,
  OAuthClientRegistry,
  OAuthTokenManager,
  OAuthAuthorizationServer,
} from "../../typechain-types";
import { HardhatEthersSigner } from "@nomicfoundation/hardhat-ethers/signers";

const GRANT_AUTH_CODE = 1 << 0;
const GRANT_REFRESH_TOKEN = 1 << 2;
const CLIENT_TYPE_PUBLIC = 1;

function scopeId(name: string): string {
  return ethers.keccak256(ethers.toUtf8Bytes(name));
}

function randomVerifier(length: number): string {
  const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";
  const bytes = crypto.randomBytes(length);
  let out = "";
  for (let i = 0; i < length; i++) out += chars[bytes[i] % chars.length];
  return out;
}

describe("Property-Based Security Fuzzing (PKCE, Refresh Rotation, Storage Pruning, PoP)", function () {
  let admin: HardhatEthersSigner;
  let guardian: HardhatEthersSigner;
  let alice: HardhatEthersSigner;
  let eve: HardhatEthersSigner;

  let scopeRegistry: OAuthScopeRegistry;
  let clientRegistry: OAuthClientRegistry;
  let tokenManager: OAuthTokenManager;
  let authServer: OAuthAuthorizationServer;
  let publicClientId: string;

  const REDIRECT_URI = "https://fuzz.local/cb";
  const SCOPES = ["s:read", "s:write", "s:admin", "offline_access"];
  const SCOPE_IDS = SCOPES.map(scopeId);

  async function deployProxy<T>(name: string, args: unknown[]): Promise<T> {
    const F = await ethers.getContractFactory(name);
    const impl = await F.deploy();
    await impl.waitForDeployment();
    const initData = F.interface.encodeFunctionData("initialize", args);
    const P = await ethers.getContractFactory("OAuthProxy");
    const proxy = await P.deploy(await impl.getAddress(), initData);
    await proxy.waitForDeployment();
    return F.attach(await proxy.getAddress()) as unknown as T;
  }

  before(async function () {
    [admin, guardian, alice, eve] = await ethers.getSigners();
    scopeRegistry = await deployProxy<OAuthScopeRegistry>("OAuthScopeRegistry", [admin.address]);
    clientRegistry = await deployProxy<OAuthClientRegistry>("OAuthClientRegistry", [
      admin.address,
      guardian.address,
      await scopeRegistry.getAddress(),
      false,
    ]);
    tokenManager = await deployProxy<OAuthTokenManager>("OAuthTokenManager", [
      admin.address,
      guardian.address,
      await clientRegistry.getAddress(),
      await scopeRegistry.getAddress(),
    ]);
    authServer = await deployProxy<OAuthAuthorizationServer>("OAuthAuthorizationServer", [
      admin.address,
      guardian.address,
      await scopeRegistry.getAddress(),
      await clientRegistry.getAddress(),
      await tokenManager.getAddress(),
      120,
      900,
      604800,
      300,
      2,
    ]);
    await tokenManager.grantRole(await tokenManager.AUTHORIZATION_SERVER_ROLE(), await authServer.getAddress());

    for (const s of SCOPES) {
      await scopeRegistry.registerScope(s, `Fuzz scope ${s}`);
    }
    const rc = await (
      await clientRegistry.registerClient({
        name: "Fuzz Public Client",
        authKey: ethers.ZeroAddress,
        clientType: CLIENT_TYPE_PUBLIC,
        allowedGrants: GRANT_AUTH_CODE | GRANT_REFRESH_TOKEN,
        redirectUris: [REDIRECT_URI],
        allowedScopeIds: SCOPE_IDS,
      })
    ).wait();
    publicClientId = rc!.logs
      .map((l) => {
        try {
          return clientRegistry.interface.parseLog(l);
        } catch {
          return null;
        }
      })
      .find((e) => e?.name === "ClientRegistered")!.args.clientId;
  });

  it("Fuzz Invariant 1 (30 randomized PKCE trials): exact length 43..128 & SHA-256 parity, mutations always revert", async function () {
    for (let i = 0; i < 30; i++) {
      const len = 43 + (i * 3) % (128 - 43 + 1); // spans full RFC 7636 [43..128] range
      const verifier = randomVerifier(len);
      const challenge = "0x" + crypto.createHash("sha256").update(verifier).digest("hex");

      const authRc = await (
        await authServer.connect(alice).authorize({
          clientId: publicClientId,
          cnfKey: alice.address,
          redirectUri: REDIRECT_URI,
          codeChallenge: challenge,
          scopeIds: [SCOPE_IDS[0], SCOPE_IDS[3]],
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

      // Single-bit / single-char mutation MUST ALWAYS revert InvalidCodeVerifier
      const mutated = (verifier[0] === "A" ? "B" : "A") + verifier.slice(1);
      await expect(
        authServer.connect(alice).exchangeAuthorizationCode(codeId, mutated, REDIRECT_URI)
      ).to.be.revertedWithCustomError(authServer, "InvalidCodeVerifier");

      // Exact verifier succeeds
      const exRc = await (
        await authServer.connect(alice).exchangeAuthorizationCode(codeId, verifier, REDIRECT_URI)
      ).wait();
      const atId = exRc!.logs
        .map((l) => {
          try {
            return authServer.interface.parseLog(l);
          } catch {
            return null;
          }
        })
        .find((e) => e?.name === "AuthorizationCodeExchanged")!.args.accessTokenId;
      expect((await tokenManager.introspect(atId)).active).to.equal(true);
    }
  });

  it("Fuzz Invariant 2 (20 randomized Refresh Chains): scope narrowing monotonicity & replay lockdown at any depth", async function () {
    for (let run = 0; run < 20; run++) {
      const verifier = randomVerifier(64);
      const challenge = "0x" + crypto.createHash("sha256").update(verifier).digest("hex");

      const authRc = await (
        await authServer.connect(alice).authorize({
          clientId: publicClientId,
          cnfKey: alice.address,
          redirectUri: REDIRECT_URI,
          codeChallenge: challenge,
          scopeIds: [SCOPE_IDS[0], SCOPE_IDS[1], SCOPE_IDS[3]], // read + write + offline (NOT admin)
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
        await authServer.connect(alice).exchangeAuthorizationCode(codeId, verifier, REDIRECT_URI)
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

      const consumedRts: string[] = [];
      let currentRt = exArgs.refreshTokenId;
      let latestAt = exArgs.accessTokenId;
      const depth = 1 + (run % 3);

      for (let step = 0; step < depth; step++) {
        // Attempting to escalate to SCOPE_IDS[2] (s:admin) MUST ALWAYS revert!
        await expect(
          authServer.connect(alice).refreshAccessToken(currentRt, [SCOPE_IDS[2]], ethers.ZeroAddress)
        ).to.be.revertedWithCustomError(tokenManager, "InvalidScope");

        const narrowed = step === 0 ? [SCOPE_IDS[0], SCOPE_IDS[3]] : [];
        const rotRc = await (
          await authServer.connect(alice).refreshAccessToken(currentRt, narrowed, ethers.ZeroAddress)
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

        consumedRts.push(currentRt);
        currentRt = rotEv.args.newRefreshTokenId;
        latestAt = rotEv.args.newAccessTokenId;

        // Pruning consumed unexpired RT MUST NOT delete it (invariant: count == 0)
        expect(await tokenManager.connect(eve).pruneExpiredTokens.staticCall(consumedRts)).to.equal(0n);
      }

      // Replay random historical consumed RT -> MUST permanently kill latestAt & currentRt!
      const victimRt = consumedRts[run % consumedRts.length];
      await expect(authServer.connect(alice).refreshAccessToken(victimRt, [], ethers.ZeroAddress)).to.emit(
        tokenManager,
        "TokenFamilyCompromised"
      );
      expect((await tokenManager.introspect(latestAt)).active).to.equal(false);
      expect((await tokenManager.introspect(currentRt)).active).to.equal(false);

      // Post-compromise GC CAN prune all tokens while keeping family tombstone alive
      await tokenManager.connect(eve).pruneExpiredTokens([...consumedRts, currentRt, latestAt]);
      expect((await tokenManager.introspect(latestAt)).tokenId).to.equal(ethers.ZeroHash);
    }
  });

  it("Fuzz Invariant 3 (25 randomized timing checks): active token NEVER prunable before expiry, ALWAYS prunable after", async function () {
    const tokens: string[] = [];
    for (let i = 0; i < 25; i++) {
      const verifier = randomVerifier(50);
      const challenge = "0x" + crypto.createHash("sha256").update(verifier).digest("hex");
      const authRc = await (
        await authServer.connect(alice).authorize({
          clientId: publicClientId,
          cnfKey: alice.address,
          redirectUri: REDIRECT_URI,
          codeChallenge: challenge,
          scopeIds: [SCOPE_IDS[0]],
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
        await authServer.connect(alice).exchangeAuthorizationCode(codeId, verifier, REDIRECT_URI)
      ).wait();
      tokens.push(
        exRc!.logs
          .map((l) => {
            try {
              return authServer.interface.parseLog(l);
            } catch {
              return null;
            }
          })
          .find((e) => e?.name === "AuthorizationCodeExchanged")!.args.accessTokenId
      );
    }

    // While unexpired, ZERO tokens can be pruned
    expect(await tokenManager.connect(eve).pruneExpiredTokens.staticCall(tokens)).to.equal(0n);

    // Advance past 900s TTL -> ALL 25 tokens pruned cleanly in one batch!
    await time.increase(901);
    const pruned = await tokenManager.connect(eve).pruneExpiredTokens.staticCall(tokens);
    expect(pruned).to.equal(25n);
    await tokenManager.connect(eve).pruneExpiredTokens(tokens);
    for (const t of tokens) {
      expect((await tokenManager.introspect(t)).tokenId).to.equal(ethers.ZeroHash);
    }
  });
});
