import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { ethers, Contract, JsonRpcProvider, Wallet, Signer, TransactionReceipt } from "ethers";
import { signAuthorizeConsent, signPopAssertion, PopAssertionMessage } from "./eip712";

export interface DeploymentManifest {
  deployedAt: string;
  deployMode: string;
  securityProfile: {
    upgradeablePattern: string;
    governance: string;
    deployerAdminRenounced: boolean;
    openRegistration: boolean;
    p2pNodePermissioning: boolean;
    rpcAdminApiDisabled: boolean;
    zeroPiiOnChain: boolean;
    privateKeysEmbedded: boolean;
    blockchainAuthLayer?: string;
  };
  network: {
    name: string;
    chainId: number;
    rpcUrl: string;
    wsUrl: string;
    blockPeriodSeconds: number;
    consensus: string;
    zeroGas: boolean;
  };
  validators: Array<{ name: string; address: string; ip: string; enode: string }>;
  governance: {
    OAuthMultisig: string;
    OAuthTimelock: string;
    multisigOwners: string[];
    multisigThreshold: number;
    timelockMinDelaySeconds: number;
    guardianAddress: string;
  };
  contracts: {
    OAuthScopeRegistry: string;
    OAuthClientRegistry: string;
    OAuthTokenManager: string;
    OAuthAuthorizationServer: string;
    SampleResourceVault: string;
    OnChainIdentityRegistry: string;
    OnChainSessionManager: string;
    BesuDidVcRegistry?: string;
  };
  implementations: {
    OAuthScopeRegistry: string;
    OAuthClientRegistry: string;
    OAuthTokenManager: string;
    OAuthAuthorizationServer: string;
    OnChainIdentityRegistry: string;
    OnChainSessionManager: string;
    BesuDidVcRegistry?: string;
  };
  abis: {
    OAuthMultisig: ethers.InterfaceAbi;
    OAuthTimelock: ethers.InterfaceAbi;
    OAuthScopeRegistry: ethers.InterfaceAbi;
    OAuthClientRegistry: ethers.InterfaceAbi;
    OAuthTokenManager: ethers.InterfaceAbi;
    OAuthAuthorizationServer: ethers.InterfaceAbi;
    SampleResourceVault: ethers.InterfaceAbi;
    OnChainIdentityRegistry: ethers.InterfaceAbi;
    OnChainSessionManager: ethers.InterfaceAbi;
    BesuDidVcRegistry?: ethers.InterfaceAbi;
  };
  scopes: Record<string, { name: string; scopeId: string; description: string }>;
  clients: {
    confidential?: {
      clientId: string;
      name: string;
      clientType: string;
      authKey: string;
      redirectUri: string;
    };
    publicDevice?: {
      clientId: string;
      name: string;
      clientType: string;
      redirectUri: string;
    };
  };
}

export const TX_OPTS = { gasPrice: 0n };

export function computeScopeId(scopeName: string): string {
  return ethers.keccak256(ethers.toUtf8Bytes(scopeName));
}

export function computeScopesHash(scopes: string[]): string {
  return ethers.solidityPackedKeccak256(["bytes32[]"], [scopes.map(computeScopeId)]);
}

export function generatePkcePair(): { codeVerifier: string; codeChallenge: string } {
  const codeVerifier = crypto.randomBytes(48).toString("base64url");
  const codeChallenge = "0x" + crypto.createHash("sha256").update(codeVerifier).digest("hex");
  return { codeVerifier, codeChallenge };
}

/**
 * Generates an RFC 8628 §6.1 unambiguous 12-char user code (`XXXX-XXXX-XXXX`, 60-bit entropy)
 * immune to offline GPU brute-force within the 300s TTL.
 */
export function generateDeviceUserCode(): string {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const raw = crypto.randomBytes(12);
  let p1 = "";
  let p2 = "";
  let p3 = "";
  for (let i = 0; i < 4; i++) p1 += alphabet[raw[i] & 0x1f];
  for (let i = 4; i < 8; i++) p2 += alphabet[raw[i] & 0x1f];
  for (let i = 8; i < 12; i++) p3 += alphabet[raw[i] & 0x1f];
  return `${p1}-${p2}-${p3}`;
}

export function computeDeviceUserCodeHash(
  chainId: number | bigint,
  authServerAddress: string,
  clientId: string,
  userCode: string
): string {
  return ethers.solidityPackedKeccak256(
    ["uint256", "address", "bytes32", "string"],
    [BigInt(chainId), authServerAddress, clientId, userCode]
  );
}

export function computeDeviceDecisionCommitment(
  subject: string,
  userCodeHash: string,
  expectedClientId: string,
  expectedScopesHash: string,
  salt: string,
  approve: boolean
): string {
  return ethers.solidityPackedKeccak256(
    ["address", "bytes32", "bytes32", "bytes32", "bytes32", "bool"],
    [subject, userCodeHash, expectedClientId, expectedScopesHash, salt, approve]
  );
}

export function encryptVaultPayload(plaintext: string, keyBytes?: Buffer): {
  contentHash: string;
  encryptedPayload: string;
} {
  const key = keyBytes ?? crypto.createHash("sha256").update("local-client-vault-key").digest();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const enc = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  const combined = Buffer.concat([iv, tag, enc]);
  const contentHash = ethers.keccak256(ethers.toUtf8Bytes(plaintext));
  return { contentHash, encryptedPayload: "0x" + combined.toString("hex") };
}

export function loadDeploymentManifest(manifestPath?: string): DeploymentManifest {
  const resolved =
    manifestPath ?? path.resolve(__dirname, "..", "..", "deployments", "besu-qbft.json");
  if (!fs.existsSync(resolved)) {
    throw new Error(
      `Deployment manifest not found at ${resolved}. Run './scripts/bootstrap.sh' first.`
    );
  }
  return JSON.parse(fs.readFileSync(resolved, "utf8")) as DeploymentManifest;
}

export function findEvent(
  receipt: TransactionReceipt | null,
  contract: Contract,
  eventName: string
): ethers.LogDescription {
  if (!receipt) throw new Error(`Missing transaction receipt when searching for event ${eventName}`);
  for (const log of receipt.logs) {
    try {
      const parsed = contract.interface.parseLog(log);
      if (parsed && parsed.name === eventName) return parsed;
    } catch {
      // ignore logs from other contracts
    }
  }
  throw new Error(`Event '${eventName}' not found in tx ${receipt.hash}`);
}

/**
 * Pure JSON-RPC Production On-Chain OAuth 2.0 SDK — ZERO centralized database, ZERO embedded secrets.
 */
export class OnChainOAuthClient {
  public readonly manifest: DeploymentManifest;
  public readonly provider: JsonRpcProvider;
  public readonly multisig: Contract;
  public readonly timelock: Contract;
  public readonly scopeRegistry: Contract;
  public readonly clientRegistry: Contract;
  public readonly tokenManager: Contract;
  public readonly authServer: Contract;
  public readonly resourceVault: Contract;
  public readonly identityRegistry: Contract;
  public readonly sessionManager: Contract;
  public readonly didVcRegistry?: Contract;

  constructor(manifest?: DeploymentManifest, rpcUrlOverride?: string) {
    this.manifest = manifest ?? loadDeploymentManifest();
    const rpcUrl = rpcUrlOverride ?? process.env.BESU_RPC_URL ?? this.manifest.network.rpcUrl;
    // PERF-OPT-3: Enable native ethers v6 JSON-RPC micro-batching (<= 32 calls within 2ms stall window)
    this.provider = new JsonRpcProvider(rpcUrl, this.manifest.network.chainId, {
      staticNetwork: true,
      batchMaxCount: 32,
      batchStallTime: 2,
    });
    this.multisig = new Contract(
      this.manifest.governance.OAuthMultisig,
      this.manifest.abis.OAuthMultisig,
      this.provider
    );
    this.timelock = new Contract(
      this.manifest.governance.OAuthTimelock,
      this.manifest.abis.OAuthTimelock,
      this.provider
    );
    this.scopeRegistry = new Contract(
      this.manifest.contracts.OAuthScopeRegistry,
      this.manifest.abis.OAuthScopeRegistry,
      this.provider
    );
    this.clientRegistry = new Contract(
      this.manifest.contracts.OAuthClientRegistry,
      this.manifest.abis.OAuthClientRegistry,
      this.provider
    );
    this.tokenManager = new Contract(
      this.manifest.contracts.OAuthTokenManager,
      this.manifest.abis.OAuthTokenManager,
      this.provider
    );
    this.authServer = new Contract(
      this.manifest.contracts.OAuthAuthorizationServer,
      this.manifest.abis.OAuthAuthorizationServer,
      this.provider
    );
    this.resourceVault = new Contract(
      this.manifest.contracts.SampleResourceVault,
      this.manifest.abis.SampleResourceVault,
      this.provider
    );
    this.identityRegistry = new Contract(
      this.manifest.contracts.OnChainIdentityRegistry,
      this.manifest.abis.OnChainIdentityRegistry,
      this.provider
    );
    this.sessionManager = new Contract(
      this.manifest.contracts.OnChainSessionManager,
      this.manifest.abis.OnChainSessionManager,
      this.provider
    );
    if (this.manifest.contracts.BesuDidVcRegistry && this.manifest.abis.BesuDidVcRegistry) {
      this.didVcRegistry = new Contract(
        this.manifest.contracts.BesuDidVcRegistry,
        this.manifest.abis.BesuDidVcRegistry,
        this.provider
      );
    }
  }

  wallet(privateKey: string): Wallet {
    return new Wallet(privateKey, this.provider);
  }

  async getNetworkHealth(): Promise<{
    chainId: number;
    blockNumber: number;
    peerCount: number;
    validators: string[];
  }> {
    const [chainHex, blockHex, peerHex, validators] = await Promise.all([
      this.provider.send("eth_chainId", []),
      this.provider.send("eth_blockNumber", []),
      this.provider.send("net_peerCount", []),
      this.provider.send("qbft_getValidatorsByBlockNumber", ["latest"]),
    ]);
    return {
      chainId: Number.parseInt(chainHex, 16),
      blockNumber: Number.parseInt(blockHex, 16),
      peerCount: Number.parseInt(peerHex, 16),
      validators,
    };
  }

  async getServerMetadata() {
    return this.authServer.getServerMetadata();
  }

  // ── Grant 1: Authorization Code + PKCE S256 ────────────────────────────────

  async authorizeDirect(
    resourceOwner: Signer,
    params: {
      clientId: string;
      cnfKey: string;
      redirectUri: string;
      codeChallenge: string;
      scopes: string[];
      state?: string;
    }
  ): Promise<{ authCodeId: string; txHash: string; expiresAt: bigint }> {
    const stateHash = params.state
      ? ethers.keccak256(ethers.toUtf8Bytes(params.state))
      : ethers.ZeroHash;
    const tx = await (this.authServer.connect(resourceOwner) as Contract).authorize(
      {
        clientId: params.clientId,
        cnfKey: params.cnfKey,
        redirectUri: params.redirectUri,
        codeChallenge: params.codeChallenge,
        scopeIds: params.scopes.map(computeScopeId),
        stateHash,
      },
      TX_OPTS
    );
    const rc = await tx.wait();
    const ev = findEvent(rc, this.authServer, "AuthorizationCodeIssued");
    return {
      authCodeId: ev.args.authCodeId,
      txHash: rc!.hash,
      expiresAt: ev.args.expiresAt,
    };
  }

  async authorizeWithEip712(
    resourceOwner: Signer,
    relayer: Signer,
    params: {
      clientId: string;
      cnfKey: string;
      redirectUri: string;
      codeChallenge: string;
      scopes: string[];
      state?: string;
      deadlineSecondsFromNow?: number;
    }
  ): Promise<{ authCodeId: string; txHash: string; signature: string }> {
    const ownerAddress = await resourceOwner.getAddress();
    const stateHash = params.state
      ? ethers.keccak256(ethers.toUtf8Bytes(params.state))
      : ethers.ZeroHash;
    const scopeIds = params.scopes.map(computeScopeId);
    const nonce: bigint = await this.authServer.nonces(ownerAddress);
    const latestBlock = await this.provider.getBlock("latest");
    const deadline = BigInt(
      (latestBlock?.timestamp ?? Math.floor(Date.now() / 1000)) + (params.deadlineSecondsFromNow ?? 300)
    );

    const signature = await signAuthorizeConsent(
      resourceOwner,
      this.manifest.network.chainId,
      this.manifest.contracts.OAuthAuthorizationServer,
      {
        subject: ownerAddress,
        clientId: params.clientId,
        cnfKey: params.cnfKey,
        redirectUri: params.redirectUri,
        codeChallenge: params.codeChallenge,
        scopeIds,
        stateHash,
        nonce,
        deadline,
      }
    );

    const tx = await (this.authServer.connect(relayer) as Contract).authorizeWithSig(
      {
        subject: ownerAddress,
        clientId: params.clientId,
        cnfKey: params.cnfKey,
        redirectUri: params.redirectUri,
        codeChallenge: params.codeChallenge,
        scopeIds,
        stateHash,
        deadline,
      },
      signature,
      TX_OPTS
    );
    const rc = await tx.wait();
    const ev = findEvent(rc, this.authServer, "AuthorizationCodeIssued");
    return { authCodeId: ev.args.authCodeId, txHash: rc!.hash, signature };
  }

  async exchangeAuthorizationCode(
    callerWallet: Signer,
    authCodeId: string,
    codeVerifier: string,
    redirectUri: string
  ): Promise<{ accessTokenId: string; refreshTokenId: string; txHash: string }> {
    const tx = await (this.authServer.connect(callerWallet) as Contract).exchangeAuthorizationCode(
      authCodeId,
      codeVerifier,
      redirectUri,
      TX_OPTS
    );
    const rc = await tx.wait();
    const ev = findEvent(rc, this.authServer, "AuthorizationCodeExchanged");
    return {
      accessTokenId: ev.args.accessTokenId,
      refreshTokenId: ev.args.refreshTokenId,
      txHash: rc!.hash,
    };
  }

  // ── Grant 2: Client Credentials (M2M) ──────────────────────────────────────

  async issueClientCredentialsToken(
    clientWallet: Signer,
    clientId: string,
    scopes: string[],
    cnfKey?: string
  ): Promise<{ accessTokenId: string; expiresAt: bigint; txHash: string }> {
    const boundKey = cnfKey ?? (await clientWallet.getAddress());
    const tx = await (this.authServer.connect(clientWallet) as Contract).issueClientCredentialsToken(
      clientId,
      scopes.map(computeScopeId),
      boundKey,
      TX_OPTS
    );
    const rc = await tx.wait();
    const ev = findEvent(rc, this.authServer, "ClientCredentialsTokenIssued");
    return {
      accessTokenId: ev.args.accessTokenId,
      expiresAt: ev.args.expiresAt,
      txHash: rc!.hash,
    };
  }

  // ── Grant 3: Refresh Token Rotation & Breach Detection ─────────────────────

  async refreshAccessToken(
    callerWallet: Signer,
    refreshTokenId: string,
    narrowedScopes: string[] = [],
    newCnfKey: string = ethers.ZeroAddress
  ): Promise<{
    compromised: boolean;
    familyId: string;
    accessTokenId: string;
    refreshTokenId: string;
    txHash: string;
  }> {
    const tx = await (this.authServer.connect(callerWallet) as Contract).refreshAccessToken(
      refreshTokenId,
      narrowedScopes.map(computeScopeId),
      newCnfKey,
      TX_OPTS
    );
    const rc = await tx.wait();
    for (const log of rc!.logs) {
      try {
        const parsed = this.tokenManager.interface.parseLog(log);
        if (parsed && parsed.name === "TokenFamilyCompromised") {
          return {
            compromised: true,
            familyId: parsed.args.familyId,
            accessTokenId: ethers.ZeroHash,
            refreshTokenId: ethers.ZeroHash,
            txHash: rc!.hash,
          };
        }
      } catch {
        // ignore
      }
    }
    const rot = findEvent(rc, this.tokenManager, "RefreshTokenRotated");
    return {
      compromised: false,
      familyId: rot.args.familyId,
      accessTokenId: rot.args.newAccessTokenId,
      refreshTokenId: rot.args.newRefreshTokenId,
      txHash: rc!.hash,
    };
  }

  // ── Grant 4: Front-Run-Proof & Privacy-Hardened Device Grant (RFC 8628) ────

  async requestDeviceCode(
    deviceWallet: Signer,
    clientId: string,
    scopes: string[],
    cnfKey?: string
  ): Promise<{ deviceCode: string; userCode: string; userCodeHash: string; expiresAt: bigint; txHash: string }> {
    const boundKey = cnfKey ?? (await deviceWallet.getAddress());
    const userCode = generateDeviceUserCode();
    const userCodeHash = computeDeviceUserCodeHash(
      this.manifest.network.chainId,
      this.manifest.contracts.OAuthAuthorizationServer,
      clientId,
      userCode
    );
    const tx = await (this.authServer.connect(deviceWallet) as Contract).requestDeviceCode(
      clientId,
      scopes.map(computeScopeId),
      boundKey,
      userCodeHash,
      TX_OPTS
    );
    const rc = await tx.wait();
    const ev = findEvent(rc, this.authServer, "DeviceCodeRequested");
    return {
      deviceCode: ev.args.deviceCode,
      userCode,
      userCodeHash,
      expiresAt: ev.args.expiresAt,
      txHash: rc!.hash,
    };
  }

  /**
   * Executes 2-step 1-block Commit-Reveal Device Approval/Denial so malicious validators
   * or mempool observers cannot front-run plaintext `userCode` during reveal!
   */
  async decideDeviceCode(
    resourceOwner: Signer,
    userCode: string,
    expectedClientId: string,
    expectedScopes: string[],
    approve: boolean
  ): Promise<{ commitTxHash: string; revealTxHash: string }> {
    const ownerAddr = await resourceOwner.getAddress();
    const scopesHashHex = computeScopesHash(expectedScopes);
    const userCodeHash = computeDeviceUserCodeHash(
      this.manifest.network.chainId,
      this.manifest.contracts.OAuthAuthorizationServer,
      expectedClientId,
      userCode
    );
    const salt = ethers.hexlify(crypto.randomBytes(32));
    const commitment = computeDeviceDecisionCommitment(
      ownerAddr,
      userCodeHash,
      expectedClientId,
      scopesHashHex,
      salt,
      approve
    );

    const serverAsOwner = this.authServer.connect(resourceOwner) as Contract;
    const commitTx = await serverAsOwner.commitDeviceDecision(commitment, TX_OPTS);
    const commitRc = await commitTx.wait();
    const commitBlock = commitRc!.blockNumber;

    // Wait for at least 1 subsequent block so `block.number > commitBlock` holds strictly
    for (let i = 0; i < 15; i++) {
      const currentBlock = await this.provider.getBlockNumber();
      if (currentBlock > commitBlock) break;
      await new Promise((r) => setTimeout(r, 500));
    }

    const revealTx = await serverAsOwner.revealDeviceDecision(
      userCode,
      expectedClientId,
      scopesHashHex,
      salt,
      approve,
      TX_OPTS
    );
    const revealRc = await revealTx.wait();
    return { commitTxHash: commitRc!.hash, revealTxHash: revealRc!.hash };
  }

  async approveDeviceCode(
    resourceOwner: Signer,
    userCode: string,
    expectedClientId: string,
    expectedScopes: string[]
  ): Promise<string> {
    const { revealTxHash } = await this.decideDeviceCode(
      resourceOwner,
      userCode,
      expectedClientId,
      expectedScopes,
      true
    );
    return revealTxHash;
  }

  async denyDeviceCode(
    resourceOwner: Signer,
    userCode: string,
    expectedClientId: string,
    expectedScopes: string[]
  ): Promise<string> {
    const { revealTxHash } = await this.decideDeviceCode(
      resourceOwner,
      userCode,
      expectedClientId,
      expectedScopes,
      false
    );
    return revealTxHash;
  }

  async exchangeDeviceCode(
    deviceWallet: Signer,
    deviceCode: string
  ): Promise<{ accessTokenId: string; refreshTokenId: string; txHash: string }> {
    const tx = await (this.authServer.connect(deviceWallet) as Contract).exchangeDeviceCode(
      deviceCode,
      TX_OPTS
    );
    const rc = await tx.wait();
    const ev = findEvent(rc, this.authServer, "DeviceCodeExchanged");
    return {
      accessTokenId: ev.args.accessTokenId,
      refreshTokenId: ev.args.refreshTokenId,
      txHash: rc!.hash,
    };
  }

  // ── Introspection, Revocation, Pruning & EIP-712 PoP ───────────────────────

  async introspect(tokenId: string) {
    return this.tokenManager.introspect(tokenId);
  }

  async revokeToken(callerWallet: Signer, tokenId: string): Promise<string> {
    const tx = await (this.tokenManager.connect(callerWallet) as Contract).revokeToken(
      tokenId,
      TX_OPTS
    );
    const rc = await tx.wait();
    return rc!.hash;
  }

  async pruneExpiredAuthCodes(callerWallet: Signer, authCodeIds: string[]): Promise<string> {
    const tx = await (this.authServer.connect(callerWallet) as Contract).pruneExpiredAuthCodes(
      authCodeIds,
      TX_OPTS
    );
    const rc = await tx.wait();
    return rc!.hash;
  }

  async pruneExpiredTokens(callerWallet: Signer, tokenIds: string[]): Promise<string> {
    const tx = await (this.tokenManager.connect(callerWallet) as Contract).pruneExpiredTokens(
      tokenIds,
      TX_OPTS
    );
    const rc = await tx.wait();
    return rc!.hash;
  }

  async buildVaultPopAssertion(
    cnfWallet: Signer,
    tokenId: string,
    nonce: bigint,
    deadlineSecondsFromNow = 120
  ): Promise<{ pop: PopAssertionMessage; signature: string }> {
    const latestBlock = await this.provider.getBlock("latest");
    const deadline = BigInt(
      (latestBlock?.timestamp ?? Math.floor(Date.now() / 1000)) + deadlineSecondsFromNow
    );
    const selector = this.resourceVault.interface.getFunction("appendEncryptedEntryWithPop")!.selector;
    const pop: PopAssertionMessage = {
      tokenId,
      targetResource: this.manifest.contracts.SampleResourceVault,
      targetSelector: selector,
      nonce,
      deadline,
    };
    const signature = await signPopAssertion(
      cnfWallet,
      this.manifest.network.chainId,
      this.manifest.contracts.OAuthTokenManager,
      pop
    );
    return { pop, signature };
  }
}
