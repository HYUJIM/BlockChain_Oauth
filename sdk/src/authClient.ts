import crypto from "node:crypto";
import { ethers, Contract, Signer } from "ethers";
import { OnChainOAuthClient, findEvent, TX_OPTS } from "./oauthClient";
import {
  signLoginWithSig,
  signMfaLoginWalletFactor,
  hashMfaLoginDigest,
  signSessionPopAssertion,
  signRotateOwnerConsent,
  SessionPopAssertionMessage,
} from "./eip712";

// NIST secp256r1 (P-256) curve order for low-s malleability normalization (matches OpenZeppelin P256.sol)
const P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const P256_HALF_N = P256_N >> 1n;

export interface PasskeyKeyPair {
  credentialId: string;
  credentialIdHash: string;
  rpId: string;
  rpIdHash: string;
  qx: string;
  qy: string;
  publicKey: crypto.KeyObject;
  privateKey: crypto.KeyObject;
}

export interface WebAuthnAuthStruct {
  r: string;
  s: string;
  challengeIndex: number;
  typeIndex: number;
  authenticatorData: string;
  clientDataJSON: string;
}

export function computeDomainHash(domain: string): string {
  return ethers.keccak256(ethers.toUtf8Bytes(domain));
}

export function computeDeviceLabelHash(label: string): string {
  return ethers.keccak256(ethers.toUtf8Bytes(label));
}

export function computeRpIdHash(rpId: string): string {
  return "0x" + crypto.createHash("sha256").update(rpId, "utf8").digest("hex");
}

export function formatDid(chainId: number | bigint, ownerAddress: string): string {
  return `did:besu:${BigInt(chainId).toString()}:${ethers.getAddress(ownerAddress).toLowerCase()}`;
}

function toBytes32Hex(val: bigint): string {
  return "0x" + val.toString(16).padStart(64, "0");
}

function bufferToBytes32Hex(buf: Buffer): string {
  if (buf.length > 32) throw new Error(`Expected <= 32 bytes, got ${buf.length}`);
  const padded = Buffer.concat([Buffer.alloc(32 - buf.length), buf]);
  return "0x" + padded.toString("hex");
}

/**
 * Generates a genuine FIDO2/WebAuthn secp256r1 (P-256) Passkey keypair compatible
 * with OpenZeppelin `WebAuthn.sol` & `P256.sol` on-chain verification.
 */
export function generatePasskeyKeyPair(rpId = "localhost"): PasskeyKeyPair {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", {
    namedCurve: "prime256v1",
  });
  const jwk = publicKey.export({ format: "jwk" }) as { x: string; y: string };
  const qx = bufferToBytes32Hex(Buffer.from(jwk.x, "base64url"));
  const qy = bufferToBytes32Hex(Buffer.from(jwk.y, "base64url"));

  const credentialId = crypto.randomBytes(32).toString("base64url");
  const credentialIdHash = ethers.keccak256(ethers.toUtf8Bytes(credentialId));
  const rpIdHash = computeRpIdHash(rpId);

  return {
    credentialId,
    credentialIdHash,
    rpId,
    rpIdHash,
    qx,
    qy,
    publicKey,
    privateKey,
  };
}

/**
 * Builds a genuine WebAuthn Level 2 Authentication Assertion (`webauthn.get`) signed
 * with a secp256r1 (P-256) private key, low-s normalized for OpenZeppelin `P256.verify`.
 */
export function buildWebAuthnAssertion(
  passkey: PasskeyKeyPair,
  challengeHex: string,
  options?: {
    rpIdOverride?: string;
    origin?: string;
    crossOrigin?: boolean;
    flags?: number; // default 0x05 = UP (0x01) | UV (0x04)
    signCount?: number;
    corruptHighS?: boolean;
  }
): WebAuthnAuthStruct {
  const rpId = options?.rpIdOverride ?? passkey.rpId;
  const origin = options?.origin ?? `https://${rpId}`;
  const crossOrigin = options?.crossOrigin ?? false;
  const flags = options?.flags ?? 0x05; // UP | UV
  const signCount = options?.signCount ?? 1;

  const rpIdHashBuf = crypto.createHash("sha256").update(rpId, "utf8").digest();
  const flagsBuf = Buffer.from([flags]);
  const counterBuf = Buffer.alloc(4);
  counterBuf.writeUInt32BE(signCount, 0);
  const authenticatorData = Buffer.concat([rpIdHashBuf, flagsBuf, counterBuf]);

  const challengeBuf = Buffer.from(ethers.getBytes(challengeHex));
  const challengeB64Url = challengeBuf.toString("base64url");
  const clientDataJSON = JSON.stringify({
    type: "webauthn.get",
    challenge: challengeB64Url,
    origin,
    crossOrigin,
  });

  const typeIndex = clientDataJSON.indexOf('"type":"webauthn.get"');
  const challengeIndex = clientDataJSON.indexOf(`"challenge":"${challengeB64Url}"`);

  const clientDataHash = crypto.createHash("sha256").update(clientDataJSON, "utf8").digest();
  const signedPayload = Buffer.concat([authenticatorData, clientDataHash]);

  const rawSig = crypto.sign("sha256", signedPayload, {
    key: passkey.privateKey,
    dsaEncoding: "ieee-p1363",
  });
  const rBig = BigInt("0x" + rawSig.subarray(0, 32).toString("hex"));
  let sBig = BigInt("0x" + rawSig.subarray(32, 64).toString("hex"));

  if (options?.corruptHighS) {
    if (sBig <= P256_HALF_N) sBig = P256_N - sBig;
  } else if (sBig > P256_HALF_N) {
    sBig = P256_N - sBig;
  }

  return {
    r: toBytes32Hex(rBig),
    s: toBytes32Hex(sBig),
    challengeIndex,
    typeIndex,
    authenticatorData: "0x" + authenticatorData.toString("hex"),
    clientDataJSON,
  };
}

/**
 * Pure JSON-RPC On-Chain Blockchain Authentication, Passkey/WebAuthn, Social Recovery,
 * Multi-Device Session & OpenID Connect (OIDC) SDK.
 */
export class OnChainAuthClient {
  public readonly oauth: OnChainOAuthClient;
  public readonly identityRegistry: Contract;
  public readonly sessionManager: Contract;

  constructor(oauthClient?: OnChainOAuthClient) {
    this.oauth = oauthClient ?? new OnChainOAuthClient();
    this.identityRegistry = this.oauth.identityRegistry;
    this.sessionManager = this.oauth.sessionManager;
  }

  public get chainId(): number {
    return this.oauth.manifest.network.chainId;
  }

  public get identityRegistryAddress(): string {
    return this.oauth.manifest.contracts.OnChainIdentityRegistry;
  }

  public get sessionManagerAddress(): string {
    return this.oauth.manifest.contracts.OnChainSessionManager;
  }

  private async chainNow(): Promise<bigint> {
    const blk = await this.oauth.provider.getBlock("latest");
    return BigInt(blk?.timestamp ?? Math.floor(Date.now() / 1000));
  }

  // ── Identity & Passkey Lifecycle ──────────────────────────────────────────

  async registerIdentity(
    ownerSigner: Signer,
    handle: string,
    metadataHash = ethers.ZeroHash,
    encryptedMetadataUri = ""
  ): Promise<{ identityId: string; txHash: string }> {
    const tx = await (this.identityRegistry.connect(ownerSigner) as Contract).registerIdentity(
      handle,
      metadataHash,
      encryptedMetadataUri,
      TX_OPTS
    );
    const receipt = await tx.wait();
    const ev = findEvent(receipt, this.identityRegistry, "IdentityRegistered");
    return { identityId: ev.args.identityId, txHash: receipt.hash };
  }

  async registerIdentityWithPasskey(
    ownerSigner: Signer,
    handle: string,
    passkey: PasskeyKeyPair,
    passkeyLabel: string,
    metadataHash = ethers.ZeroHash,
    encryptedMetadataUri = ""
  ): Promise<{ identityId: string; txHash: string }> {
    const tx = await (this.identityRegistry.connect(ownerSigner) as Contract).registerIdentityWithPasskey(
      handle,
      metadataHash,
      encryptedMetadataUri,
      passkey.credentialIdHash,
      passkey.qx,
      passkey.qy,
      passkey.rpIdHash,
      passkeyLabel,
      TX_OPTS
    );
    const receipt = await tx.wait();
    const ev = findEvent(receipt, this.identityRegistry, "IdentityRegistered");
    return { identityId: ev.args.identityId, txHash: receipt.hash };
  }

  async addPasskey(ownerSigner: Signer, passkey: PasskeyKeyPair, label: string): Promise<string> {
    const tx = await (this.identityRegistry.connect(ownerSigner) as Contract).addPasskey(
      passkey.credentialIdHash,
      passkey.qx,
      passkey.qy,
      passkey.rpIdHash,
      label,
      TX_OPTS
    );
    const receipt = await tx.wait();
    return receipt.hash;
  }

  async revokePasskey(ownerSigner: Signer, credentialIdHash: string): Promise<string> {
    const tx = await (this.identityRegistry.connect(ownerSigner) as Contract).revokePasskey(
      credentialIdHash,
      TX_OPTS
    );
    const receipt = await tx.wait();
    return receipt.hash;
  }

  async setMfaRequired(ownerSigner: Signer, required: boolean): Promise<string> {
    const tx = await (this.identityRegistry.connect(ownerSigner) as Contract).setMfaRequired(required, TX_OPTS);
    const receipt = await tx.wait();
    return receipt.hash;
  }

  async setAccountFrozen(callerSigner: Signer, identityId: string, frozen: boolean): Promise<string> {
    const tx = await (this.identityRegistry.connect(callerSigner) as Contract).setAccountFrozen(
      identityId,
      frozen,
      TX_OPTS
    );
    const receipt = await tx.wait();
    return receipt.hash;
  }

  async rotateOwnerKey(
    currentOwnerSigner: Signer,
    newOwnerSigner: Signer,
    ttlSeconds = 300n
  ): Promise<string> {
    const currentOwner = await currentOwnerSigner.getAddress();
    const newOwner = await newOwnerSigner.getAddress();
    const identityId: string = await this.identityRegistry.getIdentityIdByOwner(currentOwner);
    const nonce: bigint = await this.identityRegistry.nonces(newOwner);
    const deadline = (await this.chainNow()) + ttlSeconds;

    const sig = await signRotateOwnerConsent(
      newOwnerSigner,
      this.chainId,
      this.identityRegistryAddress,
      { identityId, currentOwner, newOwner, nonce, deadline }
    );

    const tx = await (this.identityRegistry.connect(currentOwnerSigner) as Contract).rotateOwnerKey(
      newOwner,
      deadline,
      sig,
      TX_OPTS
    );
    const receipt = await tx.wait();
    return receipt.hash;
  }

  // ── Login Flows (Wallet Direct, SIWE/EIP-712, Passkey P-256, MFA AAL3) ────

  async loginWithWallet(
    ownerSigner: Signer,
    sessionKey: string,
    domain: string,
    deviceLabel = "web-browser",
    ttlSeconds = 3600n
  ): Promise<{ sessionId: string; txHash: string }> {
    const tx = await (this.sessionManager.connect(ownerSigner) as Contract).loginWithWallet(
      sessionKey,
      computeDomainHash(domain),
      computeDeviceLabelHash(deviceLabel),
      ttlSeconds,
      TX_OPTS
    );
    const receipt = await tx.wait();
    const ev = findEvent(receipt, this.sessionManager, "SessionCreated");
    return { sessionId: ev.args.sessionId, txHash: receipt.hash };
  }

  async loginWithSignature(
    ownerSigner: Signer,
    relayerSigner: Signer,
    identityId: string,
    sessionKey: string,
    domain: string,
    deviceLabel = "siwe-client",
    ttlSeconds = 3600n,
    deadlineOffset = 300n
  ): Promise<{ sessionId: string; txHash: string }> {
    const nonce: bigint = await this.sessionManager.getLoginNonce(identityId);
    const deadline = (await this.chainNow()) + deadlineOffset;
    const domainHash = computeDomainHash(domain);
    const deviceLabelHash = computeDeviceLabelHash(deviceLabel);

    const signature = await signLoginWithSig(
      ownerSigner,
      this.chainId,
      this.sessionManagerAddress,
      { identityId, sessionKey, domainHash, deviceLabelHash, nonce, ttl: ttlSeconds, deadline }
    );

    const tx = await (this.sessionManager.connect(relayerSigner) as Contract).loginWithSignature(
      { identityId, sessionKey, domainHash, deviceLabelHash, ttl: ttlSeconds, deadline },
      signature,
      TX_OPTS
    );
    const receipt = await tx.wait();
    const ev = findEvent(receipt, this.sessionManager, "SessionCreated");
    return { sessionId: ev.args.sessionId, txHash: receipt.hash };
  }

  async loginWithPasskey(
    callerSigner: Signer,
    identityId: string,
    passkey: PasskeyKeyPair,
    sessionKey: string,
    domain: string,
    deviceLabel = "passkey-device",
    ttlSeconds = 3600n,
    deadlineOffset = 300n
  ): Promise<{ sessionId: string; txHash: string }> {
    const nonce: bigint = await this.sessionManager.getLoginNonce(identityId);
    const deadline = (await this.chainNow()) + deadlineOffset;
    const domainHash = computeDomainHash(domain);
    const deviceLabelHash = computeDeviceLabelHash(deviceLabel);

    const challenge: string = await this.sessionManager.computeWebAuthnLoginChallenge(
      identityId,
      passkey.credentialIdHash,
      sessionKey,
      domainHash,
      deviceLabelHash,
      nonce,
      ttlSeconds,
      deadline
    );

    const auth = buildWebAuthnAssertion(passkey, challenge);
    const tx = await (this.sessionManager.connect(callerSigner) as Contract).loginWithPasskey(
      {
        identityId,
        credentialIdHash: passkey.credentialIdHash,
        sessionKey,
        domainHash,
        deviceLabelHash,
        ttl: ttlSeconds,
        deadline,
        auth,
      },
      TX_OPTS
    );
    const receipt = await tx.wait();
    const ev = findEvent(receipt, this.sessionManager, "SessionCreated");
    return { sessionId: ev.args.sessionId, txHash: receipt.hash };
  }

  async loginWithMfa(
    ownerSigner: Signer,
    relayerSigner: Signer,
    identityId: string,
    passkey: PasskeyKeyPair,
    sessionKey: string,
    domain: string,
    deviceLabel = "mfa-aal3-device",
    ttlSeconds = 3600n,
    deadlineOffset = 300n
  ): Promise<{ sessionId: string; txHash: string }> {
    const nonce: bigint = await this.sessionManager.getLoginNonce(identityId);
    const deadline = (await this.chainNow()) + deadlineOffset;
    const domainHash = computeDomainHash(domain);
    const deviceLabelHash = computeDeviceLabelHash(deviceLabel);

    const msg = {
      identityId,
      credentialIdHash: passkey.credentialIdHash,
      sessionKey,
      domainHash,
      deviceLabelHash,
      nonce,
      ttl: ttlSeconds,
      deadline,
    };

    const walletSignature = await signMfaLoginWalletFactor(
      ownerSigner,
      this.chainId,
      this.sessionManagerAddress,
      msg
    );
    const digest = hashMfaLoginDigest(this.chainId, this.sessionManagerAddress, msg);
    const auth = buildWebAuthnAssertion(passkey, digest);

    const tx = await (this.sessionManager.connect(relayerSigner) as Contract).loginWithMfa(
      {
        identityId,
        credentialIdHash: passkey.credentialIdHash,
        sessionKey,
        domainHash,
        deviceLabelHash,
        ttl: ttlSeconds,
        deadline,
        auth,
      },
      walletSignature,
      TX_OPTS
    );
    const receipt = await tx.wait();
    const ev = findEvent(receipt, this.sessionManager, "SessionCreated");
    return { sessionId: ev.args.sessionId, txHash: receipt.hash };
  }

  // ── Session Verification, PoP, Logout & OIDC ──────────────────────────────

  async verifySession(sessionId: string, expectedDomain?: string) {
    const domainHash = expectedDomain ? computeDomainHash(expectedDomain) : ethers.ZeroHash;
    const res = await this.sessionManager.verifySession(sessionId, domainHash);
    return {
      active: Boolean(res[0]),
      identityId: String(res[1]),
      owner: String(res[2]),
      sessionKey: String(res[3]),
      roles: BigInt(res[4]),
      authMethod: Number(res[5]),
      expiresAt: BigInt(res[6]),
    };
  }

  async buildSessionPop(
    sessionKeySigner: Signer,
    sessionId: string,
    domain: string,
    action: string,
    nonce: bigint,
    ttlSeconds = 120n
  ): Promise<{ pop: SessionPopAssertionMessage; signature: string }> {
    const deadline = (await this.chainNow()) + ttlSeconds;
    const pop: SessionPopAssertionMessage = {
      sessionId,
      domainHash: computeDomainHash(domain),
      actionHash: ethers.keccak256(ethers.toUtf8Bytes(action)),
      nonce,
      deadline,
    };
    const signature = await signSessionPopAssertion(
      sessionKeySigner,
      this.chainId,
      this.sessionManagerAddress,
      pop
    );
    return { pop, signature };
  }

  async logoutSession(callerSigner: Signer, sessionId: string): Promise<string> {
    const tx = await (this.sessionManager.connect(callerSigner) as Contract).logoutSession(sessionId, TX_OPTS);
    const receipt = await tx.wait();
    return receipt.hash;
  }

  async logoutAllSessions(callerSigner: Signer, identityId: string): Promise<string> {
    const tx = await (this.sessionManager.connect(callerSigner) as Contract).logoutAllSessions(
      identityId,
      TX_OPTS
    );
    const receipt = await tx.wait();
    return receipt.hash;
  }

  async getOidcClaims(sessionId: string, expectedDomain?: string) {
    const domainHash = expectedDomain ? computeDomainHash(expectedDomain) : ethers.ZeroHash;
    return this.sessionManager.getOidcClaims(sessionId, domainHash);
  }

  async getOidcClaimsForOAuthToken(accessTokenId: string) {
    return this.sessionManager.getOidcClaimsForOAuthToken(accessTokenId);
  }

  async pruneExpiredSessions(callerSigner: Signer, sessionIds: string[]): Promise<string> {
    const tx = await (this.sessionManager.connect(callerSigner) as Contract).pruneExpiredSessions(
      sessionIds,
      TX_OPTS
    );
    const receipt = await tx.wait();
    return receipt.hash;
  }

  // ── Social Recovery ───────────────────────────────────────────────────────

  async configureRecovery(
    ownerSigner: Signer,
    guardians: string[],
    threshold: number,
    delaySeconds: bigint
  ): Promise<string> {
    const tx = await (this.identityRegistry.connect(ownerSigner) as Contract).configureRecovery(
      guardians,
      threshold,
      delaySeconds,
      TX_OPTS
    );
    const receipt = await tx.wait();
    return receipt.hash;
  }

  async initiateRecovery(
    guardianSigner: Signer,
    identityId: string,
    proposedOwner: string
  ): Promise<{ recoveryId: string; txHash: string }> {
    const tx = await (this.identityRegistry.connect(guardianSigner) as Contract).initiateRecovery(
      identityId,
      proposedOwner,
      TX_OPTS
    );
    const receipt = await tx.wait();
    const ev = findEvent(receipt, this.identityRegistry, "RecoveryInitiated");
    return { recoveryId: ev.args.recoveryId, txHash: receipt.hash };
  }

  async approveRecovery(guardianSigner: Signer, recoveryId: string): Promise<string> {
    const tx = await (this.identityRegistry.connect(guardianSigner) as Contract).approveRecovery(
      recoveryId,
      TX_OPTS
    );
    const receipt = await tx.wait();
    return receipt.hash;
  }

  async cancelRecovery(ownerSigner: Signer, recoveryId: string): Promise<string> {
    const tx = await (this.identityRegistry.connect(ownerSigner) as Contract).cancelRecovery(recoveryId, TX_OPTS);
    const receipt = await tx.wait();
    return receipt.hash;
  }

  async executeRecovery(callerSigner: Signer, recoveryId: string): Promise<string> {
    const tx = await (this.identityRegistry.connect(callerSigner) as Contract).executeRecovery(
      recoveryId,
      TX_OPTS
    );
    const receipt = await tx.wait();
    return receipt.hash;
  }
}
