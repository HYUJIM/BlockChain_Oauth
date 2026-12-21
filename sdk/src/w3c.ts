import crypto from "node:crypto";
import { ethers, Signer } from "ethers";
import { OnChainOAuthClient } from "./oauthClient";
import { formatDid } from "./authClient";

export const W3C_DID_CONTEXTS = [
  "https://www.w3.org/ns/did/v1",
  "https://w3id.org/security/suites/jws-2020/v1",
  "https://w3id.org/security/suites/secp256k1recovery-2020/v2",
] as const;

export const W3C_VC_V2_CONTEXT = "https://www.w3.org/ns/credentials/v2";
export const W3C_DID_RESOLUTION_CONTENT_TYPE =
  'application/ld+json; profile="https://w3id.org/did-resolution"; charset=utf-8';

export type ParsedBesuDid =
  | { kind: "address"; chainId: number; address: string; canonicalDid: string }
  | { kind: "handle"; chainId: number; handle: string }
  | { kind: "identityId"; chainId: number; identityId: string };

export interface DidVerificationMethod {
  id: string;
  type: "EcdsaSecp256k1RecoveryMethod2020" | "JsonWebKey2020";
  controller: string;
  blockchainAccountId?: string;
  publicKeyJwk?: {
    kty: "EC";
    crv: "P-256";
    x: string;
    y: string;
  };
}

export interface DidServiceEndpoint {
  id: string;
  type: string;
  serviceEndpoint: string;
}

export interface W3cDidDocument {
  "@context": string[];
  id: string;
  controller?: string;
  alsoKnownAs?: string[];
  verificationMethod?: DidVerificationMethod[];
  authentication?: string[];
  assertionMethod?: string[];
  capabilityInvocation?: string[];
  service?: DidServiceEndpoint[];
}

export interface DidDocumentMetadata {
  created?: string;
  updated?: string;
  deactivated?: boolean;
  versionId?: string;
  canonicalId?: string;
}

export interface DidResolutionMetadata {
  contentType?: string;
  error?: "invalidDid" | "methodNotSupported" | "notFound";
  message?: string;
}

export interface DidResolutionResult {
  "@context": "https://w3id.org/did-resolution/v1";
  didDocument: W3cDidDocument | null;
  didResolutionMetadata: DidResolutionMetadata;
  didDocumentMetadata: DidDocumentMetadata;
}

export interface OnChainVerifiableCredential {
  "@context": string[];
  id: string;
  type: string[];
  issuer: string;
  validFrom: string;
  validUntil: string;
  credentialSubject: {
    id: string;
    identityId: string;
    handle: string;
    roles: string;
    chainId: number;
  };
  credentialStatus: {
    id: string;
    type: "OnChainIdentityRegistryStatus2026";
    chainId: number;
    registryContract: string;
  };
  proof: {
    type: "EthereumEip712Signature2021";
    created: string;
    proofPurpose: "assertionMethod";
    verificationMethod: string;
    eip712Domain: {
      name: "OnChainVerifiableCredential";
      version: "2.0";
      chainId: number;
      verifyingContract: string;
    };
    proofValue: string;
  };
}

export const W3C_VC_EIP712_TYPES = {
  VerifiableCredential: [
    { name: "id", type: "string" },
    { name: "issuerDid", type: "string" },
    { name: "subjectDid", type: "string" },
    { name: "identityId", type: "bytes32" },
    { name: "handle", type: "string" },
    { name: "roles", type: "uint256" },
    { name: "validFrom", type: "uint64" },
    { name: "validUntil", type: "uint64" },
  ],
};

export function bytes32ToBase64Url(hex32: string): string {
  return Buffer.from(ethers.getBytes(hex32)).toString("base64url");
}

function unixToIso(sec: number | bigint): string {
  return new Date(Number(sec) * 1000).toISOString();
}

function isoToUnix(iso: string): number | null {
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) return null;
  return Math.floor(ms / 1000);
}

/**
 * Parses & validates W3C DID Core v1.0 syntax for the `did:besu` method:
 *   - `did:besu:<chainId>:0x<40-hex-address>`
 *   - `did:besu:<chainId>:handle:<ascii-handle>`
 *   - `did:besu:<chainId>:id:0x<64-hex-identityId>`
 */
export function parseBesuDid(
  did: string,
  expectedChainId?: number
): { parsed?: ParsedBesuDid; error?: "invalidDid" | "methodNotSupported" | "notFound"; message?: string } {
  const trimmed = (did ?? "").trim();
  if (!trimmed.startsWith("did:")) {
    return { error: "invalidDid", message: "DID must start with 'did:'" };
  }
  const parts = trimmed.split(":");
  if (parts.length < 4) {
    return { error: "invalidDid", message: "Malformed DID syntax" };
  }
  const method = parts[1];
  if (method !== "besu") {
    return { error: "methodNotSupported", message: `Unsupported DID method 'did:${method}'` };
  }
  if (!/^[1-9][0-9]*$/.test(parts[2])) {
    return { error: "invalidDid", message: "Invalid chainId segment in did:besu" };
  }
  const chainId = Number(parts[2]);
  if (expectedChainId !== undefined && chainId !== expectedChainId) {
    return { error: "notFound", message: `Chain ID mismatch: expected ${expectedChainId}, got ${chainId}` };
  }

  if (parts.length === 4) {
    const rawAddr = parts[3];
    if (!/^0x[0-9a-fA-F]{40}$/.test(rawAddr)) {
      return { error: "invalidDid", message: "Invalid 20-byte EVM address in did:besu" };
    }
    const checksum = ethers.getAddress(rawAddr.toLowerCase());
    return {
      parsed: {
        kind: "address",
        chainId,
        address: checksum,
        canonicalDid: formatDid(chainId, checksum),
      },
    };
  }

  if (parts.length === 5 && parts[3] === "handle") {
    const handle = parts[4];
    if (!/^[a-z0-9][a-z0-9._-]{1,30}[a-z0-9]$/.test(handle)) {
      return { error: "invalidDid", message: "Invalid handle syntax in did:besu" };
    }
    return { parsed: { kind: "handle", chainId, handle } };
  }

  if (parts.length === 5 && parts[3] === "id") {
    const identityId = parts[4];
    if (!/^0x[0-9a-fA-F]{64}$/.test(identityId)) {
      return { error: "invalidDid", message: "Invalid 32-byte identityId in did:besu" };
    }
    return { parsed: { kind: "identityId", chainId, identityId } };
  }

  return { error: "invalidDid", message: "Unsupported did:besu identifier format" };
}

/**
 * Resolves a `did:besu` identifier directly against live `OnChainIdentityRegistry` state
 * on Hyperledger Besu QBFT, returning a W3C DID Core v1.0 & DID Resolution v1 conformant document.
 */
export async function resolveDidDocument(
  client: OnChainOAuthClient,
  did: string,
  serviceBaseUrl?: string
): Promise<DidResolutionResult> {
  const chainId = client.manifest.network.chainId;
  const check = parseBesuDid(did, chainId);
  if (!check.parsed) {
    return {
      "@context": "https://w3id.org/did-resolution/v1",
      didDocument: null,
      didResolutionMetadata: { error: check.error ?? "invalidDid", message: check.message },
      didDocumentMetadata: {},
    };
  }

  const blk = await client.provider.getBlock("latest");
  const nowSec = BigInt(blk?.timestamp ?? Math.floor(Date.now() / 1000));

  let identityId = ethers.ZeroHash;
  let ownerChecksum = "";

  if (check.parsed.kind === "handle") {
    identityId = await client.identityRegistry.getIdentityIdByHandle(check.parsed.handle);
    if (identityId === ethers.ZeroHash) {
      return {
        "@context": "https://w3id.org/did-resolution/v1",
        didDocument: null,
        didResolutionMetadata: { error: "notFound", message: `Handle '${check.parsed.handle}' not registered` },
        didDocumentMetadata: {},
      };
    }
  } else if (check.parsed.kind === "identityId") {
    identityId = check.parsed.identityId;
  } else {
    ownerChecksum = check.parsed.address;
    identityId = await client.identityRegistry.getIdentityIdByOwner(ownerChecksum);
  }

  if (identityId !== ethers.ZeroHash) {
    let idView: {
      identityId: string;
      owner: string;
      handle: string;
      metadataHash: string;
      encryptedMetadataUri: string;
      roles: bigint;
      createdAt: bigint;
      updatedAt: bigint;
      recoveryEpoch: bigint;
      activePasskeyCount: bigint;
      active: boolean;
      frozen: boolean;
      mfaRequired: boolean;
    };
    try {
      idView = await client.identityRegistry.getIdentity(identityId);
    } catch {
      return {
        "@context": "https://w3id.org/did-resolution/v1",
        didDocument: null,
        didResolutionMetadata: { error: "notFound", message: "Identity ID not found on-chain" },
        didDocumentMetadata: {},
      };
    }

    ownerChecksum = ethers.getAddress(idView.owner);
    const canonicalDid = formatDid(chainId, ownerChecksum);

    // W3C DID Core §7.1.2: Deactivated or frozen identities return deactivated: true metadata
    if (!idView.active || idView.frozen) {
      return {
        "@context": "https://w3id.org/did-resolution/v1",
        didDocument: {
          "@context": [...W3C_DID_CONTEXTS],
          id: check.parsed.kind === "identityId" ? did.trim() : canonicalDid,
        },
        didResolutionMetadata: { contentType: "application/did+ld+json" },
        didDocumentMetadata: {
          created: unixToIso(idView.createdAt),
          updated: unixToIso(idView.updatedAt),
          deactivated: true,
          versionId: idView.recoveryEpoch.toString(),
        },
      };
    }

    const passkeyIds: string[] = Array.from(await client.identityRegistry.getPasskeyIds(identityId));
    const passkeys = await Promise.all(
      passkeyIds.map((pid) => client.identityRegistry.getPasskey(identityId, pid))
    );

    const controllerKeyId = `${canonicalDid}#controller-key`;
    const verificationMethod: DidVerificationMethod[] = [
      {
        id: controllerKeyId,
        type: "EcdsaSecp256k1RecoveryMethod2020",
        controller: canonicalDid,
        blockchainAccountId: `eip155:${chainId}:${ownerChecksum}`,
      },
    ];
    const authRefs: string[] = [controllerKeyId];

    for (const pk of passkeys) {
      if (!pk.active) continue;
      const vmId = `${canonicalDid}#passkey-${String(pk.credentialIdHash).slice(2, 10).toLowerCase()}`;
      verificationMethod.push({
        id: vmId,
        type: "JsonWebKey2020",
        controller: canonicalDid,
        publicKeyJwk: {
          kty: "EC",
          crv: "P-256",
          x: bytes32ToBase64Url(pk.qx),
          y: bytes32ToBase64Url(pk.qy),
        },
      });
      authRefs.push(vmId);
    }

    const alsoKnownAs = [
      `did:pkh:eip155:${chainId}:${ownerChecksum}`,
      `urn:caip10:eip155:${chainId}:${ownerChecksum}`,
      `urn:besu:identity:${identityId.toLowerCase()}`,
    ];
    if (idView.handle) {
      alsoKnownAs.push(`urn:besu:handle:${idView.handle}`);
    }

    const service: DidServiceEndpoint[] = [
      {
        id: `${canonicalDid}#oauth2-server`,
        type: "OAuth2AuthorizationServer",
        serviceEndpoint: serviceBaseUrl
          ? `${serviceBaseUrl}/.well-known/oauth-authorization-server`
          : `evm:${chainId}:${client.manifest.contracts.OAuthAuthorizationServer}`,
      },
      {
        id: `${canonicalDid}#oidc-userinfo`,
        type: "OpenIDConnectUserInfo",
        serviceEndpoint: serviceBaseUrl
          ? `${serviceBaseUrl}/oauth/userinfo`
          : `evm:${chainId}:${client.manifest.contracts.OnChainSessionManager}`,
      },
    ];
    if (idView.encryptedMetadataUri) {
      service.push({
        id: `${canonicalDid}#encrypted-profile`,
        type: "EncryptedProfileVault",
        serviceEndpoint: idView.encryptedMetadataUri,
      });
    }

    return {
      "@context": "https://w3id.org/did-resolution/v1",
      didDocument: {
        "@context": [...W3C_DID_CONTEXTS],
        id: canonicalDid,
        controller: canonicalDid,
        alsoKnownAs,
        verificationMethod,
        authentication: authRefs,
        assertionMethod: authRefs,
        capabilityInvocation: [controllerKeyId],
        service,
      },
      didResolutionMetadata: { contentType: "application/did+ld+json" },
      didDocumentMetadata: {
        created: unixToIso(idView.createdAt),
        updated: unixToIso(idView.updatedAt),
        deactivated: false,
        versionId: idView.recoveryEpoch.toString(),
        canonicalId: canonicalDid,
      },
    };
  }

  // Unregistered address DID: check if previously deactivated/rotated via isOwnerUsableForIssuedAt
  const usable: boolean = await client.identityRegistry.isOwnerUsableForIssuedAt(ownerChecksum, nowSec);
  const canonicalDid = formatDid(chainId, ownerChecksum);
  if (!usable) {
    return {
      "@context": "https://w3id.org/did-resolution/v1",
      didDocument: {
        "@context": [...W3C_DID_CONTEXTS],
        id: canonicalDid,
      },
      didResolutionMetadata: { contentType: "application/did+ld+json" },
      didDocumentMetadata: { deactivated: true },
    };
  }

  // Implicit self-controlled account DID (equivalent to did:pkh / Ethereum account DID)
  const controllerKeyId = `${canonicalDid}#controller-key`;
  return {
    "@context": "https://w3id.org/did-resolution/v1",
    didDocument: {
      "@context": [...W3C_DID_CONTEXTS],
      id: canonicalDid,
      controller: canonicalDid,
      alsoKnownAs: [`did:pkh:eip155:${chainId}:${ownerChecksum}`],
      verificationMethod: [
        {
          id: controllerKeyId,
          type: "EcdsaSecp256k1RecoveryMethod2020",
          controller: canonicalDid,
          blockchainAccountId: `eip155:${chainId}:${ownerChecksum}`,
        },
      ],
      authentication: [controllerKeyId],
      assertionMethod: [controllerKeyId],
      capabilityInvocation: [controllerKeyId],
    },
    didResolutionMetadata: { contentType: "application/did+ld+json" },
    didDocumentMetadata: { deactivated: false, canonicalId: canonicalDid },
  };
}

/**
 * Issues a W3C Verifiable Credentials Data Model v2.0 (`VerifiableCredential`) anchored to
 * `OnChainIdentityRegistry` for live zero-gas revocation/freeze status checks.
 */
export async function issueOnChainVerifiableCredential(
  client: OnChainOAuthClient,
  issuerSigner: Signer,
  params: {
    subjectAddress: string;
    ttlSeconds?: number;
    credentialId?: string;
  }
): Promise<OnChainVerifiableCredential> {
  const chainId = client.manifest.network.chainId;
  const registryContract = client.manifest.contracts.OnChainIdentityRegistry;
  const issuerAddr = ethers.getAddress(await issuerSigner.getAddress());
  const subjectAddr = ethers.getAddress(params.subjectAddress);

  const blk = await client.provider.getBlock("latest");
  const validFromSec = BigInt(blk?.timestamp ?? Math.floor(Date.now() / 1000));
  const validUntilSec = validFromSec + BigInt(params.ttlSeconds ?? 3600);

  const subjectIdentityId: string = await client.identityRegistry.getIdentityIdByOwner(subjectAddr);
  let handle = "";
  let roles = 0n;
  if (subjectIdentityId !== ethers.ZeroHash) {
    const idView = await client.identityRegistry.getIdentity(subjectIdentityId);
    if (!idView.active || idView.frozen) {
      throw new Error("Cannot issue W3C Verifiable Credential for inactive or frozen subject");
    }
    handle = idView.handle;
    roles = BigInt(idView.roles);
  }

  const issuerDid = formatDid(chainId, issuerAddr);
  const subjectDid = formatDid(chainId, subjectAddr);
  const vcId = params.credentialId ?? `urn:uuid:${crypto.randomUUID()}`;

  const domain = {
    name: "OnChainVerifiableCredential" as const,
    version: "2.0" as const,
    chainId,
    verifyingContract: registryContract,
  };

  const proofValue = await issuerSigner.signTypedData(domain, W3C_VC_EIP712_TYPES, {
    id: vcId,
    issuerDid,
    subjectDid,
    identityId: subjectIdentityId,
    handle,
    roles,
    validFrom: validFromSec,
    validUntil: validUntilSec,
  });

  return {
    "@context": [W3C_VC_V2_CONTEXT],
    id: vcId,
    type: ["VerifiableCredential", "OnChainIdentityCredential"],
    issuer: issuerDid,
    validFrom: unixToIso(validFromSec),
    validUntil: unixToIso(validUntilSec),
    credentialSubject: {
      id: subjectDid,
      identityId: subjectIdentityId,
      handle,
      roles: roles.toString(),
      chainId,
    },
    credentialStatus: {
      id: `evm:${chainId}:${registryContract}#${subjectAddr.toLowerCase()}`,
      type: "OnChainIdentityRegistryStatus2026",
      chainId,
      registryContract,
    },
    proof: {
      type: "EthereumEip712Signature2021",
      created: unixToIso(validFromSec),
      proofPurpose: "assertionMethod",
      verificationMethod: `${issuerDid}#controller-key`,
      eip712Domain: domain,
      proofValue,
    },
  };
}

/**
 * Verifies a W3C Verifiable Credential v2.0 (`OnChainIdentityCredential`):
 *   1. W3C VCDM v2.0 JSON-LD context, type, DID syntax & chainId conformance
 *   2. Temporal validity (`validFrom <= now < validUntil`)
 *   3. EIP-712 cryptographic signature proof against `issuer` DID controller
 *   4. Live on-chain revocation/freeze/rotation check on `OnChainIdentityRegistry` for BOTH issuer & subject
 */
export async function verifyOnChainVerifiableCredential(
  client: OnChainOAuthClient,
  vc: Partial<OnChainVerifiableCredential>
): Promise<{ verified: boolean; issuer?: string; subject?: string; reason?: string }> {
  if (!vc || typeof vc !== "object") {
    return { verified: false, reason: "invalid_vc_object" };
  }
  if (!Array.isArray(vc["@context"]) || !vc["@context"].includes(W3C_VC_V2_CONTEXT)) {
    return { verified: false, reason: "missing_w3c_vc_v2_context" };
  }
  if (!Array.isArray(vc.type) || !vc.type.includes("VerifiableCredential")) {
    return { verified: false, reason: "missing_verifiable_credential_type" };
  }
  if (!vc.id || !vc.issuer || !vc.validFrom || !vc.validUntil || !vc.credentialSubject || !vc.proof) {
    return { verified: false, reason: "missing_required_vc_properties" };
  }

  const chainId = client.manifest.network.chainId;
  const registryContract = client.manifest.contracts.OnChainIdentityRegistry;

  const issuerParsed = parseBesuDid(vc.issuer, chainId);
  const subjectParsed = parseBesuDid(vc.credentialSubject.id, chainId);
  if (issuerParsed.parsed?.kind !== "address" || subjectParsed.parsed?.kind !== "address") {
    return { verified: false, reason: "invalid_issuer_or_subject_did" };
  }

  const validFromSec = isoToUnix(vc.validFrom);
  const validUntilSec = isoToUnix(vc.validUntil);
  if (validFromSec === null || validUntilSec === null || validUntilSec <= validFromSec) {
    return { verified: false, reason: "invalid_validity_timestamps" };
  }

  const blk = await client.provider.getBlock("latest");
  const nowSec = blk?.timestamp ?? Math.floor(Date.now() / 1000);
  if (nowSec < validFromSec) {
    return { verified: false, reason: "credential_not_yet_valid" };
  }
  if (nowSec >= validUntilSec) {
    return { verified: false, reason: "credential_expired" };
  }

  let recovered: string;
  try {
    recovered = ethers.verifyTypedData(
      {
        name: "OnChainVerifiableCredential",
        version: "2.0",
        chainId,
        verifyingContract: registryContract,
      },
      W3C_VC_EIP712_TYPES,
      {
        id: vc.id,
        issuerDid: vc.issuer,
        subjectDid: vc.credentialSubject.id,
        identityId: vc.credentialSubject.identityId,
        handle: vc.credentialSubject.handle ?? "",
        roles: BigInt(vc.credentialSubject.roles ?? "0"),
        validFrom: BigInt(validFromSec),
        validUntil: BigInt(validUntilSec),
      },
      vc.proof.proofValue
    );
  } catch {
    return { verified: false, reason: "invalid_eip712_proof_signature" };
  }

  if (ethers.getAddress(recovered) !== issuerParsed.parsed.address) {
    return { verified: false, reason: "proof_signer_mismatch" };
  }

  const [issuerUsable, subjectUsable] = await Promise.all([
    client.identityRegistry.isOwnerUsableForIssuedAt(issuerParsed.parsed.address, BigInt(validFromSec)),
    client.identityRegistry.isOwnerUsableForIssuedAt(subjectParsed.parsed.address, BigInt(validFromSec)),
  ]);
  if (!issuerUsable) {
    return { verified: false, reason: "issuer_revoked_or_frozen_on_chain" };
  }
  if (!subjectUsable) {
    return { verified: false, reason: "subject_revoked_or_frozen_on_chain" };
  }

  return {
    verified: true,
    issuer: issuerParsed.parsed.canonicalDid,
    subject: subjectParsed.parsed.canonicalDid,
  };
}
