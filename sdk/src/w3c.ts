import crypto from "node:crypto";
import zlib from "node:zlib";
import { ethers, Contract, Signer } from "ethers";
import { OnChainOAuthClient, TX_OPTS } from "./oauthClient";
import { formatDid } from "./authClient";

export const W3C_DID_CONTEXTS = [
  "https://www.w3.org/ns/did/v1",
  "https://w3id.org/security/suites/jws-2020/v1",
  "https://w3id.org/security/suites/secp256k1recovery-2020/v2",
  "https://w3id.org/security/multikey/v1",
] as const;

export const W3C_VC_V2_CONTEXT = "https://www.w3.org/ns/credentials/v2";
export const W3C_BITSTRING_STATUS_LIST_TYPE = "BitstringStatusListEntry";
export const W3C_DID_RESOLUTION_CONTENT_TYPE =
  'application/ld+json; profile="https://w3id.org/did-resolution"; charset=utf-8';

export type ParsedBesuDid =
  | { kind: "address"; chainId: number; address: string; canonicalDid: string }
  | { kind: "handle"; chainId: number; handle: string }
  | { kind: "identityId"; chainId: number; identityId: string };

export interface DidVerificationMethod {
  id: string;
  type: string;
  controller: string;
  blockchainAccountId?: string;
  publicKeyMultibase?: string;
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
  keyAgreement?: string[];
  capabilityInvocation?: string[];
  capabilityDelegation?: string[];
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
    type: "OnChainIdentityRegistryStatus2026" | "BitstringStatusListEntry";
    statusPurpose?: "revocation" | "suspension";
    statusListIndex?: string;
    statusListCredential?: string;
    chainId: number;
    registryContract: string;
    didVcRegistryContract?: string;
    credentialHash?: string;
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

export interface OnChainVerifiablePresentation {
  "@context": string[];
  type: string[];
  holder: string;
  verifiableCredential: OnChainVerifiableCredential[];
  proof: {
    type: "EthereumEip712Signature2021";
    created: string;
    proofPurpose: "authentication";
    verificationMethod: string;
    challenge: string;
    domain: string;
    validUntil: string;
    eip712Domain: {
      name: "OnChainVerifiablePresentation";
      version: "2.0";
      chainId: number;
      verifyingContract: string;
    };
    proofValue: string;
  };
}

export interface BitstringStatusListCredential {
  "@context": string[];
  id: string;
  type: ["VerifiableCredential", "BitstringStatusListCredential"];
  issuer: string;
  validFrom: string;
  credentialSubject: {
    id: string;
    type: "BitstringStatusList";
    statusPurpose: "revocation" | "suspension";
    encodedList: string;
    statusSize: 1;
    bitstringLength: number;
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

export const W3C_VP_EIP712_TYPES = {
  VerifiablePresentation: [
    { name: "holderDid", type: "string" },
    { name: "challenge", type: "string" },
    { name: "domain", type: "string" },
    { name: "credentialsHash", type: "bytes32" },
    { name: "validUntil", type: "uint64" },
  ],
};

export const DEFAULT_VC_SCHEMA_HASH = ethers.keccak256(
  ethers.toUtf8Bytes("https://w3id.org/besu-oauth/schemas/OnChainIdentityCredential/v2.0")
);

export function computeCredentialHash(vc: {
  id: string;
  issuer: string;
  validFrom: string;
  validUntil: string;
  credentialSubject: {
    id: string;
    identityId: string;
    handle?: string;
    roles?: string | bigint;
  };
}): string {
  const validFromSec = isoToUnix(vc.validFrom) ?? 0;
  const validUntilSec = isoToUnix(vc.validUntil) ?? 0;
  return ethers.keccak256(
    ethers.AbiCoder.defaultAbiCoder().encode(
      ["string", "string", "string", "bytes32", "string", "uint256", "uint64", "uint64"],
      [
        vc.id,
        vc.issuer,
        vc.credentialSubject.id,
        vc.credentialSubject.identityId,
        vc.credentialSubject.handle ?? "",
        BigInt(vc.credentialSubject.roles ?? "0"),
        BigInt(validFromSec),
        BigInt(validUntilSec),
      ]
    )
  );
}

export function computePresentationCredentialsHash(
  credentials: Array<Parameters<typeof computeCredentialHash>[0]>
): string {
  const hashes = credentials.map((c) => computeCredentialHash(c));
  return ethers.solidityPackedKeccak256(["bytes32[]"], [hashes]);
}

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

    // DEEP-PERF-1: Skip getPasskeyIds when activePasskeyCount == 0 & parallelize with BesuDidVcRegistry calls!
    const needPasskeys = BigInt(idView.activePasskeyCount ?? 0n) > 0n;
    const [passkeyIds, didVcTuple] = await Promise.all([
      needPasskeys
        ? client.identityRegistry.getPasskeyIds(identityId).then((ids: unknown) => Array.from(ids as Iterable<string>))
        : Promise.resolve([] as string[]),
      client.didVcRegistry
        ? Promise.all([
            client.didVcRegistry.getVerificationMethods(ownerChecksum),
            client.didVcRegistry.getServiceEndpoints(ownerChecksum),
            client.didVcRegistry.getDidDocumentVersion(ownerChecksum),
          ]).catch(() => null)
        : Promise.resolve(null),
    ]);
    const passkeys = passkeyIds.length
      ? await Promise.all(passkeyIds.map((pid) => client.identityRegistry.getPasskey(identityId, pid)))
      : [];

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
    const assertionRefs: string[] = [controllerKeyId];
    const keyAgreementRefs: string[] = [];
    const capInvocationRefs: string[] = [controllerKeyId];
    const capDelegationRefs: string[] = [];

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
      assertionRefs.push(vmId);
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

    // Merge on-chain W3C DID Core extensions from BesuDidVcRegistry (already fetched in parallel above!)
    let versionIdNum = BigInt(idView.recoveryEpoch);
    let updatedSec = BigInt(idView.updatedAt);
    if (didVcTuple) {
      const [customMethods, customServices, didVer] = didVcTuple;
      for (const m of customMethods) {
        if (!m.active) continue;
        const vmId = `${canonicalDid}#key-${String(m.keyId).slice(2, 10).toLowerCase()}`;
        verificationMethod.push({
          id: vmId,
          type: String(m.methodType),
          controller: canonicalDid,
          publicKeyMultibase: String(m.publicKeyMultibase),
        });
        const rel = Number(m.relationships);
        if ((rel & 1) !== 0) authRefs.push(vmId);
        if ((rel & 2) !== 0) assertionRefs.push(vmId);
        if ((rel & 4) !== 0) keyAgreementRefs.push(vmId);
        if ((rel & 8) !== 0) capInvocationRefs.push(vmId);
        if ((rel & 16) !== 0) capDelegationRefs.push(vmId);
      }
      for (const s of customServices) {
        if (!s.active || !s.endpointUri) continue;
        service.push({
          id: `${canonicalDid}#svc-${String(s.serviceId).slice(2, 10).toLowerCase()}`,
          type: String(s.serviceType),
          serviceEndpoint: String(s.endpointUri),
        });
      }
      versionIdNum += BigInt(didVer[0] ?? 0n);
      const regUpdated = BigInt(didVer[1] ?? 0n);
      if (regUpdated > updatedSec) updatedSec = regUpdated;
    }

    const doc: W3cDidDocument = {
      "@context": [...W3C_DID_CONTEXTS],
      id: canonicalDid,
      controller: canonicalDid,
      alsoKnownAs,
      verificationMethod,
      authentication: authRefs,
      assertionMethod: assertionRefs,
      capabilityInvocation: capInvocationRefs,
      service,
    };
    if (keyAgreementRefs.length > 0) doc.keyAgreement = keyAgreementRefs;
    if (capDelegationRefs.length > 0) doc.capabilityDelegation = capDelegationRefs;

    return {
      "@context": "https://w3id.org/did-resolution/v1",
      didDocument: doc,
      didResolutionMetadata: { contentType: "application/did+ld+json" },
      didDocumentMetadata: {
        created: unixToIso(idView.createdAt),
        updated: unixToIso(updatedSec),
        deactivated: false,
        versionId: versionIdNum.toString(),
        canonicalId: canonicalDid,
      },
    };
  }

  // Unregistered address DID: lazily fetch block timestamp only when needed
  const blk = await client.provider.getBlock("latest");
  const nowSec = BigInt(blk?.timestamp ?? Math.floor(Date.now() / 1000));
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
    anchorOnChain?: boolean;
    schemaHash?: string;
    statusListId?: string;
    statusListIndex?: number;
    serviceBaseUrl?: string;
  }
): Promise<OnChainVerifiableCredential> {
  const chainId = client.manifest.network.chainId;
  const registryContract = client.manifest.contracts.OnChainIdentityRegistry;
  const didVcContract = client.manifest.contracts.BesuDidVcRegistry;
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

  const validFromIso = unixToIso(validFromSec);
  const validUntilIso = unixToIso(validUntilSec);
  const credentialHash = computeCredentialHash({
    id: vcId,
    issuer: issuerDid,
    validFrom: validFromIso,
    validUntil: validUntilIso,
    credentialSubject: {
      id: subjectDid,
      identityId: subjectIdentityId,
      handle,
      roles: roles.toString(),
    },
  });

  if (params.anchorOnChain) {
    if (!client.didVcRegistry) {
      throw new Error("BesuDidVcRegistry is not configured in deployment manifest");
    }
    const listId = params.statusListId ?? ethers.ZeroHash;
    const listIdx = params.statusListIndex ?? 0;
    const txOpts = client.manifest.network.zeroGas ? TX_OPTS : {};
    const tx = await (client.didVcRegistry.connect(issuerSigner) as Contract).anchorCredential(
      credentialHash,
      subjectAddr,
      params.schemaHash ?? DEFAULT_VC_SCHEMA_HASH,
      validFromSec,
      validUntilSec,
      listId,
      listIdx,
      txOpts
    );
    await tx.wait();
  }

  const hasStatusList = Boolean(params.statusListId && params.statusListId !== ethers.ZeroHash);
  const statusListUrl = hasStatusList
    ? params.serviceBaseUrl
      ? `${params.serviceBaseUrl}/w3c/status-list/${params.statusListId}`
      : `evm:${chainId}:${didVcContract ?? registryContract}#status-list-${params.statusListId}`
    : undefined;

  return {
    "@context": [W3C_VC_V2_CONTEXT],
    id: vcId,
    type: ["VerifiableCredential", "OnChainIdentityCredential"],
    issuer: issuerDid,
    validFrom: validFromIso,
    validUntil: validUntilIso,
    credentialSubject: {
      id: subjectDid,
      identityId: subjectIdentityId,
      handle,
      roles: roles.toString(),
      chainId,
    },
    credentialStatus: hasStatusList
      ? {
          id: `${statusListUrl}#${params.statusListIndex ?? 0}`,
          type: "BitstringStatusListEntry",
          statusPurpose: "revocation",
          statusListIndex: String(params.statusListIndex ?? 0),
          statusListCredential: statusListUrl,
          chainId,
          registryContract,
          didVcRegistryContract: didVcContract,
          credentialHash,
        }
      : {
          id: `evm:${chainId}:${registryContract}#${subjectAddr.toLowerCase()}`,
          type: "OnChainIdentityRegistryStatus2026",
          chainId,
          registryContract,
          didVcRegistryContract: didVcContract,
          credentialHash,
        },
    proof: {
      type: "EthereumEip712Signature2021",
      created: validFromIso,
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
 *   5. Live `BesuDidVcRegistry` anchor, individual revocation/suspension, Bitstring Status List & Trusted Issuer check
 */
export async function verifyOnChainVerifiableCredential(
  client: OnChainOAuthClient,
  vc: Partial<OnChainVerifiableCredential>,
  options?: {
    requireAnchored?: boolean;
    requireTrustedIssuer?: boolean;
  }
): Promise<{
  verified: boolean;
  issuer?: string;
  subject?: string;
  credentialHash?: string;
  anchored?: boolean;
  issuerAccredited?: boolean;
  reason?: string;
}> {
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

  const credentialHash = computeCredentialHash({
    id: vc.id,
    issuer: vc.issuer,
    validFrom: vc.validFrom,
    validUntil: vc.validUntil,
    credentialSubject: vc.credentialSubject,
  });

  // DEEP-SEC-1: Guard unanchored post-dated VCs by evaluating usability at min(proof.created, validFrom)
  const proofCreatedSec = vc.proof.created ? isoToUnix(vc.proof.created) : null;
  const effectiveIssuanceSec =
    proofCreatedSec !== null && proofCreatedSec < validFromSec ? proofCreatedSec : validFromSec;

  const [issuerUsable, subjectUsable] = await Promise.all([
    client.identityRegistry.isOwnerUsableForIssuedAt(issuerParsed.parsed.address, BigInt(effectiveIssuanceSec)),
    client.identityRegistry.isOwnerUsableForIssuedAt(subjectParsed.parsed.address, BigInt(effectiveIssuanceSec)),
  ]);
  if (!issuerUsable) {
    return { verified: false, reason: "issuer_revoked_or_frozen_on_chain" };
  }
  if (!subjectUsable) {
    return { verified: false, reason: "subject_revoked_or_frozen_on_chain" };
  }

  let anchored = false;
  let issuerAccredited = false;
  if (client.didVcRegistry) {
    const [anchorRes, trusted] = await Promise.all([
      client.didVcRegistry.verifyCredentialAnchor(credentialHash),
      client.didVcRegistry.isTrustedIssuer(issuerParsed.parsed.address),
    ]);
    anchored = Boolean(anchorRes.anchored);
    issuerAccredited = Boolean(trusted);

    if (options?.requireTrustedIssuer && !issuerAccredited) {
      return { verified: false, anchored, issuerAccredited, credentialHash, reason: "issuer_not_accredited" };
    }
    if (options?.requireAnchored && !anchored) {
      return { verified: false, anchored, issuerAccredited, credentialHash, reason: "credential_not_anchored_on_chain" };
    }
    if (anchored) {
      if (ethers.getAddress(anchorRes.issuer) !== issuerParsed.parsed.address) {
        return { verified: false, anchored, issuerAccredited, credentialHash, reason: "anchor_issuer_mismatch" };
      }
      if (ethers.getAddress(anchorRes.subject) !== subjectParsed.parsed.address) {
        return { verified: false, anchored, issuerAccredited, credentialHash, reason: "anchor_subject_mismatch" };
      }
      if (Number(anchorRes.status) === 3 || anchorRes.statusBitSet) {
        return { verified: false, anchored, issuerAccredited, credentialHash, reason: "credential_revoked_on_chain" };
      }
      if (Number(anchorRes.status) === 2) {
        return { verified: false, anchored, issuerAccredited, credentialHash, reason: "credential_suspended_on_chain" };
      }
      if (!anchorRes.issuerUsable) {
        return { verified: false, anchored, issuerAccredited, credentialHash, reason: "issuer_revoked_or_frozen_on_chain" };
      }
      if (!anchorRes.subjectUsable) {
        return { verified: false, anchored, issuerAccredited, credentialHash, reason: "subject_revoked_or_frozen_on_chain" };
      }
      if (!anchorRes.valid) {
        return { verified: false, anchored, issuerAccredited, credentialHash, reason: "credential_anchor_invalid" };
      }
    }
  } else if (options?.requireAnchored || options?.requireTrustedIssuer) {
    return { verified: false, reason: "did_vc_registry_unavailable" };
  }

  return {
    verified: true,
    issuer: issuerParsed.parsed.canonicalDid,
    subject: subjectParsed.parsed.canonicalDid,
    credentialHash,
    anchored,
    issuerAccredited,
  };
}

/**
 * Creates a W3C Verifiable Presentation v2.0 bound cryptographically to the verifier's
 * anti-replay `challenge` & `domain` via EIP-712 holder signature.
 */
export async function createVerifiablePresentation(
  client: OnChainOAuthClient,
  holderSigner: Signer,
  params: {
    credentials: OnChainVerifiableCredential[];
    challenge: string;
    domain: string;
    ttlSeconds?: number;
  }
): Promise<OnChainVerifiablePresentation> {
  if (!params.credentials.length) {
    throw new Error("VerifiablePresentation requires at least 1 VerifiableCredential");
  }
  const chainId = client.manifest.network.chainId;
  const verifyingContract =
    client.manifest.contracts.BesuDidVcRegistry ?? client.manifest.contracts.OnChainIdentityRegistry;
  const holderAddr = ethers.getAddress(await holderSigner.getAddress());
  const holderDid = formatDid(chainId, holderAddr);

  const blk = await client.provider.getBlock("latest");
  const nowSec = BigInt(blk?.timestamp ?? Math.floor(Date.now() / 1000));
  const validUntilSec = nowSec + BigInt(params.ttlSeconds ?? 300);
  const credentialsHash = computePresentationCredentialsHash(params.credentials);

  const eip712Domain = {
    name: "OnChainVerifiablePresentation" as const,
    version: "2.0" as const,
    chainId,
    verifyingContract,
  };

  const proofValue = await holderSigner.signTypedData(eip712Domain, W3C_VP_EIP712_TYPES, {
    holderDid,
    challenge: params.challenge,
    domain: params.domain,
    credentialsHash,
    validUntil: validUntilSec,
  });

  return {
    "@context": [W3C_VC_V2_CONTEXT],
    type: ["VerifiablePresentation"],
    holder: holderDid,
    verifiableCredential: params.credentials,
    proof: {
      type: "EthereumEip712Signature2021",
      created: unixToIso(nowSec),
      proofPurpose: "authentication",
      verificationMethod: `${holderDid}#controller-key`,
      challenge: params.challenge,
      domain: params.domain,
      validUntil: unixToIso(validUntilSec),
      eip712Domain,
      proofValue,
    },
  };
}

/**
 * Verifies a W3C Verifiable Presentation v2.0 end-to-end:
 *   - VP JSON-LD context, type, holder DID, anti-replay `challenge` & `domain`, temporal validity
 *   - Holder EIP-712 signature over all embedded credential hashes
 *   - Live on-chain holder identity usability (`OnChainIdentityRegistry`)
 *   - Full verification of every embedded W3C VC (including Besu anchor, Bitstring Status List & holder binding)
 */
export async function verifyVerifiablePresentation(
  client: OnChainOAuthClient,
  vp: Partial<OnChainVerifiablePresentation>,
  options?: {
    expectedChallenge?: string;
    expectedDomain?: string;
    requireHolderBinding?: boolean;
    requireAnchored?: boolean;
    requireTrustedIssuer?: boolean;
  }
): Promise<{
  verified: boolean;
  holder?: string;
  credentialsVerified?: number;
  reason?: string;
}> {
  if (!vp || typeof vp !== "object") {
    return { verified: false, reason: "invalid_vp_object" };
  }
  if (!Array.isArray(vp["@context"]) || !vp["@context"].includes(W3C_VC_V2_CONTEXT)) {
    return { verified: false, reason: "missing_w3c_vc_v2_context" };
  }
  if (!Array.isArray(vp.type) || !vp.type.includes("VerifiablePresentation")) {
    return { verified: false, reason: "missing_verifiable_presentation_type" };
  }
  if (!vp.holder || !Array.isArray(vp.verifiableCredential) || vp.verifiableCredential.length === 0 || !vp.proof) {
    return { verified: false, reason: "missing_required_vp_properties" };
  }
  if (options?.expectedChallenge && vp.proof.challenge !== options.expectedChallenge) {
    return { verified: false, reason: "vp_challenge_mismatch" };
  }
  if (options?.expectedDomain && vp.proof.domain !== options.expectedDomain) {
    return { verified: false, reason: "vp_domain_mismatch" };
  }

  const chainId = client.manifest.network.chainId;
  const holderParsed = parseBesuDid(vp.holder, chainId);
  if (holderParsed.parsed?.kind !== "address") {
    return { verified: false, reason: "invalid_holder_did" };
  }

  const validUntilSec = isoToUnix(vp.proof.validUntil);
  if (validUntilSec === null) {
    return { verified: false, reason: "invalid_vp_valid_until" };
  }
  const blk = await client.provider.getBlock("latest");
  const nowSec = blk?.timestamp ?? Math.floor(Date.now() / 1000);
  if (nowSec >= validUntilSec) {
    return { verified: false, reason: "vp_expired" };
  }

  const verifyingContract =
    client.manifest.contracts.BesuDidVcRegistry ?? client.manifest.contracts.OnChainIdentityRegistry;
  let recovered: string;
  try {
    const credentialsHash = computePresentationCredentialsHash(vp.verifiableCredential);
    recovered = ethers.verifyTypedData(
      {
        name: "OnChainVerifiablePresentation",
        version: "2.0",
        chainId,
        verifyingContract,
      },
      W3C_VP_EIP712_TYPES,
      {
        holderDid: vp.holder,
        challenge: vp.proof.challenge,
        domain: vp.proof.domain,
        credentialsHash,
        validUntil: BigInt(validUntilSec),
      },
      vp.proof.proofValue
    );
  } catch {
    return { verified: false, reason: "invalid_vp_eip712_signature" };
  }
  if (ethers.getAddress(recovered) !== holderParsed.parsed.address) {
    return { verified: false, reason: "vp_holder_signature_mismatch" };
  }

  const holderUsable = await client.identityRegistry.isOwnerUsableForIssuedAt(
    holderParsed.parsed.address,
    BigInt(nowSec)
  );
  if (!holderUsable) {
    return { verified: false, reason: "vp_holder_frozen_or_deactivated" };
  }

  const enforceBinding = options?.requireHolderBinding !== false;
  for (const vc of vp.verifiableCredential) {
    const vcRes = await verifyOnChainVerifiableCredential(client, vc, {
      requireAnchored: options?.requireAnchored,
      requireTrustedIssuer: options?.requireTrustedIssuer,
    });
    if (!vcRes.verified) {
      return { verified: false, reason: `embedded_vc_failed:${vcRes.reason}` };
    }
    if (enforceBinding && vcRes.subject !== holderParsed.parsed.canonicalDid) {
      return { verified: false, reason: "vp_holder_subject_mismatch" };
    }
  }

  return {
    verified: true,
    holder: holderParsed.parsed.canonicalDid,
    credentialsVerified: vp.verifiableCredential.length,
  };
}

/**
 * Synthesizes a live W3C Bitstring Status List v1.0 (`BitstringStatusListCredential`)
 * directly from Hyperledger Besu `BesuDidVcRegistry` packed 256-bit words (GZIP + multibase `u` base64url).
 */
export async function buildBitstringStatusListCredential(
  client: OnChainOAuthClient,
  listId: string,
  serviceBaseUrl?: string
): Promise<BitstringStatusListCredential> {
  if (!client.didVcRegistry) {
    throw new Error("BesuDidVcRegistry is not configured in deployment manifest");
  }
  const chainId = client.manifest.network.chainId;
  const listView = await client.didVcRegistry.getStatusList(listId);
  const totalBits = Number(listView.size);
  const totalWords = totalBits / 256;
  const words: bigint[] = Array.from(await client.didVcRegistry.getStatusListWords(listId, 0, totalWords));

  // W3C Bitstring Status List v1.0 §3.2: big-endian bit order within each byte, GZIP compressed, multibase 'u' base64url
  const rawBytes = Buffer.alloc(totalBits / 8);
  for (let w = 0; w < words.length; w++) {
    const word = BigInt(words[w]);
    if (word === 0n) continue;
    for (let b = 0; b < 256; b++) {
      if (((word >> BigInt(b)) & 1n) === 1n) {
        const bitIndex = w * 256 + b;
        rawBytes[bitIndex >> 3] |= 0x80 >> (bitIndex & 7);
      }
    }
  }
  const encodedList = "u" + zlib.gzipSync(rawBytes).toString("base64url");
  const issuerDid = formatDid(chainId, ethers.getAddress(listView.issuer));
  const idUrl = serviceBaseUrl
    ? `${serviceBaseUrl}/w3c/status-list/${listId}`
    : `evm:${chainId}:${client.manifest.contracts.BesuDidVcRegistry}#status-list-${listId}`;

  return {
    "@context": [W3C_VC_V2_CONTEXT],
    id: idUrl,
    type: ["VerifiableCredential", "BitstringStatusListCredential"],
    issuer: issuerDid,
    validFrom: unixToIso(listView.updatedAt || listView.createdAt),
    credentialSubject: {
      id: `${idUrl}#list`,
      type: "BitstringStatusList",
      statusPurpose: Number(listView.purpose) === 1 ? "suspension" : "revocation",
      encodedList,
      statusSize: 1,
      bitstringLength: totalBits,
    },
  };
}
