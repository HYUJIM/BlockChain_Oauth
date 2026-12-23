import { expect } from "chai";
import { ethers } from "hardhat";
import { time } from "@nomicfoundation/hardhat-network-helpers";
import zlib from "node:zlib";
import type { Contract } from "ethers";
import type {
  OnChainIdentityRegistry,
  BesuDidVcRegistry,
} from "../../typechain-types";
import type { OnChainOAuthClient } from "../../sdk/src/oauthClient";
import {
  resolveDidDocument,
  issueOnChainVerifiableCredential,
  verifyOnChainVerifiableCredential,
  createVerifiablePresentation,
  verifyVerifiablePresentation,
  buildBitstringStatusListCredential,
  computeCredentialHash,
  DEFAULT_VC_SCHEMA_HASH,
} from "../../sdk/src/w3c";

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

describe("W3C DID Core v1.0, VCDM v2.0, VP v2.0, Bitstring Status List v1.0 & Besu On-Chain Registry Suite", function () {
  async function deployW3cFixture() {
    const [admin, guardian, issuer, holder, attacker] = await ethers.getSigners();
    const chainId = Number((await ethers.provider.getNetwork()).chainId);

    const VerifierFactory = await ethers.getContractFactory("WebAuthnP256Verifier");
    const webAuthnVerifier = await VerifierFactory.deploy();
    await webAuthnVerifier.waitForDeployment();

    const identityRegistry = await deployUups<OnChainIdentityRegistry>("OnChainIdentityRegistry", [
      admin.address,
      guardian.address,
      await webAuthnVerifier.getAddress(),
      60,
      true,
    ]);

    const didVcRegistry = await deployUups<BesuDidVcRegistry>("BesuDidVcRegistry", [
      admin.address,
      guardian.address,
      await identityRegistry.getAddress(),
    ]);

    await identityRegistry.connect(issuer).registerIdentity("issuer_corp", ethers.ZeroHash, "ipfs://issuer-meta");
    await identityRegistry.connect(holder).registerIdentity("holder_alice", ethers.ZeroHash, "ipfs://holder-meta");
    await identityRegistry.connect(attacker).registerIdentity("attacker_eve", ethers.ZeroHash, "");

    const clientMock = {
      provider: ethers.provider,
      identityRegistry: identityRegistry as unknown as Contract,
      didVcRegistry: didVcRegistry as unknown as Contract,
      manifest: {
        network: { chainId },
        contracts: {
          OAuthAuthorizationServer: ethers.ZeroAddress,
          OnChainIdentityRegistry: await identityRegistry.getAddress(),
          OnChainSessionManager: ethers.ZeroAddress,
          BesuDidVcRegistry: await didVcRegistry.getAddress(),
        },
      },
    } as unknown as OnChainOAuthClient;

    return {
      chainId,
      admin,
      guardian,
      issuer,
      holder,
      attacker,
      identityRegistry,
      didVcRegistry,
      clientMock,
    };
  }

  it("1. W3C DID Core v1.0 On-Chain Extensions: Custom VerificationMethods, Service Endpoints & Unsafe URI Rejection", async function () {
    const { chainId, guardian, holder, attacker, didVcRegistry, clientMock } = await deployW3cFixture();

    const keyId = ethers.keccak256(ethers.toUtf8Bytes("x25519-key-agreement-1"));
    const svcId = ethers.keccak256(ethers.toUtf8Bytes("didcomm-v2"));

    // Reject unsafe javascript: or plaintext remote http:// service endpoints
    await expect(
      didVcRegistry.connect(holder).setServiceEndpoint(svcId, "DIDCommMessaging", "javascript:alert(1)")
    ).to.be.reverted;
    await expect(
      didVcRegistry.connect(holder).setServiceEndpoint(svcId, "DIDCommMessaging", "http://evil.attacker/didcomm")
    ).to.be.reverted;

    // Register valid Multikey (AssertionMethod | KeyAgreement = 0x06) + DIDComm service endpoint
    await didVcRegistry
      .connect(holder)
      .addVerificationMethod(keyId, "X25519KeyAgreementKey2020", "z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc", 6);
    await didVcRegistry
      .connect(holder)
      .setServiceEndpoint(svcId, "DIDCommMessaging", "https://didcomm.besu.local/inbox");

    const didRes = await resolveDidDocument(
      clientMock,
      `did:besu:${chainId}:handle:holder_alice`,
      "https://auth.besu.local"
    );
    expect(didRes.didDocument).to.not.equal(null);
    const doc = didRes.didDocument!;
    expect(doc["@context"]).to.include("https://www.w3.org/ns/did/v1");
    expect(doc["@context"]).to.include("https://w3id.org/security/multikey/v1");
    expect(doc.verificationMethod!.some((vm) => vm.type === "X25519KeyAgreementKey2020")).to.equal(true);
    expect(doc.keyAgreement!.length).to.equal(1);
    expect(doc.service!.some((s) => s.type === "DIDCommMessaging" && s.serviceEndpoint === "https://didcomm.besu.local/inbox")).to.equal(true);
    expect(didRes.didDocumentMetadata.versionId).to.equal("3");

    // Attacker cannot revoke holder's verification method; Guardian CAN in an emergency!
    await expect(didVcRegistry.connect(attacker).revokeVerificationMethod(holder.address, keyId)).to.be.reverted;
    await didVcRegistry.connect(guardian).revokeVerificationMethod(holder.address, keyId);

    const afterRevoke = await resolveDidDocument(clientMock, `did:besu:${chainId}:handle:holder_alice`);
    expect(afterRevoke.didDocument!.verificationMethod!.some((vm) => vm.type === "X25519KeyAgreementKey2020")).to.equal(false);
    expect(afterRevoke.didDocument!.keyAgreement).to.equal(undefined);
  });

  it("2. W3C VCDM v2.0 Zero-PII Besu Anchoring, Bitstring Status List v1.0, Suspension/Reinstatement & Irreversible Revocation", async function () {
    const { admin, guardian, issuer, holder, attacker, didVcRegistry, clientMock } = await deployW3cFixture();

    // Accredit issuer via DID_ADMIN_ROLE
    await didVcRegistry
      .connect(admin)
      .setTrustedIssuer(issuer.address, true, "Besu Consortium Trust Anchor", "https://trust.besu.local");
    expect(await didVcRegistry.isTrustedIssuer(issuer.address)).to.equal(true);

    // Create W3C Bitstring Status List (purpose=0 revocation, 1024 bits = 4 uint256 words)
    const listId = ethers.keccak256(ethers.toUtf8Bytes("revocation-list-2026"));
    await didVcRegistry.connect(issuer).createStatusList(listId, 0, 1024);

    // Issue + Anchor W3C VC v2.0 on Besu bound to statusListIndex = 42
    const vc = await issueOnChainVerifiableCredential(clientMock, issuer, {
      subjectAddress: holder.address,
      ttlSeconds: 3600,
      anchorOnChain: true,
      schemaHash: DEFAULT_VC_SCHEMA_HASH,
      statusListId: listId,
      statusListIndex: 42,
      serviceBaseUrl: "https://auth.besu.local",
    });
    expect(vc.credentialStatus.type).to.equal("BitstringStatusListEntry");
    expect(vc.credentialStatus.statusListIndex).to.equal("42");

    const okCheck = await verifyOnChainVerifiableCredential(clientMock, vc, {
      requireAnchored: true,
      requireTrustedIssuer: true,
    });
    expect(okCheck.verified).to.equal(true);
    expect(okCheck.anchored).to.equal(true);
    expect(okCheck.issuerAccredited).to.equal(true);

    const credHash = computeCredentialHash(vc);

    // Temporary suspension -> verify returns credential_suspended_on_chain -> reinstate -> valid again!
    await expect(didVcRegistry.connect(attacker).suspendCredential(credHash)).to.be.reverted;
    await didVcRegistry.connect(issuer).suspendCredential(credHash);
    const suspRes = await verifyOnChainVerifiableCredential(clientMock, vc, { requireAnchored: true });
    expect(suspRes.verified).to.equal(false);
    expect(suspRes.reason).to.equal("credential_suspended_on_chain");

    await didVcRegistry.connect(issuer).reinstateCredential(credHash);
    const reinstatedRes = await verifyOnChainVerifiableCredential(clientMock, vc, { requireAnchored: true });
    expect(reinstatedRes.verified).to.equal(true);

    // Verify Bitstring bit 42 is currently 0 in live GZIP BitstringStatusListCredential
    const listBefore = await buildBitstringStatusListCredential(clientMock, listId, "https://auth.besu.local");
    expect(listBefore.credentialSubject.encodedList.startsWith("u")).to.equal(true);
    const rawBefore = zlib.gunzipSync(Buffer.from(listBefore.credentialSubject.encodedList.slice(1), "base64url"));
    expect((rawBefore[42 >> 3] & (0x80 >> (42 & 7))) !== 0).to.equal(false);

    // Permanent revocation via GUARDIAN_ROLE automatically flips bit 42 = 1 and is IRREVERSIBLE!
    await didVcRegistry.connect(guardian).revokeCredential(credHash, ethers.keccak256(ethers.toUtf8Bytes("COMPROMISED")));
    const revokedRes = await verifyOnChainVerifiableCredential(clientMock, vc, { requireAnchored: true });
    expect(revokedRes.verified).to.equal(false);
    expect(revokedRes.reason).to.equal("credential_revoked_on_chain");

    // Bitstring Status List v1.0 GZIP credential now has bit 42 == 1!
    const listAfter = await buildBitstringStatusListCredential(clientMock, listId, "https://auth.besu.local");
    const rawAfter = zlib.gunzipSync(Buffer.from(listAfter.credentialSubject.encodedList.slice(1), "base64url"));
    expect((rawAfter[42 >> 3] & (0x80 >> (42 & 7))) !== 0).to.equal(true);

    // Revoked credentials & revocation bits can NEVER be un-revoked!
    await expect(didVcRegistry.connect(issuer).reinstateCredential(credHash)).to.be.reverted;
    await expect(didVcRegistry.connect(issuer).setStatusBit(listId, 42, false)).to.be.reverted;

    // Guardian can also emergency-strip compromised Trusted Issuer accreditation immediately
    await didVcRegistry.connect(guardian).emergencyRevokeTrustedIssuer(issuer.address);
    expect(await didVcRegistry.isTrustedIssuer(issuer.address)).to.equal(false);
  });

  it("3. W3C Verifiable Presentation v2.0: Anti-Replay Challenge/Domain Binding, Holder Binding & Freeze Kill-Switch", async function () {
    const { admin, guardian, issuer, holder, attacker, identityRegistry, didVcRegistry, clientMock } =
      await deployW3cFixture();

    await didVcRegistry.connect(admin).setTrustedIssuer(issuer.address, true, "Besu Trust Anchor", "");
    const vc = await issueOnChainVerifiableCredential(clientMock, issuer, {
      subjectAddress: holder.address,
      ttlSeconds: 3600,
      anchorOnChain: true,
    });

    const challenge = "nonce-" + Date.now();
    const domain = "verifier.enterprise.local";
    const vp = await createVerifiablePresentation(clientMock, holder, {
      credentials: [vc],
      challenge,
      domain,
      ttlSeconds: 300,
    });

    // 1) Valid VP verification passes with anchor + trusted issuer checks
    const okVp = await verifyVerifiablePresentation(clientMock, vp, {
      expectedChallenge: challenge,
      expectedDomain: domain,
      requireAnchored: true,
      requireTrustedIssuer: true,
    });
    expect(okVp.verified).to.equal(true);
    expect(okVp.credentialsVerified).to.equal(1);

    // 2) Replay with wrong challenge or phishing domain -> BLOCKED
    const badChallenge = await verifyVerifiablePresentation(clientMock, vp, {
      expectedChallenge: "different-nonce",
      expectedDomain: domain,
    });
    expect(badChallenge.verified).to.equal(false);
    expect(badChallenge.reason).to.equal("vp_challenge_mismatch");

    const badDomain = await verifyVerifiablePresentation(clientMock, vp, {
      expectedChallenge: challenge,
      expectedDomain: "phishing.evil.com",
    });
    expect(badDomain.verified).to.equal(false);
    expect(badDomain.reason).to.equal("vp_domain_mismatch");

    // 3) Stolen VC presented by unauthorized attacker (holder != subject) -> BLOCKED
    const stolenVp = await createVerifiablePresentation(clientMock, attacker, {
      credentials: [vc],
      challenge,
      domain,
      ttlSeconds: 300,
    });
    const stolenRes = await verifyVerifiablePresentation(clientMock, stolenVp, {
      expectedChallenge: challenge,
      expectedDomain: domain,
    });
    expect(stolenRes.verified).to.equal(false);
    expect(stolenRes.reason).to.equal("vp_holder_subject_mismatch");

    // 4) Guardian freezes holder account -> VP immediately invalid!
    const holderId = await identityRegistry.getIdentityIdByOwner(holder.address);
    await identityRegistry.connect(guardian).setAccountFrozen(holderId, true);
    const frozenVp = await verifyVerifiablePresentation(clientMock, vp, {
      expectedChallenge: challenge,
      expectedDomain: domain,
    });
    expect(frozenVp.verified).to.equal(false);
    expect(frozenVp.reason).to.equal("vp_holder_frozen_or_deactivated");

    // 5) Expired VP rejected even if holder unfrozen
    await time.increase(400);
    const expiredVp = await verifyVerifiablePresentation(clientMock, vp, {
      expectedChallenge: challenge,
      expectedDomain: domain,
    });
    expect(expiredVp.verified).to.equal(false);
    expect(expiredVp.reason).to.equal("vp_expired");
  });

  it("4. DEEP-SEC-1 Red-Team: Post-Dated validFrom W3C VC Anchored Before Freeze+Unfreeze MUST Stay Permanently Invalid", async function () {
    const { admin, guardian, issuer, holder, identityRegistry, didVcRegistry, clientMock, chainId } =
      await deployW3cFixture();

    await didVcRegistry.connect(admin).setTrustedIssuer(issuer.address, true, "Besu Trust Anchor", "");
    const blk = await ethers.provider.getBlock("latest");
    const nowTs = Number(blk!.timestamp);
    const futureValidFrom = nowTs + 600;
    const futureValidUntil = nowTs + 3600;

    // Compromised issuer pre-signs & anchors a post-dated VC (validFrom = now + 600)
    const issuerDid = `did:besu:${chainId}:${issuer.address.toLowerCase()}`;
    const subjectDid = `did:besu:${chainId}:${holder.address.toLowerCase()}`;
    const holderId = await identityRegistry.getIdentityIdByOwner(holder.address);
    const vcId = `urn:uuid:postdated-${Date.now()}`;
    const proofValue = await issuer.signTypedData(
      {
        name: "OnChainVerifiableCredential",
        version: "2.0",
        chainId,
        verifyingContract: await identityRegistry.getAddress(),
      },
      {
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
      },
      {
        id: vcId,
        issuerDid,
        subjectDid,
        identityId: holderId,
        handle: "holder_alice",
        roles: 0n,
        validFrom: BigInt(futureValidFrom),
        validUntil: BigInt(futureValidUntil),
      }
    );

    const postDatedVc = {
      "@context": ["https://www.w3.org/ns/credentials/v2"],
      id: vcId,
      type: ["VerifiableCredential", "OnChainIdentityCredential"],
      issuer: issuerDid,
      validFrom: new Date(futureValidFrom * 1000).toISOString(),
      validUntil: new Date(futureValidUntil * 1000).toISOString(),
      credentialSubject: {
        id: subjectDid,
        identityId: holderId,
        handle: "holder_alice",
        roles: "0",
        chainId,
      },
      credentialStatus: {
        id: `evm:${chainId}:${await didVcRegistry.getAddress()}#postdated`,
        type: "OnChainIdentityRegistryStatus2026" as const,
        chainId,
        registryContract: await identityRegistry.getAddress(),
        didVcRegistryContract: await didVcRegistry.getAddress(),
      },
      proof: {
        type: "EthereumEip712Signature2021" as const,
        created: new Date(nowTs * 1000).toISOString(),
        proofPurpose: "assertionMethod" as const,
        verificationMethod: `${issuerDid}#controller-key`,
        eip712Domain: {
          name: "OnChainVerifiableCredential" as const,
          version: "2.0" as const,
          chainId,
          verifyingContract: await identityRegistry.getAddress(),
        },
        proofValue,
      },
    };

    const credHash = computeCredentialHash(postDatedVc);
    await didVcRegistry
      .connect(issuer)
      .anchorCredential(
        credHash,
        holder.address,
        DEFAULT_VC_SCHEMA_HASH,
        futureValidFrom,
        futureValidUntil,
        ethers.ZeroHash,
        0
      );

    // At now + 30s, Guardian detects compromise, freezes issuer, then admin unfreezes (lastSecurityResetAt = now + 30s)
    await time.increase(30);
    const issuerId = await identityRegistry.getIdentityIdByOwner(issuer.address);
    await identityRegistry.connect(guardian).setAccountFrozen(issuerId, true);
    await identityRegistry.connect(admin).setAccountFrozen(issuerId, false);

    // Fast-forward past validFrom (+700s): pre-freeze post-dated VC MUST STILL BE INVALID!
    await time.increase(700);
    const onChainCheck = await didVcRegistry.verifyCredentialAnchor(credHash);
    expect(onChainCheck.anchored).to.equal(true);
    expect(onChainCheck.issuerUsable).to.equal(false);
    expect(onChainCheck.valid).to.equal(false);

    const sdkCheck = await verifyOnChainVerifiableCredential(clientMock, postDatedVc, { requireAnchored: true });
    expect(sdkCheck.verified).to.equal(false);
    expect(sdkCheck.reason).to.equal("issuer_revoked_or_frozen_on_chain");
  });

  it("5. DEEP-SEC-2 Red-Team: Zero-Gas Anonymous Storage-Bloat DoS Defense, Accredited Policy, Bulk DID Wipe & VC GC", async function () {
    const { admin, guardian, issuer, holder, attacker, didVcRegistry } = await deployW3cFixture();
    const anonEoa = (await ethers.getSigners())[5];

    const key1 = ethers.keccak256(ethers.toUtf8Bytes("anon-key-1"));
    const svc1 = ethers.keccak256(ethers.toUtf8Bytes("anon-svc-1"));
    const listAnon = ethers.keccak256(ethers.toUtf8Bytes("anon-list"));
    const credAnon = ethers.keccak256(ethers.toUtf8Bytes("anon-cred"));
    const nowTs = Number((await ethers.provider.getBlock("latest"))!.timestamp);

    // 1) Unregistered 0-ETH EOA MUST be blocked from all storage-allocating DID/VC writes!
    await expect(
      didVcRegistry.connect(anonEoa).addVerificationMethod(key1, "Multikey", "z6MkTest", 1)
    ).to.be.reverted;
    await expect(
      didVcRegistry.connect(anonEoa).setServiceEndpoint(svc1, "DIDCommMessaging", "https://spam.example")
    ).to.be.reverted;
    await expect(
      didVcRegistry.connect(anonEoa).createStatusList(listAnon, 0, 1024)
    ).to.be.reverted;
    await expect(
      didVcRegistry
        .connect(anonEoa)
        .anchorCredential(credAnon, holder.address, DEFAULT_VC_SCHEMA_HASH, nowTs, nowTs + 600, ethers.ZeroHash, 0)
    ).to.be.reverted;

    // 2) Enable strict production accredited-issuer policy -> registered non-accredited attacker blocked, accredited issuer allowed
    await expect(didVcRegistry.connect(attacker).setAnchoringPolicy(true)).to.be.reverted;
    await didVcRegistry.connect(admin).setAnchoringPolicy(true);
    expect(await didVcRegistry.requireAccreditedIssuerForAnchoring()).to.equal(true);
    await didVcRegistry.connect(admin).setTrustedIssuer(issuer.address, true, "Accredited Issuer", "");

    await expect(
      didVcRegistry.connect(attacker).createStatusList(listAnon, 0, 1024)
    ).to.be.reverted;
    await expect(
      didVcRegistry
        .connect(attacker)
        .anchorCredential(credAnon, holder.address, DEFAULT_VC_SCHEMA_HASH, nowTs, nowTs + 600, ethers.ZeroHash, 0)
    ).to.be.reverted;

    // Anchoring an already-expired credential MUST revert
    await expect(
      didVcRegistry
        .connect(issuer)
        .anchorCredential(credAnon, holder.address, DEFAULT_VC_SCHEMA_HASH, nowTs - 200, nowTs - 10, ethers.ZeroHash, 0)
    ).to.be.reverted;

    // 3) Bulk emergency wipe of all custom DID verification methods by Guardian in 1 tx
    const hk1 = ethers.keccak256(ethers.toUtf8Bytes("holder-k1"));
    const hk2 = ethers.keccak256(ethers.toUtf8Bytes("holder-k2"));
    await didVcRegistry.connect(holder).addVerificationMethod(hk1, "Multikey", "z6MkOne", 1);
    await didVcRegistry.connect(holder).addVerificationMethod(hk2, "Multikey", "z6MkTwo", 2);
    await expect(didVcRegistry.connect(attacker).revokeAllVerificationMethods(holder.address)).to.be.reverted;
    await didVcRegistry.connect(guardian).revokeAllVerificationMethods(holder.address);
    const methodsAfter = await didVcRegistry.getVerificationMethods(holder.address);
    expect(methodsAfter.length).to.equal(2);
    expect(methodsAfter.every((m) => !m.active)).to.equal(true);

    // 4) Permissionless VC Storage GC: prunes expired active VCs while permanently preserving REVOKED tombstones!
    const hExpire = ethers.keccak256(ethers.toUtf8Bytes("vc-will-expire"));
    const hRevoked = ethers.keccak256(ethers.toUtf8Bytes("vc-revoked-tombstone"));
    await didVcRegistry
      .connect(issuer)
      .anchorCredential(hExpire, holder.address, DEFAULT_VC_SCHEMA_HASH, nowTs, nowTs + 120, ethers.ZeroHash, 0);
    await didVcRegistry
      .connect(issuer)
      .anchorCredential(hRevoked, holder.address, DEFAULT_VC_SCHEMA_HASH, nowTs, nowTs + 120, ethers.ZeroHash, 0);
    await didVcRegistry.connect(issuer).revokeCredential(hRevoked, ethers.keccak256(ethers.toUtf8Bytes("BREACH")));

    await time.increase(200);
    await didVcRegistry.connect(anonEoa).pruneExpiredCredentials([hExpire, hRevoked]);

    // Expired active VC reclaimed from state; REVOKED tombstone preserved permanently!
    await expect(didVcRegistry.getCredentialAnchor(hExpire)).to.be.reverted;
    const revAnchor = await didVcRegistry.getCredentialAnchor(hRevoked);
    expect(Number(revAnchor.status)).to.equal(3);

    // 5) FINAL-SEC-1: Status List slot collision prevention — 2nd VC MUST NOT reuse an already allocated index!
    const collisionList = ethers.keccak256(ethers.toUtf8Bytes("collision-guard-list"));
    await didVcRegistry.connect(issuer).createStatusList(collisionList, 0, 1024);
    expect(await didVcRegistry.isStatusSlotAllocated(collisionList, 77)).to.equal(false);

    const hSlotA = ethers.keccak256(ethers.toUtf8Bytes("vc-slot-77-A"));
    const hSlotB = ethers.keccak256(ethers.toUtf8Bytes("vc-slot-77-B"));
    const latestTs = Number((await ethers.provider.getBlock("latest"))!.timestamp);
    await didVcRegistry
      .connect(issuer)
      .anchorCredential(hSlotA, holder.address, DEFAULT_VC_SCHEMA_HASH, latestTs, latestTs + 600, collisionList, 77);
    expect(await didVcRegistry.isStatusSlotAllocated(collisionList, 77)).to.equal(true);
    await expect(
      didVcRegistry
        .connect(issuer)
        .anchorCredential(hSlotB, holder.address, DEFAULT_VC_SCHEMA_HASH, latestTs, latestTs + 600, collisionList, 77)
    ).to.be.reverted;
  });
});
