// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/**
 * @title IBesuDidVcRegistry
 * @notice Interface for Hyperledger Besu on-chain W3C DID Core v1.0, W3C Verifiable Credentials
 *         Data Model v2.0 Zero-PII Anchoring, W3C Bitstring Status List v1.0, and Trusted Issuer Registry.
 */
interface IBesuDidVcRegistry {
    struct VerificationMethodView {
        bytes32 keyId;
        string methodType;
        string publicKeyMultibase;
        uint8 relationships;
        uint64 createdAt;
        uint64 revokedAt;
        bool active;
    }

    struct ServiceEndpointView {
        bytes32 serviceId;
        string serviceType;
        string endpointUri;
        uint64 updatedAt;
        bool active;
    }

    struct TrustedIssuerView {
        address issuer;
        bool accredited;
        string name;
        string metadataUri;
        uint64 accreditedAt;
        uint64 updatedAt;
    }

    struct StatusListView {
        bytes32 listId;
        address issuer;
        uint8 purpose; // 0 = revocation, 1 = suspension
        uint32 size;
        uint64 createdAt;
        uint64 updatedAt;
        bool active;
    }

    struct CredentialAnchorView {
        bytes32 credentialHash;
        address issuer;
        address subject;
        bytes32 schemaHash;
        uint64 validFrom;
        uint64 validUntil;
        uint64 anchoredAt;
        uint64 statusUpdatedAt;
        bytes32 statusListId;
        uint32 statusListIndex;
        bool hasStatusList;
        uint8 status; // 0 = NONE, 1 = ACTIVE, 2 = SUSPENDED, 3 = REVOKED
    }

    struct CredentialVerificationView {
        bool anchored;
        bool valid;
        uint8 status;
        address issuer;
        address subject;
        bytes32 schemaHash;
        uint64 validFrom;
        uint64 validUntil;
        bool issuerAccredited;
        bool issuerUsable;
        bool subjectUsable;
        bool statusBitSet;
    }

    event VerificationMethodAdded(
        address indexed controller,
        bytes32 indexed keyId,
        string methodType,
        uint8 relationships
    );
    event VerificationMethodRevoked(
        address indexed controller,
        bytes32 indexed keyId,
        address indexed revokedBy
    );
    event ServiceEndpointSet(
        address indexed controller,
        bytes32 indexed serviceId,
        string serviceType,
        string endpointUri
    );
    event ServiceEndpointRemoved(address indexed controller, bytes32 indexed serviceId);
    event TrustedIssuerUpdated(
        address indexed issuer,
        bool accredited,
        string name,
        address indexed updatedBy
    );
    event StatusListCreated(
        bytes32 indexed listId,
        address indexed issuer,
        uint8 purpose,
        uint32 size
    );
    event StatusListBitUpdated(
        bytes32 indexed listId,
        uint32 indexed index,
        bool status,
        address indexed updatedBy
    );
    event CredentialAnchored(
        bytes32 indexed credentialHash,
        address indexed issuer,
        address indexed subject,
        bytes32 schemaHash,
        uint64 validFrom,
        uint64 validUntil,
        bytes32 statusListId,
        uint32 statusListIndex
    );
    event CredentialRevoked(
        bytes32 indexed credentialHash,
        address indexed issuer,
        address indexed revokedBy,
        bytes32 reasonCode
    );
    event CredentialSuspended(bytes32 indexed credentialHash, address indexed issuer);
    event CredentialReinstated(bytes32 indexed credentialHash, address indexed issuer);
    event AnchoringPolicyUpdated(bool requireAccreditedIssuer, address indexed updatedBy);
    event CredentialAnchorPruned(bytes32 indexed credentialHash, address indexed prunedBy);

    function setAnchoringPolicy(bool requireAccreditedIssuer) external;
    function requireAccreditedIssuerForAnchoring() external view returns (bool);

    function addVerificationMethod(
        bytes32 keyId,
        string calldata methodType,
        string calldata publicKeyMultibase,
        uint8 relationships
    ) external;

    function revokeVerificationMethod(address controller, bytes32 keyId) external;
    function revokeAllVerificationMethods(address controller) external;

    function setServiceEndpoint(
        bytes32 serviceId,
        string calldata serviceType,
        string calldata endpointUri
    ) external;

    function removeServiceEndpoint(bytes32 serviceId) external;

    function setTrustedIssuer(
        address issuer,
        bool accredited,
        string calldata name,
        string calldata metadataUri
    ) external;

    function emergencyRevokeTrustedIssuer(address issuer) external;

    function createStatusList(bytes32 listId, uint8 purpose, uint32 size) external;

    function setStatusBit(bytes32 listId, uint32 index, bool status) external;

    function batchSetStatusBits(
        bytes32 listId,
        uint32[] calldata indices,
        bool[] calldata statuses
    ) external;

    function anchorCredential(
        bytes32 credentialHash,
        address subject,
        bytes32 schemaHash,
        uint64 validFrom,
        uint64 validUntil,
        bytes32 statusListId,
        uint32 statusListIndex
    ) external;

    function revokeCredential(bytes32 credentialHash, bytes32 reasonCode) external;
    function suspendCredential(bytes32 credentialHash) external;
    function reinstateCredential(bytes32 credentialHash) external;
    function pruneExpiredCredentials(bytes32[] calldata credentialHashes) external returns (uint256 pruned);

    function getVerificationMethods(address controller) external view returns (VerificationMethodView[] memory);
    function getServiceEndpoints(address controller) external view returns (ServiceEndpointView[] memory);
    function getDidDocumentVersion(address controller) external view returns (uint64 versionId, uint64 updatedAt);

    function isTrustedIssuer(address issuer) external view returns (bool);
    function getTrustedIssuer(address issuer) external view returns (TrustedIssuerView memory);

    function getStatusList(bytes32 listId) external view returns (StatusListView memory);
    function getStatusBit(bytes32 listId, uint32 index) external view returns (bool);
    function isStatusSlotAllocated(bytes32 listId, uint32 index) external view returns (bool);
    function getStatusListWords(
        bytes32 listId,
        uint32 startWord,
        uint32 wordCount
    ) external view returns (uint256[] memory);

    function getCredentialAnchor(bytes32 credentialHash) external view returns (CredentialAnchorView memory);
    function verifyCredentialAnchor(bytes32 credentialHash) external view returns (CredentialVerificationView memory);
}
