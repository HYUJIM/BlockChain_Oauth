// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {WebAuthn} from "@openzeppelin/contracts/utils/cryptography/WebAuthn.sol";
import {IOnChainAuthTypes} from "./IOnChainAuthTypes.sol";

interface IOnChainIdentityRegistry is IOnChainAuthTypes {
    event OpenIdentityRegistrationUpdated(bool open, address indexed updatedBy);
    event IdentityRegistered(
        bytes32 indexed identityId,
        address indexed owner,
        bytes32 indexed handleHash,
        string handle
    );
    event IdentityMetadataUpdated(bytes32 indexed identityId, bytes32 metadataHash, string encryptedMetadataUri);
    event IdentityRolesUpdated(bytes32 indexed identityId, uint256 roles, address indexed updatedBy);
    event MfaPolicyUpdated(bytes32 indexed identityId, bool mfaRequired);
    event AccountFrozen(bytes32 indexed identityId, bool frozen, address indexed triggeredBy);
    event AccountDeactivated(bytes32 indexed identityId, address indexed owner);
    event OwnerKeyRotated(bytes32 indexed identityId, address indexed previousOwner, address indexed newOwner);

    event PasskeyAdded(
        bytes32 indexed identityId,
        bytes32 indexed credentialIdHash,
        bytes32 rpIdHash,
        string label
    );
    event PasskeyRevoked(bytes32 indexed identityId, bytes32 indexed credentialIdHash);

    event RecoveryConfigured(bytes32 indexed identityId, uint8 threshold, uint64 delaySeconds, uint256 guardianCount);
    event RecoveryInitiated(
        bytes32 indexed recoveryId,
        bytes32 indexed identityId,
        address indexed proposedOwner,
        address initiator,
        uint64 executeAfter
    );
    event RecoveryApproved(bytes32 indexed recoveryId, bytes32 indexed identityId, address indexed guardian);
    event RecoveryCancelled(bytes32 indexed recoveryId, bytes32 indexed identityId, address indexed cancelledBy);
    event RecoveryExecuted(
        bytes32 indexed recoveryId,
        bytes32 indexed identityId,
        address indexed previousOwner,
        address newOwner
    );

    function registerIdentity(
        string calldata handle,
        bytes32 metadataHash,
        string calldata encryptedMetadataUri
    ) external returns (bytes32 identityId);

    function registerIdentityWithPasskey(
        string calldata handle,
        bytes32 metadataHash,
        string calldata encryptedMetadataUri,
        bytes32 credentialIdHash,
        bytes32 qx,
        bytes32 qy,
        bytes32 rpIdHash,
        string calldata passkeyLabel
    ) external returns (bytes32 identityId);

    function provisionIdentity(
        address owner,
        string calldata handle,
        bytes32 metadataHash,
        string calldata encryptedMetadataUri,
        uint256 roles
    ) external returns (bytes32 identityId);

    function setOpenIdentityRegistration(bool open) external;
    function openIdentityRegistration() external view returns (bool);

    function updateMetadata(bytes32 metadataHash, string calldata encryptedMetadataUri) external;
    function setMfaRequired(bool required) external;
    function setAccountFrozen(bytes32 identityId, bool frozen) external;
    function setIdentityRoles(bytes32 identityId, uint256 roles) external;
    function deactivateAccount() external;
    function revokeAllPasskeys() external;

    function rotateOwnerKey(
        address newOwner,
        uint64 deadline,
        bytes calldata newOwnerConsentSig
    ) external;

    function addPasskey(
        bytes32 credentialIdHash,
        bytes32 qx,
        bytes32 qy,
        bytes32 rpIdHash,
        string calldata label
    ) external;

    function revokePasskey(bytes32 credentialIdHash) external;

    function verifyPasskeyAssertion(
        bytes32 identityId,
        bytes32 credentialIdHash,
        bytes calldata challenge,
        WebAuthn.WebAuthnAuth calldata auth
    ) external view returns (bool);

    function configureRecovery(
        address[] calldata guardians,
        uint8 threshold,
        uint64 delaySeconds
    ) external;

    function initiateRecovery(bytes32 identityId, address proposedOwner) external returns (bytes32 recoveryId);
    function approveRecovery(bytes32 recoveryId) external;
    function cancelRecovery(bytes32 recoveryId) external;
    function executeRecovery(bytes32 recoveryId) external;

    function setSessionManager(address sessionManager) external;

    function getIdentity(bytes32 identityId) external view returns (IdentityView memory);
    function getIdentityByOwner(address owner) external view returns (IdentityView memory);
    function getIdentityIdByOwner(address owner) external view returns (bytes32);
    function getIdentityIdByHandle(string calldata handle) external view returns (bytes32);
    function isIdentityUsable(bytes32 identityId) external view returns (bool);
    function isOwnerUsableForIssuedAt(address owner, uint64 issuedAt) external view returns (bool);
    function getPasskey(bytes32 identityId, bytes32 credentialIdHash) external view returns (PasskeyView memory);
    function getPasskeyIds(bytes32 identityId) external view returns (bytes32[] memory);
    function getRecoveryConfig(bytes32 identityId) external view returns (RecoveryConfigView memory);
    function getRecoveryRequest(bytes32 recoveryId) external view returns (RecoveryRequestView memory);
    function getValidRecoveryApprovalCount(bytes32 recoveryId) external view returns (uint256);
    function getIdentityCount() external view returns (uint256);
    function getIdentityIdsPaginated(uint256 offset, uint256 limit) external view returns (bytes32[] memory);
}
