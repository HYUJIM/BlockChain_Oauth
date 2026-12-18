// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {WebAuthn} from "@openzeppelin/contracts/utils/cryptography/WebAuthn.sol";

/**
 * @title IOnChainAuthTypes
 * @notice Canonical types, constants, RBAC role flags, and custom errors for the
 *         100% On-Chain Blockchain Authentication, Passkey/WebAuthn (P-256), Social Recovery,
 *         Multi-Device Session, and OpenID Connect (OIDC) Layer.
 */
library OnChainAuthConstants {
    // RBAC Bitmask Roles (extensible up to 256 roles; checked live with zero gas)
    uint256 internal constant ROLE_USER     = 1 << 0;
    uint256 internal constant ROLE_OPERATOR = 1 << 1;
    uint256 internal constant ROLE_AUDITOR  = 1 << 2;
    uint256 internal constant ROLE_ADMIN    = 1 << 3;

    // Canonical OIDC scope identifier matching OAuthScopeRegistry ("openid")
    bytes32 internal constant SCOPE_OPENID = keccak256("openid");

    // Security & DoS bounds
    uint256 internal constant MIN_HANDLE_LENGTH = 3;
    uint256 internal constant MAX_HANDLE_LENGTH = 32;
    uint256 internal constant MAX_LABEL_LENGTH = 64;
    uint256 internal constant MAX_URI_LENGTH = 256;
    uint256 internal constant MAX_PASSKEYS_PER_IDENTITY = 8;
    uint256 internal constant MAX_RECOVERY_GUARDIANS = 10;
    uint256 internal constant MAX_SESSIONS_PER_IDENTITY_HISTORY = 200;
    uint256 internal constant MAX_SESSION_TTL = 30 days;
    uint256 internal constant MIN_SESSION_TTL = 60;
    uint256 internal constant MAX_RECOVERY_DELAY = 30 days;
    uint256 internal constant RECOVERY_REQUEST_EXPIRY = 7 days;
    uint256 internal constant MAX_PRUNE_BATCH = 50;
    uint256 internal constant MAX_PAGE_SIZE = 100;
}

library OnChainAuthErrors {
    error ZeroAddress();
    error InvalidInput(string reason);
    error LimitExceeded(string field, uint256 maxAllowed);
    error IdentityAlreadyExists(address owner);
    error HandleAlreadyTaken(bytes32 handleHash);
    error IdentityNotFound(bytes32 identityId);
    error IdentityInactive(bytes32 identityId);
    error IdentityFrozen(bytes32 identityId);
    error Unauthorized(address caller);
    error InvalidPublicKey();
    error CredentialAlreadyRegistered(bytes32 credentialIdHash);
    error CredentialNotFound(bytes32 credentialIdHash);
    error CredentialRevoked(bytes32 credentialIdHash);
    error InvalidRpIdHash();
    error InvalidWebAuthnAssertion();
    error InvalidSignature();
    error ExpiredDeadline(uint64 deadline, uint64 currentTimestamp);
    error MfaRequired(bytes32 identityId);
    error RecoveryNotConfigured(bytes32 identityId);
    error RecoveryNotFound(bytes32 recoveryId);
    error RecoveryNotPending(bytes32 recoveryId);
    error RecoveryAlreadyApproved(bytes32 recoveryId, address guardian);
    error RecoveryTimelockNotElapsed(uint64 executeAfter, uint64 currentTimestamp);
    error RecoveryThresholdNotMet(uint256 currentValid, uint256 required);
    error RecoveryExpired(uint64 expiredAt, uint64 currentTimestamp);
    error RecoveryAlreadyInitiatedByGuardian(bytes32 identityId, address guardian);
    error RegistrationClosed();
    error ReservedHandle(bytes32 handleHash);
    error SessionNotFound(bytes32 sessionId);
    error SessionInvalid(bytes32 sessionId);
    error SessionPopNonceUsed(address sessionKey, uint256 nonce);
}

interface IOnChainAuthTypes {
    enum AuthMethod {
        WALLET,
        PASSKEY,
        MFA_WALLET_PASSKEY,
        OAUTH_TOKEN
    }

    enum RecoveryStatus {
        NONE,
        PENDING,
        EXECUTED,
        CANCELLED
    }

    struct IdentityView {
        bytes32 identityId;
        address owner;
        string handle;
        bytes32 metadataHash;
        string encryptedMetadataUri;
        uint256 roles;
        uint64 createdAt;
        uint64 updatedAt;
        uint64 recoveryEpoch;
        uint32 activePasskeyCount;
        bool active;
        bool frozen;
        bool mfaRequired;
    }

    struct PasskeyView {
        bytes32 credentialIdHash;
        bytes32 qx;
        bytes32 qy;
        bytes32 rpIdHash;
        string label;
        uint64 createdAt;
        bool active;
    }

    struct RecoveryConfigView {
        address[] guardians;
        uint8 threshold;
        uint64 delaySeconds;
    }

    struct RecoveryRequestView {
        bytes32 recoveryId;
        bytes32 identityId;
        address proposedOwner;
        uint64 createdAt;
        uint64 executeAfter;
        uint64 recoveryEpoch;
        uint256 validApprovals;
        uint8 requiredThreshold;
        RecoveryStatus status;
    }

    struct SessionView {
        bytes32 sessionId;
        bytes32 identityId;
        address owner;
        address sessionKey;
        bytes32 domainHash;
        bytes32 deviceLabelHash;
        uint64 issuedAt;
        uint64 expiresAt;
        uint64 epoch;
        AuthMethod authMethod;
        bool revoked;
        bool active;
    }

    struct LoginWithSigParams {
        bytes32 identityId;
        address sessionKey;
        bytes32 domainHash;
        bytes32 deviceLabelHash;
        uint64 ttl;
        uint64 deadline;
    }

    struct LoginWithPasskeyParams {
        bytes32 identityId;
        bytes32 credentialIdHash;
        address sessionKey;
        bytes32 domainHash;
        bytes32 deviceLabelHash;
        uint64 ttl;
        uint64 deadline;
        WebAuthn.WebAuthnAuth auth;
    }

    struct SessionPopAssertion {
        bytes32 sessionId;
        bytes32 domainHash;
        bytes32 actionHash;
        uint256 nonce;
        uint64 deadline;
    }

    struct OidcClaims {
        bool active;
        bytes32 identityId;
        address owner;
        string handle;
        uint256 roles;
        bytes32 metadataHash;
        string encryptedMetadataUri;
        uint64 authTime;
        uint64 expiresAt;
        AuthMethod authMethod;
        bool mfaEnabled;
        string acr;
    }
}
