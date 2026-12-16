// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/**
 * @title IOAuthTypes
 * @notice Canonical data structures, enums, and RFC 6749/7636/7662/8414/8628/9449/9700 types
 *         shared across the 100% On-Chain OAuth 2.0 Smart Contract Suite.
 */
library OAuthConstants {
    // OAuth 2.0 Grant Type Bitmask (RFC 6749 + RFC 8628)
    uint8 internal constant GRANT_AUTHORIZATION_CODE = 1 << 0; // 1
    uint8 internal constant GRANT_CLIENT_CREDENTIALS = 1 << 1; // 2
    uint8 internal constant GRANT_REFRESH_TOKEN      = 1 << 2; // 4
    uint8 internal constant GRANT_DEVICE_CODE        = 1 << 3; // 8
    uint8 internal constant ALL_GRANTS_MASK =
        GRANT_AUTHORIZATION_CODE | GRANT_CLIENT_CREDENTIALS | GRANT_REFRESH_TOKEN | GRANT_DEVICE_CODE;

    // Canonical scope identifier for Refresh Token issuance
    bytes32 internal constant SCOPE_OFFLINE_ACCESS = keccak256("offline_access");

    // Security & DoS bounds
    uint256 internal constant MAX_SCOPES_PER_CLIENT = 32;
    uint256 internal constant MAX_SCOPES_PER_TOKEN = 16;
    uint256 internal constant MAX_REDIRECT_URIS_PER_CLIENT = 10;
    uint256 internal constant MAX_NAME_LENGTH = 128;
    uint256 internal constant MAX_DESCRIPTION_LENGTH = 256;
    uint256 internal constant MAX_URI_LENGTH = 256;
    uint256 internal constant MAX_PRUNE_BATCH = 50;
    uint256 internal constant MAX_PAGE_SIZE = 100;
    uint256 internal constant DEVICE_COMMIT_MAX_AGE_BLOCKS = 100;

    // PKCE RFC 7636 §4.1 code_verifier length bounds
    uint256 internal constant MIN_CODE_VERIFIER_LENGTH = 43;
    uint256 internal constant MAX_CODE_VERIFIER_LENGTH = 128;
}

interface IOAuthTypes {
    enum ClientType {
        CONFIDENTIAL,
        PUBLIC
    }

    enum TokenType {
        ACCESS,
        REFRESH
    }

    enum DeviceAuthStatus {
        NONE,
        PENDING,
        APPROVED,
        DENIED,
        CONSUMED
    }

    enum RefreshStatus {
        OK,
        COMPROMISED
    }

    struct ScopeInfo {
        bytes32 scopeId;
        string name;
        string description;
        bool active;
        uint64 createdAt;
    }

    struct ClientInfo {
        bytes32 clientId;
        string name;
        address owner;
        address authKey;
        ClientType clientType;
        uint8 allowedGrants;
        bytes32[] redirectUriHashes;
        bytes32[] allowedScopeIds;
        bool active;
        uint64 createdAt;
    }

    struct RegisterClientParams {
        string name;
        address authKey;
        ClientType clientType;
        uint8 allowedGrants;
        string[] redirectUris;
        bytes32[] allowedScopeIds;
    }

    struct AuthorizeParams {
        bytes32 clientId;
        address cnfKey;
        string redirectUri;
        bytes32 codeChallenge;
        bytes32[] scopeIds;
        bytes32 stateHash;
    }

    struct AuthorizeWithSigParams {
        address subject;
        bytes32 clientId;
        address cnfKey;
        string redirectUri;
        bytes32 codeChallenge;
        bytes32[] scopeIds;
        bytes32 stateHash;
        uint64 deadline;
    }

    struct AuthorizationCodeView {
        bytes32 authCodeId;
        bytes32 clientId;
        address subject;
        address cnfKey;
        bytes32 redirectUriHash;
        bytes32 codeChallenge;
        bytes32 stateHash;
        bytes32[] scopeIds;
        uint64 issuedAt;
        uint64 expiresAt;
        bool used;
        bool issueRefreshToken;
    }

    struct TokenPair {
        bytes32 accessTokenId;
        bytes32 refreshTokenId;
        bytes32 familyId;
        uint64 accessExpiresAt;
        uint64 refreshExpiresAt;
    }

    struct RotateResult {
        RefreshStatus status;
        TokenPair tokens;
    }

    struct IntrospectionResult {
        bool active;
        bytes32 tokenId;
        bytes32 familyId;
        bytes32 clientId;
        address subject;
        address cnfKey;
        TokenType tokenType;
        uint64 issuedAt;
        uint64 expiresAt;
        bool revoked;
        bytes32[] scopeIds;
    }

    struct PopAssertion {
        bytes32 tokenId;
        address targetResource;
        bytes4 targetSelector;
        uint256 nonce;
        uint64 deadline;
    }

    struct DeviceAuthView {
        bytes32 deviceCode;
        bytes32 userCodeHash;
        bytes32 clientId;
        address cnfKey;
        address subject;
        bytes32[] scopeIds;
        uint64 issuedAt;
        uint64 expiresAt;
        uint64 lastPolledAt;
        DeviceAuthStatus status;
    }

    struct ServerMetadata {
        uint256 chainId;
        address authorizationServer;
        address scopeRegistry;
        address clientRegistry;
        address tokenManager;
        string pkceMethod;
        string protocolVersion;
        uint8 supportedGrants;
        uint64 authCodeTtl;
        uint64 accessTokenTtl;
        uint64 refreshTokenTtl;
        uint64 deviceCodeTtl;
        uint64 devicePollInterval;
        bytes32 eip712DomainSeparator;
    }
}
