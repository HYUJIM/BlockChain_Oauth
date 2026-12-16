// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IOAuthTypes} from "./IOAuthTypes.sol";

interface IOAuthAuthorizationServer is IOAuthTypes {
    event AuthorizationCodeIssued(
        bytes32 indexed authCodeId,
        bytes32 indexed clientId,
        address indexed subject,
        address cnfKey,
        bytes32 stateHash,
        uint64 expiresAt
    );
    event AuthorizationCodeExchanged(
        bytes32 indexed authCodeId,
        bytes32 indexed clientId,
        bytes32 indexed accessTokenId,
        bytes32 refreshTokenId
    );
    event ClientCredentialsTokenIssued(
        bytes32 indexed clientId,
        bytes32 indexed accessTokenId,
        address cnfKey,
        uint64 expiresAt
    );
    event DeviceCodeRequested(
        bytes32 indexed deviceCode,
        bytes32 indexed clientId,
        bytes32 indexed userCodeHash,
        uint64 expiresAt
    );
    event DeviceDecisionCommitted(bytes32 indexed commitment, address indexed committer, uint256 commitBlock);
    event DeviceCodeApproved(bytes32 indexed deviceCode, bytes32 indexed clientId, address indexed subject);
    event DeviceCodeDenied(bytes32 indexed deviceCode, bytes32 indexed clientId, address indexed subject);
    event DeviceCodeExchanged(
        bytes32 indexed deviceCode,
        bytes32 indexed clientId,
        bytes32 indexed accessTokenId,
        bytes32 refreshTokenId
    );
    event ExpiredAuthCodesPruned(uint256 count, address indexed pruner);
    event ExpiredDeviceCodesPruned(uint256 count, address indexed pruner);
    event ServerTtlUpdated(
        uint64 authCodeTtl,
        uint64 accessTokenTtl,
        uint64 refreshTokenTtl,
        uint64 deviceCodeTtl,
        uint64 devicePollInterval
    );

    // Grant 1: Authorization Code + PKCE (S256)
    function authorize(AuthorizeParams calldata params) external returns (bytes32 authCodeId);
    function authorizeWithSig(
        AuthorizeWithSigParams calldata params,
        bytes calldata signature
    ) external returns (bytes32 authCodeId);
    function exchangeAuthorizationCode(
        bytes32 authCodeId,
        string calldata codeVerifier,
        string calldata redirectUri
    ) external returns (TokenPair memory);

    // Grant 2: Client Credentials (M2M)
    function issueClientCredentialsToken(
        bytes32 clientId,
        bytes32[] calldata scopeIds,
        address cnfKey
    ) external returns (bytes32 accessTokenId, uint64 expiresAt);

    // Grant 3: Refresh Token Rotation & Reuse Detection
    function refreshAccessToken(
        bytes32 refreshTokenId,
        bytes32[] calldata requestedScopeIds,
        address newCnfKey
    ) external returns (RotateResult memory);

    // Grant 4: Front-Run-Proof & Privacy-Hardened Device Authorization Grant (RFC 8628)
    // Domain-separated userCodeHash = keccak256(abi.encodePacked(chainId, authServer, clientId, userCode))
    // 2-step 1-block Commit-Reveal prevents malicious-validator mempool front-running & session fixation.
    function computeDeviceUserCodeHash(bytes32 clientId, string calldata userCode) external view returns (bytes32);
    function computeDeviceDecisionCommitment(
        address subject,
        bytes32 userCodeHash,
        bytes32 expectedClientId,
        bytes32 expectedScopesHash,
        bytes32 salt,
        bool approve
    ) external pure returns (bytes32);
    function requestDeviceCode(
        bytes32 clientId,
        bytes32[] calldata scopeIds,
        address cnfKey,
        bytes32 userCodeHash
    ) external returns (bytes32 deviceCode, uint64 expiresAt, uint64 pollInterval);
    function commitDeviceDecision(bytes32 commitment) external;
    function revealDeviceDecision(
        string calldata userCode,
        bytes32 expectedClientId,
        bytes32 expectedScopesHash,
        bytes32 salt,
        bool approve
    ) external;
    function exchangeDeviceCode(bytes32 deviceCode) external returns (TokenPair memory);

    // Permissionless On-Chain Storage Garbage Collection (Pruning)
    function pruneExpiredAuthCodes(bytes32[] calldata authCodeIds) external returns (uint256 prunedCount);
    function pruneExpiredDeviceCodes(bytes32[] calldata deviceCodeIds) external returns (uint256 prunedCount);

    // Views & RFC 8414 Metadata
    function getAuthorizationCode(bytes32 authCodeId) external view returns (AuthorizationCodeView memory);
    function getDeviceAuthorization(bytes32 deviceCode) external view returns (DeviceAuthView memory);
    function getDeviceCodeByUserCode(bytes32 clientId, string calldata userCode) external view returns (bytes32);
    function getServerMetadata() external view returns (ServerMetadata memory);
}
