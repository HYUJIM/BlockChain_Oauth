// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IOnChainAuthTypes} from "./IOnChainAuthTypes.sol";
import {IOAuthTypes} from "./IOAuthTypes.sol";

interface IOnChainSessionManager is IOnChainAuthTypes {
    event SessionCreated(
        bytes32 indexed sessionId,
        bytes32 indexed identityId,
        address indexed owner,
        address sessionKey,
        bytes32 domainHash,
        AuthMethod authMethod,
        uint64 expiresAt
    );
    event SessionRevoked(bytes32 indexed sessionId, bytes32 indexed identityId, address indexed revokedBy);
    event GlobalLogoutExecuted(bytes32 indexed identityId, uint64 newEpoch, address indexed triggeredBy);
    event SessionPopConsumed(bytes32 indexed sessionId, address indexed sessionKey, uint256 nonce);
    event SessionsPruned(uint256 count, address indexed pruner);

    function loginWithWallet(
        address sessionKey,
        bytes32 domainHash,
        bytes32 deviceLabelHash,
        uint64 ttl
    ) external returns (bytes32 sessionId);

    function loginWithSignature(
        LoginWithSigParams calldata params,
        bytes calldata signature
    ) external returns (bytes32 sessionId);

    function loginWithPasskey(
        LoginWithPasskeyParams calldata params
    ) external returns (bytes32 sessionId);

    function loginWithMfa(
        LoginWithPasskeyParams calldata params,
        bytes calldata walletSignature
    ) external returns (bytes32 sessionId);

    function logoutSession(bytes32 sessionId) external;
    function logoutAllSessions(bytes32 identityId) external;
    function revokeAllSessionsFromRegistry(bytes32 identityId) external;

    function verifySession(
        bytes32 sessionId,
        bytes32 expectedDomainHash
    )
        external
        view
        returns (
            bool active,
            bytes32 identityId,
            address owner,
            address sessionKey,
            uint256 roles,
            AuthMethod authMethod,
            uint64 expiresAt
        );

    function verifySessionPopView(
        SessionPopAssertion calldata pop,
        bytes calldata signature
    ) external view returns (bool active, bytes32 identityId, address owner, uint256 roles);

    function verifyAndConsumeSessionPop(
        SessionPopAssertion calldata pop,
        bytes calldata signature
    ) external returns (bytes32 identityId, address owner, uint256 roles);

    function getSession(bytes32 sessionId) external view returns (SessionView memory);
    function getSessionEpoch(bytes32 identityId) external view returns (uint64);
    function getLoginNonce(bytes32 identityId) external view returns (uint256);
    function getIdentitySessionIdsPaginated(
        bytes32 identityId,
        uint256 offset,
        uint256 limit
    ) external view returns (bytes32[] memory);

    function getOidcClaims(bytes32 sessionId, bytes32 expectedDomainHash) external view returns (OidcClaims memory);
    function getOidcClaimsForOAuthToken(bytes32 accessTokenId) external view returns (OidcClaims memory);

    function verifyOAuthPopAndGetOidcClaims(
        IOAuthTypes.PopAssertion calldata pop,
        bytes calldata signature
    ) external view returns (bool popValid, OidcClaims memory claims);

    function verifySessionPopAndGetOidcClaims(
        SessionPopAssertion calldata pop,
        bytes calldata signature
    ) external view returns (bool popValid, OidcClaims memory claims);

    function pruneExpiredSessions(bytes32[] calldata sessionIds) external returns (uint256 pruned);
}
