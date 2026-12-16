// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IOAuthTypes} from "./IOAuthTypes.sol";

interface IOAuthTokenManager is IOAuthTypes {
    event TokenIssued(
        bytes32 indexed tokenId,
        bytes32 indexed familyId,
        bytes32 indexed clientId,
        address subject,
        address cnfKey,
        TokenType tokenType,
        uint64 expiresAt
    );
    event TokenRevoked(bytes32 indexed tokenId, bytes32 indexed clientId, address indexed revoker);
    event TokenFamilyRevoked(bytes32 indexed familyId, address indexed revoker);
    event TokenFamilyCompromised(
        bytes32 indexed familyId,
        bytes32 indexed reusedRefreshTokenId,
        bytes32 indexed clientId,
        address subject,
        address presenter
    );
    event RefreshTokenRotated(
        bytes32 indexed oldRefreshTokenId,
        bytes32 indexed newRefreshTokenId,
        bytes32 indexed newAccessTokenId,
        bytes32 familyId
    );
    event UserClientGrantsRevoked(address indexed subject, bytes32 indexed clientId, uint64 newEpoch);
    event ClientAllTokensRevoked(bytes32 indexed clientId, uint64 newEpoch);
    event PopNonceConsumed(address indexed cnfKey, uint256 indexed nonce, bytes32 indexed tokenId);
    event TokensPruned(uint256 count, address indexed pruner);

    function mintTokenSet(
        bytes32 clientId,
        address subject,
        address cnfKey,
        bytes32[] calldata scopeIds,
        uint64 accessTtl,
        bool issueRefreshToken,
        uint64 refreshTtl
    ) external returns (TokenPair memory);

    function rotateRefreshToken(
        bytes32 refreshTokenId,
        address presenter,
        bytes32[] calldata requestedScopeIds,
        address newCnfKey,
        uint64 accessTtl,
        uint64 refreshTtl
    ) external returns (RotateResult memory);

    function revokeToken(bytes32 tokenId) external;
    function revokeFamily(bytes32 familyId) external;
    function revokeUserClientGrants(bytes32 clientId) external;
    function revokeAllClientTokens(bytes32 clientId) external;
    function pruneExpiredTokens(bytes32[] calldata tokenIds) external returns (uint256 prunedCount);

    function introspect(bytes32 tokenId) external view returns (IntrospectionResult memory);
    function hasScope(bytes32 tokenId, bytes32 scopeId) external view returns (bool);
    function verifyAccess(
        bytes32 tokenId,
        address presenter,
        bytes32 requiredScopeId
    ) external view returns (bool active, address subject, bytes32 clientId);

    function verifyPopView(
        PopAssertion calldata pop,
        bytes32 requiredScopeId,
        bytes calldata signature
    ) external view returns (bool active, address subject, bytes32 clientId);

    function verifyAndConsumePop(
        PopAssertion calldata pop,
        bytes32 requiredScopeId,
        bytes calldata signature
    ) external returns (bool active, address subject, bytes32 clientId);

    function isFamilyRevoked(bytes32 familyId) external view returns (bool);
    function isPopNonceUsed(address cnfKey, uint256 nonce) external view returns (bool);
    function domainSeparator() external view returns (bytes32);
}
