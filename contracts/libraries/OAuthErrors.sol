// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/**
 * @title OAuthErrors
 * @notice Gas-efficient custom errors aligned with RFC 6749, RFC 7636, RFC 8628, and RFC 9449 error codes.
 */
library OAuthErrors {
    // RFC 6749 §4.1.2.1 / §5.2 standard errors
    error InvalidRequest(string reason);
    error InvalidClient(bytes32 clientId);
    error UnauthorizedClient(bytes32 clientId, uint8 requiredGrant);
    error InvalidGrant(string reason);
    error InvalidScope(bytes32 scopeId);
    error InvalidRedirectUri(bytes32 clientId);
    error UnsupportedGrantType(uint8 grantType);

    // RFC 7636 PKCE errors
    error InvalidCodeVerifier();

    // RFC 8628 Device Authorization Grant errors
    error AuthorizationPending();
    error SlowDown();
    error AccessDenied();
    error ExpiredToken();

    // Token / Proof-of-Possession / Signature errors
    error InvalidToken(bytes32 tokenId);
    error InsufficientScope(bytes32 tokenId, bytes32 requiredScope);
    error InvalidSignature();
    error ExpiredDeadline(uint64 deadline, uint64 currentTimestamp);
    error PopNonceAlreadyUsed(address cnfKey, uint256 nonce);
    error UnauthorizedCaller(address caller);

    // Registry / Bounds errors
    error AlreadyExists(bytes32 id);
    error NotFound(bytes32 id);
    error LimitExceeded(string field, uint256 maxAllowed);
    error ZeroAddress();
}
