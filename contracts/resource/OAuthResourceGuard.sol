// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IOAuthTokenManager} from "../interfaces/IOAuthTokenManager.sol";
import {IOAuthTypes} from "../interfaces/IOAuthTypes.sol";
import {OAuthErrors} from "../libraries/OAuthErrors.sol";

/**
 * @title OAuthResourceGuard
 * @notice Reusable abstract base contract enabling ANY Smart Contract on the blockchain
 *         to act as a 100% On-Chain OAuth 2.0 Resource Server (RFC 6750 + RFC 9449 PoP).
 */
abstract contract OAuthResourceGuard is IOAuthTypes {
    IOAuthTokenManager public immutable oauthTokenManager;

    constructor(address tokenManagerAddress) {
        if (tokenManagerAddress == address(0)) revert OAuthErrors.ZeroAddress();
        oauthTokenManager = IOAuthTokenManager(tokenManagerAddress);
    }

    /**
     * @notice Verifies direct sender-constrained access (`msg.sender == token.cnfKey`) and scope.
     */
    function _requireOAuthScope(
        bytes32 tokenId,
        bytes32 requiredScopeId
    ) internal view returns (address subject, bytes32 clientId) {
        bool active;
        (active, subject, clientId) = oauthTokenManager.verifyAccess(tokenId, msg.sender, requiredScopeId);
        if (!active) {
            IntrospectionResult memory info = oauthTokenManager.introspect(tokenId);
            if (!info.active || info.tokenType != TokenType.ACCESS || info.cnfKey != msg.sender) {
                revert OAuthErrors.InvalidToken(tokenId);
            }
            revert OAuthErrors.InsufficientScope(tokenId, requiredScopeId);
        }
    }

    /**
     * @notice Verifies & consumes an EIP-712 / ERC-1271 Proof-of-Possession assertion
     *         (allows third-party relaying while enforcing cryptographic key binding & replay protection).
     */
    function _requireOAuthPop(
        PopAssertion calldata pop,
        bytes32 requiredScopeId,
        bytes4 expectedSelector,
        bytes calldata signature
    ) internal returns (address subject, bytes32 clientId) {
        if (pop.targetResource != address(this) || pop.targetSelector != expectedSelector) {
            revert OAuthErrors.InvalidRequest("pop_target_mismatch");
        }
        bool active;
        (active, subject, clientId) = oauthTokenManager.verifyAndConsumePop(pop, requiredScopeId, signature);
        if (!active) revert OAuthErrors.InvalidToken(pop.tokenId);
    }
}
