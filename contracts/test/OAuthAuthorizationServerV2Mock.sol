// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {OAuthAuthorizationServer} from "../OAuthAuthorizationServer.sol";

/**
 * @title OAuthAuthorizationServerV2Mock
 * @notice Minimal UUPS V2 mock used exclusively in unit tests to verify Multisig + Timelock
 *         upgrade governance and state preservation across implementation upgrades.
 */
contract OAuthAuthorizationServerV2Mock is OAuthAuthorizationServer {
    function contractVersion() public pure override returns (string memory) {
        return "2.2.0-upgraded";
    }
}
