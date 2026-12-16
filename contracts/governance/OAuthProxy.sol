// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

/**
 * @title OAuthProxy
 * @notice ERC-1967 UUPS Proxy used by all upgradeable On-Chain OAuth 2.0 core contracts.
 */
contract OAuthProxy is ERC1967Proxy {
    constructor(address implementation, bytes memory initData) ERC1967Proxy(implementation, initData) {}
}
