// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {OnChainSessionManager} from "../auth/OnChainSessionManager.sol";

contract OnChainSessionManagerV2Mock is OnChainSessionManager {
    function contractVersion() public pure override returns (string memory) {
        return "2.0.0";
    }
}
