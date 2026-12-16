// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {TimelockController} from "@openzeppelin/contracts/governance/TimelockController.sol";

/**
 * @title OAuthTimelock
 * @notice OpenZeppelin TimelockController enforcing mandatory time-delay on all
 *         OAuth 2.0 protocol upgrades, role changes, and parameter updates.
 *         Proposer/Executor should be an M-of-N Multisig (`OAuthMultisig`), with admin=address(0)
 *         so the timelock is fully self-administered with zero EOA backdoor.
 */
contract OAuthTimelock is TimelockController {
    constructor(
        uint256 minDelay,
        address[] memory proposers,
        address[] memory executors,
        address admin
    ) TimelockController(minDelay, proposers, executors, admin) {}
}
