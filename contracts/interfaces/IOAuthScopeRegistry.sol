// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IOAuthTypes} from "./IOAuthTypes.sol";

interface IOAuthScopeRegistry is IOAuthTypes {
    event ScopeRegistered(bytes32 indexed scopeId, string name, string description, address indexed registrar);
    event ScopeStatusUpdated(bytes32 indexed scopeId, bool active, address indexed updater);

    function computeScopeId(string calldata name) external pure returns (bytes32);
    function registerScope(string calldata name, string calldata description) external returns (bytes32 scopeId);
    function setScopeActive(bytes32 scopeId, bool active) external;
    function isScopeActive(bytes32 scopeId) external view returns (bool);
    function getScope(bytes32 scopeId) external view returns (ScopeInfo memory);
    function getAllScopeIds() external view returns (bytes32[] memory);
    function getScopeCount() external view returns (uint256);
    function getScopeIdsPaginated(uint256 offset, uint256 limit) external view returns (bytes32[] memory);
}
