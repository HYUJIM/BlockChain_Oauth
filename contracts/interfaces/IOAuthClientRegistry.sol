// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IOAuthTypes} from "./IOAuthTypes.sol";

interface IOAuthClientRegistry is IOAuthTypes {
    event ClientRegistered(
        bytes32 indexed clientId,
        string name,
        address indexed owner,
        address indexed authKey,
        ClientType clientType,
        uint8 allowedGrants
    );
    event ClientAuthKeyRotated(bytes32 indexed clientId, address indexed oldAuthKey, address indexed newAuthKey);
    event ClientStatusUpdated(bytes32 indexed clientId, bool active);
    event ClientScopesUpdated(bytes32 indexed clientId, bytes32[] allowedScopeIds);
    event ClientRedirectUrisUpdated(bytes32 indexed clientId, bytes32[] redirectUriHashes);
    event OpenRegistrationUpdated(bool enabled);

    function registerClient(RegisterClientParams calldata params) external returns (bytes32 clientId);
    function rotateAuthKey(bytes32 clientId, address newAuthKey) external;
    function setClientActive(bytes32 clientId, bool active) external;
    function updateClientScopes(bytes32 clientId, bytes32[] calldata allowedScopeIds) external;
    function updateClientRedirectUris(bytes32 clientId, string[] calldata redirectUris) external;
    function setOpenRegistration(bool enabled) external;

    function isClientActive(bytes32 clientId) external view returns (bool);
    function isGrantAllowed(bytes32 clientId, uint8 grantFlag) external view returns (bool);
    function isRedirectUriAllowed(bytes32 clientId, bytes32 redirectUriHash) external view returns (bool);
    function isScopeAllowed(bytes32 clientId, bytes32 scopeId) external view returns (bool);
    function getClient(bytes32 clientId) external view returns (ClientInfo memory);
    function getAllClientIds() external view returns (bytes32[] memory);
    function getClientCount() external view returns (uint256);
    function getClientIdsPaginated(uint256 offset, uint256 limit) external view returns (bytes32[] memory);
}
