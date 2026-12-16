// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Initializable} from "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";
import {IOAuthScopeRegistry} from "./interfaces/IOAuthScopeRegistry.sol";
import {OAuthConstants} from "./interfaces/IOAuthTypes.sol";
import {OAuthErrors} from "./libraries/OAuthErrors.sol";

/**
 * @title OAuthScopeRegistry
 * @notice UUPS-Upgradeable on-chain canonical registry of OAuth 2.0 scopes (RFC 6749 §3.3).
 *         Includes gas-bounded pagination (`getScopeIdsPaginated`) for long-term scalability.
 */
contract OAuthScopeRegistry is Initializable, AccessControlUpgradeable, UUPSUpgradeable, IOAuthScopeRegistry {
    bytes32 public constant SCOPE_ADMIN_ROLE = keccak256("SCOPE_ADMIN_ROLE");
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    mapping(bytes32 scopeId => ScopeInfo) private _scopes;
    bytes32[] private _allScopeIds;

    uint256[40] private __gap;

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    function initialize(address admin) external initializer {
        if (admin == address(0)) revert OAuthErrors.ZeroAddress();
        __AccessControl_init();
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(SCOPE_ADMIN_ROLE, admin);
        _grantRole(UPGRADER_ROLE, admin);
    }

    function contractVersion() public pure virtual returns (string memory) {
        return "2.1.0";
    }

    function computeScopeId(string calldata name) public pure override returns (bytes32) {
        return keccak256(abi.encodePacked(name));
    }

    function registerScope(
        string calldata name,
        string calldata description
    ) external override onlyRole(SCOPE_ADMIN_ROLE) returns (bytes32 scopeId) {
        uint256 nameLen = bytes(name).length;
        if (nameLen == 0) revert OAuthErrors.InvalidRequest("empty_scope_name");
        if (nameLen > 64) revert OAuthErrors.LimitExceeded("scope_name", 64);
        if (bytes(description).length > OAuthConstants.MAX_DESCRIPTION_LENGTH) {
            revert OAuthErrors.LimitExceeded("scope_description", OAuthConstants.MAX_DESCRIPTION_LENGTH);
        }

        bytes calldata raw = bytes(name);
        for (uint256 i = 0; i < nameLen; ) {
            bytes1 c = raw[i];
            if (c <= 0x20 || c == 0x22 || c == 0x5c || c >= 0x7f) {
                revert OAuthErrors.InvalidRequest("invalid_scope_char");
            }
            unchecked { ++i; }
        }

        scopeId = computeScopeId(name);
        if (_scopes[scopeId].createdAt != 0) revert OAuthErrors.AlreadyExists(scopeId);

        _scopes[scopeId] = ScopeInfo({
            scopeId: scopeId,
            name: name,
            description: description,
            active: true,
            createdAt: uint64(block.timestamp)
        });
        _allScopeIds.push(scopeId);

        emit ScopeRegistered(scopeId, name, description, msg.sender);
    }

    function setScopeActive(bytes32 scopeId, bool active) external override onlyRole(SCOPE_ADMIN_ROLE) {
        if (_scopes[scopeId].createdAt == 0) revert OAuthErrors.NotFound(scopeId);
        _scopes[scopeId].active = active;
        emit ScopeStatusUpdated(scopeId, active, msg.sender);
    }

    function isScopeActive(bytes32 scopeId) external view override returns (bool) {
        return _scopes[scopeId].createdAt != 0 && _scopes[scopeId].active;
    }

    function getScope(bytes32 scopeId) external view override returns (ScopeInfo memory) {
        if (_scopes[scopeId].createdAt == 0) revert OAuthErrors.NotFound(scopeId);
        return _scopes[scopeId];
    }

    function getAllScopeIds() external view override returns (bytes32[] memory) {
        return _allScopeIds;
    }

    function getScopeCount() external view override returns (uint256) {
        return _allScopeIds.length;
    }

    function getScopeIdsPaginated(
        uint256 offset,
        uint256 limit
    ) external view override returns (bytes32[] memory page) {
        if (limit == 0 || limit > OAuthConstants.MAX_PAGE_SIZE) {
            revert OAuthErrors.LimitExceeded("page_size", OAuthConstants.MAX_PAGE_SIZE);
        }
        uint256 total = _allScopeIds.length;
        if (offset >= total) return new bytes32[](0);
        uint256 end = offset + limit;
        if (end > total) end = total;
        uint256 size = end - offset;
        page = new bytes32[](size);
        for (uint256 i = 0; i < size; ) {
            page[i] = _allScopeIds[offset + i];
            unchecked { ++i; }
        }
    }

    function _authorizeUpgrade(address newImplementation) internal view override onlyRole(UPGRADER_ROLE) {
        if (newImplementation == address(0)) revert OAuthErrors.ZeroAddress();
    }
}
