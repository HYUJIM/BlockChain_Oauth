// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Initializable} from "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";
import {IOAuthClientRegistry} from "./interfaces/IOAuthClientRegistry.sol";
import {IOAuthScopeRegistry} from "./interfaces/IOAuthScopeRegistry.sol";
import {OAuthConstants} from "./interfaces/IOAuthTypes.sol";
import {OAuthErrors} from "./libraries/OAuthErrors.sol";

/**
 * @title OAuthClientRegistry
 * @notice Production UUPS-Upgradeable OAuth 2.0 Client Registry (RFC 6749 §2 & RFC 7591).
 *         - Enforces `openRegistration = false` by default
 *         - Blocks `rotateAuthKey` on PUBLIC clients
 *         - Provides gas-bounded pagination (`getClientIdsPaginated`)
 */
contract OAuthClientRegistry is Initializable, AccessControlUpgradeable, UUPSUpgradeable, IOAuthClientRegistry {
    bytes32 public constant CLIENT_ADMIN_ROLE = keccak256("CLIENT_ADMIN_ROLE");
    bytes32 public constant GUARDIAN_ROLE = keccak256("GUARDIAN_ROLE");
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    IOAuthScopeRegistry public scopeRegistry;
    bool public openRegistration;

    uint256 private _clientNonce;
    mapping(bytes32 clientId => ClientInfo) private _clients;
    mapping(bytes32 clientId => mapping(bytes32 uriHash => bool)) private _redirectUriAllowed;
    mapping(bytes32 clientId => mapping(bytes32 scopeId => bool)) private _scopeAllowed;
    bytes32[] private _allClientIds;

    uint256[40] private __gap;

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    function initialize(
        address admin,
        address guardian,
        address scopeRegistryAddress,
        bool initialOpenRegistration
    ) external initializer {
        if (admin == address(0) || scopeRegistryAddress == address(0)) {
            revert OAuthErrors.ZeroAddress();
        }
        __AccessControl_init();
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(CLIENT_ADMIN_ROLE, admin);
        _grantRole(UPGRADER_ROLE, admin);
        if (guardian != address(0)) {
            _grantRole(GUARDIAN_ROLE, guardian);
        }
        scopeRegistry = IOAuthScopeRegistry(scopeRegistryAddress);
        openRegistration = initialOpenRegistration;
    }

    function contractVersion() public pure virtual returns (string memory) {
        return "2.1.0";
    }

    function setOpenRegistration(bool enabled) external override onlyRole(CLIENT_ADMIN_ROLE) {
        openRegistration = enabled;
        emit OpenRegistrationUpdated(enabled);
    }

    function registerClient(RegisterClientParams calldata params) external override returns (bytes32 clientId) {
        if (!openRegistration && !hasRole(CLIENT_ADMIN_ROLE, msg.sender)) {
            revert OAuthErrors.UnauthorizedCaller(msg.sender);
        }

        uint256 nameLen = bytes(params.name).length;
        if (nameLen == 0) revert OAuthErrors.InvalidRequest("empty_client_name");
        if (nameLen > OAuthConstants.MAX_NAME_LENGTH) {
            revert OAuthErrors.LimitExceeded("client_name", OAuthConstants.MAX_NAME_LENGTH);
        }
        if (params.allowedGrants == 0 || (params.allowedGrants & ~OAuthConstants.ALL_GRANTS_MASK) != 0) {
            revert OAuthErrors.UnsupportedGrantType(params.allowedGrants);
        }

        if (params.clientType == ClientType.CONFIDENTIAL) {
            if (params.authKey == address(0)) revert OAuthErrors.ZeroAddress();
        } else {
            if (params.authKey != address(0)) {
                revert OAuthErrors.InvalidRequest("public_client_must_have_zero_auth_key");
            }
            if ((params.allowedGrants & OAuthConstants.GRANT_CLIENT_CREDENTIALS) != 0) {
                revert OAuthErrors.InvalidRequest("public_client_cannot_use_client_credentials");
            }
        }

        uint256 uriCount = params.redirectUris.length;
        if ((params.allowedGrants & OAuthConstants.GRANT_AUTHORIZATION_CODE) != 0 && uriCount == 0) {
            revert OAuthErrors.InvalidRequest("redirect_uri_required");
        }
        if (uriCount > OAuthConstants.MAX_REDIRECT_URIS_PER_CLIENT) {
            revert OAuthErrors.LimitExceeded("redirect_uris", OAuthConstants.MAX_REDIRECT_URIS_PER_CLIENT);
        }

        uint256 scopeCount = params.allowedScopeIds.length;
        if (scopeCount == 0) revert OAuthErrors.InvalidRequest("empty_allowed_scopes");
        if (scopeCount > OAuthConstants.MAX_SCOPES_PER_CLIENT) {
            revert OAuthErrors.LimitExceeded("allowed_scopes", OAuthConstants.MAX_SCOPES_PER_CLIENT);
        }

        clientId = keccak256(
            abi.encodePacked(block.chainid, address(this), ++_clientNonce, msg.sender, params.name)
        );

        bytes32[] memory uriHashes = new bytes32[](uriCount);
        for (uint256 i = 0; i < uriCount; ) {
            _validateRedirectUri(params.redirectUris[i]);
            bytes32 uriHash = keccak256(bytes(params.redirectUris[i]));
            if (_redirectUriAllowed[clientId][uriHash]) {
                revert OAuthErrors.InvalidRequest("duplicate_redirect_uri");
            }
            _redirectUriAllowed[clientId][uriHash] = true;
            uriHashes[i] = uriHash;
            unchecked { ++i; }
        }

        bytes32[] memory scopeIdsCopy = new bytes32[](scopeCount);
        for (uint256 i = 0; i < scopeCount; ) {
            bytes32 scopeId = params.allowedScopeIds[i];
            if (!scopeRegistry.isScopeActive(scopeId)) revert OAuthErrors.InvalidScope(scopeId);
            if (_scopeAllowed[clientId][scopeId]) revert OAuthErrors.InvalidRequest("duplicate_scope");
            _scopeAllowed[clientId][scopeId] = true;
            scopeIdsCopy[i] = scopeId;
            unchecked { ++i; }
        }

        _clients[clientId] = ClientInfo({
            clientId: clientId,
            name: params.name,
            owner: msg.sender,
            authKey: params.authKey,
            clientType: params.clientType,
            allowedGrants: params.allowedGrants,
            redirectUriHashes: uriHashes,
            allowedScopeIds: scopeIdsCopy,
            active: true,
            createdAt: uint64(block.timestamp)
        });
        _allClientIds.push(clientId);

        emit ClientRegistered(
            clientId,
            params.name,
            msg.sender,
            params.authKey,
            params.clientType,
            params.allowedGrants
        );
    }

    function rotateAuthKey(bytes32 clientId, address newAuthKey) external override {
        ClientInfo storage client = _requireClientOwnerOrAdmin(clientId);
        if (client.clientType != ClientType.CONFIDENTIAL) {
            revert OAuthErrors.InvalidRequest("public_client_has_no_auth_key");
        }
        if (newAuthKey == address(0)) revert OAuthErrors.ZeroAddress();
        address oldAuthKey = client.authKey;
        client.authKey = newAuthKey;
        emit ClientAuthKeyRotated(clientId, oldAuthKey, newAuthKey);
    }

    function setClientActive(bytes32 clientId, bool active) external override {
        ClientInfo storage client = _clients[clientId];
        if (client.createdAt == 0) revert OAuthErrors.InvalidClient(clientId);

        bool canChange = (msg.sender == client.owner) ||
            hasRole(CLIENT_ADMIN_ROLE, msg.sender) ||
            (!active && hasRole(GUARDIAN_ROLE, msg.sender));
        if (!canChange) revert OAuthErrors.UnauthorizedCaller(msg.sender);

        client.active = active;
        emit ClientStatusUpdated(clientId, active);
    }

    function updateClientScopes(bytes32 clientId, bytes32[] calldata allowedScopeIds) external override {
        ClientInfo storage client = _requireClientOwnerOrAdmin(clientId);
        uint256 newLen = allowedScopeIds.length;
        if (newLen == 0) revert OAuthErrors.InvalidRequest("empty_allowed_scopes");
        if (newLen > OAuthConstants.MAX_SCOPES_PER_CLIENT) {
            revert OAuthErrors.LimitExceeded("allowed_scopes", OAuthConstants.MAX_SCOPES_PER_CLIENT);
        }

        uint256 prevLen = client.allowedScopeIds.length;
        for (uint256 i = 0; i < prevLen; ) {
            _scopeAllowed[clientId][client.allowedScopeIds[i]] = false;
            unchecked { ++i; }
        }
        delete client.allowedScopeIds;

        for (uint256 i = 0; i < newLen; ) {
            bytes32 scopeId = allowedScopeIds[i];
            if (!scopeRegistry.isScopeActive(scopeId)) revert OAuthErrors.InvalidScope(scopeId);
            if (_scopeAllowed[clientId][scopeId]) revert OAuthErrors.InvalidRequest("duplicate_scope");
            _scopeAllowed[clientId][scopeId] = true;
            client.allowedScopeIds.push(scopeId);
            unchecked { ++i; }
        }

        emit ClientScopesUpdated(clientId, allowedScopeIds);
    }

    function updateClientRedirectUris(bytes32 clientId, string[] calldata redirectUris) external override {
        ClientInfo storage client = _requireClientOwnerOrAdmin(clientId);
        uint256 newLen = redirectUris.length;
        if ((client.allowedGrants & OAuthConstants.GRANT_AUTHORIZATION_CODE) != 0 && newLen == 0) {
            revert OAuthErrors.InvalidRequest("redirect_uri_required");
        }
        if (newLen > OAuthConstants.MAX_REDIRECT_URIS_PER_CLIENT) {
            revert OAuthErrors.LimitExceeded("redirect_uris", OAuthConstants.MAX_REDIRECT_URIS_PER_CLIENT);
        }

        uint256 prevLen = client.redirectUriHashes.length;
        for (uint256 i = 0; i < prevLen; ) {
            _redirectUriAllowed[clientId][client.redirectUriHashes[i]] = false;
            unchecked { ++i; }
        }
        delete client.redirectUriHashes;

        bytes32[] memory newHashes = new bytes32[](newLen);
        for (uint256 i = 0; i < newLen; ) {
            _validateRedirectUri(redirectUris[i]);
            bytes32 uriHash = keccak256(bytes(redirectUris[i]));
            if (_redirectUriAllowed[clientId][uriHash]) {
                revert OAuthErrors.InvalidRequest("duplicate_redirect_uri");
            }
            _redirectUriAllowed[clientId][uriHash] = true;
            client.redirectUriHashes.push(uriHash);
            newHashes[i] = uriHash;
            unchecked { ++i; }
        }

        emit ClientRedirectUrisUpdated(clientId, newHashes);
    }

    function isClientActive(bytes32 clientId) external view override returns (bool) {
        return _clients[clientId].createdAt != 0 && _clients[clientId].active;
    }

    function isGrantAllowed(bytes32 clientId, uint8 grantFlag) external view override returns (bool) {
        ClientInfo storage client = _clients[clientId];
        return client.createdAt != 0 && client.active && (client.allowedGrants & grantFlag) != 0;
    }

    function isRedirectUriAllowed(bytes32 clientId, bytes32 redirectUriHash) external view override returns (bool) {
        return _redirectUriAllowed[clientId][redirectUriHash];
    }

    function isScopeAllowed(bytes32 clientId, bytes32 scopeId) external view override returns (bool) {
        return _scopeAllowed[clientId][scopeId];
    }

    function getClient(bytes32 clientId) external view override returns (ClientInfo memory) {
        if (_clients[clientId].createdAt == 0) revert OAuthErrors.InvalidClient(clientId);
        return _clients[clientId];
    }

    function getAllClientIds() external view override returns (bytes32[] memory) {
        return _allClientIds;
    }

    function getClientCount() external view override returns (uint256) {
        return _allClientIds.length;
    }

    function getClientIdsPaginated(
        uint256 offset,
        uint256 limit
    ) external view override returns (bytes32[] memory page) {
        if (limit == 0 || limit > OAuthConstants.MAX_PAGE_SIZE) {
            revert OAuthErrors.LimitExceeded("page_size", OAuthConstants.MAX_PAGE_SIZE);
        }
        uint256 total = _allClientIds.length;
        if (offset >= total) return new bytes32[](0);
        uint256 end = offset + limit;
        if (end > total) end = total;
        uint256 size = end - offset;
        page = new bytes32[](size);
        for (uint256 i = 0; i < size; ) {
            page[i] = _allClientIds[offset + i];
            unchecked { ++i; }
        }
    }

    function _requireClientOwnerOrAdmin(bytes32 clientId) internal view returns (ClientInfo storage client) {
        client = _clients[clientId];
        if (client.createdAt == 0) revert OAuthErrors.InvalidClient(clientId);
        if (msg.sender != client.owner && !hasRole(CLIENT_ADMIN_ROLE, msg.sender)) {
            revert OAuthErrors.UnauthorizedCaller(msg.sender);
        }
    }

    /**
     * @dev AUDIT-SEC-3 (RFC 6749 §3.1.2 & OAuth 2.1 / RFC 8252):
     *      - Enforces HTTPS scheme (or explicit loopback `http://localhost` / `http://127.0.0.1`)
     *      - Rejects URL fragments (`#`) and ASCII control/whitespace characters (`<= 0x20` or `>= 0x7f`)
     */
    function _validateRedirectUri(string calldata uri) internal pure {
        bytes calldata raw = bytes(uri);
        uint256 len = raw.length;
        if (len == 0) revert OAuthErrors.InvalidRequest("empty_redirect_uri");
        if (len > OAuthConstants.MAX_URI_LENGTH) {
            revert OAuthErrors.LimitExceeded("redirect_uri", OAuthConstants.MAX_URI_LENGTH);
        }

        bool validScheme = (len > 8 && keccak256(raw[0:8]) == keccak256("https://")) ||
            (len >= 16 && keccak256(raw[0:16]) == keccak256("http://localhost")) ||
            (len >= 16 && keccak256(raw[0:16]) == keccak256("http://127.0.0.1"));
        if (!validScheme) {
            revert OAuthErrors.InvalidRequest("redirect_uri_must_use_https_or_loopback");
        }

        for (uint256 i = 0; i < len; ) {
            bytes1 c = raw[i];
            if (c <= 0x20 || c >= 0x7f || c == 0x23) {
                revert OAuthErrors.InvalidRequest("invalid_redirect_uri_char_or_fragment");
            }
            unchecked { ++i; }
        }
    }

    function _authorizeUpgrade(address newImplementation) internal view override onlyRole(UPGRADER_ROLE) {
        if (newImplementation == address(0)) revert OAuthErrors.ZeroAddress();
    }
}
