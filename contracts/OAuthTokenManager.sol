// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Initializable} from "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {EIP712Upgradeable} from "@openzeppelin/contracts-upgradeable/utils/cryptography/EIP712Upgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";
import {IOAuthTokenManager} from "./interfaces/IOAuthTokenManager.sol";
import {IOAuthClientRegistry} from "./interfaces/IOAuthClientRegistry.sol";
import {IOAuthScopeRegistry} from "./interfaces/IOAuthScopeRegistry.sol";
import {IOnChainIdentityRegistry} from "./interfaces/IOnChainIdentityRegistry.sol";
import {OAuthConstants} from "./interfaces/IOAuthTypes.sol";
import {OAuthErrors} from "./libraries/OAuthErrors.sol";

/**
 * @title OAuthTokenManager
 * @notice Production UUPS-Upgradeable On-Chain OAuth 2.0 Token Ledger (v2.1.0):
 *         - Tight 32-byte storage slot packing for gas-optimal minting & lookup
 *         - Instant global & per-client scope revocation enforcement on BOTH active access checks AND refresh rotation
 *         - Eliminates redundant cross-contract `introspect()` during refresh rotation
 *         - RFC 9700 No-Revert Refresh Token Reuse Breach Family Lockdown
 *         - Permissionless Expired Token Storage Garbage Collection (`pruneExpiredTokens`)
 */
contract OAuthTokenManager is
    Initializable,
    AccessControlUpgradeable,
    EIP712Upgradeable,
    UUPSUpgradeable,
    IOAuthTokenManager
{
    bytes32 public constant AUTHORIZATION_SERVER_ROLE = keccak256("AUTHORIZATION_SERVER_ROLE");
    bytes32 public constant REVOKER_ROLE = keccak256("REVOKER_ROLE");
    bytes32 public constant GUARDIAN_ROLE = keccak256("GUARDIAN_ROLE");
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    bytes32 public constant POP_ASSERTION_TYPEHASH =
        keccak256(
            "PopAssertion(bytes32 tokenId,address targetResource,bytes4 targetSelector,uint256 nonce,uint64 deadline)"
        );

    // Gas-optimized 6-slot tightly packed struct (down from 8 slots)
    struct TokenRecord {
        bytes32 tokenId;         // slot 0
        bytes32 familyId;        // slot 1
        bytes32 clientId;        // slot 2
        address subject;         // slot 3 (20B)
        uint64 issuedAt;         // slot 3 (8B)
        TokenType tokenType;     // slot 3 (1B)
        bool revoked;            // slot 3 (1B)
        bool consumed;           // slot 3 (1B) -> 31B packed!
        address cnfKey;          // slot 4 (20B)
        uint64 expiresAt;        // slot 4 (8B) -> 28B packed!
        uint64 clientEpoch;      // slot 5 (8B)
        uint64 userClientEpoch;  // slot 5 (8B) -> 16B packed!
    }

    struct FamilyInfo {
        bytes32 clientId;
        address subject;
        bool exists;
    }

    IOAuthClientRegistry public clientRegistry;
    IOAuthScopeRegistry public scopeRegistry;

    uint256 private _tokenNonce;
    uint256 private _familyNonce;

    mapping(bytes32 tokenId => TokenRecord) private _tokens;
    mapping(bytes32 tokenId => mapping(bytes32 scopeId => bool)) private _tokenScopes;
    mapping(bytes32 tokenId => bytes32[]) private _tokenScopeList;

    mapping(bytes32 familyId => FamilyInfo) private _families;
    mapping(bytes32 familyId => bool) private _revokedFamilies;

    mapping(bytes32 clientId => uint64) public clientRevocationEpoch;
    mapping(address subject => mapping(bytes32 clientId => uint64)) public userClientRevocationEpoch;

    mapping(address cnfKey => mapping(uint256 nonce => bool)) private _usedPopNonces;

    // Optional cross-layer Identity/Freeze/Deactivation oracle (uses 1 slot from __gap for UUPS compatibility)
    IOnChainIdentityRegistry public identityRegistry;

    uint256[39] private __gap;

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    function initialize(
        address admin,
        address guardian,
        address clientRegistryAddress,
        address scopeRegistryAddress
    ) external initializer {
        if (
            admin == address(0) ||
            clientRegistryAddress == address(0) ||
            scopeRegistryAddress == address(0)
        ) {
            revert OAuthErrors.ZeroAddress();
        }
        __AccessControl_init();
        __EIP712_init("OnChainOAuth2TokenManager", "1");

        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(REVOKER_ROLE, admin);
        _grantRole(UPGRADER_ROLE, admin);
        if (guardian != address(0)) {
            _grantRole(GUARDIAN_ROLE, guardian);
            _grantRole(REVOKER_ROLE, guardian);
        }

        clientRegistry = IOAuthClientRegistry(clientRegistryAddress);
        scopeRegistry = IOAuthScopeRegistry(scopeRegistryAddress);
    }

    function contractVersion() public pure virtual returns (string memory) {
        return "2.2.0";
    }

    function setIdentityRegistry(address identityRegistry_) external onlyRole(DEFAULT_ADMIN_ROLE) {
        identityRegistry = IOnChainIdentityRegistry(identityRegistry_);
    }

    function mintTokenSet(
        bytes32 clientId,
        address subject,
        address cnfKey,
        bytes32[] calldata scopeIds,
        uint64 accessTtl,
        bool issueRefreshToken,
        uint64 refreshTtl
    ) external override onlyRole(AUTHORIZATION_SERVER_ROLE) returns (TokenPair memory pair) {
        if (subject == address(0) || cnfKey == address(0)) revert OAuthErrors.ZeroAddress();
        uint256 scopeLen = scopeIds.length;
        if (scopeLen == 0) revert OAuthErrors.InvalidRequest("empty_scopes");
        if (scopeLen > OAuthConstants.MAX_SCOPES_PER_TOKEN) {
            revert OAuthErrors.LimitExceeded("token_scopes", OAuthConstants.MAX_SCOPES_PER_TOKEN);
        }
        if (accessTtl == 0) revert OAuthErrors.InvalidRequest("zero_access_ttl");
        if (issueRefreshToken && refreshTtl == 0) revert OAuthErrors.InvalidRequest("zero_refresh_ttl");
        // AUTH-SEC-8 FIX: Block minting new OAuth tokens for frozen/revoked identities
        if (
            address(identityRegistry) != address(0) &&
            !identityRegistry.isOwnerUsableForIssuedAt(subject, uint64(block.timestamp))
        ) {
            revert OAuthErrors.UnauthorizedCaller(subject);
        }

        bytes32 familyId = keccak256(
            abi.encodePacked(block.chainid, address(this), "FAMILY", ++_familyNonce, clientId, subject)
        );
        _families[familyId] = FamilyInfo({clientId: clientId, subject: subject, exists: true});

        pair = _mintPairInFamily(
            familyId,
            clientId,
            subject,
            cnfKey,
            scopeIds,
            accessTtl,
            issueRefreshToken,
            refreshTtl
        );
    }

    /**
     * @notice Rotates a single-use Refresh Token with:
     *         - Direct GRANT_REFRESH_TOKEN enforcement (eliminates redundant external introspect call)
     *         - Mandatory re-validation of ALL scopes (including when `requestedScopeIds` is empty!)
     *         - RFC 9700 No-Revert Reuse Breach Lockdown
     */
    function rotateRefreshToken(
        bytes32 refreshTokenId,
        address presenter,
        bytes32[] calldata requestedScopeIds,
        address newCnfKey,
        uint64 accessTtl,
        uint64 refreshTtl
    ) external override onlyRole(AUTHORIZATION_SERVER_ROLE) returns (RotateResult memory result) {
        TokenRecord storage rt = _tokens[refreshTokenId];
        if (rt.tokenId == bytes32(0) || rt.tokenType != TokenType.REFRESH) {
            revert OAuthErrors.InvalidGrant("invalid_refresh_token");
        }

        ClientInfo memory client = clientRegistry.getClient(rt.clientId);
        if (!client.active) revert OAuthErrors.InvalidClient(rt.clientId);
        if ((client.allowedGrants & OAuthConstants.GRANT_REFRESH_TOKEN) == 0) {
            revert OAuthErrors.UnauthorizedClient(rt.clientId, OAuthConstants.GRANT_REFRESH_TOKEN);
        }

        bool authorizedPresenter = (presenter == rt.cnfKey) ||
            (client.clientType == ClientType.CONFIDENTIAL && presenter == client.authKey);
        if (!authorizedPresenter) {
            revert OAuthErrors.UnauthorizedCaller(presenter);
        }

        // RFC 9700 Refresh Token Reuse Detection (No-Revert Persistent Family Lockdown)
        if (rt.consumed) {
            _revokedFamilies[rt.familyId] = true;
            emit TokenFamilyCompromised(rt.familyId, refreshTokenId, rt.clientId, rt.subject, presenter);
            emit TokenFamilyRevoked(rt.familyId, presenter);
            return RotateResult({
                status: RefreshStatus.COMPROMISED,
                tokens: TokenPair(bytes32(0), bytes32(0), rt.familyId, 0, 0)
            });
        }

        if (!_isRecordActive(rt, true)) {
            revert OAuthErrors.InvalidGrant("inactive_or_expired_refresh_token");
        }

        bytes32[] memory effectiveScopes;
        uint256 reqLen = requestedScopeIds.length;
        if (reqLen == 0) {
            // SEC-1 FIX: Re-validate EVERY inherited scope against current global & client policies!
            bytes32[] storage inherited = _tokenScopeList[refreshTokenId];
            uint256 inhLen = inherited.length;
            effectiveScopes = new bytes32[](inhLen);
            for (uint256 i = 0; i < inhLen; ) {
                bytes32 s = inherited[i];
                if (!scopeRegistry.isScopeActive(s) || !clientRegistry.isScopeAllowed(rt.clientId, s)) {
                    revert OAuthErrors.InvalidScope(s);
                }
                effectiveScopes[i] = s;
                unchecked { ++i; }
            }
        } else {
            if (reqLen > OAuthConstants.MAX_SCOPES_PER_TOKEN) {
                revert OAuthErrors.LimitExceeded("token_scopes", OAuthConstants.MAX_SCOPES_PER_TOKEN);
            }
            effectiveScopes = new bytes32[](reqLen);
            for (uint256 i = 0; i < reqLen; ) {
                bytes32 s = requestedScopeIds[i];
                if (!_tokenScopes[refreshTokenId][s]) revert OAuthErrors.InvalidScope(s);
                if (!scopeRegistry.isScopeActive(s) || !clientRegistry.isScopeAllowed(rt.clientId, s)) {
                    revert OAuthErrors.InvalidScope(s);
                }
                for (uint256 j = 0; j < i; ) {
                    if (requestedScopeIds[j] == s) revert OAuthErrors.InvalidRequest("duplicate_scope");
                    unchecked { ++j; }
                }
                effectiveScopes[i] = s;
                unchecked { ++i; }
            }
        }

        rt.consumed = true;

        address boundCnfKey = newCnfKey == address(0) ? rt.cnfKey : newCnfKey;
        TokenPair memory pair = _mintPairInFamilyMemory(
            rt.familyId,
            rt.clientId,
            rt.subject,
            boundCnfKey,
            effectiveScopes,
            accessTtl,
            true,
            refreshTtl
        );

        emit RefreshTokenRotated(refreshTokenId, pair.refreshTokenId, pair.accessTokenId, rt.familyId);
        return RotateResult({status: RefreshStatus.OK, tokens: pair});
    }

    function revokeToken(bytes32 tokenId) external override {
        TokenRecord storage token = _tokens[tokenId];
        if (token.tokenId == bytes32(0)) revert OAuthErrors.InvalidToken(tokenId);

        ClientInfo memory client = clientRegistry.getClient(token.clientId);
        bool authorized = msg.sender == token.subject ||
            msg.sender == token.cnfKey ||
            msg.sender == client.owner ||
            msg.sender == client.authKey ||
            hasRole(REVOKER_ROLE, msg.sender) ||
            hasRole(GUARDIAN_ROLE, msg.sender);
        if (!authorized) revert OAuthErrors.UnauthorizedCaller(msg.sender);

        if (!token.revoked) {
            token.revoked = true;
            emit TokenRevoked(tokenId, token.clientId, msg.sender);
        }
    }

    function revokeFamily(bytes32 familyId) external override {
        FamilyInfo storage fam = _families[familyId];
        if (!fam.exists) revert OAuthErrors.NotFound(familyId);

        ClientInfo memory client = clientRegistry.getClient(fam.clientId);
        bool authorized = msg.sender == fam.subject ||
            msg.sender == client.owner ||
            msg.sender == client.authKey ||
            hasRole(REVOKER_ROLE, msg.sender) ||
            hasRole(GUARDIAN_ROLE, msg.sender);
        if (!authorized) revert OAuthErrors.UnauthorizedCaller(msg.sender);

        if (!_revokedFamilies[familyId]) {
            _revokedFamilies[familyId] = true;
            emit TokenFamilyRevoked(familyId, msg.sender);
        }
    }

    function revokeUserClientGrants(bytes32 clientId) external override {
        clientRegistry.getClient(clientId);
        uint64 newEpoch = ++userClientRevocationEpoch[msg.sender][clientId];
        emit UserClientGrantsRevoked(msg.sender, clientId, newEpoch);
    }

    function revokeAllClientTokens(bytes32 clientId) external override {
        ClientInfo memory client = clientRegistry.getClient(clientId);
        if (
            msg.sender != client.owner &&
            !hasRole(REVOKER_ROLE, msg.sender) &&
            !hasRole(GUARDIAN_ROLE, msg.sender)
        ) {
            revert OAuthErrors.UnauthorizedCaller(msg.sender);
        }
        uint64 newEpoch = ++clientRevocationEpoch[clientId];
        emit ClientAllTokensRevoked(clientId, newEpoch);
    }

    function pruneExpiredTokens(bytes32[] calldata tokenIds) external override returns (uint256 prunedCount) {
        uint256 len = tokenIds.length;
        if (len == 0) revert OAuthErrors.InvalidRequest("empty_prune_batch");
        if (len > OAuthConstants.MAX_PRUNE_BATCH) {
            revert OAuthErrors.LimitExceeded("prune_batch", OAuthConstants.MAX_PRUNE_BATCH);
        }

        uint256 nowTs = block.timestamp;
        for (uint256 i = 0; i < len; ) {
            bytes32 tokenId = tokenIds[i];
            TokenRecord storage token = _tokens[tokenId];
            if (token.tokenId != bytes32(0)) {
                bool isExpired = token.expiresAt <= nowTs;
                bool isFamilyDead = _revokedFamilies[token.familyId];
                bool isEpochRevoked = token.clientEpoch != clientRevocationEpoch[token.clientId] ||
                    token.userClientEpoch != userClientRevocationEpoch[token.subject][token.clientId];
                bool isIdentityRevoked = address(identityRegistry) != address(0) &&
                    !identityRegistry.isOwnerUsableForIssuedAt(token.subject, token.issuedAt);
                bool canPrune = token.tokenType == TokenType.ACCESS
                    ? (isExpired || token.revoked || isFamilyDead || isEpochRevoked || isIdentityRevoked)
                    : (isExpired || isFamilyDead || isEpochRevoked || isIdentityRevoked);

                if (canPrune) {
                    bytes32[] storage scopes = _tokenScopeList[tokenId];
                    uint256 sLen = scopes.length;
                    for (uint256 j = 0; j < sLen; ) {
                        delete _tokenScopes[tokenId][scopes[j]];
                        unchecked { ++j; }
                    }
                    delete _tokenScopeList[tokenId];
                    delete _tokens[tokenId];
                    unchecked { ++prunedCount; }
                }
            }
            unchecked { ++i; }
        }

        if (prunedCount > 0) {
            emit TokensPruned(prunedCount, msg.sender);
        }
    }

    /**
     * @notice RFC 7662 Token Introspection (Zero-gas `view` call).
     *         Dynamically filters out globally deactivated or client-revoked scopes so off-chain
     *         HTTP Resource Servers obey scope kill-switches immediately (2s QBFT finality).
     */
    function introspect(bytes32 tokenId) external view override returns (IntrospectionResult memory res) {
        TokenRecord storage token = _tokens[tokenId];
        if (token.tokenId == bytes32(0)) return res;
        bool clientActive = clientRegistry.isClientActive(token.clientId);
        bool baseActive = _isRecordActive(token, clientActive);

        bytes32[] storage rawScopes = _tokenScopeList[tokenId];
        uint256 rawLen = rawScopes.length;
        bytes32[] memory tempScopes = new bytes32[](rawLen);
        uint256 validCount = 0;
        for (uint256 i = 0; i < rawLen; ) {
            bytes32 s = rawScopes[i];
            if (scopeRegistry.isScopeActive(s) && clientRegistry.isScopeAllowed(token.clientId, s)) {
                tempScopes[validCount] = s;
                unchecked { ++validCount; }
            }
            unchecked { ++i; }
        }

        bytes32[] memory effectiveScopes = new bytes32[](validCount);
        for (uint256 i = 0; i < validCount; ) {
            effectiveScopes[i] = tempScopes[i];
            unchecked { ++i; }
        }

        res = IntrospectionResult({
            active: baseActive && validCount > 0,
            tokenId: token.tokenId,
            familyId: token.familyId,
            clientId: token.clientId,
            subject: token.subject,
            cnfKey: token.cnfKey,
            tokenType: token.tokenType,
            issuedAt: token.issuedAt,
            expiresAt: token.expiresAt,
            revoked: token.revoked || _revokedFamilies[token.familyId],
            scopeIds: effectiveScopes
        });
    }

    function hasScope(bytes32 tokenId, bytes32 scopeId) public view override returns (bool) {
        TokenRecord storage token = _tokens[tokenId];
        if (token.tokenId == bytes32(0)) return false;
        return _tokenScopes[tokenId][scopeId] &&
            scopeRegistry.isScopeActive(scopeId) &&
            clientRegistry.isScopeAllowed(token.clientId, scopeId);
    }

    /**
     * @notice SEC-2 FIX: Also verifies `scopeRegistry.isScopeActive(requiredScopeId)` and
     *         `clientRegistry.isScopeAllowed(token.clientId, requiredScopeId)` so global/client
     *         scope revocation takes effect immediately (2s QBFT finality) without waiting for TTL.
     */
    function verifyAccess(
        bytes32 tokenId,
        address presenter,
        bytes32 requiredScopeId
    ) external view override returns (bool active, address subject, bytes32 clientId) {
        TokenRecord storage token = _tokens[tokenId];
        if (token.tokenId == bytes32(0) || token.tokenType != TokenType.ACCESS) {
            return (false, address(0), bytes32(0));
        }
        if (token.cnfKey != presenter) return (false, address(0), bytes32(0));
        if (!_isRecordActive(token, clientRegistry.isClientActive(token.clientId))) {
            return (false, address(0), bytes32(0));
        }
        if (requiredScopeId != bytes32(0)) {
            if (
                !_tokenScopes[tokenId][requiredScopeId] ||
                !scopeRegistry.isScopeActive(requiredScopeId) ||
                !clientRegistry.isScopeAllowed(token.clientId, requiredScopeId)
            ) {
                return (false, address(0), bytes32(0));
            }
        }
        return (true, token.subject, token.clientId);
    }

    function verifyPopView(
        PopAssertion calldata pop,
        bytes32 requiredScopeId,
        bytes calldata signature
    ) public view override returns (bool active, address subject, bytes32 clientId) {
        TokenRecord storage token = _tokens[pop.tokenId];
        if (token.tokenId == bytes32(0) || token.tokenType != TokenType.ACCESS) {
            return (false, address(0), bytes32(0));
        }
        if (pop.deadline < block.timestamp) return (false, address(0), bytes32(0));
        if (_usedPopNonces[token.cnfKey][pop.nonce]) return (false, address(0), bytes32(0));
        if (!_isRecordActive(token, clientRegistry.isClientActive(token.clientId))) {
            return (false, address(0), bytes32(0));
        }
        if (requiredScopeId != bytes32(0)) {
            if (
                !_tokenScopes[pop.tokenId][requiredScopeId] ||
                !scopeRegistry.isScopeActive(requiredScopeId) ||
                !clientRegistry.isScopeAllowed(token.clientId, requiredScopeId)
            ) {
                return (false, address(0), bytes32(0));
            }
        }

        bytes32 digest = _hashTypedDataV4(
            keccak256(
                abi.encode(
                    POP_ASSERTION_TYPEHASH,
                    pop.tokenId,
                    pop.targetResource,
                    pop.targetSelector,
                    pop.nonce,
                    pop.deadline
                )
            )
        );
        if (!SignatureChecker.isValidSignatureNow(token.cnfKey, digest, signature)) {
            return (false, address(0), bytes32(0));
        }
        return (true, token.subject, token.clientId);
    }

    function verifyAndConsumePop(
        PopAssertion calldata pop,
        bytes32 requiredScopeId,
        bytes calldata signature
    ) external override returns (bool active, address subject, bytes32 clientId) {
        if (msg.sender != pop.targetResource) revert OAuthErrors.UnauthorizedCaller(msg.sender);
        TokenRecord storage token = _tokens[pop.tokenId];
        if (token.tokenId == bytes32(0) || token.tokenType != TokenType.ACCESS) {
            revert OAuthErrors.InvalidToken(pop.tokenId);
        }
        if (pop.deadline < block.timestamp) {
            revert OAuthErrors.ExpiredDeadline(pop.deadline, uint64(block.timestamp));
        }
        if (_usedPopNonces[token.cnfKey][pop.nonce]) {
            revert OAuthErrors.PopNonceAlreadyUsed(token.cnfKey, pop.nonce);
        }
        if (!_isRecordActive(token, clientRegistry.isClientActive(token.clientId))) {
            revert OAuthErrors.InvalidToken(pop.tokenId);
        }
        if (requiredScopeId != bytes32(0)) {
            if (
                !_tokenScopes[pop.tokenId][requiredScopeId] ||
                !scopeRegistry.isScopeActive(requiredScopeId) ||
                !clientRegistry.isScopeAllowed(token.clientId, requiredScopeId)
            ) {
                revert OAuthErrors.InsufficientScope(pop.tokenId, requiredScopeId);
            }
        }

        bytes32 digest = _hashTypedDataV4(
            keccak256(
                abi.encode(
                    POP_ASSERTION_TYPEHASH,
                    pop.tokenId,
                    pop.targetResource,
                    pop.targetSelector,
                    pop.nonce,
                    pop.deadline
                )
            )
        );
        if (!SignatureChecker.isValidSignatureNow(token.cnfKey, digest, signature)) {
            revert OAuthErrors.InvalidSignature();
        }

        _usedPopNonces[token.cnfKey][pop.nonce] = true;
        emit PopNonceConsumed(token.cnfKey, pop.nonce, pop.tokenId);
        return (true, token.subject, token.clientId);
    }

    function isFamilyRevoked(bytes32 familyId) external view override returns (bool) {
        return _revokedFamilies[familyId];
    }

    function isPopNonceUsed(address cnfKey, uint256 nonce) external view override returns (bool) {
        return _usedPopNonces[cnfKey][nonce];
    }

    function domainSeparator() external view override returns (bytes32) {
        return _domainSeparatorV4();
    }

    function _isRecordActive(TokenRecord storage token, bool clientActive) internal view returns (bool) {
        if (token.tokenId == bytes32(0)) return false;
        if (!clientActive) return false;
        if (token.revoked || _revokedFamilies[token.familyId]) return false;
        if (token.tokenType == TokenType.REFRESH && token.consumed) return false;
        if (token.expiresAt <= block.timestamp) return false;
        if (token.clientEpoch != clientRevocationEpoch[token.clientId]) return false;
        if (token.userClientEpoch != userClientRevocationEpoch[token.subject][token.clientId]) return false;
        // AUTH-SEC-3, 4, 7 FIX: Enforce live account freeze, GDPR deactivation, and owner key rotation/recovery
        if (
            address(identityRegistry) != address(0) &&
            !identityRegistry.isOwnerUsableForIssuedAt(token.subject, token.issuedAt)
        ) {
            return false;
        }
        return true;
    }

    function _mintPairInFamily(
        bytes32 familyId,
        bytes32 clientId,
        address subject,
        address cnfKey,
        bytes32[] calldata scopeIds,
        uint64 accessTtl,
        bool issueRefreshToken,
        uint64 refreshTtl
    ) internal returns (TokenPair memory pair) {
        uint256 len = scopeIds.length;
        bytes32[] memory scopesMem = new bytes32[](len);
        for (uint256 i = 0; i < len; ) {
            scopesMem[i] = scopeIds[i];
            unchecked { ++i; }
        }
        return _mintPairInFamilyMemory(
            familyId,
            clientId,
            subject,
            cnfKey,
            scopesMem,
            accessTtl,
            issueRefreshToken,
            refreshTtl
        );
    }

    function _mintPairInFamilyMemory(
        bytes32 familyId,
        bytes32 clientId,
        address subject,
        address cnfKey,
        bytes32[] memory scopeIds,
        uint64 accessTtl,
        bool issueRefreshToken,
        uint64 refreshTtl
    ) internal returns (TokenPair memory pair) {
        uint64 nowTs = uint64(block.timestamp);
        uint64 cEpoch = clientRevocationEpoch[clientId];
        uint64 ucEpoch = userClientRevocationEpoch[subject][clientId];

        uint64 accessExp = nowTs + accessTtl;
        bytes32 accessId = _storeToken(
            familyId,
            clientId,
            subject,
            cnfKey,
            scopeIds,
            nowTs,
            accessExp,
            cEpoch,
            ucEpoch,
            TokenType.ACCESS
        );

        bytes32 refreshId = bytes32(0);
        uint64 refreshExp = 0;
        if (issueRefreshToken) {
            refreshExp = nowTs + refreshTtl;
            refreshId = _storeToken(
                familyId,
                clientId,
                subject,
                cnfKey,
                scopeIds,
                nowTs,
                refreshExp,
                cEpoch,
                ucEpoch,
                TokenType.REFRESH
            );
        }

        pair = TokenPair({
            accessTokenId: accessId,
            refreshTokenId: refreshId,
            familyId: familyId,
            accessExpiresAt: accessExp,
            refreshExpiresAt: refreshExp
        });
    }

    function _storeToken(
        bytes32 familyId,
        bytes32 clientId,
        address subject,
        address cnfKey,
        bytes32[] memory scopeIds,
        uint64 issuedAt,
        uint64 expiresAt,
        uint64 cEpoch,
        uint64 ucEpoch,
        TokenType tokenType
    ) internal returns (bytes32 tokenId) {
        tokenId = keccak256(
            abi.encodePacked(
                block.chainid,
                address(this),
                ++_tokenNonce,
                familyId,
                clientId,
                subject,
                cnfKey,
                uint8(tokenType),
                issuedAt
            )
        );

        _tokens[tokenId] = TokenRecord({
            tokenId: tokenId,
            familyId: familyId,
            clientId: clientId,
            subject: subject,
            issuedAt: issuedAt,
            tokenType: tokenType,
            revoked: false,
            consumed: false,
            cnfKey: cnfKey,
            expiresAt: expiresAt,
            clientEpoch: cEpoch,
            userClientEpoch: ucEpoch
        });

        uint256 len = scopeIds.length;
        for (uint256 i = 0; i < len; ) {
            bytes32 scopeId = scopeIds[i];
            _tokenScopes[tokenId][scopeId] = true;
            _tokenScopeList[tokenId].push(scopeId);
            unchecked { ++i; }
        }

        emit TokenIssued(tokenId, familyId, clientId, subject, cnfKey, tokenType, expiresAt);
    }

    function _authorizeUpgrade(address newImplementation) internal view override onlyRole(UPGRADER_ROLE) {
        if (newImplementation == address(0)) revert OAuthErrors.ZeroAddress();
    }
}
