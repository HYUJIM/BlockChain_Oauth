// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Initializable} from "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {PausableUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";
import {EIP712Upgradeable} from "@openzeppelin/contracts-upgradeable/utils/cryptography/EIP712Upgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";

import {IOnChainSessionManager} from "../interfaces/IOnChainSessionManager.sol";
import {IOnChainIdentityRegistry} from "../interfaces/IOnChainIdentityRegistry.sol";
import {IOAuthTokenManager} from "../interfaces/IOAuthTokenManager.sol";
import {IOAuthTypes} from "../interfaces/IOAuthTypes.sol";
import {OnChainAuthConstants, OnChainAuthErrors} from "../interfaces/IOnChainAuthTypes.sol";

/**
 * @title OnChainSessionManager
 * @notice Production UUPS-Upgradeable 100% On-Chain Blockchain Login, Multi-Device Session,
 *         Passkey/WebAuthn (P-256), Dual-Factor MFA (AAL3), O(1) Global Logout,
 *         and OpenID Connect (OIDC) Bridge for OAuth 2.0.
 *
 *         Security Hardening:
 *         - Supports Wallet direct login, EIP-712/ERC-1271 SIWE-style domain-bound login,
 *           real Passkey/WebAuthn P-256 login (0-ETH relayer compatible), and Dual-Factor MFA
 *         - Enforces monotonic per-identity `loginNonces` (anti-replay), `domainHash` isolation,
 *           sender-constrained `SessionPopAssertion` with per-sessionKey nonce consumption,
 *           and instant live account-freeze / RBAC role verification
 *         - O(1) global "Logout All Devices" via `sessionEpoch++` + automatic wipe from
 *           `OnChainIdentityRegistry` on Social Recovery, key rotation, freeze, or GDPR deactivation
 *         - Ring-buffered session history (never grows unbounded) + permissionless `pruneExpiredSessions` GC
 */
contract OnChainSessionManager is
    Initializable,
    AccessControlUpgradeable,
    PausableUpgradeable,
    EIP712Upgradeable,
    UUPSUpgradeable,
    IOnChainSessionManager
{
    bytes32 public constant SESSION_ADMIN_ROLE = keccak256("SESSION_ADMIN_ROLE");
    bytes32 public constant GUARDIAN_ROLE = keccak256("GUARDIAN_ROLE");
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");
    bytes32 public constant IDENTITY_REGISTRY_ROLE = keccak256("IDENTITY_REGISTRY_ROLE");

    bytes32 public constant LOGIN_WITH_SIG_TYPEHASH =
        keccak256(
            "LoginWithSig(bytes32 identityId,address sessionKey,bytes32 domainHash,bytes32 deviceLabelHash,uint256 nonce,uint64 ttl,uint64 deadline)"
        );

    bytes32 public constant WEBAUTHN_LOGIN_TYPEHASH =
        keccak256(
            "WebAuthnLogin(uint256 chainId,address sessionManager,bytes32 identityId,bytes32 credentialIdHash,address sessionKey,bytes32 domainHash,bytes32 deviceLabelHash,uint256 nonce,uint64 ttl,uint64 deadline)"
        );

    bytes32 public constant MFA_LOGIN_TYPEHASH =
        keccak256(
            "MfaLogin(bytes32 identityId,bytes32 credentialIdHash,address sessionKey,bytes32 domainHash,bytes32 deviceLabelHash,uint256 nonce,uint64 ttl,uint64 deadline)"
        );

    bytes32 public constant SESSION_POP_TYPEHASH =
        keccak256(
            "SessionPopAssertion(bytes32 sessionId,bytes32 domainHash,bytes32 actionHash,uint256 nonce,uint64 deadline)"
        );

    struct SessionRecord {
        bytes32 identityId;
        address ownerSnapshot;
        uint64 issuedAt;
        AuthMethod authMethod;
        bool revoked;
        address sessionKey;
        uint64 expiresAt;
        uint64 epoch;
        bytes32 domainHash;
        bytes32 deviceLabelHash;
    }

    IOnChainIdentityRegistry public identityRegistry;
    IOAuthTokenManager public tokenManager;
    uint64 public defaultSessionTtl;
    uint256 private _sessionNonce;

    mapping(bytes32 sessionId => SessionRecord) private _sessions;
    mapping(bytes32 identityId => uint64 epoch) private _sessionEpoch;
    mapping(bytes32 identityId => uint256 nonce) private _loginNonces;
    mapping(address sessionKey => mapping(uint256 nonce => bool)) private _usedSessionPopNonces;

    // Bounded ring-buffer session index per identity (zero unbounded storage growth)
    mapping(bytes32 identityId => bytes32[]) private _identitySessionHistory;
    mapping(bytes32 identityId => uint256) private _identitySessionCursor;

    uint256[40] private __gap;

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    function initialize(
        address admin,
        address guardian,
        address identityRegistry_,
        address tokenManager_,
        uint64 defaultSessionTtl_
    ) external initializer {
        if (
            admin == address(0) ||
            guardian == address(0) ||
            identityRegistry_ == address(0) ||
            tokenManager_ == address(0)
        ) {
            revert OnChainAuthErrors.ZeroAddress();
        }
        if (
            defaultSessionTtl_ < OnChainAuthConstants.MIN_SESSION_TTL ||
            defaultSessionTtl_ > OnChainAuthConstants.MAX_SESSION_TTL
        ) {
            revert OnChainAuthErrors.InvalidInput("invalid_default_session_ttl");
        }

        __AccessControl_init();
        __Pausable_init();
        __EIP712_init("OnChainSessionManager", "1.0.0");

        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(SESSION_ADMIN_ROLE, admin);
        _grantRole(UPGRADER_ROLE, admin);
        _grantRole(GUARDIAN_ROLE, guardian);
        _grantRole(IDENTITY_REGISTRY_ROLE, identityRegistry_);

        identityRegistry = IOnChainIdentityRegistry(identityRegistry_);
        tokenManager = IOAuthTokenManager(tokenManager_);
        defaultSessionTtl = defaultSessionTtl_;
    }

    function contractVersion() public pure virtual returns (string memory) {
        return "1.0.0";
    }

    function pause() external onlyRole(GUARDIAN_ROLE) {
        _pause();
    }

    function unpause() external onlyRole(SESSION_ADMIN_ROLE) {
        _unpause();
    }

    function setDefaultSessionTtl(uint64 ttlSeconds) external onlyRole(SESSION_ADMIN_ROLE) {
        if (ttlSeconds < OnChainAuthConstants.MIN_SESSION_TTL || ttlSeconds > OnChainAuthConstants.MAX_SESSION_TTL) {
            revert OnChainAuthErrors.InvalidInput("invalid_session_ttl");
        }
        defaultSessionTtl = ttlSeconds;
    }

    /**
     * @notice O(1) emergency cancellation of any unsubmitted off-chain SIWE / Passkey / MFA login challenge.
     */
    function invalidateLoginNonce() external returns (uint256 newNonce) {
        bytes32 identityId = identityRegistry.getIdentityIdByOwner(msg.sender);
        if (identityId == bytes32(0)) revert OnChainAuthErrors.IdentityNotFound(bytes32(0));
        newNonce = _loginNonces[identityId] + 1;
        _loginNonces[identityId] = newNonce;
    }

    // ── Login Method 1A: Direct Zero-Gas Wallet Login ─────────────────────────

    function loginWithWallet(
        address sessionKey,
        bytes32 domainHash,
        bytes32 deviceLabelHash,
        uint64 ttl
    ) external override whenNotPaused returns (bytes32 sessionId) {
        bytes32 identityId = identityRegistry.getIdentityIdByOwner(msg.sender);
        if (identityId == bytes32(0)) revert OnChainAuthErrors.IdentityNotFound(bytes32(0));

        IdentityView memory id = identityRegistry.getIdentity(identityId);
        if (!id.active) revert OnChainAuthErrors.IdentityInactive(identityId);
        if (id.frozen) revert OnChainAuthErrors.IdentityFrozen(identityId);
        if (id.mfaRequired) revert OnChainAuthErrors.MfaRequired(identityId);

        _loginNonces[identityId] += 1;
        sessionId = _mintSession(identityId, id.owner, sessionKey, domainHash, deviceLabelHash, ttl, AuthMethod.WALLET);
    }

    // ── Login Method 1B: SIWE-Style EIP-712 / ERC-1271 Delegated Wallet Login ─

    function loginWithSignature(
        LoginWithSigParams calldata params,
        bytes calldata signature
    ) external override whenNotPaused returns (bytes32 sessionId) {
        if (block.timestamp > params.deadline) {
            revert OnChainAuthErrors.ExpiredDeadline(params.deadline, uint64(block.timestamp));
        }

        IdentityView memory id = identityRegistry.getIdentity(params.identityId);
        if (!id.active) revert OnChainAuthErrors.IdentityInactive(params.identityId);
        if (id.frozen) revert OnChainAuthErrors.IdentityFrozen(params.identityId);
        if (id.mfaRequired) revert OnChainAuthErrors.MfaRequired(params.identityId);

        uint256 nonce = _loginNonces[params.identityId];
        uint64 effectiveTtl = _resolveTtl(params.ttl);

        bytes32 structHash = keccak256(
            abi.encode(
                LOGIN_WITH_SIG_TYPEHASH,
                params.identityId,
                params.sessionKey,
                params.domainHash,
                params.deviceLabelHash,
                nonce,
                effectiveTtl,
                params.deadline
            )
        );
        bytes32 digest = _hashTypedDataV4(structHash);
        if (!SignatureChecker.isValidSignatureNow(id.owner, digest, signature)) {
            revert OnChainAuthErrors.InvalidSignature();
        }

        _loginNonces[params.identityId] = nonce + 1;
        sessionId = _mintSession(
            params.identityId,
            id.owner,
            params.sessionKey,
            params.domainHash,
            params.deviceLabelHash,
            effectiveTtl,
            AuthMethod.WALLET
        );
    }

    // ── Login Method 2: Real WebAuthn / Passkey (secp256r1 / P-256) Login ─────

    function loginWithPasskey(
        LoginWithPasskeyParams calldata params
    ) external override whenNotPaused returns (bytes32 sessionId) {
        if (block.timestamp > params.deadline) {
            revert OnChainAuthErrors.ExpiredDeadline(params.deadline, uint64(block.timestamp));
        }

        IdentityView memory id = identityRegistry.getIdentity(params.identityId);
        if (!id.active) revert OnChainAuthErrors.IdentityInactive(params.identityId);
        if (id.frozen) revert OnChainAuthErrors.IdentityFrozen(params.identityId);
        if (id.mfaRequired) revert OnChainAuthErrors.MfaRequired(params.identityId);

        uint256 nonce = _loginNonces[params.identityId];
        uint64 effectiveTtl = _resolveTtl(params.ttl);

        bytes32 challenge = computeWebAuthnLoginChallenge(
            params.identityId,
            params.credentialIdHash,
            params.sessionKey,
            params.domainHash,
            params.deviceLabelHash,
            nonce,
            effectiveTtl,
            params.deadline
        );

        bool ok = identityRegistry.verifyPasskeyAssertion(
            params.identityId,
            params.credentialIdHash,
            abi.encodePacked(challenge),
            params.auth
        );
        if (!ok) revert OnChainAuthErrors.InvalidWebAuthnAssertion();

        _loginNonces[params.identityId] = nonce + 1;
        sessionId = _mintSession(
            params.identityId,
            id.owner,
            params.sessionKey,
            params.domainHash,
            params.deviceLabelHash,
            effectiveTtl,
            AuthMethod.PASSKEY
        );
    }

    // ── Login Method 3: Dual-Factor MFA (Wallet secp256k1 + Passkey P-256 AAL3) ─

    function loginWithMfa(
        LoginWithPasskeyParams calldata params,
        bytes calldata walletSignature
    ) external override whenNotPaused returns (bytes32 sessionId) {
        if (block.timestamp > params.deadline) {
            revert OnChainAuthErrors.ExpiredDeadline(params.deadline, uint64(block.timestamp));
        }

        IdentityView memory id = identityRegistry.getIdentity(params.identityId);
        if (!id.active) revert OnChainAuthErrors.IdentityInactive(params.identityId);
        if (id.frozen) revert OnChainAuthErrors.IdentityFrozen(params.identityId);

        uint256 nonce = _loginNonces[params.identityId];
        uint64 effectiveTtl = _resolveTtl(params.ttl);

        bytes32 structHash = keccak256(
            abi.encode(
                MFA_LOGIN_TYPEHASH,
                params.identityId,
                params.credentialIdHash,
                params.sessionKey,
                params.domainHash,
                params.deviceLabelHash,
                nonce,
                effectiveTtl,
                params.deadline
            )
        );
        bytes32 digest = _hashTypedDataV4(structHash);

        // Factor 1: Wallet EIP-712 / ERC-1271 signature
        if (!SignatureChecker.isValidSignatureNow(id.owner, digest, walletSignature)) {
            revert OnChainAuthErrors.InvalidSignature();
        }

        // Factor 2: Hardware/Biometric Passkey (WebAuthn P-256, UV=1, rpIdHash-bound)
        bool passkeyOk = identityRegistry.verifyPasskeyAssertion(
            params.identityId,
            params.credentialIdHash,
            abi.encodePacked(digest),
            params.auth
        );
        if (!passkeyOk) revert OnChainAuthErrors.InvalidWebAuthnAssertion();

        _loginNonces[params.identityId] = nonce + 1;
        sessionId = _mintSession(
            params.identityId,
            id.owner,
            params.sessionKey,
            params.domainHash,
            params.deviceLabelHash,
            effectiveTtl,
            AuthMethod.MFA_WALLET_PASSKEY
        );
    }

    // ── Session Revocation & O(1) Global Logout ───────────────────────────────

    function logoutSession(bytes32 sessionId) external override {
        SessionRecord storage rec = _sessions[sessionId];
        if (rec.issuedAt == 0) revert OnChainAuthErrors.SessionNotFound(sessionId);

        address currentOwner = identityRegistry.getIdentity(rec.identityId).owner;
        bool authorized = msg.sender == currentOwner ||
            msg.sender == rec.sessionKey ||
            hasRole(GUARDIAN_ROLE, msg.sender) ||
            hasRole(SESSION_ADMIN_ROLE, msg.sender);
        if (!authorized) revert OnChainAuthErrors.Unauthorized(msg.sender);

        if (!rec.revoked) {
            rec.revoked = true;
            emit SessionRevoked(sessionId, rec.identityId, msg.sender);
        }
    }

    function logoutAllSessions(bytes32 identityId) external override {
        IdentityView memory id = identityRegistry.getIdentity(identityId);
        bool authorized = msg.sender == id.owner ||
            hasRole(GUARDIAN_ROLE, msg.sender) ||
            hasRole(SESSION_ADMIN_ROLE, msg.sender);
        if (!authorized) revert OnChainAuthErrors.Unauthorized(msg.sender);

        uint64 nextEpoch = _sessionEpoch[identityId] + 1;
        _sessionEpoch[identityId] = nextEpoch;
        emit GlobalLogoutExecuted(identityId, nextEpoch, msg.sender);
    }

    function revokeAllSessionsFromRegistry(
        bytes32 identityId
    ) external override onlyRole(IDENTITY_REGISTRY_ROLE) {
        uint64 nextEpoch = _sessionEpoch[identityId] + 1;
        _sessionEpoch[identityId] = nextEpoch;
        emit GlobalLogoutExecuted(identityId, nextEpoch, msg.sender);
    }

    // ── Zero-Gas Session & Sender-Constrained PoP Verification ────────────────

    function verifySession(
        bytes32 sessionId,
        bytes32 expectedDomainHash
    )
        public
        view
        override
        returns (
            bool active,
            bytes32 identityId,
            address owner,
            address sessionKey,
            uint256 roles,
            AuthMethod authMethod,
            uint64 expiresAt
        )
    {
        SessionRecord storage rec = _sessions[sessionId];
        if (rec.issuedAt == 0 || rec.revoked) return (false, bytes32(0), address(0), address(0), 0, AuthMethod.WALLET, 0);
        if (rec.epoch < _sessionEpoch[rec.identityId]) {
            return (false, bytes32(0), address(0), address(0), 0, AuthMethod.WALLET, 0);
        }
        if (block.timestamp >= rec.expiresAt) {
            return (false, bytes32(0), address(0), address(0), 0, AuthMethod.WALLET, 0);
        }
        if (expectedDomainHash != bytes32(0) && rec.domainHash != expectedDomainHash) {
            return (false, bytes32(0), address(0), address(0), 0, AuthMethod.WALLET, 0);
        }

        // Live kill-switch check against OnChainIdentityRegistry (freeze, deactivation, key rotation, live RBAC)
        IdentityView memory id = identityRegistry.getIdentity(rec.identityId);
        if (!id.active || id.frozen || id.owner != rec.ownerSnapshot) {
            return (false, bytes32(0), address(0), address(0), 0, AuthMethod.WALLET, 0);
        }

        return (true, rec.identityId, id.owner, rec.sessionKey, id.roles, rec.authMethod, rec.expiresAt);
    }

    function verifySessionPopView(
        SessionPopAssertion calldata pop,
        bytes calldata signature
    ) public view override returns (bool active, bytes32 identityId, address owner, uint256 roles) {
        if (block.timestamp > pop.deadline) return (false, bytes32(0), address(0), 0);

        address sessionKey;
        (active, identityId, owner, sessionKey, roles, , ) = verifySession(pop.sessionId, pop.domainHash);
        if (!active) return (false, bytes32(0), address(0), 0);
        if (_usedSessionPopNonces[sessionKey][pop.nonce]) return (false, bytes32(0), address(0), 0);

        bytes32 digest = _hashSessionPop(pop);
        if (!SignatureChecker.isValidSignatureNow(sessionKey, digest, signature)) {
            return (false, bytes32(0), address(0), 0);
        }
    }

    function verifyAndConsumeSessionPop(
        SessionPopAssertion calldata pop,
        bytes calldata signature
    ) external override whenNotPaused returns (bytes32 identityId, address owner, uint256 roles) {
        if (block.timestamp > pop.deadline) {
            revert OnChainAuthErrors.ExpiredDeadline(pop.deadline, uint64(block.timestamp));
        }

        bool active;
        address sessionKey;
        (active, identityId, owner, sessionKey, roles, , ) = verifySession(pop.sessionId, pop.domainHash);
        if (!active) revert OnChainAuthErrors.SessionInvalid(pop.sessionId);
        if (_usedSessionPopNonces[sessionKey][pop.nonce]) {
            revert OnChainAuthErrors.SessionPopNonceUsed(sessionKey, pop.nonce);
        }

        bytes32 digest = _hashSessionPop(pop);
        if (!SignatureChecker.isValidSignatureNow(sessionKey, digest, signature)) {
            revert OnChainAuthErrors.InvalidSignature();
        }

        _usedSessionPopNonces[sessionKey][pop.nonce] = true;
        emit SessionPopConsumed(pop.sessionId, sessionKey, pop.nonce);
    }

    // ── OpenID Connect (OIDC) Claims Bridge (Session + OAuth 2.0 Access Token) ─

    function getOidcClaims(
        bytes32 sessionId,
        bytes32 expectedDomainHash
    ) public view override returns (OidcClaims memory claims) {
        (bool active, bytes32 identityId, , , , AuthMethod authMethod, uint64 expiresAt) = verifySession(
            sessionId,
            expectedDomainHash
        );
        if (!active) return claims;

        IdentityView memory id = identityRegistry.getIdentity(identityId);
        SessionRecord storage rec = _sessions[sessionId];
        claims = OidcClaims({
            active: true,
            identityId: identityId,
            owner: id.owner,
            handle: id.handle,
            roles: id.roles,
            metadataHash: id.metadataHash,
            encryptedMetadataUri: id.encryptedMetadataUri,
            authTime: rec.issuedAt,
            expiresAt: expiresAt,
            authMethod: authMethod,
            mfaEnabled: id.mfaRequired,
            acr: _acrForMethod(authMethod)
        });
    }

    /**
     * @notice Bridges OAuth 2.0 Access Tokens (with live `openid` scope) to OpenID Connect (OIDC) Claims:
     *         - Verifies token liveness, revocation, epoch revocation, AND live global/client `openid` scope
     *           via `OAuthTokenManager.introspect()`
     *         - Enforces live `OnChainIdentityRegistry` account freeze / deactivation kill-switch
     */
    function getOidcClaimsForOAuthToken(
        bytes32 accessTokenId
    ) public view override returns (OidcClaims memory claims) {
        IOAuthTypes.IntrospectionResult memory info = tokenManager.introspect(accessTokenId);
        if (!info.active || info.tokenType != IOAuthTypes.TokenType.ACCESS) return claims;

        bool hasOpenId = false;
        uint256 sLen = info.scopeIds.length;
        for (uint256 i = 0; i < sLen; ) {
            if (info.scopeIds[i] == OnChainAuthConstants.SCOPE_OPENID) {
                hasOpenId = true;
                break;
            }
            unchecked { ++i; }
        }
        if (!hasOpenId) return claims;

        // AUTH-SEC-4 & AUTH-SEC-7 FIX: Block tokens issued before account deactivation, freeze, key rotation, or recovery
        if (!identityRegistry.isOwnerUsableForIssuedAt(info.subject, info.issuedAt)) return claims;

        bytes32 identityId = identityRegistry.getIdentityIdByOwner(info.subject);
        if (identityId != bytes32(0)) {
            IdentityView memory id = identityRegistry.getIdentity(identityId);
            if (!id.active || id.frozen) return claims;
            return
                OidcClaims({
                    active: true,
                    identityId: identityId,
                    owner: id.owner,
                    handle: id.handle,
                    roles: id.roles,
                    metadataHash: id.metadataHash,
                    encryptedMetadataUri: id.encryptedMetadataUri,
                    authTime: info.issuedAt,
                    expiresAt: info.expiresAt,
                    authMethod: AuthMethod.OAUTH_TOKEN,
                    mfaEnabled: id.mfaRequired,
                    acr: _acrForMethod(AuthMethod.OAUTH_TOKEN)
                });
        }

        // Pseudonymous OAuth wallet without an explicit identity handle registered yet
        return
            OidcClaims({
                active: true,
                identityId: bytes32(0),
                owner: info.subject,
                handle: "",
                roles: 0,
                metadataHash: bytes32(0),
                encryptedMetadataUri: "",
                authTime: info.issuedAt,
                expiresAt: info.expiresAt,
                authMethod: AuthMethod.OAUTH_TOKEN,
                mfaEnabled: false,
                acr: _acrForMethod(AuthMethod.OAUTH_TOKEN)
            });
    }

    /**
     * @notice OPT-PERF-2: Single-RPC atomic OAuth DPoP verification + OIDC UserInfo claims lookup.
     *         Eliminates the 2nd sequential `eth_call` AND closes cross-block TOCTOU windows.
     */
    function verifyOAuthPopAndGetOidcClaims(
        IOAuthTypes.PopAssertion calldata pop,
        bytes calldata signature
    ) external view override returns (bool popValid, OidcClaims memory claims) {
        (bool ok, , ) = tokenManager.verifyPopView(pop, OnChainAuthConstants.SCOPE_OPENID, signature);
        if (!ok) return (false, claims);
        return (true, getOidcClaimsForOAuthToken(pop.tokenId));
    }

    /**
     * @notice OPT-PERF-2: Single-RPC atomic Session PoP verification + OIDC UserInfo claims lookup.
     *         Eliminates the 2nd sequential `eth_call` AND closes cross-block TOCTOU windows.
     */
    function verifySessionPopAndGetOidcClaims(
        SessionPopAssertion calldata pop,
        bytes calldata signature
    ) external view override returns (bool popValid, OidcClaims memory claims) {
        (bool ok, , , ) = verifySessionPopView(pop, signature);
        if (!ok) return (false, claims);
        return (true, getOidcClaims(pop.sessionId, pop.domainHash));
    }

    // ── Permissionless Storage Garbage Collection (GC) ────────────────────────

    function pruneExpiredSessions(bytes32[] calldata sessionIds) external override returns (uint256 pruned) {
        uint256 len = sessionIds.length;
        if (len > OnChainAuthConstants.MAX_PRUNE_BATCH) {
            revert OnChainAuthErrors.LimitExceeded("prune_batch", OnChainAuthConstants.MAX_PRUNE_BATCH);
        }
        uint64 nowTs = uint64(block.timestamp);
        for (uint256 i = 0; i < len; ) {
            bytes32 sid = sessionIds[i];
            SessionRecord storage rec = _sessions[sid];
            if (rec.issuedAt != 0) {
                bool canPrune = rec.revoked ||
                    nowTs >= rec.expiresAt ||
                    rec.epoch < _sessionEpoch[rec.identityId];
                if (canPrune) {
                    delete _sessions[sid];
                    unchecked { ++pruned; }
                }
            }
            unchecked { ++i; }
        }
        if (pruned > 0) {
            emit SessionsPruned(pruned, msg.sender);
        }
    }

    // ── View Helpers ──────────────────────────────────────────────────────────

    function computeWebAuthnLoginChallenge(
        bytes32 identityId,
        bytes32 credentialIdHash,
        address sessionKey,
        bytes32 domainHash,
        bytes32 deviceLabelHash,
        uint256 nonce,
        uint64 ttl,
        uint64 deadline
    ) public view returns (bytes32) {
        return
            keccak256(
                abi.encode(
                    WEBAUTHN_LOGIN_TYPEHASH,
                    block.chainid,
                    address(this),
                    identityId,
                    credentialIdHash,
                    sessionKey,
                    domainHash,
                    deviceLabelHash,
                    nonce,
                    ttl,
                    deadline
                )
            );
    }

    function getSession(bytes32 sessionId) external view override returns (SessionView memory) {
        SessionRecord storage rec = _sessions[sessionId];
        if (rec.issuedAt == 0) revert OnChainAuthErrors.SessionNotFound(sessionId);
        (bool active, , , , , , ) = verifySession(sessionId, bytes32(0));
        return
            SessionView({
                sessionId: sessionId,
                identityId: rec.identityId,
                owner: rec.ownerSnapshot,
                sessionKey: rec.sessionKey,
                domainHash: rec.domainHash,
                deviceLabelHash: rec.deviceLabelHash,
                issuedAt: rec.issuedAt,
                expiresAt: rec.expiresAt,
                epoch: rec.epoch,
                authMethod: rec.authMethod,
                revoked: rec.revoked,
                active: active
            });
    }

    function getSessionEpoch(bytes32 identityId) external view override returns (uint64) {
        return _sessionEpoch[identityId];
    }

    function getLoginNonce(bytes32 identityId) external view override returns (uint256) {
        return _loginNonces[identityId];
    }

    function getIdentitySessionIdsPaginated(
        bytes32 identityId,
        uint256 offset,
        uint256 limit
    ) external view override returns (bytes32[] memory page) {
        if (limit == 0 || limit > OnChainAuthConstants.MAX_PAGE_SIZE) {
            revert OnChainAuthErrors.LimitExceeded("page_size", OnChainAuthConstants.MAX_PAGE_SIZE);
        }
        bytes32[] storage history = _identitySessionHistory[identityId];
        uint256 total = history.length;
        if (offset >= total) return new bytes32[](0);
        uint256 end = offset + limit;
        if (end > total) end = total;
        uint256 size = end - offset;
        page = new bytes32[](size);
        for (uint256 i = 0; i < size; ) {
            page[i] = history[offset + i];
            unchecked { ++i; }
        }
    }

    function domainSeparatorV4() external view returns (bytes32) {
        return _domainSeparatorV4();
    }

    // ── Internal Helpers ──────────────────────────────────────────────────────

    function _mintSession(
        bytes32 identityId,
        address owner,
        address sessionKey,
        bytes32 domainHash,
        bytes32 deviceLabelHash,
        uint64 ttl,
        AuthMethod authMethod
    ) internal returns (bytes32 sessionId) {
        if (sessionKey == address(0)) revert OnChainAuthErrors.ZeroAddress();
        if (domainHash == bytes32(0)) revert OnChainAuthErrors.InvalidInput("empty_domain_hash");

        uint64 effectiveTtl = _resolveTtl(ttl);
        uint64 nowTs = uint64(block.timestamp);
        uint64 expiresAt = nowTs + effectiveTtl;
        uint64 currentEpoch = _sessionEpoch[identityId];

        sessionId = keccak256(
            abi.encodePacked(block.chainid, address(this), identityId, sessionKey, domainHash, ++_sessionNonce)
        );

        _sessions[sessionId] = SessionRecord({
            identityId: identityId,
            ownerSnapshot: owner,
            issuedAt: nowTs,
            authMethod: authMethod,
            revoked: false,
            sessionKey: sessionKey,
            expiresAt: expiresAt,
            epoch: currentEpoch,
            domainHash: domainHash,
            deviceLabelHash: deviceLabelHash
        });

        // Bounded ring-buffer index prevents unbounded history growth over years
        bytes32[] storage history = _identitySessionHistory[identityId];
        if (history.length < OnChainAuthConstants.MAX_SESSIONS_PER_IDENTITY_HISTORY) {
            history.push(sessionId);
        } else {
            uint256 slot = _identitySessionCursor[identityId] %
                OnChainAuthConstants.MAX_SESSIONS_PER_IDENTITY_HISTORY;
            history[slot] = sessionId;
            _identitySessionCursor[identityId] = slot + 1;
        }

        emit SessionCreated(sessionId, identityId, owner, sessionKey, domainHash, authMethod, expiresAt);
    }

    function _resolveTtl(uint64 requestedTtl) internal view returns (uint64) {
        if (requestedTtl == 0) return defaultSessionTtl;
        if (
            requestedTtl < OnChainAuthConstants.MIN_SESSION_TTL ||
            requestedTtl > OnChainAuthConstants.MAX_SESSION_TTL
        ) {
            revert OnChainAuthErrors.InvalidInput("invalid_session_ttl");
        }
        return requestedTtl;
    }

    function _hashSessionPop(SessionPopAssertion calldata pop) internal view returns (bytes32) {
        return
            _hashTypedDataV4(
                keccak256(
                    abi.encode(
                        SESSION_POP_TYPEHASH,
                        pop.sessionId,
                        pop.domainHash,
                        pop.actionHash,
                        pop.nonce,
                        pop.deadline
                    )
                )
            );
    }

    function _acrForMethod(AuthMethod method) internal pure returns (string memory) {
        if (method == AuthMethod.MFA_WALLET_PASSKEY) return "urn:besu:acr:aal3:mfa";
        if (method == AuthMethod.PASSKEY) return "urn:besu:acr:aal2:passkey";
        if (method == AuthMethod.OAUTH_TOKEN) return "urn:besu:acr:aal2:oauth-dpop";
        return "urn:besu:acr:aal1:wallet";
    }

    function _authorizeUpgrade(address newImplementation) internal view override onlyRole(UPGRADER_ROLE) {
        if (newImplementation == address(0)) revert OnChainAuthErrors.ZeroAddress();
    }
}
