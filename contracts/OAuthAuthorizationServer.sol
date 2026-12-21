// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Initializable} from "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {PausableUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";
import {EIP712Upgradeable} from "@openzeppelin/contracts-upgradeable/utils/cryptography/EIP712Upgradeable.sol";
import {NoncesUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/NoncesUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";

import {IOAuthAuthorizationServer} from "./interfaces/IOAuthAuthorizationServer.sol";
import {IOAuthScopeRegistry} from "./interfaces/IOAuthScopeRegistry.sol";
import {IOAuthClientRegistry} from "./interfaces/IOAuthClientRegistry.sol";
import {IOAuthTokenManager} from "./interfaces/IOAuthTokenManager.sol";
import {IOnChainIdentityRegistry} from "./interfaces/IOnChainIdentityRegistry.sol";
import {OAuthConstants} from "./interfaces/IOAuthTypes.sol";
import {OAuthErrors} from "./libraries/OAuthErrors.sol";

/**
 * @title OAuthAuthorizationServer
 * @notice Production UUPS-Upgradeable 100% On-Chain OAuth 2.0 Authorization Server (v2.1.0):
 *         1. Authorization Code + Mandatory PKCE S256 (Direct Zero-Gas & EIP-712/ERC-1271 Delegated)
 *         2. Client Credentials Grant (M2M Confidential Clients)
 *         3. Refresh Token Rotation + RFC 9700 No-Revert Reuse Detection (zero-overhead single delegation)
 *         4. Front-Run-Proof & Privacy-Hardened Device Authorization Grant (RFC 8628):
 *            - Domain-separated 60-bit+ `userCodeHash = keccak256(chainId, address(this), clientId, userCode)`
 *            - Mandatory 1-block Commit-Reveal (`commitDeviceDecision` -> `revealDeviceDecision`)
 *              eliminating BOTH malicious-validator mempool front-running AND offline rainbow/GPU cracking
 *         5. Tight 32-byte storage slot packing + Emergency Guardian + Permissionless Storage Pruning
 */
contract OAuthAuthorizationServer is
    Initializable,
    AccessControlUpgradeable,
    PausableUpgradeable,
    EIP712Upgradeable,
    NoncesUpgradeable,
    UUPSUpgradeable,
    IOAuthAuthorizationServer
{
    bytes32 public constant SERVER_ADMIN_ROLE = keccak256("SERVER_ADMIN_ROLE");
    bytes32 public constant GUARDIAN_ROLE = keccak256("GUARDIAN_ROLE");
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    bytes32 public constant AUTHORIZE_CONSENT_TYPEHASH =
        keccak256(
            "AuthorizeConsent(address subject,bytes32 clientId,address cnfKey,bytes32 redirectUriHash,bytes32 codeChallenge,bytes32 scopesHash,bytes32 stateHash,uint256 nonce,uint64 deadline)"
        );

    // Tightly packed 8-slot struct (down from 10 slots)
    struct AuthorizationCode {
        bytes32 authCodeId;        // slot 0
        bytes32 clientId;          // slot 1
        bytes32 redirectUriHash;   // slot 2
        bytes32 codeChallenge;     // slot 3
        bytes32 stateHash;         // slot 4
        address subject;           // slot 5 (20B)
        uint64 issuedAt;           // slot 5 (8B)
        bool used;                 // slot 5 (1B)
        bool issueRefreshToken;    // slot 5 (1B) -> 30B packed!
        address cnfKey;            // slot 6 (20B)
        uint64 expiresAt;          // slot 6 (8B) -> 28B packed!
        bytes32[] scopeIds;        // slot 7
    }

    // Tightly packed 7-slot struct (down from 9 slots)
    struct DeviceRecord {
        bytes32 deviceCode;        // slot 0
        bytes32 userCodeHash;      // slot 1
        bytes32 clientId;          // slot 2
        address cnfKey;            // slot 3 (20B)
        uint64 issuedAt;           // slot 3 (8B)
        DeviceAuthStatus status;   // slot 3 (1B)
        bool issueRefreshToken;    // slot 3 (1B) -> 30B packed!
        address subject;           // slot 4 (20B)
        uint64 expiresAt;          // slot 4 (8B) -> 28B packed!
        uint64 lastPolledAt;       // slot 5 (8B)
        bytes32[] scopeIds;        // slot 6
    }

    IOAuthScopeRegistry public scopeRegistry;
    IOAuthClientRegistry public clientRegistry;
    IOAuthTokenManager public tokenManager;

    uint64 public authCodeTtl;
    uint64 public accessTokenTtl;
    uint64 public refreshTokenTtl;
    uint64 public deviceCodeTtl;
    uint64 public devicePollInterval;

    uint256 private _authCodeNonce;
    uint256 private _deviceNonce;

    mapping(bytes32 authCodeId => AuthorizationCode) private _authCodes;
    mapping(bytes32 deviceCode => DeviceRecord) private _deviceCodes;
    mapping(bytes32 userCodeHash => bytes32 deviceCode) private _userCodeToDeviceCode;
    // Anti-front-running 1-block Commit-Reveal registry: commitment -> commitBlockNumber
    mapping(bytes32 commitment => uint256 commitBlock) private _deviceDecisionCommits;

    // CONTRACT-SEC-1: Optional live OnChainIdentityRegistry binding to reject frozen/deactivated subjects at consent time
    IOnChainIdentityRegistry public identityRegistry;

    uint256[38] private __gap;

    event IdentityRegistryUpdated(address indexed identityRegistry);

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    function initialize(
        address admin,
        address guardian,
        address scopeRegistryAddress,
        address clientRegistryAddress,
        address tokenManagerAddress,
        uint64 initialAuthCodeTtl,
        uint64 initialAccessTokenTtl,
        uint64 initialRefreshTokenTtl,
        uint64 initialDeviceCodeTtl,
        uint64 initialDevicePollInterval
    ) external initializer {
        if (
            admin == address(0) ||
            scopeRegistryAddress == address(0) ||
            clientRegistryAddress == address(0) ||
            tokenManagerAddress == address(0)
        ) {
            revert OAuthErrors.ZeroAddress();
        }
        __AccessControl_init();
        __Pausable_init();
        __EIP712_init("OnChainOAuth2", "1");
        __Nonces_init();

        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(SERVER_ADMIN_ROLE, admin);
        _grantRole(UPGRADER_ROLE, admin);
        if (guardian != address(0)) {
            _grantRole(GUARDIAN_ROLE, guardian);
        }

        scopeRegistry = IOAuthScopeRegistry(scopeRegistryAddress);
        clientRegistry = IOAuthClientRegistry(clientRegistryAddress);
        tokenManager = IOAuthTokenManager(tokenManagerAddress);

        _setTtls(
            initialAuthCodeTtl,
            initialAccessTokenTtl,
            initialRefreshTokenTtl,
            initialDeviceCodeTtl,
            initialDevicePollInterval
        );
    }

    function contractVersion() public pure virtual returns (string memory) {
        return "2.1.0";
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Governance & Emergency Incident Controls
    // ──────────────────────────────────────────────────────────────────────────

    function updateTtls(
        uint64 newAuthCodeTtl,
        uint64 newAccessTokenTtl,
        uint64 newRefreshTokenTtl,
        uint64 newDeviceCodeTtl,
        uint64 newDevicePollInterval
    ) external onlyRole(SERVER_ADMIN_ROLE) {
        _setTtls(
            newAuthCodeTtl,
            newAccessTokenTtl,
            newRefreshTokenTtl,
            newDeviceCodeTtl,
            newDevicePollInterval
        );
    }

    function pause() external {
        if (!hasRole(GUARDIAN_ROLE, msg.sender) && !hasRole(SERVER_ADMIN_ROLE, msg.sender)) {
            revert OAuthErrors.UnauthorizedCaller(msg.sender);
        }
        _pause();
    }

    function unpause() external onlyRole(SERVER_ADMIN_ROLE) {
        _unpause();
    }

    function setIdentityRegistry(address identityRegistry_) external onlyRole(SERVER_ADMIN_ROLE) {
        identityRegistry = IOnChainIdentityRegistry(identityRegistry_);
        emit IdentityRegistryUpdated(identityRegistry_);
    }

    /**
     * @notice O(1) emergency revocation of an unsubmitted off-chain EIP-712 `AuthorizeConsent` signature.
     */
    function invalidateConsentNonce() external returns (uint256 newNonce) {
        _useNonce(msg.sender);
        return nonces(msg.sender);
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Grant 1: Authorization Code + Mandatory PKCE S256 (RFC 6749 §4.1 + RFC 7636)
    // ──────────────────────────────────────────────────────────────────────────

    function authorize(
        AuthorizeParams calldata params
    ) external override whenNotPaused returns (bytes32 authCodeId) {
        return _createAuthorizationCode(
            msg.sender,
            params.clientId,
            params.cnfKey,
            params.redirectUri,
            params.codeChallenge,
            params.scopeIds,
            params.stateHash
        );
    }

    function authorizeWithSig(
        AuthorizeWithSigParams calldata params,
        bytes calldata signature
    ) external override whenNotPaused returns (bytes32 authCodeId) {
        if (params.subject == address(0)) revert OAuthErrors.ZeroAddress();
        if (params.deadline < block.timestamp) {
            revert OAuthErrors.ExpiredDeadline(params.deadline, uint64(block.timestamp));
        }

        uint256 currentNonce = _useNonce(params.subject);
        bytes32 redirectUriHash = keccak256(bytes(params.redirectUri));
        bytes32 scopesHash = keccak256(abi.encodePacked(params.scopeIds));

        bytes32 digest = _hashTypedDataV4(
            keccak256(
                abi.encode(
                    AUTHORIZE_CONSENT_TYPEHASH,
                    params.subject,
                    params.clientId,
                    params.cnfKey,
                    redirectUriHash,
                    params.codeChallenge,
                    scopesHash,
                    params.stateHash,
                    currentNonce,
                    params.deadline
                )
            )
        );

        if (!SignatureChecker.isValidSignatureNow(params.subject, digest, signature)) {
            revert OAuthErrors.InvalidSignature();
        }

        return _createAuthorizationCode(
            params.subject,
            params.clientId,
            params.cnfKey,
            params.redirectUri,
            params.codeChallenge,
            params.scopeIds,
            params.stateHash
        );
    }

    function exchangeAuthorizationCode(
        bytes32 authCodeId,
        string calldata codeVerifier,
        string calldata redirectUri
    ) external override whenNotPaused returns (TokenPair memory pair) {
        AuthorizationCode storage code = _authCodes[authCodeId];
        if (code.issuedAt == 0) revert OAuthErrors.InvalidGrant("unknown_auth_code");
        if (code.used) revert OAuthErrors.InvalidGrant("auth_code_already_used");
        if (block.timestamp > code.expiresAt) revert OAuthErrors.InvalidGrant("auth_code_expired");

        ClientInfo memory client = clientRegistry.getClient(code.clientId);
        if (!client.active) revert OAuthErrors.InvalidClient(code.clientId);
        if ((client.allowedGrants & OAuthConstants.GRANT_AUTHORIZATION_CODE) == 0) {
            revert OAuthErrors.UnauthorizedClient(code.clientId, OAuthConstants.GRANT_AUTHORIZATION_CODE);
        }

        if (client.clientType == ClientType.CONFIDENTIAL) {
            if (msg.sender != client.authKey) revert OAuthErrors.UnauthorizedCaller(msg.sender);
        } else {
            if (msg.sender != code.cnfKey) revert OAuthErrors.UnauthorizedCaller(msg.sender);
        }

        if (keccak256(bytes(redirectUri)) != code.redirectUriHash) {
            revert OAuthErrors.InvalidRedirectUri(code.clientId);
        }

        uint256 verifierLen = bytes(codeVerifier).length;
        if (
            verifierLen < OAuthConstants.MIN_CODE_VERIFIER_LENGTH ||
            verifierLen > OAuthConstants.MAX_CODE_VERIFIER_LENGTH
        ) {
            revert OAuthErrors.InvalidCodeVerifier();
        }
        if (sha256(bytes(codeVerifier)) != code.codeChallenge) {
            revert OAuthErrors.InvalidCodeVerifier();
        }

        uint256 scopeCount = code.scopeIds.length;
        bytes32[] memory scopesMem = new bytes32[](scopeCount);
        for (uint256 i = 0; i < scopeCount; ) {
            bytes32 s = code.scopeIds[i];
            if (!scopeRegistry.isScopeActive(s) || !clientRegistry.isScopeAllowed(code.clientId, s)) {
                revert OAuthErrors.InvalidScope(s);
            }
            scopesMem[i] = s;
            unchecked { ++i; }
        }

        code.used = true;
        // Immediate EVM storage refund for dynamic scope array once code is consumed
        delete code.scopeIds;

        pair = tokenManager.mintTokenSet(
            code.clientId,
            code.subject,
            code.cnfKey,
            scopesMem,
            accessTokenTtl,
            code.issueRefreshToken,
            refreshTokenTtl
        );

        emit AuthorizationCodeExchanged(authCodeId, code.clientId, pair.accessTokenId, pair.refreshTokenId);
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Grant 2: Client Credentials Grant (RFC 6749 §4.4, M2M)
    // ──────────────────────────────────────────────────────────────────────────

    function issueClientCredentialsToken(
        bytes32 clientId,
        bytes32[] calldata scopeIds,
        address cnfKey
    ) external override whenNotPaused returns (bytes32 accessTokenId, uint64 expiresAt) {
        ClientInfo memory client = clientRegistry.getClient(clientId);
        if (!client.active) revert OAuthErrors.InvalidClient(clientId);
        if (client.clientType != ClientType.CONFIDENTIAL) {
            revert OAuthErrors.UnauthorizedClient(clientId, OAuthConstants.GRANT_CLIENT_CREDENTIALS);
        }
        if ((client.allowedGrants & OAuthConstants.GRANT_CLIENT_CREDENTIALS) == 0) {
            revert OAuthErrors.UnauthorizedClient(clientId, OAuthConstants.GRANT_CLIENT_CREDENTIALS);
        }
        if (msg.sender != client.authKey) revert OAuthErrors.UnauthorizedCaller(msg.sender);

        bool hasOffline = _validateRequestedScopes(clientId, scopeIds);
        if (hasOffline) revert OAuthErrors.InvalidScope(OAuthConstants.SCOPE_OFFLINE_ACCESS);

        address boundKey = cnfKey == address(0) ? client.authKey : cnfKey;

        TokenPair memory pair = tokenManager.mintTokenSet(
            clientId,
            client.owner,
            boundKey,
            scopeIds,
            accessTokenTtl,
            false,
            0
        );

        emit ClientCredentialsTokenIssued(clientId, pair.accessTokenId, boundKey, pair.accessExpiresAt);
        return (pair.accessTokenId, pair.accessExpiresAt);
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Grant 3: Refresh Token Rotation (OPT-2: Single-hop delegation)
    // ──────────────────────────────────────────────────────────────────────────

    function refreshAccessToken(
        bytes32 refreshTokenId,
        bytes32[] calldata requestedScopeIds,
        address newCnfKey
    ) external override whenNotPaused returns (RotateResult memory result) {
        // Direct delegation to OAuthTokenManager (handles client GRANT_REFRESH_TOKEN check,
        // presenter auth, scope policy re-validation & RFC 9700 No-Revert reuse lockdown)
        result = tokenManager.rotateRefreshToken(
            refreshTokenId,
            msg.sender,
            requestedScopeIds,
            newCnfKey,
            accessTokenTtl,
            refreshTokenTtl
        );
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Grant 4: Front-Run-Proof & Privacy-Hardened Device Flow (RFC 8628)
    // ──────────────────────────────────────────────────────────────────────────

    function computeDeviceUserCodeHash(
        bytes32 clientId,
        string calldata userCode
    ) public view override returns (bytes32) {
        return keccak256(abi.encodePacked(block.chainid, address(this), clientId, userCode));
    }

    function computeDeviceDecisionCommitment(
        address subject,
        bytes32 userCodeHash,
        bytes32 expectedClientId,
        bytes32 expectedScopesHash,
        bytes32 salt,
        bool approve
    ) public pure override returns (bytes32) {
        return keccak256(
            abi.encodePacked(subject, userCodeHash, expectedClientId, expectedScopesHash, salt, approve)
        );
    }

    function requestDeviceCode(
        bytes32 clientId,
        bytes32[] calldata scopeIds,
        address cnfKey,
        bytes32 userCodeHash
    )
        external
        override
        whenNotPaused
        returns (bytes32 deviceCode, uint64 expiresAt, uint64 pollInterval)
    {
        if (userCodeHash == bytes32(0)) revert OAuthErrors.InvalidRequest("empty_user_code_hash");
        if (_userCodeToDeviceCode[userCodeHash] != bytes32(0)) {
            revert OAuthErrors.AlreadyExists(userCodeHash);
        }

        ClientInfo memory client = clientRegistry.getClient(clientId);
        if (!client.active) revert OAuthErrors.InvalidClient(clientId);
        if ((client.allowedGrants & OAuthConstants.GRANT_DEVICE_CODE) == 0) {
            revert OAuthErrors.UnauthorizedClient(clientId, OAuthConstants.GRANT_DEVICE_CODE);
        }

        address boundKey;
        if (client.clientType == ClientType.CONFIDENTIAL) {
            if (msg.sender != client.authKey) revert OAuthErrors.UnauthorizedCaller(msg.sender);
            boundKey = cnfKey == address(0) ? client.authKey : cnfKey;
        } else {
            if (cnfKey == address(0)) revert OAuthErrors.ZeroAddress();
            if (msg.sender != cnfKey) revert OAuthErrors.UnauthorizedCaller(msg.sender);
            boundKey = cnfKey;
        }

        bool hasOffline = _validateRequestedScopes(clientId, scopeIds);
        bool allowRefresh = hasOffline && ((client.allowedGrants & OAuthConstants.GRANT_REFRESH_TOKEN) != 0);

        uint64 nowTs = uint64(block.timestamp);
        expiresAt = nowTs + deviceCodeTtl;
        pollInterval = devicePollInterval;

        uint256 nonce = ++_deviceNonce;
        deviceCode = keccak256(
            abi.encodePacked(block.chainid, address(this), "DEVICE", nonce, clientId, boundKey, userCodeHash, nowTs)
        );

        DeviceRecord storage rec = _deviceCodes[deviceCode];
        rec.deviceCode = deviceCode;
        rec.userCodeHash = userCodeHash;
        rec.clientId = clientId;
        rec.cnfKey = boundKey;
        rec.issuedAt = nowTs;
        rec.expiresAt = expiresAt;
        rec.status = DeviceAuthStatus.PENDING;
        rec.issueRefreshToken = allowRefresh;

        uint256 sLen = scopeIds.length;
        for (uint256 i = 0; i < sLen; ) {
            rec.scopeIds.push(scopeIds[i]);
            unchecked { ++i; }
        }

        _userCodeToDeviceCode[userCodeHash] = deviceCode;
        emit DeviceCodeRequested(deviceCode, clientId, userCodeHash, expiresAt);
    }

    /**
     * @notice Step 1 of Front-Run-Proof Device Approval/Denial:
     *         Resource Owner commits `keccak256(msg.sender, userCodeHash, clientId, scopesHash, salt, approve)`
     *         at least 1 block BEFORE revealing plaintext `userCode`, making mempool front-running
     *         by malicious validators or observers mathematically impossible!
     */
    function commitDeviceDecision(bytes32 commitment) external override whenNotPaused {
        if (commitment == bytes32(0)) revert OAuthErrors.InvalidRequest("empty_commitment");
        if (_deviceDecisionCommits[commitment] != 0) revert OAuthErrors.AlreadyExists(commitment);
        _deviceDecisionCommits[commitment] = block.number;
        emit DeviceDecisionCommitted(commitment, msg.sender, block.number);
    }

    /**
     * @notice Step 2 of Front-Run-Proof Device Approval/Denial:
     *         Verifies prior-block commitment (`block.number > commitBlock`), confirms clientId + scopesHash
     *         (anti-phishing), atomically deletes commitment & userCode lookup, and records approval/denial.
     */
    function revealDeviceDecision(
        string calldata userCode,
        bytes32 expectedClientId,
        bytes32 expectedScopesHash,
        bytes32 salt,
        bool approve
    ) external override whenNotPaused {
        bytes32 userCodeHash = computeDeviceUserCodeHash(expectedClientId, userCode);
        bytes32 commitment = computeDeviceDecisionCommitment(
            msg.sender,
            userCodeHash,
            expectedClientId,
            expectedScopesHash,
            salt,
            approve
        );

        uint256 commitBlock = _deviceDecisionCommits[commitment];
        if (commitBlock == 0) revert OAuthErrors.InvalidRequest("missing_device_commitment");
        if (block.number <= commitBlock) revert OAuthErrors.InvalidRequest("commitment_too_recent");
        if (block.number > commitBlock + OAuthConstants.DEVICE_COMMIT_MAX_AGE_BLOCKS) {
            delete _deviceDecisionCommits[commitment];
            revert OAuthErrors.ExpiredToken();
        }

        // Consume commitment immediately
        delete _deviceDecisionCommits[commitment];

        DeviceRecord storage rec = _lookupPendingDeviceByHash(userCodeHash);
        if (rec.clientId != expectedClientId) {
            revert OAuthErrors.InvalidRequest("device_client_mismatch");
        }
        if (approve && keccak256(abi.encodePacked(rec.scopeIds)) != expectedScopesHash) {
            revert OAuthErrors.InvalidRequest("device_scopes_mismatch");
        }

        rec.subject = msg.sender;
        delete _userCodeToDeviceCode[userCodeHash];

        if (approve) {
            // CONTRACT-SEC-1 FIX: Block frozen/deactivated identities from approving device grants
            if (
                address(identityRegistry) != address(0) &&
                !identityRegistry.isOwnerUsableForIssuedAt(msg.sender, uint64(block.timestamp))
            ) {
                revert OAuthErrors.UnauthorizedCaller(msg.sender);
            }
            rec.status = DeviceAuthStatus.APPROVED;
            emit DeviceCodeApproved(rec.deviceCode, rec.clientId, msg.sender);
        } else {
            rec.status = DeviceAuthStatus.DENIED;
            emit DeviceCodeDenied(rec.deviceCode, rec.clientId, msg.sender);
        }
    }

    function pollDeviceCode(
        bytes32 deviceCode
    ) external whenNotPaused returns (DeviceAuthStatus status, TokenPair memory pair) {
        DeviceRecord storage rec = _deviceCodes[deviceCode];
        if (rec.status == DeviceAuthStatus.NONE) revert OAuthErrors.InvalidGrant("unknown_device_code");

        ClientInfo memory client = clientRegistry.getClient(rec.clientId);
        if (!client.active) revert OAuthErrors.InvalidClient(rec.clientId);
        if ((client.allowedGrants & OAuthConstants.GRANT_DEVICE_CODE) == 0) {
            revert OAuthErrors.UnauthorizedClient(rec.clientId, OAuthConstants.GRANT_DEVICE_CODE);
        }
        _requireDeviceCaller(client, rec);

        if (rec.status == DeviceAuthStatus.CONSUMED) revert OAuthErrors.InvalidGrant("device_code_already_used");
        if (rec.status == DeviceAuthStatus.DENIED) revert OAuthErrors.AccessDenied();
        if (block.timestamp > rec.expiresAt) revert OAuthErrors.ExpiredToken();

        if (rec.lastPolledAt != 0 && block.timestamp < rec.lastPolledAt + devicePollInterval) {
            revert OAuthErrors.SlowDown();
        }
        rec.lastPolledAt = uint64(block.timestamp);

        if (rec.status == DeviceAuthStatus.PENDING) {
            return (DeviceAuthStatus.PENDING, pair);
        }

        pair = _consumeApprovedDeviceCode(rec);
        return (DeviceAuthStatus.CONSUMED, pair);
    }

    function exchangeDeviceCode(
        bytes32 deviceCode
    ) external override whenNotPaused returns (TokenPair memory pair) {
        DeviceRecord storage rec = _deviceCodes[deviceCode];
        if (rec.status == DeviceAuthStatus.NONE) revert OAuthErrors.InvalidGrant("unknown_device_code");

        ClientInfo memory client = clientRegistry.getClient(rec.clientId);
        if (!client.active) revert OAuthErrors.InvalidClient(rec.clientId);
        if ((client.allowedGrants & OAuthConstants.GRANT_DEVICE_CODE) == 0) {
            revert OAuthErrors.UnauthorizedClient(rec.clientId, OAuthConstants.GRANT_DEVICE_CODE);
        }
        _requireDeviceCaller(client, rec);

        if (rec.status == DeviceAuthStatus.CONSUMED) revert OAuthErrors.InvalidGrant("device_code_already_used");
        if (rec.status == DeviceAuthStatus.DENIED) revert OAuthErrors.AccessDenied();
        if (block.timestamp > rec.expiresAt) revert OAuthErrors.ExpiredToken();
        if (rec.status == DeviceAuthStatus.PENDING) revert OAuthErrors.AuthorizationPending();

        return _consumeApprovedDeviceCode(rec);
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Permissionless On-Chain Storage Garbage Collection (Pruning)
    // ──────────────────────────────────────────────────────────────────────────

    function pruneExpiredAuthCodes(bytes32[] calldata authCodeIds) external override returns (uint256 prunedCount) {
        uint256 len = authCodeIds.length;
        if (len == 0) revert OAuthErrors.InvalidRequest("empty_prune_batch");
        if (len > OAuthConstants.MAX_PRUNE_BATCH) {
            revert OAuthErrors.LimitExceeded("prune_batch", OAuthConstants.MAX_PRUNE_BATCH);
        }

        uint256 nowTs = block.timestamp;
        for (uint256 i = 0; i < len; ) {
            AuthorizationCode storage code = _authCodes[authCodeIds[i]];
            if (code.issuedAt != 0 && (code.used || nowTs > code.expiresAt)) {
                delete _authCodes[authCodeIds[i]];
                unchecked { ++prunedCount; }
            }
            unchecked { ++i; }
        }
        if (prunedCount > 0) {
            emit ExpiredAuthCodesPruned(prunedCount, msg.sender);
        }
    }

    function pruneExpiredDeviceCodes(bytes32[] calldata deviceCodeIds) external override returns (uint256 prunedCount) {
        uint256 len = deviceCodeIds.length;
        if (len == 0) revert OAuthErrors.InvalidRequest("empty_prune_batch");
        if (len > OAuthConstants.MAX_PRUNE_BATCH) {
            revert OAuthErrors.LimitExceeded("prune_batch", OAuthConstants.MAX_PRUNE_BATCH);
        }

        uint256 nowTs = block.timestamp;
        for (uint256 i = 0; i < len; ) {
            DeviceRecord storage rec = _deviceCodes[deviceCodeIds[i]];
            if (
                rec.status != DeviceAuthStatus.NONE &&
                (rec.status == DeviceAuthStatus.CONSUMED ||
                    rec.status == DeviceAuthStatus.DENIED ||
                    nowTs > rec.expiresAt)
            ) {
                if (_userCodeToDeviceCode[rec.userCodeHash] == rec.deviceCode) {
                    delete _userCodeToDeviceCode[rec.userCodeHash];
                }
                delete _deviceCodes[deviceCodeIds[i]];
                unchecked { ++prunedCount; }
            }
            unchecked { ++i; }
        }
        if (prunedCount > 0) {
            emit ExpiredDeviceCodesPruned(prunedCount, msg.sender);
        }
    }

    function pruneExpiredDeviceCommits(bytes32[] calldata commitments) external returns (uint256 prunedCount) {
        uint256 len = commitments.length;
        if (len == 0) revert OAuthErrors.InvalidRequest("empty_prune_batch");
        if (len > OAuthConstants.MAX_PRUNE_BATCH) {
            revert OAuthErrors.LimitExceeded("prune_batch", OAuthConstants.MAX_PRUNE_BATCH);
        }
        uint256 currentBlock = block.number;
        for (uint256 i = 0; i < len; ) {
            uint256 cBlock = _deviceDecisionCommits[commitments[i]];
            if (cBlock != 0 && currentBlock > cBlock + OAuthConstants.DEVICE_COMMIT_MAX_AGE_BLOCKS) {
                delete _deviceDecisionCommits[commitments[i]];
                unchecked { ++prunedCount; }
            }
            unchecked { ++i; }
        }
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Views & RFC 8414 Metadata
    // ──────────────────────────────────────────────────────────────────────────

    function getAuthorizationCode(
        bytes32 authCodeId
    ) external view override returns (AuthorizationCodeView memory) {
        AuthorizationCode storage code = _authCodes[authCodeId];
        if (code.issuedAt == 0) revert OAuthErrors.NotFound(authCodeId);
        return AuthorizationCodeView({
            authCodeId: code.authCodeId,
            clientId: code.clientId,
            subject: code.subject,
            cnfKey: code.cnfKey,
            redirectUriHash: code.redirectUriHash,
            codeChallenge: code.codeChallenge,
            stateHash: code.stateHash,
            scopeIds: code.scopeIds,
            issuedAt: code.issuedAt,
            expiresAt: code.expiresAt,
            used: code.used,
            issueRefreshToken: code.issueRefreshToken
        });
    }

    function getDeviceAuthorization(
        bytes32 deviceCode
    ) external view override returns (DeviceAuthView memory) {
        DeviceRecord storage rec = _deviceCodes[deviceCode];
        if (rec.status == DeviceAuthStatus.NONE) revert OAuthErrors.NotFound(deviceCode);
        return DeviceAuthView({
            deviceCode: rec.deviceCode,
            userCodeHash: rec.userCodeHash,
            clientId: rec.clientId,
            cnfKey: rec.cnfKey,
            subject: rec.subject,
            scopeIds: rec.scopeIds,
            issuedAt: rec.issuedAt,
            expiresAt: rec.expiresAt,
            lastPolledAt: rec.lastPolledAt,
            status: rec.status
        });
    }

    function getDeviceCodeByUserCode(
        bytes32 clientId,
        string calldata userCode
    ) external view override returns (bytes32) {
        return _userCodeToDeviceCode[computeDeviceUserCodeHash(clientId, userCode)];
    }

    function getServerMetadata() external view override returns (ServerMetadata memory) {
        return ServerMetadata({
            chainId: block.chainid,
            authorizationServer: address(this),
            scopeRegistry: address(scopeRegistry),
            clientRegistry: address(clientRegistry),
            tokenManager: address(tokenManager),
            pkceMethod: "S256",
            protocolVersion: contractVersion(),
            supportedGrants: OAuthConstants.ALL_GRANTS_MASK,
            authCodeTtl: authCodeTtl,
            accessTokenTtl: accessTokenTtl,
            refreshTokenTtl: refreshTokenTtl,
            deviceCodeTtl: deviceCodeTtl,
            devicePollInterval: devicePollInterval,
            eip712DomainSeparator: _domainSeparatorV4()
        });
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Internal Helpers
    // ──────────────────────────────────────────────────────────────────────────

    function _createAuthorizationCode(
        address subject,
        bytes32 clientId,
        address cnfKey,
        string calldata redirectUri,
        bytes32 codeChallenge,
        bytes32[] calldata scopeIds,
        bytes32 stateHash
    ) internal returns (bytes32 authCodeId) {
        // CONTRACT-SEC-1 FIX: Fail fast at authorization consent if subject's identity is frozen/deactivated
        if (
            address(identityRegistry) != address(0) &&
            !identityRegistry.isOwnerUsableForIssuedAt(subject, uint64(block.timestamp))
        ) {
            revert OAuthErrors.UnauthorizedCaller(subject);
        }
        ClientInfo memory client = clientRegistry.getClient(clientId);
        if (!client.active) revert OAuthErrors.InvalidClient(clientId);
        if ((client.allowedGrants & OAuthConstants.GRANT_AUTHORIZATION_CODE) == 0) {
            revert OAuthErrors.UnauthorizedClient(clientId, OAuthConstants.GRANT_AUTHORIZATION_CODE);
        }
        if (cnfKey == address(0)) revert OAuthErrors.ZeroAddress();
        if (codeChallenge == bytes32(0)) revert OAuthErrors.InvalidRequest("missing_code_challenge");

        bytes32 redirectUriHash = keccak256(bytes(redirectUri));
        if (!clientRegistry.isRedirectUriAllowed(clientId, redirectUriHash)) {
            revert OAuthErrors.InvalidRedirectUri(clientId);
        }

        bool hasOffline = _validateRequestedScopes(clientId, scopeIds);
        bool allowRefresh = hasOffline && ((client.allowedGrants & OAuthConstants.GRANT_REFRESH_TOKEN) != 0);

        uint64 nowTs = uint64(block.timestamp);
        uint64 expiresAt = nowTs + authCodeTtl;

        authCodeId = keccak256(
            abi.encodePacked(
                block.chainid,
                address(this),
                "AUTHCODE",
                ++_authCodeNonce,
                clientId,
                subject,
                cnfKey,
                codeChallenge,
                nowTs
            )
        );

        AuthorizationCode storage code = _authCodes[authCodeId];
        code.authCodeId = authCodeId;
        code.clientId = clientId;
        code.subject = subject;
        code.cnfKey = cnfKey;
        code.redirectUriHash = redirectUriHash;
        code.codeChallenge = codeChallenge;
        code.stateHash = stateHash;
        code.issuedAt = nowTs;
        code.expiresAt = expiresAt;
        code.used = false;
        code.issueRefreshToken = allowRefresh;

        uint256 sLen = scopeIds.length;
        for (uint256 i = 0; i < sLen; ) {
            code.scopeIds.push(scopeIds[i]);
            unchecked { ++i; }
        }

        emit AuthorizationCodeIssued(authCodeId, clientId, subject, cnfKey, stateHash, expiresAt);
    }

    function _consumeApprovedDeviceCode(DeviceRecord storage rec) internal returns (TokenPair memory pair) {
        uint256 scopeCount = rec.scopeIds.length;
        bytes32[] memory scopesMem = new bytes32[](scopeCount);
        for (uint256 i = 0; i < scopeCount; ) {
            bytes32 s = rec.scopeIds[i];
            if (!scopeRegistry.isScopeActive(s) || !clientRegistry.isScopeAllowed(rec.clientId, s)) {
                revert OAuthErrors.InvalidScope(s);
            }
            scopesMem[i] = s;
            unchecked { ++i; }
        }

        rec.status = DeviceAuthStatus.CONSUMED;
        // Immediate EVM storage refund for dynamic scope array once device code is consumed
        delete rec.scopeIds;

        pair = tokenManager.mintTokenSet(
            rec.clientId,
            rec.subject,
            rec.cnfKey,
            scopesMem,
            accessTokenTtl,
            rec.issueRefreshToken,
            refreshTokenTtl
        );

        emit DeviceCodeExchanged(rec.deviceCode, rec.clientId, pair.accessTokenId, pair.refreshTokenId);
    }

    function _lookupPendingDeviceByHash(bytes32 userCodeHash) internal view returns (DeviceRecord storage rec) {
        bytes32 deviceCode = _userCodeToDeviceCode[userCodeHash];
        if (deviceCode == bytes32(0)) revert OAuthErrors.InvalidGrant("unknown_user_code");
        rec = _deviceCodes[deviceCode];
        if (block.timestamp > rec.expiresAt) revert OAuthErrors.ExpiredToken();
        if (rec.status != DeviceAuthStatus.PENDING) revert OAuthErrors.InvalidGrant("device_code_not_pending");
    }

    function _requireDeviceCaller(ClientInfo memory client, DeviceRecord storage rec) internal view {
        if (client.clientType == ClientType.CONFIDENTIAL) {
            if (msg.sender != client.authKey) revert OAuthErrors.UnauthorizedCaller(msg.sender);
        } else {
            if (msg.sender != rec.cnfKey) revert OAuthErrors.UnauthorizedCaller(msg.sender);
        }
    }

    function _validateRequestedScopes(
        bytes32 clientId,
        bytes32[] calldata scopeIds
    ) internal view returns (bool hasOfflineAccess) {
        uint256 len = scopeIds.length;
        if (len == 0) revert OAuthErrors.InvalidRequest("empty_scopes");
        if (len > OAuthConstants.MAX_SCOPES_PER_TOKEN) {
            revert OAuthErrors.LimitExceeded("token_scopes", OAuthConstants.MAX_SCOPES_PER_TOKEN);
        }

        for (uint256 i = 0; i < len; ) {
            bytes32 s = scopeIds[i];
            if (!scopeRegistry.isScopeActive(s) || !clientRegistry.isScopeAllowed(clientId, s)) {
                revert OAuthErrors.InvalidScope(s);
            }
            for (uint256 j = 0; j < i; ) {
                if (scopeIds[j] == s) revert OAuthErrors.InvalidRequest("duplicate_scope");
                unchecked { ++j; }
            }
            if (s == OAuthConstants.SCOPE_OFFLINE_ACCESS) {
                hasOfflineAccess = true;
            }
            unchecked { ++i; }
        }
    }

    function _setTtls(
        uint64 newAuthCodeTtl,
        uint64 newAccessTokenTtl,
        uint64 newRefreshTokenTtl,
        uint64 newDeviceCodeTtl,
        uint64 newDevicePollInterval
    ) internal {
        if (newAuthCodeTtl < 10 || newAuthCodeTtl > 600) {
            revert OAuthErrors.InvalidRequest("invalid_auth_code_ttl");
        }
        if (newAccessTokenTtl < 30 || newAccessTokenTtl > 86400) {
            revert OAuthErrors.InvalidRequest("invalid_access_token_ttl");
        }
        if (newRefreshTokenTtl < newAccessTokenTtl || newRefreshTokenTtl > 365 days) {
            revert OAuthErrors.InvalidRequest("invalid_refresh_token_ttl");
        }
        if (newDeviceCodeTtl < 30 || newDeviceCodeTtl > 1800) {
            revert OAuthErrors.InvalidRequest("invalid_device_code_ttl");
        }
        if (newDevicePollInterval < 1 || newDevicePollInterval > 60) {
            revert OAuthErrors.InvalidRequest("invalid_device_poll_interval");
        }

        authCodeTtl = newAuthCodeTtl;
        accessTokenTtl = newAccessTokenTtl;
        refreshTokenTtl = newRefreshTokenTtl;
        deviceCodeTtl = newDeviceCodeTtl;
        devicePollInterval = newDevicePollInterval;

        emit ServerTtlUpdated(
            newAuthCodeTtl,
            newAccessTokenTtl,
            newRefreshTokenTtl,
            newDeviceCodeTtl,
            newDevicePollInterval
        );
    }

    function _authorizeUpgrade(address newImplementation) internal view override onlyRole(UPGRADER_ROLE) {
        if (newImplementation == address(0)) revert OAuthErrors.ZeroAddress();
    }
}
