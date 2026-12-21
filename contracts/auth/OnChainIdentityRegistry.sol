// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Initializable} from "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {PausableUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";
import {WebAuthn} from "@openzeppelin/contracts/utils/cryptography/WebAuthn.sol";

import {IOnChainIdentityRegistry} from "../interfaces/IOnChainIdentityRegistry.sol";
import {IOnChainSessionManager} from "../interfaces/IOnChainSessionManager.sol";
import {OnChainAuthConstants, OnChainAuthErrors} from "../interfaces/IOnChainAuthTypes.sol";
import {WebAuthnP256Verifier} from "./WebAuthnP256Verifier.sol";

/**
 * @title OnChainIdentityRegistry
 * @notice Production UUPS-Upgradeable 100% On-Chain Identity, Passkey/WebAuthn (secp256r1 / P-256),
 *         Social Recovery (M-of-N + Timelock), RBAC, and GDPR Account Lifecycle Registry.
 *
 *         Security Hardening:
 *         - Zero plaintext PII on-chain (pseudonymous ASCII handle + encrypted metadata hash/URI only)
 *         - Real WebAuthn Level 2 / FIDO2 assertion verification via OpenZeppelin `WebAuthn` + `P256`
 *           (RIP-7212 precompile with pure-Solidity fallback, low-s malleability protection, UV=1 enforced,
 *            PLUS strict `rpIdHash` domain binding to eliminate phishing assertion replay)
 *         - Social Recovery enforces dynamic current-guardian counting (removed guardians never count),
 *           mandatory Timelock delay, owner cancellation, and automatic O(1) global session wipe
 *         - Guardian emergency account freeze (`frozenByGuardian`) cannot be bypassed by a compromised owner key
 *         - Key rotation requires EIP-712/ERC-1271 consent from `newOwner` (prevents accidental lockout)
 */
contract OnChainIdentityRegistry is
    Initializable,
    AccessControlUpgradeable,
    PausableUpgradeable,
    UUPSUpgradeable,
    IOnChainIdentityRegistry
{
    bytes32 public constant IDENTITY_ADMIN_ROLE = keccak256("IDENTITY_ADMIN_ROLE");
    bytes32 public constant GUARDIAN_ROLE = keccak256("GUARDIAN_ROLE");
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    bytes32 private constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant EIP712_NAME_HASH = keccak256("OnChainIdentityRegistry");
    bytes32 private constant EIP712_VERSION_HASH = keccak256("1.0.0");

    bytes32 public constant ROTATE_OWNER_CONSENT_TYPEHASH =
        keccak256(
            "RotateOwnerConsent(bytes32 identityId,address currentOwner,address newOwner,uint256 nonce,uint64 deadline)"
        );

    struct IdentityRecord {
        address owner;
        uint64 createdAt;
        uint32 activePasskeyCount;
        uint64 updatedAt;
        uint64 recoveryEpoch;
        uint64 lastSecurityResetAt;
        bool active;
        bool frozen;
        bool frozenByGuardian;
        bool mfaRequired;
        uint256 roles;
        bytes32 handleHash;
        bytes32 metadataHash;
        string handle;
        string encryptedMetadataUri;
    }

    struct PasskeyRecord {
        bytes32 qx;
        bytes32 qy;
        bytes32 rpIdHash;
        uint64 createdAt;
        bool active;
        string label;
    }

    struct RecoveryConfig {
        address[] guardians;
        uint8 threshold;
        uint64 delaySeconds;
    }

    struct RecoveryRecord {
        bytes32 identityId;
        address proposedOwner;
        uint64 createdAt;
        uint64 executeAfter;
        uint64 recoveryEpoch;
        RecoveryStatus status;
    }

    uint64 public minRecoveryDelay;
    bool public override openIdentityRegistration;
    uint256 private _identityNonce;
    uint256 private _recoveryNonce;
    IOnChainSessionManager public sessionManager;
    WebAuthnP256Verifier public webAuthnVerifier;

    mapping(bytes32 identityId => IdentityRecord) private _identities;
    mapping(address owner => bytes32 identityId) private _ownerToIdentity;
    mapping(address owner => uint64 revokedAt) private _ownerRevokedBefore;
    mapping(bytes32 handleHash => bytes32 identityId) private _handleToIdentity;
    bytes32[] private _allIdentityIds;

    // Passkeys (WebAuthn secp256r1)
    mapping(bytes32 identityId => mapping(bytes32 credHash => PasskeyRecord)) private _passkeys;
    mapping(bytes32 identityId => bytes32[]) private _identityPasskeyIds;
    mapping(bytes32 credHash => bytes32 identityId) private _credentialToIdentity;

    // Social Recovery
    mapping(bytes32 identityId => RecoveryConfig) private _recoveryConfigs;
    mapping(bytes32 identityId => mapping(address guardian => bool)) private _isRecoveryGuardian;
    mapping(bytes32 recoveryId => RecoveryRecord) private _recoveries;
    mapping(bytes32 recoveryId => mapping(address guardian => bool)) private _recoveryApprovals;
    mapping(bytes32 identityId => mapping(uint64 epoch => mapping(address guardian => bool)))
        private _guardianInitiatedInEpoch;
    mapping(address account => uint256 nonce) public nonces;

    uint256[35] private __gap;

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    function initialize(
        address admin,
        address guardian,
        address webAuthnVerifier_,
        uint64 minRecoveryDelay_,
        bool openIdentityRegistration_
    ) external initializer {
        if (admin == address(0) || guardian == address(0) || webAuthnVerifier_ == address(0)) {
            revert OnChainAuthErrors.ZeroAddress();
        }
        if (minRecoveryDelay_ == 0 || minRecoveryDelay_ > OnChainAuthConstants.MAX_RECOVERY_DELAY) {
            _failInput();
        }

        __AccessControl_init();
        __Pausable_init();

        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(IDENTITY_ADMIN_ROLE, admin);
        _grantRole(UPGRADER_ROLE, admin);
        _grantRole(GUARDIAN_ROLE, guardian);

        webAuthnVerifier = WebAuthnP256Verifier(webAuthnVerifier_);
        minRecoveryDelay = minRecoveryDelay_;
        openIdentityRegistration = openIdentityRegistration_;
    }

    function contractVersion() public pure virtual returns (string memory) {
        return "1.1.0";
    }

    function pause() external onlyRole(GUARDIAN_ROLE) {
        _pause();
    }

    function unpause() external onlyRole(IDENTITY_ADMIN_ROLE) {
        _unpause();
    }

    function setMinRecoveryDelay(uint64 delaySeconds) external onlyRole(IDENTITY_ADMIN_ROLE) {
        if (delaySeconds == 0 || delaySeconds > OnChainAuthConstants.MAX_RECOVERY_DELAY) {
            _failInput();
        }
        minRecoveryDelay = delaySeconds;
    }

    function setSessionManager(address sessionManager_) external override onlyRole(IDENTITY_ADMIN_ROLE) {
        if (sessionManager_ == address(0)) revert OnChainAuthErrors.ZeroAddress();
        sessionManager = IOnChainSessionManager(sessionManager_);
    }

    function setOpenIdentityRegistration(bool open) external override onlyRole(IDENTITY_ADMIN_ROLE) {
        openIdentityRegistration = open;
        emit OpenIdentityRegistrationUpdated(open, msg.sender);
    }

    function registerIdentity(
        string calldata handle,
        bytes32 metadataHash,
        string calldata encryptedMetadataUri
    ) external override whenNotPaused returns (bytes32 identityId) {
        if (!openIdentityRegistration && !hasRole(IDENTITY_ADMIN_ROLE, msg.sender)) {
            revert OnChainAuthErrors.RegistrationClosed();
        }
        identityId = _createIdentity(msg.sender, handle, metadataHash, encryptedMetadataUri, OnChainAuthConstants.ROLE_USER, false);
    }

    function registerIdentityWithPasskey(
        string calldata handle,
        bytes32 metadataHash,
        string calldata encryptedMetadataUri,
        bytes32 credentialIdHash,
        bytes32 qx,
        bytes32 qy,
        bytes32 rpIdHash,
        string calldata passkeyLabel
    ) external override whenNotPaused returns (bytes32 identityId) {
        if (!openIdentityRegistration && !hasRole(IDENTITY_ADMIN_ROLE, msg.sender)) {
            revert OnChainAuthErrors.RegistrationClosed();
        }
        identityId = _createIdentity(msg.sender, handle, metadataHash, encryptedMetadataUri, OnChainAuthConstants.ROLE_USER, false);
        _addPasskeyInternal(identityId, credentialIdHash, qx, qy, rpIdHash, passkeyLabel);
    }

    /**
     * @notice Enterprise/admin identity provisioning (works even when `openIdentityRegistration == false`
     *         and allows assigning reserved handles & initial RBAC roles).
     */
    function provisionIdentity(
        address owner,
        string calldata handle,
        bytes32 metadataHash,
        string calldata encryptedMetadataUri,
        uint256 roles
    ) external override whenNotPaused onlyRole(IDENTITY_ADMIN_ROLE) returns (bytes32 identityId) {
        if (owner == address(0)) revert OnChainAuthErrors.ZeroAddress();
        identityId = _createIdentity(
            owner,
            handle,
            metadataHash,
            encryptedMetadataUri,
            roles == 0 ? OnChainAuthConstants.ROLE_USER : roles,
            true
        );
    }

    function updateMetadata(
        bytes32 metadataHash,
        string calldata encryptedMetadataUri
    ) external override whenNotPaused {
        bytes32 identityId = _requireUsableOwnerIdentity(msg.sender);
        if (bytes(encryptedMetadataUri).length > OnChainAuthConstants.MAX_URI_LENGTH) {
            _failLimit(OnChainAuthConstants.MAX_URI_LENGTH);
        }
        IdentityRecord storage rec = _identities[identityId];
        rec.metadataHash = metadataHash;
        rec.encryptedMetadataUri = encryptedMetadataUri;
        rec.updatedAt = uint64(block.timestamp);
        emit IdentityMetadataUpdated(identityId, metadataHash, encryptedMetadataUri);
    }

    function setMfaRequired(bool required) external override whenNotPaused {
        bytes32 identityId = _requireUsableOwnerIdentity(msg.sender);
        IdentityRecord storage rec = _identities[identityId];
        if (required && rec.activePasskeyCount == 0) _failInput();
        rec.mfaRequired = required;
        rec.updatedAt = uint64(block.timestamp);
        emit MfaPolicyUpdated(identityId, required);
    }

    function setAccountFrozen(bytes32 identityId, bool frozen) external override {
        IdentityRecord storage rec = _identities[identityId];
        if (rec.createdAt == 0) revert OnChainAuthErrors.IdentityNotFound(identityId);
        if (!rec.active) revert OnChainAuthErrors.IdentityInactive(identityId);

        bool isOwner = msg.sender == rec.owner;
        bool isGuardian = hasRole(GUARDIAN_ROLE, msg.sender);
        bool isAdmin = hasRole(IDENTITY_ADMIN_ROLE, msg.sender);

        if (frozen) {
            if (!isOwner && !isGuardian && !isAdmin) revert OnChainAuthErrors.Unauthorized(msg.sender);
            rec.frozen = true;
            if (isGuardian || isAdmin) {
                rec.frozenByGuardian = true;
            }
            // AUDIT-SEC-1 FIX: Permanently invalidate pre-freeze OAuth tokens on ALL freezes (Owner, Guardian, or Admin)
            uint64 nowTs = uint64(block.timestamp);
            rec.lastSecurityResetAt = nowTs;
            rec.updatedAt = nowTs;
            _wipeSessionsBestEffort(identityId);
        } else {
            // Compromised owner key CANNOT bypass an emergency Guardian/Admin freeze
            if (rec.frozenByGuardian) {
                if (!isAdmin) revert OnChainAuthErrors.Unauthorized(msg.sender);
            } else {
                if (!isOwner && !isAdmin) revert OnChainAuthErrors.Unauthorized(msg.sender);
            }
            rec.frozen = false;
            rec.frozenByGuardian = false;
            rec.updatedAt = uint64(block.timestamp);
        }

        emit AccountFrozen(identityId, frozen, msg.sender);
    }

    function setIdentityRoles(
        bytes32 identityId,
        uint256 roles
    ) external override onlyRole(IDENTITY_ADMIN_ROLE) {
        IdentityRecord storage rec = _identities[identityId];
        if (rec.createdAt == 0) revert OnChainAuthErrors.IdentityNotFound(identityId);
        if (!rec.active) revert OnChainAuthErrors.IdentityInactive(identityId);
        rec.roles = roles;
        rec.updatedAt = uint64(block.timestamp);
        emit IdentityRolesUpdated(identityId, roles, msg.sender);
    }

    /**
     * @notice GDPR Right-to-Erasure & permanent account deactivation.
     *         Clears metadata URI/hash, releases handle & owner link, revokes all passkeys,
     *         and wipes all active sessions in O(1).
     */
    function deactivateAccount() external override whenNotPaused {
        bytes32 identityId = _requireUsableOwnerIdentity(msg.sender);
        IdentityRecord storage rec = _identities[identityId];
        uint64 nowTs = uint64(block.timestamp);

        delete _handleToIdentity[rec.handleHash];
        delete _ownerToIdentity[rec.owner];
        // AUTH-SEC-4 FIX: Permanently invalidate ALL OAuth/OIDC tokens issued to this owner prior to deactivation!
        _ownerRevokedBefore[rec.owner] = nowTs;

        _revokeAllPasskeysInternal(identityId);

        rec.active = false;
        rec.frozen = false;
        rec.frozenByGuardian = false;
        rec.mfaRequired = false;
        rec.roles = 0;
        rec.metadataHash = bytes32(0);
        rec.encryptedMetadataUri = "";
        rec.handle = "";
        rec.handleHash = bytes32(0);
        rec.recoveryEpoch += 1;
        rec.lastSecurityResetAt = nowTs;
        rec.updatedAt = nowTs;

        _wipeSessionsBestEffort(identityId);
        emit AccountDeactivated(identityId, msg.sender);
    }

    function revokeAllPasskeys() external override whenNotPaused {
        bytes32 identityId = _requireUsableOwnerIdentity(msg.sender);
        _revokeAllPasskeysInternal(identityId);
        _identities[identityId].mfaRequired = false;
        _identities[identityId].updatedAt = uint64(block.timestamp);
        emit MfaPolicyUpdated(identityId, false);
    }

    function rotateOwnerKey(
        address newOwner,
        uint64 deadline,
        bytes calldata newOwnerConsentSig
    ) external override whenNotPaused {
        bytes32 identityId = _requireUsableOwnerIdentity(msg.sender);
        if (newOwner == address(0)) revert OnChainAuthErrors.ZeroAddress();
        if (newOwner == msg.sender) _failInput();
        if (_ownerToIdentity[newOwner] != bytes32(0)) revert OnChainAuthErrors.IdentityAlreadyExists(newOwner);
        if (block.timestamp > deadline) revert OnChainAuthErrors.ExpiredDeadline(deadline, uint64(block.timestamp));

        uint256 nonce = nonces[newOwner]++;
        bytes32 structHash = keccak256(
            abi.encode(ROTATE_OWNER_CONSENT_TYPEHASH, identityId, msg.sender, newOwner, nonce, deadline)
        );
        bytes32 digest = MessageHashUtils.toTypedDataHash(domainSeparatorV4(), structHash);
        if (!SignatureChecker.isValidSignatureNow(newOwner, digest, newOwnerConsentSig)) {
            revert OnChainAuthErrors.InvalidSignature();
        }

        // Cannot rotate owner to one of this identity's active recovery guardians
        if (_isRecoveryGuardian[identityId][newOwner]) _failInput();

        IdentityRecord storage rec = _identities[identityId];
        address prevOwner = rec.owner;
        uint64 nowTs = uint64(block.timestamp);
        delete _ownerToIdentity[prevOwner];
        // AUTH-SEC-7 FIX: Immediately invalidate ALL prior OAuth tokens issued to the rotated-out old owner key
        _ownerRevokedBefore[prevOwner] = nowTs;
        _ownerToIdentity[newOwner] = identityId;
        rec.owner = newOwner;
        rec.recoveryEpoch += 1;
        rec.lastSecurityResetAt = nowTs;
        rec.updatedAt = nowTs;

        _wipeSessionsBestEffort(identityId);
        emit OwnerKeyRotated(identityId, prevOwner, newOwner);
    }

    function addPasskey(
        bytes32 credentialIdHash,
        bytes32 qx,
        bytes32 qy,
        bytes32 rpIdHash,
        string calldata label
    ) external override whenNotPaused {
        bytes32 identityId = _requireUsableOwnerIdentity(msg.sender);
        _addPasskeyInternal(identityId, credentialIdHash, qx, qy, rpIdHash, label);
    }

    function revokePasskey(bytes32 credentialIdHash) external override whenNotPaused {
        bytes32 identityId = _requireUsableOwnerIdentity(msg.sender);
        IdentityRecord storage rec = _identities[identityId];
        PasskeyRecord storage pk = _passkeys[identityId][credentialIdHash];
        if (pk.createdAt == 0 || !pk.active) revert OnChainAuthErrors.CredentialNotFound(credentialIdHash);
        if (rec.mfaRequired && rec.activePasskeyCount <= 1) _failInput();

        pk.active = false;
        rec.activePasskeyCount -= 1;
        rec.updatedAt = uint64(block.timestamp);
        delete _credentialToIdentity[credentialIdHash];

        // Swap-and-pop from small bounded array (<= MAX_PASSKEYS_PER_IDENTITY)
        bytes32[] storage ids = _identityPasskeyIds[identityId];
        uint256 len = ids.length;
        for (uint256 i = 0; i < len; ) {
            if (ids[i] == credentialIdHash) {
                ids[i] = ids[len - 1];
                ids.pop();
                break;
            }
            unchecked { ++i; }
        }

        emit PasskeyRevoked(identityId, credentialIdHash);
    }

    /**
     * @notice Verifies a real WebAuthn Level 2 / FIDO2 secp256r1 (P-256) authentication assertion:
     *         1. Identity is active and NOT frozen
     *         2. Passkey credential is active and belongs to `identityId`
     *         3. `authenticatorData[0:32]` matches registered `rpIdHash` (anti-phishing RP domain binding)
     *         4. OpenZeppelin `WebAuthn.verify(..., requireUV = true)` verifies `"type":"webauthn.get"`,
     *            Base64URL `challenge`, `UP=1`, `UV=1`, `BE/BS`, and low-s P-256 signature
     */
    function verifyPasskeyAssertion(
        bytes32 identityId,
        bytes32 credentialIdHash,
        bytes calldata challenge,
        WebAuthn.WebAuthnAuth calldata auth
    ) external view override returns (bool) {
        IdentityRecord storage rec = _identities[identityId];
        if (rec.createdAt == 0 || !rec.active || rec.frozen) return false;

        PasskeyRecord storage pk = _passkeys[identityId][credentialIdHash];
        if (pk.createdAt == 0 || !pk.active) return false;

        return webAuthnVerifier.verifyAssertion(challenge, auth, pk.qx, pk.qy, pk.rpIdHash);
    }

    function configureRecovery(
        address[] calldata guardians,
        uint8 threshold,
        uint64 delaySeconds
    ) external override whenNotPaused {
        bytes32 identityId = _requireUsableOwnerIdentity(msg.sender);
        uint256 gLen = guardians.length;
        if (gLen == 0) _failInput();
        if (gLen > OnChainAuthConstants.MAX_RECOVERY_GUARDIANS) {
            _failLimit(OnChainAuthConstants.MAX_RECOVERY_GUARDIANS);
        }
        if (threshold == 0 || threshold > gLen) _failInput();
        if (delaySeconds < minRecoveryDelay || delaySeconds > OnChainAuthConstants.MAX_RECOVERY_DELAY) {
            _failInput();
        }

        RecoveryConfig storage cfg = _recoveryConfigs[identityId];
        uint256 oldLen = cfg.guardians.length;
        for (uint256 i = 0; i < oldLen; ) {
            _isRecoveryGuardian[identityId][cfg.guardians[i]] = false;
            unchecked { ++i; }
        }
        delete cfg.guardians;

        for (uint256 i = 0; i < gLen; ) {
            address g = guardians[i];
            if (g == address(0)) revert OnChainAuthErrors.ZeroAddress();
            if (g == msg.sender || _isRecoveryGuardian[identityId][g]) _failInput();
            _isRecoveryGuardian[identityId][g] = true;
            cfg.guardians.push(g);
            unchecked { ++i; }
        }
        cfg.threshold = threshold;
        cfg.delaySeconds = delaySeconds;

        // Invalidate any stale pending recovery requests from previous guardian configurations
        _identities[identityId].recoveryEpoch += 1;
        _identities[identityId].updatedAt = uint64(block.timestamp);

        emit RecoveryConfigured(identityId, threshold, delaySeconds, gLen);
    }

    function initiateRecovery(
        bytes32 identityId,
        address proposedOwner
    ) external override whenNotPaused returns (bytes32 recoveryId) {
        IdentityRecord storage rec = _identities[identityId];
        if (rec.createdAt == 0) revert OnChainAuthErrors.IdentityNotFound(identityId);
        if (!rec.active) revert OnChainAuthErrors.IdentityInactive(identityId);
        if (!_isRecoveryGuardian[identityId][msg.sender]) revert OnChainAuthErrors.Unauthorized(msg.sender);

        RecoveryConfig storage cfg = _recoveryConfigs[identityId];
        if (cfg.threshold == 0) revert OnChainAuthErrors.RecoveryNotConfigured(identityId);

        if (proposedOwner == address(0)) revert OnChainAuthErrors.ZeroAddress();
        if (proposedOwner == rec.owner || _isRecoveryGuardian[identityId][proposedOwner]) _failInput();
        if (_ownerToIdentity[proposedOwner] != bytes32(0)) {
            revert OnChainAuthErrors.IdentityAlreadyExists(proposedOwner);
        }
        // AUTH-SEC-9 FIX: Limit each guardian to 1 initiated recovery per epoch (blocks spam without blocking honest guardians)
        if (_guardianInitiatedInEpoch[identityId][rec.recoveryEpoch][msg.sender]) {
            revert OnChainAuthErrors.RecoveryAlreadyInitiatedByGuardian(identityId, msg.sender);
        }
        _guardianInitiatedInEpoch[identityId][rec.recoveryEpoch][msg.sender] = true;

        uint64 nowTs = uint64(block.timestamp);
        uint64 executeAfter = nowTs + cfg.delaySeconds;
        recoveryId = keccak256(
            abi.encodePacked(block.chainid, address(this), identityId, proposedOwner, ++_recoveryNonce)
        );

        _recoveries[recoveryId] = RecoveryRecord({
            identityId: identityId,
            proposedOwner: proposedOwner,
            createdAt: nowTs,
            executeAfter: executeAfter,
            recoveryEpoch: rec.recoveryEpoch,
            status: RecoveryStatus.PENDING
        });
        _recoveryApprovals[recoveryId][msg.sender] = true;

        emit RecoveryInitiated(recoveryId, identityId, proposedOwner, msg.sender, executeAfter);
        emit RecoveryApproved(recoveryId, identityId, msg.sender);
    }

    function approveRecovery(bytes32 recoveryId) external override whenNotPaused {
        RecoveryRecord storage req = _recoveries[recoveryId];
        if (req.createdAt == 0) revert OnChainAuthErrors.RecoveryNotFound(recoveryId);
        if (req.status != RecoveryStatus.PENDING) revert OnChainAuthErrors.RecoveryNotPending(recoveryId);

        IdentityRecord storage rec = _identities[req.identityId];
        if (!rec.active) revert OnChainAuthErrors.IdentityInactive(req.identityId);
        if (req.recoveryEpoch != rec.recoveryEpoch) revert OnChainAuthErrors.RecoveryNotPending(recoveryId);
        uint64 expiresAt = req.executeAfter + uint64(OnChainAuthConstants.RECOVERY_REQUEST_EXPIRY);
        if (block.timestamp > expiresAt) {
            revert OnChainAuthErrors.RecoveryExpired(expiresAt, uint64(block.timestamp));
        }
        if (!_isRecoveryGuardian[req.identityId][msg.sender]) revert OnChainAuthErrors.Unauthorized(msg.sender);
        if (_recoveryApprovals[recoveryId][msg.sender]) {
            revert OnChainAuthErrors.RecoveryAlreadyApproved(recoveryId, msg.sender);
        }

        _recoveryApprovals[recoveryId][msg.sender] = true;
        emit RecoveryApproved(recoveryId, req.identityId, msg.sender);
    }

    function cancelRecovery(bytes32 recoveryId) external override {
        RecoveryRecord storage req = _recoveries[recoveryId];
        if (req.createdAt == 0) revert OnChainAuthErrors.RecoveryNotFound(recoveryId);
        if (req.status != RecoveryStatus.PENDING) revert OnChainAuthErrors.RecoveryNotPending(recoveryId);

        IdentityRecord storage rec = _identities[req.identityId];
        bool isOwner = msg.sender == rec.owner && !rec.frozenByGuardian;
        bool isAdmin = hasRole(IDENTITY_ADMIN_ROLE, msg.sender);
        if (!isOwner && !isAdmin) revert OnChainAuthErrors.Unauthorized(msg.sender);

        req.status = RecoveryStatus.CANCELLED;
        emit RecoveryCancelled(recoveryId, req.identityId, msg.sender);
    }

    function executeRecovery(bytes32 recoveryId) external override whenNotPaused {
        RecoveryRecord storage req = _recoveries[recoveryId];
        if (req.createdAt == 0) revert OnChainAuthErrors.RecoveryNotFound(recoveryId);
        if (req.status != RecoveryStatus.PENDING) revert OnChainAuthErrors.RecoveryNotPending(recoveryId);

        IdentityRecord storage rec = _identities[req.identityId];
        if (!rec.active) revert OnChainAuthErrors.IdentityInactive(req.identityId);
        if (req.recoveryEpoch != rec.recoveryEpoch) revert OnChainAuthErrors.RecoveryNotPending(recoveryId);
        uint64 expiresAt = req.executeAfter + uint64(OnChainAuthConstants.RECOVERY_REQUEST_EXPIRY);
        if (block.timestamp > expiresAt) {
            revert OnChainAuthErrors.RecoveryExpired(expiresAt, uint64(block.timestamp));
        }
        if (block.timestamp < req.executeAfter) {
            revert OnChainAuthErrors.RecoveryTimelockNotElapsed(req.executeAfter, uint64(block.timestamp));
        }

        RecoveryConfig storage cfg = _recoveryConfigs[req.identityId];
        uint256 validApprovals = getValidRecoveryApprovalCount(recoveryId);
        if (validApprovals < cfg.threshold) {
            revert OnChainAuthErrors.RecoveryThresholdNotMet(validApprovals, cfg.threshold);
        }
        if (_ownerToIdentity[req.proposedOwner] != bytes32(0)) {
            revert OnChainAuthErrors.IdentityAlreadyExists(req.proposedOwner);
        }

        address prevOwner = rec.owner;
        uint64 nowTs = uint64(block.timestamp);
        req.status = RecoveryStatus.EXECUTED;
        delete _ownerToIdentity[prevOwner];
        // AUTH-SEC-7 FIX: Permanently invalidate all prior OAuth tokens bound to compromised old owner
        _ownerRevokedBefore[prevOwner] = nowTs;
        _ownerToIdentity[req.proposedOwner] = req.identityId;
        rec.owner = req.proposedOwner;
        rec.frozen = false;
        rec.frozenByGuardian = false;
        // AUTH-SEC-2 CRITICAL FIX: Atomically revoke ALL old/backdoor passkeys & reset MFA on Social Recovery!
        _revokeAllPasskeysInternal(req.identityId);
        rec.mfaRequired = false;
        rec.recoveryEpoch += 1;
        rec.lastSecurityResetAt = nowTs;
        rec.updatedAt = nowTs;

        _wipeSessionsBestEffort(req.identityId);
        emit MfaPolicyUpdated(req.identityId, false);
        emit RecoveryExecuted(recoveryId, req.identityId, prevOwner, req.proposedOwner);
    }

    // ── View Functions ────────────────────────────────────────────────────────

    function getIdentity(bytes32 identityId) public view override returns (IdentityView memory) {
        IdentityRecord storage rec = _identities[identityId];
        if (rec.createdAt == 0) revert OnChainAuthErrors.IdentityNotFound(identityId);
        return
            IdentityView({
                identityId: identityId,
                owner: rec.owner,
                handle: rec.handle,
                metadataHash: rec.metadataHash,
                encryptedMetadataUri: rec.encryptedMetadataUri,
                roles: rec.roles,
                createdAt: rec.createdAt,
                updatedAt: rec.updatedAt,
                recoveryEpoch: rec.recoveryEpoch,
                activePasskeyCount: rec.activePasskeyCount,
                active: rec.active,
                frozen: rec.frozen,
                mfaRequired: rec.mfaRequired
            });
    }

    function getIdentityByOwner(address owner) external view override returns (IdentityView memory) {
        bytes32 identityId = _ownerToIdentity[owner];
        if (identityId == bytes32(0)) revert OnChainAuthErrors.IdentityNotFound(bytes32(0));
        return getIdentity(identityId);
    }

    function getIdentityIdByOwner(address owner) external view override returns (bytes32) {
        return _ownerToIdentity[owner];
    }

    function getIdentityIdByHandle(string calldata handle) external view override returns (bytes32) {
        return _handleToIdentity[keccak256(bytes(handle))];
    }

    function isIdentityUsable(bytes32 identityId) external view override returns (bool) {
        IdentityRecord storage rec = _identities[identityId];
        return rec.createdAt != 0 && rec.active && !rec.frozen;
    }

    /**
     * @notice Cross-layer liveness oracle used by BOTH `OAuthTokenManager` AND `OnChainSessionManager`:
     *         - If `owner` currently owns an identity: requires `active && !frozen` AND `issuedAt > lastSecurityResetAt`
     *           (unless `lastSecurityResetAt == 0`, meaning no Guardian freeze/rotation/recovery occurred).
     *         - If `owner` has no current identity (deactivated / rotated out / recovered away):
     *           blocks ALL tokens issued at or before `_ownerRevokedBefore[owner]` (AUTH-SEC-3, 4, 7, 8).
     */
    function isOwnerUsableForIssuedAt(address owner, uint64 issuedAt) external view override returns (bool) {
        bytes32 identityId = _ownerToIdentity[owner];
        if (identityId != bytes32(0)) {
            IdentityRecord storage rec = _identities[identityId];
            if (!rec.active || rec.frozen) return false;
            if (rec.lastSecurityResetAt != 0 && issuedAt <= rec.lastSecurityResetAt) return false;
            return true;
        }
        uint64 revokedBefore = _ownerRevokedBefore[owner];
        if (revokedBefore != 0 && issuedAt <= revokedBefore) return false;
        return true;
    }

    function getPasskey(
        bytes32 identityId,
        bytes32 credentialIdHash
    ) external view override returns (PasskeyView memory) {
        PasskeyRecord storage pk = _passkeys[identityId][credentialIdHash];
        if (pk.createdAt == 0) revert OnChainAuthErrors.CredentialNotFound(credentialIdHash);
        return
            PasskeyView({
                credentialIdHash: credentialIdHash,
                qx: pk.qx,
                qy: pk.qy,
                rpIdHash: pk.rpIdHash,
                label: pk.label,
                createdAt: pk.createdAt,
                active: pk.active
            });
    }

    function getPasskeyIds(bytes32 identityId) external view override returns (bytes32[] memory) {
        return _identityPasskeyIds[identityId];
    }

    function getRecoveryConfig(bytes32 identityId) external view override returns (RecoveryConfigView memory) {
        RecoveryConfig storage cfg = _recoveryConfigs[identityId];
        return
            RecoveryConfigView({
                guardians: cfg.guardians,
                threshold: cfg.threshold,
                delaySeconds: cfg.delaySeconds
            });
    }

    function getRecoveryRequest(bytes32 recoveryId) external view override returns (RecoveryRequestView memory) {
        RecoveryRecord storage req = _recoveries[recoveryId];
        if (req.createdAt == 0) revert OnChainAuthErrors.RecoveryNotFound(recoveryId);
        RecoveryConfig storage cfg = _recoveryConfigs[req.identityId];
        return
            RecoveryRequestView({
                recoveryId: recoveryId,
                identityId: req.identityId,
                proposedOwner: req.proposedOwner,
                createdAt: req.createdAt,
                executeAfter: req.executeAfter,
                recoveryEpoch: req.recoveryEpoch,
                validApprovals: getValidRecoveryApprovalCount(recoveryId),
                requiredThreshold: cfg.threshold,
                status: req.status
            });
    }

    function getValidRecoveryApprovalCount(bytes32 recoveryId) public view override returns (uint256 count) {
        RecoveryRecord storage req = _recoveries[recoveryId];
        if (req.createdAt == 0) return 0;
        IdentityRecord storage rec = _identities[req.identityId];
        if (req.recoveryEpoch != rec.recoveryEpoch && req.status == RecoveryStatus.PENDING) return 0;
        address[] storage guardians = _recoveryConfigs[req.identityId].guardians;
        uint256 len = guardians.length;
        for (uint256 i = 0; i < len; ) {
            address g = guardians[i];
            if (_isRecoveryGuardian[req.identityId][g] && _recoveryApprovals[recoveryId][g]) {
                unchecked { ++count; }
            }
            unchecked { ++i; }
        }
    }

    function getIdentityCount() external view override returns (uint256) {
        return _allIdentityIds.length;
    }

    function getIdentityIdsPaginated(
        uint256 offset,
        uint256 limit
    ) external view override returns (bytes32[] memory page) {
        if (limit == 0 || limit > OnChainAuthConstants.MAX_PAGE_SIZE) {
            _failLimit(OnChainAuthConstants.MAX_PAGE_SIZE);
        }
        uint256 total = _allIdentityIds.length;
        if (offset >= total) return new bytes32[](0);
        uint256 end = offset + limit;
        if (end > total) end = total;
        uint256 size = end - offset;
        page = new bytes32[](size);
        for (uint256 i = 0; i < size; ) {
            page[i] = _allIdentityIds[offset + i];
            unchecked { ++i; }
        }
    }

    function domainSeparatorV4() public view returns (bytes32) {
        return
            keccak256(
                abi.encode(EIP712_DOMAIN_TYPEHASH, EIP712_NAME_HASH, EIP712_VERSION_HASH, block.chainid, address(this))
            );
    }

    // ── Internal Helpers ──────────────────────────────────────────────────────

    function _createIdentity(
        address owner,
        string calldata handle,
        bytes32 metadataHash,
        string calldata encryptedMetadataUri,
        uint256 initialRoles,
        bool allowReservedHandle
    ) internal returns (bytes32 identityId) {
        if (_ownerToIdentity[owner] != bytes32(0)) revert OnChainAuthErrors.IdentityAlreadyExists(owner);
        _validateHandle(handle);
        if (bytes(encryptedMetadataUri).length > OnChainAuthConstants.MAX_URI_LENGTH) {
            _failLimit(OnChainAuthConstants.MAX_URI_LENGTH);
        }

        bytes32 handleHash = keccak256(bytes(handle));
        if (!allowReservedHandle && _isReservedHandle(handleHash)) {
            revert OnChainAuthErrors.ReservedHandle(handleHash);
        }
        if (_handleToIdentity[handleHash] != bytes32(0)) revert OnChainAuthErrors.HandleAlreadyTaken(handleHash);

        identityId = keccak256(
            abi.encodePacked(block.chainid, address(this), owner, handleHash, ++_identityNonce)
        );
        uint64 nowTs = uint64(block.timestamp);

        _identities[identityId] = IdentityRecord({
            owner: owner,
            createdAt: nowTs,
            activePasskeyCount: 0,
            updatedAt: nowTs,
            recoveryEpoch: 1,
            lastSecurityResetAt: 0,
            active: true,
            frozen: false,
            frozenByGuardian: false,
            mfaRequired: false,
            roles: initialRoles,
            handleHash: handleHash,
            metadataHash: metadataHash,
            handle: handle,
            encryptedMetadataUri: encryptedMetadataUri
        });

        _ownerToIdentity[owner] = identityId;
        _handleToIdentity[handleHash] = identityId;
        _allIdentityIds.push(identityId);

        emit IdentityRegistered(identityId, owner, handleHash, handle);
    }

    function _revokeAllPasskeysInternal(bytes32 identityId) internal {
        bytes32[] storage pkIds = _identityPasskeyIds[identityId];
        uint256 pkLen = pkIds.length;
        for (uint256 i = 0; i < pkLen; ) {
            bytes32 credHash = pkIds[i];
            _passkeys[identityId][credHash].active = false;
            delete _credentialToIdentity[credHash];
            emit PasskeyRevoked(identityId, credHash);
            unchecked { ++i; }
        }
        delete _identityPasskeyIds[identityId];
        _identities[identityId].activePasskeyCount = 0;
    }

    function _isReservedHandle(bytes32 handleHash) internal pure returns (bool) {
        return
            handleHash == keccak256("admin") ||
            handleHash == keccak256("root") ||
            handleHash == keccak256("system") ||
            handleHash == keccak256("support") ||
            handleHash == keccak256("security") ||
            handleHash == keccak256("operator") ||
            handleHash == keccak256("timelock") ||
            handleHash == keccak256("multisig") ||
            handleHash == keccak256("guardian");
    }

    function _addPasskeyInternal(
        bytes32 identityId,
        bytes32 credentialIdHash,
        bytes32 qx,
        bytes32 qy,
        bytes32 rpIdHash,
        string calldata label
    ) internal {
        if (credentialIdHash == bytes32(0)) _failInput();
        if (rpIdHash == bytes32(0)) revert OnChainAuthErrors.InvalidRpIdHash();
        if (bytes(label).length == 0 || bytes(label).length > OnChainAuthConstants.MAX_LABEL_LENGTH) {
            _failLimit(OnChainAuthConstants.MAX_LABEL_LENGTH);
        }
        if (!webAuthnVerifier.isValidPublicKey(qx, qy)) revert OnChainAuthErrors.InvalidPublicKey();
        if (_credentialToIdentity[credentialIdHash] != bytes32(0)) {
            revert OnChainAuthErrors.CredentialAlreadyRegistered(credentialIdHash);
        }

        IdentityRecord storage rec = _identities[identityId];
        if (rec.activePasskeyCount >= OnChainAuthConstants.MAX_PASSKEYS_PER_IDENTITY) {
            _failLimit(OnChainAuthConstants.MAX_PASSKEYS_PER_IDENTITY);
        }

        _passkeys[identityId][credentialIdHash] = PasskeyRecord({
            qx: qx,
            qy: qy,
            rpIdHash: rpIdHash,
            createdAt: uint64(block.timestamp),
            active: true,
            label: label
        });
        _identityPasskeyIds[identityId].push(credentialIdHash);
        _credentialToIdentity[credentialIdHash] = identityId;
        rec.activePasskeyCount += 1;
        rec.updatedAt = uint64(block.timestamp);

        emit PasskeyAdded(identityId, credentialIdHash, rpIdHash, label);
    }

    function _validateHandle(string calldata handle) internal pure {
        bytes calldata raw = bytes(handle);
        uint256 len = raw.length;
        if (len < OnChainAuthConstants.MIN_HANDLE_LENGTH || len > OnChainAuthConstants.MAX_HANDLE_LENGTH) _failInput();
        bytes1 first = raw[0];
        bytes1 last = raw[len - 1];
        if (first == 0x2e || first == 0x2d || last == 0x2e || last == 0x2d) _failInput();
        for (uint256 i = 0; i < len; ) {
            bytes1 c = raw[i];
            bool ok = (c >= 0x61 && c <= 0x7a) ||
                (c >= 0x30 && c <= 0x39) ||
                c == 0x2e || c == 0x2d || c == 0x5f;
            if (!ok) _failInput();
            unchecked { ++i; }
        }
    }

    function _failInput() private pure {
        revert OnChainAuthErrors.InvalidInput("invalid");
    }

    function _failLimit(uint256 maxAllowed) private pure {
        revert OnChainAuthErrors.LimitExceeded("limit", maxAllowed);
    }

    function _requireUsableOwnerIdentity(address owner) internal view returns (bytes32 identityId) {
        identityId = _ownerToIdentity[owner];
        if (identityId == bytes32(0)) revert OnChainAuthErrors.IdentityNotFound(bytes32(0));
        IdentityRecord storage rec = _identities[identityId];
        if (!rec.active) revert OnChainAuthErrors.IdentityInactive(identityId);
        if (rec.frozen) revert OnChainAuthErrors.IdentityFrozen(identityId);
    }

    function _wipeSessionsBestEffort(bytes32 identityId) internal {
        if (address(sessionManager) != address(0)) {
            sessionManager.revokeAllSessionsFromRegistry(identityId);
        }
    }

    function _authorizeUpgrade(address newImplementation) internal view override onlyRole(UPGRADER_ROLE) {
        if (newImplementation == address(0)) revert OnChainAuthErrors.ZeroAddress();
    }
}
