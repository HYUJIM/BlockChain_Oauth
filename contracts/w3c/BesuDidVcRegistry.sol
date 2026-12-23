// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {PausableUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {IBesuDidVcRegistry} from "../interfaces/IBesuDidVcRegistry.sol";
import {IOnChainIdentityRegistry} from "../interfaces/IOnChainIdentityRegistry.sol";
import {OAuthErrors} from "../libraries/OAuthErrors.sol";

/**
 * @title BesuDidVcRegistry
 * @notice Production-hardened, 100% on-chain W3C DID Core v1.0, W3C Verifiable Credentials v2.0
 *         Zero-PII Anchor, W3C Bitstring Status List v1.0, and Trusted Issuer Registry for Hyperledger Besu.
 * @dev Security & Standards Invariants:
 *      - UUPS upgradeable proxy governed exclusively by OAuthTimelock + OAuthMultisig (`UPGRADER_ROLE`)
 *      - Emergency `GUARDIAN_ROLE` can immediately pause, revoke compromised credentials, or strip
 *        compromised Trusted Issuers without Timelock delay (cannot unpause, upgrade, or grant roles)
 *      - Zero PII on-chain: only cryptographic `credentialHash` commitments, `schemaHash`, DID keys,
 *        service URIs, and packed 256-bit W3C Bitstring Status List words are stored
 *      - Tightly integrated with `OnChainIdentityRegistry`: frozen or GDPR-deactivated identities
 *        immediately fail DID mutations, VC anchoring, and `verifyCredentialAnchor()` checks
 */
contract BesuDidVcRegistry is
    Initializable,
    AccessControlUpgradeable,
    PausableUpgradeable,
    UUPSUpgradeable,
    IBesuDidVcRegistry
{
    bytes32 public constant DID_ADMIN_ROLE = keccak256("DID_ADMIN_ROLE");
    bytes32 public constant GUARDIAN_ROLE = keccak256("GUARDIAN_ROLE");
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    uint8 public constant STATUS_NONE = 0;
    uint8 public constant STATUS_ACTIVE = 1;
    uint8 public constant STATUS_SUSPENDED = 2;
    uint8 public constant STATUS_REVOKED = 3;

    uint8 public constant PURPOSE_REVOCATION = 0;
    uint8 public constant PURPOSE_SUSPENSION = 1;

    // W3C DID Core verificationRelationship bitmask (5 relationships => max mask 0x1F)
    uint8 public constant REL_AUTHENTICATION = 1 << 0;
    uint8 public constant REL_ASSERTION_METHOD = 1 << 1;
    uint8 public constant REL_KEY_AGREEMENT = 1 << 2;
    uint8 public constant REL_CAPABILITY_INVOCATION = 1 << 3;
    uint8 public constant REL_CAPABILITY_DELEGATION = 1 << 4;
    uint8 public constant MAX_RELATIONSHIP_MASK = 0x1F;

    uint256 public constant MAX_CUSTOM_METHODS = 16;
    uint256 public constant MAX_CUSTOM_SERVICES = 16;
    uint256 public constant MAX_TYPE_LEN = 64;
    uint256 public constant MAX_KEY_MULTIBASE_LEN = 256;
    uint256 public constant MAX_URI_LEN = 256;
    uint32 public constant MIN_STATUS_LIST_BITS = 256;
    uint32 public constant MAX_STATUS_LIST_BITS = 131_072; // 16 KB raw bitstring (W3C recommended privacy herd size)
    uint256 public constant MAX_BATCH_BITS = 100;
    uint256 public constant MAX_PRUNE_BATCH = 100;

    struct DidControllerMeta {
        uint64 versionId;
        uint64 updatedAt;
    }

    IOnChainIdentityRegistry public identityRegistry;

    mapping(address => DidControllerMeta) private _controllerMeta;
    mapping(address => bytes32[]) private _controllerKeyIds;
    mapping(address => mapping(bytes32 => VerificationMethodView)) private _verificationMethods;

    mapping(address => bytes32[]) private _controllerServiceIds;
    mapping(address => mapping(bytes32 => ServiceEndpointView)) private _serviceEndpoints;

    mapping(address => TrustedIssuerView) private _trustedIssuers;

    mapping(bytes32 => StatusListView) private _statusLists;
    mapping(bytes32 => mapping(uint256 => uint256)) private _statusWords;

    mapping(bytes32 => CredentialAnchorView) private _credentials;

    // DEEP-SEC-2: When true (production default), only DID_ADMIN accredited Trusted Issuers may create status lists or anchor VCs
    bool public override requireAccreditedIssuerForAnchoring;

    // FINAL-SEC-1: Packed 256-bit slot-allocation bitmap preventing 2 credentials from colliding on the same statusListIndex
    mapping(bytes32 => mapping(uint256 => uint256)) private _statusSlotAllocated;

    uint256[38] private __gap;

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    function initialize(
        address admin,
        address guardian,
        address identityRegistryAddress
    ) external initializer {
        if (admin == address(0) || guardian == address(0) || identityRegistryAddress == address(0)) {
            revert OAuthErrors.ZeroAddress();
        }
        __AccessControl_init();
        __Pausable_init();

        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(DID_ADMIN_ROLE, admin);
        _grantRole(UPGRADER_ROLE, admin);
        _grantRole(GUARDIAN_ROLE, guardian);

        identityRegistry = IOnChainIdentityRegistry(identityRegistryAddress);
    }

    function pause() external onlyRole(GUARDIAN_ROLE) {
        _pause();
    }

    function unpause() external onlyRole(DID_ADMIN_ROLE) {
        _unpause();
    }

    function setAnchoringPolicy(bool requireAccreditedIssuer) external override onlyRole(DID_ADMIN_ROLE) {
        requireAccreditedIssuerForAnchoring = requireAccreditedIssuer;
        emit AnchoringPolicyUpdated(requireAccreditedIssuer, msg.sender);
    }

    // ── W3C DID Core v1.0 On-Chain Verification Methods & Service Endpoints ───

    function addVerificationMethod(
        bytes32 keyId,
        string calldata methodType,
        string calldata publicKeyMultibase,
        uint8 relationships
    ) external override whenNotPaused {
        uint64 nowTs = uint64(block.timestamp);
        _requireRegisteredUsableIdentity(msg.sender, nowTs);
        if (keyId == bytes32(0)) revert OAuthErrors.InvalidRequest("empty_key_id");
        if (relationships == 0 || relationships > MAX_RELATIONSHIP_MASK) {
            revert OAuthErrors.InvalidRequest("invalid_relationships_mask");
        }
        _validateAsciiNonEmpty(methodType, MAX_TYPE_LEN);
        _validateAsciiNonEmpty(publicKeyMultibase, MAX_KEY_MULTIBASE_LEN);

        VerificationMethodView storage existing = _verificationMethods[msg.sender][keyId];
        if (existing.createdAt != 0) revert OAuthErrors.AlreadyExists(keyId);

        bytes32[] storage ids = _controllerKeyIds[msg.sender];
        if (ids.length >= MAX_CUSTOM_METHODS) {
            revert OAuthErrors.LimitExceeded("verification_methods", MAX_CUSTOM_METHODS);
        }

        ids.push(keyId);
        _verificationMethods[msg.sender][keyId] = VerificationMethodView({
            keyId: keyId,
            methodType: methodType,
            publicKeyMultibase: publicKeyMultibase,
            relationships: relationships,
            createdAt: nowTs,
            revokedAt: 0,
            active: true
        });
        _bumpDidVersion(msg.sender, nowTs);

        emit VerificationMethodAdded(msg.sender, keyId, methodType, relationships);
    }

    function revokeVerificationMethod(address controller, bytes32 keyId) external override {
        if (msg.sender != controller && !hasRole(GUARDIAN_ROLE, msg.sender)) {
            revert OAuthErrors.UnauthorizedCaller(msg.sender);
        }
        VerificationMethodView storage vm = _verificationMethods[controller][keyId];
        if (vm.createdAt == 0) revert OAuthErrors.NotFound(keyId);
        if (!vm.active) revert OAuthErrors.InvalidRequest("already_revoked");

        uint64 nowTs = uint64(block.timestamp);
        vm.active = false;
        vm.revokedAt = nowTs;
        _bumpDidVersion(controller, nowTs);

        emit VerificationMethodRevoked(controller, keyId, msg.sender);
    }

    function revokeAllVerificationMethods(address controller) external override {
        if (msg.sender != controller && !hasRole(GUARDIAN_ROLE, msg.sender)) {
            revert OAuthErrors.UnauthorizedCaller(msg.sender);
        }
        bytes32[] storage ids = _controllerKeyIds[controller];
        uint256 len = ids.length;
        uint64 nowTs = uint64(block.timestamp);
        uint256 revokedCount = 0;
        for (uint256 i = 0; i < len; ) {
            bytes32 keyId = ids[i];
            VerificationMethodView storage vm = _verificationMethods[controller][keyId];
            if (vm.active) {
                vm.active = false;
                vm.revokedAt = nowTs;
                emit VerificationMethodRevoked(controller, keyId, msg.sender);
                unchecked { ++revokedCount; }
            }
            unchecked { ++i; }
        }
        if (revokedCount > 0) {
            _bumpDidVersion(controller, nowTs);
        }
    }

    function setServiceEndpoint(
        bytes32 serviceId,
        string calldata serviceType,
        string calldata endpointUri
    ) external override whenNotPaused {
        uint64 nowTs = uint64(block.timestamp);
        _requireRegisteredUsableIdentity(msg.sender, nowTs);
        if (serviceId == bytes32(0)) revert OAuthErrors.InvalidRequest("empty_service_id");
        _validateAsciiNonEmpty(serviceType, MAX_TYPE_LEN);
        _validateServiceUri(endpointUri);

        ServiceEndpointView storage svc = _serviceEndpoints[msg.sender][serviceId];
        if (svc.updatedAt == 0) {
            bytes32[] storage ids = _controllerServiceIds[msg.sender];
            if (ids.length >= MAX_CUSTOM_SERVICES) {
                revert OAuthErrors.LimitExceeded("service_endpoints", MAX_CUSTOM_SERVICES);
            }
            ids.push(serviceId);
        }

        _serviceEndpoints[msg.sender][serviceId] = ServiceEndpointView({
            serviceId: serviceId,
            serviceType: serviceType,
            endpointUri: endpointUri,
            updatedAt: nowTs,
            active: true
        });
        _bumpDidVersion(msg.sender, nowTs);

        emit ServiceEndpointSet(msg.sender, serviceId, serviceType, endpointUri);
    }

    function removeServiceEndpoint(bytes32 serviceId) external override whenNotPaused {
        uint64 nowTs = uint64(block.timestamp);
        _requireRegisteredUsableIdentity(msg.sender, nowTs);
        ServiceEndpointView storage svc = _serviceEndpoints[msg.sender][serviceId];
        if (svc.updatedAt == 0 || !svc.active) revert OAuthErrors.NotFound(serviceId);

        svc.active = false;
        svc.endpointUri = "";
        svc.updatedAt = nowTs;
        _bumpDidVersion(msg.sender, nowTs);

        emit ServiceEndpointRemoved(msg.sender, serviceId);
    }

    // ── W3C Trusted Issuer Accreditation Registry ─────────────────────────────

    function setTrustedIssuer(
        address issuer,
        bool accredited,
        string calldata name,
        string calldata metadataUri
    ) external override onlyRole(DID_ADMIN_ROLE) {
        if (issuer == address(0)) revert OAuthErrors.ZeroAddress();
        if (accredited) {
            _validateAsciiNonEmpty(name, MAX_TYPE_LEN);
            if (bytes(metadataUri).length > 0) {
                _validateServiceUri(metadataUri);
            }
        }
        uint64 nowTs = uint64(block.timestamp);
        TrustedIssuerView storage rec = _trustedIssuers[issuer];
        if (rec.accreditedAt == 0 && accredited) {
            rec.accreditedAt = nowTs;
        }
        rec.issuer = issuer;
        rec.accredited = accredited;
        rec.name = name;
        rec.metadataUri = metadataUri;
        rec.updatedAt = nowTs;

        emit TrustedIssuerUpdated(issuer, accredited, name, msg.sender);
    }

    function emergencyRevokeTrustedIssuer(address issuer) external override onlyRole(GUARDIAN_ROLE) {
        TrustedIssuerView storage rec = _trustedIssuers[issuer];
        if (!rec.accredited) revert OAuthErrors.InvalidRequest("issuer_not_accredited");
        rec.accredited = false;
        rec.updatedAt = uint64(block.timestamp);
        emit TrustedIssuerUpdated(issuer, false, rec.name, msg.sender);
    }

    // ── W3C Bitstring Status List v1.0 On-Chain Bitmaps ───────────────────────

    function createStatusList(
        bytes32 listId,
        uint8 purpose,
        uint32 size
    ) external override whenNotPaused {
        uint64 nowTs = uint64(block.timestamp);
        _requireRegisteredUsableIdentity(msg.sender, nowTs);
        if (requireAccreditedIssuerForAnchoring && !_trustedIssuers[msg.sender].accredited) {
            revert OAuthErrors.UnauthorizedCaller(msg.sender);
        }
        if (listId == bytes32(0)) revert OAuthErrors.InvalidRequest("empty_list_id");
        if (purpose != PURPOSE_REVOCATION && purpose != PURPOSE_SUSPENSION) {
            revert OAuthErrors.InvalidRequest("invalid_status_purpose");
        }
        if (size < MIN_STATUS_LIST_BITS || size > MAX_STATUS_LIST_BITS || (size % 256) != 0) {
            revert OAuthErrors.InvalidRequest("invalid_status_list_size");
        }
        if (_statusLists[listId].createdAt != 0) revert OAuthErrors.AlreadyExists(listId);

        _statusLists[listId] = StatusListView({
            listId: listId,
            issuer: msg.sender,
            purpose: purpose,
            size: size,
            createdAt: nowTs,
            updatedAt: nowTs,
            active: true
        });

        emit StatusListCreated(listId, msg.sender, purpose, size);
    }

    function setStatusBit(bytes32 listId, uint32 index, bool status) external override {
        StatusListView storage list = _statusLists[listId];
        if (list.createdAt == 0 || !list.active) revert OAuthErrors.NotFound(listId);
        if (index >= list.size) revert OAuthErrors.InvalidRequest("status_index_out_of_bounds");

        bool isGuardian = hasRole(GUARDIAN_ROLE, msg.sender);
        if (msg.sender != list.issuer && !(isGuardian && status)) {
            revert OAuthErrors.UnauthorizedCaller(msg.sender);
        }
        // W3C Bitstring Status List §4: Revocation bits are one-way (irreversible once set!)
        if (list.purpose == PURPOSE_REVOCATION && !status && _getBitInternal(listId, index)) {
            revert OAuthErrors.InvalidRequest("revocation_bit_irreversible");
        }

        _setBitInternal(listId, index, status);
        list.updatedAt = uint64(block.timestamp);
        emit StatusListBitUpdated(listId, index, status, msg.sender);
    }

    function batchSetStatusBits(
        bytes32 listId,
        uint32[] calldata indices,
        bool[] calldata statuses
    ) external override {
        uint256 len = indices.length;
        if (len == 0 || len != statuses.length) revert OAuthErrors.InvalidRequest("length_mismatch");
        if (len > MAX_BATCH_BITS) revert OAuthErrors.LimitExceeded("batch_bits", MAX_BATCH_BITS);

        StatusListView storage list = _statusLists[listId];
        if (list.createdAt == 0 || !list.active) revert OAuthErrors.NotFound(listId);
        bool isGuardian = hasRole(GUARDIAN_ROLE, msg.sender);

        for (uint256 i = 0; i < len; ) {
            uint32 idx = indices[i];
            bool st = statuses[i];
            if (idx >= list.size) revert OAuthErrors.InvalidRequest("status_index_out_of_bounds");
            if (msg.sender != list.issuer && !(isGuardian && st)) {
                revert OAuthErrors.UnauthorizedCaller(msg.sender);
            }
            if (list.purpose == PURPOSE_REVOCATION && !st && _getBitInternal(listId, idx)) {
                revert OAuthErrors.InvalidRequest("revocation_bit_irreversible");
            }
            _setBitInternal(listId, idx, st);
            emit StatusListBitUpdated(listId, idx, st, msg.sender);
            unchecked { ++i; }
        }
        list.updatedAt = uint64(block.timestamp);
    }

    // ── W3C Verifiable Credentials v2.0 Zero-PII Anchoring & Lifecycle ────────

    function anchorCredential(
        bytes32 credentialHash,
        address subject,
        bytes32 schemaHash,
        uint64 validFrom,
        uint64 validUntil,
        bytes32 statusListId,
        uint32 statusListIndex
    ) external override whenNotPaused {
        if (credentialHash == bytes32(0) || schemaHash == bytes32(0)) {
            revert OAuthErrors.InvalidRequest("empty_credential_or_schema_hash");
        }
        if (subject == address(0)) revert OAuthErrors.ZeroAddress();
        if (validUntil <= validFrom) revert OAuthErrors.InvalidRequest("invalid_validity_window");
        if (_credentials[credentialHash].status != STATUS_NONE) {
            revert OAuthErrors.AlreadyExists(credentialHash);
        }

        uint64 nowTs = uint64(block.timestamp);
        if (validUntil <= nowTs) revert OAuthErrors.InvalidRequest("credential_already_expired");
        _requireRegisteredUsableIdentity(msg.sender, nowTs);
        if (requireAccreditedIssuerForAnchoring && !_trustedIssuers[msg.sender].accredited) {
            revert OAuthErrors.UnauthorizedCaller(msg.sender);
        }
        _requireUsableIdentity(subject, nowTs);

        bool hasList = statusListId != bytes32(0);
        if (hasList) {
            StatusListView storage list = _statusLists[statusListId];
            if (list.createdAt == 0 || !list.active) revert OAuthErrors.NotFound(statusListId);
            if (list.issuer != msg.sender) revert OAuthErrors.UnauthorizedCaller(msg.sender);
            if (statusListIndex >= list.size) revert OAuthErrors.InvalidRequest("status_index_out_of_bounds");
            if (_getBitInternal(statusListId, statusListIndex)) {
                revert OAuthErrors.InvalidRequest("status_slot_already_revoked");
            }
            if (_isSlotAllocatedInternal(statusListId, statusListIndex)) {
                revert OAuthErrors.InvalidRequest("status_slot_already_allocated");
            }
            _markSlotAllocatedInternal(statusListId, statusListIndex);
        }

        _credentials[credentialHash] = CredentialAnchorView({
            credentialHash: credentialHash,
            issuer: msg.sender,
            subject: subject,
            schemaHash: schemaHash,
            validFrom: validFrom,
            validUntil: validUntil,
            anchoredAt: nowTs,
            statusUpdatedAt: nowTs,
            statusListId: statusListId,
            statusListIndex: statusListIndex,
            hasStatusList: hasList,
            status: STATUS_ACTIVE
        });

        emit CredentialAnchored(
            credentialHash,
            msg.sender,
            subject,
            schemaHash,
            validFrom,
            validUntil,
            statusListId,
            statusListIndex
        );
    }

    function revokeCredential(bytes32 credentialHash, bytes32 reasonCode) external override {
        CredentialAnchorView storage cred = _credentials[credentialHash];
        if (cred.status == STATUS_NONE) revert OAuthErrors.NotFound(credentialHash);
        if (msg.sender != cred.issuer && !hasRole(GUARDIAN_ROLE, msg.sender)) {
            revert OAuthErrors.UnauthorizedCaller(msg.sender);
        }
        if (cred.status == STATUS_REVOKED) revert OAuthErrors.InvalidRequest("already_revoked");

        uint64 nowTs = uint64(block.timestamp);
        cred.status = STATUS_REVOKED;
        cred.statusUpdatedAt = nowTs;

        if (cred.hasStatusList) {
            _setBitInternal(cred.statusListId, cred.statusListIndex, true);
            _statusLists[cred.statusListId].updatedAt = nowTs;
            emit StatusListBitUpdated(cred.statusListId, cred.statusListIndex, true, msg.sender);
        }

        emit CredentialRevoked(credentialHash, cred.issuer, msg.sender, reasonCode);
    }

    function suspendCredential(bytes32 credentialHash) external override whenNotPaused {
        CredentialAnchorView storage cred = _credentials[credentialHash];
        if (cred.status == STATUS_NONE) revert OAuthErrors.NotFound(credentialHash);
        if (msg.sender != cred.issuer && !hasRole(GUARDIAN_ROLE, msg.sender)) {
            revert OAuthErrors.UnauthorizedCaller(msg.sender);
        }
        if (cred.status != STATUS_ACTIVE) revert OAuthErrors.InvalidRequest("credential_not_active");

        uint64 nowTs = uint64(block.timestamp);
        cred.status = STATUS_SUSPENDED;
        cred.statusUpdatedAt = nowTs;

        if (cred.hasStatusList && _statusLists[cred.statusListId].purpose == PURPOSE_SUSPENSION) {
            _setBitInternal(cred.statusListId, cred.statusListIndex, true);
            _statusLists[cred.statusListId].updatedAt = nowTs;
            emit StatusListBitUpdated(cred.statusListId, cred.statusListIndex, true, msg.sender);
        }

        emit CredentialSuspended(credentialHash, cred.issuer);
    }

    function reinstateCredential(bytes32 credentialHash) external override whenNotPaused {
        CredentialAnchorView storage cred = _credentials[credentialHash];
        if (cred.status == STATUS_NONE) revert OAuthErrors.NotFound(credentialHash);
        if (msg.sender != cred.issuer) revert OAuthErrors.UnauthorizedCaller(msg.sender);
        // Revoked credentials can NEVER be reinstated!
        if (cred.status != STATUS_SUSPENDED) revert OAuthErrors.InvalidRequest("credential_not_suspended");

        uint64 nowTs = uint64(block.timestamp);
        _requireRegisteredUsableIdentity(msg.sender, nowTs);
        cred.status = STATUS_ACTIVE;
        cred.statusUpdatedAt = nowTs;

        if (cred.hasStatusList && _statusLists[cred.statusListId].purpose == PURPOSE_SUSPENSION) {
            _setBitInternal(cred.statusListId, cred.statusListIndex, false);
            _statusLists[cred.statusListId].updatedAt = nowTs;
            emit StatusListBitUpdated(cred.statusListId, cred.statusListIndex, false, msg.sender);
        }

        emit CredentialReinstated(credentialHash, cred.issuer);
    }

    /**
     * @notice Permissionless Storage GC for naturally expired non-revoked VC anchors.
     * @dev Permanently preserves STATUS_REVOKED tombstones so revoked hashes can NEVER be re-anchored.
     */
    function pruneExpiredCredentials(
        bytes32[] calldata credentialHashes
    ) external override returns (uint256 pruned) {
        uint256 len = credentialHashes.length;
        if (len == 0) revert OAuthErrors.InvalidRequest("empty_batch");
        if (len > MAX_PRUNE_BATCH) revert OAuthErrors.LimitExceeded("prune_batch", MAX_PRUNE_BATCH);

        uint64 nowTs = uint64(block.timestamp);
        for (uint256 i = 0; i < len; ) {
            bytes32 h = credentialHashes[i];
            CredentialAnchorView storage cred = _credentials[h];
            if (cred.status != STATUS_NONE && cred.status != STATUS_REVOKED && nowTs >= cred.validUntil) {
                delete _credentials[h];
                emit CredentialAnchorPruned(h, msg.sender);
                unchecked { ++pruned; }
            }
            unchecked { ++i; }
        }
    }

    // ── View Functions ────────────────────────────────────────────────────────

    function getVerificationMethods(
        address controller
    ) external view override returns (VerificationMethodView[] memory methods) {
        bytes32[] storage ids = _controllerKeyIds[controller];
        uint256 len = ids.length;
        methods = new VerificationMethodView[](len);
        for (uint256 i = 0; i < len; ) {
            methods[i] = _verificationMethods[controller][ids[i]];
            unchecked { ++i; }
        }
    }

    function getServiceEndpoints(
        address controller
    ) external view override returns (ServiceEndpointView[] memory services) {
        bytes32[] storage ids = _controllerServiceIds[controller];
        uint256 len = ids.length;
        services = new ServiceEndpointView[](len);
        for (uint256 i = 0; i < len; ) {
            services[i] = _serviceEndpoints[controller][ids[i]];
            unchecked { ++i; }
        }
    }

    function getDidDocumentVersion(
        address controller
    ) external view override returns (uint64 versionId, uint64 updatedAt) {
        DidControllerMeta storage m = _controllerMeta[controller];
        return (m.versionId, m.updatedAt);
    }

    function isTrustedIssuer(address issuer) external view override returns (bool) {
        return _trustedIssuers[issuer].accredited;
    }

    function getTrustedIssuer(address issuer) external view override returns (TrustedIssuerView memory) {
        return _trustedIssuers[issuer];
    }

    function getStatusList(bytes32 listId) external view override returns (StatusListView memory) {
        StatusListView storage list = _statusLists[listId];
        if (list.createdAt == 0) revert OAuthErrors.NotFound(listId);
        return list;
    }

    function getStatusBit(bytes32 listId, uint32 index) external view override returns (bool) {
        StatusListView storage list = _statusLists[listId];
        if (list.createdAt == 0) revert OAuthErrors.NotFound(listId);
        if (index >= list.size) revert OAuthErrors.InvalidRequest("status_index_out_of_bounds");
        return _getBitInternal(listId, index);
    }

    function isStatusSlotAllocated(bytes32 listId, uint32 index) external view override returns (bool) {
        StatusListView storage list = _statusLists[listId];
        if (list.createdAt == 0) revert OAuthErrors.NotFound(listId);
        if (index >= list.size) revert OAuthErrors.InvalidRequest("status_index_out_of_bounds");
        return _isSlotAllocatedInternal(listId, index);
    }

    function getStatusListWords(
        bytes32 listId,
        uint32 startWord,
        uint32 wordCount
    ) external view override returns (uint256[] memory words) {
        StatusListView storage list = _statusLists[listId];
        if (list.createdAt == 0) revert OAuthErrors.NotFound(listId);
        uint32 totalWords = list.size / 256;
        if (wordCount == 0 || wordCount > 512) revert OAuthErrors.LimitExceeded("status_words", 512);
        if (startWord >= totalWords) return new uint256[](0);

        uint32 end = startWord + wordCount;
        if (end > totalWords) end = totalWords;
        uint32 count = end - startWord;
        words = new uint256[](count);
        for (uint32 i = 0; i < count; ) {
            words[i] = _statusWords[listId][uint256(startWord + i)];
            unchecked { ++i; }
        }
    }

    function getCredentialAnchor(
        bytes32 credentialHash
    ) external view override returns (CredentialAnchorView memory) {
        CredentialAnchorView storage cred = _credentials[credentialHash];
        if (cred.status == STATUS_NONE) revert OAuthErrors.NotFound(credentialHash);
        return cred;
    }

    function verifyCredentialAnchor(
        bytes32 credentialHash
    ) external view override returns (CredentialVerificationView memory out) {
        CredentialAnchorView storage cred = _credentials[credentialHash];
        if (cred.status == STATUS_NONE) {
            return out;
        }
        out.anchored = true;
        out.status = cred.status;
        out.issuer = cred.issuer;
        out.subject = cred.subject;
        out.schemaHash = cred.schemaHash;
        out.validFrom = cred.validFrom;
        out.validUntil = cred.validUntil;
        out.issuerAccredited = _trustedIssuers[cred.issuer].accredited;
        // DEEP-SEC-1: Use min(anchoredAt, validFrom) so post-dated VCs anchored prior to an account
        // freeze/unfreeze security reset CANNOT bypass lastSecurityResetAt once validFrom arrives!
        uint64 effectiveTs = cred.anchoredAt < cred.validFrom ? cred.anchoredAt : cred.validFrom;
        out.issuerUsable = identityRegistry.isOwnerUsableForIssuedAt(cred.issuer, effectiveTs);
        out.subjectUsable = identityRegistry.isOwnerUsableForIssuedAt(cred.subject, effectiveTs);
        out.statusBitSet = cred.hasStatusList ? _getBitInternal(cred.statusListId, cred.statusListIndex) : false;

        uint64 nowTs = uint64(block.timestamp);
        out.valid =
            !paused() &&
            cred.status == STATUS_ACTIVE &&
            nowTs >= cred.validFrom &&
            nowTs < cred.validUntil &&
            out.issuerUsable &&
            out.subjectUsable &&
            !out.statusBitSet;
    }

    // ── Internal Helpers ──────────────────────────────────────────────────────

    function _requireRegisteredUsableIdentity(address owner, uint64 atTs) internal view {
        if (identityRegistry.getIdentityIdByOwner(owner) == bytes32(0)) {
            revert OAuthErrors.UnauthorizedCaller(owner);
        }
        _requireUsableIdentity(owner, atTs);
    }

    function _requireUsableIdentity(address owner, uint64 atTs) internal view {
        if (!identityRegistry.isOwnerUsableForIssuedAt(owner, atTs)) {
            revert OAuthErrors.UnauthorizedCaller(owner);
        }
    }

    function _bumpDidVersion(address controller, uint64 nowTs) internal {
        DidControllerMeta storage m = _controllerMeta[controller];
        m.versionId += 1;
        m.updatedAt = nowTs;
    }

    function _getBitInternal(bytes32 listId, uint32 index) internal view returns (bool) {
        uint256 wordIdx = uint256(index) >> 8;
        uint256 bitPos = uint256(index) & 255;
        return ((_statusWords[listId][wordIdx] >> bitPos) & 1) == 1;
    }

    function _setBitInternal(bytes32 listId, uint32 index, bool status) internal {
        uint256 wordIdx = uint256(index) >> 8;
        uint256 bitPos = uint256(index) & 255;
        uint256 mask = uint256(1) << bitPos;
        if (status) {
            _statusWords[listId][wordIdx] |= mask;
        } else {
            _statusWords[listId][wordIdx] &= ~mask;
        }
    }

    function _isSlotAllocatedInternal(bytes32 listId, uint32 index) internal view returns (bool) {
        uint256 wordIdx = uint256(index) >> 8;
        uint256 bitPos = uint256(index) & 255;
        return ((_statusSlotAllocated[listId][wordIdx] >> bitPos) & 1) == 1;
    }

    function _markSlotAllocatedInternal(bytes32 listId, uint32 index) internal {
        uint256 wordIdx = uint256(index) >> 8;
        uint256 bitPos = uint256(index) & 255;
        _statusSlotAllocated[listId][wordIdx] |= (uint256(1) << bitPos);
    }

    function _validateAsciiNonEmpty(string calldata val, uint256 maxLen) internal pure {
        bytes calldata raw = bytes(val);
        uint256 len = raw.length;
        if (len == 0) revert OAuthErrors.InvalidRequest("empty_string");
        if (len > maxLen) revert OAuthErrors.LimitExceeded("string_len", maxLen);
        for (uint256 i = 0; i < len; ) {
            bytes1 c = raw[i];
            if (c < 0x20 || c >= 0x7f) revert OAuthErrors.InvalidRequest("invalid_ascii_char");
            unchecked { ++i; }
        }
    }

    function _validateServiceUri(string calldata uri) internal pure {
        bytes calldata raw = bytes(uri);
        uint256 len = raw.length;
        if (len == 0) revert OAuthErrors.InvalidRequest("empty_uri");
        if (len > MAX_URI_LEN) revert OAuthErrors.LimitExceeded("uri_len", MAX_URI_LEN);
        bool okScheme = (len > 8 && keccak256(raw[0:8]) == keccak256("https://")) ||
            (len > 10 && keccak256(raw[0:10]) == keccak256("didcomm://")) ||
            (len > 7 && keccak256(raw[0:7]) == keccak256("ipfs://")) ||
            (len >= 16 && keccak256(raw[0:16]) == keccak256("http://localhost")) ||
            (len >= 16 && keccak256(raw[0:16]) == keccak256("http://127.0.0.1"));
        if (!okScheme) revert OAuthErrors.InvalidRequest("unsafe_service_uri_scheme");
        for (uint256 i = 0; i < len; ) {
            bytes1 c = raw[i];
            if (c <= 0x20 || c >= 0x7f) revert OAuthErrors.InvalidRequest("invalid_uri_char");
            unchecked { ++i; }
        }
    }

    function _authorizeUpgrade(address newImplementation) internal view override onlyRole(UPGRADER_ROLE) {
        if (newImplementation == address(0)) revert OAuthErrors.ZeroAddress();
    }
}
