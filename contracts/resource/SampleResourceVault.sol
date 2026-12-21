// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {OAuthResourceGuard} from "./OAuthResourceGuard.sol";
import {OAuthErrors} from "../libraries/OAuthErrors.sol";

/**
 * @title SampleResourceVault
 * @notice Privacy-Preserving & GDPR-Compliant 100% On-Chain OAuth 2.0 Resource Server.
 *         - NEVER stores plaintext PII on-chain: stores ONLY cryptographic commitments (`dataHash`)
 *           and client-encrypted payload references/ciphertexts (`encryptedUri` / `encryptedCiphertext`).
 *         - Supports GDPR Right-to-Erasure (`eraseOwnData()`): clears active on-chain state for the Resource Owner.
 *         - Protected OAuth 2.0 Scopes:
 *           * `profile:read`    -> Read Resource Owner's encrypted profile pointer & commitment
 *           * `vault:read`      -> Read encrypted vault entries
 *           * `vault:write`     -> Append encrypted vault entries (direct PoP OR relayed EIP-712 PoP)
 *           * `service:metrics` -> Machine-to-Machine (Client Credentials) service telemetry recording
 */
contract SampleResourceVault is OAuthResourceGuard {
    bytes32 public constant SCOPE_PROFILE_READ = keccak256("profile:read");
    bytes32 public constant SCOPE_VAULT_READ = keccak256("vault:read");
    bytes32 public constant SCOPE_VAULT_WRITE = keccak256("vault:write");
    bytes32 public constant SCOPE_SERVICE_METRICS = keccak256("service:metrics");

    uint256 public constant MAX_URI_LENGTH = 256;
    uint256 public constant MAX_CIPHERTEXT_BYTES = 1024;
    uint256 public constant MAX_ENTRIES_PER_OWNER = 1000;
    uint256 public constant MAX_SERVICE_METRICS_HISTORY = 1000;
    uint256 public constant MAX_PAGE_SIZE = 100;

    struct EncryptedProfileCommitment {
        bytes32 profileHash;      // SHA-256 / Keccak256 commitment of off-chain profile JSON
        string encryptedUri;      // e.g. ipfs://... or encrypted object storage pointer
        uint64 updatedAt;
        bool exists;
    }

    struct EncryptedVaultEntry {
        bytes32 contentHash;      // Integrity hash of plaintext/ciphertext
        bytes encryptedPayload;   // Client-side encrypted bytes (e.g. AES-256-GCM)
        bytes32 writtenByClientId;
        address submittedBy;
        uint64 createdAt;
    }

    struct ServiceMetric {
        bytes32 clientId;
        string metricName;
        uint256 value;
        uint64 recordedAt;
    }

    mapping(address owner => EncryptedProfileCommitment) private _profiles;
    mapping(address owner => EncryptedVaultEntry[]) private _entries;
    ServiceMetric[] private _metrics;
    uint256 private _metricsCursor;

    event ProfileCommitmentUpdated(address indexed owner, bytes32 indexed profileHash);
    event EncryptedEntryAdded(
        address indexed owner,
        uint256 indexed entryIndex,
        bytes32 indexed clientId,
        bytes32 contentHash,
        address submittedBy
    );
    event UserDataErased(address indexed owner, uint64 erasedAt);
    event ServiceMetricRecorded(
        bytes32 indexed clientId,
        string metricName,
        uint256 value,
        uint256 indexed metricIndex
    );

    constructor(address tokenManagerAddress) OAuthResourceGuard(tokenManagerAddress) {}

    // ── Direct Resource Owner Management & GDPR Erasure ───────────────────────

    function setProfileCommitment(bytes32 profileHash, string calldata encryptedUri) external {
        if (profileHash == bytes32(0)) revert OAuthErrors.InvalidRequest("empty_profile_hash");
        if (bytes(encryptedUri).length == 0 || bytes(encryptedUri).length > MAX_URI_LENGTH) {
            revert OAuthErrors.LimitExceeded("encrypted_uri", MAX_URI_LENGTH);
        }
        _profiles[msg.sender] = EncryptedProfileCommitment({
            profileHash: profileHash,
            encryptedUri: encryptedUri,
            updatedAt: uint64(block.timestamp),
            exists: true
        });
        emit ProfileCommitmentUpdated(msg.sender, profileHash);
    }

    function addOwnEncryptedEntry(bytes32 contentHash, bytes calldata encryptedPayload) external {
        _appendEntry(msg.sender, bytes32(0), contentHash, encryptedPayload);
    }

    /**
     * @notice GDPR Right-to-Erasure: deletes Resource Owner's active profile pointer & vault entries from state.
     */
    function eraseOwnData() external {
        delete _profiles[msg.sender];
        delete _entries[msg.sender];
        emit UserDataErased(msg.sender, uint64(block.timestamp));
    }

    function getOwnProfileCommitment() external view returns (EncryptedProfileCommitment memory) {
        return _profiles[msg.sender];
    }

    function getOwnEncryptedEntries() external view returns (EncryptedVaultEntry[] memory) {
        return _entries[msg.sender];
    }

    // ── OAuth 2.0 Protected Endpoints ─────────────────────────────────────────

    function getProfileWithOAuth(
        bytes32 tokenId
    ) external view returns (address subject, EncryptedProfileCommitment memory profile) {
        (subject, ) = _requireOAuthScope(tokenId, SCOPE_PROFILE_READ);
        profile = _profiles[subject];
    }

    function getEntriesWithOAuth(
        bytes32 tokenId
    ) external view returns (address subject, EncryptedVaultEntry[] memory entries) {
        (subject, ) = _requireOAuthScope(tokenId, SCOPE_VAULT_READ);
        entries = _entries[subject];
    }

    function getEntriesPaginated(
        bytes32 tokenId,
        uint256 offset,
        uint256 limit
    ) external view returns (address subject, EncryptedVaultEntry[] memory page, uint256 total) {
        if (limit == 0 || limit > MAX_PAGE_SIZE) revert OAuthErrors.LimitExceeded("page_size", MAX_PAGE_SIZE);
        (subject, ) = _requireOAuthScope(tokenId, SCOPE_VAULT_READ);
        EncryptedVaultEntry[] storage all = _entries[subject];
        total = all.length;
        if (offset >= total) return (subject, new EncryptedVaultEntry[](0), total);
        uint256 end = offset + limit;
        if (end > total) end = total;
        uint256 size = end - offset;
        page = new EncryptedVaultEntry[](size);
        for (uint256 i = 0; i < size; ) {
            page[i] = all[offset + i];
            unchecked { ++i; }
        }
    }

    function appendEncryptedEntryWithOAuth(
        bytes32 tokenId,
        bytes32 contentHash,
        bytes calldata encryptedPayload
    ) external returns (uint256 entryIndex) {
        (address subject, bytes32 clientId) = _requireOAuthScope(tokenId, SCOPE_VAULT_WRITE);
        return _appendEntry(subject, clientId, contentHash, encryptedPayload);
    }

    function appendEncryptedEntryWithPop(
        PopAssertion calldata pop,
        bytes calldata signature,
        bytes32 contentHash,
        bytes calldata encryptedPayload
    ) external returns (uint256 entryIndex) {
        (address subject, bytes32 clientId) = _requireOAuthPop(
            pop,
            SCOPE_VAULT_WRITE,
            this.appendEncryptedEntryWithPop.selector,
            signature
        );
        return _appendEntry(subject, clientId, contentHash, encryptedPayload);
    }

    function recordServiceMetric(
        bytes32 tokenId,
        string calldata metricName,
        uint256 value
    ) external returns (uint256 metricIndex) {
        (, bytes32 clientId) = _requireOAuthScope(tokenId, SCOPE_SERVICE_METRICS);
        if (bytes(metricName).length == 0 || bytes(metricName).length > 64) {
            revert OAuthErrors.InvalidRequest("invalid_metric_name");
        }
        ServiceMetric memory item = ServiceMetric({
            clientId: clientId,
            metricName: metricName,
            value: value,
            recordedAt: uint64(block.timestamp)
        });
        // AUDIT-SEC-4 FIX: Bounded ring-buffer prevents unbounded storage growth on Zero-Gas network
        if (_metrics.length < MAX_SERVICE_METRICS_HISTORY) {
            metricIndex = _metrics.length;
            _metrics.push(item);
        } else {
            metricIndex = _metricsCursor % MAX_SERVICE_METRICS_HISTORY;
            _metrics[metricIndex] = item;
            _metricsCursor = metricIndex + 1;
        }
        emit ServiceMetricRecorded(clientId, metricName, value, metricIndex);
    }

    function getServiceMetrics() external view returns (ServiceMetric[] memory) {
        return _metrics;
    }

    function getServiceMetricCount() external view returns (uint256) {
        return _metrics.length;
    }

    function getServiceMetricsPaginated(
        uint256 offset,
        uint256 limit
    ) external view returns (ServiceMetric[] memory page, uint256 total) {
        if (limit == 0 || limit > MAX_PAGE_SIZE) revert OAuthErrors.LimitExceeded("page_size", MAX_PAGE_SIZE);
        total = _metrics.length;
        if (offset >= total) return (new ServiceMetric[](0), total);
        uint256 end = offset + limit;
        if (end > total) end = total;
        uint256 size = end - offset;
        page = new ServiceMetric[](size);
        for (uint256 i = 0; i < size; ) {
            page[i] = _metrics[offset + i];
            unchecked { ++i; }
        }
    }

    function _appendEntry(
        address owner,
        bytes32 clientId,
        bytes32 contentHash,
        bytes calldata encryptedPayload
    ) internal returns (uint256 entryIndex) {
        if (contentHash == bytes32(0)) revert OAuthErrors.InvalidRequest("empty_content_hash");
        if (encryptedPayload.length == 0) revert OAuthErrors.InvalidRequest("empty_payload");
        if (encryptedPayload.length > MAX_CIPHERTEXT_BYTES) {
            revert OAuthErrors.LimitExceeded("encrypted_payload", MAX_CIPHERTEXT_BYTES);
        }
        if (_entries[owner].length >= MAX_ENTRIES_PER_OWNER) {
            revert OAuthErrors.LimitExceeded("vault_entries", MAX_ENTRIES_PER_OWNER);
        }

        entryIndex = _entries[owner].length;
        _entries[owner].push(
            EncryptedVaultEntry({
                contentHash: contentHash,
                encryptedPayload: encryptedPayload,
                writtenByClientId: clientId,
                submittedBy: msg.sender,
                createdAt: uint64(block.timestamp)
            })
        );
        emit EncryptedEntryAdded(owner, entryIndex, clientId, contentHash, msg.sender);
    }
}
