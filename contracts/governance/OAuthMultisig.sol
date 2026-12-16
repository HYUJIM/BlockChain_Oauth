// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

/**
 * @title OAuthMultisig
 * @notice Hardened M-of-N Multisig wallet governing `OAuthTimelock`.
 *         SECURITY:
 *         - Dynamically verifies confirmations against CURRENT `isOwner` set at execution time,
 *           so removing a compromised owner immediately invalidates all of their pending approvals.
 *         - Enforces `MAX_OWNERS = 20` upper bound so dynamic confirmation counting stays O(<=20).
 */
contract OAuthMultisig is ReentrancyGuard {
    uint256 public constant MAX_OWNERS = 20;

    event TransactionSubmitted(
        uint256 indexed txId,
        address indexed submitter,
        address indexed target,
        uint256 value,
        bytes data
    );
    event TransactionConfirmed(uint256 indexed txId, address indexed owner, uint256 validConfirmations);
    event ConfirmationRevoked(uint256 indexed txId, address indexed owner, uint256 validConfirmations);
    event TransactionExecuted(uint256 indexed txId, address indexed executor, bytes returnData);
    event OwnerAdded(address indexed owner);
    event OwnerRemoved(address indexed owner);
    event ThresholdChanged(uint256 newThreshold);

    error NotOwner(address caller);
    error OnlySelf();
    error InvalidOwner(address owner);
    error DuplicateOwner(address owner);
    error MaxOwnersExceeded(uint256 maxAllowed);
    error InvalidThreshold(uint256 threshold, uint256 ownerCount);
    error TxDoesNotExist(uint256 txId);
    error TxAlreadyExecuted(uint256 txId);
    error TxAlreadyConfirmed(uint256 txId, address owner);
    error TxNotConfirmed(uint256 txId, address owner);
    error InsufficientConfirmations(uint256 current, uint256 required);
    error ExecutionFailed(bytes revertData);

    struct Transaction {
        address target;
        bool executed;
        uint256 value;
        bytes data;
    }

    address[] private _owners;
    mapping(address => bool) public isOwner;
    uint256 public threshold;

    Transaction[] private _transactions;
    mapping(uint256 txId => mapping(address owner => bool)) public isConfirmed;

    modifier onlyOwner() {
        if (!isOwner[msg.sender]) revert NotOwner(msg.sender);
        _;
    }

    modifier onlySelf() {
        if (msg.sender != address(this)) revert OnlySelf();
        _;
    }

    constructor(address[] memory initialOwners, uint256 initialThreshold) {
        uint256 len = initialOwners.length;
        if (len == 0 || initialThreshold == 0 || initialThreshold > len) {
            revert InvalidThreshold(initialThreshold, len);
        }
        if (len > MAX_OWNERS) revert MaxOwnersExceeded(MAX_OWNERS);

        for (uint256 i = 0; i < len; ) {
            address owner = initialOwners[i];
            if (owner == address(0)) revert InvalidOwner(owner);
            if (isOwner[owner]) revert DuplicateOwner(owner);
            isOwner[owner] = true;
            _owners.push(owner);
            emit OwnerAdded(owner);
            unchecked { ++i; }
        }
        threshold = initialThreshold;
        emit ThresholdChanged(initialThreshold);
    }

    receive() external payable {}

    function submitTransaction(
        address target,
        uint256 value,
        bytes calldata data
    ) external onlyOwner returns (uint256 txId) {
        if (target == address(0)) revert InvalidOwner(target);
        txId = _transactions.length;
        _transactions.push(
            Transaction({
                target: target,
                executed: false,
                value: value,
                data: data
            })
        );
        isConfirmed[txId][msg.sender] = true;

        emit TransactionSubmitted(txId, msg.sender, target, value, data);
        emit TransactionConfirmed(txId, msg.sender, 1);
    }

    function confirmTransaction(uint256 txId) external onlyOwner {
        _requirePendingTx(txId);
        if (isConfirmed[txId][msg.sender]) revert TxAlreadyConfirmed(txId, msg.sender);

        isConfirmed[txId][msg.sender] = true;
        emit TransactionConfirmed(txId, msg.sender, getValidConfirmationCount(txId));
    }

    function revokeConfirmation(uint256 txId) external onlyOwner {
        _requirePendingTx(txId);
        if (!isConfirmed[txId][msg.sender]) revert TxNotConfirmed(txId, msg.sender);

        isConfirmed[txId][msg.sender] = false;
        emit ConfirmationRevoked(txId, msg.sender, getValidConfirmationCount(txId));
    }

    /**
     * @notice Counts ONLY confirmations belonging to CURRENT active owners before execution.
     */
    function executeTransaction(uint256 txId) external onlyOwner nonReentrant returns (bytes memory returnData) {
        Transaction storage txn = _requirePendingTx(txId);
        uint256 validCount = getValidConfirmationCount(txId);
        if (validCount < threshold) {
            revert InsufficientConfirmations(validCount, threshold);
        }

        // CEI: mark executed BEFORE external call
        txn.executed = true;

        bool success;
        (success, returnData) = txn.target.call{value: txn.value}(txn.data);
        if (!success) revert ExecutionFailed(returnData);

        emit TransactionExecuted(txId, msg.sender, returnData);
    }

    function addOwner(address newOwner, uint256 newThreshold) external onlySelf {
        if (newOwner == address(0)) revert InvalidOwner(newOwner);
        if (isOwner[newOwner]) revert DuplicateOwner(newOwner);
        if (_owners.length >= MAX_OWNERS) revert MaxOwnersExceeded(MAX_OWNERS);
        isOwner[newOwner] = true;
        _owners.push(newOwner);
        emit OwnerAdded(newOwner);
        _setThreshold(newThreshold);
    }

    function removeOwner(address ownerToRemove, uint256 newThreshold) external onlySelf {
        if (!isOwner[ownerToRemove]) revert InvalidOwner(ownerToRemove);
        uint256 len = _owners.length;
        if (len <= 1) revert InvalidThreshold(newThreshold, 0);
        isOwner[ownerToRemove] = false;
        for (uint256 i = 0; i < len; ) {
            if (_owners[i] == ownerToRemove) {
                _owners[i] = _owners[len - 1];
                _owners.pop();
                break;
            }
            unchecked { ++i; }
        }
        emit OwnerRemoved(ownerToRemove);
        _setThreshold(newThreshold);
    }

    function changeThreshold(uint256 newThreshold) external onlySelf {
        _setThreshold(newThreshold);
    }

    function getValidConfirmationCount(uint256 txId) public view returns (uint256 count) {
        if (txId >= _transactions.length) revert TxDoesNotExist(txId);
        uint256 len = _owners.length;
        for (uint256 i = 0; i < len; ) {
            if (isConfirmed[txId][_owners[i]]) {
                unchecked { ++count; }
            }
            unchecked { ++i; }
        }
    }

    function getOwners() external view returns (address[] memory) {
        return _owners;
    }

    function getTransactionCount() external view returns (uint256) {
        return _transactions.length;
    }

    function getTransaction(uint256 txId) external view returns (Transaction memory) {
        if (txId >= _transactions.length) revert TxDoesNotExist(txId);
        return _transactions[txId];
    }

    function _setThreshold(uint256 newThreshold) internal {
        if (newThreshold == 0 || newThreshold > _owners.length) {
            revert InvalidThreshold(newThreshold, _owners.length);
        }
        threshold = newThreshold;
        emit ThresholdChanged(newThreshold);
    }

    function _requirePendingTx(uint256 txId) internal view returns (Transaction storage txn) {
        if (txId >= _transactions.length) revert TxDoesNotExist(txId);
        txn = _transactions[txId];
        if (txn.executed) revert TxAlreadyExecuted(txId);
    }
}
