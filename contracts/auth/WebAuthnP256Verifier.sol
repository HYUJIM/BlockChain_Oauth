// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {P256} from "@openzeppelin/contracts/utils/cryptography/P256.sol";
import {WebAuthn} from "@openzeppelin/contracts/utils/cryptography/WebAuthn.sol";

/**
 * @title WebAuthnP256Verifier
 * @notice Stateless, immutable WebAuthn Level 2 / FIDO2 secp256r1 (P-256) verifier.
 *         Separating P-256 elliptic-curve arithmetic into a dedicated verifier contract keeps
 *         `OnChainIdentityRegistry` comfortably below the EIP-170 24,576-byte deployment limit
 *         while preserving full OpenZeppelin `WebAuthn.sol` + `P256.sol` security guarantees:
 *         - Automatic RIP-7212 precompile (0x100) with pure-Solidity secp256r1 fallback
 *         - Strict `rpIdHash` anti-phishing domain binding (`authenticatorData[0:32] == expectedRpIdHash`)
 *         - Mandatory `UP=1`, `UV=1` (biometrics/PIN), `BE/BS` consistency, and low-s malleability protection
 */
contract WebAuthnP256Verifier {
    function isValidPublicKey(bytes32 qx, bytes32 qy) external pure returns (bool) {
        return P256.isValidPublicKey(qx, qy);
    }

    function verifyAssertion(
        bytes calldata challenge,
        WebAuthn.WebAuthnAuth calldata auth,
        bytes32 qx,
        bytes32 qy,
        bytes32 expectedRpIdHash
    ) external view returns (bool) {
        if (auth.authenticatorData.length < 37) return false;
        bytes32 actualRpIdHash = bytes32(auth.authenticatorData[0:32]);
        if (actualRpIdHash != expectedRpIdHash) return false;
        return WebAuthn.verify(challenge, auth, qx, qy, true);
    }
}
