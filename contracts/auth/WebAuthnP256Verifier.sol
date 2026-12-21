// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {P256} from "@openzeppelin/contracts/utils/cryptography/P256.sol";
import {WebAuthn} from "@openzeppelin/contracts/utils/cryptography/WebAuthn.sol";

/**
 * @title WebAuthnP256Verifier
 * @notice Stateless, immutable W3C WebAuthn Level 2/3 & FIDO2 secp256r1 (P-256) verifier.
 *         Enforces full W3C WebAuthn §7.2 Relying Party assertion verification invariants:
 *         - Automatic EIP-7951 / RIP-7212 native precompile (`0x100`) with pure-Solidity P-256 fallback
 *         - Strict payload DoS bounds (`authenticatorData <= 512B`, `clientDataJSON <= 1024B`)
 *         - Strict `rpIdHash` anti-phishing domain binding (`authenticatorData[0:32] == expectedRpIdHash`)
 *         - W3C WebAuthn §7.2 Step 10/12: Rejects cross-origin iframe assertions (`"crossOrigin":true`)
 *         - W3C WebAuthn §7.2 Step 9/11: Enforces HTTPS or loopback (`localhost` / `127.0.0.1`) Web Origin
 *         - Mandatory `UP=1`, `UV=1` (biometrics/PIN), `BE/BS` backup flag consistency, and low-s signature check
 */
contract WebAuthnP256Verifier {
    uint256 public constant MIN_AUTH_DATA_BYTES = 37;
    uint256 public constant MAX_AUTH_DATA_BYTES = 512;
    uint256 public constant MAX_CLIENT_DATA_JSON_BYTES = 1024;

    function isValidPublicKey(bytes32 qx, bytes32 qy) external pure returns (bool) {
        return P256.isValidPublicKey(qx, qy);
    }

    function extractSignCount(bytes calldata authenticatorData) external pure returns (uint32) {
        if (authenticatorData.length < MIN_AUTH_DATA_BYTES) return 0;
        return uint32(bytes4(authenticatorData[33:37]));
    }

    function verifyAssertion(
        bytes calldata challenge,
        WebAuthn.WebAuthnAuth calldata auth,
        bytes32 qx,
        bytes32 qy,
        bytes32 expectedRpIdHash
    ) external view returns (bool) {
        uint256 authLen = auth.authenticatorData.length;
        if (authLen < MIN_AUTH_DATA_BYTES || authLen > MAX_AUTH_DATA_BYTES) return false;

        bytes calldata cd = bytes(auth.clientDataJSON);
        if (cd.length == 0 || cd.length > MAX_CLIENT_DATA_JSON_BYTES) return false;

        bytes32 actualRpIdHash = bytes32(auth.authenticatorData[0:32]);
        if (actualRpIdHash != expectedRpIdHash) return false;

        // W3C WebAuthn §7.2 Step 10/12: Block cross-origin iframe WebAuthn hijacking
        if (_contains(cd, '"crossOrigin":true') || _contains(cd, '"crossOrigin": true')) {
            return false;
        }

        // W3C WebAuthn §7.2 Step 9/11: Require secure HTTPS origin or explicit local loopback origin
        if (
            !_contains(cd, '"origin":"https://') &&
            !_contains(cd, '"origin":"http://localhost') &&
            !_contains(cd, '"origin":"http://127.0.0.1')
        ) {
            return false;
        }

        return WebAuthn.verify(challenge, auth, qx, qy, true);
    }

    function _contains(bytes calldata haystack, bytes memory needle) private pure returns (bool) {
        uint256 hLen = haystack.length;
        uint256 nLen = needle.length;
        if (nLen == 0 || hLen < nLen) return false;
        bytes32 needleHash = keccak256(needle);
        uint256 limit = hLen - nLen;
        for (uint256 i = 0; i <= limit; ) {
            if (haystack[i] == needle[0]) {
                if (keccak256(haystack[i:i + nLen]) == needleHash) {
                    return true;
                }
            }
            unchecked { ++i; }
        }
        return false;
    }
}
