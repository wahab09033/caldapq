// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {IPQVerifierAdapter} from "./interfaces/ICaldaPQ.sol";

/**
 * @title PQVerifierAdapter
 * @notice Non-upgradeable, fail-closed adapter for X Layer native post-quantum precompiles.
 *         - ML-DSA-65 (FIPS 204): 0x786C...0100, layout pk(1952) || sig(3309) || msg(32) = 5293 bytes
 *         - SLH-DSA-SHA2-128s (FIPS 205): 0x786C...0101, layout pk(32) || msg(32) || sig(7856) = 7920 bytes
 *         Zero admin keys, zero bypass switches, fail-closed on any length, revert, or return anomaly.
 */
contract PQVerifierAdapter is IPQVerifierAdapter {
    address public constant PRECOMPILE_MLDSA65 =
        0x786C617965720000000000000000000000000100;
    address public constant PRECOMPILE_SLHDSA128S =
        0x786C617965720000000000000000000000000101;

    uint256 public constant MLDSA65_PK_BYTES = 1952;
    uint256 public constant MLDSA65_SIG_BYTES = 3309;
    uint256 public constant SLHDSA128S_PK_BYTES = 32;
    uint256 public constant SLHDSA128S_SIG_BYTES = 7856;
    uint256 public constant MSG_BYTES = 32;

    bytes32 private constant EXPECTED_SUCCESS = bytes32(uint256(1));

    function verifyMlDsa(
        bytes calldata publicKey,
        bytes calldata message,
        bytes calldata signature
    ) external view override returns (bool) {
        if (
            publicKey.length != MLDSA65_PK_BYTES ||
            message.length != MSG_BYTES ||
            signature.length != MLDSA65_SIG_BYTES
        ) {
            return false;
        }
        if (_isAllZero(publicKey)) {
            return false;
        }

        // ADR-001: ML-DSA-65 exact X Layer calldata layout: pk || sig || msg (5293 bytes).
        bytes memory payload = bytes.concat(publicKey, signature, message);
        (bool ok, bytes memory ret) = PRECOMPILE_MLDSA65.staticcall(payload);
        if (!ok || ret.length != 32) {
            return false;
        }
        return abi.decode(ret, (bytes32)) == EXPECTED_SUCCESS;
    }

    function verifySlhDsa(
        bytes calldata publicKey,
        bytes calldata message,
        bytes calldata signature
    ) external view override returns (bool) {
        if (
            publicKey.length != SLHDSA128S_PK_BYTES ||
            message.length != MSG_BYTES ||
            signature.length != SLHDSA128S_SIG_BYTES
        ) {
            return false;
        }
        if (bytes32(publicKey) == bytes32(0)) {
            return false;
        }

        // ADR-001: SLH-DSA-SHA2-128s exact X Layer calldata layout: pk || msg || sig (7920 bytes).
        bytes memory payload = bytes.concat(publicKey, message, signature);
        (bool ok, bytes memory ret) = PRECOMPILE_SLHDSA128S.staticcall(payload);
        if (!ok || ret.length != 32) {
            return false;
        }
        return abi.decode(ret, (bytes32)) == EXPECTED_SUCCESS;
    }

    function _isAllZero(bytes calldata data) private pure returns (bool) {
        uint256 len = data.length;
        for (uint256 i = 0; i < len; ) {
            if (data[i] != 0) {
                return false;
            }
            unchecked {
                ++i;
            }
        }
        return true;
    }
}
