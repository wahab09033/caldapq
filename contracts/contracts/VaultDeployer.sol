// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {CaldaPQVault} from "./CaldaPQVault.sol";

/**
 * @title VaultDeployer
 * @notice Stateless, non-upgradeable deployer contract isolating CaldaPQVault creation bytecode
 *         so CaldaPQFactory remains well below the 24,576-byte EIP-170 Mainnet limit.
 */
contract VaultDeployer {
    function deployVault(
        CaldaPQVault.VaultInitParams memory params
    ) external returns (address) {
        return address(new CaldaPQVault(params));
    }
}
