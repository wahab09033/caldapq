// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {OwnableAuthorityAdapter} from "./OwnableAuthorityAdapter.sol";

/**
 * @title AdapterDeployer
 * @notice Stateless, non-upgradeable deployer contract isolating OwnableAuthorityAdapter
 *         creation bytecode from CaldaPQFactory.
 */
contract AdapterDeployer {
    function deployAdapter(
        address vault,
        address registry
    ) external returns (address) {
        return address(new OwnableAuthorityAdapter(vault, registry));
    }
}
