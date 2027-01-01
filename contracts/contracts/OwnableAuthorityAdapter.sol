// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {
    ICaldaPQRegistry,
    ICaldaPQVaultAuth,
    IOwnable,
    OperationType
} from "./interfaces/ICaldaPQ.sol";

/**
 * @title OwnableAuthorityAdapter
 * @notice Dedicated, immutable, selector-scoped post-quantum authority adapter for Ownable protocols.
 *         ADR-010: Exposes NO arbitrary target.call(bytes) entrypoint. Only explicitly allowlisted
 *         (target, selector) pairs registered via Dual-PQ vault authorization may execute.
 */
contract OwnableAuthorityAdapter {
    struct SelectorPolicy {
        bool allowed;
        bool requireDualAuth;
    }

    ICaldaPQVaultAuth public immutable vault;
    ICaldaPQRegistry public immutable registry;

    mapping(address => bool) public registeredTargets;
    mapping(address => bytes32) public expectedTargetCodeHash;
    mapping(address => mapping(bytes4 => SelectorPolicy)) public allowedSelectors;
    mapping(address => bytes32) public verifiedMigrationEvidence;

    uint256 private _lock = 1;

    error ZeroAddress();
    error TargetHasNoCode();
    error CodeHashMismatch();
    error UnsupportedOwnableTarget();
    error MigrationOwnerMismatch();
    error InvalidOldOwner();
    error InvalidSelectorList();
    error SelectorNotAllowed();
    error AdapterNotCurrentOwner();
    error TargetCallFailed();
    error ReentrancyBlocked();

    event ProtocolTargetRegistered(
        address indexed target,
        bytes32 indexed codeHash,
        uint256 selectorCount
    );

    event OwnableMigrationVerified(
        address indexed target,
        address indexed oldOwner,
        address indexed newOwner,
        bytes32 evidenceHash
    );

    event AllowedOwnableCallExecuted(
        address indexed target,
        bytes4 indexed selector,
        uint256 indexed vaultNonce
    );

    modifier nonReentrant() {
        if (_lock != 1) revert ReentrancyBlocked();
        _lock = 2;
        _;
        _lock = 1;
    }

    constructor(address _vault, address _registry) {
        if (_vault == address(0) || _registry == address(0)) revert ZeroAddress();
        vault = ICaldaPQVaultAuth(_vault);
        registry = ICaldaPQRegistry(_registry);
    }

    /**
     * @notice Read-only inspection of a candidate Ownable target contract.
     */
    function inspect(
        address target
    ) public view returns (bool supported, address currentOwner, bytes32 codeHash) {
        if (target == address(0) || target.code.length == 0) {
            return (false, address(0), bytes32(0));
        }
        codeHash = target.codehash;
        (bool ok, bytes memory ret) = target.staticcall(
            abi.encodeWithSelector(IOwnable.owner.selector)
        );
        if (!ok || ret.length != 32) {
            return (false, address(0), codeHash);
        }
        currentOwner = abi.decode(ret, (address));
        return (true, currentOwner, codeHash);
    }

    /**
     * @notice Allowlist specific function selectors on a target contract behind Dual-PQ vault auth.
     */
    function registerTargetSelectors(
        address target,
        bytes4[] calldata selectors,
        bool[] calldata requireDualAuthFlags,
        bytes32 expectedCodeHash,
        uint64 validAfter,
        uint64 deadline,
        bytes calldata mlDsaPubKey,
        bytes calldata mlDsaSig,
        bytes calldata slhDsaSig
    ) external nonReentrant {
        if (target == address(0)) revert ZeroAddress();
        if (target.code.length == 0) revert TargetHasNoCode();
        if (target.codehash != expectedCodeHash) revert CodeHashMismatch();
        if (selectors.length == 0 || selectors.length != requireDualAuthFlags.length) {
            revert InvalidSelectorList();
        }
        for (uint256 i = 0; i < selectors.length; ) {
            if (selectors[i] == bytes4(0)) revert InvalidSelectorList();
            unchecked {
                ++i;
            }
        }

        bytes32 opHash = keccak256(
            abi.encode(target, expectedCodeHash, selectors, requireDualAuthFlags)
        );
        vault.consumeProtocolAuthorization(
            OperationType.RegisterProtocolTarget,
            target,
            opHash,
            true, // Dual-PQ mandatory
            validAfter,
            deadline,
            mlDsaPubKey,
            mlDsaSig,
            slhDsaSig
        );

        registeredTargets[target] = true;
        expectedTargetCodeHash[target] = expectedCodeHash;
        for (uint256 i = 0; i < selectors.length; ) {
            allowedSelectors[target][selectors[i]] = SelectorPolicy({
                allowed: true,
                requireDualAuth: requireDualAuthFlags[i]
            });
            unchecked {
                ++i;
            }
        }

        emit ProtocolTargetRegistered(target, expectedCodeHash, selectors.length);
    }

    /**
     * @notice Verify onchain that target.owner() has been transferred to this adapter,
     *         bind Dual-PQ vault authorization, emit evidence, and record in CaldaPQRegistry.
     */
    function verifyMigration(
        address target,
        address expectedOldOwner,
        bytes32 expectedCodeHash,
        uint64 validAfter,
        uint64 deadline,
        bytes calldata mlDsaPubKey,
        bytes calldata mlDsaSig,
        bytes calldata slhDsaSig
    ) external nonReentrant returns (bytes32 evidenceHash) {
        if (expectedOldOwner == address(0) || expectedOldOwner == address(this)) {
            revert InvalidOldOwner();
        }
        (bool supported, address currentOwner, bytes32 codeHash) = inspect(target);
        if (!supported) revert UnsupportedOwnableTarget();
        if (codeHash != expectedCodeHash) revert CodeHashMismatch();
        if (currentOwner != address(this)) revert MigrationOwnerMismatch();

        bytes32 opHash = keccak256(
            abi.encode(target, expectedOldOwner, address(this), expectedCodeHash)
        );
        (, uint64 newPolicyVersion) = vault.consumeProtocolAuthorization(
            OperationType.MigrateOwnableTarget,
            target,
            opHash,
            true, // Dual-PQ mandatory
            validAfter,
            deadline,
            mlDsaPubKey,
            mlDsaSig,
            slhDsaSig
        );

        expectedTargetCodeHash[target] = codeHash;
        evidenceHash = keccak256(
            abi.encode(
                block.chainid,
                address(this),
                target,
                expectedOldOwner,
                codeHash,
                block.number
            )
        );
        verifiedMigrationEvidence[target] = evidenceHash;

        emit OwnableMigrationVerified(target, expectedOldOwner, address(this), evidenceHash);
        registry.registerProtocolProtection(
            target,
            address(vault),
            evidenceHash,
            uint32(newPolicyVersion)
        );
    }

    /**
     * @notice Read-only migration verification reading live onchain owner() state.
     */
    function verifyMigrationView(
        address target
    ) external view returns (bool verified, address currentOwner, bytes32 evidenceHash) {
        (bool supported, address ownerNow, bytes32 codeHash) = inspect(target);
        evidenceHash = verifiedMigrationEvidence[target];
        bool codeOk = expectedTargetCodeHash[target] != bytes32(0) &&
            codeHash == expectedTargetCodeHash[target];
        verified = supported && ownerNow == address(this) && evidenceHash != bytes32(0) && codeOk;
        currentOwner = ownerNow;
    }

    /**
     * @notice Execute a strictly allowlisted selector on a migrated Ownable target,
     *         gated by vault PQ authorization. Rejects unregistered selectors and direct EOA bypass.
     */
    function executeAllowedCall(
        address target,
        bytes4 selector,
        bytes calldata encodedArgs,
        uint64 validAfter,
        uint64 deadline,
        bytes calldata mlDsaPubKey,
        bytes calldata mlDsaSig,
        bytes calldata slhDsaSig
    ) external nonReentrant returns (bytes memory returnData) {
        SelectorPolicy memory pol = allowedSelectors[target][selector];
        if (!pol.allowed) revert SelectorNotAllowed();

        (bool supported, address ownerNow, bytes32 codeHash) = inspect(target);
        if (!supported || ownerNow != address(this)) revert AdapterNotCurrentOwner();
        if (codeHash != expectedTargetCodeHash[target]) revert CodeHashMismatch();

        bytes32 opHash = keccak256(abi.encode(target, selector, keccak256(encodedArgs)));
        (uint256 consumedNonce, ) = vault.consumeProtocolAuthorization(
            OperationType.ExecuteOwnableCall,
            target,
            opHash,
            pol.requireDualAuth,
            validAfter,
            deadline,
            mlDsaPubKey,
            mlDsaSig,
            slhDsaSig
        );

        (bool ok, bytes memory ret) = target.call(bytes.concat(selector, encodedArgs));
        if (!ok) revert TargetCallFailed();

        emit AllowedOwnableCallExecuted(target, selector, consumedNonce);
        return ret;
    }
}
