// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {
    AssetPolicy,
    GuardianInput,
    IPQVerifierAdapter
} from "./interfaces/ICaldaPQ.sol";
import {CaldaPQRegistry} from "./CaldaPQRegistry.sol";
import {CaldaPQVault} from "./CaldaPQVault.sol";
import {VaultDeployer} from "./VaultDeployer.sol";
import {AdapterDeployer} from "./AdapterDeployer.sol";

/**
 * @title CaldaPQFactory
 * @notice Non-upgradeable factory deploying immutable CaldaPQVault instances + dedicated
 *         OwnableAuthorityAdapters and registering them atomically in CaldaPQRegistry.
 *         Zero admin powers over deployed vaults after creation.
 */
contract CaldaPQFactory {
    bytes32 public constant INIT_DOMAIN = keccak256("CALDAPQ_VAULT_INIT");
    uint16 public constant INIT_VERSION = 2;

    IPQVerifierAdapter public immutable verifier;
    CaldaPQRegistry public immutable registry;
    VaultDeployer public immutable vaultDeployer;
    AdapterDeployer public immutable adapterDeployer;

    uint256 public vaultCount;
    mapping(uint256 => address) public vaultById;
    mapping(address => address) public adapterByVault;
    mapping(address => address[]) private _vaultsByCreator;

    error ZeroAddress();
    error InvalidInitialMlDsaCredential();
    error InvalidInitialSlhDsaCredential();

    event VaultCreated(
        address indexed creator,
        address indexed vault,
        uint256 indexed vaultId,
        address adapter
    );

    struct CreateVaultParams {
        bytes mlDsaPubKey;
        bytes32 slhDsaPubKey;
        bytes32 initSalt;
        bytes mlDsaProofSig;
        bytes slhDsaProofSig;
        AssetPolicy nativePolicy;
        bool enableGuardians;
        uint16 guardianThreshold;
        GuardianInput[] guardians;
        uint64 recoveryDelay;
        uint64 challengePeriod;
        uint64 executionWindow;
    }

    constructor(address _verifier, address _vaultDeployer, address _adapterDeployer) {
        if (
            _verifier == address(0) ||
            _vaultDeployer == address(0) ||
            _adapterDeployer == address(0)
        ) {
            revert ZeroAddress();
        }
        verifier = IPQVerifierAdapter(_verifier);
        vaultDeployer = VaultDeployer(_vaultDeployer);
        adapterDeployer = AdapterDeployer(_adapterDeployer);
        registry = new CaldaPQRegistry(address(this));
    }

    function computeInitDigest(
        bytes32 mlDsaPubKeyHash,
        bytes32 slhDsaPubKey,
        bytes32 initSalt
    ) public view returns (bytes32) {
        return
            keccak256(
                abi.encode(
                    INIT_DOMAIN,
                    INIT_VERSION,
                    block.chainid,
                    address(this),
                    mlDsaPubKeyHash,
                    slhDsaPubKey,
                    initSalt
                )
            );
    }

    function createVault(
        CreateVaultParams calldata params
    ) external returns (address vaultAddr, address adapterAddr, uint256 id) {
        if (params.mlDsaPubKey.length != 1952) revert InvalidInitialMlDsaCredential();
        if (params.slhDsaPubKey == bytes32(0)) revert InvalidInitialSlhDsaCredential();

        bytes32 mlHash = keccak256(params.mlDsaPubKey);
        bytes32 initDigest = computeInitDigest(mlHash, params.slhDsaPubKey, params.initSalt);

        // Verify proof-of-possession against live X Layer precompiles before deploying vault.
        if (
            !verifier.verifyMlDsa(
                params.mlDsaPubKey,
                abi.encodePacked(initDigest),
                params.mlDsaProofSig
            )
        ) {
            revert InvalidInitialMlDsaCredential();
        }
        if (
            !verifier.verifySlhDsa(
                abi.encodePacked(params.slhDsaPubKey),
                abi.encodePacked(initDigest),
                params.slhDsaProofSig
            )
        ) {
            revert InvalidInitialSlhDsaCredential();
        }

        id = ++vaultCount;

        CaldaPQVault.VaultInitParams memory vParams = CaldaPQVault.VaultInitParams({
            verifier: address(verifier),
            registry: address(registry),
            factory: address(this),
            vaultId: id,
            mlDsaPubKeyHash: mlHash,
            slhDsaPubKey: params.slhDsaPubKey,
            nativePolicy: params.nativePolicy,
            enableGuardians: params.enableGuardians,
            guardianThreshold: params.guardianThreshold,
            guardians: params.guardians,
            recoveryDelay: params.recoveryDelay,
            challengePeriod: params.challengePeriod,
            executionWindow: params.executionWindow
        });

        vaultAddr = vaultDeployer.deployVault(vParams);
        adapterAddr = adapterDeployer.deployAdapter(vaultAddr, address(registry));
        CaldaPQVault(payable(vaultAddr)).bindProtocolAdapter(adapterAddr);

        vaultById[id] = vaultAddr;
        adapterByVault[vaultAddr] = adapterAddr;
        _vaultsByCreator[msg.sender].push(vaultAddr);

        registry.registerVault(
            vaultAddr,
            mlHash,
            keccak256(abi.encodePacked(params.slhDsaPubKey)),
            1
        );

        emit VaultCreated(msg.sender, vaultAddr, id, adapterAddr);
    }

    function getVaultsByCreator(address creator) external view returns (address[] memory) {
        return _vaultsByCreator[creator];
    }
}
