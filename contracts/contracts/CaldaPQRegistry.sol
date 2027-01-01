// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {
    AttestationType,
    ICaldaPQRegistry,
    ICaldaPQVaultAuth,
    IOwnable,
    ProtectionRecord
} from "./interfaces/ICaldaPQ.sol";

/**
 * @title CaldaPQRegistry
 * @notice Non-upgradeable onchain attestation registry for CaldaPQ credentials, vaults,
 *         and verified Ownable protocol authority migrations on X Layer.
 */
contract CaldaPQRegistry is ICaldaPQRegistry {
    bytes32 public constant REGISTRY_DOMAIN = keccak256("CALDAPQ_REGISTRY");
    uint16 public constant REGISTRY_VERSION = 2;

    address public immutable factory;
    uint256 public recordCount;

    mapping(address => bool) public isRegisteredVault;
    mapping(bytes32 => ProtectionRecord) public records;
    mapping(address => bytes32[]) private _subjectRecordIds;
    mapping(address => bytes32) public activeVaultRecordId;
    mapping(address => bytes32) public activeProtocolRecordId;

    error UnauthorizedFactory();
    error UnauthorizedVault();
    error UnauthorizedAdapter();
    error ZeroAddress();
    error ZeroFingerprint();
    error OwnershipVerificationFailed();

    event ProtectionRecordRegistered(
        bytes32 indexed recordId,
        address indexed subject,
        address indexed vault,
        AttestationType protectionType,
        uint32 policyVersion,
        bytes32 attestationDigest
    );

    event ProtectionRecordSuperseded(
        bytes32 indexed previousRecordId,
        bytes32 indexed newRecordId,
        address indexed subject
    );

    event CredentialRegistered(
        address indexed vault,
        uint8 indexed algorithmId,
        bytes32 indexed fingerprint,
        uint64 policyVersion
    );

    constructor(address _factory) {
        if (_factory == address(0)) revert ZeroAddress();
        factory = _factory;
    }

    /**
     * @notice Self-attest a PQ credential fingerprint for msg.sender.
     *         Per Section 12.3, PQCredentialRegistered never implies asset custody.
     */
    function registerCredential(
        bytes32 mlDsaKeyFingerprint,
        bytes32 slhDsaKeyFingerprint,
        uint32 policyVersion
    ) external returns (bytes32 recordId) {
        if (mlDsaKeyFingerprint == bytes32(0) && slhDsaKeyFingerprint == bytes32(0)) {
            revert ZeroFingerprint();
        }
        recordId = _createRecord(
            msg.sender,
            address(0),
            mlDsaKeyFingerprint,
            slhDsaKeyFingerprint,
            bytes32(0),
            AttestationType.PQCredentialRegistered,
            policyVersion
        );
        if (mlDsaKeyFingerprint != bytes32(0)) {
            emit CredentialRegistered(msg.sender, 1, mlDsaKeyFingerprint, policyVersion);
        }
        if (slhDsaKeyFingerprint != bytes32(0)) {
            emit CredentialRegistered(msg.sender, 2, slhDsaKeyFingerprint, policyVersion);
        }
    }

    function registerVault(
        address vault,
        bytes32 mlDsaKeyFingerprint,
        bytes32 slhDsaKeyFingerprint,
        uint32 policyVersion
    ) external override returns (bytes32 recordId) {
        if (msg.sender != factory) revert UnauthorizedFactory();
        if (vault == address(0)) revert ZeroAddress();
        if (mlDsaKeyFingerprint == bytes32(0) || slhDsaKeyFingerprint == bytes32(0)) {
            revert ZeroFingerprint();
        }

        isRegisteredVault[vault] = true;
        recordId = _createRecord(
            vault,
            vault,
            mlDsaKeyFingerprint,
            slhDsaKeyFingerprint,
            bytes32(0),
            AttestationType.PQVaultActive,
            policyVersion
        );
        activeVaultRecordId[vault] = recordId;

        emit CredentialRegistered(vault, 1, mlDsaKeyFingerprint, policyVersion);
        emit CredentialRegistered(vault, 2, slhDsaKeyFingerprint, policyVersion);
    }

    function onVaultKeyRotated(
        bytes32 newMlDsaKeyFingerprint,
        bytes32 newSlhDsaKeyFingerprint,
        uint32 newPolicyVersion
    ) external override returns (bytes32 recordId) {
        if (!isRegisteredVault[msg.sender]) revert UnauthorizedVault();
        if (newMlDsaKeyFingerprint == bytes32(0) || newSlhDsaKeyFingerprint == bytes32(0)) {
            revert ZeroFingerprint();
        }

        bytes32 prevId = activeVaultRecordId[msg.sender];
        if (prevId != bytes32(0)) {
            records[prevId].active = false;
        }

        recordId = _createRecord(
            msg.sender,
            msg.sender,
            newMlDsaKeyFingerprint,
            newSlhDsaKeyFingerprint,
            bytes32(0),
            AttestationType.PQVaultActive,
            newPolicyVersion
        );
        activeVaultRecordId[msg.sender] = recordId;

        if (prevId != bytes32(0)) {
            emit ProtectionRecordSuperseded(prevId, recordId, msg.sender);
        }
        emit CredentialRegistered(msg.sender, 1, newMlDsaKeyFingerprint, newPolicyVersion);
        emit CredentialRegistered(msg.sender, 2, newSlhDsaKeyFingerprint, newPolicyVersion);
    }

    function registerProtocolProtection(
        address target,
        address vault,
        bytes32 evidenceHash,
        uint32 policyVersion
    ) external override returns (bytes32 recordId) {
        if (target == address(0) || vault == address(0)) revert ZeroAddress();
        if (!isRegisteredVault[vault]) revert UnauthorizedVault();
        if (ICaldaPQVaultAuth(vault).protocolAdapter() != msg.sender) {
            revert UnauthorizedAdapter();
        }
        if (target.code.length == 0) revert OwnershipVerificationFailed();

        // Defense-in-depth independent read-back: confirm target.owner() == adapter.
        (bool ok, bytes memory ret) = target.staticcall(
            abi.encodeWithSelector(IOwnable.owner.selector)
        );
        if (!ok || ret.length != 32 || abi.decode(ret, (address)) != msg.sender) {
            revert OwnershipVerificationFailed();
        }

        bytes32 prevId = activeProtocolRecordId[target];
        if (prevId != bytes32(0)) {
            records[prevId].active = false;
        }

        ICaldaPQVaultAuth v = ICaldaPQVaultAuth(vault);
        bytes32 mlFp = v.mlDsaPubKeyHash();
        bytes32 slhFp = keccak256(abi.encodePacked(v.slhDsaPubKey()));

        recordId = _createRecord(
            target,
            vault,
            mlFp,
            slhFp,
            evidenceHash,
            AttestationType.ProtocolAuthorityProtected,
            policyVersion
        );
        activeProtocolRecordId[target] = recordId;

        if (prevId != bytes32(0)) {
            emit ProtectionRecordSuperseded(prevId, recordId, target);
        }
    }

    function getSubjectRecordIds(address subject) external view returns (bytes32[] memory) {
        return _subjectRecordIds[subject];
    }

    function getRecord(bytes32 recordId) external view returns (ProtectionRecord memory) {
        return records[recordId];
    }

    function _createRecord(
        address subject,
        address vault,
        bytes32 mlDsaKeyFingerprint,
        bytes32 slhDsaKeyFingerprint,
        bytes32 evidenceHash,
        AttestationType protectionType,
        uint32 policyVersion
    ) private returns (bytes32 recordId) {
        uint256 seq = ++recordCount;
        bytes32 digest = keccak256(
            abi.encode(
                REGISTRY_DOMAIN,
                REGISTRY_VERSION,
                block.chainid,
                address(this),
                subject,
                vault,
                mlDsaKeyFingerprint,
                slhDsaKeyFingerprint,
                uint8(protectionType),
                policyVersion,
                evidenceHash
            )
        );
        recordId = keccak256(abi.encode(digest, seq, block.timestamp));

        records[recordId] = ProtectionRecord({
            recordId: recordId,
            attestationDigest: digest,
            subject: subject,
            vault: vault,
            mlDsaKeyFingerprint: mlDsaKeyFingerprint,
            slhDsaKeyFingerprint: slhDsaKeyFingerprint,
            evidenceHash: evidenceHash,
            protectionType: protectionType,
            policyVersion: policyVersion,
            registeredAt: uint64(block.timestamp),
            active: true
        });
        _subjectRecordIds[subject].push(recordId);

        emit ProtectionRecordRegistered(
            recordId,
            subject,
            vault,
            protectionType,
            policyVersion,
            digest
        );
    }
}
