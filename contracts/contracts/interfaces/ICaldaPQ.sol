// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

interface IPQVerifierAdapter {
    function verifyMlDsa(
        bytes calldata publicKey,
        bytes calldata message,
        bytes calldata signature
    ) external view returns (bool);

    function verifySlhDsa(
        bytes calldata publicKey,
        bytes calldata message,
        bytes calldata signature
    ) external view returns (bool);
}

interface IOwnable {
    function owner() external view returns (address);
}

interface IERC20Minimal {
    function balanceOf(address account) external view returns (uint256);
    function transfer(address to, uint256 value) external returns (bool);
}

enum OperationType {
    WithdrawNative,
    WithdrawToken,
    ChangeAssetPolicy,
    ChangeGuardianConfig,
    ProposeRecovery,
    CancelRecovery,
    ApproveRecovery,
    ExecuteRecovery,
    EmergencyFreeze,
    Unfreeze,
    RotateMlDsaCredential,
    RotateSlhDsaCredential,
    RegisterProtocolTarget,
    MigrateOwnableTarget,
    ExecuteOwnableCall
}

enum VaultState {
    ACTIVE,
    FROZEN,
    RECOVERY_PENDING,
    RECOVERY_EXECUTABLE,
    RECOVERY_COMPLETED
}

enum RecoveryInitiator {
    SlhDsa,
    Guardians
}

enum AttestationType {
    PQCredentialRegistered,
    PQVaultActive,
    ProtocolAuthorityProtected
}

struct AssetPolicy {
    bool enabled;
    uint256 dualApprovalThreshold;
    uint256 perTxLimit;
    uint256 periodLimit;
    uint64 periodDuration;
    bool requireDualApprovalAboveThreshold;
}

struct SpendWindow {
    uint64 windowStart;
    uint256 spent;
}

struct GuardianInput {
    address guardian;
    bytes32 slhDsaPubKey;
}

struct ProtectionRecord {
    bytes32 recordId;
    bytes32 attestationDigest;
    address subject;
    address vault;
    bytes32 mlDsaKeyFingerprint;
    bytes32 slhDsaKeyFingerprint;
    bytes32 evidenceHash;
    AttestationType protectionType;
    uint32 policyVersion;
    uint64 registeredAt;
    bool active;
}

interface ICaldaPQRegistry {
    function registerVault(
        address vault,
        bytes32 mlDsaKeyFingerprint,
        bytes32 slhDsaKeyFingerprint,
        uint32 policyVersion
    ) external returns (bytes32 recordId);

    function onVaultKeyRotated(
        bytes32 newMlDsaKeyFingerprint,
        bytes32 newSlhDsaKeyFingerprint,
        uint32 newPolicyVersion
    ) external returns (bytes32 recordId);

    function registerProtocolProtection(
        address target,
        address vault,
        bytes32 evidenceHash,
        uint32 policyVersion
    ) external returns (bytes32 recordId);
}

interface ICaldaPQVaultAuth {
    function policyVersion() external view returns (uint64);
    function nextOperationNonce() external view returns (uint256);
    function frozen() external view returns (bool);
    function protocolAdapter() external view returns (address);
    function mlDsaPubKeyHash() external view returns (bytes32);
    function slhDsaPubKey() external view returns (bytes32);

    function consumeProtocolAuthorization(
        OperationType opType,
        address target,
        bytes32 operationDataHash,
        bool requireDualAuth,
        uint64 validAfter,
        uint64 deadline,
        bytes calldata mlDsaPubKey,
        bytes calldata mlDsaSig,
        bytes calldata slhDsaSig
    ) external returns (uint256 consumedNonce, uint64 activePolicyVersion);
}
