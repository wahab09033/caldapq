// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {
    AssetPolicy,
    GuardianInput,
    ICaldaPQRegistry,
    ICaldaPQVaultAuth,
    IERC20Minimal,
    IPQVerifierAdapter,
    OperationType,
    RecoveryInitiator,
    SpendWindow,
    VaultState
} from "./interfaces/ICaldaPQ.sol";

/**
 * @title CaldaPQVault
 * @notice Non-upgradeable post-quantum treasury vault on X Layer.
 *         - Zero EOA owner bypass, zero upgrade proxy, zero delegatecall, zero arbitrary call.
 *         - Stores 1-slot keccak256(mlDsaPubKey) and 1-slot raw 32-byte slhDsaPubKey.
 *         - Enforces canonical 13-field envelope, monotonic nonce, policyVersion, bucketed rolling
 *           per-asset limits, fail-closed freeze, and optional snapshotted PQ guardian recovery.
 */
contract CaldaPQVault is ICaldaPQVaultAuth {
    bytes32 public constant PROTOCOL_DOMAIN = keccak256("CALDAPQ");
    uint16 public constant PROTOCOL_VERSION = 2;

    // ADR-002: Canonical native OKB sentinel. Zero address is rejected on asset operations.
    address public constant NATIVE_OKB = 0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE;

    // ADR-005: Immutable recovery bounds.
    uint64 public constant MIN_RECOVERY_DELAY = 1 hours;
    uint64 public constant MAX_RECOVERY_DELAY = 30 days;
    uint64 public constant MIN_CHALLENGE_PERIOD = 30 minutes;
    uint64 public constant MIN_EXECUTION_WINDOW = 1 hours;
    uint64 public constant MAX_EXECUTION_WINDOW = 30 days;
    uint256 public constant MAX_GUARDIANS = 15;

    IPQVerifierAdapter public immutable verifier;
    ICaldaPQRegistry public immutable registry;
    address public immutable factory;
    uint256 public immutable vaultId;

    bool public immutable initialized;
    address public override protocolAdapter;

    bytes32 public override mlDsaPubKeyHash;
    bytes32 public override slhDsaPubKey;
    uint64 public override policyVersion;
    uint256 public override nextOperationNonce;

    bool public override frozen;
    VaultState private _vaultState;

    mapping(address => AssetPolicy) public assetPolicies;
    mapping(address => SpendWindow) public spendWindows;

    // Guardian configuration (optional; ADR-003 & ADR-006)
    bool public guardiansEnabled;
    uint16 public guardianThreshold;
    uint64 public recoveryDelay;
    uint64 public challengePeriod;
    uint64 public executionWindow;
    address[] private _guardians;
    mapping(address => bytes32) public guardianSlhPubKey;

    // Recovery proposals (ADR-003..006)
    struct RecoveryProposal {
        bytes32 proposalId;
        uint256 proposalNonce;
        bytes32 newMlDsaPubKeyHash;
        bytes32 newSlhDsaPubKey;
        bytes32 reasonHash;
        uint64 proposedAt;
        uint64 challengeEndsAt;
        uint64 executableAt;
        uint64 expiresAt;
        uint64 snapshotPolicyVersion;
        uint16 snapshotThreshold;
        uint16 approvalCount;
        RecoveryInitiator initiator;
        bool cancelled;
        bool executed;
    }

    uint256 public proposalCounter;
    bytes32 public activeProposalId;
    mapping(bytes32 => RecoveryProposal) public recoveryProposals;
    mapping(bytes32 => mapping(address => bytes32)) public proposalGuardianSnapshot;
    mapping(bytes32 => mapping(address => bool)) public proposalGuardianApproved;

    uint256 private _lock = 1;

    error ZeroAddress();
    error NotFactory();
    error AdapterAlreadyBound();
    error UnauthorizedAdapter();
    error ReentrancyBlocked();
    error VaultFrozen();
    error VaultNotFrozen();
    error ActiveRecoveryBlocksAction();
    error InvalidAssetSentinel();
    error InvalidRecipient();
    error InvalidAmount();
    error AssetNotEnabled();
    error InvalidAssetPolicy();
    error AuthNotYetValid();
    error AuthExpired();
    error InvalidMlDsaKeyHash();
    error InvalidMlDsaSignature();
    error InvalidSlhDsaSignature();
    error ExceedsPerTxLimit();
    error ExceedsPeriodLimit();
    error NativeTransferFailed();
    error TokenNotContract();
    error TokenTransferFailed();
    error FeeOrRebaseTokenRejected();
    error GuardiansDisabled();
    error InvalidGuardianConfig();
    error InvalidRecoveryBounds();
    error RecoveryAlreadyActive();
    error NoActiveRecovery();
    error ProposalNotActive();
    error NotSnapshotGuardian();
    error DuplicateGuardianApproval();
    error RecoveryNotReady();
    error RecoveryExpired();
    error RecoveryAlreadyFinalized();
    error ChallengePeriodEnded();
    error InsufficientApprovals();
    error InvalidNewCredential();
    error UnchangedCredentials();

    event NativeDeposited(address indexed sender, uint256 amount);
    event ProtocolAdapterBound(address indexed adapter);
    event WithdrawalExecuted(
        address indexed vault,
        address indexed asset,
        address indexed recipient,
        uint256 amount,
        uint256 nonce
    );
    event AssetPolicyUpdated(
        address indexed vault,
        address indexed asset,
        uint64 policyVersion
    );
    event GuardianConfigUpdated(
        address indexed vault,
        bool enabled,
        uint16 threshold,
        uint256 guardianCount,
        uint64 policyVersion
    );
    event EmergencyFreezeActivated(address indexed vault, bytes32 reasonHash);
    event EmergencyFreezeCleared(address indexed vault, bytes32 recoveryProposalId);
    event RecoveryProposed(
        address indexed vault,
        bytes32 indexed proposalId,
        uint64 executableAt,
        uint64 expiresAt
    );
    event GuardianApproved(
        address indexed vault,
        bytes32 indexed proposalId,
        address indexed guardian
    );
    event RecoveryCancelled(address indexed vault, bytes32 indexed proposalId);
    event RecoveryExecuted(
        address indexed vault,
        bytes32 indexed proposalId,
        uint64 newPolicyVersion
    );
    event CredentialRotated(
        address indexed vault,
        uint8 indexed algorithmId,
        bytes32 indexed newFingerprint,
        uint64 newPolicyVersion
    );

    modifier nonReentrant() {
        if (_lock != 1) revert ReentrancyBlocked();
        _lock = 2;
        _;
        _lock = 1;
    }

    struct VaultInitParams {
        address verifier;
        address registry;
        address factory;
        uint256 vaultId;
        bytes32 mlDsaPubKeyHash;
        bytes32 slhDsaPubKey;
        AssetPolicy nativePolicy;
        bool enableGuardians;
        uint16 guardianThreshold;
        GuardianInput[] guardians;
        uint64 recoveryDelay;
        uint64 challengePeriod;
        uint64 executionWindow;
    }

    constructor(VaultInitParams memory params) {
        if (
            params.verifier == address(0) ||
            params.registry == address(0) ||
            params.factory == address(0)
        ) {
            revert ZeroAddress();
        }
        if (params.mlDsaPubKeyHash == bytes32(0) || params.slhDsaPubKey == bytes32(0)) {
            revert InvalidNewCredential();
        }
        _validateAssetPolicy(params.nativePolicy);
        _validateRecoveryBounds(
            params.recoveryDelay,
            params.challengePeriod,
            params.executionWindow
        );

        verifier = IPQVerifierAdapter(params.verifier);
        registry = ICaldaPQRegistry(params.registry);
        factory = params.factory;
        vaultId = params.vaultId;

        mlDsaPubKeyHash = params.mlDsaPubKeyHash;
        slhDsaPubKey = params.slhDsaPubKey;
        policyVersion = 1;
        _vaultState = VaultState.ACTIVE;
        assetPolicies[NATIVE_OKB] = params.nativePolicy;

        recoveryDelay = params.recoveryDelay;
        challengePeriod = params.challengePeriod;
        executionWindow = params.executionWindow;
        _setGuardians(params.enableGuardians, params.guardianThreshold, params.guardians);

        initialized = true;
    }

    /// @notice Deposits of native OKB are always allowed, including while frozen (Section 8.2).
    receive() external payable {
        emit NativeDeposited(msg.sender, msg.value);
    }

    /// @notice One-time immutable binding of the dedicated OwnableAuthorityAdapter by the factory.
    function bindProtocolAdapter(address adapter) external {
        if (msg.sender != factory) revert NotFactory();
        if (protocolAdapter != address(0)) revert AdapterAlreadyBound();
        if (adapter == address(0)) revert ZeroAddress();
        protocolAdapter = adapter;
        emit ProtocolAdapterBound(adapter);
    }

    function getGuardians() external view returns (address[] memory) {
        return _guardians;
    }

    function vaultState() external view returns (VaultState) {
        if (activeProposalId != bytes32(0)) {
            RecoveryProposal storage p = recoveryProposals[activeProposalId];
            if (!p.cancelled && !p.executed) {
                if (block.timestamp > p.expiresAt) {
                    return frozen ? VaultState.FROZEN : VaultState.ACTIVE;
                }
                if (
                    block.timestamp >= p.executableAt &&
                    p.approvalCount >= p.snapshotThreshold
                ) {
                    return VaultState.RECOVERY_EXECUTABLE;
                }
                return VaultState.RECOVERY_PENDING;
            }
        }
        return _vaultState;
    }

    function computeAuthorizationDigest(
        OperationType opType,
        address asset,
        address recipient,
        uint256 amount,
        bytes32 operationDataHash,
        uint256 nonce,
        uint64 policyVer,
        uint64 validAfter,
        uint64 deadline
    ) public view returns (bytes32) {
        return
            keccak256(
                abi.encode(
                    PROTOCOL_DOMAIN,
                    PROTOCOL_VERSION,
                    block.chainid,
                    address(this),
                    uint8(opType),
                    asset,
                    recipient,
                    amount,
                    operationDataHash,
                    nonce,
                    policyVer,
                    validAfter,
                    deadline
                )
            );
    }

    // -------------------------------------------------------------------------
    // Asset Withdrawals (Section 5.4 & Section 7)
    // -------------------------------------------------------------------------

    function withdrawNative(
        address recipient,
        uint256 amount,
        uint64 validAfter,
        uint64 deadline,
        bytes calldata mlDsaPubKey,
        bytes calldata mlDsaSig,
        bytes calldata slhDsaSig
    ) external nonReentrant {
        _requireActiveOperationalState();
        if (recipient == address(0)) revert InvalidRecipient();
        if (amount == 0) revert InvalidAmount();
        _checkTimeBounds(validAfter, deadline);

        AssetPolicy storage policy = assetPolicies[NATIVE_OKB];
        if (!policy.enabled) revert AssetNotEnabled();

        uint256 nonce = nextOperationNonce;
        bytes32 digest = computeAuthorizationDigest(
            OperationType.WithdrawNative,
            NATIVE_OKB,
            recipient,
            amount,
            bytes32(0),
            nonce,
            policyVersion,
            validAfter,
            deadline
        );

        _verifyMlDsa(mlDsaPubKey, digest, mlDsaSig);
        if (
            policy.requireDualApprovalAboveThreshold &&
            amount > policy.dualApprovalThreshold
        ) {
            _verifySlhDsa(slhDsaPubKey, digest, slhDsaSig);
        }

        // Effects strictly before interaction (CEI)
        _checkAndRecordSpend(NATIVE_OKB, policy, amount);
        nextOperationNonce = nonce + 1;

        (bool sent, ) = payable(recipient).call{value: amount}("");
        if (!sent) revert NativeTransferFailed();

        emit WithdrawalExecuted(address(this), NATIVE_OKB, recipient, amount, nonce);
    }

    function withdrawToken(
        address token,
        address recipient,
        uint256 amount,
        uint64 validAfter,
        uint64 deadline,
        bytes calldata mlDsaPubKey,
        bytes calldata mlDsaSig,
        bytes calldata slhDsaSig
    ) external nonReentrant {
        _requireActiveOperationalState();
        if (token == address(0) || token == NATIVE_OKB) revert InvalidAssetSentinel();
        if (token.code.length == 0) revert TokenNotContract();
        if (recipient == address(0)) revert InvalidRecipient();
        if (amount == 0) revert InvalidAmount();
        _checkTimeBounds(validAfter, deadline);

        AssetPolicy storage policy = assetPolicies[token];
        if (!policy.enabled) revert AssetNotEnabled();

        uint256 nonce = nextOperationNonce;
        bytes32 digest = computeAuthorizationDigest(
            OperationType.WithdrawToken,
            token,
            recipient,
            amount,
            bytes32(0),
            nonce,
            policyVersion,
            validAfter,
            deadline
        );

        _verifyMlDsa(mlDsaPubKey, digest, mlDsaSig);
        if (
            policy.requireDualApprovalAboveThreshold &&
            amount > policy.dualApprovalThreshold
        ) {
            _verifySlhDsa(slhDsaPubKey, digest, slhDsaSig);
        }

        // Effects strictly before interaction (CEI)
        _checkAndRecordSpend(token, policy, amount);
        nextOperationNonce = nonce + 1;

        IERC20Minimal erc20 = IERC20Minimal(token);
        uint256 vaultBefore = erc20.balanceOf(address(this));
        uint256 recipientBefore = erc20.balanceOf(recipient);

        (bool ok, bytes memory ret) = token.call(
            abi.encodeWithSelector(IERC20Minimal.transfer.selector, recipient, amount)
        );
        if (!ok) revert TokenTransferFailed();
        if (ret.length != 0) {
            if (ret.length != 32 || !abi.decode(ret, (bool))) {
                revert TokenTransferFailed();
            }
        }

        uint256 vaultAfter = erc20.balanceOf(address(this));
        uint256 recipientAfter = erc20.balanceOf(recipient);
        if (recipient == address(this)) {
            if (vaultAfter != vaultBefore) revert FeeOrRebaseTokenRejected();
        } else {
            if (
                vaultBefore < amount ||
                vaultBefore - vaultAfter != amount ||
                recipientAfter < recipientBefore ||
                recipientAfter - recipientBefore != amount
            ) {
                revert FeeOrRebaseTokenRejected();
            }
        }

        emit WithdrawalExecuted(address(this), token, recipient, amount, nonce);
    }

    // -------------------------------------------------------------------------
    // Policy & Guardian Configuration (Dual-PQ Mandatory)
    // -------------------------------------------------------------------------

    function changeAssetPolicy(
        address asset,
        AssetPolicy calldata newPolicy,
        uint64 validAfter,
        uint64 deadline,
        bytes calldata mlDsaPubKey,
        bytes calldata mlDsaSig,
        bytes calldata slhDsaSig
    ) external nonReentrant {
        _requireActiveOperationalState();
        if (asset == address(0)) revert InvalidAssetSentinel();
        _validateAssetPolicy(newPolicy);
        _checkTimeBounds(validAfter, deadline);

        bytes32 opHash = keccak256(abi.encode(newPolicy));
        uint256 nonce = nextOperationNonce;
        bytes32 digest = computeAuthorizationDigest(
            OperationType.ChangeAssetPolicy,
            asset,
            address(0),
            0,
            opHash,
            nonce,
            policyVersion,
            validAfter,
            deadline
        );

        _verifyMlDsa(mlDsaPubKey, digest, mlDsaSig);
        _verifySlhDsa(slhDsaPubKey, digest, slhDsaSig);

        assetPolicies[asset] = newPolicy;
        nextOperationNonce = nonce + 1;
        uint64 newVer = policyVersion + 1;
        policyVersion = newVer;

        emit AssetPolicyUpdated(address(this), asset, newVer);
    }

    function changeGuardianConfig(
        bool enableGuardians,
        uint16 newThreshold,
        GuardianInput[] calldata newGuardians,
        uint64 newRecoveryDelay,
        uint64 newChallengePeriod,
        uint64 newExecutionWindow,
        uint64 validAfter,
        uint64 deadline,
        bytes calldata mlDsaPubKey,
        bytes calldata mlDsaSig,
        bytes calldata slhDsaSig
    ) external nonReentrant {
        _requireActiveOperationalState();
        _validateRecoveryBounds(newRecoveryDelay, newChallengePeriod, newExecutionWindow);
        _checkTimeBounds(validAfter, deadline);

        bytes32 opHash = keccak256(
            abi.encode(
                enableGuardians,
                newThreshold,
                newGuardians,
                newRecoveryDelay,
                newChallengePeriod,
                newExecutionWindow
            )
        );
        uint256 nonce = nextOperationNonce;
        bytes32 digest = computeAuthorizationDigest(
            OperationType.ChangeGuardianConfig,
            address(0),
            address(0),
            0,
            opHash,
            nonce,
            policyVersion,
            validAfter,
            deadline
        );

        _verifyMlDsa(mlDsaPubKey, digest, mlDsaSig);
        _verifySlhDsa(slhDsaPubKey, digest, slhDsaSig);

        recoveryDelay = newRecoveryDelay;
        challengePeriod = newChallengePeriod;
        executionWindow = newExecutionWindow;
        _setGuardians(enableGuardians, newThreshold, newGuardians);

        nextOperationNonce = nonce + 1;
        uint64 newVer = policyVersion + 1;
        policyVersion = newVer;

        emit GuardianConfigUpdated(
            address(this),
            enableGuardians,
            newThreshold,
            newGuardians.length,
            newVer
        );
    }

    // -------------------------------------------------------------------------
    // Emergency Freeze & Explicit Unfreeze (Section 8)
    // -------------------------------------------------------------------------

    function emergencyFreeze(
        bytes32 reasonHash,
        uint64 validAfter,
        uint64 deadline,
        bytes calldata slhDsaSig
    ) external nonReentrant {
        _checkTimeBounds(validAfter, deadline);

        uint256 nonce = nextOperationNonce;
        bytes32 digest = computeAuthorizationDigest(
            OperationType.EmergencyFreeze,
            address(0),
            address(0),
            0,
            reasonHash,
            nonce,
            policyVersion,
            validAfter,
            deadline
        );

        _verifySlhDsa(slhDsaPubKey, digest, slhDsaSig);

        frozen = true;
        if (!_hasLiveRecoveryProposal()) {
            _vaultState = VaultState.FROZEN;
        }
        nextOperationNonce = nonce + 1;

        emit EmergencyFreezeActivated(address(this), reasonHash);
    }

    function unfreeze(
        bytes32 recoveryProposalId,
        uint64 validAfter,
        uint64 deadline,
        bytes calldata slhDsaSig
    ) external nonReentrant {
        if (!frozen) revert VaultNotFrozen();
        if (_hasLiveRecoveryProposal()) revert ActiveRecoveryBlocksAction();
        _checkTimeBounds(validAfter, deadline);

        uint256 nonce = nextOperationNonce;
        bytes32 digest = computeAuthorizationDigest(
            OperationType.Unfreeze,
            address(0),
            address(0),
            0,
            recoveryProposalId,
            nonce,
            policyVersion,
            validAfter,
            deadline
        );

        _verifySlhDsa(slhDsaPubKey, digest, slhDsaSig);

        frozen = false;
        _vaultState = VaultState.ACTIVE;
        nextOperationNonce = nonce + 1;
        policyVersion += 1;

        emit EmergencyFreezeCleared(address(this), recoveryProposalId);
    }

    // -------------------------------------------------------------------------
    // Controlled Credential Rotation (Section 6.2 & 9.7)
    // -------------------------------------------------------------------------

    function rotateMlDsaCredential(
        bytes calldata newMlDsaPubKey,
        uint64 validAfter,
        uint64 deadline,
        bytes calldata slhDsaSig,
        bytes calldata newMlDsaProofSig
    ) external nonReentrant {
        if (_hasLiveRecoveryProposal()) revert ActiveRecoveryBlocksAction();
        _checkTimeBounds(validAfter, deadline);
        if (newMlDsaPubKey.length != 1952) revert InvalidNewCredential();

        bytes32 newHash = keccak256(newMlDsaPubKey);
        if (newHash == bytes32(0) || newHash == mlDsaPubKeyHash) {
            revert InvalidNewCredential();
        }

        uint256 nonce = nextOperationNonce;
        bytes32 digest = computeAuthorizationDigest(
            OperationType.RotateMlDsaCredential,
            address(0),
            address(0),
            0,
            newHash,
            nonce,
            policyVersion,
            validAfter,
            deadline
        );

        // Authorized by cold SLH-DSA + proof-of-possession from NEW ML-DSA key.
        _verifySlhDsa(slhDsaPubKey, digest, slhDsaSig);
        if (!verifier.verifyMlDsa(newMlDsaPubKey, abi.encodePacked(digest), newMlDsaProofSig)) {
            revert InvalidNewCredential();
        }

        mlDsaPubKeyHash = newHash;
        nextOperationNonce = nonce + 1;
        uint64 newVer = policyVersion + 1;
        policyVersion = newVer;

        registry.onVaultKeyRotated(
            newHash,
            keccak256(abi.encodePacked(slhDsaPubKey)),
            uint32(newVer)
        );
        emit CredentialRotated(address(this), 1, newHash, newVer);
    }

    function rotateSlhDsaCredential(
        bytes32 newSlhDsaPubKey,
        uint64 validAfter,
        uint64 deadline,
        bytes calldata mlDsaPubKey,
        bytes calldata mlDsaSig,
        bytes calldata oldSlhDsaSig,
        bytes calldata newSlhDsaProofSig
    ) external nonReentrant {
        _requireActiveOperationalState();
        _checkTimeBounds(validAfter, deadline);
        if (newSlhDsaPubKey == bytes32(0) || newSlhDsaPubKey == slhDsaPubKey) {
            revert InvalidNewCredential();
        }

        uint256 nonce = nextOperationNonce;
        bytes32 digest = computeAuthorizationDigest(
            OperationType.RotateSlhDsaCredential,
            address(0),
            address(0),
            0,
            newSlhDsaPubKey,
            nonce,
            policyVersion,
            validAfter,
            deadline
        );

        _verifyMlDsa(mlDsaPubKey, digest, mlDsaSig);
        _verifySlhDsa(slhDsaPubKey, digest, oldSlhDsaSig);
        if (
            !verifier.verifySlhDsa(
                abi.encodePacked(newSlhDsaPubKey),
                abi.encodePacked(digest),
                newSlhDsaProofSig
            )
        ) {
            revert InvalidNewCredential();
        }

        slhDsaPubKey = newSlhDsaPubKey;
        nextOperationNonce = nonce + 1;
        uint64 newVer = policyVersion + 1;
        policyVersion = newVer;

        bytes32 slhFp = keccak256(abi.encodePacked(newSlhDsaPubKey));
        registry.onVaultKeyRotated(mlDsaPubKeyHash, slhFp, uint32(newVer));
        emit CredentialRotated(address(this), 2, slhFp, newVer);
    }

    // -------------------------------------------------------------------------
    // Recovery State Machine (Section 9 & ADR-003..006)
    // -------------------------------------------------------------------------

    function proposeRecoveryBySlh(
        bytes32 newMlDsaPubKeyHash,
        bytes32 newSlhDsaPubKey,
        bytes32 reasonHash,
        uint64 validAfter,
        uint64 deadline,
        bytes calldata slhDsaSig
    ) external nonReentrant returns (bytes32 proposalId) {
        if (_hasLiveRecoveryProposal()) revert RecoveryAlreadyActive();
        _validateRecoveryTargets(newMlDsaPubKeyHash, newSlhDsaPubKey);
        _checkTimeBounds(validAfter, deadline);

        bytes32 opHash = keccak256(
            abi.encode(newMlDsaPubKeyHash, newSlhDsaPubKey, reasonHash)
        );
        uint256 nonce = nextOperationNonce;
        bytes32 digest = computeAuthorizationDigest(
            OperationType.ProposeRecovery,
            address(0),
            address(0),
            0,
            opHash,
            nonce,
            policyVersion,
            validAfter,
            deadline
        );

        _verifySlhDsa(slhDsaPubKey, digest, slhDsaSig);
        nextOperationNonce = nonce + 1;

        proposalId = _openRecoveryProposal(
            newMlDsaPubKeyHash,
            newSlhDsaPubKey,
            reasonHash,
            RecoveryInitiator.SlhDsa,
            address(0)
        );
    }

    /**
     * @notice Independent recovery route for SLH-DSA loss or compromise (old SLH key NOT required).
     *         Requires guardiansEnabled and a valid PQ SLH-DSA signature from an active guardian.
     */
    function proposeRecoveryByGuardian(
        address guardian,
        bytes32 newMlDsaPubKeyHash,
        bytes32 newSlhDsaPubKey,
        bytes32 reasonHash,
        uint64 validAfter,
        uint64 deadline,
        bytes calldata guardianSlhSig
    ) external nonReentrant returns (bytes32 proposalId) {
        if (!guardiansEnabled) revert GuardiansDisabled();
        if (_hasLiveRecoveryProposal()) revert RecoveryAlreadyActive();
        _validateRecoveryTargets(newMlDsaPubKeyHash, newSlhDsaPubKey);
        _checkTimeBounds(validAfter, deadline);

        bytes32 gKey = guardianSlhPubKey[guardian];
        if (gKey == bytes32(0)) revert NotSnapshotGuardian();

        bytes32 opHash = keccak256(
            abi.encode(newMlDsaPubKeyHash, newSlhDsaPubKey, reasonHash)
        );
        uint256 nonce = nextOperationNonce;
        bytes32 digest = computeAuthorizationDigest(
            OperationType.ProposeRecovery,
            address(0),
            guardian,
            0,
            opHash,
            nonce,
            policyVersion,
            validAfter,
            deadline
        );

        _verifySlhDsa(gKey, digest, guardianSlhSig);
        nextOperationNonce = nonce + 1;

        proposalId = _openRecoveryProposal(
            newMlDsaPubKeyHash,
            newSlhDsaPubKey,
            reasonHash,
            RecoveryInitiator.Guardians,
            guardian
        );
    }

    function approveRecovery(
        bytes32 proposalId,
        address guardian,
        uint64 validAfter,
        uint64 deadline,
        bytes calldata guardianSlhSig
    ) external nonReentrant {
        if (proposalId == bytes32(0) || proposalId != activeProposalId) {
            revert ProposalNotActive();
        }
        RecoveryProposal storage p = recoveryProposals[proposalId];
        if (p.cancelled || p.executed) revert RecoveryAlreadyFinalized();
        if (block.timestamp > p.expiresAt) revert RecoveryExpired();
        _checkTimeBounds(validAfter, deadline);

        // ADR-003: Only guardians present in the proposal snapshot may approve.
        bytes32 snapKey = proposalGuardianSnapshot[proposalId][guardian];
        if (snapKey == bytes32(0)) revert NotSnapshotGuardian();
        if (proposalGuardianApproved[proposalId][guardian]) {
            revert DuplicateGuardianApproval();
        }

        // Bound to proposalNonce + proposalId + guardian + snapshotPolicyVersion for parallel offline signing.
        bytes32 digest = computeAuthorizationDigest(
            OperationType.ApproveRecovery,
            address(0),
            guardian,
            0,
            proposalId,
            p.proposalNonce,
            p.snapshotPolicyVersion,
            validAfter,
            deadline
        );

        _verifySlhDsa(snapKey, digest, guardianSlhSig);

        proposalGuardianApproved[proposalId][guardian] = true;
        p.approvalCount += 1;

        emit GuardianApproved(address(this), proposalId, guardian);
    }

    /**
     * @notice ADR-004 cancellation semantics:
     *         - Guardian-initiated proposals require Dual-PQ (ML-DSA + SLH-DSA) inside challengePeriod.
     *         - SLH-initiated proposals can be cancelled before execution by SLH-DSA.
     */
    function cancelRecovery(
        bytes32 proposalId,
        uint64 validAfter,
        uint64 deadline,
        bytes calldata mlDsaPubKey,
        bytes calldata mlDsaSig,
        bytes calldata slhDsaSig
    ) external nonReentrant {
        if (proposalId == bytes32(0) || proposalId != activeProposalId) {
            revert ProposalNotActive();
        }
        RecoveryProposal storage p = recoveryProposals[proposalId];
        if (p.cancelled || p.executed) revert RecoveryAlreadyFinalized();
        if (block.timestamp > p.expiresAt) revert RecoveryExpired();
        _checkTimeBounds(validAfter, deadline);

        uint256 nonce = nextOperationNonce;
        bytes32 digest = computeAuthorizationDigest(
            OperationType.CancelRecovery,
            address(0),
            address(0),
            0,
            proposalId,
            nonce,
            policyVersion,
            validAfter,
            deadline
        );

        if (p.initiator == RecoveryInitiator.Guardians) {
            if (block.timestamp >= p.challengeEndsAt) revert ChallengePeriodEnded();
            _verifyMlDsa(mlDsaPubKey, digest, mlDsaSig);
            _verifySlhDsa(slhDsaPubKey, digest, slhDsaSig);
        } else {
            _verifySlhDsa(slhDsaPubKey, digest, slhDsaSig);
        }

        p.cancelled = true;
        activeProposalId = bytes32(0);
        // Never silently unfreeze on cancellation.
        frozen = true;
        _vaultState = VaultState.FROZEN;
        nextOperationNonce = nonce + 1;
        policyVersion += 1;

        emit RecoveryCancelled(address(this), proposalId);
    }

    function executeRecovery(
        bytes32 proposalId,
        bytes calldata newMlDsaPubKey,
        uint64 validAfter,
        uint64 deadline,
        bytes calldata newMlDsaProofSig,
        bytes calldata newSlhDsaProofSig
    ) external nonReentrant {
        if (proposalId == bytes32(0) || proposalId != activeProposalId) {
            revert ProposalNotActive();
        }
        RecoveryProposal storage p = recoveryProposals[proposalId];
        if (p.cancelled || p.executed) revert RecoveryAlreadyFinalized();
        if (block.timestamp < p.executableAt) revert RecoveryNotReady();
        if (block.timestamp > p.expiresAt) revert RecoveryExpired();
        _checkTimeBounds(validAfter, deadline);

        if (p.initiator == RecoveryInitiator.Guardians) {
            if (p.snapshotThreshold == 0 || p.approvalCount < p.snapshotThreshold) {
                revert InsufficientApprovals();
            }
        } else if (p.snapshotThreshold > 0 && p.approvalCount < p.snapshotThreshold) {
            revert InsufficientApprovals();
        }

        if (
            newMlDsaPubKey.length != 1952 ||
            keccak256(newMlDsaPubKey) != p.newMlDsaPubKeyHash
        ) {
            revert InvalidNewCredential();
        }

        uint256 nonce = nextOperationNonce;
        bytes32 digest = computeAuthorizationDigest(
            OperationType.ExecuteRecovery,
            address(0),
            address(0),
            0,
            proposalId,
            nonce,
            policyVersion,
            validAfter,
            deadline
        );

        // Proof-of-possession check on BOTH resulting keys before installing them.
        if (!verifier.verifyMlDsa(newMlDsaPubKey, abi.encodePacked(digest), newMlDsaProofSig)) {
            revert InvalidNewCredential();
        }
        if (
            !verifier.verifySlhDsa(
                abi.encodePacked(p.newSlhDsaPubKey),
                abi.encodePacked(digest),
                newSlhDsaProofSig
            )
        ) {
            revert InvalidNewCredential();
        }

        p.executed = true;
        activeProposalId = bytes32(0);
        mlDsaPubKeyHash = p.newMlDsaPubKeyHash;
        slhDsaPubKey = p.newSlhDsaPubKey;
        nextOperationNonce = nonce + 1;
        uint64 newVer = policyVersion + 1;
        policyVersion = newVer;

        // Section 8.1: Recovery completion NEVER silently unfreezes the vault.
        frozen = true;
        _vaultState = VaultState.RECOVERY_COMPLETED;

        registry.onVaultKeyRotated(
            mlDsaPubKeyHash,
            keccak256(abi.encodePacked(slhDsaPubKey)),
            uint32(newVer)
        );
        emit RecoveryExecuted(address(this), proposalId, newVer);
    }

    // -------------------------------------------------------------------------
    // Protocol Authority Adapter Authorization Gate (ADR-010)
    // -------------------------------------------------------------------------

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
    ) external override nonReentrant returns (uint256 consumedNonce, uint64 activePolicyVersion) {
        if (msg.sender != protocolAdapter || protocolAdapter == address(0)) {
            revert UnauthorizedAdapter();
        }
        _requireActiveOperationalState();
        if (target == address(0)) revert ZeroAddress();
        if (
            opType != OperationType.RegisterProtocolTarget &&
            opType != OperationType.MigrateOwnableTarget &&
            opType != OperationType.ExecuteOwnableCall
        ) {
            revert UnauthorizedAdapter();
        }
        _checkTimeBounds(validAfter, deadline);

        consumedNonce = nextOperationNonce;
        bytes32 digest = computeAuthorizationDigest(
            opType,
            address(0),
            target,
            0,
            operationDataHash,
            consumedNonce,
            policyVersion,
            validAfter,
            deadline
        );

        _verifyMlDsa(mlDsaPubKey, digest, mlDsaSig);
        if (requireDualAuth) {
            _verifySlhDsa(slhDsaPubKey, digest, slhDsaSig);
        }

        nextOperationNonce = consumedNonce + 1;
        if (
            opType == OperationType.RegisterProtocolTarget ||
            opType == OperationType.MigrateOwnableTarget
        ) {
            policyVersion += 1;
        }
        activePolicyVersion = policyVersion;
    }

    // -------------------------------------------------------------------------
    // Internal Helpers
    // -------------------------------------------------------------------------

    function _requireActiveOperationalState() private view {
        if (frozen) revert VaultFrozen();
        if (_hasLiveRecoveryProposal()) revert ActiveRecoveryBlocksAction();
    }

    function _hasLiveRecoveryProposal() private view returns (bool) {
        if (activeProposalId == bytes32(0)) return false;
        RecoveryProposal storage p = recoveryProposals[activeProposalId];
        if (p.cancelled || p.executed) return false;
        return block.timestamp <= p.expiresAt;
    }

    function _checkTimeBounds(uint64 validAfter, uint64 deadline) private view {
        if (block.timestamp < validAfter) revert AuthNotYetValid();
        if (deadline == 0 || block.timestamp > deadline) revert AuthExpired();
    }

    function _verifyMlDsa(
        bytes calldata pubKey,
        bytes32 digest,
        bytes calldata sig
    ) private view {
        if (pubKey.length != 1952 || keccak256(pubKey) != mlDsaPubKeyHash) {
            revert InvalidMlDsaKeyHash();
        }
        if (!verifier.verifyMlDsa(pubKey, abi.encodePacked(digest), sig)) {
            revert InvalidMlDsaSignature();
        }
    }

    function _verifySlhDsa(
        bytes32 pubKey,
        bytes32 digest,
        bytes calldata sig
    ) private view {
        if (
            pubKey == bytes32(0) ||
            !verifier.verifySlhDsa(abi.encodePacked(pubKey), abi.encodePacked(digest), sig)
        ) {
            revert InvalidSlhDsaSignature();
        }
    }

    function _checkAndRecordSpend(
        address asset,
        AssetPolicy storage policy,
        uint256 amount
    ) private {
        if (policy.perTxLimit > 0 && amount > policy.perTxLimit) {
            revert ExceedsPerTxLimit();
        }
        if (policy.periodLimit > 0) {
            uint64 currentWindowStart = uint64(
                (block.timestamp / policy.periodDuration) * policy.periodDuration
            );
            SpendWindow storage sw = spendWindows[asset];
            uint256 currentSpent = sw.windowStart == currentWindowStart ? sw.spent : 0;
            uint256 updatedSpent = currentSpent + amount;
            if (updatedSpent > policy.periodLimit) {
                revert ExceedsPeriodLimit();
            }
            sw.windowStart = currentWindowStart;
            sw.spent = updatedSpent;
        }
    }

    function _validateAssetPolicy(AssetPolicy memory p) private pure {
        if (p.enabled) {
            if (p.periodLimit > 0 && p.periodDuration == 0) revert InvalidAssetPolicy();
            if (p.perTxLimit > 0 && p.periodLimit > 0 && p.perTxLimit > p.periodLimit) {
                revert InvalidAssetPolicy();
            }
            if (
                p.requireDualApprovalAboveThreshold &&
                p.perTxLimit > 0 &&
                p.dualApprovalThreshold > p.perTxLimit
            ) {
                revert InvalidAssetPolicy();
            }
        }
    }

    function _validateRecoveryBounds(
        uint64 _delay,
        uint64 _challenge,
        uint64 _window
    ) private pure {
        if (_delay < MIN_RECOVERY_DELAY || _delay > MAX_RECOVERY_DELAY) {
            revert InvalidRecoveryBounds();
        }
        if (_challenge < MIN_CHALLENGE_PERIOD || _challenge > _delay) {
            revert InvalidRecoveryBounds();
        }
        if (_window < MIN_EXECUTION_WINDOW || _window > MAX_EXECUTION_WINDOW) {
            revert InvalidRecoveryBounds();
        }
    }

    function _validateRecoveryTargets(
        bytes32 newMlHash,
        bytes32 newSlhKey
    ) private view {
        if (newMlHash == bytes32(0) || newSlhKey == bytes32(0)) {
            revert InvalidNewCredential();
        }
        if (newMlHash == mlDsaPubKeyHash && newSlhKey == slhDsaPubKey) {
            revert UnchangedCredentials();
        }
    }

    function _setGuardians(
        bool enable,
        uint16 threshold,
        GuardianInput[] memory inputGuardians
    ) private {
        // Clear previous guardian mappings cleanly
        uint256 oldLen = _guardians.length;
        for (uint256 i = 0; i < oldLen; ) {
            delete guardianSlhPubKey[_guardians[i]];
            unchecked {
                ++i;
            }
        }
        delete _guardians;

        if (!enable) {
            if (threshold != 0 || inputGuardians.length != 0) {
                revert InvalidGuardianConfig();
            }
            guardiansEnabled = false;
            guardianThreshold = 0;
            return;
        }

        uint256 count = inputGuardians.length;
        if (
            count == 0 ||
            count > MAX_GUARDIANS ||
            threshold == 0 ||
            threshold > count
        ) {
            revert InvalidGuardianConfig();
        }

        for (uint256 i = 0; i < count; ) {
            address g = inputGuardians[i].guardian;
            bytes32 k = inputGuardians[i].slhDsaPubKey;
            if (g == address(0) || k == bytes32(0)) revert InvalidGuardianConfig();
            if (guardianSlhPubKey[g] != bytes32(0)) revert InvalidGuardianConfig();
            // Reject duplicate SLH-DSA public keys across distinct guardian addresses.
            for (uint256 j = 0; j < i; ) {
                if (inputGuardians[j].slhDsaPubKey == k) revert InvalidGuardianConfig();
                unchecked {
                    ++j;
                }
            }
            guardianSlhPubKey[g] = k;
            _guardians.push(g);
            unchecked {
                ++i;
            }
        }

        guardiansEnabled = true;
        guardianThreshold = threshold;
    }

    function _openRecoveryProposal(
        bytes32 newMlHash,
        bytes32 newSlhKey,
        bytes32 reasonHash,
        RecoveryInitiator initiator,
        address initiatingGuardian
    ) private returns (bytes32 proposalId) {
        uint256 seq = ++proposalCounter;
        uint64 nowTs = uint64(block.timestamp);
        uint64 challengeEnds = nowTs + challengePeriod;
        uint64 executableAt = nowTs + recoveryDelay;
        uint64 expiresAt = executableAt + executionWindow;

        proposalId = keccak256(
            abi.encode(
                PROTOCOL_DOMAIN,
                block.chainid,
                address(this),
                seq,
                newMlHash,
                newSlhKey,
                reasonHash,
                nowTs
            )
        );

        RecoveryProposal storage p = recoveryProposals[proposalId];
        p.proposalId = proposalId;
        p.proposalNonce = seq;
        p.newMlDsaPubKeyHash = newMlHash;
        p.newSlhDsaPubKey = newSlhKey;
        p.reasonHash = reasonHash;
        p.proposedAt = nowTs;
        p.challengeEndsAt = challengeEnds;
        p.executableAt = executableAt;
        p.expiresAt = expiresAt;
        p.snapshotPolicyVersion = policyVersion;
        p.snapshotThreshold = guardiansEnabled ? guardianThreshold : 0;
        p.initiator = initiator;

        // ADR-003: Snapshot active guardian set onto this proposal.
        uint256 gLen = _guardians.length;
        for (uint256 i = 0; i < gLen; ) {
            address g = _guardians[i];
            proposalGuardianSnapshot[proposalId][g] = guardianSlhPubKey[g];
            unchecked {
                ++i;
            }
        }

        activeProposalId = proposalId;
        frozen = true;
        _vaultState = VaultState.RECOVERY_PENDING;

        emit RecoveryProposed(address(this), proposalId, executableAt, expiresAt);

        if (initiator == RecoveryInitiator.Guardians && initiatingGuardian != address(0)) {
            proposalGuardianApproved[proposalId][initiatingGuardian] = true;
            p.approvalCount = 1;
            emit GuardianApproved(address(this), proposalId, initiatingGuardian);
        }
    }
}
