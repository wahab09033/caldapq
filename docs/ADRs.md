# CaldaPQ Architecture Decision Records (ADRs)

Status: **Locked for Implementation**
Target Networks: **X Layer Testnet (Chain ID 1952)** and **X Layer Mainnet (Chain ID 196, Unaudited Beta)**

This document locks every Section 18 open architectural decision (`ADR-001` through `ADR-012`) before production code is written. All contracts, cryptographic libraries, scanner services, and UI modules must conform strictly to these decisions.

---

## ADR-001: X Layer Native Precompile Format & Canonical Authorization Digest

- **Status:** Locked (Blocking, verified live on X Layer Mainnet Chain ID 196)
- **Precompile Addresses (EIP-55 Checksummed):**
  - **ML-DSA-65 (NIST FIPS 204):** `0x786C617965720000000000000000000000000100`
    - Exact calldata layout: `publicKey (1952 bytes) || signature (3309 bytes) || message (32 bytes)` = `5,293` bytes total.
    - Verified live gas on Chain 196: `9,006 gas`.
  - **SLH-DSA-SHA2-128s (NIST FIPS 205):** `0x786C617965720000000000000000000000000101`
    - Exact calldata layout: `publicKey (32 bytes) || message (32 bytes) || signature (7856 bytes)` = `7,920` bytes total.
    - Note: `message` precedes `signature` for SLH-DSA, opposite of ML-DSA.
    - Verified live gas on Chain 196: `30,000 gas` flat.
- **Return Value & Fail-Closed Semantics:**
  - Valid signature returns exactly 32 bytes equal to `bytes32(uint256(1))` (`0x00...01`).
  - Invalid signature returns `0x00...00`.
  - `PQVerifierAdapter` rejects wrong input lengths before `staticcall`, and treats precompile revert, empty return data, non-32-byte return data, or any value other than `bytes32(uint256(1))` as `false`. No admin bypass switch exists.
- **Storage Commitment:**
  - Vault stores `mlDsaPubKeyHash = keccak256(mlDsaPubKey)` (`bytes32`, 1 slot) and `slhDsaPubKey` (`bytes32`, 1 slot). Raw 1,952-byte ML-DSA public key is supplied in calldata and verified against `mlDsaPubKeyHash` before invoking `...0100`.
- **Canonical 32-Byte Authorization Digest:**
  - `digest = keccak256(abi.encode(PROTOCOL_DOMAIN, PROTOCOL_VERSION, block.chainid, address(this), uint8(operationType), assetAddress, recipient, amount, operationDataHash, operationNonce, policyVersion, validAfter, deadline))`
  - `PROTOCOL_DOMAIN = keccak256("CALDAPQ")`
  - `PROTOCOL_VERSION = uint16(2)`
  - The 32-byte `digest` is passed directly as `message (32 bytes)` to `...0100` and `...0101`.

---

## ADR-002: Native OKB Asset Sentinel

- **Status:** Locked (Blocking)
- **Decision:** Native OKB is represented canonically by `NATIVE_OKB = 0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE`.
- **Rule:** `address(0)` is strictly rejected as an asset address on every policy, deposit accounting, and withdrawal entrypoint so uninitialized structs or malformed calldata can never alias native OKB.

---

## ADR-003: Guardian Membership Snapshot

- **Status:** Locked (Blocking)
- **Decision:** When a recovery proposal is created, the vault snapshots the complete active guardian set (guardian addresses and their bound SLH-DSA public keys), the active `guardianThreshold`, and the `policyVersion` into the proposal record.
- **Rule:** Only guardians present in that proposal's snapshot may approve it, and each snapshot guardian may approve at most once. `ChangeGuardianConfig` is blocked while a vault is frozen or has an active non-terminal recovery proposal.

---

## ADR-004: Recovery Proposal Cancellation & Compromised-Key Conflict Resolution

- **Status:** Locked (Blocking)
- **Threat Analysis:** A simplistic "SLH-DSA can cancel any recovery proposal" rule fails if the SLH-DSA key is compromised, because the attacker holding the stolen SLH-DSA key could repeatedly cancel legitimate guardian recovery. Conversely, if guardians collude maliciously while the owner retains both keys, the owner must be able to cancel during the challenge window.
- **Decision:**
  - **Guardian-initiated proposals (`Initiator.Guardians`):** Can ONLY be cancelled during `challengePeriod` (`block.timestamp < proposedAt + challengePeriod`) by **Dual-PQ authorization (`ML-DSA-65 + SLH-DSA-128s`)**. Neither a single compromised ML-DSA key nor a single compromised SLH-DSA key can block legitimate guardian recovery.
  - **Owner SLH-initiated proposals (`Initiator.SlhDsa`):** Can be cancelled before execution by **SLH-DSA-128s** or **Dual-PQ** authorization.

---

## ADR-005: Recovery Delay, Challenge Period & Execution Window Bounds

- **Status:** Locked (Blocking)
- **Immutable Contract Bounds:**
  - `MIN_RECOVERY_DELAY = 1 hours`, `MAX_RECOVERY_DELAY = 30 days` (recommended production default: `72 hours`).
  - `MIN_CHALLENGE_PERIOD = 30 minutes`, and `challengePeriod <= recoveryDelay` (recommended production default: `48 hours` with `72 hours` delay).
  - `MIN_EXECUTION_WINDOW = 1 hours`, `MAX_EXECUTION_WINDOW = 30 days` (recommended production default: `7 days`).
- **Timestamps:**
  - `executableAt = proposedAt + recoveryDelay`
  - `challengeEndsAt = proposedAt + challengePeriod`
  - `expiresAt = executableAt + executionWindow`
- **Rule:** Execution is rejected if `block.timestamp < executableAt` or `block.timestamp > expiresAt`.

---

## ADR-006: Guardian Approval Signature Model & Anti-Griefing

- **Status:** Locked (Blocking)
- **Decision:** Every configured guardian registers a unique non-zero `guardianId` (`address`) bound 1:1 to a non-zero `SLH-DSA-SHA2-128s` public key (`bytes32`).
- **Domain-Bound Approval:** Guardian approvals are verified onchain via `PQVerifierAdapter.verifySlhDsa(...)` against `OperationType.ApproveRecovery` with `operationDataHash = proposalId`.
- **Anti-Griefing:** Creating a guardian-initiated recovery proposal (`OperationType.ProposeRecovery`) requires a valid PQ signature from at least one active guardian (which simultaneously records their approval `1` toward threshold). Unauthenticated third parties cannot open proposals or grief the recovery slot.
- **New Credential Validation at Execution:** Executing recovery requires proof-of-possession signatures from the NEW `ML-DSA-65` key (1,952-byte public key + 3,309-byte signature) and NEW `SLH-DSA-128s` key (32-byte public key + 7,856-byte signature) over the `ExecuteRecovery` digest, guaranteeing invalid keys are rejected before installation.
- **Post-Recovery Freeze Invariant:** Executing recovery installs the new keys, increments `policyVersion`, marks the proposal executed, transitions vault state to `RECOVERY_COMPLETED`, and keeps `frozen == true` until an explicit `Unfreeze` signed by the NEW `SLH-DSA-128s` key.

---

## ADR-007: Supported Token Policy & Balance-Delta Verification

- **Status:** Locked
- **Decision:** Only `NATIVE_OKB` and explicitly allowlisted ERC-20 tokens (`assetPolicies[token].enabled == true`) can be withdrawn through the vault.
- **Rule:** ERC-20 transfers use low-level `call` handling that accepts `true` or empty return data and reverts on `false` or call failure. Every ERC-20 withdrawal verifies exact vault pre/post balance delta (`vaultBefore - vaultAfter == amount`) and recipient pre/post balance delta (`recipientAfter - recipientBefore == amount` when `recipient != address(this)`), explicitly rejecting fee-on-transfer and rebasing discrepancies.

---

## ADR-008: Rolling Spend Accounting (Bucketed Epoch Model)

- **Status:** Locked
- **Decision:** Per-asset rolling limits use fixed bucketed periods (`currentWindowStart = (block.timestamp / periodDuration) * periodDuration`).
- **Rule:** When `currentWindowStart > spendWindow.windowStart`, `spent` resets to `0` and `windowStart` updates to `currentWindowStart`. Spend state and `nextOperationNonce` update strictly BEFORE external transfer calls (CEI + `ReentrancyGuard`). If the transfer reverts, EVM state reversion rolls back both nonce and spend accounting atomically.

---

## ADR-009: Non-Upgradeable Vault Deployment Method

- **Status:** Locked (Blocking)
- **Decision:** `CaldaPQFactory` deploys direct, immutable `CaldaPQVault` contract instances via `new CaldaPQVault(...)`.
- **Rule:** Zero proxies, zero `delegatecall`, zero `selfdestruct`, zero upgradeability, zero classical ECDSA admin override, and zero ongoing factory privileges over deployed vaults.

---

## ADR-010: Selector-Scoped Ownable Protocol Authority Adapter

- **Status:** Locked (Blocking)
- **Decision:** `OwnableAuthorityAdapter` is an immutable contract permanently bound to one `CaldaPQVault` and one `CaldaPQRegistry`.
- **No Arbitrary Call:** There is NO general `execute(address, bytes)` arbitrary call entrypoint. Only explicitly allowlisted `(target, bytes4 selector)` pairs registered via Dual-PQ vault authorization (`OperationType.RegisterProtocolTarget`) may be called through `executeAllowedCall`.
- **Execution Security:** Every call through `executeAllowedCall` requires a valid vault-verified PQ authorization (enforcing vault non-frozen state, monotonic nonce, `policyVersion`, deadline, and selector-configured ML-DSA vs Dual-PQ policy). An EVM submitter can never invoke owner-only functions on a migrated target directly.
- **Read-Back Verification:** `verifyMigration` verifies `target.code.length > 0`, `target.codehash == expectedCodeHash`, `IOwnable(target).owner() == address(adapter)`, and `expectedOldOwner != address(adapter)`, then emits `OwnableMigrationVerified` and records `ProtocolAuthorityProtected` in `CaldaPQRegistry`.

---

## ADR-011: 4D Exposure Scanner Score Normalization

- **Status:** Locked
- **Decision:** Publish all 4 dimensions separately with explicit direction:
  - `publicKeyExposure`, `authorizationWeakness`, `assetExposure`: `0..100` risk scale (`0` = lowest observed risk, `100` = highest observed risk), ranked in 5 distinct tiers (`Critical` 85-100, `High` 65-84, `Moderate` 35-64, `Low` 0-34, `Unknown` null/unscored).
  - `pqProtection`: separate `0..100` protection scale (`Verified`, `Partial`, `Not Found`, `Unknown`).
- **Rule:** `UNKNOWN` dimensions are never silently converted to `0` risk. Every material finding references reproducible `EvidenceRecord` IDs, block numbers, confidence scores, and explicit `coverage.limitations`.

---

## ADR-012: Proxy & Code-Hash Scanner Handling

- **Status:** Locked
- **Decision:** MVP scanner inspects EOA vs contract status, bytecode, EIP-1967 implementation/admin slots (`0x3608...bbc`, `0xb531...03`), standard `owner()`, CaldaPQ vault/registry bindings, and asset balances.
- **Rule:** If a contract exhibits EIP-1967 proxy storage, custom ownership without `owner()`, or unverified privileged roles, the scanner increments `checksUnsupported`, records explicit limitations, and returns `UNKNOWN` or `PARTIAL` rather than `NOT_DETECTED` or `PQ_PROTECTED`.
