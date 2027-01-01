import { keccak256, toUtf8Bytes } from "ethers";

export const PROTOCOL_DOMAIN_LABEL = "CALDAPQ";
export const PROTOCOL_DOMAIN: `0x${string}` = keccak256(
  toUtf8Bytes(PROTOCOL_DOMAIN_LABEL)
) as `0x${string}`;
export const PROTOCOL_VERSION = 2;

/**
 * ADR-002: Canonical native OKB asset sentinel.
 * Zero address (0x000...000) is strictly rejected on asset operations.
 */
export const NATIVE_OKB_SENTINEL: `0x${string}` =
  "0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE";

export const ZERO_ADDRESS: `0x${string}` =
  "0x0000000000000000000000000000000000000000";

export const ZERO_BYTES32: `0x${string}` =
  "0x0000000000000000000000000000000000000000000000000000000000000000";

/**
 * ADR-001: Live verified X Layer native post-quantum precompile addresses (EIP-55).
 */
export const XLAYER_PRECOMPILE_MLDSA65: `0x${string}` =
  "0x786C617965720000000000000000000000000100";

export const XLAYER_PRECOMPILE_SLHDSA128S: `0x${string}` =
  "0x786C617965720000000000000000000000000101";

export const XLAYER_MAINNET_CHAIN_ID = 196n;
export const XLAYER_TESTNET_CHAIN_ID = 1952n;

export const XLAYER_MAINNET_RPC = "https://rpc.xlayer.tech";
export const XLAYER_TESTNET_RPC = "https://testrpc.xlayer.tech";

/**
 * Exact byte sizes for X Layer precompile calldata (ADR-001).
 */
export const MLDSA65_PK_BYTES = 1952;
export const MLDSA65_SIG_BYTES = 3309;
export const MLDSA65_MSG_BYTES = 32;
export const MLDSA65_CALLDATA_BYTES =
  MLDSA65_PK_BYTES + MLDSA65_SIG_BYTES + MLDSA65_MSG_BYTES; // 5293

export const SLHDSA128S_PK_BYTES = 32;
export const SLHDSA128S_MSG_BYTES = 32;
export const SLHDSA128S_SIG_BYTES = 7856;
export const SLHDSA128S_CALLDATA_BYTES =
  SLHDSA128S_PK_BYTES + SLHDSA128S_MSG_BYTES + SLHDSA128S_SIG_BYTES; // 7920

export type PQAlgorithm = "ML-DSA-65" | "SLH-DSA-SHA2-128s";

/**
 * Section 6.1 OperationType enum.
 * Exact order is part of the protocol ABI. Do not reorder values.
 */
export enum OperationType {
  WithdrawNative = 0,
  WithdrawToken = 1,
  ChangeAssetPolicy = 2,
  ChangeGuardianConfig = 3,
  ProposeRecovery = 4,
  CancelRecovery = 5,
  ApproveRecovery = 6,
  ExecuteRecovery = 7,
  EmergencyFreeze = 8,
  Unfreeze = 9,
  RotateMlDsaCredential = 10,
  RotateSlhDsaCredential = 11,
  RegisterProtocolTarget = 12,
  MigrateOwnableTarget = 13,
  ExecuteOwnableCall = 14,
}

export const OPERATION_TYPE_LABELS: Record<OperationType, string> = {
  [OperationType.WithdrawNative]: "Withdraw Native OKB",
  [OperationType.WithdrawToken]: "Withdraw Allowlisted ERC-20",
  [OperationType.ChangeAssetPolicy]: "Update Asset Spending Policy",
  [OperationType.ChangeGuardianConfig]: "Update Guardian Configuration",
  [OperationType.ProposeRecovery]: "Propose Vault Recovery",
  [OperationType.CancelRecovery]: "Cancel Recovery Proposal",
  [OperationType.ApproveRecovery]: "Guardian Approve Recovery",
  [OperationType.ExecuteRecovery]: "Execute Vault Recovery",
  [OperationType.EmergencyFreeze]: "Activate Emergency Cold Freeze",
  [OperationType.Unfreeze]: "Clear Emergency Freeze",
  [OperationType.RotateMlDsaCredential]: "Rotate ML-DSA-65 Routine Key",
  [OperationType.RotateSlhDsaCredential]: "Rotate SLH-DSA-128s Cold Key",
  [OperationType.RegisterProtocolTarget]: "Register Protocol Selector Allowlist",
  [OperationType.MigrateOwnableTarget]: "Migrate Ownable Protocol Authority",
  [OperationType.ExecuteOwnableCall]: "Execute Scoped Ownable Call",
};
