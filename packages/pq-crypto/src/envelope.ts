import { AbiCoder, getAddress, getBytes, isAddress, keccak256 } from "ethers";
import {
  NATIVE_OKB_SENTINEL,
  OPERATION_TYPE_LABELS,
  OperationType,
  PROTOCOL_DOMAIN,
  PROTOCOL_VERSION,
  ZERO_ADDRESS,
} from "./constants.js";

const MAX_UINT64 = (1n << 64n) - 1n;
const MAX_UINT256 = (1n << 256n) - 1n;
const BYTES32_RE = /^0x[0-9a-fA-F]{64}$/;

export interface AuthorizationRequest {
  chainId: bigint;
  vault: `0x${string}`;
  operationType: OperationType;
  asset: `0x${string}`;
  recipient: `0x${string}`;
  amount: bigint;
  operationDataHash: `0x${string}`;
  nonce: bigint;
  policyVersion: bigint;
  validAfter: bigint;
  deadline: bigint;
}

export interface DecodedAuthorizationPreview {
  protocolDomain: `0x${string}`;
  protocolVersion: number;
  chainId: string;
  vault: `0x${string}`;
  operationType: OperationType;
  operationLabel: string;
  asset: `0x${string}`;
  isNativeOkb: boolean;
  recipient: `0x${string}`;
  amountRaw: string;
  operationDataHash: `0x${string}`;
  nonce: string;
  policyVersion: string;
  validAfter: string;
  deadline: string;
  digestHex: `0x${string}`;
}

function assertUintRange(name: string, value: bigint, max: bigint): void {
  if (typeof value !== "bigint") {
    throw new TypeError(`${name} must be a bigint`);
  }
  if (value < 0n || value > max) {
    throw new RangeError(`${name} out of range (0..${max.toString()})`);
  }
}

export function validateAuthorizationRequest(request: AuthorizationRequest): void {
  if (!request || typeof request !== "object") {
    throw new TypeError("AuthorizationRequest must be an object");
  }
  assertUintRange("chainId", request.chainId, MAX_UINT256);
  if (request.chainId === 0n) {
    throw new RangeError("chainId must be non-zero");
  }
  if (!isAddress(request.vault)) {
    throw new TypeError("vault must be a valid EVM address");
  }
  if (getAddress(request.vault) === ZERO_ADDRESS) {
    throw new RangeError("vault cannot be zero address");
  }
  if (
    typeof request.operationType !== "number" ||
    !Number.isInteger(request.operationType) ||
    request.operationType < 0 ||
    request.operationType > OperationType.ExecuteOwnableCall
  ) {
    throw new RangeError(`Invalid operationType: ${String(request.operationType)}`);
  }
  if (!isAddress(request.asset)) {
    throw new TypeError("asset must be a valid EVM address");
  }
  if (!isAddress(request.recipient)) {
    throw new TypeError("recipient must be a valid EVM address");
  }
  const normalizedAsset = getAddress(request.asset);
  const normalizedRecipient = getAddress(request.recipient);

  // Enforce ADR-002 on asset operations.
  if (
    request.operationType === OperationType.WithdrawNative &&
    normalizedAsset !== NATIVE_OKB_SENTINEL
  ) {
    throw new RangeError(
      `WithdrawNative requires canonical NATIVE_OKB_SENTINEL (${NATIVE_OKB_SENTINEL})`
    );
  }
  if (
    request.operationType === OperationType.WithdrawToken &&
    (normalizedAsset === ZERO_ADDRESS || normalizedAsset === NATIVE_OKB_SENTINEL)
  ) {
    throw new RangeError(
      "WithdrawToken requires a non-zero ERC-20 address (not zero or native sentinel)"
    );
  }
  if (
    request.operationType === OperationType.ChangeAssetPolicy &&
    normalizedAsset === ZERO_ADDRESS
  ) {
    throw new RangeError(
      "ChangeAssetPolicy rejects zero address; use NATIVE_OKB_SENTINEL for native OKB"
    );
  }
  if (
    (request.operationType === OperationType.WithdrawNative ||
      request.operationType === OperationType.WithdrawToken) &&
    (normalizedRecipient === ZERO_ADDRESS || request.amount <= 0n)
  ) {
    throw new RangeError(
      "Withdrawals require a non-zero recipient and positive amount"
    );
  }

  assertUintRange("amount", request.amount, MAX_UINT256);
  if (
    typeof request.operationDataHash !== "string" ||
    !BYTES32_RE.test(request.operationDataHash)
  ) {
    throw new TypeError("operationDataHash must be a 32-byte 0x-prefixed hex string");
  }
  assertUintRange("nonce", request.nonce, MAX_UINT256);
  assertUintRange("policyVersion", request.policyVersion, MAX_UINT64);
  assertUintRange("validAfter", request.validAfter, MAX_UINT64);
  assertUintRange("deadline", request.deadline, MAX_UINT64);

  if (request.deadline === 0n) {
    throw new RangeError("deadline must be non-zero");
  }
  if (request.validAfter > request.deadline) {
    throw new RangeError("validAfter cannot exceed deadline");
  }
}

const ENVELOPE_TYPES = [
  "bytes32", // protocolDomain
  "uint16",  // protocolVersion
  "uint256", // chainId
  "address", // vaultAddress
  "uint8",   // operationType
  "address", // assetAddress
  "address", // recipient
  "uint256", // amount
  "bytes32", // operationDataHash
  "uint256", // operationNonce
  "uint64",  // policyVersion
  "uint64",  // validAfter
  "uint64",  // deadline
] as const;

export function encodeCanonicalEnvelope(request: AuthorizationRequest): Uint8Array {
  validateAuthorizationRequest(request);
  const coder = AbiCoder.defaultAbiCoder();
  const encodedHex = coder.encode(ENVELOPE_TYPES, [
    PROTOCOL_DOMAIN,
    PROTOCOL_VERSION,
    request.chainId,
    getAddress(request.vault),
    request.operationType,
    getAddress(request.asset),
    getAddress(request.recipient),
    request.amount,
    request.operationDataHash,
    request.nonce,
    request.policyVersion,
    request.validAfter,
    request.deadline,
  ]);
  return getBytes(encodedHex);
}

export function hashCanonicalEnvelope(request: AuthorizationRequest): {
  digestHex: `0x${string}`;
  digestBytes: Uint8Array;
  encodedEnvelope: Uint8Array;
} {
  const encodedEnvelope = encodeCanonicalEnvelope(request);
  const digestHex = keccak256(encodedEnvelope) as `0x${string}`;
  const digestBytes = getBytes(digestHex);
  if (digestBytes.length !== 32) {
    throw new Error("Canonical envelope digest must be exactly 32 bytes");
  }
  return { digestHex, digestBytes, encodedEnvelope };
}

export function buildAuthorizationPreview(
  request: AuthorizationRequest
): DecodedAuthorizationPreview {
  const { digestHex } = hashCanonicalEnvelope(request);
  const normalizedAsset = getAddress(request.asset) as `0x${string}`;
  return {
    protocolDomain: PROTOCOL_DOMAIN,
    protocolVersion: PROTOCOL_VERSION,
    chainId: request.chainId.toString(),
    vault: getAddress(request.vault) as `0x${string}`,
    operationType: request.operationType,
    operationLabel: OPERATION_TYPE_LABELS[request.operationType],
    asset: normalizedAsset,
    isNativeOkb: normalizedAsset === NATIVE_OKB_SENTINEL,
    recipient: getAddress(request.recipient) as `0x${string}`,
    amountRaw: request.amount.toString(),
    operationDataHash: request.operationDataHash,
    nonce: request.nonce.toString(),
    policyVersion: request.policyVersion.toString(),
    validAfter: request.validAfter.toString(),
    deadline: request.deadline.toString(),
    digestHex,
  };
}

export const SBT_DOMAIN = keccak256(
  new TextEncoder().encode("CALDAPQ_READINESS_SBT_V1")
) as `0x${string}`;

export interface SbtMintChallengeInput {
  chainId: bigint;
  sbtAddress: `0x${string}`;
  holder: `0x${string}`;
  mlDsaPubKeyHash: `0x${string}`;
  slhDsaPubKeyHash: `0x${string}`;
}

/**
 * Computes the exact 32-byte challenge expected by CaldaPQReadinessSBT.computeMintChallenge().
 */
export function hashSbtMintChallenge(input: SbtMintChallengeInput): {
  digestHex: `0x${string}`;
  digestBytes: Uint8Array;
} {
  if (!isAddress(input.sbtAddress) || getAddress(input.sbtAddress) === ZERO_ADDRESS) {
    throw new RangeError("sbtAddress must be a valid non-zero EVM address");
  }
  if (!isAddress(input.holder) || getAddress(input.holder) === ZERO_ADDRESS) {
    throw new RangeError("holder must be a valid non-zero EVM address");
  }
  if (!BYTES32_RE.test(input.mlDsaPubKeyHash) || !BYTES32_RE.test(input.slhDsaPubKeyHash)) {
    throw new TypeError("PQ key hashes must be 32-byte 0x-prefixed hex strings");
  }
  const coder = AbiCoder.defaultAbiCoder();
  const encoded = coder.encode(
    ["bytes32", "uint256", "address", "address", "bytes32", "bytes32"],
    [
      SBT_DOMAIN,
      input.chainId,
      getAddress(input.sbtAddress),
      getAddress(input.holder),
      input.mlDsaPubKeyHash,
      input.slhDsaPubKeyHash,
    ]
  );
  const digestHex = keccak256(encoded) as `0x${string}`;
  return {
    digestHex,
    digestBytes: getBytes(digestHex),
  };
}
