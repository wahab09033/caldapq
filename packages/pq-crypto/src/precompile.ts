import { hexlify } from "ethers";
import {
  MLDSA65_CALLDATA_BYTES,
  MLDSA65_MSG_BYTES,
  MLDSA65_PK_BYTES,
  MLDSA65_SIG_BYTES,
  PQAlgorithm,
  SLHDSA128S_CALLDATA_BYTES,
  SLHDSA128S_MSG_BYTES,
  SLHDSA128S_PK_BYTES,
  SLHDSA128S_SIG_BYTES,
  XLAYER_PRECOMPILE_MLDSA65,
  XLAYER_PRECOMPILE_SLHDSA128S,
} from "./constants.js";

const VALID_RETURN_HEX =
  "0x0000000000000000000000000000000000000000000000000000000000000001";

function assertUint8ArrayLength(
  name: string,
  bytes: Uint8Array,
  expectedLength: number
): void {
  if (!(bytes instanceof Uint8Array)) {
    throw new TypeError(`${name} must be a Uint8Array`);
  }
  if (bytes.length !== expectedLength) {
    throw new RangeError(
      `${name} must be exactly ${expectedLength} bytes, got ${bytes.length}`
    );
  }
}

/**
 * ADR-001: ML-DSA-65 (0x786C...0100) exact calldata layout:
 * publicKey (1952) || signature (3309) || message (32) = 5293 bytes.
 */
export function packMlDsaCalldata(
  publicKey: Uint8Array,
  signature: Uint8Array,
  message32: Uint8Array
): Uint8Array {
  assertUint8ArrayLength("publicKey", publicKey, MLDSA65_PK_BYTES);
  assertUint8ArrayLength("signature", signature, MLDSA65_SIG_BYTES);
  assertUint8ArrayLength("message32", message32, MLDSA65_MSG_BYTES);

  const out = new Uint8Array(MLDSA65_CALLDATA_BYTES);
  out.set(publicKey, 0);
  out.set(signature, MLDSA65_PK_BYTES);
  out.set(message32, MLDSA65_PK_BYTES + MLDSA65_SIG_BYTES);
  return out;
}

/**
 * ADR-001: SLH-DSA-SHA2-128s (0x786C...0101) exact calldata layout:
 * publicKey (32) || message (32) || signature (7856) = 7920 bytes.
 * Note: message precedes signature, opposite of ML-DSA-65.
 */
export function packSlhDsaCalldata(
  publicKey: Uint8Array,
  message32: Uint8Array,
  signature: Uint8Array
): Uint8Array {
  assertUint8ArrayLength("publicKey", publicKey, SLHDSA128S_PK_BYTES);
  assertUint8ArrayLength("message32", message32, SLHDSA128S_MSG_BYTES);
  assertUint8ArrayLength("signature", signature, SLHDSA128S_SIG_BYTES);

  const out = new Uint8Array(SLHDSA128S_CALLDATA_BYTES);
  out.set(publicKey, 0);
  out.set(message32, SLHDSA128S_PK_BYTES);
  out.set(signature, SLHDSA128S_PK_BYTES + SLHDSA128S_MSG_BYTES);
  return out;
}

/**
 * Fail-closed parser: only exact 32-byte 0x000...001 is accepted as valid.
 */
export function parsePrecompileResult(resultHex: unknown): boolean {
  if (typeof resultHex !== "string") {
    return false;
  }
  return resultHex.toLowerCase() === VALID_RETURN_HEX;
}

export interface LivePrecompileVerificationInput {
  rpcUrl: string;
  algorithm: PQAlgorithm;
  publicKey: Uint8Array;
  message32: Uint8Array;
  signature: Uint8Array;
  estimateGas?: boolean;
  timeoutMs?: number;
}

export interface LivePrecompileVerificationResult {
  valid: boolean;
  algorithm: PQAlgorithm;
  precompileAddress: `0x${string}`;
  calldataBytes: number;
  rawResult: string | null;
  estimatedGas: bigint | null;
  rpcUrl: string;
}

export async function verifyOnXLayerPrecompile(
  input: LivePrecompileVerificationInput
): Promise<LivePrecompileVerificationResult> {
  const isMl = input.algorithm === "ML-DSA-65";
  const precompileAddress = isMl
    ? XLAYER_PRECOMPILE_MLDSA65
    : XLAYER_PRECOMPILE_SLHDSA128S;
  const calldata = isMl
    ? packMlDsaCalldata(input.publicKey, input.signature, input.message32)
    : packSlhDsaCalldata(input.publicKey, input.message32, input.signature);
  const dataHex = hexlify(calldata);
  const timeoutMs = input.timeoutMs ?? 15_000;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const callResp = await fetch(input.rpcUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      signal: controller.signal,
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "eth_call",
        params: [{ to: precompileAddress, data: dataHex }, "latest"],
      }),
    });

    if (!callResp.ok) {
      return {
        valid: false,
        algorithm: input.algorithm,
        precompileAddress,
        calldataBytes: calldata.length,
        rawResult: null,
        estimatedGas: null,
        rpcUrl: input.rpcUrl,
      };
    }

    const callJson = (await callResp.json()) as {
      result?: string;
      error?: { message?: string };
    };
    const rawResult = typeof callJson.result === "string" ? callJson.result : null;
    const valid = !callJson.error && parsePrecompileResult(rawResult);

    let estimatedGas: bigint | null = null;
    if (input.estimateGas) {
      const gasResp = await fetch(input.rpcUrl, {
        method: "POST",
        headers: { "content-type": "application/json" },
        signal: controller.signal,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "eth_estimateGas",
          params: [{ to: precompileAddress, data: dataHex }],
        }),
      });
      if (gasResp.ok) {
        const gasJson = (await gasResp.json()) as { result?: string };
        if (typeof gasJson.result === "string" && gasJson.result.startsWith("0x")) {
          estimatedGas = BigInt(gasJson.result);
        }
      }
    }

    return {
      valid,
      algorithm: input.algorithm,
      precompileAddress,
      calldataBytes: calldata.length,
      rawResult,
      estimatedGas,
      rpcUrl: input.rpcUrl,
    };
  } catch {
    return {
      valid: false,
      algorithm: input.algorithm,
      precompileAddress,
      calldataBytes: calldata.length,
      rawResult: null,
      estimatedGas: null,
      rpcUrl: input.rpcUrl,
    };
  } finally {
    clearTimeout(timer);
  }
}
