import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  CaldaPQAuthorizationSigner,
  CaldaPQKeyManager,
  hashCanonicalEnvelope,
  NATIVE_OKB_SENTINEL,
  OperationType,
  verifyOnXLayerPrecompile,
  XLAYER_MAINNET_CHAIN_ID,
  XLAYER_MAINNET_RPC,
  ZERO_BYTES32,
} from "../src/index.js";

describe("Gate 0 + Gate 1 Live Interop: X Layer Mainnet (Chain ID 196) Precompiles", () => {
  it("verifies valid ML-DSA-65 and SLH-DSA-SHA2-128s canonical envelopes live on Chain 196 and rejects tampered inputs", async () => {
    const km = new CaldaPQKeyManager();
    const ml = await km.generateMlDsaCredential();
    const slh = await km.generateSlhDsaCredential();
    const signer = new CaldaPQAuthorizationSigner({ mlDsa: ml, slhDsa: slh });

    const req = {
      chainId: XLAYER_MAINNET_CHAIN_ID,
      vault: "0x4ef9111111111111111111111111111111118b12" as const,
      operationType: OperationType.WithdrawNative,
      asset: NATIVE_OKB_SENTINEL,
      recipient: "0x7777777777777777777777777777777777777777" as const,
      amount: 250_000_000_000_000_000n,
      operationDataHash: ZERO_BYTES32,
      nonce: 7n,
      policyVersion: 1n,
      validAfter: 1_700_000_000n,
      deadline: 1_900_000_000n,
    };

    const { digestBytes } = hashCanonicalEnvelope(req);
    const mlSig = await signer.signRoutine(req);
    const slhSig = await signer.signEmergency(req);

    // 1. Valid ML-DSA-65 on live X Layer Mainnet (0x786C...0100)
    const mlValid = await verifyOnXLayerPrecompile({
      rpcUrl: XLAYER_MAINNET_RPC,
      algorithm: "ML-DSA-65",
      publicKey: ml.publicKey,
      message32: digestBytes,
      signature: mlSig,
      estimateGas: true,
    });
    assert.equal(mlValid.valid, true, `ML-DSA-65 live verify failed: ${mlValid.rawResult}`);
    assert.equal(mlValid.calldataBytes, 5293);

    // 2. Tampered ML-DSA-65 digest rejected on live X Layer Mainnet
    const badDigest = new Uint8Array(digestBytes);
    badDigest[0]! ^= 0xff;
    const mlInvalid = await verifyOnXLayerPrecompile({
      rpcUrl: XLAYER_MAINNET_RPC,
      algorithm: "ML-DSA-65",
      publicKey: ml.publicKey,
      message32: badDigest,
      signature: mlSig,
    });
    assert.equal(mlInvalid.valid, false, "Tampered ML-DSA-65 digest MUST be rejected");

    // 3. Valid SLH-DSA-SHA2-128s on live X Layer Mainnet (0x786C...0101)
    const slhValid = await verifyOnXLayerPrecompile({
      rpcUrl: XLAYER_MAINNET_RPC,
      algorithm: "SLH-DSA-SHA2-128s",
      publicKey: slh.publicKey,
      message32: digestBytes,
      signature: slhSig,
      estimateGas: true,
    });
    assert.equal(slhValid.valid, true, `SLH-DSA-128s live verify failed: ${slhValid.rawResult}`);
    assert.equal(slhValid.calldataBytes, 7920);

    // 4. Tampered SLH-DSA-SHA2-128s signature rejected on live X Layer Mainnet
    const badSlhSig = new Uint8Array(slhSig);
    badSlhSig[1234]! ^= 0x80;
    const slhInvalid = await verifyOnXLayerPrecompile({
      rpcUrl: XLAYER_MAINNET_RPC,
      algorithm: "SLH-DSA-SHA2-128s",
      publicKey: slh.publicKey,
      message32: digestBytes,
      signature: badSlhSig,
    });
    assert.equal(slhInvalid.valid, false, "Tampered SLH-DSA-128s sig MUST be rejected");

    await km.destroySessionKeyMaterial();
  });
});
