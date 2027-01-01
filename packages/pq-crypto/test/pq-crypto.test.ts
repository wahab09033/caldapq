import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  AuthorizationRequest,
  buildAuthorizationPreview,
  CaldaPQAuthorizationSigner,
  CaldaPQKeyManager,
  hashCanonicalEnvelope,
  isAllZero,
  MLDSA65_CALLDATA_BYTES,
  MLDSA65_PK_BYTES,
  MLDSA65_SIG_BYTES,
  NATIVE_OKB_SENTINEL,
  OperationType,
  packMlDsaCalldata,
  packSlhDsaCalldata,
  parsePrecompileResult,
  SLHDSA128S_CALLDATA_BYTES,
  SLHDSA128S_PK_BYTES,
  SLHDSA128S_SIG_BYTES,
  verifyDigestLocally,
  XLAYER_MAINNET_CHAIN_ID,
  ZERO_ADDRESS,
  ZERO_BYTES32,
} from "../src/index.js";

const SAMPLE_VAULT = "0x4ef9111111111111111111111111111111118b12" as const;
const SAMPLE_RECIPIENT = "0x7777777777777777777777777777777777777777" as const;
const SAMPLE_ERC20 = "0x1e4a5963abfd975dcca2971c5361202a94545d40" as const;

function makeSampleRequest(
  overrides: Partial<AuthorizationRequest> = {}
): AuthorizationRequest {
  return {
    chainId: XLAYER_MAINNET_CHAIN_ID,
    vault: SAMPLE_VAULT,
    operationType: OperationType.WithdrawNative,
    asset: NATIVE_OKB_SENTINEL,
    recipient: SAMPLE_RECIPIENT,
    amount: 1_500_000_000_000_000_000n,
    operationDataHash: ZERO_BYTES32,
    nonce: 0n,
    policyVersion: 1n,
    validAfter: 1_700_000_000n,
    deadline: 1_900_000_000n,
    ...overrides,
  };
}

describe("@caldapq/pq-crypto: Canonical Envelope & ADR-002 Rules", () => {
  it("produces deterministic 32-byte digest and changes on every single field mutation", () => {
    const base = makeSampleRequest();
    const { digestHex: baseDigest } = hashCanonicalEnvelope(base);
    assert.equal(baseDigest.length, 66);

    const mutations: AuthorizationRequest[] = [
      makeSampleRequest({ chainId: 1952n }),
      makeSampleRequest({ vault: "0x1111111111111111111111111111111111111111" }),
      makeSampleRequest({
        operationType: OperationType.WithdrawToken,
        asset: SAMPLE_ERC20,
      }),
      makeSampleRequest({ recipient: "0x8888888888888888888888888888888888888888" }),
      makeSampleRequest({ amount: base.amount + 1n }),
      makeSampleRequest({
        operationDataHash:
          "0x0000000000000000000000000000000000000000000000000000000000000001",
      }),
      makeSampleRequest({ nonce: 1n }),
      makeSampleRequest({ policyVersion: 2n }),
      makeSampleRequest({ validAfter: base.validAfter + 1n }),
      makeSampleRequest({ deadline: base.deadline + 1n }),
    ];

    const seen = new Set<string>([baseDigest]);
    for (const req of mutations) {
      const { digestHex } = hashCanonicalEnvelope(req);
      assert.equal(seen.has(digestHex), false, "Mutation collided with existing digest");
      seen.add(digestHex);
    }
  });

  it("rejects ADR-002 violations (zero address as native asset, sentinel as ERC-20, invalid ranges)", () => {
    assert.throws(() =>
      hashCanonicalEnvelope(makeSampleRequest({ asset: ZERO_ADDRESS }))
    );
    assert.throws(() =>
      hashCanonicalEnvelope(
        makeSampleRequest({
          operationType: OperationType.WithdrawToken,
          asset: NATIVE_OKB_SENTINEL,
        })
      )
    );
    assert.throws(() =>
      hashCanonicalEnvelope(
        makeSampleRequest({
          operationType: OperationType.ChangeAssetPolicy,
          asset: ZERO_ADDRESS,
        })
      )
    );
    assert.throws(() =>
      hashCanonicalEnvelope(makeSampleRequest({ recipient: ZERO_ADDRESS }))
    );
    assert.throws(() => hashCanonicalEnvelope(makeSampleRequest({ amount: 0n })));
    assert.throws(() => hashCanonicalEnvelope(makeSampleRequest({ chainId: 0n })));
    assert.throws(() => hashCanonicalEnvelope(makeSampleRequest({ deadline: 0n })));
    assert.throws(() =>
      hashCanonicalEnvelope(
        makeSampleRequest({ validAfter: 2_000_000_000n, deadline: 1_900_000_000n })
      )
    );
    // Invalid EIP-55 mixed-case checksum must be rejected
    assert.throws(() =>
      hashCanonicalEnvelope(
        makeSampleRequest({
          vault: "0x4eF9111111111111111111111111111111118B12",
        })
      )
    );
  });

  it("builds human-readable preview directly tied to the canonical digest", () => {
    const req = makeSampleRequest();
    const preview = buildAuthorizationPreview(req);
    assert.equal(preview.isNativeOkb, true);
    assert.equal(preview.digestHex, hashCanonicalEnvelope(req).digestHex);
    assert.equal(preview.chainId, "196");
  });
});

describe("@caldapq/pq-crypto: Key Generation, Signing, Tamper Rejection & Wipe", () => {
  it("generates independent ML-DSA-65 and SLH-DSA-128s credentials and rejects bitflips", async () => {
    const km = new CaldaPQKeyManager();
    const ml = await km.generateMlDsaCredential();
    const slh = await km.generateSlhDsaCredential();
    const ml2 = await km.generateMlDsaCredential();

    assert.equal(ml.publicKey.length, MLDSA65_PK_BYTES);
    assert.equal(slh.publicKey.length, SLHDSA128S_PK_BYTES);
    assert.notEqual(ml.fingerprint, ml2.fingerprint, "Independent keygen must not collide");

    const signer = new CaldaPQAuthorizationSigner({ mlDsa: ml, slhDsa: slh });
    const req = makeSampleRequest();
    const { digestBytes } = hashCanonicalEnvelope(req);

    const mlSig = await signer.signRoutine(req);
    const slhSig = await signer.signEmergency(req);

    assert.equal(mlSig.length, MLDSA65_SIG_BYTES);
    assert.equal(slhSig.length, SLHDSA128S_SIG_BYTES);

    assert.equal(await signer.verifyLocally(req, mlSig, "ML-DSA-65"), true);
    assert.equal(await signer.verifyLocally(req, slhSig, "SLH-DSA-SHA2-128s"), true);

    // Cross-algorithm rejection
    assert.equal(await signer.verifyLocally(req, mlSig, "SLH-DSA-SHA2-128s"), false);
    assert.equal(await signer.verifyLocally(req, slhSig, "ML-DSA-65"), false);

    // Modified signature rejection (single bit flip)
    const tamperedMlSig = new Uint8Array(mlSig);
    tamperedMlSig[100]! ^= 0x01;
    assert.equal(await signer.verifyLocally(req, tamperedMlSig, "ML-DSA-65"), false);

    const tamperedSlhSig = new Uint8Array(slhSig);
    tamperedSlhSig[500]! ^= 0x01;
    assert.equal(
      await signer.verifyLocally(req, tamperedSlhSig, "SLH-DSA-SHA2-128s"),
      false
    );

    // Modified message rejection
    const alteredReq = makeSampleRequest({ amount: req.amount + 1n });
    assert.equal(await signer.verifyLocally(alteredReq, mlSig, "ML-DSA-65"), false);
    assert.equal(
      await signer.verifyLocally(alteredReq, slhSig, "SLH-DSA-SHA2-128s"),
      false
    );

    // Modified public key rejection
    const tamperedPk = new Uint8Array(ml.publicKey);
    tamperedPk[0]! ^= 0x01;
    assert.equal(
      verifyDigestLocally(digestBytes, mlSig, tamperedPk, "ML-DSA-65"),
      false
    );

    // Calldata packing exact byte lengths and order
    const mlCalldata = packMlDsaCalldata(ml.publicKey, mlSig, digestBytes);
    assert.equal(mlCalldata.length, MLDSA65_CALLDATA_BYTES);
    assert.deepEqual(
      mlCalldata.subarray(MLDSA65_PK_BYTES + MLDSA65_SIG_BYTES),
      digestBytes
    );

    const slhCalldata = packSlhDsaCalldata(slh.publicKey, digestBytes, slhSig);
    assert.equal(slhCalldata.length, SLHDSA128S_CALLDATA_BYTES);
    assert.deepEqual(
      slhCalldata.subarray(SLHDSA128S_PK_BYTES, SLHDSA128S_PK_BYTES + 32),
      digestBytes
    );

    // Precompile result parser fails closed on everything except exact 32-byte 0x...01
    assert.equal(
      parsePrecompileResult(
        "0x0000000000000000000000000000000000000000000000000000000000000001"
      ),
      true
    );
    assert.equal(
      parsePrecompileResult(
        "0x0000000000000000000000000000000000000000000000000000000000000000"
      ),
      false
    );
    assert.equal(parsePrecompileResult("0x01"), false);
    assert.equal(parsePrecompileResult("0x"), false);
    assert.equal(parsePrecompileResult(null), false);

    // Destroy session key material zeroes secrets and blocks subsequent signing
    await km.destroySessionKeyMaterial();
    assert.equal(isAllZero(ml.secretKey), true);
    assert.equal(isAllZero(slh.secretKey), true);
    await assert.rejects(() => signer.signRoutine(req));
    await assert.rejects(() => signer.signEmergency(req));
  });

  it("encrypts, restores, and rejects tampered backups or wrong passphrases", async () => {
    const km = new CaldaPQKeyManager();
    const slh = await km.generateSlhDsaCredential();
    const passphrase = "calda-pq-strong-passphrase-2026";

    // Weak & common NIST SP 800-63B passphrases rejected
    await assert.rejects(() =>
      km.exportEncryptedBackup({ credential: slh, passphrase: "short" })
    );
    await assert.rejects(() =>
      km.exportEncryptedBackup({ credential: slh, passphrase: "password123" })
    );
    await assert.rejects(() =>
      km.exportEncryptedBackup({ credential: slh, passphrase: "1234567890" })
    );
    await assert.rejects(() =>
      km.exportEncryptedBackup({ credential: slh, passphrase: "aaaaaaaaaa" })
    );

    const backup = await km.exportEncryptedBackup({
      credential: slh,
      passphrase,
      label: "Cold Reserve",
      iterations: 120_000,
    });

    // Wrong passphrase rejected
    await assert.rejects(() =>
      km.restoreEncryptedBackup({ backup, passphrase: "wrong-passphrase-here" })
    );

    // Tampered ciphertext rejected
    const badCipher = {
      ...backup,
      ciphertextHex: (backup.ciphertextHex.slice(0, -2) +
        (backup.ciphertextHex.endsWith("00") ? "ff" : "00")) as `0x${string}`,
    };
    await assert.rejects(() =>
      km.restoreEncryptedBackup({ backup: badCipher, passphrase })
    );

    // Tampered fingerprint / AAD rejected
    const badFp = {
      ...backup,
      fingerprint:
        "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff" as const,
    };
    await assert.rejects(() =>
      km.restoreEncryptedBackup({ backup: badFp, passphrase })
    );

    // Clean restore succeeds and signs identically verifiable authorizations
    const restored = await km.restoreEncryptedBackup({ backup, passphrase });
    assert.equal(restored.fingerprint, slh.fingerprint);
    const signer = new CaldaPQAuthorizationSigner({ slhDsa: restored });
    const req = makeSampleRequest({ operationType: OperationType.EmergencyFreeze, asset: ZERO_ADDRESS, recipient: ZERO_ADDRESS, amount: 0n });
    const sig = await signer.signEmergency(req);
    assert.equal(await signer.verifyLocally(req, sig, "SLH-DSA-SHA2-128s"), true);

    await km.destroySessionKeyMaterial();
  });
});
