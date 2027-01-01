import { expect } from "chai";
import { ethers } from "hardhat";
import {
  defaultNativePolicy,
  deployCoreFixture,
  getChainNow,
  loadPQCrypto,
  NATIVE_OKB,
  OperationType,
  PRECOMPILE_MLDSA65,
  PRECOMPILE_SLHDSA128S,
  setPrecompileFaultMode,
  signMlDsaDigest,
  signSlhDsaDigest,
  ZERO_ADDRESS,
  ZERO_BYTES32,
} from "./helpers";

describe("Section 16.1 & 16.2: Cryptographic Verification & Authorization Security", () => {
  it("16.1: PQVerifierAdapter accepts valid ML-DSA/SLH-DSA vectors and fails closed on tampering, malformed inputs, and precompile faults", async () => {
    const { keys, verifier } = await deployCoreFixture();
    const digest = ethers.keccak256(ethers.toUtf8Bytes("caldapq-vector-1"));
    const digestBytes = ethers.getBytes(digest);

    const mlSig = await signMlDsaDigest(digest, keys.ownerMl);
    const slhSig = await signSlhDsaDigest(digest, keys.ownerSlh);

    // Valid vectors accepted
    expect(await verifier.verifyMlDsa(keys.ownerMl.publicKey, digestBytes, mlSig)).to.equal(
      true
    );
    expect(
      await verifier.verifySlhDsa(keys.ownerSlh.publicKey, digestBytes, slhSig)
    ).to.equal(true);

    // Modified message rejected
    const badDigest = ethers.keccak256(ethers.toUtf8Bytes("caldapq-vector-tampered"));
    expect(await verifier.verifyMlDsa(keys.ownerMl.publicKey, badDigest, mlSig)).to.equal(
      false
    );
    expect(
      await verifier.verifySlhDsa(keys.ownerSlh.publicKey, badDigest, slhSig)
    ).to.equal(false);

    // Modified public key rejected
    const badMlPk = new Uint8Array(keys.ownerMl.publicKey);
    badMlPk[0] ^= 0x01;
    expect(await verifier.verifyMlDsa(badMlPk, digestBytes, mlSig)).to.equal(false);

    const badSlhPk = new Uint8Array(keys.ownerSlh.publicKey);
    badSlhPk[0] ^= 0x01;
    expect(await verifier.verifySlhDsa(badSlhPk, digestBytes, slhSig)).to.equal(false);

    // Modified signature rejected
    const badMlSig = new Uint8Array(mlSig);
    badMlSig[10] ^= 0x01;
    expect(
      await verifier.verifyMlDsa(keys.ownerMl.publicKey, digestBytes, badMlSig)
    ).to.equal(false);

    const badSlhSig = new Uint8Array(slhSig);
    badSlhSig[10] ^= 0x01;
    expect(
      await verifier.verifySlhDsa(keys.ownerSlh.publicKey, digestBytes, badSlhSig)
    ).to.equal(false);

    // Cross-algorithm & wrong lengths rejected
    expect(
      await verifier.verifyMlDsa(keys.ownerSlh.publicKey, digestBytes, slhSig)
    ).to.equal(false);
    expect(
      await verifier.verifySlhDsa(keys.ownerMl.publicKey, digestBytes, mlSig)
    ).to.equal(false);
    expect(
      await verifier.verifyMlDsa(new Uint8Array(1952), digestBytes, mlSig)
    ).to.equal(false); // All-zero public key rejected
    expect(
      await verifier.verifySlhDsa(new Uint8Array(32), digestBytes, slhSig)
    ).to.equal(false); // All-zero SLH public key rejected
    expect(
      await verifier.verifyMlDsa(keys.ownerMl.publicKey, new Uint8Array(31), mlSig)
    ).to.equal(false);

    // Precompile fault injection: revert (1), empty return (2), value 2 (3), short garbage (4) ALL fail closed
    for (const mode of [1, 2, 3, 4]) {
      await setPrecompileFaultMode(PRECOMPILE_MLDSA65, mode);
      await setPrecompileFaultMode(PRECOMPILE_SLHDSA128S, mode);
      expect(
        await verifier.verifyMlDsa(keys.ownerMl.publicKey, digestBytes, mlSig)
      ).to.equal(false);
      expect(
        await verifier.verifySlhDsa(keys.ownerSlh.publicKey, digestBytes, slhSig)
      ).to.equal(false);
    }

    // Restore normal precompile mode and confirm valid vector passes again
    await setPrecompileFaultMode(PRECOMPILE_MLDSA65, 0);
    await setPrecompileFaultMode(PRECOMPILE_SLHDSA128S, 0);
    expect(await verifier.verifyMlDsa(keys.ownerMl.publicKey, digestBytes, mlSig)).to.equal(
      true
    );
  });

  it("16.1/16.2: Client @caldapq/pq-crypto canonical digest matches Solidity computeAuthorizationDigest byte-for-byte", async () => {
    const { vault, vaultAddr } = await deployCoreFixture();
    const pq = await loadPQCrypto();
    const [, recipient] = await ethers.getSigners();
    const now = await getChainNow();

    const solDigest = await vault.computeAuthorizationDigest(
      OperationType.WithdrawNative,
      NATIVE_OKB,
      recipient.address,
      ethers.parseEther("1"),
      ZERO_BYTES32,
      0n,
      1n,
      now - 10n,
      now + 600n
    );

    const { digestHex: tsDigest } = pq.hashCanonicalEnvelope({
      chainId: 196n,
      vault: vaultAddr as `0x${string}`,
      operationType: OperationType.WithdrawNative,
      asset: NATIVE_OKB as `0x${string}`,
      recipient: recipient.address as `0x${string}`,
      amount: ethers.parseEther("1"),
      operationDataHash: ZERO_BYTES32 as `0x${string}`,
      nonce: 0n,
      policyVersion: 1n,
      validAfter: now - 10n,
      deadline: now + 600n,
    });

    expect(tsDigest).to.equal(solDigest);
  });

  it("16.2: Rejects EVM bypass, cross-chain, cross-vault, recipient/amount tamper, timing bounds, nonce replay, stale policyVersion, cross-opType, and rotated credentials", async () => {
    const { keys, factory, vault, vaultAddr } = await deployCoreFixture();
    const [deployer, recipient, attacker] = await ethers.getSigners();

    // Deploy a second vault with same keys to test cross-vault replay
    const mlHash = ethers.keccak256(keys.ownerMl.publicKey);
    const salt2 = ethers.id("second-vault");
    const initDigest2 = await factory.computeInitDigest(
      mlHash,
      keys.ownerSlh.publicKeyHex,
      salt2
    );
    await (
      await factory.createVault({
        mlDsaPubKey: keys.ownerMl.publicKey,
        slhDsaPubKey: keys.ownerSlh.publicKeyHex,
        initSalt: salt2,
        mlDsaProofSig: await signMlDsaDigest(initDigest2, keys.ownerMl),
        slhDsaProofSig: await signSlhDsaDigest(initDigest2, keys.ownerSlh),
        nativePolicy: defaultNativePolicy(),
        enableGuardians: false,
        guardianThreshold: 0,
        guardians: [],
        recoveryDelay: 3600n,
        challengePeriod: 1800n,
        executionWindow: 3600n,
      })
    ).wait();
    const vault2Addr = await factory.vaultById(2);
    const vault2 = await ethers.getContractAt("CaldaPQVault", vault2Addr);

    // Fund both vaults
    await deployer.sendTransaction({ to: vaultAddr, value: ethers.parseEther("10") });
    await deployer.sendTransaction({ to: vault2Addr, value: ethers.parseEther("10") });

    const now = await getChainNow();
    const amount = ethers.parseEther("1");
    const validAfter = now - 60n;
    const deadline = now + 3600n;

    // 1. EVM deployer/attacker cannot withdraw with garbage or empty PQ sig
    await expect(
      vault
        .connect(deployer)
        .withdrawNative(
          recipient.address,
          amount,
          validAfter,
          deadline,
          keys.ownerMl.publicKey,
          new Uint8Array(3309),
          "0x"
        )
    ).to.be.revertedWithCustomError(vault, "InvalidMlDsaSignature");

    // Non-factory / double bindProtocolAdapter blocked
    await expect(
      vault.connect(attacker).bindProtocolAdapter(attacker.address)
    ).to.be.revertedWithCustomError(vault, "NotFactory");

    // Sign valid withdrawal for vault 1, nonce 0, policyVersion 1
    const validDigest = await vault.computeAuthorizationDigest(
      OperationType.WithdrawNative,
      NATIVE_OKB,
      recipient.address,
      amount,
      ZERO_BYTES32,
      0n,
      1n,
      validAfter,
      deadline
    );
    const validMlSig = await signMlDsaDigest(validDigest, keys.ownerMl);

    // 2. Cross-vault replay rejected (valid sig for vault1 replayed against vault2)
    await expect(
      vault2.withdrawNative(
        recipient.address,
        amount,
        validAfter,
        deadline,
        keys.ownerMl.publicKey,
        validMlSig,
        "0x"
      )
    ).to.be.revertedWithCustomError(vault2, "InvalidMlDsaSignature");

    // 3. Cross-chain replay rejected (signed for chainId 1952 submitted on chainId 196)
    const pq = await loadPQCrypto();
    const { digestHex: wrongChainDigest } = pq.hashCanonicalEnvelope({
      chainId: 1952n,
      vault: vaultAddr as `0x${string}`,
      operationType: OperationType.WithdrawNative,
      asset: NATIVE_OKB as `0x${string}`,
      recipient: recipient.address as `0x${string}`,
      amount,
      operationDataHash: ZERO_BYTES32 as `0x${string}`,
      nonce: 0n,
      policyVersion: 1n,
      validAfter,
      deadline,
    });
    const wrongChainSig = await signMlDsaDigest(wrongChainDigest, keys.ownerMl);
    await expect(
      vault.withdrawNative(
        recipient.address,
        amount,
        validAfter,
        deadline,
        keys.ownerMl.publicKey,
        wrongChainSig,
        "0x"
      )
    ).to.be.revertedWithCustomError(vault, "InvalidMlDsaSignature");

    // 4. Modified recipient rejected
    await expect(
      vault.withdrawNative(
        attacker.address,
        amount,
        validAfter,
        deadline,
        keys.ownerMl.publicKey,
        validMlSig,
        "0x"
      )
    ).to.be.revertedWithCustomError(vault, "InvalidMlDsaSignature");

    // 5. Modified amount rejected
    await expect(
      vault.withdrawNative(
        recipient.address,
        amount + 1n,
        validAfter,
        deadline,
        keys.ownerMl.publicKey,
        validMlSig,
        "0x"
      )
    ).to.be.revertedWithCustomError(vault, "InvalidMlDsaSignature");

    // 6. Not-yet-valid signature rejected
    const futureValidAfter = now + 600n;
    const futureDigest = await vault.computeAuthorizationDigest(
      OperationType.WithdrawNative,
      NATIVE_OKB,
      recipient.address,
      amount,
      ZERO_BYTES32,
      0n,
      1n,
      futureValidAfter,
      now + 3600n
    );
    const futureSig = await signMlDsaDigest(futureDigest, keys.ownerMl);
    await expect(
      vault.withdrawNative(
        recipient.address,
        amount,
        futureValidAfter,
        now + 3600n,
        keys.ownerMl.publicKey,
        futureSig,
        "0x"
      )
    ).to.be.revertedWithCustomError(vault, "AuthNotYetValid");

    // 7. Expired signature rejected
    const pastDeadline = now - 5n;
    const expiredDigest = await vault.computeAuthorizationDigest(
      OperationType.WithdrawNative,
      NATIVE_OKB,
      recipient.address,
      amount,
      ZERO_BYTES32,
      0n,
      1n,
      now - 100n,
      pastDeadline
    );
    const expiredSig = await signMlDsaDigest(expiredDigest, keys.ownerMl);
    await expect(
      vault.withdrawNative(
        recipient.address,
        amount,
        now - 100n,
        pastDeadline,
        keys.ownerMl.publicKey,
        expiredSig,
        "0x"
      )
    ).to.be.revertedWithCustomError(vault, "AuthExpired");

    // 8. Execute valid withdrawal (even submitted by attacker as EVM gas payer: PQ auth is authoritative!)
    await expect(
      vault
        .connect(attacker)
        .withdrawNative(
          recipient.address,
          amount,
          validAfter,
          deadline,
          keys.ownerMl.publicKey,
          validMlSig,
          "0x"
        )
    )
      .to.emit(vault, "WithdrawalExecuted")
      .withArgs(vaultAddr, NATIVE_OKB, recipient.address, amount, 0n);

    // 9. Duplicate nonce replay rejected
    await expect(
      vault.withdrawNative(
        recipient.address,
        amount,
        validAfter,
        deadline,
        keys.ownerMl.publicKey,
        validMlSig,
        "0x"
      )
    ).to.be.revertedWithCustomError(vault, "InvalidMlDsaSignature");

    // 10. Pre-signed withdrawal for nonce 2 under policyVersion 1 MUST fail once policyVersion increments to 2!
    const preSignedDigest = await vault.computeAuthorizationDigest(
      OperationType.WithdrawNative,
      NATIVE_OKB,
      recipient.address,
      amount,
      ZERO_BYTES32,
      2n,
      1n, // stale once policy updates
      validAfter,
      deadline
    );
    const preSignedSig = await signMlDsaDigest(preSignedDigest, keys.ownerMl);

    // Update policy at nonce 1 -> policyVersion becomes 2
    const updatedPolicy = defaultNativePolicy({ perTxLimit: ethers.parseEther("5") });
    const policyHash = ethers.keccak256(
      ethers.AbiCoder.defaultAbiCoder().encode(
        ["tuple(bool,uint256,uint256,uint256,uint64,bool)"],
        [
          [
            updatedPolicy.enabled,
            updatedPolicy.dualApprovalThreshold,
            updatedPolicy.perTxLimit,
            updatedPolicy.periodLimit,
            updatedPolicy.periodDuration,
            updatedPolicy.requireDualApprovalAboveThreshold,
          ],
        ]
      )
    );
    const policyDigest = await vault.computeAuthorizationDigest(
      OperationType.ChangeAssetPolicy,
      NATIVE_OKB,
      ZERO_ADDRESS,
      0n,
      policyHash,
      1n,
      1n,
      validAfter,
      deadline
    );
    await vault.changeAssetPolicy(
      NATIVE_OKB,
      updatedPolicy,
      validAfter,
      deadline,
      keys.ownerMl.publicKey,
      await signMlDsaDigest(policyDigest, keys.ownerMl),
      await signSlhDsaDigest(policyDigest, keys.ownerSlh)
    );
    expect(await vault.policyVersion()).to.equal(2n);

    // Now pre-signed withdrawal for nonce 2 under policyVersion 1 fails!
    await expect(
      vault.withdrawNative(
        recipient.address,
        amount,
        validAfter,
        deadline,
        keys.ownerMl.publicKey,
        preSignedSig,
        "0x"
      )
    ).to.be.revertedWithCustomError(vault, "InvalidMlDsaSignature");

    // 11. Cross-OperationType replay rejected (EmergencyFreeze signature cannot Unfreeze)
    const freezeReason = ethers.id("suspected-leak");
    const freezeDigest = await vault.computeAuthorizationDigest(
      OperationType.EmergencyFreeze,
      ZERO_ADDRESS,
      ZERO_ADDRESS,
      0n,
      freezeReason,
      2n,
      2n,
      validAfter,
      deadline
    );
    const freezeSig = await signSlhDsaDigest(freezeDigest, keys.ownerSlh);
    await vault.emergencyFreeze(freezeReason, validAfter, deadline, freezeSig);

    // Attempt to reuse freezeSig on unfreeze (same opDataHash, different opType + nonce)
    await expect(
      vault.unfreeze(freezeReason, validAfter, deadline, freezeSig)
    ).to.be.revertedWithCustomError(vault, "InvalidSlhDsaSignature");

    // 12. Rotate ML-DSA credential (nonce 3, policyVersion 2 -> 3), unfreeze (nonce 4, policyVersion 3 -> 4), confirm old ML-DSA rejected!
    const nextMlHash = ethers.keccak256(keys.nextMl.publicKey);
    const rotDigest = await vault.computeAuthorizationDigest(
      OperationType.RotateMlDsaCredential,
      ZERO_ADDRESS,
      ZERO_ADDRESS,
      0n,
      nextMlHash,
      3n,
      2n,
      validAfter,
      deadline
    );
    await vault.rotateMlDsaCredential(
      keys.nextMl.publicKey,
      validAfter,
      deadline,
      await signSlhDsaDigest(rotDigest, keys.ownerSlh),
      await signMlDsaDigest(rotDigest, keys.nextMl)
    );

    const unfreezeDigest = await vault.computeAuthorizationDigest(
      OperationType.Unfreeze,
      ZERO_ADDRESS,
      ZERO_ADDRESS,
      0n,
      ZERO_BYTES32,
      4n,
      3n,
      validAfter,
      deadline
    );
    await vault.unfreeze(
      ZERO_BYTES32,
      validAfter,
      deadline,
      await signSlhDsaDigest(unfreezeDigest, keys.ownerSlh)
    );

    const afterRotDigest = await vault.computeAuthorizationDigest(
      OperationType.WithdrawNative,
      NATIVE_OKB,
      recipient.address,
      amount,
      ZERO_BYTES32,
      5n,
      4n,
      validAfter,
      deadline
    );
    // Old ML-DSA credential rejected!
    await expect(
      vault.withdrawNative(
        recipient.address,
        amount,
        validAfter,
        deadline,
        keys.ownerMl.publicKey,
        await signMlDsaDigest(afterRotDigest, keys.ownerMl),
        "0x"
      )
    ).to.be.revertedWithCustomError(vault, "InvalidMlDsaKeyHash");

    // New ML-DSA credential succeeds!
    await expect(
      vault.withdrawNative(
        recipient.address,
        amount,
        validAfter,
        deadline,
        keys.nextMl.publicKey,
        await signMlDsaDigest(afterRotDigest, keys.nextMl),
        "0x"
      )
    ).to.emit(vault, "WithdrawalExecuted");
  });
});
