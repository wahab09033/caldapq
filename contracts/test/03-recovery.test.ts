import { expect } from "chai";
import { ethers } from "hardhat";
import { time } from "@nomicfoundation/hardhat-network-helpers";
import {
  deployCoreFixture,
  getChainNow,
  getSharedKeys,
  NATIVE_OKB,
  OperationType,
  signMlDsaDigest,
  signSlhDsaDigest,
  ZERO_ADDRESS,
  ZERO_BYTES32,
} from "./helpers";

describe("Section 16.3: Recovery State Machine, Guardian Snapshot & ADR-004 Veto", () => {
  it("supports independent SLH-compromised guardian recovery without old SLH key, blocks stolen-SLH veto, enforces delay/threshold, preserves freeze after execution, and updates registry", async () => {
    const [, g1, g2, g3, outsider, recipient] = await ethers.getSigners();
    const shared = await getSharedKeys();

    const { keys, vault, registry, vaultAddr } = await deployCoreFixture({
      enableGuardians: true,
      guardianThreshold: 2,
      guardians: [
        { guardian: g1.address, slhDsaPubKey: shared.guardian1Slh.publicKeyHex },
        { guardian: g2.address, slhDsaPubKey: shared.guardian2Slh.publicKeyHex },
        { guardian: g3.address, slhDsaPubKey: shared.guardian3Slh.publicKeyHex },
      ],
      recoveryDelay: 3600n,
      challengePeriod: 1800n,
      executionWindow: 3600n,
    });

    const [deployer] = await ethers.getSigners();
    await deployer.sendTransaction({ to: vaultAddr, value: ethers.parseEther("5") });

    const policyBefore = await vault.assetPolicies(NATIVE_OKB);
    const now = await getChainNow();
    const validAfter = now - 60n;
    const deadline = now + 86400n;

    const newMlHash = ethers.keccak256(keys.nextMl.publicKey);
    const newSlhKey = keys.nextSlh.publicKeyHex;
    const reasonHash = ethers.id("SLH_COMPROMISED_INCIDENT");
    const opHash = ethers.keccak256(
      ethers.AbiCoder.defaultAbiCoder().encode(
        ["bytes32", "bytes32", "bytes32"],
        [newMlHash, newSlhKey, reasonHash]
      )
    );

    // 1. Guardian 1 initiates recovery WITHOUT requiring old SLH-DSA key!
    const propDigest = await vault.computeAuthorizationDigest(
      OperationType.ProposeRecovery,
      ZERO_ADDRESS,
      g1.address,
      0n,
      opHash,
      0n,
      1n,
      validAfter,
      deadline
    );
    const txProp = await vault.proposeRecoveryByGuardian(
      g1.address,
      newMlHash,
      newSlhKey,
      reasonHash,
      validAfter,
      deadline,
      await signSlhDsaDigest(propDigest, keys.guardian1Slh)
    );
    await txProp.wait();
    const proposalId = await vault.activeProposalId();
    expect(proposalId).to.not.equal(ZERO_BYTES32);
    expect(await vault.frozen()).to.equal(true);
    expect(await vault.vaultState()).to.equal(2n); // RECOVERY_PENDING

    // 2. Duplicate approval by Guardian 1 rejected!
    const pData = await vault.recoveryProposals(proposalId);
    const g1ApproveDigest = await vault.computeAuthorizationDigest(
      OperationType.ApproveRecovery,
      ZERO_ADDRESS,
      g1.address,
      0n,
      proposalId,
      pData.proposalNonce,
      pData.snapshotPolicyVersion,
      validAfter,
      deadline
    );
    await expect(
      vault.approveRecovery(
        proposalId,
        g1.address,
        validAfter,
        deadline,
        await signSlhDsaDigest(g1ApproveDigest, keys.guardian1Slh)
      )
    ).to.be.revertedWithCustomError(vault, "DuplicateGuardianApproval");

    // 3. Outsider (not in snapshot) rejected!
    const outDigest = await vault.computeAuthorizationDigest(
      OperationType.ApproveRecovery,
      ZERO_ADDRESS,
      outsider.address,
      0n,
      proposalId,
      pData.proposalNonce,
      pData.snapshotPolicyVersion,
      validAfter,
      deadline
    );
    await expect(
      vault.approveRecovery(
        proposalId,
        outsider.address,
        validAfter,
        deadline,
        await signSlhDsaDigest(outDigest, keys.outsiderSlh)
      )
    ).to.be.revertedWithCustomError(vault, "NotSnapshotGuardian");

    // 4. ADR-004 Critical Test: Attacker with STOLEN old SLH-DSA key (but no ML-DSA key) CANNOT cancel guardian recovery!
    const cancelDigest = await vault.computeAuthorizationDigest(
      OperationType.CancelRecovery,
      ZERO_ADDRESS,
      ZERO_ADDRESS,
      0n,
      proposalId,
      await vault.nextOperationNonce(),
      await vault.policyVersion(),
      validAfter,
      deadline
    );
    await expect(
      vault.cancelRecovery(
        proposalId,
        validAfter,
        deadline,
        keys.ownerMl.publicKey,
        new Uint8Array(3309), // attacker lacks ML-DSA
        await signSlhDsaDigest(cancelDigest, keys.ownerSlh)
      )
    ).to.be.revertedWithCustomError(vault, "InvalidMlDsaSignature");

    // 5. Insufficient approvals (1 < 2) cannot execute even after delay!
    await time.increase(3610);
    const execDigestEarly = await vault.computeAuthorizationDigest(
      OperationType.ExecuteRecovery,
      ZERO_ADDRESS,
      ZERO_ADDRESS,
      0n,
      proposalId,
      await vault.nextOperationNonce(),
      await vault.policyVersion(),
      validAfter,
      deadline
    );
    await expect(
      vault.executeRecovery(
        proposalId,
        keys.nextMl.publicKey,
        validAfter,
        deadline,
        await signMlDsaDigest(execDigestEarly, keys.nextMl),
        await signSlhDsaDigest(execDigestEarly, keys.nextSlh)
      )
    ).to.be.revertedWithCustomError(vault, "InsufficientApprovals");

    // 6. Guardian 2 approves (reaches 2/3 threshold) -> state becomes RECOVERY_EXECUTABLE (3)!
    const g2ApproveDigest = await vault.computeAuthorizationDigest(
      OperationType.ApproveRecovery,
      ZERO_ADDRESS,
      g2.address,
      0n,
      proposalId,
      pData.proposalNonce,
      pData.snapshotPolicyVersion,
      validAfter,
      deadline
    );
    await expect(
      vault.approveRecovery(
        proposalId,
        g2.address,
        validAfter,
        deadline,
        await signSlhDsaDigest(g2ApproveDigest, keys.guardian2Slh)
      )
    ).to.emit(vault, "GuardianApproved");
    expect(await vault.vaultState()).to.equal(3n); // RECOVERY_EXECUTABLE

    // 7. Invalid new public key proof-of-possession MUST revert, leaving old credentials intact!
    await expect(
      vault.executeRecovery(
        proposalId,
        keys.nextMl.publicKey,
        validAfter,
        deadline,
        new Uint8Array(3309), // invalid proof
        await signSlhDsaDigest(execDigestEarly, keys.nextSlh)
      )
    ).to.be.revertedWithCustomError(vault, "InvalidNewCredential");
    expect(await vault.slhDsaPubKey()).to.equal(keys.ownerSlh.publicKeyHex);

    // 8. Execute recovery with valid NEW key proofs-of-possession!
    const oldRecordId = await registry.activeVaultRecordId(vaultAddr);
    await expect(
      vault.executeRecovery(
        proposalId,
        keys.nextMl.publicKey,
        validAfter,
        deadline,
        await signMlDsaDigest(execDigestEarly, keys.nextMl),
        await signSlhDsaDigest(execDigestEarly, keys.nextSlh)
      )
    ).to.emit(vault, "RecoveryExecuted");

    // Verify all post-recovery invariants:
    expect(await vault.mlDsaPubKeyHash()).to.equal(newMlHash);
    expect(await vault.slhDsaPubKey()).to.equal(newSlhKey);
    expect(await vault.policyVersion()).to.equal(2n);
    expect(await vault.frozen()).to.equal(true); // NEVER silently unfreezes!
    expect(await vault.vaultState()).to.equal(4n); // RECOVERY_COMPLETED
    expect(await ethers.provider.getBalance(vaultAddr)).to.equal(ethers.parseEther("5")); // Recovery transferred 0 funds!
    const policyAfter = await vault.assetPolicies(NATIVE_OKB);
    expect(policyAfter.perTxLimit).to.equal(policyBefore.perTxLimit); // Spending policy NOT weakened!

    // Registry superseded old vault record and created new active record!
    expect((await registry.getRecord(oldRecordId)).active).to.equal(false);
    const newRecordId = await registry.activeVaultRecordId(vaultAddr);
    expect(newRecordId).to.not.equal(oldRecordId);
    expect((await registry.getRecord(newRecordId)).active).to.equal(true);

    // 9. Executed proposal cannot execute again!
    await expect(
      vault.executeRecovery(
        proposalId,
        keys.nextMl.publicKey,
        validAfter,
        deadline,
        await signMlDsaDigest(execDigestEarly, keys.nextMl),
        await signSlhDsaDigest(execDigestEarly, keys.nextSlh)
      )
    ).to.be.revertedWithCustomError(vault, "ProposalNotActive");

    // 10. Old SLH key CANNOT unfreeze; NEW SLH key unfreezes cleanly!
    const dUnf = await vault.computeAuthorizationDigest(
      OperationType.Unfreeze,
      ZERO_ADDRESS,
      ZERO_ADDRESS,
      0n,
      proposalId,
      await vault.nextOperationNonce(),
      await vault.policyVersion(),
      validAfter,
      deadline
    );
    await expect(
      vault.unfreeze(
        proposalId,
        validAfter,
        deadline,
        await signSlhDsaDigest(dUnf, keys.ownerSlh)
      )
    ).to.be.revertedWithCustomError(vault, "InvalidSlhDsaSignature");

    await vault.unfreeze(
      proposalId,
      validAfter,
      deadline,
      await signSlhDsaDigest(dUnf, keys.nextSlh)
    );
    expect(await vault.frozen()).to.equal(false);
    expect(await vault.vaultState()).to.equal(0n); // ACTIVE

    // New ML-DSA key works for withdrawal!
    const dW = await vault.computeAuthorizationDigest(
      OperationType.WithdrawNative,
      NATIVE_OKB,
      recipient.address,
      ethers.parseEther("1"),
      ZERO_BYTES32,
      await vault.nextOperationNonce(),
      await vault.policyVersion(),
      validAfter,
      deadline
    );
    await expect(
      vault.withdrawNative(
        recipient.address,
        ethers.parseEther("1"),
        validAfter,
        deadline,
        keys.nextMl.publicKey,
        await signMlDsaDigest(dW, keys.nextMl),
        "0x"
      )
    ).to.emit(vault, "WithdrawalExecuted");
  });

  it("enforces early execution rejection, Dual-PQ owner veto inside challengePeriod, expiry, and disabled-guardian rejection", async () => {
    const [, g1, g2] = await ethers.getSigners();
    const shared = await getSharedKeys();

    // A. Vault with guardians disabled rejects guardian recovery completely
    const disabledFix = await deployCoreFixture({ enableGuardians: false });
    await expect(
      disabledFix.vault.proposeRecoveryByGuardian(
        g1.address,
        ethers.keccak256(shared.nextMl.publicKey),
        shared.nextSlh.publicKeyHex,
        ethers.id("disabled"),
        0n,
        9999999999n,
        "0x"
      )
    ).to.be.revertedWithCustomError(disabledFix.vault, "GuardiansDisabled");

    // B. Vault with guardians enabled: test early exec, Dual-PQ veto, and expiry
    const { keys, vault } = await deployCoreFixture({
      enableGuardians: true,
      guardianThreshold: 1,
      guardians: [
        { guardian: g1.address, slhDsaPubKey: shared.guardian1Slh.publicKeyHex },
        { guardian: g2.address, slhDsaPubKey: shared.guardian2Slh.publicKeyHex },
      ],
      recoveryDelay: 3600n,
      challengePeriod: 1800n,
      executionWindow: 3600n,
    });

    const now = await getChainNow();
    const validAfter = now - 60n;
    const deadline = now + 86400n;
    const newMlHash = ethers.keccak256(keys.nextMl.publicKey);
    const newSlhKey = keys.nextSlh.publicKeyHex;
    const reasonHash = ethers.id("malicious-guardian-attempt");
    const opHash = ethers.keccak256(
      ethers.AbiCoder.defaultAbiCoder().encode(
        ["bytes32", "bytes32", "bytes32"],
        [newMlHash, newSlhKey, reasonHash]
      )
    );

    const pDigest = await vault.computeAuthorizationDigest(
      OperationType.ProposeRecovery,
      ZERO_ADDRESS,
      g1.address,
      0n,
      opHash,
      0n,
      1n,
      validAfter,
      deadline
    );
    await vault.proposeRecoveryByGuardian(
      g1.address,
      newMlHash,
      newSlhKey,
      reasonHash,
      validAfter,
      deadline,
      await signSlhDsaDigest(pDigest, keys.guardian1Slh)
    );
    const prop1 = await vault.activeProposalId();

    // Early execution rejected even though 1/1 approval is already met!
    const earlyExecDigest = await vault.computeAuthorizationDigest(
      OperationType.ExecuteRecovery,
      ZERO_ADDRESS,
      ZERO_ADDRESS,
      0n,
      prop1,
      await vault.nextOperationNonce(),
      await vault.policyVersion(),
      validAfter,
      deadline
    );
    await expect(
      vault.executeRecovery(
        prop1,
        keys.nextMl.publicKey,
        validAfter,
        deadline,
        await signMlDsaDigest(earlyExecDigest, keys.nextMl),
        await signSlhDsaDigest(earlyExecDigest, keys.nextSlh)
      )
    ).to.be.revertedWithCustomError(vault, "RecoveryNotReady");

    // Intact owner cancels malicious guardian proposal via Dual-PQ inside challengePeriod!
    const cancelDigest = await vault.computeAuthorizationDigest(
      OperationType.CancelRecovery,
      ZERO_ADDRESS,
      ZERO_ADDRESS,
      0n,
      prop1,
      await vault.nextOperationNonce(),
      await vault.policyVersion(),
      validAfter,
      deadline
    );
    await expect(
      vault.cancelRecovery(
        prop1,
        validAfter,
        deadline,
        keys.ownerMl.publicKey,
        await signMlDsaDigest(cancelDigest, keys.ownerMl),
        await signSlhDsaDigest(cancelDigest, keys.ownerSlh)
      )
    ).to.emit(vault, "RecoveryCancelled");

    // Cancelled proposal cannot execute even after delay!
    await time.increase(3700);
    await expect(
      vault.executeRecovery(
        prop1,
        keys.nextMl.publicKey,
        validAfter,
        deadline,
        await signMlDsaDigest(earlyExecDigest, keys.nextMl),
        await signSlhDsaDigest(earlyExecDigest, keys.nextSlh)
      )
    ).to.be.revertedWithCustomError(vault, "ProposalNotActive");

    // Open proposal 2 and let it EXPIRE past executableAt + executionWindow (3600 + 3600 = 7200s)
    const now2 = await getChainNow();
    const pDigest2 = await vault.computeAuthorizationDigest(
      OperationType.ProposeRecovery,
      ZERO_ADDRESS,
      g2.address,
      0n,
      opHash,
      await vault.nextOperationNonce(),
      await vault.policyVersion(),
      now2 - 60n,
      now2 + 86400n
    );
    await vault.proposeRecoveryByGuardian(
      g2.address,
      newMlHash,
      newSlhKey,
      reasonHash,
      now2 - 60n,
      now2 + 86400n,
      await signSlhDsaDigest(pDigest2, keys.guardian2Slh)
    );
    const prop2 = await vault.activeProposalId();

    await time.increase(7300); // Past expiresAt!
    const expExecDigest = await vault.computeAuthorizationDigest(
      OperationType.ExecuteRecovery,
      ZERO_ADDRESS,
      ZERO_ADDRESS,
      0n,
      prop2,
      await vault.nextOperationNonce(),
      await vault.policyVersion(),
      now2 - 60n,
      now2 + 86400n
    );
    await expect(
      vault.executeRecovery(
        prop2,
        keys.nextMl.publicKey,
        now2 - 60n,
        now2 + 86400n,
        await signMlDsaDigest(expExecDigest, keys.nextMl),
        await signSlhDsaDigest(expExecDigest, keys.nextSlh)
      )
    ).to.be.revertedWithCustomError(vault, "RecoveryExpired");
  });

  it("rejects invalid guardian configurations (zero address, duplicate address, duplicate SLH key, bad threshold)", async () => {
    const [, g1, g2] = await ethers.getSigners();
    const shared = await getSharedKeys();

    // Duplicate guardian address rejected at deployment
    await expect(
      deployCoreFixture({
        enableGuardians: true,
        guardianThreshold: 2,
        guardians: [
          { guardian: g1.address, slhDsaPubKey: shared.guardian1Slh.publicKeyHex },
          { guardian: g1.address, slhDsaPubKey: shared.guardian2Slh.publicKeyHex },
        ],
      })
    ).to.be.reverted;

    // Duplicate SLH key across two guardian addresses rejected
    await expect(
      deployCoreFixture({
        enableGuardians: true,
        guardianThreshold: 2,
        guardians: [
          { guardian: g1.address, slhDsaPubKey: shared.guardian1Slh.publicKeyHex },
          { guardian: g2.address, slhDsaPubKey: shared.guardian1Slh.publicKeyHex },
        ],
      })
    ).to.be.reverted;

    // Zero address guardian rejected
    await expect(
      deployCoreFixture({
        enableGuardians: true,
        guardianThreshold: 1,
        guardians: [
          { guardian: ZERO_ADDRESS, slhDsaPubKey: shared.guardian1Slh.publicKeyHex },
        ],
      })
    ).to.be.reverted;

    // Threshold > guardian count rejected
    await expect(
      deployCoreFixture({
        enableGuardians: true,
        guardianThreshold: 3,
        guardians: [
          { guardian: g1.address, slhDsaPubKey: shared.guardian1Slh.publicKeyHex },
        ],
      })
    ).to.be.reverted;
  });
});
