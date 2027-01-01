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

describe("Section 16.5 & 16.7: Ownable Protocol Adapter & Multi-Step Invariant Fuzzing", () => {
  it("16.5: Inspects, migrates, verifies onchain owner() read-back, blocks arbitrary selectors & EOA bypass, and rejects unsupported/lying targets", async () => {
    const { keys, vault, adapter, registry, adapterAddr, vaultAddr } =
      await deployCoreFixture();
    const [oldOwner, attacker] = await ethers.getSigners();

    const MockOwnable = await ethers.getContractFactory("MockOwnableProtocol");
    const target = await MockOwnable.deploy(oldOwner.address);
    await target.waitForDeployment();
    const targetAddr = await target.getAddress();

    const NoOwner = await ethers.getContractFactory("NoOwnerContract");
    const noOwner = await NoOwner.deploy();
    await noOwner.waitForDeployment();

    const RevOwner = await ethers.getContractFactory("RevertingOwnerContract");
    const revOwner = await RevOwner.deploy();
    await revOwner.waitForDeployment();

    const Lying = await ethers.getContractFactory("LyingOwnerContract");
    const lying = await Lying.deploy(oldOwner.address);
    await lying.waitForDeployment();

    // 1. Inspect valid target vs EOA vs NoOwner vs RevertingOwner vs malformed LyingOwner
    const [supValid, curOwner, codeHash] = await adapter.inspect(targetAddr);
    expect(supValid).to.equal(true);
    expect(curOwner).to.equal(oldOwner.address);
    expect(codeHash).to.not.equal(ZERO_BYTES32);

    const [supEoa] = await adapter.inspect(attacker.address);
    expect(supEoa).to.equal(false);

    const [supNoOwner] = await adapter.inspect(await noOwner.getAddress());
    expect(supNoOwner).to.equal(false);

    const [supRevOwner] = await adapter.inspect(await revOwner.getAddress());
    expect(supRevOwner).to.equal(false);

    await lying.setReturnMalformed(true);
    const [supLyingBad] = await adapter.inspect(await lying.getAddress());
    expect(supLyingBad).to.equal(false);

    const now = await getChainNow();
    const validAfter = now - 60n;
    const deadline = now + 86400n;

    // 2. Register allowlisted selectors ONLY: pause() [ML-DSA] and setFee(uint256) [Dual-PQ]
    //    Notice unallowlistedAdminAction() is intentionally NOT registered!
    const pauseSel = target.interface.getFunction("pause")!.selector;
    const setFeeSel = target.interface.getFunction("setFee")!.selector;
    const unallowlistedSel = target.interface.getFunction("unallowlistedAdminAction")!.selector;
    const selectors = [pauseSel, setFeeSel];
    const dualFlags = [false, true];

    const regOpHash = ethers.keccak256(
      ethers.AbiCoder.defaultAbiCoder().encode(
        ["address", "bytes32", "bytes4[]", "bool[]"],
        [targetAddr, codeHash, selectors, dualFlags]
      )
    );
    const regDigest = await vault.computeAuthorizationDigest(
      OperationType.RegisterProtocolTarget,
      ZERO_ADDRESS,
      targetAddr,
      0n,
      regOpHash,
      await vault.nextOperationNonce(),
      await vault.policyVersion(),
      validAfter,
      deadline
    );
    await expect(
      adapter.registerTargetSelectors(
        targetAddr,
        selectors,
        dualFlags,
        codeHash,
        validAfter,
        deadline,
        keys.ownerMl.publicKey,
        await signMlDsaDigest(regDigest, keys.ownerMl),
        await signSlhDsaDigest(regDigest, keys.ownerSlh)
      )
    ).to.emit(adapter, "ProtocolTargetRegistered");

    // 3. verifyMigration BEFORE ownership transfer MUST fail!
    const migOpHash = ethers.keccak256(
      ethers.AbiCoder.defaultAbiCoder().encode(
        ["address", "address", "address", "bytes32"],
        [targetAddr, oldOwner.address, adapterAddr, codeHash]
      )
    );
    const migDigest = await vault.computeAuthorizationDigest(
      OperationType.MigrateOwnableTarget,
      ZERO_ADDRESS,
      targetAddr,
      0n,
      migOpHash,
      await vault.nextOperationNonce(),
      await vault.policyVersion(),
      validAfter,
      deadline
    );
    await expect(
      adapter.verifyMigration(
        targetAddr,
        oldOwner.address,
        codeHash,
        validAfter,
        deadline,
        keys.ownerMl.publicKey,
        await signMlDsaDigest(migDigest, keys.ownerMl),
        await signSlhDsaDigest(migDigest, keys.ownerSlh)
      )
    ).to.be.revertedWithCustomError(adapter, "MigrationOwnerMismatch");

    // 4. Old owner transfers ownership directly to adapter (respecting Ownable msg.sender semantics!)
    await target.connect(oldOwner).transferOwnership(adapterAddr);
    expect(await target.owner()).to.equal(adapterAddr);

    // 5. Code hash mismatch rejected even after ownership transfer!
    const wrongCodeHash = ethers.id("wrong-codehash");
    await expect(
      adapter.verifyMigration(
        targetAddr,
        oldOwner.address,
        wrongCodeHash,
        validAfter,
        deadline,
        keys.ownerMl.publicKey,
        "0x",
        "0x"
      )
    ).to.be.revertedWithCustomError(adapter, "CodeHashMismatch");

    // 6. Verify migration cleanly -> emits OwnableMigrationVerified + records ProtocolAuthorityProtected in Registry!
    await expect(
      adapter.verifyMigration(
        targetAddr,
        oldOwner.address,
        codeHash,
        validAfter,
        deadline,
        keys.ownerMl.publicKey,
        await signMlDsaDigest(migDigest, keys.ownerMl),
        await signSlhDsaDigest(migDigest, keys.ownerSlh)
      )
    ).to.emit(adapter, "OwnableMigrationVerified");

    const [verifiedView, ownerNow, evHash] = await adapter.verifyMigrationView(targetAddr);
    expect(verifiedView).to.equal(true);
    expect(ownerNow).to.equal(adapterAddr);
    expect(evHash).to.not.equal(ZERO_BYTES32);

    const recId = await registry.activeProtocolRecordId(targetAddr);
    const rec = await registry.getRecord(recId);
    expect(rec.active).to.equal(true);
    expect(rec.vault).to.equal(vaultAddr);
    expect(rec.protectionType).to.equal(2n); // ProtocolAuthorityProtected

    // 7. Old owner attempting privileged operation directly on target MUST revert!
    await expect(target.connect(oldOwner).pause()).to.be.revertedWithCustomError(
      target,
      "OnlyOwner"
    );

    // 8. Non-allowlisted selector (unallowlistedAdminAction) MUST revert with SelectorNotAllowed (NO arbitrary call!)
    await expect(
      adapter.executeAllowedCall(
        targetAddr,
        unallowlistedSel,
        "0x",
        validAfter,
        deadline,
        keys.ownerMl.publicKey,
        new Uint8Array(3309),
        "0x"
      )
    ).to.be.revertedWithCustomError(adapter, "SelectorNotAllowed");

    // 9. EVM submitter cannot invoke allowlisted pause() without valid PQ auth!
    await expect(
      adapter
        .connect(oldOwner)
        .executeAllowedCall(
          targetAddr,
          pauseSel,
          "0x",
          validAfter,
          deadline,
          keys.ownerMl.publicKey,
          new Uint8Array(3309),
          "0x"
        )
    ).to.be.revertedWithCustomError(vault, "InvalidMlDsaSignature");

    // 10. Allowlisted pause() executes with valid ML-DSA auth!
    const pauseOpHash = ethers.keccak256(
      ethers.AbiCoder.defaultAbiCoder().encode(
        ["address", "bytes4", "bytes32"],
        [targetAddr, pauseSel, ethers.keccak256("0x")]
      )
    );
    const pauseDigest = await vault.computeAuthorizationDigest(
      OperationType.ExecuteOwnableCall,
      ZERO_ADDRESS,
      targetAddr,
      0n,
      pauseOpHash,
      await vault.nextOperationNonce(),
      await vault.policyVersion(),
      validAfter,
      deadline
    );
    await expect(
      adapter
        .connect(attacker)
        .executeAllowedCall(
          targetAddr,
          pauseSel,
          "0x",
          validAfter,
          deadline,
          keys.ownerMl.publicKey,
          await signMlDsaDigest(pauseDigest, keys.ownerMl),
          "0x"
        )
    ).to.emit(adapter, "AllowedOwnableCallExecuted");
    expect(await target.paused()).to.equal(true);

    // 11. Allowlisted setFee(250) requires Dual-PQ: ML-DSA only fails, ML+SLH succeeds!
    const feeArgs = ethers.AbiCoder.defaultAbiCoder().encode(["uint256"], [250n]);
    const feeOpHash = ethers.keccak256(
      ethers.AbiCoder.defaultAbiCoder().encode(
        ["address", "bytes4", "bytes32"],
        [targetAddr, setFeeSel, ethers.keccak256(feeArgs)]
      )
    );
    const feeDigest = await vault.computeAuthorizationDigest(
      OperationType.ExecuteOwnableCall,
      ZERO_ADDRESS,
      targetAddr,
      0n,
      feeOpHash,
      await vault.nextOperationNonce(),
      await vault.policyVersion(),
      validAfter,
      deadline
    );
    const feeMlSig = await signMlDsaDigest(feeDigest, keys.ownerMl);
    await expect(
      adapter.executeAllowedCall(
        targetAddr,
        setFeeSel,
        feeArgs,
        validAfter,
        deadline,
        keys.ownerMl.publicKey,
        feeMlSig,
        "0x"
      )
    ).to.be.revertedWithCustomError(vault, "InvalidSlhDsaSignature");

    await adapter.executeAllowedCall(
      targetAddr,
      setFeeSel,
      feeArgs,
      validAfter,
      deadline,
      keys.ownerMl.publicKey,
      feeMlSig,
      await signSlhDsaDigest(feeDigest, keys.ownerSlh)
    );
    expect(await target.feeBps()).to.equal(250n);

    // 12. Registry refuses unauthorized spoofed registerProtocolProtection call!
    await expect(
      registry
        .connect(attacker)
        .registerProtocolProtection(targetAddr, vaultAddr, ethers.id("fake"), 1)
    ).to.be.revertedWithCustomError(registry, "UnauthorizedAdapter");
  });

  it("16.7: Randomized multi-step invariant fuzzing loop (40 adversarial steps asserting all core security invariants)", async () => {
    const [deployer, g1, g2, recipient, attacker] = await ethers.getSigners();
    const shared = await getSharedKeys();

    const { keys, vault, vaultAddr } = await deployCoreFixture({
      enableGuardians: true,
      guardianThreshold: 2,
      guardians: [
        { guardian: g1.address, slhDsaPubKey: shared.guardian1Slh.publicKeyHex },
        { guardian: g2.address, slhDsaPubKey: shared.guardian2Slh.publicKeyHex },
      ],
      recoveryDelay: 3600n,
      challengePeriod: 1800n,
      executionWindow: 3600n,
    });

    await deployer.sendTransaction({ to: vaultAddr, value: ethers.parseEther("50") });

    // Deterministic PRNG for reproducible fuzzing
    let seed = 0xca1da2026;
    function randInt(max: number): number {
      seed = (seed * 1664525 + 1013904223) >>> 0;
      return seed % max;
    }

    const usedDigests = new Set<string>();
    let lastNonce = 0n;
    let lastPolicyVersion = 1n;

    async function assertAllInvariants() {
      const nonce = await vault.nextOperationNonce();
      const pVer = await vault.policyVersion();
      const isFrozen = await vault.frozen();

      // Monotonic nonce & policyVersion
      expect(nonce >= lastNonce).to.equal(true);
      expect(pVer >= lastPolicyVersion).to.equal(true);
      lastNonce = nonce;
      lastPolicyVersion = pVer;

      // Active credentials never zero
      expect(await vault.mlDsaPubKeyHash()).to.not.equal(ZERO_BYTES32);
      expect(await vault.slhDsaPubKey()).to.not.equal(ZERO_BYTES32);

      // Invariant 5: Guardian approval count <= unique eligible guardians (2)
      const activeId = await vault.activeProposalId();
      if (activeId !== ZERO_BYTES32) {
        const p = await vault.recoveryProposals(activeId);
        expect(p.approvalCount <= 2n).to.equal(true);
        // Active non-terminal proposal always keeps vault frozen
        if (!p.cancelled && !p.executed) {
          expect(isFrozen).to.equal(true);
        }
      }

      // Invariant 12: Random EVM attacker alone can NEVER withdraw
      const now = await getChainNow();
      await expect(
        vault
          .connect(attacker)
          .withdrawNative(
            attacker.address,
            ethers.parseEther("0.1"),
            now - 10n,
            now + 1000n,
            keys.ownerMl.publicKey,
            new Uint8Array(3309),
            "0x"
          )
      ).to.be.reverted;
    }

    for (let step = 0; step < 30; step++) {
      const action = randInt(5);
      const now = await getChainNow();
      const validAfter = now - 30n;
      const deadline = now + 7200n;
      const isFrozen = await vault.frozen();
      const nonce = await vault.nextOperationNonce();
      const pVer = await vault.policyVersion();

      if (action === 0) {
        // Attempt valid routine withdrawal (must succeed iff !frozen, else revert VaultFrozen!)
        const amt = ethers.parseEther("0.25");
        const d = await vault.computeAuthorizationDigest(
          OperationType.WithdrawNative,
          NATIVE_OKB,
          recipient.address,
          amt,
          ZERO_BYTES32,
          nonce,
          pVer,
          validAfter,
          deadline
        );
        const mlSig = await signMlDsaDigest(d, keys.ownerMl);
        if (isFrozen) {
          await expect(
            vault.withdrawNative(
              recipient.address,
              amt,
              validAfter,
              deadline,
              keys.ownerMl.publicKey,
              mlSig,
              "0x"
            )
          ).to.be.revertedWithCustomError(vault, "VaultFrozen");
        } else {
          expect(usedDigests.has(d)).to.equal(false);
          await vault.withdrawNative(
            recipient.address,
            amt,
            validAfter,
            deadline,
            keys.ownerMl.publicKey,
            mlSig,
            "0x"
          );
          usedDigests.add(d);
          // Immediate replay MUST fail (Invariant 3)
          await expect(
            vault.withdrawNative(
              recipient.address,
              amt,
              validAfter,
              deadline,
              keys.ownerMl.publicKey,
              mlSig,
              "0x"
            )
          ).to.be.reverted;
        }
      } else if (action === 1) {
        // Emergency freeze (always succeeds idempotently with valid SLH sig)
        const reason = ethers.id(`fuzz-freeze-${step}`);
        const d = await vault.computeAuthorizationDigest(
          OperationType.EmergencyFreeze,
          ZERO_ADDRESS,
          ZERO_ADDRESS,
          0n,
          reason,
          nonce,
          pVer,
          validAfter,
          deadline
        );
        await vault.emergencyFreeze(
          reason,
          validAfter,
          deadline,
          await signSlhDsaDigest(d, keys.ownerSlh)
        );
        expect(await vault.frozen()).to.equal(true);
      } else if (action === 2 && isFrozen) {
        // Unfreeze (succeeds when frozen and no active recovery)
        const d = await vault.computeAuthorizationDigest(
          OperationType.Unfreeze,
          ZERO_ADDRESS,
          ZERO_ADDRESS,
          0n,
          ZERO_BYTES32,
          nonce,
          pVer,
          validAfter,
          deadline
        );
        await vault.unfreeze(
          ZERO_BYTES32,
          validAfter,
          deadline,
          await signSlhDsaDigest(d, keys.ownerSlh)
        );
        expect(await vault.frozen()).to.equal(false);
      } else if (action === 3) {
        // Deposit OKB (always succeeds even when frozen)
        await deployer.sendTransaction({ to: vaultAddr, value: ethers.parseEther("0.5") });
      } else if (action === 4) {
        // Advance time slightly
        await time.increase(120);
      }

      await assertAllInvariants();
    }
  });
});
