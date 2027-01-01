import { expect } from "chai";
import { ethers } from "hardhat";
import { time } from "@nomicfoundation/hardhat-network-helpers";
import {
  deployCoreFixture,
  getChainNow,
  getSharedKeys,
  OperationType,
  signMlDsaDigest,
  signSlhDsaDigest,
  ZERO_ADDRESS,
  ZERO_BYTES32,
} from "./helpers";

describe("Red-Team Adversarial Break Suite (Vectors A-G)", () => {
  it("blocks pre-signed protocol adapter calls while vault is frozen and detects post-migration lying owner() drift", async () => {
    const { keys, vault, adapter, registry, adapterAddr, vaultAddr } =
      await deployCoreFixture();
    const [oldOwner, attacker] = await ethers.getSigners();

    const Lying = await ethers.getContractFactory("LyingOwnerContract");
    const lying = await Lying.deploy(adapterAddr);
    await lying.waitForDeployment();
    const lyingAddr = await lying.getAddress();
    const [, , lyingCodeHash] = await adapter.inspect(lyingAddr);

    const now = await getChainNow();
    const validAfter = now - 60n;
    const deadline = now + 86400n;

    // 1. Register a selector and verify migration while lying reports adapterAddr
    const dummySel = "0x12345678";
    const regOpHash = ethers.keccak256(
      ethers.AbiCoder.defaultAbiCoder().encode(
        ["address", "bytes32", "bytes4[]", "bool[]"],
        [lyingAddr, lyingCodeHash, [dummySel], [false]]
      )
    );
    const regDigest = await vault.computeAuthorizationDigest(
      OperationType.RegisterProtocolTarget,
      ZERO_ADDRESS,
      lyingAddr,
      0n,
      regOpHash,
      await vault.nextOperationNonce(),
      await vault.policyVersion(),
      validAfter,
      deadline
    );
    await adapter.registerTargetSelectors(
      lyingAddr,
      [dummySel],
      [false],
      lyingCodeHash,
      validAfter,
      deadline,
      keys.ownerMl.publicKey,
      await signMlDsaDigest(regDigest, keys.ownerMl),
      await signSlhDsaDigest(regDigest, keys.ownerSlh)
    );

    const migOpHash = ethers.keccak256(
      ethers.AbiCoder.defaultAbiCoder().encode(
        ["address", "address", "address", "bytes32"],
        [lyingAddr, oldOwner.address, adapterAddr, lyingCodeHash]
      )
    );
    const migDigest = await vault.computeAuthorizationDigest(
      OperationType.MigrateOwnableTarget,
      ZERO_ADDRESS,
      lyingAddr,
      0n,
      migOpHash,
      await vault.nextOperationNonce(),
      await vault.policyVersion(),
      validAfter,
      deadline
    );
    await adapter.verifyMigration(
      lyingAddr,
      oldOwner.address,
      lyingCodeHash,
      validAfter,
      deadline,
      keys.ownerMl.publicKey,
      await signMlDsaDigest(migDigest, keys.ownerMl),
      await signSlhDsaDigest(migDigest, keys.ownerSlh)
    );
    expect((await adapter.verifyMigrationView(lyingAddr))[0]).to.equal(true);

    // 2. Freeze vault -> pre-signed executeAllowedCall MUST fail with VaultFrozen!
    const freezeReason = ethers.id("freeze-protocol-calls");
    const fDigest = await vault.computeAuthorizationDigest(
      OperationType.EmergencyFreeze,
      ZERO_ADDRESS,
      ZERO_ADDRESS,
      0n,
      freezeReason,
      await vault.nextOperationNonce(),
      await vault.policyVersion(),
      validAfter,
      deadline
    );
    await vault.emergencyFreeze(
      freezeReason,
      validAfter,
      deadline,
      await signSlhDsaDigest(fDigest, keys.ownerSlh)
    );

    const callOpHash = ethers.keccak256(
      ethers.AbiCoder.defaultAbiCoder().encode(
        ["address", "bytes4", "bytes32"],
        [lyingAddr, dummySel, ethers.keccak256("0x")]
      )
    );
    const callDigest = await vault.computeAuthorizationDigest(
      OperationType.ExecuteOwnableCall,
      ZERO_ADDRESS,
      lyingAddr,
      0n,
      callOpHash,
      await vault.nextOperationNonce(),
      await vault.policyVersion(),
      validAfter,
      deadline
    );
    await expect(
      adapter.executeAllowedCall(
        lyingAddr,
        dummySel,
        "0x",
        validAfter,
        deadline,
        keys.ownerMl.publicKey,
        await signMlDsaDigest(callDigest, keys.ownerMl),
        "0x"
      )
    ).to.be.revertedWithCustomError(vault, "VaultFrozen");

    // 3. Lying target flips owner() away from adapter -> verifyMigrationView immediately returns false!
    await lying.setFakeOwner(attacker.address);
    const [stillVerified, ownerNow] = await adapter.verifyMigrationView(lyingAddr);
    expect(stillVerified).to.equal(false);
    expect(ownerNow).to.equal(attacker.address);

    // 4. Unregistered rogue caller cannot forge registry rotation or vault registration!
    await expect(
      registry.connect(attacker).onVaultKeyRotated(ethers.id("a"), ethers.id("b"), 2)
    ).to.be.revertedWithCustomError(registry, "UnauthorizedVault");
    await expect(
      registry.connect(attacker).registerVault(vaultAddr, ethers.id("a"), ethers.id("b"), 1)
    ).to.be.revertedWithCustomError(registry, "UnauthorizedFactory");
  });

  it("blocks guardian recovery cancellation after challengePeriod ends, blocks stolen-ML-only veto, and verifies voluntary SLH rotation", async () => {
    const [, g1, g2] = await ethers.getSigners();
    const shared = await getSharedKeys();

    const { keys, vault } = await deployCoreFixture({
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

    const now = await getChainNow();
    const validAfter = now - 60n;
    const deadline = now + 86400n;

    // 1. Voluntary Dual-PQ SLH-DSA rotation -> old SLH immediately rejected!
    const rotSlhDigest = await vault.computeAuthorizationDigest(
      OperationType.RotateSlhDsaCredential,
      ZERO_ADDRESS,
      ZERO_ADDRESS,
      0n,
      keys.nextSlh.publicKeyHex,
      await vault.nextOperationNonce(),
      await vault.policyVersion(),
      validAfter,
      deadline
    );
    await vault.rotateSlhDsaCredential(
      keys.nextSlh.publicKeyHex,
      validAfter,
      deadline,
      keys.ownerMl.publicKey,
      await signMlDsaDigest(rotSlhDigest, keys.ownerMl),
      await signSlhDsaDigest(rotSlhDigest, keys.ownerSlh),
      await signSlhDsaDigest(rotSlhDigest, keys.nextSlh)
    );
    expect(await vault.slhDsaPubKey()).to.equal(keys.nextSlh.publicKeyHex);

    // Old SLH key CANNOT freeze anymore!
    const oldFreezeDigest = await vault.computeAuthorizationDigest(
      OperationType.EmergencyFreeze,
      ZERO_ADDRESS,
      ZERO_ADDRESS,
      0n,
      ethers.id("old-slh"),
      await vault.nextOperationNonce(),
      await vault.policyVersion(),
      validAfter,
      deadline
    );
    await expect(
      vault.emergencyFreeze(
        ethers.id("old-slh"),
        validAfter,
        deadline,
        await signSlhDsaDigest(oldFreezeDigest, keys.ownerSlh)
      )
    ).to.be.revertedWithCustomError(vault, "InvalidSlhDsaSignature");

    // 2. Guardian opens recovery proposal
    const newMlHash = ethers.keccak256(keys.nextMl.publicKey);
    const reasonHash = ethers.id("challenge-window-test");
    const opHash = ethers.keccak256(
      ethers.AbiCoder.defaultAbiCoder().encode(
        ["bytes32", "bytes32", "bytes32"],
        [newMlHash, keys.ownerSlh.publicKeyHex, reasonHash]
      )
    );
    const propDigest = await vault.computeAuthorizationDigest(
      OperationType.ProposeRecovery,
      ZERO_ADDRESS,
      g1.address,
      0n,
      opHash,
      await vault.nextOperationNonce(),
      await vault.policyVersion(),
      validAfter,
      deadline
    );
    await vault.proposeRecoveryByGuardian(
      g1.address,
      newMlHash,
      keys.ownerSlh.publicKeyHex,
      reasonHash,
      validAfter,
      deadline,
      await signSlhDsaDigest(propDigest, keys.guardian1Slh)
    );
    const propId = await vault.activeProposalId();

    // 3. Stolen ML-DSA-only (without active SLH-DSA) CANNOT cancel guardian recovery!
    const cancelDigest = await vault.computeAuthorizationDigest(
      OperationType.CancelRecovery,
      ZERO_ADDRESS,
      ZERO_ADDRESS,
      0n,
      propId,
      await vault.nextOperationNonce(),
      await vault.policyVersion(),
      validAfter,
      deadline
    );
    await expect(
      vault.cancelRecovery(
        propId,
        validAfter,
        deadline,
        keys.ownerMl.publicKey,
        await signMlDsaDigest(cancelDigest, keys.ownerMl),
        new Uint8Array(7856)
      )
    ).to.be.revertedWithCustomError(vault, "InvalidSlhDsaSignature");

    // 4. Advance past challengePeriod (1800s) -> even Dual-PQ owner veto MUST fail with ChallengePeriodEnded!
    await time.increase(1810);
    await expect(
      vault.cancelRecovery(
        propId,
        validAfter,
        deadline,
        keys.ownerMl.publicKey,
        await signMlDsaDigest(cancelDigest, keys.ownerMl),
        await signSlhDsaDigest(cancelDigest, keys.nextSlh)
      )
    ).to.be.revertedWithCustomError(vault, "ChallengePeriodEnded");
  });
});
