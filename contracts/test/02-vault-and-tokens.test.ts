import { expect } from "chai";
import { ethers } from "hardhat";
import { time } from "@nomicfoundation/hardhat-network-helpers";
import {
  defaultNativePolicy,
  deployCoreFixture,
  getChainNow,
  NATIVE_OKB,
  OperationType,
  signMlDsaDigest,
  signSlhDsaDigest,
  ZERO_ADDRESS,
  ZERO_BYTES32,
} from "./helpers";

function encodePolicyHash(p: ReturnType<typeof defaultNativePolicy>): string {
  return ethers.keccak256(
    ethers.AbiCoder.defaultAbiCoder().encode(
      ["tuple(bool,uint256,uint256,uint256,uint64,bool)"],
      [
        [
          p.enabled,
          p.dualApprovalThreshold,
          p.perTxLimit,
          p.periodLimit,
          p.periodDuration,
          p.requireDualApprovalAboveThreshold,
        ],
      ]
    )
  );
}

describe("Section 16.4 & Section 8: Vault Custody, Malicious ERC-20s, Spend Windows & Freeze", () => {
  it("enforces dual-approval threshold, per-tx limit, rolling bucket period rollover, and failed native transfer rollback", async () => {
    const { keys, vault, vaultAddr } = await deployCoreFixture({
      nativePolicy: defaultNativePolicy({
        dualApprovalThreshold: ethers.parseEther("2"),
        perTxLimit: ethers.parseEther("5"),
        periodLimit: ethers.parseEther("6"),
        periodDuration: 3600n,
        requireDualApprovalAboveThreshold: true,
      }),
    });
    const [deployer, recipient] = await ethers.getSigners();
    await deployer.sendTransaction({ to: vaultAddr, value: ethers.parseEther("20") });

    const now = await getChainNow();
    const validAfter = now - 60n;
    const deadline = now + 86400n;

    // 1. Amount > dualApprovalThreshold (3 OKB) with ML-DSA only MUST fail!
    const amt3 = ethers.parseEther("3");
    const d0 = await vault.computeAuthorizationDigest(
      OperationType.WithdrawNative,
      NATIVE_OKB,
      recipient.address,
      amt3,
      ZERO_BYTES32,
      0n,
      1n,
      validAfter,
      deadline
    );
    const mlSig0 = await signMlDsaDigest(d0, keys.ownerMl);
    await expect(
      vault.withdrawNative(
        recipient.address,
        amt3,
        validAfter,
        deadline,
        keys.ownerMl.publicKey,
        mlSig0,
        "0x"
      )
    ).to.be.revertedWithCustomError(vault, "InvalidSlhDsaSignature");

    // 2. With BOTH ML-DSA + SLH-DSA, 3 OKB succeeds!
    const slhSig0 = await signSlhDsaDigest(d0, keys.ownerSlh);
    await expect(
      vault.withdrawNative(
        recipient.address,
        amt3,
        validAfter,
        deadline,
        keys.ownerMl.publicKey,
        mlSig0,
        slhSig0
      )
    ).to.emit(vault, "WithdrawalExecuted");

    // 3. Amount > perTxLimit (5.1 OKB) fails even with Dual-PQ!
    const overTx = ethers.parseEther("5.1");
    const dOverTx = await vault.computeAuthorizationDigest(
      OperationType.WithdrawNative,
      NATIVE_OKB,
      recipient.address,
      overTx,
      ZERO_BYTES32,
      1n,
      1n,
      validAfter,
      deadline
    );
    await expect(
      vault.withdrawNative(
        recipient.address,
        overTx,
        validAfter,
        deadline,
        keys.ownerMl.publicKey,
        await signMlDsaDigest(dOverTx, keys.ownerMl),
        await signSlhDsaDigest(dOverTx, keys.ownerSlh)
      )
    ).to.be.revertedWithCustomError(vault, "ExceedsPerTxLimit");

    // 4. Cumulative spend in same bucket > periodLimit (3 + 4 = 7 > 6) fails!
    const amt4 = ethers.parseEther("4");
    const dOverPeriod = await vault.computeAuthorizationDigest(
      OperationType.WithdrawNative,
      NATIVE_OKB,
      recipient.address,
      amt4,
      ZERO_BYTES32,
      1n,
      1n,
      validAfter,
      deadline
    );
    await expect(
      vault.withdrawNative(
        recipient.address,
        amt4,
        validAfter,
        deadline,
        keys.ownerMl.publicKey,
        await signMlDsaDigest(dOverPeriod, keys.ownerMl),
        await signSlhDsaDigest(dOverPeriod, keys.ownerSlh)
      )
    ).to.be.revertedWithCustomError(vault, "ExceedsPeriodLimit");

    // 5. Failed native transfer (RejectingNativeReceiver) rolls back nonce and spend accounting!
    const Rejecter = await ethers.getContractFactory("RejectingNativeReceiver");
    const rejecter = await Rejecter.deploy();
    await rejecter.waitForDeployment();
    const rejecterAddr = await rejecter.getAddress();

    const amt1 = ethers.parseEther("1");
    const dRej = await vault.computeAuthorizationDigest(
      OperationType.WithdrawNative,
      NATIVE_OKB,
      rejecterAddr,
      amt1,
      ZERO_BYTES32,
      1n,
      1n,
      validAfter,
      deadline
    );
    await expect(
      vault.withdrawNative(
        rejecterAddr,
        amt1,
        validAfter,
        deadline,
        keys.ownerMl.publicKey,
        await signMlDsaDigest(dRej, keys.ownerMl),
        "0x"
      )
    ).to.be.revertedWithCustomError(vault, "NativeTransferFailed");
    expect(await vault.nextOperationNonce()).to.equal(1n);
    const swAfterFail = await vault.spendWindows(NATIVE_OKB);
    expect(swAfterFail.spent).to.equal(amt3);

    // 6. Advance time past the 3600s bucket boundary -> rolling window resets and 4 OKB succeeds!
    await time.increase(3605);
    await expect(
      vault.withdrawNative(
        recipient.address,
        amt4,
        validAfter,
        deadline,
        keys.ownerMl.publicKey,
        await signMlDsaDigest(dOverPeriod, keys.ownerMl),
        await signSlhDsaDigest(dOverPeriod, keys.ownerSlh)
      )
    ).to.emit(vault, "WithdrawalExecuted");
    const swReset = await vault.spendWindows(NATIVE_OKB);
    expect(swReset.spent).to.equal(amt4);
  });

  it("handles standard, unusual-decimal, and no-return ERC-20s while rejecting false-return, reverting, fee-on-transfer, rebasing, and reentrant tokens", async () => {
    const { keys, vault, vaultAddr } = await deployCoreFixture();
    const [deployer, recipient] = await ethers.getSigners();
    await deployer.sendTransaction({ to: vaultAddr, value: ethers.parseEther("5") });

    const Standard = await ethers.getContractFactory("StandardERC20");
    const usdt6 = await Standard.deploy("Tether", "USDT", 6);
    const weird0 = await Standard.deploy("ZeroDec", "ZDC", 0);
    const weird27 = await Standard.deploy("RayToken", "RAY", 27);
    const NoRet = await ethers.getContractFactory("NoReturnERC20");
    const noRet = await NoRet.deploy();
    const FalseRet = await ethers.getContractFactory("FalseReturnERC20");
    const falseRet = await FalseRet.deploy();
    const RevTok = await ethers.getContractFactory("RevertingERC20");
    const revTok = await RevTok.deploy();
    const FeeTok = await ethers.getContractFactory("FeeOnTransferERC20");
    const feeTok = await FeeTok.deploy();
    const RebaseTok = await ethers.getContractFactory("RebasingERC20");
    const rebaseTok = await RebaseTok.deploy();
    const ReentTok = await ethers.getContractFactory("ReentrantERC20");
    const reentTok = await ReentTok.deploy();

    const tokens = [
      usdt6,
      weird0,
      weird27,
      noRet,
      falseRet,
      revTok,
      feeTok,
      rebaseTok,
      reentTok,
    ];
    for (const t of tokens) {
      await t.waitForDeployment();
      await (t as any).mint(vaultAddr, 10n ** 28n);
    }

    const now = await getChainNow();
    const validAfter = now - 60n;
    const deadline = now + 86400n;

    // Enable all test tokens via Dual-PQ ChangeAssetPolicy
    const tokPolicy = defaultNativePolicy({
      dualApprovalThreshold: 10n ** 26n,
      perTxLimit: 10n ** 27n,
      periodLimit: 10n ** 27n,
      periodDuration: 86400n,
      requireDualApprovalAboveThreshold: false,
    });
    const tokPolHash = encodePolicyHash(tokPolicy);

    for (const t of tokens) {
      const addr = await t.getAddress();
      const nonce = await vault.nextOperationNonce();
      const pVer = await vault.policyVersion();
      const digest = await vault.computeAuthorizationDigest(
        OperationType.ChangeAssetPolicy,
        addr,
        ZERO_ADDRESS,
        0n,
        tokPolHash,
        nonce,
        pVer,
        validAfter,
        deadline
      );
      await vault.changeAssetPolicy(
        addr,
        tokPolicy,
        validAfter,
        deadline,
        keys.ownerMl.publicKey,
        await signMlDsaDigest(digest, keys.ownerMl),
        await signSlhDsaDigest(digest, keys.ownerSlh)
      );
    }

    async function tryWithdrawToken(tokenAddr: string, amt: bigint) {
      const nonce = await vault.nextOperationNonce();
      const pVer = await vault.policyVersion();
      const d = await vault.computeAuthorizationDigest(
        OperationType.WithdrawToken,
        tokenAddr,
        recipient.address,
        amt,
        ZERO_BYTES32,
        nonce,
        pVer,
        validAfter,
        deadline
      );
      const mlSig = await signMlDsaDigest(d, keys.ownerMl);
      return vault.withdrawToken(
        tokenAddr,
        recipient.address,
        amt,
        validAfter,
        deadline,
        keys.ownerMl.publicKey,
        mlSig,
        "0x"
      );
    }

    // Standard 6-dec, 0-dec, 27-dec, and NoReturnERC20 ALL succeed with exact accounting!
    await expect(tryWithdrawToken(await usdt6.getAddress(), 500_000_000n)).to.emit(
      vault,
      "WithdrawalExecuted"
    );
    expect(await usdt6.balanceOf(recipient.address)).to.equal(500_000_000n);

    await expect(tryWithdrawToken(await weird0.getAddress(), 42n)).to.emit(
      vault,
      "WithdrawalExecuted"
    );
    expect(await weird0.balanceOf(recipient.address)).to.equal(42n);

    await expect(tryWithdrawToken(await weird27.getAddress(), 10n ** 25n)).to.emit(
      vault,
      "WithdrawalExecuted"
    );
    expect(await weird27.balanceOf(recipient.address)).to.equal(10n ** 25n);

    await expect(tryWithdrawToken(await noRet.getAddress(), 1_000_000n)).to.emit(
      vault,
      "WithdrawalExecuted"
    );
    expect(await noRet.balanceOf(recipient.address)).to.equal(1_000_000n);

    // Malicious tokens MUST revert AND leave nonce + spend unchanged!
    const nonceBeforeBad = await vault.nextOperationNonce();

    await expect(
      tryWithdrawToken(await falseRet.getAddress(), 1000n)
    ).to.be.revertedWithCustomError(vault, "TokenTransferFailed");
    expect(await vault.nextOperationNonce()).to.equal(nonceBeforeBad);

    await expect(
      tryWithdrawToken(await revTok.getAddress(), 1000n)
    ).to.be.revertedWithCustomError(vault, "TokenTransferFailed");
    expect(await vault.nextOperationNonce()).to.equal(nonceBeforeBad);

    await expect(
      tryWithdrawToken(await feeTok.getAddress(), 1000n)
    ).to.be.revertedWithCustomError(vault, "FeeOrRebaseTokenRejected");
    expect(await vault.nextOperationNonce()).to.equal(nonceBeforeBad);
    expect((await vault.spendWindows(await feeTok.getAddress())).spent).to.equal(0n);

    await expect(
      tryWithdrawToken(await rebaseTok.getAddress(), 1000n)
    ).to.be.revertedWithCustomError(vault, "FeeOrRebaseTokenRejected");
    expect(await vault.nextOperationNonce()).to.equal(nonceBeforeBad);
    expect((await vault.spendWindows(await rebaseTok.getAddress())).spent).to.equal(0n);

    // Reentrant ERC-20 attack attempt MUST fail cleanly!
    const reentAddr = await reentTok.getAddress();
    const reentInnerData = vault.interface.encodeFunctionData("withdrawNative", [
      recipient.address,
      ethers.parseEther("1"),
      validAfter,
      deadline,
      keys.ownerMl.publicKey,
      new Uint8Array(3309),
      "0x",
    ]);
    await reentTok.configureAttack(vaultAddr, reentInnerData);
    await expect(tryWithdrawToken(reentAddr, 1000n)).to.be.revertedWithCustomError(
      vault,
      "TokenTransferFailed"
    );
    expect(await reentTok.reentrancySucceeded()).to.equal(false);
    expect(await vault.nextOperationNonce()).to.equal(nonceBeforeBad);

    // Reentrant native receiver attack attempt MUST fail inner call via ReentrancyBlocked!
    const ReentNative = await ethers.getContractFactory("ReentrantNativeReceiver");
    const reentNative = await ReentNative.deploy();
    await reentNative.waitForDeployment();
    const reentNativeAddr = await reentNative.getAddress();
    await reentNative.configureAttack(vaultAddr, reentInnerData);

    const nCur = await vault.nextOperationNonce();
    const pCur = await vault.policyVersion();
    const dNat = await vault.computeAuthorizationDigest(
      OperationType.WithdrawNative,
      NATIVE_OKB,
      reentNativeAddr,
      ethers.parseEther("1"),
      ZERO_BYTES32,
      nCur,
      pCur,
      validAfter,
      deadline
    );
    await vault.withdrawNative(
      reentNativeAddr,
      ethers.parseEther("1"),
      validAfter,
      deadline,
      keys.ownerMl.publicKey,
      await signMlDsaDigest(dNat, keys.ownerMl),
      "0x"
    );
    expect(await reentNative.attempted()).to.equal(true);
    expect(await reentNative.reentrancySucceeded()).to.equal(false);

    // ADR-002 & input sanity: zero recipient, zero amount, zero sentinel, native sentinel on withdrawToken
    await expect(
      vault.withdrawNative(ZERO_ADDRESS, 100n, validAfter, deadline, "0x", "0x", "0x")
    ).to.be.revertedWithCustomError(vault, "InvalidRecipient");
    await expect(
      vault.withdrawNative(recipient.address, 0n, validAfter, deadline, "0x", "0x", "0x")
    ).to.be.revertedWithCustomError(vault, "InvalidAmount");
    await expect(
      vault.withdrawToken(ZERO_ADDRESS, recipient.address, 100n, validAfter, deadline, "0x", "0x", "0x")
    ).to.be.revertedWithCustomError(vault, "InvalidAssetSentinel");
    await expect(
      vault.withdrawToken(NATIVE_OKB, recipient.address, 100n, validAfter, deadline, "0x", "0x", "0x")
    ).to.be.revertedWithCustomError(vault, "InvalidAssetSentinel");
  });

  it("enforces freeze invariants: idempotent freeze, blocks withdrawals & policy weakening, allows deposits, requires SLH-DSA unfreeze", async () => {
    const { keys, vault, vaultAddr } = await deployCoreFixture();
    const [deployer, recipient] = await ethers.getSigners();
    await deployer.sendTransaction({ to: vaultAddr, value: ethers.parseEther("5") });

    const now = await getChainNow();
    const validAfter = now - 60n;
    const deadline = now + 86400n;

    // 1. Activate emergency freeze via SLH-DSA
    const reason1 = ethers.id("ml-dsa-key-leak");
    const dFreeze1 = await vault.computeAuthorizationDigest(
      OperationType.EmergencyFreeze,
      ZERO_ADDRESS,
      ZERO_ADDRESS,
      0n,
      reason1,
      0n,
      1n,
      validAfter,
      deadline
    );
    await expect(
      vault.emergencyFreeze(
        reason1,
        validAfter,
        deadline,
        await signSlhDsaDigest(dFreeze1, keys.ownerSlh)
      )
    )
      .to.emit(vault, "EmergencyFreezeActivated")
      .withArgs(vaultAddr, reason1);
    expect(await vault.frozen()).to.equal(true);
    expect(await vault.vaultState()).to.equal(1n); // FROZEN

    // 2. Idempotent second freeze succeeds without corrupting state
    const reason2 = ethers.id("second-freeze-signal");
    const dFreeze2 = await vault.computeAuthorizationDigest(
      OperationType.EmergencyFreeze,
      ZERO_ADDRESS,
      ZERO_ADDRESS,
      0n,
      reason2,
      1n,
      1n,
      validAfter,
      deadline
    );
    await vault.emergencyFreeze(
      reason2,
      validAfter,
      deadline,
      await signSlhDsaDigest(dFreeze2, keys.ownerSlh)
    );
    expect(await vault.frozen()).to.equal(true);

    // 3. Deposits STILL work while frozen (Section 8.2)
    await expect(
      deployer.sendTransaction({ to: vaultAddr, value: ethers.parseEther("1") })
    ).to.emit(vault, "NativeDeposited");

    // 4. Withdrawals blocked while frozen even with valid PQ signature!
    const dW = await vault.computeAuthorizationDigest(
      OperationType.WithdrawNative,
      NATIVE_OKB,
      recipient.address,
      ethers.parseEther("1"),
      ZERO_BYTES32,
      2n,
      1n,
      validAfter,
      deadline
    );
    await expect(
      vault.withdrawNative(
        recipient.address,
        ethers.parseEther("1"),
        validAfter,
        deadline,
        keys.ownerMl.publicKey,
        await signMlDsaDigest(dW, keys.ownerMl),
        "0x"
      )
    ).to.be.revertedWithCustomError(vault, "VaultFrozen");

    // 5. Policy update blocked while frozen!
    const newPol = defaultNativePolicy({ perTxLimit: ethers.parseEther("100"), periodLimit: ethers.parseEther("200") });
    await expect(
      vault.changeAssetPolicy(
        NATIVE_OKB,
        newPol,
        validAfter,
        deadline,
        keys.ownerMl.publicKey,
        "0x",
        "0x"
      )
    ).to.be.revertedWithCustomError(vault, "VaultFrozen");

    // 6. EVM account cannot unfreeze without valid SLH-DSA signature
    await expect(
      vault.connect(deployer).unfreeze(ZERO_BYTES32, validAfter, deadline, new Uint8Array(7856))
    ).to.be.revertedWithCustomError(vault, "InvalidSlhDsaSignature");

    // 7. Valid SLH-DSA unfreeze clears freeze and increments policyVersion
    const dUnfreeze = await vault.computeAuthorizationDigest(
      OperationType.Unfreeze,
      ZERO_ADDRESS,
      ZERO_ADDRESS,
      0n,
      ZERO_BYTES32,
      2n,
      1n,
      validAfter,
      deadline
    );
    await expect(
      vault.unfreeze(
        ZERO_BYTES32,
        validAfter,
        deadline,
        await signSlhDsaDigest(dUnfreeze, keys.ownerSlh)
      )
    ).to.emit(vault, "EmergencyFreezeCleared");
    expect(await vault.frozen()).to.equal(false);
    expect(await vault.vaultState()).to.equal(0n); // ACTIVE
    expect(await vault.policyVersion()).to.equal(2n);
  });
});
