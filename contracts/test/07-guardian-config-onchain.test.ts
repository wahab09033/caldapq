import { expect } from "chai";
import { ethers } from "hardhat";
import {
  OperationType,
  ZERO_ADDRESS,
  deployCoreFixture,
  getChainNow,
  signMlDsaDigest,
  signSlhDsaDigest,
} from "./helpers";

describe("07 · Onchain changeGuardianConfig (Dual-PQ Verified)", function () {
  it("enables 2-of-3 PQ guardians, verifies onchain storage & policyVersion, then cleanly disables", async function () {
    const { keys, vault } = await deployCoreFixture({ enableGuardians: false });
    const [, g1Signer, g2Signer, g3Signer] = await ethers.getSigners();

    const guardians = [
      { guardian: g1Signer.address, slhDsaPubKey: keys.guardian1Slh.publicKeyHex },
      { guardian: g2Signer.address, slhDsaPubKey: keys.guardian2Slh.publicKeyHex },
      { guardian: g3Signer.address, slhDsaPubKey: keys.guardian3Slh.publicKeyHex },
    ];

    const delay = 72n * 3600n;
    const challenge = 24n * 3600n;
    const execWindow = 72n * 3600n;

    // Exact AbiCoder encoding mirrored in apps/web/src/lib/onchainActions.ts
    const coder = ethers.AbiCoder.defaultAbiCoder();
    const opHash = ethers.keccak256(
      coder.encode(
        [
          "bool",
          "uint16",
          "tuple(address guardian, bytes32 slhDsaPubKey)[]",
          "uint64",
          "uint64",
          "uint64",
        ],
        [
          true,
          2,
          guardians.map((g) => [g.guardian, g.slhDsaPubKey]),
          delay,
          challenge,
          execWindow,
        ]
      )
    );

    const now = await getChainNow();
    const validAfter = now - 60n;
    const deadline = now + 3600n;
    const nonce = await vault.nextOperationNonce();
    const polVer = await vault.policyVersion();

    const digest = await vault.computeAuthorizationDigest(
      OperationType.ChangeGuardianConfig,
      ZERO_ADDRESS,
      ZERO_ADDRESS,
      0n,
      opHash,
      nonce,
      polVer,
      validAfter,
      deadline
    );

    const mlSig = await signMlDsaDigest(digest, keys.ownerMl);
    const slhSig = await signSlhDsaDigest(digest, keys.ownerSlh);

    await expect(
      vault.changeGuardianConfig(
        true,
        2,
        guardians,
        delay,
        challenge,
        execWindow,
        validAfter,
        deadline,
        keys.ownerMl.publicKey,
        mlSig,
        slhSig
      )
    ).to.emit(vault, "GuardianConfigUpdated");

    expect(await vault.guardiansEnabled()).to.equal(true);
    expect(await vault.guardianThreshold()).to.equal(2n);
    expect(await vault.recoveryDelay()).to.equal(delay);
    expect(await vault.challengePeriod()).to.equal(challenge);
    expect(await vault.executionWindow()).to.equal(execWindow);
    expect(await vault.policyVersion()).to.equal(polVer + 1n);

    const onchainList = await vault.getGuardians();
    expect(onchainList).to.deep.equal([g1Signer.address, g2Signer.address, g3Signer.address]);
    expect(await vault.guardianSlhPubKey(g1Signer.address)).to.equal(keys.guardian1Slh.publicKeyHex);
    expect(await vault.guardianSlhPubKey(g2Signer.address)).to.equal(keys.guardian2Slh.publicKeyHex);
    expect(await vault.guardianSlhPubKey(g3Signer.address)).to.equal(keys.guardian3Slh.publicKeyHex);

    // Now test cleanly disabling guardians via Dual-PQ
    const disableHash = ethers.keccak256(
      coder.encode(
        [
          "bool",
          "uint16",
          "tuple(address guardian, bytes32 slhDsaPubKey)[]",
          "uint64",
          "uint64",
          "uint64",
        ],
        [false, 0, [], delay, challenge, execWindow]
      )
    );
    const nonce2 = await vault.nextOperationNonce();
    const polVer2 = await vault.policyVersion();
    const digest2 = await vault.computeAuthorizationDigest(
      OperationType.ChangeGuardianConfig,
      ZERO_ADDRESS,
      ZERO_ADDRESS,
      0n,
      disableHash,
      nonce2,
      polVer2,
      validAfter,
      deadline
    );
    const mlSig2 = await signMlDsaDigest(digest2, keys.ownerMl);
    const slhSig2 = await signSlhDsaDigest(digest2, keys.ownerSlh);

    await vault.changeGuardianConfig(
      false,
      0,
      [],
      delay,
      challenge,
      execWindow,
      validAfter,
      deadline,
      keys.ownerMl.publicKey,
      mlSig2,
      slhSig2
    );

    expect(await vault.guardiansEnabled()).to.equal(false);
    expect(await vault.guardianThreshold()).to.equal(0n);
    expect(await vault.getGuardians()).to.deep.equal([]);
    expect(await vault.policyVersion()).to.equal(polVer2 + 1n);
  });

  it("updates native OKB spending policy via changeAssetPolicy with exact frontend AbiCoder opHash", async function () {
    const { keys, vault } = await deployCoreFixture({ enableGuardians: false });
    const NATIVE_OKB = "0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE";
    const newPolicy = {
      enabled: true,
      dualApprovalThreshold: ethers.parseEther("0.5"),
      perTxLimit: ethers.parseEther("3.0"),
      periodLimit: ethers.parseEther("8.0"),
      periodDuration: 86400n,
      requireDualApprovalAboveThreshold: true,
    };

    const coder = ethers.AbiCoder.defaultAbiCoder();
    const opHash = ethers.keccak256(
      coder.encode(
        [
          "tuple(bool enabled, uint256 dualApprovalThreshold, uint256 perTxLimit, uint256 periodLimit, uint64 periodDuration, bool requireDualApprovalAboveThreshold)",
        ],
        [
          [
            newPolicy.enabled,
            newPolicy.dualApprovalThreshold,
            newPolicy.perTxLimit,
            newPolicy.periodLimit,
            newPolicy.periodDuration,
            newPolicy.requireDualApprovalAboveThreshold,
          ],
        ]
      )
    );

    const now = await getChainNow();
    const validAfter = now - 60n;
    const deadline = now + 3600n;
    const nonce = await vault.nextOperationNonce();
    const polVer = await vault.policyVersion();

    const digest = await vault.computeAuthorizationDigest(
      OperationType.ChangeAssetPolicy,
      NATIVE_OKB,
      ZERO_ADDRESS,
      0n,
      opHash,
      nonce,
      polVer,
      validAfter,
      deadline
    );

    const mlSig = await signMlDsaDigest(digest, keys.ownerMl);
    const slhSig = await signSlhDsaDigest(digest, keys.ownerSlh);

    await expect(
      vault.changeAssetPolicy(
        NATIVE_OKB,
        newPolicy,
        validAfter,
        deadline,
        keys.ownerMl.publicKey,
        mlSig,
        slhSig
      )
    ).to.emit(vault, "AssetPolicyUpdated");

    const stored = await vault.assetPolicies(NATIVE_OKB);
    expect(stored.dualApprovalThreshold).to.equal(ethers.parseEther("0.5"));
    expect(stored.perTxLimit).to.equal(ethers.parseEther("3.0"));
    expect(stored.periodLimit).to.equal(ethers.parseEther("8.0"));
    expect(await vault.policyVersion()).to.equal(polVer + 1n);
  });
});
