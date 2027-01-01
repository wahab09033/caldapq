import { ethers } from "hardhat";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { slh_dsa_sha2_128s } from "@noble/post-quantum/slh-dsa.js";

const ZERO_BYTES32 =
  "0x0000000000000000000000000000000000000000000000000000000000000000";

async function expectRevert(label: string, fn: () => Promise<unknown>): Promise<boolean> {
  try {
    await fn();
    console.log(`[BREAK/BUG] ${label} :: DID NOT REVERT!`);
    return false;
  } catch (err: any) {
    if (err instanceof TypeError || err instanceof ReferenceError) {
      console.log(`[BREAK/BUG] ${label} :: Script error (NOT an EVM revert!): ${err.message}`);
      return false;
    }
    const msg = String(err?.shortMessage || err?.reason || err?.message || "reverted").slice(0, 120);
    console.log(`[PASS] ${label} :: Reverted cleanly onchain (${msg})`);
    return true;
  }
}

async function main() {
  const manifestPath = path.resolve(__dirname, "..", "deployments", "xlayerTestnet-1952.json");
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  const [attacker] = await ethers.getSigners();
  if (!attacker) throw new Error("Missing CALDAPQ_DEPLOYER_KEY");

  const verifier = await ethers.getContractAt("PQVerifierAdapter", manifest.contracts.PQVerifierAdapter);
  const factory = await ethers.getContractAt("CaldaPQFactory", manifest.contracts.CaldaPQFactory);
  const registry = await ethers.getContractAt("CaldaPQRegistry", manifest.contracts.CaldaPQRegistry);
  const vault = await ethers.getContractAt("CaldaPQVault", manifest.demoVault.vault);
  const adapter = await ethers.getContractAt("OwnableAuthorityAdapter", manifest.demoVault.adapter);

  let bugs = 0;

  // 1. Live Verifier tamper check on Chain 1952
  const mlSeed = new Uint8Array(crypto.randomBytes(32));
  const slhSeed = new Uint8Array(crypto.randomBytes(48));
  const ml = ml_dsa65.keygen(mlSeed);
  const slh = slh_dsa_sha2_128s.keygen(slhSeed);
  const msgHash = ethers.getBytes(ethers.id("live-testnet-redteam-msg"));
  const validMlSig = ml_dsa65.sign(msgHash, ml.secretKey);
  const validSlhSig = slh_dsa_sha2_128s.sign(msgHash, slh.secretKey);
  const badMlSig = new Uint8Array(validMlSig);
  badMlSig[42] ^= 0x01;
  const badSlhSig = new Uint8Array(validSlhSig);
  badSlhSig[99] ^= 0x01;

  const v1 = await verifier.verifyMlDsa(ml.publicKey, msgHash, validMlSig);
  const v2 = await verifier.verifyMlDsa(ml.publicKey, msgHash, badMlSig);
  const v3 = await verifier.verifySlhDsa(slh.publicKey, msgHash, validSlhSig);
  const v4 = await verifier.verifySlhDsa(slh.publicKey, msgHash, badSlhSig);
  const v5 = await verifier.verifyMlDsa(new Uint8Array(100), msgHash, validMlSig);
  if (v1 && !v2 && v3 && !v4 && !v5) {
    console.log("[PASS] TESTNET-01 Live PQVerifierAdapter accepts valid ML/SLH and rejects 1-bit tamper & malformed lengths");
  } else {
    console.log(`[BREAK/BUG] TESTNET-01 Verifier mismatch: v1=${v1} v2=${v2} v3=${v3} v4=${v4} v5=${v5}`);
    bugs++;
  }

  // 2. Rogue EOA trying to register fake vault in CaldaPQRegistry
  const ok2 = await expectRevert("TESTNET-02 Rogue EOA direct CaldaPQRegistry.registerVault", () =>
    registry.registerVault.staticCall(attacker.address, ethers.id("fake"), ethers.id("fake"), 1)
  );
  if (!ok2) bugs++;

  // 3. Classical EOA trying to drain live Testnet CaldaPQVault with forged ML-DSA sig
  const latestBlock = await ethers.provider.getBlock("latest");
  const now = BigInt(latestBlock!.timestamp);
  const ok3 = await expectRevert("TESTNET-03 Forged ML-DSA withdrawNative against live Testnet vault", () =>
    vault.withdrawNative.staticCall(
      attacker.address,
      ethers.parseEther("0.001"),
      now - 60n,
      now + 3600n,
      ml.publicKey,
      validMlSig,
      "0x"
    )
  );
  if (!ok3) bugs++;

  // 4. Forged SLH-DSA emergencyFreeze against live Testnet vault
  const ok4 = await expectRevert("TESTNET-04 Forged SLH-DSA emergencyFreeze against live Testnet vault", () =>
    vault.emergencyFreeze.staticCall(ZERO_BYTES32, now - 60n, now + 3600n, validSlhSig)
  );
  if (!ok4) bugs++;

  // 5. Forged SLH-DSA unfreeze against live Testnet vault
  const ok5 = await expectRevert("TESTNET-05 Forged SLH-DSA unfreeze against live Testnet vault", () =>
    vault.unfreeze.staticCall(ZERO_BYTES32, now - 60n, now + 3600n, validSlhSig)
  );
  if (!ok5) bugs++;

  // 6. Factory createVault with forged SLH-DSA Proof-of-Possession
  const salt = ethers.id("bad-pop-attack");
  const initDigest = await factory.computeInitDigest(
    ethers.keccak256(ml.publicKey),
    ethers.hexlify(slh.publicKey),
    salt
  );
  const goodMlPop = ml_dsa65.sign(ethers.getBytes(initDigest), ml.secretKey);
  const badSlhPop = new Uint8Array(slh_dsa_sha2_128s.sign(ethers.getBytes(initDigest), slh.secretKey));
  badSlhPop[10] ^= 0x01;

  const ok6 = await expectRevert("TESTNET-06 Factory createVault rejects tampered SLH-DSA PoP onchain", () =>
    factory.createVault.staticCall({
      mlDsaPubKey: ml.publicKey,
      slhDsaPubKey: ethers.hexlify(slh.publicKey),
      initSalt: salt,
      mlDsaProofSig: goodMlPop,
      slhDsaProofSig: badSlhPop,
      nativePolicy: {
        enabled: true,
        dualApprovalThreshold: ethers.parseEther("0.01"),
        perTxLimit: ethers.parseEther("0.05"),
        periodLimit: ethers.parseEther("0.1"),
        periodDuration: 86400n,
        requireDualApprovalAboveThreshold: true,
      },
      enableGuardians: false,
      guardianThreshold: 0,
      guardians: [],
      recoveryDelay: 259200n,
      challengePeriod: 86400n,
      executionWindow: 172800n,
    })
  );
  if (!ok6) bugs++;

  // 7. Direct EOA / forged PQ bypass on live OwnableAuthorityAdapter.registerTargetSelectors
  const regCodeHash = (await adapter.inspect(manifest.contracts.CaldaPQRegistry)).codeHash;
  const ok7 = await expectRevert("TESTNET-07 Forged PQ bypass on OwnableAuthorityAdapter.registerTargetSelectors", () =>
    adapter.registerTargetSelectors.staticCall(
      manifest.contracts.CaldaPQRegistry,
      ["0x8456cb59"],
      [true],
      regCodeHash,
      now - 60n,
      now + 3600n,
      ml.publicKey,
      validMlSig,
      validSlhSig
    )
  );
  if (!ok7) bugs++;

  // 8. Verify live vault state remained completely uncorrupted
  const bal = await ethers.provider.getBalance(manifest.demoVault.vault);
  const frozen = await vault.frozen();
  const polVer = await vault.policyVersion();
  const nonce = await vault.nextOperationNonce();
  const isReg = await registry.isRegisteredVault(manifest.demoVault.vault);
  if (bal === ethers.parseEther("0.015") && !frozen && polVer === 2n && nonce === 3n && isReg) {
    console.log("[PASS] TESTNET-08 Live Testnet vault state intact (0.015 OKB, ACTIVE, v2, nonce 3, registry active)");
  } else {
    console.log(`[BREAK/BUG] TESTNET-08 Vault state drift: bal=${bal} frozen=${frozen} v=${polVer} n=${nonce} reg=${isReg}`);
    bugs++;
  }

  ml.secretKey.fill(0);
  slh.secretKey.fill(0);
  mlSeed.fill(0);
  slhSeed.fill(0);

  console.log(`TESTNET_ONCHAIN_REDTEAM_SUMMARY: bugs=${bugs}`);
  if (bugs > 0) process.exit(1);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
