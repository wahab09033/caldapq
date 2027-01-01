import { ethers } from "hardhat";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { slh_dsa_sha2_128s } from "@noble/post-quantum/slh-dsa.js";

const NATIVE_OKB_SENTINEL = "0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE";
const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";
const ZERO_BYTES32 =
  "0x0000000000000000000000000000000000000000000000000000000000000000";

const OperationType = {
  WithdrawNative: 0,
  EmergencyFreeze: 8,
  Unfreeze: 9,
} as const;

async function main() {
  const manifestPath = path.resolve(__dirname, "..", "deployments", "xlayerTestnet-1952.json");
  if (!fs.existsSync(manifestPath)) {
    throw new Error(`Missing deployment manifest at ${manifestPath}`);
  }
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  const [deployer] = await ethers.getSigners();
  if (!deployer) throw new Error("Missing CALDAPQ_DEPLOYER_KEY");

  const factory = await ethers.getContractAt("CaldaPQFactory", manifest.contracts.CaldaPQFactory);
  const registry = await ethers.getContractAt("CaldaPQRegistry", manifest.contracts.CaldaPQRegistry);

  const mlSeed = new Uint8Array(crypto.randomBytes(32));
  const slhSeed = new Uint8Array(crypto.randomBytes(48));
  const mlRaw = ml_dsa65.keygen(mlSeed);
  const slhRaw = slh_dsa_sha2_128s.keygen(slhSeed);
  mlSeed.fill(0);
  slhSeed.fill(0);

  const ml = {
    publicKey: mlRaw.publicKey,
    secretKey: mlRaw.secretKey,
    fingerprint: ethers.keccak256(mlRaw.publicKey),
  };
  const slh = {
    publicKey: slhRaw.publicKey,
    secretKey: slhRaw.secretKey,
    publicKeyHex: ethers.hexlify(slhRaw.publicKey),
  };
  const initSalt = ethers.id(`caldapq-testnet-proof-${Date.now()}`);

  const initDigestHex = await factory.computeInitDigest(
    ml.fingerprint,
    slh.publicKeyHex,
    initSalt
  );
  const initDigestBytes = ethers.getBytes(initDigestHex);
  const mlProofSig = ml_dsa65.sign(initDigestBytes, ml.secretKey);
  const slhProofSig = slh_dsa_sha2_128s.sign(initDigestBytes, slh.secretKey);

  console.log("1. Calling CaldaPQFactory.createVault() live on X Layer Testnet (1952)...");
  const createTx = await factory.createVault({
    mlDsaPubKey: ml.publicKey,
    slhDsaPubKey: slh.publicKeyHex,
    initSalt,
    mlDsaProofSig: mlProofSig,
    slhDsaProofSig: slhProofSig,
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
  });
  const createReceipt = await createTx.wait();
  const vaultCount = await factory.vaultCount();
  const vaultAddr = await factory.vaultById(vaultCount);
  const adapterAddr = await factory.adapterByVault(vaultAddr);
  console.log(`   Vault deployed: ${vaultAddr} (tx=${createReceipt?.hash})`);
  console.log(`   Adapter deployed: ${adapterAddr}`);

  const isAttested = await registry.isRegisteredVault(vaultAddr);
  const activeRecId = await registry.activeVaultRecordId(vaultAddr);
  console.log(`   Registry.isRegisteredVault(${vaultAddr}): ${isAttested} (recordId=${activeRecId})`);

  const vault = await ethers.getContractAt("CaldaPQVault", vaultAddr);

  console.log("2. Depositing 0.02 Testnet OKB into live CaldaPQVault...");
  const depTx = await deployer.sendTransaction({
    to: vaultAddr,
    value: ethers.parseEther("0.02"),
  });
  const depReceipt = await depTx.wait();
  console.log(`   Deposited 0.02 OKB (tx=${depReceipt?.hash})`);

  const latestBlock = await ethers.provider.getBlock("latest");
  const now = BigInt(latestBlock!.timestamp);
  const validAfter = now - 60n;
  const deadline = now + 3600n;

  console.log("3. Executing live ML-DSA-65 signed withdrawNative (0.005 OKB)...");
  const withdrawAmt = ethers.parseEther("0.005");
  const dWithdraw = await vault.computeAuthorizationDigest(
    OperationType.WithdrawNative,
    NATIVE_OKB_SENTINEL,
    deployer.address,
    withdrawAmt,
    ZERO_BYTES32,
    0n,
    1n,
    validAfter,
    deadline
  );
  const mlWithdrawSig = ml_dsa65.sign(ethers.getBytes(dWithdraw), ml.secretKey);
  const wTx = await vault.withdrawNative(
    deployer.address,
    withdrawAmt,
    validAfter,
    deadline,
    ml.publicKey,
    mlWithdrawSig,
    "0x"
  );
  const wReceipt = await wTx.wait();
  console.log(`   ML-DSA-65 Withdrawal settled onchain (tx=${wReceipt?.hash})`);

  console.log("4. Executing live SLH-DSA-128s signed emergencyFreeze...");
  const freezeReason = ethers.id("testnet-live-freeze-verification");
  const dFreeze = await vault.computeAuthorizationDigest(
    OperationType.EmergencyFreeze,
    ZERO_ADDRESS,
    ZERO_ADDRESS,
    0n,
    freezeReason,
    1n,
    1n,
    validAfter,
    deadline
  );
  const slhFreezeSig = slh_dsa_sha2_128s.sign(ethers.getBytes(dFreeze), slh.secretKey);
  const fTx = await vault.emergencyFreeze(freezeReason, validAfter, deadline, slhFreezeSig);
  const fReceipt = await fTx.wait();
  console.log(
    `   SLH-DSA-128s Freeze confirmed (frozen=${await vault.frozen()}, tx=${fReceipt?.hash})`
  );

  console.log("5. Executing live SLH-DSA-128s signed unfreeze...");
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
  const slhUnfreezeSig = slh_dsa_sha2_128s.sign(ethers.getBytes(dUnfreeze), slh.secretKey);
  const uTx = await vault.unfreeze(ZERO_BYTES32, validAfter, deadline, slhUnfreezeSig);
  const uReceipt = await uTx.wait();
  const finalPolicyVer = await vault.policyVersion();
  const finalNonce = await vault.nextOperationNonce();
  const finalBal = await ethers.provider.getBalance(vaultAddr);
  console.log(
    `   SLH-DSA-128s Unfreeze confirmed (frozen=${await vault.frozen()}, policyVersion=${finalPolicyVer}, tx=${uReceipt?.hash})`
  );

  ml.secretKey.fill(0);
  slh.secretKey.fill(0);

  manifest.demoVault = {
    vault: vaultAddr,
    adapter: adapterAddr,
    vaultId: Number(vaultCount),
    mlDsaPubKeyHash: ml.fingerprint,
    slhDsaPubKey: slh.publicKeyHex,
    registryActive: isAttested,
    finalBalanceOkb: ethers.formatEther(finalBal),
    policyVersion: Number(finalPolicyVer),
    nextOperationNonce: Number(finalNonce),
    transactions: {
      createVault: createReceipt?.hash,
      depositNative: depReceipt?.hash,
      mlDsaWithdrawNative: wReceipt?.hash,
      slhDsaEmergencyFreeze: fReceipt?.hash,
      slhDsaUnfreeze: uReceipt?.hash,
    },
  };

  fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));
  console.log("TESTNET_E2E_PROOF_COMPLETE:", JSON.stringify(manifest.demoVault, null, 2));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
