import { ethers, network } from "hardhat";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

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
  const net = await ethers.provider.getNetwork();
  const manifestPath = path.resolve(
    __dirname,
    "..",
    "deployments",
    `${network.name}-${net.chainId}.json`
  );
  if (!fs.existsSync(manifestPath)) {
    throw new Error(`Missing deployment manifest at ${manifestPath}`);
  }
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  const [deployer] = await ethers.getSigners();
  if (!deployer) throw new Error("Missing CALDAPQ_DEPLOYER_KEY");

  // Use official okx/xlayer-sdk xlayer-pqc via dynamic ESM import
  const dynamicImport = new Function("s", "return import(s)");
  const mlDsa = await dynamicImport("xlayer-pqc/ml-dsa");
  const slhDsa = await dynamicImport("xlayer-pqc/slh-dsa");

  const factory = await ethers.getContractAt("CaldaPQFactory", manifest.contracts.CaldaPQFactory);
  const registry = await ethers.getContractAt("CaldaPQRegistry", manifest.contracts.CaldaPQRegistry);
  const sbt = await ethers.getContractAt(
    "CaldaPQReadinessSBT",
    manifest.contracts.CaldaPQReadinessSBT
  );

  const mlSeed = new Uint8Array(crypto.randomBytes(mlDsa.SEED_LEN));
  const slhSeed = new Uint8Array(crypto.randomBytes(slhDsa.SEED_LEN));
  const mlRaw = mlDsa.keygenFromSeed(mlSeed);
  const slhRaw = slhDsa.keygenFromSeed(slhSeed);
  mlSeed.fill(0);
  slhSeed.fill(0);

  const ml = {
    publicKey: mlRaw.publicKey as Uint8Array,
    secretKey: mlRaw.secretKey as Uint8Array,
    fingerprint: ethers.keccak256(mlRaw.publicKey),
  };
  const slh = {
    publicKey: slhRaw.publicKey as Uint8Array,
    secretKey: slhRaw.secretKey as Uint8Array,
    fingerprint: ethers.keccak256(slhRaw.publicKey),
    publicKeyHex: ethers.hexlify(slhRaw.publicKey),
  };

  console.log(`1. Minting ERC-5192 Quantum-Ready SBT live on ${network.name} (${net.chainId})...`);
  const sbtChallengeHex: string = await sbt.computeMintChallenge(
    deployer.address,
    ml.fingerprint,
    slh.fingerprint
  );
  const sbtChallengeBytes = ethers.getBytes(sbtChallengeHex);
  const mlSbtSig = mlDsa.sign(ml.secretKey, sbtChallengeBytes);
  const slhSbtSig = slhDsa.sign(slh.secretKey, sbtChallengeBytes);
  const sbtMintTx = await sbt.mintWithPQProof(
    ml.publicKey,
    mlSbtSig,
    slh.publicKey,
    slhSbtSig
  );
  const sbtMintReceipt = await sbtMintTx.wait();
  const tokenId = await sbt.tokenOf(deployer.address);
  console.log(`   Minted SBT #${tokenId} (locked=${await sbt.locked(tokenId)}, tx=${sbtMintReceipt?.hash})`);

  const initSalt = ethers.id(`caldapq-live-proof-${net.chainId}-${Date.now()}`);
  const initDigestHex = await factory.computeInitDigest(
    ml.fingerprint,
    slh.publicKeyHex,
    initSalt
  );
  const initDigestBytes = ethers.getBytes(initDigestHex);
  const mlProofSig = mlDsa.sign(ml.secretKey, initDigestBytes);
  const slhProofSig = slhDsa.sign(slh.secretKey, initDigestBytes);

  console.log(`2. Calling CaldaPQFactory.createVault() live on ${network.name} (${net.chainId})...`);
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
  const isAttested = await registry.isRegisteredVault(vaultAddr);
  console.log(`   Vault deployed: ${vaultAddr} (tx=${createReceipt?.hash})`);
  console.log(`   Adapter deployed: ${adapterAddr} | Registry active=${isAttested}`);

  console.log("3. Upgrading Quantum-Ready SBT to IMMUTABLE_VAULT_GUARDIAN via linkVerifiedVault...");
  const linkTx = await sbt.linkVerifiedVault(vaultAddr);
  const linkReceipt = await linkTx.wait();
  console.log(`   SBT #${tokenId} linked to ${vaultAddr} (tx=${linkReceipt?.hash})`);

  const vault = await ethers.getContractAt("CaldaPQVault", vaultAddr);

  console.log("4. Depositing 0.001 OKB into live CaldaPQVault...");
  const depTx = await deployer.sendTransaction({
    to: vaultAddr,
    value: ethers.parseEther("0.001"),
  });
  const depReceipt = await depTx.wait();
  console.log(`   Deposited 0.001 OKB (tx=${depReceipt?.hash})`);

  const latestBlock = await ethers.provider.getBlock("latest");
  const now = BigInt(latestBlock!.timestamp);
  const validAfter = now - 60n;
  const deadline = now + 3600n;

  console.log("5. Executing live ML-DSA-65 signed withdrawNative (0.0005 OKB)...");
  const withdrawAmt = ethers.parseEther("0.0005");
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
  const mlWithdrawSig = mlDsa.sign(ml.secretKey, ethers.getBytes(dWithdraw));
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

  console.log("6. Executing live SLH-DSA-128s signed emergencyFreeze...");
  const freezeReason = ethers.id("xlayer-live-freeze-verification");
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
  const slhFreezeSig = slhDsa.sign(slh.secretKey, ethers.getBytes(dFreeze));
  const fTx = await vault.emergencyFreeze(freezeReason, validAfter, deadline, slhFreezeSig);
  const fReceipt = await fTx.wait();
  console.log(`   SLH-DSA-128s Freeze confirmed (frozen=${await vault.frozen()}, tx=${fReceipt?.hash})`);

  console.log("7. Executing live SLH-DSA-128s signed unfreeze...");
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
  const slhUnfreezeSig = slhDsa.sign(slh.secretKey, ethers.getBytes(dUnfreeze));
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
    sbtTokenId: Number(tokenId),
    mlDsaPubKeyHash: ml.fingerprint,
    slhDsaPubKey: slh.publicKeyHex,
    registryActive: isAttested,
    finalBalanceOkb: ethers.formatEther(finalBal),
    policyVersion: Number(finalPolicyVer),
    nextOperationNonce: Number(finalNonce),
    transactions: {
      sbtMint: sbtMintReceipt?.hash,
      createVault: createReceipt?.hash,
      sbtLinkVault: linkReceipt?.hash,
      depositNative: depReceipt?.hash,
      mlDsaWithdrawNative: wReceipt?.hash,
      slhDsaEmergencyFreeze: fReceipt?.hash,
      slhDsaUnfreeze: uReceipt?.hash,
    },
  };

  fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));
  console.log("LIVE_E2E_PROOF_COMPLETE:", JSON.stringify(manifest.demoVault, null, 2));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
