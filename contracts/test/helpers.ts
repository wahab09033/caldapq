import { ethers, network } from "hardhat";
import { expect } from "chai";

export const PRECOMPILE_MLDSA65 = "0x786C617965720000000000000000000000000100";
export const PRECOMPILE_SLHDSA128S = "0x786C617965720000000000000000000000000101";
export const NATIVE_OKB = "0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE";
export const ZERO_ADDRESS = ethers.ZeroAddress;
export const ZERO_BYTES32 = ethers.ZeroHash;

export enum OperationType {
  WithdrawNative = 0,
  WithdrawToken = 1,
  ChangeAssetPolicy = 2,
  ChangeGuardianConfig = 3,
  ProposeRecovery = 4,
  CancelRecovery = 5,
  ApproveRecovery = 6,
  ExecuteRecovery = 7,
  EmergencyFreeze = 8,
  Unfreeze = 9,
  RotateMlDsaCredential = 10,
  RotateSlhDsaCredential = 11,
  RegisterProtocolTarget = 12,
  MigrateOwnableTarget = 13,
  ExecuteOwnableCall = 14,
}

export interface PQCredential {
  algorithm: "ML-DSA-65" | "SLH-DSA-SHA2-128s";
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  publicKeyHex: `0x${string}`;
  fingerprint: `0x${string}`;
}

let cachedCryptoMod: any = null;

export async function loadPQCrypto(): Promise<any> {
  if (!cachedCryptoMod) {
    // Dynamic native ESM import from CJS Hardhat test runner
    const dynamicImport = new Function("specifier", "return import(specifier)");
    cachedCryptoMod = await dynamicImport("@caldapq/pq-crypto");
  }
  return cachedCryptoMod;
}

export interface SharedKeySet {
  ownerMl: PQCredential;
  ownerSlh: PQCredential;
  nextMl: PQCredential;
  nextSlh: PQCredential;
  guardian1Slh: PQCredential;
  guardian2Slh: PQCredential;
  guardian3Slh: PQCredential;
  outsiderSlh: PQCredential;
}

let sharedKeysPromise: Promise<SharedKeySet> | null = null;

export function getSharedKeys(): Promise<SharedKeySet> {
  if (!sharedKeysPromise) {
    sharedKeysPromise = (async () => {
      const pq = await loadPQCrypto();
      const km = new pq.CaldaPQKeyManager();
      const [
        ownerMl,
        ownerSlh,
        nextMl,
        nextSlh,
        guardian1Slh,
        guardian2Slh,
        guardian3Slh,
        outsiderSlh,
      ] = await Promise.all([
        km.generateMlDsaCredential(),
        km.generateSlhDsaCredential(),
        km.generateMlDsaCredential(),
        km.generateSlhDsaCredential(),
        km.generateSlhDsaCredential(),
        km.generateSlhDsaCredential(),
        km.generateSlhDsaCredential(),
        km.generateSlhDsaCredential(),
      ]);
      return {
        ownerMl,
        ownerSlh,
        nextMl,
        nextSlh,
        guardian1Slh,
        guardian2Slh,
        guardian3Slh,
        outsiderSlh,
      };
    })();
  }
  return sharedKeysPromise;
}

/**
 * Installs LocalPrecompileShim at X Layer's exact precompile addresses (0x786C...0100 & ...0101)
 * on the local Hardhat EVM only.
 */
export async function installLocalPrecompileShims(): Promise<void> {
  const Shim = await ethers.getContractFactory("LocalPrecompileShim");
  const deployed = await Shim.deploy();
  await deployed.waitForDeployment();
  const runtimeBytecode = await ethers.provider.getCode(await deployed.getAddress());

  await network.provider.send("hardhat_setCode", [PRECOMPILE_MLDSA65, runtimeBytecode]);
  await network.provider.send("hardhat_setCode", [PRECOMPILE_SLHDSA128S, runtimeBytecode]);

  // Slot 0: expected calldata length (5293 for ML-DSA-65, 7920 for SLH-DSA-128s)
  await network.provider.send("hardhat_setStorageAt", [
    PRECOMPILE_MLDSA65,
    ethers.zeroPadValue("0x00", 32),
    ethers.zeroPadValue(ethers.toBeHex(5293), 32),
  ]);
  await network.provider.send("hardhat_setStorageAt", [
    PRECOMPILE_SLHDSA128S,
    ethers.zeroPadValue("0x00", 32),
    ethers.zeroPadValue(ethers.toBeHex(7920), 32),
  ]);

  // Slot 1: faultMode = 0 (normal)
  await setPrecompileFaultMode(PRECOMPILE_MLDSA65, 0);
  await setPrecompileFaultMode(PRECOMPILE_SLHDSA128S, 0);
}

export async function setPrecompileFaultMode(
  precompileAddr: string,
  mode: number
): Promise<void> {
  await network.provider.send("hardhat_setStorageAt", [
    precompileAddr,
    ethers.zeroPadValue("0x01", 32),
    ethers.zeroPadValue(ethers.toBeHex(mode), 32),
  ]);
}

async function registerVerifiedCalldata(
  precompileAddr: string,
  calldataBytes: Uint8Array
): Promise<void> {
  const payloadHash = ethers.keccak256(calldataBytes);
  const slot = ethers.keccak256(
    ethers.AbiCoder.defaultAbiCoder().encode(["bytes32", "uint256"], [payloadHash, 2])
  );
  await network.provider.send("hardhat_setStorageAt", [
    precompileAddr,
    slot,
    ethers.zeroPadValue("0x01", 32),
  ]);
}

/**
 * Signs a 32-byte digest with REAL @noble/post-quantum ML-DSA-65, verifies it locally
 * with REAL ML-DSA-65 verification, and registers the exact 5293-byte payload hash on
 * the local Hardhat precompile shim.
 */
export async function signMlDsaDigest(
  digestHex: string,
  cred: PQCredential
): Promise<Uint8Array> {
  const pq = await loadPQCrypto();
  const digestBytes = ethers.getBytes(digestHex);
  const sig: Uint8Array = pq.signDigestMlDsa65(
    digestBytes,
    cred.secretKey,
    cred.publicKey
  );
  const ok = pq.verifyDigestLocally(digestBytes, sig, cred.publicKey, "ML-DSA-65");
  expect(ok).to.equal(true);
  const calldata = pq.packMlDsaCalldata(cred.publicKey, sig, digestBytes);
  await registerVerifiedCalldata(PRECOMPILE_MLDSA65, calldata);
  return sig;
}

/**
 * Signs a 32-byte digest with REAL @noble/post-quantum SLH-DSA-SHA2-128s, verifies it locally
 * with REAL SLH-DSA verification, and registers the exact 7920-byte payload hash on
 * the local Hardhat precompile shim.
 */
export async function signSlhDsaDigest(
  digestHex: string,
  cred: PQCredential
): Promise<Uint8Array> {
  const pq = await loadPQCrypto();
  const digestBytes = ethers.getBytes(digestHex);
  const sig: Uint8Array = pq.signDigestSlhDsa128s(
    digestBytes,
    cred.secretKey,
    cred.publicKey
  );
  const ok = pq.verifyDigestLocally(
    digestBytes,
    sig,
    cred.publicKey,
    "SLH-DSA-SHA2-128s"
  );
  expect(ok).to.equal(true);
  const calldata = pq.packSlhDsaCalldata(cred.publicKey, digestBytes, sig);
  await registerVerifiedCalldata(PRECOMPILE_SLHDSA128S, calldata);
  return sig;
}

export async function getChainNow(): Promise<bigint> {
  const block = await ethers.provider.getBlock("latest");
  return BigInt(block!.timestamp);
}

export function defaultNativePolicy(overrides: Partial<{
  enabled: boolean;
  dualApprovalThreshold: bigint;
  perTxLimit: bigint;
  periodLimit: bigint;
  periodDuration: bigint;
  requireDualApprovalAboveThreshold: boolean;
}> = {}) {
  return {
    enabled: true,
    dualApprovalThreshold: ethers.parseEther("2"),
    perTxLimit: ethers.parseEther("10"),
    periodLimit: ethers.parseEther("20"),
    periodDuration: 86400n,
    requireDualApprovalAboveThreshold: true,
    ...overrides,
  };
}

export async function deployCoreFixture(opts: {
  enableGuardians?: boolean;
  guardianThreshold?: number;
  guardians?: Array<{ guardian: string; slhDsaPubKey: string }>;
  nativePolicy?: ReturnType<typeof defaultNativePolicy>;
  recoveryDelay?: bigint;
  challengePeriod?: bigint;
  executionWindow?: bigint;
} = {}) {
  await installLocalPrecompileShims();
  const keys = await getSharedKeys();

  const Verifier = await ethers.getContractFactory("PQVerifierAdapter");
  const verifier = await Verifier.deploy();
  await verifier.waitForDeployment();

  const VDeployer = await ethers.getContractFactory("VaultDeployer");
  const vDeployer = await VDeployer.deploy();
  await vDeployer.waitForDeployment();

  const ADeployer = await ethers.getContractFactory("AdapterDeployer");
  const aDeployer = await ADeployer.deploy();
  await aDeployer.waitForDeployment();

  const Factory = await ethers.getContractFactory("CaldaPQFactory");
  const factory = await Factory.deploy(
    await verifier.getAddress(),
    await vDeployer.getAddress(),
    await aDeployer.getAddress()
  );
  await factory.waitForDeployment();

  const registryAddr = await factory.registry();
  const registry = await ethers.getContractAt("CaldaPQRegistry", registryAddr);

  const mlHash = ethers.keccak256(keys.ownerMl.publicKey);
  const slhPub = keys.ownerSlh.publicKeyHex;
  const initSalt = ethers.id("caldapq-test-vault-init");

  const initDigest = await factory.computeInitDigest(mlHash, slhPub, initSalt);
  const mlProof = await signMlDsaDigest(initDigest, keys.ownerMl);
  const slhProof = await signSlhDsaDigest(initDigest, keys.ownerSlh);

  const tx = await factory.createVault({
    mlDsaPubKey: keys.ownerMl.publicKey,
    slhDsaPubKey: slhPub,
    initSalt,
    mlDsaProofSig: mlProof,
    slhDsaProofSig: slhProof,
    nativePolicy: opts.nativePolicy ?? defaultNativePolicy(),
    enableGuardians: opts.enableGuardians ?? false,
    guardianThreshold: opts.guardianThreshold ?? 0,
    guardians: opts.guardians ?? [],
    recoveryDelay: opts.recoveryDelay ?? 3600n, // 1h min bound
    challengePeriod: opts.challengePeriod ?? 1800n, // 30m min bound
    executionWindow: opts.executionWindow ?? 3600n, // 1h min bound
  });
  await tx.wait();

  const vaultAddr = await factory.vaultById(1);
  const adapterAddr = await factory.adapterByVault(vaultAddr);
  const vault = await ethers.getContractAt("CaldaPQVault", vaultAddr);
  const adapter = await ethers.getContractAt("OwnableAuthorityAdapter", adapterAddr);

  return { keys, verifier, factory, registry, vault, adapter, vaultAddr, adapterAddr };
}
