import { BrowserProvider, Contract, JsonRpcProvider, keccak256, parseEther, randomBytes, hexlify } from "ethers";
import {
  GeneratedCredential,
  hashSbtMintChallenge,
  signDigestMlDsa65,
  signDigestSlhDsa128s,
  XLAYER_MAINNET_RPC,
  XLAYER_TESTNET_RPC,
} from "@caldapq/pq-crypto";
import { getInjectedProvider, switchToXLayerNetwork } from "./wallet";

const SBT_ABI = [
  "function totalSupply() view returns (uint256)",
  "function tokenOf(address holder) view returns (uint256)",
  "function locked(uint256 tokenId) view returns (bool)",
  "function getHolderRecord(address holder) view returns (uint256 tokenId, tuple(address holder, bytes32 mlDsaPubKeyHash, bytes32 slhDsaPubKey, address linkedVault, uint64 mintedAt, uint64 upgradedAt, uint8 tier) record)",
  "function tokenURI(uint256 tokenId) view returns (string)",
  "function computeMintChallenge(address holder, bytes32 mlDsaPubKeyHash, bytes32 slhDsaPubKeyHash) view returns (bytes32)",
  "function mintWithPQProof(bytes mlDsaPubKey, bytes mlDsaSig, bytes slhDsaPubKey, bytes slhDsaSig) returns (uint256)",
  "function linkVerifiedVault(address vault)",
];

const FACTORY_ABI = [
  "function vaultCount() view returns (uint256)",
  "function vaultById(uint256 id) view returns (address)",
  "function adapterByVault(address vault) view returns (address)",
  "function computeInitDigest(bytes32 mlDsaPubKeyHash, bytes32 slhDsaPubKey, bytes32 initSalt) view returns (bytes32)",
  "function createVault(tuple(bytes mlDsaPubKey, bytes32 slhDsaPubKey, bytes32 initSalt, bytes mlDsaProofSig, bytes slhDsaProofSig, tuple(bool enabled, uint256 dualApprovalThreshold, uint256 perTxLimit, uint256 periodLimit, uint64 periodDuration, bool requireDualApprovalAboveThreshold) nativePolicy, bool enableGuardians, uint8 guardianThreshold, tuple(address guardian, bytes32 slhDsaPubKey)[] guardians, uint64 recoveryDelay, uint64 challengePeriod, uint64 executionWindow) params) returns (address vault, address adapter, uint256 vaultId)",
];

export interface HolderSbtStatus {
  tokenId: number;
  totalSupply: number;
  tier: "NONE" | "DUAL_PQ_KEY_VERIFIED" | "IMMUTABLE_VAULT_GUARDIAN";
  mlDsaPubKeyHash: string;
  slhDsaPubKey: string;
  linkedVault: string;
  mintedAt: number;
  svgImageDataUrl: string | null;
}

function rpcForChain(chainId: 196 | 1952): string {
  return chainId === 196 ? XLAYER_MAINNET_RPC : XLAYER_TESTNET_RPC;
}

function decodeSvgFromTokenUri(tokenUri: string): string | null {
  try {
    const prefix = "data:application/json;base64,";
    if (!tokenUri.startsWith(prefix)) return null;
    const jsonStr = atob(tokenUri.slice(prefix.length));
    const parsed = JSON.parse(jsonStr) as { image?: string };
    return typeof parsed.image === "string" && parsed.image.startsWith("data:image/svg+xml;base64,")
      ? parsed.image
      : null;
  } catch {
    return null;
  }
}

export async function fetchHolderSbtStatus(
  sbtAddress: `0x${string}`,
  holderAddress: string,
  chainId: 196 | 1952
): Promise<HolderSbtStatus> {
  const provider = new JsonRpcProvider(rpcForChain(chainId), chainId);
  const sbt = new Contract(sbtAddress, SBT_ABI, provider);
  const [supplyRaw, res] = await Promise.all([
    sbt.totalSupply(),
    sbt.getHolderRecord(holderAddress),
  ]);
  const tokenId = Number(res[0]);
  const rec = res[1];
  const totalSupply = Number(supplyRaw);
  if (tokenId === 0) {
    return {
      tokenId: 0,
      totalSupply,
      tier: "NONE",
      mlDsaPubKeyHash: "",
      slhDsaPubKey: "",
      linkedVault: "",
      mintedAt: 0,
      svgImageDataUrl: null,
    };
  }
  const uri: string = await sbt.tokenURI(tokenId);
  const tierNum = Number(rec.tier);
  return {
    tokenId,
    totalSupply,
    tier:
      tierNum === 2
        ? "IMMUTABLE_VAULT_GUARDIAN"
        : tierNum === 1
          ? "DUAL_PQ_KEY_VERIFIED"
          : "NONE",
    mlDsaPubKeyHash: String(rec.mlDsaPubKeyHash),
    slhDsaPubKey: String(rec.slhDsaPubKey),
    linkedVault: String(rec.linkedVault),
    mintedAt: Number(rec.mintedAt),
    svgImageDataUrl: decodeSvgFromTokenUri(uri),
  };
}

async function getReadySigner(chainId: 196 | 1952) {
  const detected = getInjectedProvider();
  if (!detected) {
    throw new Error("Connect OKX Wallet (or an EVM wallet) first to broadcast on X Layer.");
  }
  await switchToXLayerNetwork(chainId);
  const browserProvider = new BrowserProvider(detected.provider);
  await browserProvider.send("eth_requestAccounts", []);
  return { signer: await browserProvider.getSigner(), providerLabel: detected.label };
}

export async function mintPQReadinessSbtOnchain(params: {
  sbtAddress: `0x${string}`;
  chainId: 196 | 1952;
  mlCred: GeneratedCredential;
  slhCred: GeneratedCredential;
}): Promise<{ txHash: string; status: HolderSbtStatus }> {
  const { signer } = await getReadySigner(params.chainId);
  const holder = (await signer.getAddress()) as `0x${string}`;

  const mlHash = keccak256(params.mlCred.publicKey) as `0x${string}`;
  const slhHash = keccak256(params.slhCred.publicKey) as `0x${string}`;

  // Compute canonical challenge via official xlayer-pqc + @caldapq/pq-crypto
  const { digestBytes } = hashSbtMintChallenge({
    chainId: BigInt(params.chainId),
    sbtAddress: params.sbtAddress,
    holder,
    mlDsaPubKeyHash: mlHash,
    slhDsaPubKeyHash: slhHash,
  });

  const mlSig = signDigestMlDsa65(digestBytes, params.mlCred.secretKey, params.mlCred.publicKey);
  const slhSig = signDigestSlhDsa128s(digestBytes, params.slhCred.secretKey, params.slhCred.publicKey);

  const sbt = new Contract(params.sbtAddress, SBT_ABI, signer);
  const tx = await sbt.mintWithPQProof(
    params.mlCred.publicKey,
    mlSig,
    params.slhCred.publicKey,
    slhSig
  );
  const receipt = await tx.wait();
  const status = await fetchHolderSbtStatus(params.sbtAddress, holder, params.chainId);
  return {
    txHash: receipt?.hash || tx.hash,
    status,
  };
}

export async function linkVaultToSbtOnchain(params: {
  sbtAddress: `0x${string}`;
  vaultAddress: `0x${string}`;
  chainId: 196 | 1952;
}): Promise<{ txHash: string; status: HolderSbtStatus }> {
  const { signer } = await getReadySigner(params.chainId);
  const holder = await signer.getAddress();
  const sbt = new Contract(params.sbtAddress, SBT_ABI, signer);
  const tx = await sbt.linkVerifiedVault(params.vaultAddress);
  const receipt = await tx.wait();
  const status = await fetchHolderSbtStatus(params.sbtAddress, holder, params.chainId);
  return {
    txHash: receipt?.hash || tx.hash,
    status,
  };
}

export async function deployImmutableVaultOnchain(params: {
  factoryAddress: `0x${string}`;
  chainId: 196 | 1952;
  mlCred: GeneratedCredential;
  slhCred: GeneratedCredential;
  dualThresholdOkb: string;
  perTxLimitOkb: string;
  periodLimitOkb: string;
}): Promise<{ txHash: string; vaultAddress: `0x${string}`; adapterAddress: `0x${string}` }> {
  const { signer } = await getReadySigner(params.chainId);
  const factory = new Contract(params.factoryAddress, FACTORY_ABI, signer);

  const mlHash = keccak256(params.mlCred.publicKey);
  const slhPub = params.slhCred.publicKeyHex;
  const initSalt = hexlify(randomBytes(32));

  const initDigestHex: string = await factory.computeInitDigest(mlHash, slhPub, initSalt);
  const digestBytes = new Uint8Array(
    (initDigestHex.slice(2).match(/.{2}/g) || []).map((b) => parseInt(b, 16))
  );

  const mlProofSig = signDigestMlDsa65(digestBytes, params.mlCred.secretKey, params.mlCred.publicKey);
  const slhProofSig = signDigestSlhDsa128s(digestBytes, params.slhCred.secretKey, params.slhCred.publicKey);

  const tx = await factory.createVault({
    mlDsaPubKey: params.mlCred.publicKey,
    slhDsaPubKey: slhPub,
    initSalt,
    mlDsaProofSig: mlProofSig,
    slhDsaProofSig: slhProofSig,
    nativePolicy: {
      enabled: true,
      dualApprovalThreshold: parseEther(params.dualThresholdOkb || "2.0"),
      perTxLimit: parseEther(params.perTxLimitOkb || "10.0"),
      periodLimit: parseEther(params.periodLimitOkb || "20.0"),
      periodDuration: 86400n,
      requireDualApprovalAboveThreshold: true,
    },
    enableGuardians: false,
    guardianThreshold: 0,
    guardians: [],
    recoveryDelay: 3600n,
    challengePeriod: 1800n,
    executionWindow: 3600n,
  });
  const receipt = await tx.wait();
  const count: bigint = await factory.vaultCount();
  const vaultAddress = (await factory.vaultById(count)) as `0x${string}`;
  const adapterAddress = (await factory.adapterByVault(vaultAddress)) as `0x${string}`;
  return {
    txHash: receipt?.hash || tx.hash,
    vaultAddress,
    adapterAddress,
  };
}
