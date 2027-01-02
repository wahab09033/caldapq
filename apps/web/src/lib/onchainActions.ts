import {
  BrowserProvider,
  Contract,
  Interface,
  JsonRpcProvider,
  formatEther,
  getBytes,
  hexlify,
  id,
  keccak256,
  parseEther,
  randomBytes,
} from "ethers";
import {
  GeneratedCredential,
  NATIVE_OKB_SENTINEL,
  OperationType,
  ZERO_ADDRESS,
  ZERO_BYTES32,
  hashSbtMintChallenge,
  signDigestMlDsa65,
  signDigestSlhDsa128s,
  XLAYER_MAINNET_RPC,
  XLAYER_TESTNET_RPC,
} from "@caldapq/pq-crypto";
import { getInjectedProvider, switchToXLayerNetwork } from "./wallet";

/**
 * Exact canonical ABIs matching compiled Solidity 0.8.28 contracts on X Layer (196 & 1952).
 * Verified programmatically against contracts/artifacts by scripts/verify-frontend-abis.mjs.
 */
export const SBT_ABI = [
  "function totalSupply() view returns (uint256)",
  "function tokenOf(address holder) view returns (uint256)",
  "function locked(uint256 tokenId) view returns (bool)",
  "function getHolderRecord(address holder) view returns (uint256 tokenId, tuple(address holder, bytes32 mlDsaPubKeyHash, bytes32 slhDsaPubKey, address linkedVault, uint64 mintedAt, uint64 upgradedAt, uint8 tier) record)",
  "function tokenURI(uint256 tokenId) view returns (string)",
  "function computeMintChallenge(address holder, bytes32 mlDsaPubKeyHash, bytes32 slhDsaPubKeyHash) view returns (bytes32)",
  "function mintWithPQProof(bytes mlDsaPubKey, bytes mlDsaSig, bytes slhDsaPubKey, bytes slhDsaSig) returns (uint256)",
  "function linkVerifiedVault(address vault)",
  "error AlreadyMinted()",
  "error PQKeyAlreadyClaimed()",
  "error InvalidMlDsaProof()",
  "error InvalidSlhDsaProof()",
  "error VaultNotRegistered()",
  "error VaultKeyMismatch()",
  "error AlreadyUpgraded()",
];

export const FACTORY_ABI = [
  "function vaultCount() view returns (uint256)",
  "function vaultById(uint256 id) view returns (address)",
  "function adapterByVault(address vault) view returns (address)",
  "function getVaultsByCreator(address creator) view returns (address[])",
  "function computeInitDigest(bytes32 mlDsaPubKeyHash, bytes32 slhDsaPubKey, bytes32 initSalt) view returns (bytes32)",
  "function createVault(tuple(bytes mlDsaPubKey, bytes32 slhDsaPubKey, bytes32 initSalt, bytes mlDsaProofSig, bytes slhDsaProofSig, tuple(bool enabled, uint256 dualApprovalThreshold, uint256 perTxLimit, uint256 periodLimit, uint64 periodDuration, bool requireDualApprovalAboveThreshold) nativePolicy, bool enableGuardians, uint16 guardianThreshold, tuple(address guardian, bytes32 slhDsaPubKey)[] guardians, uint64 recoveryDelay, uint64 challengePeriod, uint64 executionWindow) params) returns (address vaultAddr, address adapterAddr, uint256 id)",
  "event VaultCreated(address indexed creator, address indexed vault, uint256 indexed vaultId, address adapter)",
  "error InvalidInitialMlDsaCredential()",
  "error InvalidInitialSlhDsaCredential()",
  "error InvalidAssetPolicy()",
  "error InvalidRecoveryBounds()",
];

export const VAULT_ABI = [
  "function mlDsaPubKeyHash() view returns (bytes32)",
  "function slhDsaPubKey() view returns (bytes32)",
  "function policyVersion() view returns (uint64)",
  "function nextOperationNonce() view returns (uint256)",
  "function frozen() view returns (bool)",
  "function assetPolicies(address asset) view returns (bool enabled, uint256 dualApprovalThreshold, uint256 perTxLimit, uint256 periodLimit, uint64 periodDuration, bool requireDualApprovalAboveThreshold)",
  "function computeAuthorizationDigest(uint8 opType, address asset, address recipient, uint256 amount, bytes32 operationDataHash, uint256 nonce, uint64 policyVer, uint64 validAfter, uint64 deadline) view returns (bytes32)",
  "function withdrawNative(address recipient, uint256 amount, uint64 validAfter, uint64 deadline, bytes mlDsaPubKey, bytes mlDsaSig, bytes slhDsaSig)",
  "function changeAssetPolicy(address asset, tuple(bool enabled, uint256 dualApprovalThreshold, uint256 perTxLimit, uint256 periodLimit, uint64 periodDuration, bool requireDualApprovalAboveThreshold) newPolicy, uint64 validAfter, uint64 deadline, bytes mlDsaPubKey, bytes mlDsaSig, bytes slhDsaSig)",
  "function emergencyFreeze(bytes32 reasonHash, uint64 validAfter, uint64 deadline, bytes slhDsaSig)",
  "function unfreeze(bytes32 recoveryProposalId, uint64 validAfter, uint64 deadline, bytes slhDsaSig)",
  "error VaultFrozen()",
  "error VaultNotFrozen()",
  "error InvalidMlDsaKeyHash()",
  "error InvalidMlDsaSignature()",
  "error InvalidSlhDsaSignature()",
  "error ExceedsPerTxLimit()",
  "error ExceedsPeriodLimit()",
  "error NativeTransferFailed()",
  "error InvalidAssetPolicy()",
  "error AuthExpired()",
  "error AuthNotYetValid()",
];

const ALL_ERROR_IFACE = new Interface([...SBT_ABI, ...FACTORY_ABI, ...VAULT_ABI]);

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

function readProvider(chainId: 196 | 1952): JsonRpcProvider {
  return new JsonRpcProvider(rpcForChain(chainId), chainId);
}

export function formatOnchainError(err: any, fallback: string): string {
  if (!err) return fallback;
  const code = err?.code ?? err?.info?.error?.code;
  if (code === "ACTION_REJECTED" || code === 4001) {
    return "Transaction rejected in wallet.";
  }
  const rawData = err?.data || err?.info?.error?.data;
  if (typeof rawData === "string" && rawData.startsWith("0x") && rawData.length >= 10) {
    try {
      const parsed = ALL_ERROR_IFACE.parseError(rawData);
      if (parsed?.name) {
        const map: Record<string, string> = {
          AlreadyMinted: "This wallet has already minted its Quantum-Ready SBT.",
          PQKeyAlreadyClaimed:
            "These PQ keys were already claimed by another wallet. Generate a fresh PQ keypair in RAM.",
          InvalidMlDsaProof: "ML-DSA-65 proof-of-possession failed precompile verification.",
          InvalidSlhDsaProof: "SLH-DSA-128s proof-of-possession failed precompile verification.",
          VaultNotRegistered: "This address is not a factory-registered CaldaPQVault.",
          VaultKeyMismatch:
            "This vault's onchain PQ keys do not match the PQ keys proven on your SBT.",
          AlreadyUpgraded: "Your SBT is already upgraded to IMMUTABLE_VAULT_GUARDIAN.",
          InvalidInitialMlDsaCredential:
            "Initial ML-DSA-65 proof-of-possession rejected onchain.",
          InvalidInitialSlhDsaCredential:
            "Initial SLH-DSA-128s proof-of-possession rejected onchain.",
          InvalidAssetPolicy:
            "Invalid spending policy: ensure Dual Threshold <= Per-Tx Limit <= 24h Limit and all > 0.",
          VaultFrozen: "Vault is FROZEN onchain. Sign SLH-DSA Unfreeze first.",
          VaultNotFrozen: "Vault is already ACTIVE onchain.",
          InvalidMlDsaKeyHash:
            "Your RAM ML-DSA-65 key does not match this vault's onchain mlDsaPubKeyHash.",
          InvalidMlDsaSignature: "ML-DSA-65 signature failed onchain precompile verification.",
          InvalidSlhDsaSignature:
            "SLH-DSA-128s signature failed onchain verification (check that your RAM Cold Key matches this vault).",
          ExceedsPerTxLimit: "Withdrawal amount exceeds this vault's onchain Per-Tx Limit.",
          ExceedsPeriodLimit: "Withdrawal amount exceeds this vault's 24h Rolling Period Limit.",
          NativeTransferFailed:
            "Vault has insufficient native OKB balance to cover this withdrawal amount.",
        };
        return map[parsed.name] || `Contract reverted: ${parsed.name}()`;
      }
    } catch {
      // Fall through to generic message
    }
  }
  const msg = String(err?.shortMessage || err?.reason || err?.message || "");
  if (/insufficient funds/i.test(msg)) {
    return "Insufficient OKB balance in your connected wallet to pay X Layer gas fees.";
  }
  return msg || fallback;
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
  const provider = readProvider(chainId);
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
  const net = await browserProvider.getNetwork();
  if (net.chainId !== BigInt(chainId)) {
    throw new Error(
      `Wallet is on Chain ${net.chainId.toString()}. Switch ${detected.label} to X Layer ${
        chainId === 196 ? "Mainnet (196)" : "Testnet (1952)"
      } and retry.`
    );
  }
  const signer = await browserProvider.getSigner();
  const address = (await signer.getAddress()) as `0x${string}`;
  const bal = await readProvider(chainId).getBalance(address);
  if (bal === 0n) {
    throw new Error(
      `Connected wallet (${address.slice(0, 8)}...${address.slice(-4)}) has 0 OKB on Chain ${chainId}. Add a tiny amount of OKB (~0.001 OKB) to cover gas fees.`
    );
  }
  return { signer, address, providerLabel: detected.label };
}

export async function mintPQReadinessSbtOnchain(params: {
  sbtAddress: `0x${string}`;
  chainId: 196 | 1952;
  mlCred: GeneratedCredential;
  slhCred: GeneratedCredential;
}): Promise<{ txHash: string; status: HolderSbtStatus }> {
  try {
    const { signer, address: holder } = await getReadySigner(params.chainId);
    const mlHash = keccak256(params.mlCred.publicKey) as `0x${string}`;
    const slhHash = keccak256(params.slhCred.publicKey) as `0x${string}`;

    const { digestBytes } = hashSbtMintChallenge({
      chainId: BigInt(params.chainId),
      sbtAddress: params.sbtAddress,
      holder,
      mlDsaPubKeyHash: mlHash,
      slhDsaPubKeyHash: slhHash,
    });

    const mlSig = signDigestMlDsa65(digestBytes, params.mlCred.secretKey, params.mlCred.publicKey);
    const slhSig = signDigestSlhDsa128s(
      digestBytes,
      params.slhCred.secretKey,
      params.slhCred.publicKey
    );

    // Pre-flight simulation + reliable RPC gas estimation (bypasses wallet proxy eth_estimateGas choke on large PQ calldata!)
    const rProv = readProvider(params.chainId);
    const sbtRead = new Contract(params.sbtAddress, SBT_ABI, rProv);
    await sbtRead.mintWithPQProof.staticCall(
      params.mlCred.publicKey,
      mlSig,
      params.slhCred.publicKey,
      slhSig,
      { from: holder }
    );
    const estGas = await sbtRead.mintWithPQProof.estimateGas(
      params.mlCred.publicKey,
      mlSig,
      params.slhCred.publicKey,
      slhSig,
      { from: holder }
    );
    const gasLimit = (estGas * 125n) / 100n;

    const sbt = new Contract(params.sbtAddress, SBT_ABI, signer);
    const tx = await sbt.mintWithPQProof(
      params.mlCred.publicKey,
      mlSig,
      params.slhCred.publicKey,
      slhSig,
      { gasLimit }
    );
    const receipt = await tx.wait();
    const status = await fetchHolderSbtStatus(params.sbtAddress, holder, params.chainId);
    return {
      txHash: receipt?.hash || tx.hash,
      status,
    };
  } catch (err) {
    throw new Error(formatOnchainError(err, "SBT mint transaction failed."));
  }
}

export async function linkVaultToSbtOnchain(params: {
  sbtAddress: `0x${string}`;
  vaultAddress: `0x${string}`;
  chainId: 196 | 1952;
}): Promise<{ txHash: string; status: HolderSbtStatus }> {
  try {
    const { signer, address: holder } = await getReadySigner(params.chainId);
    const sbtRead = new Contract(params.sbtAddress, SBT_ABI, readProvider(params.chainId));
    await sbtRead.linkVerifiedVault.staticCall(params.vaultAddress, { from: holder });
    const estGas = await sbtRead.linkVerifiedVault.estimateGas(params.vaultAddress, {
      from: holder,
    });
    const gasLimit = (estGas * 125n) / 100n;

    const sbt = new Contract(params.sbtAddress, SBT_ABI, signer);
    const tx = await sbt.linkVerifiedVault(params.vaultAddress, { gasLimit });
    const receipt = await tx.wait();
    const status = await fetchHolderSbtStatus(params.sbtAddress, holder, params.chainId);
    return {
      txHash: receipt?.hash || tx.hash,
      status,
    };
  } catch (err) {
    throw new Error(formatOnchainError(err, "SBT vault upgrade failed."));
  }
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
  try {
    const { signer, address: creator } = await getReadySigner(params.chainId);
    const dualWei = parseEther(params.dualThresholdOkb || "2.0");
    const perTxWei = parseEther(params.perTxLimitOkb || "10.0");
    const periodWei = parseEther(params.periodLimitOkb || "20.0");
    if (dualWei <= 0n || perTxWei < dualWei || periodWei < perTxWei) {
      throw new Error(
        "Invalid Spending Policy: Dual Threshold <= Per-Tx Cap <= 24h Cap (all > 0) required before deploying."
      );
    }

    const rProv = readProvider(params.chainId);
    const factoryRead = new Contract(params.factoryAddress, FACTORY_ABI, rProv);

    const mlHash = keccak256(params.mlCred.publicKey);
    const slhPub = params.slhCred.publicKeyHex;
    const initSalt = hexlify(randomBytes(32));

    const initDigestHex: string = await factoryRead.computeInitDigest(mlHash, slhPub, initSalt);
    const digestBytes = getBytes(initDigestHex);

    const mlProofSig = signDigestMlDsa65(
      digestBytes,
      params.mlCred.secretKey,
      params.mlCred.publicKey
    );
    const slhProofSig = signDigestSlhDsa128s(
      digestBytes,
      params.slhCred.secretKey,
      params.slhCred.publicKey
    );

    const createArgs = {
      mlDsaPubKey: params.mlCred.publicKey,
      slhDsaPubKey: slhPub,
      initSalt,
      mlDsaProofSig: mlProofSig,
      slhDsaProofSig: slhProofSig,
      nativePolicy: {
        enabled: true,
        dualApprovalThreshold: dualWei,
        perTxLimit: perTxWei,
        periodLimit: periodWei,
        periodDuration: 86400n,
        requireDualApprovalAboveThreshold: true,
      },
      enableGuardians: false,
      guardianThreshold: 0,
      guardians: [],
      recoveryDelay: 3600n,
      challengePeriod: 1800n,
      executionWindow: 3600n,
    };

    // Pre-flight staticCall + reliable RPC estimateGas (avoids browser wallet proxy choking on 5.6M gas / 13.8KB PQ calldata!)
    const [simResult, estGas] = await Promise.all([
      factoryRead.createVault.staticCall(createArgs, { from: creator }),
      factoryRead.createVault.estimateGas(createArgs, { from: creator }),
    ]);
    const predictedVault = String(simResult[0]) as `0x${string}`;
    const predictedAdapter = String(simResult[1]) as `0x${string}`;
    const gasLimit = (estGas * 120n) / 100n;

    const factoryWrite = new Contract(params.factoryAddress, FACTORY_ABI, signer);
    const tx = await factoryWrite.createVault(createArgs, { gasLimit });
    const receipt = await tx.wait();

    // Parse exact VaultCreated event from receipt logs (eliminates concurrent vaultCount race!)
    let vaultAddress: `0x${string}` = predictedVault;
    let adapterAddress: `0x${string}` = predictedAdapter;
    if (receipt?.logs) {
      const iface = new Interface(FACTORY_ABI);
      for (const log of receipt.logs) {
        if (log.address?.toLowerCase() !== params.factoryAddress.toLowerCase()) continue;
        try {
          const parsed = iface.parseLog(log);
          if (parsed?.name === "VaultCreated") {
            vaultAddress = String(parsed.args.vault) as `0x${string}`;
            adapterAddress = String(parsed.args.adapter) as `0x${string}`;
            break;
          }
        } catch {
          // Ignore non-matching logs
        }
      }
    }

    return {
      txHash: receipt?.hash || tx.hash,
      vaultAddress,
      adapterAddress,
    };
  } catch (err) {
    throw new Error(formatOnchainError(err, "Vault deployment failed."));
  }
}

export async function depositNativeToVaultOnchain(params: {
  vaultAddress: `0x${string}`;
  amountOkb: string;
  chainId: 196 | 1952;
}): Promise<{ txHash: string; newBalanceOkb: string }> {
  try {
    const value = parseEther(params.amountOkb || "0");
    if (value <= 0n) throw new Error("Enter a positive OKB amount to deposit.");
    const { signer } = await getReadySigner(params.chainId);
    const tx = await signer.sendTransaction({
      to: params.vaultAddress,
      value,
    });
    const receipt = await tx.wait();
    const bal = await readProvider(params.chainId).getBalance(params.vaultAddress);
    return {
      txHash: receipt?.hash || tx.hash,
      newBalanceOkb: formatEther(bal),
    };
  } catch (err) {
    throw new Error(formatOnchainError(err, "Native OKB deposit failed."));
  }
}

export async function executeWithdrawalOnchain(params: {
  vaultAddress: `0x${string}`;
  recipient: `0x${string}`;
  amountOkb: string;
  chainId: 196 | 1952;
  mlCred: GeneratedCredential;
  slhCred?: GeneratedCredential | null;
}): Promise<{ txHash: string; requiresDual: boolean }> {
  try {
    const amount = parseEther(params.amountOkb || "0");
    if (amount <= 0n) throw new Error("Withdrawal amount must be greater than 0.");
    const { signer, address: relayer } = await getReadySigner(params.chainId);
    const rProv = readProvider(params.chainId);
    const vaultRead = new Contract(params.vaultAddress, VAULT_ABI, rProv);

    const [onchainMlHash, onchainSlhKey, nonce, policyVer, policy, block] = await Promise.all([
      vaultRead.mlDsaPubKeyHash(),
      vaultRead.slhDsaPubKey(),
      vaultRead.nextOperationNonce(),
      vaultRead.policyVersion(),
      vaultRead.assetPolicies(NATIVE_OKB_SENTINEL),
      rProv.getBlock("latest"),
    ]);

    if (String(onchainMlHash).toLowerCase() !== params.mlCred.fingerprint.toLowerCase()) {
      throw new Error(
        "Your RAM ML-DSA-65 key does not match this deployed vault. Restore the vault's backup .json key or deploy a new vault with your current RAM keys."
      );
    }

    const requiresDual = Boolean(policy.requireDualApprovalAboveThreshold) && amount > BigInt(policy.dualApprovalThreshold);
    if (requiresDual) {
      if (!params.slhCred) {
        throw new Error("Above-threshold withdrawal requires your SLH-DSA-128s cold key in RAM.");
      }
      if (String(onchainSlhKey).toLowerCase() !== params.slhCred.publicKeyHex.toLowerCase()) {
        throw new Error("Your RAM SLH-DSA-128s key does not match this deployed vault.");
      }
    }

    const now = BigInt(block?.timestamp ?? Math.floor(Date.now() / 1000));
    const validAfter = now - 60n;
    const deadline = now + 3600n;

    const digestHex: string = await vaultRead.computeAuthorizationDigest(
      OperationType.WithdrawNative,
      NATIVE_OKB_SENTINEL,
      params.recipient,
      amount,
      ZERO_BYTES32,
      nonce,
      policyVer,
      validAfter,
      deadline
    );
    const digestBytes = getBytes(digestHex);
    const mlSig = signDigestMlDsa65(digestBytes, params.mlCred.secretKey, params.mlCred.publicKey);
    const slhSig =
      requiresDual && params.slhCred
        ? signDigestSlhDsa128s(digestBytes, params.slhCred.secretKey, params.slhCred.publicKey)
        : "0x";

    await vaultRead.withdrawNative.staticCall(
      params.recipient,
      amount,
      validAfter,
      deadline,
      params.mlCred.publicKey,
      mlSig,
      slhSig,
      { from: relayer }
    );
    const estGas = await vaultRead.withdrawNative.estimateGas(
      params.recipient,
      amount,
      validAfter,
      deadline,
      params.mlCred.publicKey,
      mlSig,
      slhSig,
      { from: relayer }
    );
    const gasLimit = (estGas * 125n) / 100n;

    const vaultWrite = new Contract(params.vaultAddress, VAULT_ABI, signer);
    const tx = await vaultWrite.withdrawNative(
      params.recipient,
      amount,
      validAfter,
      deadline,
      params.mlCred.publicKey,
      mlSig,
      slhSig,
      { gasLimit }
    );
    const receipt = await tx.wait();
    return { txHash: receipt?.hash || tx.hash, requiresDual };
  } catch (err) {
    throw new Error(formatOnchainError(err, "Onchain PQ withdrawal failed."));
  }
}

export async function executeEmergencyFreezeOnchain(params: {
  vaultAddress: `0x${string}`;
  reason: string;
  chainId: 196 | 1952;
  slhCred: GeneratedCredential;
}): Promise<{ txHash: string }> {
  try {
    const { signer, address: relayer } = await getReadySigner(params.chainId);
    const rProv = readProvider(params.chainId);
    const vaultRead = new Contract(params.vaultAddress, VAULT_ABI, rProv);

    const [onchainSlhKey, nonce, policyVer, block] = await Promise.all([
      vaultRead.slhDsaPubKey(),
      vaultRead.nextOperationNonce(),
      vaultRead.policyVersion(),
      rProv.getBlock("latest"),
    ]);

    if (String(onchainSlhKey).toLowerCase() !== params.slhCred.publicKeyHex.toLowerCase()) {
      throw new Error(
        "Your RAM SLH-DSA-128s cold key does not match this deployed vault's onchain key."
      );
    }

    const reasonHash = id(params.reason || "caldapq-ui-emergency-freeze");
    const now = BigInt(block?.timestamp ?? Math.floor(Date.now() / 1000));
    const validAfter = now - 60n;
    const deadline = now + 3600n;

    const digestHex: string = await vaultRead.computeAuthorizationDigest(
      OperationType.EmergencyFreeze,
      ZERO_ADDRESS,
      ZERO_ADDRESS,
      0n,
      reasonHash,
      nonce,
      policyVer,
      validAfter,
      deadline
    );
    const slhSig = signDigestSlhDsa128s(
      getBytes(digestHex),
      params.slhCred.secretKey,
      params.slhCred.publicKey
    );

    await vaultRead.emergencyFreeze.staticCall(reasonHash, validAfter, deadline, slhSig, {
      from: relayer,
    });
    const estGas = await vaultRead.emergencyFreeze.estimateGas(
      reasonHash,
      validAfter,
      deadline,
      slhSig,
      { from: relayer }
    );
    const gasLimit = (estGas * 125n) / 100n;
    const vaultWrite = new Contract(params.vaultAddress, VAULT_ABI, signer);
    const tx = await vaultWrite.emergencyFreeze(reasonHash, validAfter, deadline, slhSig, {
      gasLimit,
    });
    const receipt = await tx.wait();
    return { txHash: receipt?.hash || tx.hash };
  } catch (err) {
    throw new Error(formatOnchainError(err, "Onchain Cold Freeze failed."));
  }
}

export async function executeUnfreezeOnchain(params: {
  vaultAddress: `0x${string}`;
  chainId: 196 | 1952;
  slhCred: GeneratedCredential;
}): Promise<{ txHash: string }> {
  try {
    const { signer, address: relayer } = await getReadySigner(params.chainId);
    const rProv = readProvider(params.chainId);
    const vaultRead = new Contract(params.vaultAddress, VAULT_ABI, rProv);

    const [onchainSlhKey, nonce, policyVer, block] = await Promise.all([
      vaultRead.slhDsaPubKey(),
      vaultRead.nextOperationNonce(),
      vaultRead.policyVersion(),
      rProv.getBlock("latest"),
    ]);

    if (String(onchainSlhKey).toLowerCase() !== params.slhCred.publicKeyHex.toLowerCase()) {
      throw new Error(
        "Your RAM SLH-DSA-128s cold key does not match this deployed vault's onchain key."
      );
    }

    const now = BigInt(block?.timestamp ?? Math.floor(Date.now() / 1000));
    const validAfter = now - 60n;
    const deadline = now + 3600n;

    const digestHex: string = await vaultRead.computeAuthorizationDigest(
      OperationType.Unfreeze,
      ZERO_ADDRESS,
      ZERO_ADDRESS,
      0n,
      ZERO_BYTES32,
      nonce,
      policyVer,
      validAfter,
      deadline
    );
    const slhSig = signDigestSlhDsa128s(
      getBytes(digestHex),
      params.slhCred.secretKey,
      params.slhCred.publicKey
    );

    await vaultRead.unfreeze.staticCall(ZERO_BYTES32, validAfter, deadline, slhSig, {
      from: relayer,
    });
    const estGas = await vaultRead.unfreeze.estimateGas(
      ZERO_BYTES32,
      validAfter,
      deadline,
      slhSig,
      { from: relayer }
    );
    const gasLimit = (estGas * 125n) / 100n;
    const vaultWrite = new Contract(params.vaultAddress, VAULT_ABI, signer);
    const tx = await vaultWrite.unfreeze(ZERO_BYTES32, validAfter, deadline, slhSig, { gasLimit });
    const receipt = await tx.wait();
    return { txHash: receipt?.hash || tx.hash };
  } catch (err) {
    throw new Error(formatOnchainError(err, "Onchain Unfreeze failed."));
  }
}
