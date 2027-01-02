import React, { useEffect, useRef, useState } from "react";
import { motion } from "motion/react";
import {
  Activity,
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  Clock,
  Copy,
  Download,
  FileDown,
  KeyRound,
  Layers,
  LayoutDashboard,
  Lock,
  LogOut,
  Plus,
  RefreshCw,
  RotateCcw,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Upload,
  UserCheck,
  Wallet,
  X,
} from "lucide-react";
import { getAddress, isAddress, keccak256, parseEther } from "ethers";
import {
  AuthorizationRequest,
  buildAuthorizationPreview,
  CaldaPQAuthorizationSigner,
  CaldaPQKeyManager,
  EncryptedBackup,
  GeneratedCredential,
  NATIVE_OKB_SENTINEL,
  OperationType,
  validateBackupPassphrase,
  verifyOnXLayerPrecompile,
  XLAYER_MAINNET_RPC,
  XLAYER_PRECOMPILE_MLDSA65,
  XLAYER_PRECOMPILE_SLHDSA128S,
  XLAYER_TESTNET_RPC,
  ZERO_ADDRESS,
  ZERO_BYTES32,
} from "@caldapq/pq-crypto";
import {
  fetchLiveBlockNumber,
  fetchLiveVaultState,
  LiveAttestationResult,
  LiveVaultState,
  runExposureScan,
  ScanReport,
  verifyOnchainAttestation,
} from "../lib/scannerClient";
import {
  ConnectedGasWallet,
  connectGasPayerWallet,
  disconnectGasPayerWallet,
  DiscoveredWallet,
  discoverWallets,
  getAlreadyConnectedWallet,
  getInjectedProvider,
  subscribeWalletDiscovery,
  SUPPORTED_NON_CUSTODIAL_WALLETS,
  switchToXLayerNetwork,
} from "../lib/wallet";
import { CALDAPQ_DEPLOYMENTS } from "../lib/deployments";
import {
  configureVaultGuardiansOnchain,
  deployImmutableVaultOnchain,
  depositNativeToVaultOnchain,
  executeEmergencyFreezeOnchain,
  executeUnfreezeOnchain,
  executeWithdrawalOnchain,
  fetchHolderSbtStatus,
  fetchVaultGuardianConfig,
  fetchVaultNativePolicy,
  HolderSbtStatus,
  linkVaultToSbtOnchain,
  LiveGuardianConfig,
  mintPQReadinessSbtOnchain,
  updateNativePolicyOnchain,
} from "../lib/onchainActions";
import {
  clearLocalKeystore,
  loadLocalKeystore,
  loadSavedVaultAddress,
  LocalEncryptedKeystore,
  saveLastVaultAddress,
  saveLocalKeystore,
} from "../lib/localKeystore";

export type DeskTab =
  | "overview"
  | "scanner"
  | "vaults"
  | "protocols"
  | "recovery"
  | "registry";

interface SecurityDeskProps {
  activeTab: DeskTab;
  onSelectTab: (tab: DeskTab) => void;
  initialScanAddress?: string;
  onBackToLanding: () => void;
  onOpenLegal: (kind: "privacy" | "terms") => void;
}

interface ActivityEntry {
  id: string;
  time: string;
  title: string;
  detail: string;
  badge: string;
  tone: "emerald" | "copper" | "critical" | "teal";
}

interface SignedProof {
  digestHex: `0x${string}`;
  operationLabel: string;
  requiresDual: boolean;
  mlSigBytes: number;
  slhSigBytes: number;
  mlSigRaw: Uint8Array;
  slhSigRaw?: Uint8Array;
  liveVerifiedMl?: { valid: boolean; gas: string | null; raw: string | null };
  liveVerifiedSlh?: { valid: boolean; gas: string | null; raw: string | null };
}

type VaultSubtab = "withdraw" | "deposit" | "policy" | "keys";
type VaultMachineState =
  | "ACTIVE"
  | "FROZEN"
  | "RECOVERY_PENDING"
  | "RECOVERY_EXECUTABLE"
  | "RECOVERY_COMPLETED";

const DEMO_VAULT_ADDRESS = "0x4ef9111111111111111111111111111111118b12" as const;

function shortHex(v: string, left = 8, right = 6): string {
  if (!v || v.length <= left + right + 3) return v;
  return `${v.slice(0, left)}...${v.slice(-right)}`;
}

function tierBadgeClass(tierId?: string): string {
  switch (tierId) {
    case "CRITICAL":
      return "badge badge-critical";
    case "HIGH":
      return "badge badge-high";
    case "MODERATE":
      return "badge badge-moderate";
    case "LOW":
      return "badge badge-emerald";
    default:
      return "badge badge-unknown";
  }
}

export const SecurityDesk: React.FC<SecurityDeskProps> = ({
  activeTab,
  onSelectTab,
  initialScanAddress,
  onBackToLanding,
  onOpenLegal,
}) => {
  const keyManagerRef = useRef<CaldaPQKeyManager>(new CaldaPQKeyManager());
  const restoreFileInputRef = useRef<HTMLInputElement | null>(null);

  // Global chain, live block height & wallet state
  const [chainId, setChainId] = useState<196 | 1952>(196);
  const [liveBlock, setLiveBlock] = useState<number | null>(null);
  const [wallet, setWallet] = useState<ConnectedGasWallet | null>(null);
  const [walletModalOpen, setWalletModalOpen] = useState(false);
  const [walletConnectingId, setWalletConnectingId] = useState<string | null>(null);
  const [discoveredWallets, setDiscoveredWallets] = useState<DiscoveredWallet[]>(() =>
    discoverWallets()
  );
  const [toasts, setToasts] = useState<Array<{ id: string; text: string }>>([]);

  // Loaded real deployed vault state (null until a real deployed CaldaPQVault is attached)
  const [vaultLookupInput, setVaultLookupInput] = useState("");
  const [liveVault, setLiveVault] = useState<LiveVaultState | null>(null);
  const [vaultLookupBusy, setVaultLookupBusy] = useState(false);

  // ERC-5192 Quantum-Ready SBT & Onchain Vault Deploy state
  const [sbtStatus, setSbtStatus] = useState<HolderSbtStatus | null>(null);
  const [sbtBusy, setSbtBusy] = useState(false);
  const [deployVaultBusy, setDeployVaultBusy] = useState(false);
  const [depositAmountOkb, setDepositAmountOkb] = useState("0.001");
  const [depositBusy, setDepositBusy] = useState(false);
  const [withdrawBroadcastBusy, setWithdrawBroadcastBusy] = useState(false);
  const [onchainError, setOnchainError] = useState<string | null>(null);
  const [lastOnchainTx, setLastOnchainTx] = useState<{ label: string; hash: string } | null>(null);

  // Registry live attestation lookup state
  const [attestationInput, setAttestationInput] = useState<string>("");
  const [attestationBusy, setAttestationBusy] = useState(false);
  const [attestationResult, setAttestationResult] =
    useState<LiveAttestationResult | null>(null);

  // Scanner state
  const [searchInput, setSearchInput] = useState(initialScanAddress || "");
  const [scanLoading, setScanLoading] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [scanReport, setScanReport] = useState<ScanReport | null>(null);

  // Real client PQ credentials state (raw secrets stay strictly in RAM; optional encrypted local keystore stores AES-256-GCM ciphertext only)
  const [mlCred, setMlCred] = useState<GeneratedCredential | null>(null);
  const [slhCred, setSlhCred] = useState<GeneratedCredential | null>(null);
  const [localKeystore, setLocalKeystore] = useState<LocalEncryptedKeystore | null>(() =>
    loadLocalKeystore()
  );
  const [keystorePassphrase, setKeystorePassphrase] = useState("");
  const [unlockPassphrase, setUnlockPassphrase] = useState("");
  const [keystoreBusy, setKeystoreBusy] = useState(false);
  const [keystoreError, setKeystoreError] = useState<string | null>(null);
  const [confirmForget, setConfirmForget] = useState(false);
  const [keygenBusy, setKeygenBusy] = useState(false);
  const [backupBusy, setBackupBusy] = useState(false);
  const [backupTargetAlg, setBackupTargetAlg] = useState<"SLH-DSA-SHA2-128s" | "ML-DSA-65">(
    "SLH-DSA-SHA2-128s"
  );
  const [backupPassphrase, setBackupPassphrase] = useState("");
  const [exportedBackupJson, setExportedBackupJson] = useState("");
  const [exportedFilename, setExportedFilename] = useState("");
  const [mlBackedUp, setMlBackedUp] = useState(false);
  const [slhBackedUp, setSlhBackedUp] = useState(false);
  const [restoreJsonInput, setRestoreJsonInput] = useState("");
  const [restorePassphrase, setRestorePassphrase] = useState("");

  // Self-service RAM key inactivity auto-wipe timer (NIST SP 800-63B)
  const [autoLockMinutes, setAutoLockMinutes] = useState<number>(15);
  const [secondsToAutoWipe, setSecondsToAutoWipe] = useState<number>(15 * 60);
  const lastActivityRef = useRef<number>(Date.now());

  // Vault operational state
  const [vaultSubtab, setVaultSubtab] = useState<VaultSubtab>("keys");
  const [vaultState, setVaultState] = useState<VaultMachineState>("ACTIVE");
  const [policyVersion, setPolicyVersion] = useState<bigint>(1n);
  const [nextNonce, setNextNonce] = useState<bigint>(0n);
  const [dualThresholdOkb, setDualThresholdOkb] = useState("2.0");
  const [perTxLimitOkb, setPerTxLimitOkb] = useState("10.0");
  const [periodLimitOkb, setPeriodLimitOkb] = useState("20.0");
  const [policyUpdateBusy, setPolicyUpdateBusy] = useState(false);
  const [policyError, setPolicyError] = useState<string | null>(null);

  // Withdrawal & signing form
  const [withdrawRecipient, setWithdrawRecipient] = useState("");
  const [withdrawAmountOkb, setWithdrawAmountOkb] = useState("1.25");
  const [signingBusy, setSigningBusy] = useState(false);
  const [verifyingLiveBusy, setVerifyingLiveBusy] = useState(false);
  const [signedProof, setSignedProof] = useState<SignedProof | null>(null);

  // Protocol inspection state
  const [protocolTarget, setProtocolTarget] = useState<string>("");
  const [protocolReport, setProtocolReport] = useState<ScanReport | null>(null);
  const [protocolBusy, setProtocolBusy] = useState(false);
  const [allowPause, setAllowPause] = useState(true);
  const [allowUnpause, setAllowUnpause] = useState(true);
  const [allowSetFee, setAllowSetFee] = useState(true);

  // Recovery Centre state
  const [guardianApprovals, setGuardianApprovals] = useState(0);
  const [freezeBusy, setFreezeBusy] = useState(false);
  const [liveGuardianConfig, setLiveGuardianConfig] = useState<LiveGuardianConfig | null>(null);
  const [guardianConfigLoading, setGuardianConfigLoading] = useState(false);
  const [guardianSaveBusy, setGuardianSaveBusy] = useState(false);
  const [guardianEnableToggle, setGuardianEnableToggle] = useState(true);
  const [guardianThresholdInput, setGuardianThresholdInput] = useState("2");
  const [recoveryDelayHoursInput, setRecoveryDelayHoursInput] = useState("72");
  const [challengePeriodHoursInput, setChallengePeriodHoursInput] = useState("24");
  const [executionWindowHoursInput, setExecutionWindowHoursInput] = useState("72");
  const [guardianRows, setGuardianRows] = useState<
    Array<{
      id: string;
      guardian: string;
      slhDsaPubKey: string;
      generatedCred?: GeneratedCredential | null;
      backedUp?: boolean;
    }>
  >([
    { id: "g-1", guardian: "", slhDsaPubKey: "", generatedCred: null, backedUp: false },
    { id: "g-2", guardian: "", slhDsaPubKey: "", generatedCred: null, backedUp: false },
    { id: "g-3", guardian: "", slhDsaPubKey: "", generatedCred: null, backedUp: false },
  ]);
  const [guardianPassphrase, setGuardianPassphrase] = useState("");
  const [guardianError, setGuardianError] = useState<string | null>(null);

  // Activity log (only real live events from this session)
  const [activityLog, setActivityLog] = useState<ActivityEntry[]>([]);

  // Fetch real live block number from X Layer RPC on mount and chain change
  useEffect(() => {
    let cancelled = false;
    void fetchLiveBlockNumber(chainId)
      .then((blk) => {
        if (!cancelled) {
          setLiveBlock(blk);
          setActivityLog((prev) =>
            prev.length === 0
              ? [
                  {
                    id: `rpc-connect-${blk}`,
                    time: new Date().toLocaleTimeString(),
                    title: `Connected to X Layer ${chainId === 196 ? "Mainnet" : "Testnet"} RPC`,
                    detail: `Live head Block #${blk.toLocaleString()} · Precompiles 0x786C...0100 (9,006g) & ...0101 (30,000g)`,
                    badge: `Chain ${chainId}`,
                    tone: "teal",
                  },
                ]
              : prev
          );
        }
      })
      .catch(() => {
        if (!cancelled) setLiveBlock(null);
      });
    return () => {
      cancelled = true;
    };
  }, [chainId]);

  const pushToast = (text: string) => {
    const id = `${Date.now()}-${Math.random().toString(16).slice(2, 6)}`;
    setToasts((prev) => [...prev.slice(-1), { id, text }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 3600);
  };

  const addActivity = (
    title: string,
    detail: string,
    badge: string,
    tone: ActivityEntry["tone"] = "emerald"
  ) => {
    setActivityLog((prev) => [
      {
        id: `${Date.now()}-${Math.random().toString(16).slice(2, 6)}`,
        time: new Date().toLocaleTimeString(),
        title,
        detail,
        badge,
        tone,
      },
      ...prev.slice(0, 24),
    ]);
  };

  // Trigger initial scan automatically if user came from landing scanner capsule
  useEffect(() => {
    if (initialScanAddress) {
      setSearchInput(initialScanAddress);
      void executeScan(initialScanAddress, chainId);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialScanAddress]);

  const executeScan = async (addr: string, targetChain = chainId) => {
    const cleaned = addr.trim();
    if (!cleaned) {
      setScanError("Paste any X Layer 0x wallet, vault, or contract address to scan.");
      pushToast("Paste any X Layer 0x address to run a live 4D scan.");
      return;
    }
    setScanLoading(true);
    setScanError(null);
    try {
      const report = await runExposureScan(cleaned, targetChain);
      setScanReport(report);
      if (report.observedAtBlock > 0) setLiveBlock(report.observedAtBlock);
      const summaryNote = report.meta.isCaldaVault
        ? "Verified CaldaPQ Immutable Vault"
        : report.meta.proxyDetected
          ? "EIP-1967 Proxy (Upgrade path unsupported in MVP -> UNKNOWN)"
          : report.meta.contractOwner
            ? `owner() -> ${shortHex(report.meta.contractOwner)} (${report.riskDimensions.authorizationWeakness.tier?.label || report.overallStatus})`
            : report.subjectType === "EOA"
              ? `EOA · PK ${report.riskDimensions.publicKeyExposure.status} · Auth ${report.riskDimensions.authorizationWeakness.status}`
              : report.overallStatus;
      addActivity(
        `4D Scan Completed (${report.subjectType})`,
        `${shortHex(report.subject)} at block #${report.observedAtBlock.toLocaleString()} · ${summaryNote}`,
        report.overallStatus,
        report.overallStatus === "PQ_PROTECTED"
          ? "emerald"
          : report.overallStatus === "CONFIRMED_EXPOSURE"
            ? "critical"
            : "copper"
      );
      pushToast(`Scanned ${shortHex(report.subject)} live on Chain ${report.chainId}.`);
    } catch (err: any) {
      setScanError(err?.message || "Failed to execute 4D scan.");
      pushToast(err?.message || "Invalid address or RPC error.");
    } finally {
      setScanLoading(false);
    }
  };

  const handleInspectLiveVault = async (overrideAddress?: string) => {
    setVaultLookupBusy(true);
    try {
      const targetAddr = overrideAddress ?? vaultLookupInput;
      const data = await fetchLiveVaultState(targetAddr, chainId);
      setLiveVault(data);
      saveLastVaultAddress(chainId, data.vault);
      setLiveBlock(data.observedAtBlock);
      setPolicyVersion(BigInt(data.policyVersion));
      setNextNonce(BigInt(data.nextOperationNonce));
      if (
        data.vaultState === "ACTIVE" ||
        data.vaultState === "FROZEN" ||
        data.vaultState === "RECOVERY_PENDING" ||
        data.vaultState === "RECOVERY_EXECUTABLE" ||
        data.vaultState === "RECOVERY_COMPLETED"
      ) {
        setVaultState(data.vaultState);
      }
      setSignedProof(null);
      addActivity(
        "Loaded Deployed CaldaPQVault State",
        `${shortHex(data.vault)} at block #${data.observedAtBlock.toLocaleString()} · Policy v${data.policyVersion} · ${data.vaultState}`,
        "Onchain Vault",
        "emerald"
      );
      pushToast(`Loaded live onchain vault ${shortHex(data.vault)}.`);
    } catch (err: any) {
      setLiveVault(null);
      pushToast(err?.message || "No deployed CaldaPQVault found at that address.");
    } finally {
      setVaultLookupBusy(false);
    }
  };

  const handleVerifyAttestation = async (addrToCheck = attestationInput) => {
    const cleaned = addrToCheck.trim();
    if (!cleaned) {
      pushToast("Paste any X Layer 0x wallet, vault, or contract address to verify.");
      return;
    }
    setAttestationBusy(true);
    try {
      const res = await verifyOnchainAttestation(cleaned, chainId);
      setAttestationResult(res);
      if (res.observedAtBlock > 0) setLiveBlock(res.observedAtBlock);
      addActivity(
        "Onchain Attestation Checked",
        `${shortHex(res.subject)} at block #${res.observedAtBlock.toLocaleString()} · PQ Protection: ${res.pqProtection.status}`,
        res.pqProtection.status,
        res.pqProtection.status === "VERIFIED" ? "emerald" : "copper"
      );
      pushToast(
        `Verified onchain state for ${shortHex(res.subject)}: PQ Protection ${res.pqProtection.status}.`
      );
    } catch (err: any) {
      pushToast(err?.message || "Attestation lookup failed.");
    } finally {
      setAttestationBusy(false);
    }
  };

  const refreshHolderSbt = async (holderAddr: string, targetChain: 196 | 1952) => {
    const sbtAddr = CALDAPQ_DEPLOYMENTS[targetChain].contracts.CaldaPQReadinessSBT;
    if (!sbtAddr) {
      setSbtStatus(null);
      return;
    }
    try {
      const status = await fetchHolderSbtStatus(sbtAddr, holderAddr, targetChain);
      setSbtStatus(status);
    } catch {
      setSbtStatus(null);
    }
  };

  const handleMintReadinessSbt = async () => {
    const dep = CALDAPQ_DEPLOYMENTS[chainId];
    if (!dep.contracts.CaldaPQReadinessSBT) {
      pushToast(`CaldaPQReadinessSBT is not yet deployed on ${dep.networkName}.`);
      return;
    }
    if (!wallet) {
      const msg = "Connect a wallet (top right) first before minting your Quantum-Ready SBT.";
      setOnchainError(msg);
      pushToast(msg);
      setWalletModalOpen(true);
      return;
    }
    if (!mlCred || !slhCred) {
      pushToast("Generate both ML-DSA-65 and SLH-DSA-128s keys in RAM first.");
      return;
    }
    setOnchainError(null);
    setSbtBusy(true);
    try {
      const res = await mintPQReadinessSbtOnchain({
        sbtAddress: dep.contracts.CaldaPQReadinessSBT,
        chainId,
        mlCred,
        slhCred,
      });
      setSbtStatus(res.status);
      setLastOnchainTx({ label: "Mint Quantum-Ready SBT", hash: res.txHash });
      addActivity(
        "Minted ERC-5192 Quantum-Ready SBT",
        `Token #${res.status.tokenId} verified via live ML-DSA + SLH-DSA precompiles · tx ${shortHex(res.txHash)}`,
        "SBT Minted",
        "emerald"
      );
      pushToast(`Minted Quantum-Ready SBT #${res.status.tokenId} on Chain ${chainId}!`);
    } catch (err: any) {
      const msg = err?.shortMessage || err?.message || "SBT mint failed.";
      setOnchainError(msg);
      pushToast(msg);
      if (/already minted/i.test(msg)) {
        void refreshHolderSbt(wallet.address, chainId);
      }
    } finally {
      setSbtBusy(false);
    }
  };

  const handleLinkVaultToSbt = async () => {
    const dep = CALDAPQ_DEPLOYMENTS[chainId];
    if (!dep.contracts.CaldaPQReadinessSBT || !liveVault) {
      pushToast("Load or deploy your matching CaldaPQVault first.");
      return;
    }
    if (!wallet) {
      const msg = "Connect a wallet (top right) first before upgrading your SBT.";
      setOnchainError(msg);
      pushToast(msg);
      setWalletModalOpen(true);
      return;
    }
    setOnchainError(null);
    setSbtBusy(true);
    try {
      const res = await linkVaultToSbtOnchain({
        sbtAddress: dep.contracts.CaldaPQReadinessSBT,
        vaultAddress: liveVault.vault as `0x${string}`,
        chainId,
        mlCred,
        slhCred,
      });
      setSbtStatus(res.status);
      setLastOnchainTx({ label: "Upgrade SBT to Vault Guardian", hash: res.txHash });
      addActivity(
        "Upgraded SBT to IMMUTABLE_VAULT_GUARDIAN",
        `Linked vault ${shortHex(liveVault.vault)} · tx ${shortHex(res.txHash)}`,
        "Guardian SBT",
        "teal"
      );
      pushToast("SBT upgraded onchain to IMMUTABLE_VAULT_GUARDIAN!");
    } catch (err: any) {
      const msg = err?.shortMessage || err?.message || "Vault link failed.";
      setOnchainError(msg);
      pushToast(msg);
    } finally {
      setSbtBusy(false);
    }
  };

  const handleDeployVaultOnchain = async () => {
    const dep = CALDAPQ_DEPLOYMENTS[chainId];
    if (!dep.contracts.CaldaPQFactory) {
      pushToast(`CaldaPQFactory is not yet deployed on ${dep.networkName}.`);
      return;
    }
    if (!wallet) {
      const msg = "Connect a wallet (top right) first to pay X Layer gas for vault deployment.";
      setOnchainError(msg);
      pushToast(msg);
      setWalletModalOpen(true);
      return;
    }
    if (!mlCred || !slhCred) {
      pushToast("Generate both ML-DSA-65 and SLH-DSA-128s keys in RAM first.");
      return;
    }
    setOnchainError(null);
    setDeployVaultBusy(true);
    try {
      const res = await deployImmutableVaultOnchain({
        factoryAddress: dep.contracts.CaldaPQFactory,
        chainId,
        mlCred,
        slhCred,
        dualThresholdOkb,
        perTxLimitOkb,
        periodLimitOkb,
      });
      setLastOnchainTx({ label: "Deploy Immutable CaldaPQVault", hash: res.txHash });
      setVaultLookupInput(res.vaultAddress);
      addActivity(
        "Deployed Immutable CaldaPQVault Onchain",
        `Vault ${shortHex(res.vaultAddress)} + OwnableAdapter ${shortHex(res.adapterAddress)} · tx ${shortHex(res.txHash)}`,
        `Chain ${chainId}`,
        "emerald"
      );
      pushToast(`Deployed live CaldaPQVault at ${shortHex(res.vaultAddress)}!`);
      await handleInspectLiveVault(res.vaultAddress);
    } catch (err: any) {
      const msg = err?.shortMessage || err?.message || "Vault deployment failed.";
      setOnchainError(msg);
      pushToast(msg);
    } finally {
      setDeployVaultBusy(false);
    }
  };

  const handleDepositOkbOnchain = async () => {
    if (!liveVault) {
      pushToast("Deploy or load a live CaldaPQVault first.");
      return;
    }
    if (!wallet) {
      const msg = "Connect a wallet (top right) first before depositing OKB.";
      setOnchainError(msg);
      pushToast(msg);
      setWalletModalOpen(true);
      return;
    }
    setOnchainError(null);
    setDepositBusy(true);
    try {
      const res = await depositNativeToVaultOnchain({
        vaultAddress: liveVault.vault as `0x${string}`,
        amountOkb: depositAmountOkb,
        chainId,
      });
      setLastOnchainTx({ label: `Deposit ${depositAmountOkb} OKB`, hash: res.txHash });
      addActivity(
        "Deposited Native OKB Into Live Vault",
        `${depositAmountOkb} OKB -> ${shortHex(liveVault.vault)} · tx ${shortHex(res.txHash)}`,
        `Bal ${Number(res.newBalanceOkb).toFixed(4)} OKB`,
        "emerald"
      );
      pushToast(`Deposited ${depositAmountOkb} OKB on Chain ${chainId}!`);
      await handleInspectLiveVault(liveVault.vault);
    } catch (err: any) {
      const msg = err?.message || "Onchain deposit failed.";
      setOnchainError(msg);
      pushToast(msg);
    } finally {
      setDepositBusy(false);
    }
  };

  const handleBroadcastWithdrawalOnchain = async () => {
    if (!liveVault) {
      pushToast("Deploy or load a live CaldaPQVault first.");
      return;
    }
    if (!wallet) {
      const msg = "Connect a wallet (top right) first to relay your PQ withdrawal onchain.";
      setOnchainError(msg);
      pushToast(msg);
      setWalletModalOpen(true);
      return;
    }
    if (!mlCred) {
      pushToast("Generate or restore your vault's ML-DSA-65 key in RAM first.");
      return;
    }
    const recip = withdrawRecipient.trim();
    if (!isAddress(recip)) {
      pushToast("Enter a valid recipient EVM address.");
      return;
    }
    setOnchainError(null);
    setWithdrawBroadcastBusy(true);
    try {
      const res = await executeWithdrawalOnchain({
        vaultAddress: liveVault.vault as `0x${string}`,
        recipient: recip as `0x${string}`,
        amountOkb: withdrawAmountOkb,
        chainId,
        mlCred,
        slhCred,
      });
      setLastOnchainTx({
        label: `PQ Withdraw ${withdrawAmountOkb} OKB`,
        hash: res.txHash,
      });
      addActivity(
        "Broadcasted Live PQ Withdrawal Onchain",
        `${withdrawAmountOkb} OKB -> ${shortHex(recip)} (${res.requiresDual ? "ML+SLH" : "ML-DSA-65"}) · tx ${shortHex(res.txHash)}`,
        "Settled",
        "emerald"
      );
      pushToast(`PQ withdrawal settled on Chain ${chainId}!`);
      await handleInspectLiveVault(liveVault.vault);
    } catch (err: any) {
      const msg = err?.message || "Onchain withdrawal failed.";
      setOnchainError(msg);
      pushToast(msg);
    } finally {
      setWithdrawBroadcastBusy(false);
    }
  };

  const handleConnectWallet = async (walletId?: string) => {
    setWalletConnectingId(walletId || "default");
    try {
      const info = await connectGasPayerWallet(walletId);
      setWallet(info);
      setWalletModalOpen(false);
      void refreshHolderSbt(info.address, chainId);
      pushToast(
        `${info.providerLabel} connected (${shortHex(info.address)}) as gas transport only.`
      );
      addActivity(
        "Gas-Payer EVM Wallet Connected",
        `${info.providerLabel} ${shortHex(info.address)} (pays gas only; zero PQ signing power)`,
        `Chain ${info.chainId}`,
        "copper"
      );
    } catch (err: any) {
      pushToast(err?.message || "Wallet connection failed.");
    } finally {
      setWalletConnectingId(null);
    }
  };

  const handleDisconnectWallet = () => {
    const prevLabel = wallet?.providerLabel || "Wallet";
    disconnectGasPayerWallet();
    setWallet(null);
    setSbtStatus(null);
    setWalletModalOpen(false);
    pushToast(`Disconnected ${prevLabel}.`);
  };

  // Subscribe to EIP-6963 multi-wallet announcements
  useEffect(() => {
    const refreshList = () => setDiscoveredWallets(discoverWallets());
    refreshList();
    const unsub = subscribeWalletDiscovery(refreshList);
    const t = window.setTimeout(refreshList, 350);
    return () => {
      unsub();
      window.clearTimeout(t);
    };
  }, []);

  // Close wallet modal cleanly on Escape
  useEffect(() => {
    if (!walletModalOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setWalletModalOpen(false);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [walletModalOpen]);

  const handleSwitchChain = async (nextChain: 196 | 1952) => {
    if (nextChain !== chainId) {
      // Clear chain-scoped live state so a Testnet vault or scan never masquerades as Mainnet (or vice versa)
      setLiveVault(null);
      setScanReport(null);
      setScanError(null);
      setAttestationResult(null);
      setProtocolReport(null);
      setSignedProof(null);
      setSbtStatus(null);
      setLastOnchainTx(null);
      setVaultState("ACTIVE");
      setPolicyVersion(1n);
      setNextNonce(0n);
      setGuardianApprovals(0);
      setLiveGuardianConfig(null);
      setGuardianError(null);
    }
    setChainId(nextChain);
    if (wallet) {
      void refreshHolderSbt(wallet.address, nextChain);
      try {
        await switchToXLayerNetwork(nextChain);
        setWallet((w) => (w ? { ...w, chainId: nextChain } : null));
      } catch {
        // User may keep local RPC selector without switching wallet
      }
    }
    pushToast(
      `Active RPC target switched to X Layer ${nextChain === 196 ? "Mainnet (196)" : "Testnet (1952)"}.`
    );
  };

  // Non-intrusively sync an already-authorized wallet on mount and react to account/chain switches
  useEffect(() => {
    let cancelled = false;
    const syncConnected = () => {
      void getAlreadyConnectedWallet().then((info) => {
        if (cancelled) return;
        setWallet(info);
        if (info) {
          void refreshHolderSbt(info.address, chainId);
        } else {
          setSbtStatus(null);
        }
      });
    };
    syncConnected();

    const detected = getInjectedProvider();
    const prov = detected?.provider;
    if (prov && typeof prov.on === "function") {
      const onAccountsChanged = (accounts: string[]) => {
        if (!accounts || accounts.length === 0) {
          setWallet(null);
          setSbtStatus(null);
        } else {
          syncConnected();
        }
      };
      const onChainChanged = () => {
        syncConnected();
      };
      prov.on("accountsChanged", onAccountsChanged);
      prov.on("chainChanged", onChainChanged);
      return () => {
        cancelled = true;
        if (typeof prov.removeListener === "function") {
          prov.removeListener("accountsChanged", onAccountsChanged);
          prov.removeListener("chainChanged", onChainChanged);
        }
      };
    }
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [chainId, wallet?.walletId]);

  // Restore last attached public vault address on mount or chain switch (public onchain address only)
  useEffect(() => {
    const saved = loadSavedVaultAddress(chainId);
    if (saved) {
      setVaultLookupInput(saved);
      void fetchLiveVaultState(saved, chainId)
        .then((data) => {
          setLiveVault(data);
          setLiveBlock(data.observedAtBlock);
          setPolicyVersion(BigInt(data.policyVersion));
          setNextNonce(BigInt(data.nextOperationNonce));
          if (
            data.vaultState === "ACTIVE" ||
            data.vaultState === "FROZEN" ||
            data.vaultState === "RECOVERY_PENDING" ||
            data.vaultState === "RECOVERY_EXECUTABLE" ||
            data.vaultState === "RECOVERY_COMPLETED"
          ) {
            setVaultState(data.vaultState);
          }
        })
        .catch(() => {
          saveLastVaultAddress(chainId, null);
        });
    }
  }, [chainId]);

  // Read live onchain guardian configuration & native spending policy whenever an active vault is attached
  useEffect(() => {
    if (!liveVault?.vault) {
      setLiveGuardianConfig(null);
      setPolicyError(null);
      return;
    }
    let cancelled = false;
    setGuardianConfigLoading(true);
    void Promise.all([
      fetchVaultGuardianConfig(liveVault.vault as `0x${string}`, chainId),
      fetchVaultNativePolicy(liveVault.vault as `0x${string}`, chainId).catch(() => null),
    ])
      .then(([cfg, nativePol]) => {
        if (cancelled) return;
        setLiveGuardianConfig(cfg);
        setRecoveryDelayHoursInput(String(Math.max(1, Math.round(cfg.recoveryDelaySec / 3600))));
        setChallengePeriodHoursInput(
          String(Math.max(0.5, Number((cfg.challengePeriodSec / 3600).toFixed(2))))
        );
        setExecutionWindowHoursInput(
          String(Math.max(1, Math.round(cfg.executionWindowSec / 3600)))
        );
        if (cfg.enabled && cfg.guardians.length > 0) {
          setGuardianEnableToggle(true);
          setGuardianThresholdInput(String(cfg.threshold));
          setGuardianRows(
            cfg.guardians.map((g, idx) => ({
              id: `onchain-g-${idx + 1}`,
              guardian: g.guardian,
              slhDsaPubKey: g.slhDsaPubKey,
              generatedCred: null,
              backedUp: true,
            }))
          );
        } else {
          // Reset stale guardian rows when switching from a guarded vault to an unguarded vault
          setGuardianEnableToggle(true);
          setGuardianThresholdInput("2");
          setGuardianRows([
            { id: "g-1", guardian: "", slhDsaPubKey: "", generatedCred: null, backedUp: false },
            { id: "g-2", guardian: "", slhDsaPubKey: "", generatedCred: null, backedUp: false },
            { id: "g-3", guardian: "", slhDsaPubKey: "", generatedCred: null, backedUp: false },
          ]);
        }
        if (nativePol && nativePol.enabled) {
          setDualThresholdOkb(nativePol.dualApprovalThresholdOkb);
          setPerTxLimitOkb(nativePol.perTxLimitOkb);
          setPeriodLimitOkb(nativePol.periodLimitOkb);
        }
      })
      .catch(() => {
        if (!cancelled) setLiveGuardianConfig(null);
      })
      .finally(() => {
        if (!cancelled) setGuardianConfigLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [liveVault?.vault, chainId]);

  const handleApplyNativePolicy = async () => {
    setPolicyError(null);
    const dual = Number(dualThresholdOkb);
    const perTx = Number(perTxLimitOkb);
    const period = Number(periodLimitOkb);
    if (
      !Number.isFinite(dual) ||
      !Number.isFinite(perTx) ||
      !Number.isFinite(period) ||
      dual <= 0 ||
      perTx <= 0 ||
      period <= 0
    ) {
      const msg = "All spending limits must be positive numbers.";
      setPolicyError(msg);
      pushToast(msg);
      return;
    }
    if (dual > perTx || perTx > period) {
      const msg =
        "Policy invariant violated: require Dual-Approval <= Per-Tx Cap <= 24h Bucket Cap.";
      setPolicyError(msg);
      pushToast(msg);
      return;
    }

    // If a real live vault is attached, ALWAYS broadcast Dual-PQ changeAssetPolicy() onchain (never fake a local bump!)
    if (liveVault) {
      if (!wallet) {
        const msg = "Connect a wallet (top right) first to update spending policy onchain.";
        setPolicyError(msg);
        pushToast(msg);
        setWalletModalOpen(true);
        return;
      }
      if (!mlCred || !slhCred) {
        const msg =
          "Unlock or restore both your vault's ML-DSA-65 and SLH-DSA-128s keys in Vault Management > Key Lifecycle first.";
        setPolicyError(msg);
        pushToast(msg);
        return;
      }
      setPolicyUpdateBusy(true);
      try {
        const res = await updateNativePolicyOnchain({
          vaultAddress: liveVault.vault as `0x${string}`,
          chainId,
          mlCred,
          slhCred,
          dualThresholdOkb,
          perTxLimitOkb,
          periodLimitOkb,
        });
        setPolicyVersion(res.newPolicyVersion);
        setDualThresholdOkb(res.policy.dualApprovalThresholdOkb);
        setPerTxLimitOkb(res.policy.perTxLimitOkb);
        setPeriodLimitOkb(res.policy.periodLimitOkb);
        setLastOnchainTx({
          label: `Update OKB Policy (v${res.newPolicyVersion.toString()})`,
          hash: res.txHash,
        });
        addActivity(
          "Updated Native OKB Policy Onchain",
          `Dual>${res.policy.dualApprovalThresholdOkb} OKB · PerTx=${res.policy.perTxLimitOkb} · 24h=${res.policy.periodLimitOkb} · Policy v${res.newPolicyVersion.toString()} · tx ${shortHex(res.txHash)}`,
          `v${res.newPolicyVersion.toString()}`,
          "copper"
        );
        pushToast(
          `Onchain policy updated to v${res.newPolicyVersion.toString()} on Chain ${chainId}! Stale signatures invalidated.`
        );
        await handleInspectLiveVault(liveVault.vault);
      } catch (err: any) {
        const msg = err?.message || "Onchain spending policy update failed.";
        setPolicyError(msg);
        pushToast(msg);
      } finally {
        setPolicyUpdateBusy(false);
      }
      return;
    }

    // No live vault attached yet: save pre-deploy initial limits cleanly without faking an onchain policyVersion bump
    addActivity(
      "Saved Pre-Deploy Initial OKB Limits",
      `Dual>${dualThresholdOkb} OKB · PerTx=${perTxLimitOkb} · 24h=${periodLimitOkb} (used when deploying your vault)`,
      "Pre-Deploy",
      "copper"
    );
    pushToast("Saved initial spending limits for your next vault deployment.");
  };

  const handleGenerateGuardianSlhKey = async (rowId: string) => {
    try {
      const cred = await keyManagerRef.current.generateSlhDsaCredential();
      const derivedAddr = getAddress("0x" + keccak256(cred.publicKey).slice(-40));
      setGuardianRows((prev) =>
        prev.map((row) =>
          row.id === rowId
            ? {
                ...row,
                guardian: row.guardian.trim() ? row.guardian : derivedAddr,
                slhDsaPubKey: cred.publicKeyHex,
                generatedCred: cred,
                backedUp: false,
              }
            : row
        )
      );
      setGuardianError(null);
      pushToast(
        `Generated SLH-DSA-128s key for guardian (${shortHex(cred.publicKeyHex)}). Export an encrypted backup before leaving.`
      );
    } catch (err: any) {
      pushToast(err?.message || "Could not generate guardian SLH-DSA key.");
    }
  };

  const handleDownloadGuardianBackup = async (
    row: {
      id: string;
      guardian: string;
      slhDsaPubKey: string;
      generatedCred?: GeneratedCredential | null;
      backedUp?: boolean;
    },
    idx: number
  ) => {
    if (!row.generatedCred) {
      pushToast("Generate a guardian SLH-DSA key in this row first.");
      return;
    }
    const passCheck = validateBackupPassphrase(guardianPassphrase);
    if (!passCheck.valid) {
      const msg =
        passCheck.error || "Enter an offline passphrase (min 10 chars) to encrypt the guardian key.";
      setGuardianError(msg);
      pushToast(msg);
      return;
    }
    try {
      const backup = await keyManagerRef.current.exportEncryptedBackup({
        credential: row.generatedCred,
        passphrase: guardianPassphrase,
        label: `CaldaPQ Guardian #${idx + 1} (${shortHex(row.guardian || "unassigned")}) SLH-DSA-128s`,
      });
      const fname = `caldapq-guardian-${idx + 1}-slhdsa128s-${backup.fingerprint.slice(2, 10)}.json`;
      downloadTextFile(fname, JSON.stringify(backup, null, 2), "application/json;charset=utf-8");
      setGuardianRows((prev) =>
        prev.map((item) => (item.id === row.id ? { ...item, backedUp: true } : item))
      );
      setGuardianError(null);
      pushToast(`Downloaded encrypted backup ${fname} for Guardian #${idx + 1}.`);
    } catch (err: any) {
      pushToast(err?.message || "Failed to encrypt guardian backup.");
    }
  };

  const handleSaveGuardianConfigOnchain = async () => {
    if (!liveVault) {
      pushToast("Deploy or attach a live CaldaPQVault first.");
      return;
    }
    if (!wallet) {
      const msg = "Connect a wallet (top right) first to save PQ Guardians onchain.";
      setGuardianError(msg);
      pushToast(msg);
      setWalletModalOpen(true);
      return;
    }
    if (!mlCred || !slhCred) {
      const msg =
        "Unlock or restore both your vault's ML-DSA-65 and SLH-DSA-128s keys in RAM first (Dual-PQ required).";
      setGuardianError(msg);
      pushToast(msg);
      return;
    }
    if (guardianEnableToggle) {
      const unbackedIndices = guardianRows
        .map((r, i) => (r.generatedCred && !r.backedUp ? i + 1 : null))
        .filter((x): x is number => x !== null);
      if (unbackedIndices.length > 0) {
        const msg = `Download the encrypted .json backup for generated Guardian #${unbackedIndices.join(", #")} first so the guardian secret key is never lost on refresh.`;
        setGuardianError(msg);
        pushToast(msg);
        return;
      }
    }
    const delayHrs = Number(recoveryDelayHoursInput);
    const challengeHrs = Number(challengePeriodHoursInput);
    const windowHrs = Number(executionWindowHoursInput);
    const thresholdNum = guardianEnableToggle ? Number(guardianThresholdInput) : 0;

    if (!Number.isFinite(delayHrs) || !Number.isFinite(challengeHrs) || !Number.isFinite(windowHrs)) {
      const msg = "Enter valid numeric hours for recovery delay, challenge period, and execution window.";
      setGuardianError(msg);
      pushToast(msg);
      return;
    }

    const recoveryDelaySec = Math.round(delayHrs * 3600);
    const challengePeriodSec = Math.round(challengeHrs * 3600);
    const executionWindowSec = Math.round(windowHrs * 3600);

    setGuardianError(null);
    setGuardianSaveBusy(true);
    try {
      const res = await configureVaultGuardiansOnchain({
        vaultAddress: liveVault.vault as `0x${string}`,
        chainId,
        mlCred,
        slhCred,
        enableGuardians: guardianEnableToggle,
        threshold: thresholdNum,
        guardians: guardianEnableToggle
          ? guardianRows.map((r) => ({
              guardian: r.guardian.trim() as `0x${string}`,
              slhDsaPubKey: r.slhDsaPubKey.trim() as `0x${string}`,
            }))
          : [],
        recoveryDelaySec,
        challengePeriodSec,
        executionWindowSec,
      });
      setLiveGuardianConfig(res.config);
      setPolicyVersion(res.newPolicyVersion);
      setLastOnchainTx({
        label: res.config.enabled
          ? `Set ${res.config.threshold}-of-${res.config.guardians.length} PQ Guardians`
          : "Disable PQ Guardians",
        hash: res.txHash,
      });
      addActivity(
        res.config.enabled
          ? `Configured ${res.config.threshold}-of-${res.config.guardians.length} PQ Guardians Onchain`
          : "Disabled PQ Guardians Onchain",
        `Dual-PQ signed changeGuardianConfig · Policy v${res.newPolicyVersion.toString()} · tx ${shortHex(res.txHash)}`,
        res.config.enabled ? `${res.config.threshold}/${res.config.guardians.length} Active` : "Disabled",
        "emerald"
      );
      pushToast(
        res.config.enabled
          ? `Saved ${res.config.threshold}-of-${res.config.guardians.length} PQ Guardians on Chain ${chainId}!`
          : `Disabled PQ Guardians on Chain ${chainId} (Policy v${res.newPolicyVersion.toString()}).`
      );
      await handleInspectLiveVault(liveVault.vault);
    } catch (err: any) {
      const msg = err?.message || "Onchain PQ Guardian update failed.";
      setGuardianError(msg);
      pushToast(msg);
    } finally {
      setGuardianSaveBusy(false);
    }
  };

  const handleSaveEncryptedLocalKeystore = async () => {
    if (!mlCred || !slhCred) {
      pushToast("Generate both ML-DSA-65 and SLH-DSA-128s keys first.");
      return;
    }
    const passCheck = validateBackupPassphrase(keystorePassphrase);
    if (!passCheck.valid) {
      const msg = passCheck.error || "Passphrase must meet NIST SP 800-63B strength rules.";
      setKeystoreError(msg);
      pushToast(msg);
      return;
    }
    setKeystoreBusy(true);
    setKeystoreError(null);
    try {
      const km = keyManagerRef.current;
      const [mlBackup, slhBackup] = await Promise.all([
        km.exportEncryptedBackup({
          credential: mlCred,
          passphrase: keystorePassphrase,
          label: "CaldaPQ Routine Key ML-DSA-65",
        }),
        km.exportEncryptedBackup({
          credential: slhCred,
          passphrase: keystorePassphrase,
          label: "CaldaPQ Cold Reserve SLH-DSA-128s",
        }),
      ]);
      const ks: LocalEncryptedKeystore = {
        version: 1,
        savedAt: Date.now(),
        mlBackup,
        slhBackup,
      };
      saveLocalKeystore(ks);
      setLocalKeystore(ks);
      setKeystorePassphrase("");
      setMlBackedUp(true);
      setSlhBackedUp(true);
      addActivity(
        "Saved Encrypted Local PQ Keystore",
        "Stored AES-256-GCM ciphertext only (PBKDF2 310k rounds). Plaintext secrets stay in RAM only.",
        "Encrypted",
        "emerald"
      );
      pushToast("Encrypted PQ keystore saved! Your keys will survive page refreshes safely.");
    } catch (err: any) {
      const msg = err?.message || "Failed to encrypt and save local keystore.";
      setKeystoreError(msg);
      pushToast(msg);
    } finally {
      setKeystoreBusy(false);
    }
  };

  const handleUnlockLocalKeystore = async () => {
    if (!localKeystore) return;
    if (!unlockPassphrase) {
      setKeystoreError("Enter your keystore passphrase to unlock.");
      return;
    }
    setKeystoreBusy(true);
    setKeystoreError(null);
    try {
      const km = keyManagerRef.current;
      const restoredMl = localKeystore.mlBackup
        ? await km.restoreEncryptedBackup({
            backup: localKeystore.mlBackup,
            passphrase: unlockPassphrase,
          })
        : null;
      const restoredSlh = localKeystore.slhBackup
        ? await km.restoreEncryptedBackup({
            backup: localKeystore.slhBackup,
            passphrase: unlockPassphrase,
          })
        : null;
      if (restoredMl) {
        setMlCred(restoredMl);
        setMlBackedUp(true);
      }
      if (restoredSlh) {
        setSlhCred(restoredSlh);
        setSlhBackedUp(true);
      }
      setUnlockPassphrase("");
      setOnchainError(null);
      addActivity(
        "Unlocked Local Encrypted PQ Keystore",
        "Decrypted ML-DSA-65 + SLH-DSA-128s into browser RAM and verified public key consistency.",
        "Unlocked",
        "emerald"
      );
      pushToast("PQ keys unlocked cleanly into browser RAM!");
    } catch (err: any) {
      const msg = err?.message || "Wrong passphrase or tampered local keystore.";
      setKeystoreError(msg);
      pushToast(msg);
    } finally {
      setKeystoreBusy(false);
    }
  };

  const handleForgetLocalKeystore = async () => {
    clearLocalKeystore();
    setLocalKeystore(null);
    setConfirmForget(false);
    setUnlockPassphrase("");
    setKeystorePassphrase("");
    setKeystoreError(null);
    await handleWipeKeys();
    addActivity(
      "Forgotten Encrypted Local Keystore",
      "Removed encrypted ciphertext from browser storage and zeroed RAM buffers.",
      "Cleared",
      "copper"
    );
    pushToast("Encrypted local keystore removed from this browser.");
  };

  // Auto-wipe in-memory PQ secrets after configured inactivity window
  useEffect(() => {
    const hasKeys = Boolean(mlCred || slhCred);
    if (!hasKeys || autoLockMinutes <= 0) {
      setSecondsToAutoWipe(autoLockMinutes * 60);
      return;
    }

    lastActivityRef.current = Date.now();
    setSecondsToAutoWipe(autoLockMinutes * 60);
    const bumpActivity = () => {
      lastActivityRef.current = Date.now();
    };
    window.addEventListener("pointerdown", bumpActivity, { passive: true });
    window.addEventListener("keydown", bumpActivity, { passive: true });

    const interval = window.setInterval(() => {
      const elapsedSec = Math.floor((Date.now() - lastActivityRef.current) / 1000);
      const remaining = Math.max(0, autoLockMinutes * 60 - elapsedSec);
      setSecondsToAutoWipe(remaining);
      if (remaining === 0) {
        window.clearInterval(interval);
        void keyManagerRef.current.destroySessionKeyMaterial().then(() => {
          setMlCred(null);
          setSlhCred(null);
          setMlBackedUp(false);
          setSlhBackedUp(false);
          setExportedBackupJson("");
          setExportedFilename("");
          setSignedProof(null);
          setGuardianRows((prev) => prev.map((r) => ({ ...r, generatedCred: null })));
          addActivity(
            "Auto-Wiped RAM PQ Keys (Inactivity Timeout)",
            `Zeroed all secret buffers after ${autoLockMinutes} minutes of inactivity.`,
            "Auto-Locked",
            "copper"
          );
          pushToast(`PQ secret keys auto-wiped from RAM after ${autoLockMinutes}m inactivity.`);
        });
      }
    }, 1000);

    return () => {
      window.clearInterval(interval);
      window.removeEventListener("pointerdown", bumpActivity);
      window.removeEventListener("keydown", bumpActivity);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [mlCred, slhCred, autoLockMinutes]);

  const formatCountdown = (sec: number): string => {
    const m = Math.floor(sec / 60);
    const s = sec % 60;
    return `${m}:${String(s).padStart(2, "0")}`;
  };

  const downloadTextFile = (filename: string, content: string, mime: string) => {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  const handleExportScanJson = () => {
    if (!scanReport) return;
    downloadTextFile(
      `caldapq-4d-scan-${scanReport.subject.slice(0, 10)}-blk${scanReport.observedAtBlock}.json`,
      JSON.stringify(scanReport, null, 2),
      "application/json;charset=utf-8"
    );
    pushToast("Downloaded reproducible 4D scan report as JSON.");
  };

  const handleExportScanCsv = () => {
    if (!scanReport) return;
    const esc = (v: unknown) => `"${String(v ?? "").replace(/"/g, '""')}"`;
    const header = [
      "evidenceId",
      "category",
      "sourceType",
      "observedAtBlock",
      "confidence",
      "reproducible",
      "finding",
      "sourceReference",
    ].join(",");
    const rows = scanReport.evidence.map((ev) =>
      [
        esc(ev.evidenceId),
        esc(ev.category),
        esc(ev.sourceType),
        esc(ev.observedAtBlock),
        esc(ev.confidence.toFixed(2)),
        esc(ev.reproducible),
        esc(ev.finding),
        esc(ev.sourceReference),
      ].join(",")
    );
    downloadTextFile(
      `caldapq-evidence-${scanReport.subject.slice(0, 10)}-blk${scanReport.observedAtBlock}.csv`,
      [header, ...rows].join("\n"),
      "text/csv;charset=utf-8"
    );
    pushToast("Downloaded reproducible evidence ledger as CSV.");
  };

  // Real client-side ML-DSA-65 + SLH-DSA-SHA2-128s generation
  const handleGenerateKeys = async () => {
    setKeygenBusy(true);
    try {
      const km = keyManagerRef.current;
      const ml = await km.generateMlDsaCredential();
      const slh = await km.generateSlhDsaCredential();
      setMlCred(ml);
      setSlhCred(slh);
      setMlBackedUp(false);
      setSlhBackedUp(false);
      setExportedBackupJson("");
      setExportedFilename("");
      setSignedProof(null);
      addActivity(
        "Generated Independent PQ Credentials",
        `ML-DSA-65 (${shortHex(ml.fingerprint)}) + SLH-DSA-128s (${shortHex(slh.fingerprint)}) in RAM only`,
        "FIPS 204 + 205",
        "teal"
      );
      pushToast("Generated independent ML-DSA-65 and SLH-DSA-128s keys in memory.");
    } catch (err: any) {
      pushToast(err?.message || "Key generation failed.");
    } finally {
      setKeygenBusy(false);
    }
  };

  const handleExportBackup = async () => {
    const targetCred = backupTargetAlg === "ML-DSA-65" ? mlCred : slhCred;
    if (!targetCred) {
      pushToast(`Generate ${backupTargetAlg} credentials first before exporting.`);
      return;
    }
    const passCheck = validateBackupPassphrase(backupPassphrase);
    if (!passCheck.valid) {
      pushToast(passCheck.error || "Passphrase does not meet NIST SP 800-63B strength rules.");
      return;
    }
    setBackupBusy(true);
    try {
      const label =
        backupTargetAlg === "ML-DSA-65"
          ? "CaldaPQ Routine Key ML-DSA-65"
          : "CaldaPQ Cold Reserve SLH-DSA-128s";
      const backup = await keyManagerRef.current.exportEncryptedBackup({
        credential: targetCred,
        passphrase: backupPassphrase,
        label,
      });
      const json = JSON.stringify(backup, null, 2);
      const shortFp = backup.fingerprint.slice(2, 10);
      const algSlug = backupTargetAlg === "ML-DSA-65" ? "mldsa65" : "slhdsa128s";
      const fname = `caldapq-${algSlug}-backup-${shortFp}.json`;
      setExportedBackupJson(json);
      setExportedFilename(fname);
      setRestoreJsonInput(json);
      if (backupTargetAlg === "ML-DSA-65") {
        setMlBackedUp(true);
      } else {
        setSlhBackedUp(true);
      }
      addActivity(
        `Exported Encrypted ${backupTargetAlg} Backup`,
        `AES-256-GCM + PBKDF2-SHA256 (${backup.iterations.toLocaleString()} rounds) · ${fname}`,
        "Offline Backup",
        "copper"
      );
      pushToast(`Encrypted ${backupTargetAlg} backup ready to Copy or Download.`);
    } catch (err: any) {
      pushToast(err?.message || "Backup export failed.");
    } finally {
      setBackupBusy(false);
    }
  };

  const handleUploadBackupFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 256 * 1024) {
      pushToast("Backup file exceeds maximum 256 KB size limit.");
      return;
    }
    try {
      const text = await file.text();
      setRestoreJsonInput(text);
      pushToast(`Loaded ${file.name}. Enter your backup passphrase and click Restore.`);
    } catch {
      pushToast("Could not read selected backup file.");
    } finally {
      e.target.value = "";
    }
  };

  const handleRestoreBackup = async () => {
    setBackupBusy(true);
    try {
      const parsed = JSON.parse(restoreJsonInput) as EncryptedBackup;
      const restored = await keyManagerRef.current.restoreEncryptedBackup({
        backup: parsed,
        passphrase: restorePassphrase,
      });
      if (restored.algorithm === "ML-DSA-65") {
        setMlCred(restored);
      } else {
        setSlhCred(restored);
      }
      addActivity(
        "Restored Encrypted PQ Credential",
        `${restored.algorithm} verified against public key fingerprint ${shortHex(restored.fingerprint)}`,
        "Restored",
        "emerald"
      );
      pushToast(`Restored ${restored.algorithm} key cleanly and verified key consistency.`);
    } catch (err: any) {
      pushToast(err?.message || "Restore failed: check JSON and passphrase.");
    } finally {
      setBackupBusy(false);
    }
  };

  const handleWipeKeys = async () => {
    await keyManagerRef.current.destroySessionKeyMaterial();
    setMlCred(null);
    setSlhCred(null);
    setMlBackedUp(false);
    setSlhBackedUp(false);
    setExportedBackupJson("");
    setExportedFilename("");
    setSignedProof(null);
    setGuardianRows((prev) => prev.map((r) => ({ ...r, generatedCred: null })));
    addActivity(
      "Wiped In-Memory PQ Secret Keys",
      "All tracked secret Uint8Array buffers zeroed via destroySessionKeyMaterial()",
      "Zeroed",
      "critical"
    );
    pushToast("All in-memory PQ secret buffers zeroed.");
  };

  const activeVaultAddress = (liveVault?.vault || DEMO_VAULT_ADDRESS) as `0x${string}`;

  const buildWithdrawalRequest = (): AuthorizationRequest | null => {
    try {
      const amtWei = parseEther(withdrawAmountOkb || "0");
      if (amtWei <= 0n) return null;
      const nowSec = BigInt(Math.floor(Date.now() / 1000));
      return {
        chainId: BigInt(chainId),
        vault: activeVaultAddress,
        operationType: OperationType.WithdrawNative,
        asset: NATIVE_OKB_SENTINEL,
        recipient: withdrawRecipient.trim() as `0x${string}`,
        amount: amtWei,
        operationDataHash: ZERO_BYTES32,
        nonce: nextNonce,
        policyVersion,
        validAfter: nowSec - 30n,
        deadline: nowSec + 1800n,
      };
    } catch {
      return null;
    }
  };

  const amountNum = Number(withdrawAmountOkb || "0");
  const dualThresholdNum = Number(dualThresholdOkb || "2");
  const perTxLimitNum = Number(perTxLimitOkb || "10");
  const periodLimitNum = Number(periodLimitOkb || "20");
  const withdrawalRequiresDual = Number.isFinite(amountNum) && amountNum > dualThresholdNum;
  const withdrawalExceedsCap =
    Number.isFinite(amountNum) &&
    ((Number.isFinite(perTxLimitNum) && amountNum > perTxLimitNum) ||
      (Number.isFinite(periodLimitNum) && amountNum > periodLimitNum));

  const handleSignWithdrawal = async () => {
    if (vaultState !== "ACTIVE") {
      pushToast(`Withdrawals are blocked while vault state is ${vaultState}.`);
      return;
    }
    const cleanRec = withdrawRecipient.trim();
    if (!isAddress(cleanRec) || cleanRec.toLowerCase() === ZERO_ADDRESS) {
      pushToast("Enter a valid non-zero EVM recipient address.");
      return;
    }
    if (!Number.isFinite(amountNum) || amountNum <= 0) {
      pushToast("Enter a valid positive OKB amount.");
      return;
    }
    if (withdrawalExceedsCap) {
      pushToast(
        `Blocked by Vault Policy: ${withdrawAmountOkb} OKB exceeds Per-Tx Cap (${perTxLimitOkb} OKB) or 24h Bucket Cap (${periodLimitOkb} OKB).`
      );
      return;
    }
    if (!mlCred || (withdrawalRequiresDual && !slhCred)) {
      pushToast(
        withdrawalRequiresDual
          ? "Generate both ML-DSA-65 and SLH-DSA-128s keys in Key Lifecycle first."
          : "Generate ML-DSA-65 key in Key Lifecycle first."
      );
      setVaultSubtab("keys");
      return;
    }
    const req = buildWithdrawalRequest();
    if (!req) {
      pushToast("Enter a valid positive OKB amount and recipient address.");
      return;
    }
    setSigningBusy(true);
    try {
      const preview = buildAuthorizationPreview(req);
      const signer = new CaldaPQAuthorizationSigner({
        mlDsa: mlCred,
        slhDsa: slhCred ?? undefined,
      });
      const mlSig = await signer.signRoutine(req);
      let slhSig: Uint8Array | undefined;
      if (withdrawalRequiresDual) {
        slhSig = await signer.signEmergency(req);
      }

      setSignedProof({
        digestHex: preview.digestHex,
        operationLabel: preview.operationLabel,
        requiresDual: withdrawalRequiresDual,
        mlSigBytes: mlSig.length,
        slhSigBytes: slhSig ? slhSig.length : 0,
        mlSigRaw: mlSig,
        slhSigRaw: slhSig,
      });
      if (!liveVault) {
        setNextNonce((n) => n + 1n);
      }
      addActivity(
        withdrawalRequiresDual
          ? "Signed Dual-PQ Withdrawal Envelope"
          : "Signed Routine ML-DSA Withdrawal Envelope",
        `${withdrawAmountOkb} OKB -> ${shortHex(withdrawRecipient)} · digest ${shortHex(preview.digestHex)}`,
        withdrawalRequiresDual ? "ML + SLH" : "ML-DSA-65",
        "emerald"
      );
      pushToast("Signed 13-field canonical envelope locally using X Layer xlayer-pqc SDK.");
    } catch (err: any) {
      pushToast(err?.message || "Signing failed.");
    } finally {
      setSigningBusy(false);
    }
  };

  const handleVerifyProofLiveOnXLayer = async () => {
    if (!signedProof || !mlCred) return;
    setVerifyingLiveBusy(true);
    try {
      const rpcUrl = chainId === 1952 ? XLAYER_TESTNET_RPC : XLAYER_MAINNET_RPC;
      const digestBytes = Uint8Array.from(
        (signedProof.digestHex.slice(2).match(/.{2}/g) || []).map((b) => parseInt(b, 16))
      );

      const mlRes = await verifyOnXLayerPrecompile({
        rpcUrl,
        algorithm: "ML-DSA-65",
        publicKey: mlCred.publicKey,
        message32: digestBytes,
        signature: signedProof.mlSigRaw,
        estimateGas: true,
      });

      let slhRes = undefined;
      if (signedProof.requiresDual && signedProof.slhSigRaw && slhCred) {
        slhRes = await verifyOnXLayerPrecompile({
          rpcUrl,
          algorithm: "SLH-DSA-SHA2-128s",
          publicKey: slhCred.publicKey,
          message32: digestBytes,
          signature: signedProof.slhSigRaw,
          estimateGas: true,
        });
      }

      setSignedProof((prev) =>
        prev
          ? {
              ...prev,
              liveVerifiedMl: {
                valid: mlRes.valid,
                gas: mlRes.estimatedGas ? mlRes.estimatedGas.toString() : null,
                raw: mlRes.rawResult,
              },
              liveVerifiedSlh: slhRes
                ? {
                    valid: slhRes.valid,
                    gas: slhRes.estimatedGas ? slhRes.estimatedGas.toString() : null,
                    raw: slhRes.rawResult,
                  }
                : undefined,
            }
          : null
      );

      addActivity(
        "Live X Layer Precompile eth_call Verified",
        `ML-DSA ...0100 => ${mlRes.valid ? "0x...01 VALID" : "REJECTED"}${
          slhRes ? ` · SLH-DSA ...0101 => ${slhRes.valid ? "0x...01 VALID" : "REJECTED"}` : ""
        }`,
        mlRes.valid ? "0x...01" : "Failed",
        mlRes.valid ? "emerald" : "critical"
      );
      pushToast(
        mlRes.valid
          ? `Live X Layer Chain ${chainId} precompile returned 0x...01 VALID.`
          : "Live precompile verification returned false."
      );
    } catch (err: any) {
      pushToast(err?.message || "Live precompile RPC call failed.");
    } finally {
      setVerifyingLiveBusy(false);
    }
  };

  const handleInspectProtocol = async () => {
    const cleaned = protocolTarget.trim();
    if (!cleaned) {
      pushToast("Paste an Ownable contract address on X Layer to inspect.");
      return;
    }
    setProtocolBusy(true);
    try {
      const rep = await runExposureScan(cleaned, chainId);
      setProtocolReport(rep);
      addActivity(
        "Ownable Protocol Target Inspected",
        `${shortHex(rep.subject)} · owner=${rep.meta.contractOwner ? shortHex(rep.meta.contractOwner) : "None/Unsupported"}`,
        rep.meta.proxyDetected ? "Proxy UNKNOWN" : rep.subjectType,
        rep.meta.proxyDetected ? "copper" : "teal"
      );
      pushToast(`Inspected ${shortHex(rep.subject)} live on Chain ${chainId}.`);
    } catch (err: any) {
      pushToast(err?.message || "Protocol inspection failed.");
    } finally {
      setProtocolBusy(false);
    }
  };

  const handleEmergencyFreeze = async () => {
    if (!slhCred) {
      pushToast("Generate your SLH-DSA-128s cold key in Vault Management -> Key Lifecycle first.");
      onSelectTab("vaults");
      setVaultSubtab("keys");
      return;
    }
    setFreezeBusy(true);
    setOnchainError(null);
    try {
      // If a real live vault is attached, NEVER silently spoof local freeze state on key mismatch!
      if (liveVault) {
        if (!wallet) {
          setWalletModalOpen(true);
          throw new Error("Connect a wallet (top right) first to broadcast Cold Freeze onchain.");
        }
        if (liveVault.slhDsaPubKey.toLowerCase() !== slhCred.publicKeyHex.toLowerCase()) {
          throw new Error(
            "Your RAM SLH-DSA-128s cold key does not match this deployed vault's onchain key. Unlock or restore this vault's Cold key first."
          );
        }
        const res = await executeEmergencyFreezeOnchain({
          vaultAddress: liveVault.vault as `0x${string}`,
          reason: "caldapq-ui-emergency-freeze",
          chainId,
          slhCred,
        });
        setLastOnchainTx({ label: "SLH-DSA Emergency Cold Freeze", hash: res.txHash });
        addActivity(
          "Live Onchain Emergency Cold Freeze Confirmed",
          `Vault ${shortHex(liveVault.vault)} frozen via SLH-DSA-128s · tx ${shortHex(res.txHash)}`,
          "FROZEN",
          "critical"
        );
        pushToast(`Live Cold Freeze confirmed on Chain ${chainId}!`);
        await handleInspectLiveVault(liveVault.vault);
        return;
      }

      const nowSec = BigInt(Math.floor(Date.now() / 1000));
      const req: AuthorizationRequest = {
        chainId: BigInt(chainId),
        vault: activeVaultAddress,
        operationType: OperationType.EmergencyFreeze,
        asset: ZERO_ADDRESS,
        recipient: ZERO_ADDRESS,
        amount: 0n,
        operationDataHash: ZERO_BYTES32,
        nonce: nextNonce,
        policyVersion,
        validAfter: nowSec - 30n,
        deadline: nowSec + 1800n,
      };
      const signer = new CaldaPQAuthorizationSigner({ slhDsa: slhCred });
      const sig = await signer.signEmergency(req);
      const validLocal = await signer.verifyLocally(req, sig, "SLH-DSA-SHA2-128s");
      if (!validLocal) throw new Error("SLH-DSA freeze signature self-check failed.");
      setVaultState("FROZEN");
      setNextNonce((n) => n + 1n);
      addActivity(
        "Emergency Cold Freeze Activated (Local Sandbox)",
        `Signed with SLH-DSA-128s (${sig.length}B). Attach your own deployed vault to broadcast onchain.`,
        "FROZEN",
        "critical"
      );
      pushToast("Vault state transitioned to FROZEN via SLH-DSA-128s signature.");
    } catch (err: any) {
      const msg = err?.message || "Emergency freeze signing failed.";
      setOnchainError(msg);
      pushToast(msg);
    } finally {
      setFreezeBusy(false);
    }
  };

  const handleUnfreeze = async () => {
    if (!slhCred) {
      pushToast("SLH-DSA-128s cold key is required to sign Unfreeze.");
      return;
    }
    setFreezeBusy(true);
    setOnchainError(null);
    try {
      if (liveVault) {
        if (!wallet) {
          setWalletModalOpen(true);
          throw new Error("Connect a wallet (top right) first to broadcast Unfreeze onchain.");
        }
        if (liveVault.slhDsaPubKey.toLowerCase() !== slhCred.publicKeyHex.toLowerCase()) {
          throw new Error(
            "Your RAM SLH-DSA-128s cold key does not match this deployed vault's onchain key. Unlock or restore this vault's Cold key first."
          );
        }
        const res = await executeUnfreezeOnchain({
          vaultAddress: liveVault.vault as `0x${string}`,
          chainId,
          slhCred,
        });
        setLastOnchainTx({ label: "SLH-DSA Explicit Unfreeze", hash: res.txHash });
        addActivity(
          "Live Onchain Unfreeze Confirmed",
          `Vault ${shortHex(liveVault.vault)} unfrozen via SLH-DSA-128s · tx ${shortHex(res.txHash)}`,
          "ACTIVE",
          "emerald"
        );
        pushToast(`Live Unfreeze confirmed on Chain ${chainId}!`);
        await handleInspectLiveVault(liveVault.vault);
        return;
      }

      const nowSec = BigInt(Math.floor(Date.now() / 1000));
      const req: AuthorizationRequest = {
        chainId: BigInt(chainId),
        vault: activeVaultAddress,
        operationType: OperationType.Unfreeze,
        asset: ZERO_ADDRESS,
        recipient: ZERO_ADDRESS,
        amount: 0n,
        operationDataHash: ZERO_BYTES32,
        nonce: nextNonce,
        policyVersion,
        validAfter: nowSec - 30n,
        deadline: nowSec + 1800n,
      };
      const signer = new CaldaPQAuthorizationSigner({ slhDsa: slhCred });
      await signer.signEmergency(req);
      setVaultState("ACTIVE");
      setGuardianApprovals(0);
      setNextNonce((n) => n + 1n);
      setPolicyVersion((v) => v + 1n);
      addActivity(
        "Emergency Freeze Cleared (Local Sandbox)",
        `Explicit SLH-DSA-128s unfreeze signed. Policy incremented to v${(policyVersion + 1n).toString()}.`,
        "ACTIVE",
        "emerald"
      );
      pushToast("Vault unfrozen explicitly and policyVersion incremented.");
    } catch (err: any) {
      const msg = err?.message || "Unfreeze failed.";
      setOnchainError(msg);
      pushToast(msg);
    } finally {
      setFreezeBusy(false);
    }
  };

  const NAV_ITEMS: Array<{ id: DeskTab; label: string; short: string; icon: React.ReactNode }> = [
    { id: "overview", label: "Dashboard", short: "Home", icon: <LayoutDashboard size={17} /> },
    { id: "scanner", label: "Exposure Intelligence", short: "Scan", icon: <Search size={17} /> },
    { id: "vaults", label: "Vault Management", short: "Vaults", icon: <Shield size={17} /> },
    { id: "protocols", label: "Protocol Protection", short: "Guard", icon: <Layers size={17} /> },
    { id: "recovery", label: "Recovery Centre", short: "Freeze", icon: <RotateCcw size={17} /> },
    { id: "registry", label: "Registry & Activity", short: "Logs", icon: <Activity size={17} /> },
  ];

  const withdrawPreview = (() => {
    const req = buildWithdrawalRequest();
    if (!req) return null;
    try {
      return buildAuthorizationPreview(req);
    } catch {
      return null;
    }
  })();

  return (
    <div className="desk-shell">
      {/* Desktop Obsidian Left Rail (strictly isolated) */}
      <aside className="desk-sidebar" aria-label="Security Desk Navigation">
        <div>
          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              padding: "4px 6px",
            }}
          >
            <button
              type="button"
              className="brand-lockup"
              style={{ background: "none", border: "none", color: "#fff" }}
              onClick={onBackToLanding}
            >
              <img
                src="/assets/caldapq-logo-256.png"
                alt="CaldaPQ Mark I"
                className="brand-mark"
              />
              <span className="brand-name">CaldaPQ</span>
            </button>
            <button
              type="button"
              title="Back to Landing"
              onClick={onBackToLanding}
              style={{
                background: "rgba(255,255,255,0.08)",
                border: "none",
                color: "#f4eee6",
                borderRadius: 8,
                width: 28,
                height: 28,
                display: "grid",
                placeItems: "center",
                cursor: "pointer",
              }}
            >
              <ArrowLeft size={14} />
            </button>
          </div>

          <nav className="desk-nav-list">
            {NAV_ITEMS.map((item) => (
              <button
                key={item.id}
                type="button"
                className={`desk-nav-btn ${activeTab === item.id ? "is-active" : ""}`}
                onClick={() => onSelectTab(item.id)}
              >
                {item.icon}
                <span>{item.label}</span>
              </button>
            ))}
          </nav>
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
          <div
            className="obsidian-panel"
            style={{
              padding: 14,
              background: "#1c1816",
              borderColor: "rgba(223,162,111,0.28)",
            }}
          >
            <div className="serif" style={{ fontSize: 15, fontWeight: 600, marginBottom: 4 }}>
              Built for the Quantum Era
            </div>
            <p style={{ fontSize: 12, color: "rgba(244,238,230,0.72)", marginBottom: 10 }}>
              Non-upgradeable ML-DSA-65 + SLH-DSA-128s custody on X Layer.
            </p>
            <button
              type="button"
              className="btn btn-sm"
              style={{
                background: "rgba(223,162,111,0.18)",
                color: "#f6d4b5",
                borderColor: "rgba(223,162,111,0.4)",
                width: "100%",
              }}
              onClick={() => {
                onSelectTab("vaults");
                setVaultSubtab("keys");
              }}
            >
              Generate PQ Keys
            </button>
          </div>

          <div
            style={{
              borderTop: "1px solid rgba(255,255,255,0.1)",
              paddingTop: 12,
              fontSize: 12,
              color: "rgba(244,238,230,0.76)",
            }}
          >
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
              <span style={{ display: "inline-flex", alignItems: "center", gap: 6, color: "#4ade80" }}>
                <span className="badge-dot" />
                X Layer {chainId === 196 ? "Mainnet" : "Testnet"}
              </span>
              <span className="mono">{chainId}</span>
            </div>
            <div className="mono" style={{ fontSize: 12, opacity: 0.78, marginTop: 4 }}>
              {liveBlock ? `Block #${liveBlock.toLocaleString()}` : "Syncing live RPC..."}
            </div>
            <div className="mono" style={{ fontSize: 12, opacity: 0.68, marginTop: 2 }}>
              Unaudited Beta · Non-Custodial
            </div>
            <div style={{ display: "flex", gap: 10, marginTop: 8, fontSize: 12 }}>
              <a
                href="/privacy"
                style={{ color: "rgba(244,238,230,0.72)", textDecoration: "underline" }}
                onClick={(e) => {
                  e.preventDefault();
                  onOpenLegal("privacy");
                }}
              >
                Privacy
              </a>
              <a
                href="/terms"
                style={{ color: "rgba(244,238,230,0.72)", textDecoration: "underline" }}
                onClick={(e) => {
                  e.preventDefault();
                  onOpenLegal("terms");
                }}
              >
                Terms
              </a>
            </div>
          </div>
        </div>
      </aside>

      {/* Main Content Workspace */}
      <main className="desk-main">
        {/* Top Control Bar */}
        <header className="glass-panel desk-topbar">
          <form
            className="desk-search-form"
            onSubmit={(e) => {
              e.preventDefault();
              onSelectTab("scanner");
              void executeScan(searchInput, chainId);
            }}
          >
            <Search size={15} color="#78716c" />
            <input
              type="text"
              className="mono"
              value={searchInput}
              onChange={(e) => setSearchInput(e.target.value)}
              placeholder="Scan any X Layer 0x address, vault, or Ownable contract..."
              aria-label="Global X Layer address scanner"
            />
            <button type="submit" className="btn btn-primary btn-sm" disabled={scanLoading}>
              {scanLoading ? "Scanning..." : "Scan"}
            </button>
          </form>

          <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            {localKeystore && (!mlCred || !slhCred) && (
              <button
                type="button"
                className="btn btn-copper btn-sm"
                onClick={() => {
                  onSelectTab("vaults");
                  setVaultSubtab("keys");
                }}
              >
                <Lock size={13} />
                Unlock PQ Keys
              </button>
            )}
            {(mlCred || slhCred) && autoLockMinutes > 0 && (
              <span
                className="badge badge-teal mono"
                title="NIST SP 800-63B inactivity auto-wipe countdown for RAM PQ secret keys"
              >
                <Clock size={12} />
                RAM Auto-Wipe {formatCountdown(secondsToAutoWipe)}
              </span>
            )}
            <select
              aria-label="Target X Layer Network"
              className="field-select mono"
              style={{ width: "auto", minHeight: 34, padding: "4px 12px", fontSize: 12 }}
              value={chainId}
              onChange={(e) => void handleSwitchChain(Number(e.target.value) as 196 | 1952)}
            >
              <option value={196}>X Layer Mainnet (196)</option>
              <option value={1952}>X Layer Testnet (1952)</option>
            </select>

            <button
              type="button"
              className="btn btn-outline btn-sm"
              title="Optional: Connect OKX Wallet, MetaMask, Rabby, Coinbase, Trust, Phantom, or any non-custodial EVM wallet to pay X Layer gas. All 4D scans are 100% free."
              onClick={() => {
                setDiscoveredWallets(discoverWallets());
                setWalletModalOpen(true);
              }}
            >
              <Wallet size={14} />
              {wallet
                ? `${shortHex(wallet.address, 6, 4)} · ${wallet.providerLabel}`
                : "Connect Wallet"}
            </button>
          </div>
        </header>

        {/* Global Beta / Non-Upgradeable Safety Disclosure */}
        <div
          className="glass-panel"
          style={{
            padding: "10px 16px",
            marginBottom: 18,
            display: "flex",
            flexWrap: "wrap",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 10,
            borderColor: "rgba(184, 93, 50, 0.35)",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 12.5 }}>
            <AlertTriangle size={15} color="var(--copper)" />
            <span>
              <strong>Unaudited Beta Disclosure:</strong> CaldaPQ vaults are non-upgradeable with
              zero EOA override. EVM wallets pay gas transport only; all secret PQ keys remain in
              client RAM.
            </span>
          </div>
          <span className="badge badge-copper">Chain {chainId}</span>
        </div>

        {/* ================================================================= */}
        {/* VIEW 1: DASHBOARD                                                 */}
        {/* ================================================================= */}
        {activeTab === "overview" && (
          <motion.div
            key="overview"
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.16 }}
            style={{ display: "flex", flexDirection: "column", gap: 16 }}
          >
            {/* Hero Welcome Strip */}
            <section
              className="glass-panel desk-hero-grid"
              style={{
                padding: 24,
                position: "relative",
                overflow: "hidden",
              }}
            >
              <div>
                <span className="badge badge-emerald" style={{ marginBottom: 12 }}>
                  <span className="badge-dot" />
                  Native FIPS 204 + FIPS 205 Desk · Chain {chainId}
                </span>
                <h1 className="serif" style={{ fontSize: "clamp(28px, 3.2vw, 40px)", lineHeight: 1.12 }}>
                  Secure Today. Ready for <em style={{ color: "var(--copper)" }}>Tomorrow.</em>
                </h1>
                <p style={{ color: "var(--ink-soft)", margin: "10px 0 18px", maxWidth: 560 }}>
                  Inspect quantum exposure with reproducible RPC evidence, sign 13-field canonical
                  envelopes client-side, and verify signatures directly against X Layer native
                  precompiles.
                </p>
                <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
                  <button
                    type="button"
                    className="btn btn-copper"
                    onClick={() => {
                      onSelectTab("scanner");
                      if (searchInput.trim()) {
                        void executeScan(searchInput, chainId);
                      }
                    }}
                  >
                    Run Live 4D Scan
                    <ArrowRight size={14} />
                  </button>
                  <button
                    type="button"
                    className="btn btn-outline"
                    onClick={() => {
                      onSelectTab("vaults");
                      setVaultSubtab("keys");
                    }}
                  >
                    Generate PQ Keys
                  </button>
                </div>
              </div>

              <div
                className="obsidian-panel"
                style={{
                  padding: 18,
                  backgroundImage: "url('/assets/obsidian-vault-art.jpg')",
                  backgroundSize: "cover",
                  backgroundPosition: "center",
                  minHeight: 168,
                  display: "flex",
                  flexDirection: "column",
                  justifyContent: "flex-end",
                }}
              >
                <div
                  style={{
                    background: "rgba(17, 15, 14, 0.84)",
                    borderRadius: 12,
                    padding: 12,
                    border: "1px solid rgba(223,162,111,0.3)",
                  }}
                >
                  <div style={{ fontSize: 12, color: "var(--copper-hi)", fontWeight: 600 }}>
                    VAULT MACHINE STATE
                  </div>
                  <div className="serif" style={{ fontSize: 22, fontWeight: 700, color: "#fff" }}>
                    {vaultState}
                  </div>
                  <div className="mono" style={{ fontSize: 12, color: "rgba(244,238,230,0.8)" }}>
                    Policy v{policyVersion.toString()} · Nonce {nextNonce.toString()}
                  </div>
                </div>
              </div>
            </section>

            {/* 4 KPI Strip */}
            <div className="desk-grid-4">
              <div className="glass-panel kpi-tile">
                <div className="kpi-label">Client PQ Credentials</div>
                <div className="kpi-value num">
                  {mlCred && slhCred
                    ? "2 / 2 Unlocked"
                    : localKeystore
                      ? "Locked (Saved)"
                      : "0 / 2 Loaded"}
                </div>
                <div className="field-desc">
                  {localKeystore
                    ? "AES-256-GCM ciphertext saved · RAM-only unlock"
                    : "In RAM only · zero plaintext storage"}
                </div>
              </div>
              <div className="glass-panel kpi-tile">
                <div className="kpi-label">Vault State</div>
                <div
                  className="kpi-value"
                  style={{
                    color:
                      vaultState === "ACTIVE" ? "var(--emerald)" : "var(--risk-critical)",
                  }}
                >
                  {vaultState}
                </div>
                <div className="field-desc">Policy v{policyVersion.toString()} · Immutable</div>
              </div>
              <div className="glass-panel kpi-tile">
                <div className="kpi-label">Dual-Sign Threshold</div>
                <div className="kpi-value mono">{dualThresholdOkb} OKB</div>
                <div className="field-desc">Above threshold requires ML + SLH</div>
              </div>
              <div className="glass-panel kpi-tile">
                <div className="kpi-label">Latest 4D Scan</div>
                <div className="kpi-value" style={{ fontSize: 17 }}>
                  {scanReport ? scanReport.overallStatus : "Ready"}
                </div>
                <div className="field-desc">
                  {scanReport
                    ? `Block #${scanReport.observedAtBlock.toLocaleString()}`
                    : "Live X Layer RPC connected"}
                </div>
              </div>
            </div>

            {/* Middle Row: 4D Security Overview + Isolated Obsidian Quick Actions */}
            <div className="desk-grid-2-1">
              <div className="glass-panel" style={{ padding: 20 }}>
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 10,
                    marginBottom: 14,
                  }}
                >
                  <div>
                    <h2 style={{ fontSize: 16, fontWeight: 700 }}>Security Overview</h2>
                    <div className="field-desc">
                      {scanReport
                        ? `Live verified evidence for ${shortHex(scanReport.subject)} at Block #${scanReport.observedAtBlock.toLocaleString()} (Chain ${scanReport.chainId})`
                        : "No address scanned in this session yet. Run a live read-only X Layer RPC scan to populate real 4D evidence."}
                    </div>
                  </div>
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm"
                    onClick={() => onSelectTab("scanner")}
                  >
                    Inspect Evidence <ArrowRight size={13} />
                  </button>
                </div>

                {scanReport ? (
                  <div className="desk-grid-2" style={{ alignItems: "center" }}>
                    {[
                      {
                        label: "1. Public-Key Exposure",
                        dim: scanReport.riskDimensions.publicKeyExposure,
                        isProtection: false,
                      },
                      {
                        label: "2. Authorization Weakness",
                        dim: scanReport.riskDimensions.authorizationWeakness,
                        isProtection: false,
                      },
                      {
                        label: "3. Asset Exposure",
                        dim: scanReport.riskDimensions.assetExposure,
                        isProtection: false,
                      },
                      {
                        label: "4. PQ Protection Scale",
                        dim: scanReport.riskDimensions.pqProtection,
                        isProtection: true,
                      },
                    ].map((item) => {
                      const score = item.dim.score;
                      const color = item.isProtection
                        ? item.dim.status === "VERIFIED"
                          ? "#0F766E"
                          : "#475569"
                        : item.dim.tier?.color || "#475569";
                      const label = item.isProtection
                        ? item.dim.status
                        : item.dim.tier?.label || item.dim.status;
                      return (
                        <div
                          key={item.label}
                          style={{
                            padding: "10px 4px",
                            borderBottom: "1px solid var(--border)",
                          }}
                        >
                          <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12.5, fontWeight: 600 }}>
                            <span>{item.label}</span>
                            <span className="mono" style={{ color }}>
                              {score === null ? "UNKNOWN" : `${score}/100`} · {label}
                            </span>
                          </div>
                          <div className="meter-track">
                            <div
                              className="meter-fill"
                              style={{
                                width: `${score === null ? 100 : score}%`,
                                background: color,
                                opacity: score === null ? 0.35 : 1,
                              }}
                            />
                          </div>
                        </div>
                      );
                    })}
                  </div>
                ) : (
                  <div
                    style={{
                      padding: 16,
                      borderRadius: 14,
                      background: "rgba(255,255,255,0.58)",
                      border: "1px dashed rgba(22,20,18,0.18)",
                      display: "flex",
                      flexDirection: "column",
                      gap: 12,
                    }}
                  >
                    <p style={{ fontSize: 13, color: "var(--ink-soft)" }}>
                      CaldaPQ never displays fabricated scores. Paste any X Layer wallet, vault, or
                      contract address below to run a free, read-only 4D exposure scan:
                    </p>
                    <form
                      onSubmit={(e) => {
                        e.preventDefault();
                        void executeScan(searchInput, chainId);
                      }}
                      style={{ display: "flex", flexWrap: "wrap", gap: 8 }}
                    >
                      <input
                        type="text"
                        className="field-input mono"
                        style={{ flex: 1, minWidth: 220 }}
                        value={searchInput}
                        onChange={(e) => setSearchInput(e.target.value)}
                        placeholder="0x... any X Layer wallet or contract address"
                        aria-label="Dashboard X Layer address scan input"
                      />
                      <button type="submit" className="btn btn-primary btn-sm" disabled={scanLoading}>
                        {scanLoading ? "Scanning..." : "Run Live Scan"}
                      </button>
                    </form>
                  </div>
                )}
              </div>

              {/* Isolated Obsidian Quick Actions */}
              <div className="obsidian-panel" style={{ padding: 20 }}>
                <h2 style={{ fontSize: 16, fontWeight: 700, marginBottom: 14 }}>Quick Actions</h2>
                <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                  <button
                    type="button"
                    className="quick-action-btn"
                    onClick={() => onSelectTab("scanner")}
                  >
                    <div>
                      <div style={{ fontWeight: 600, fontSize: 13.5 }}>Run 4D Exposure Scan</div>
                      <div style={{ fontSize: 12, color: "rgba(244,238,230,0.66)" }}>
                        EOA &amp; Ownable live RPC evidence
                      </div>
                    </div>
                    <ArrowRight size={15} color="#dfa26f" />
                  </button>
                  <button
                    type="button"
                    className="quick-action-btn"
                    onClick={() => {
                      onSelectTab("vaults");
                      setVaultSubtab("withdraw");
                    }}
                  >
                    <div>
                      <div style={{ fontWeight: 600, fontSize: 13.5 }}>Sign PQ Authorization</div>
                      <div style={{ fontSize: 12, color: "rgba(244,238,230,0.66)" }}>
                        Test live Chain 196 precompile verify
                      </div>
                    </div>
                    <ArrowRight size={15} color="#dfa26f" />
                  </button>
                  <button
                    type="button"
                    className="quick-action-btn"
                    onClick={() => onSelectTab("protocols")}
                  >
                    <div>
                      <div style={{ fontWeight: 600, fontSize: 13.5 }}>Migrate Ownable Target</div>
                      <div style={{ fontSize: 12, color: "rgba(244,238,230,0.66)" }}>
                        Selector-scoped PQ authority adapter
                      </div>
                    </div>
                    <ArrowRight size={15} color="#dfa26f" />
                  </button>
                </div>
              </div>
            </div>

            {/* Bottom 3 Cards: Isolated Your Vaults + Recent Events + Native Precompiles (Zero Hover Bleed) */}
            <div className="desk-grid-3">
              <div className="obsidian-panel" style={{ padding: 20 }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 12 }}>
                  <h3 style={{ fontSize: 15, fontWeight: 700 }}>Your Vaults</h3>
                  <button
                    type="button"
                    className="btn btn-sm"
                    style={{ background: "transparent", color: "#dfa26f", padding: "0 6px" }}
                    onClick={() => onSelectTab("vaults")}
                  >
                    Manage <ArrowRight size={13} />
                  </button>
                </div>
                <div
                  style={{
                    paddingTop: 12,
                    borderTop: "1px solid rgba(255,255,255,0.1)",
                  }}
                >
                  {liveVault ? (
                    <>
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                        <span style={{ fontWeight: 600 }}>Deployed CaldaPQ Vault</span>
                        <span className="badge badge-emerald" style={{ fontSize: 12 }}>
                          {liveVault.vaultState}
                        </span>
                      </div>
                      <div className="mono" style={{ fontSize: 12, color: "rgba(244,238,230,0.78)", marginTop: 6 }}>
                        {shortHex(liveVault.vault)} · Policy v{liveVault.policyVersion} · Nonce{" "}
                        {liveVault.nextOperationNonce}
                      </div>
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, marginTop: 8 }}>
                        <span className="mono" style={{ fontSize: 12, color: "#dfa26f" }}>
                          Block #{liveVault.observedAtBlock.toLocaleString()} · Verified Onchain
                        </span>
                        <button
                          type="button"
                          className="btn btn-sm"
                          style={{
                            minHeight: 26,
                            padding: "0 10px",
                            background: "rgba(255,255,255,0.08)",
                            color: "#f4eee6",
                            borderColor: "rgba(255,255,255,0.22)",
                          }}
                          onClick={() => {
                            setLiveVault(null);
                            saveLastVaultAddress(chainId, null);
                            setVaultLookupInput("");
                            setPolicyVersion(1n);
                            setNextNonce(0n);
                            setVaultState("ACTIVE");
                            pushToast("Detached deployed vault from session.");
                          }}
                        >
                          Detach
                        </button>
                      </div>
                    </>
                  ) : (
                    <>
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                        <span style={{ fontWeight: 600 }}>Client PQ Session</span>
                        <span className="badge badge-copper" style={{ fontSize: 12 }}>
                          {mlCred && slhCred ? "Keys Ready" : "Not Deployed"}
                        </span>
                      </div>
                      <div style={{ fontSize: 12, color: "rgba(244,238,230,0.74)", marginTop: 6 }}>
                        No deployed vault attached yet. Generate keys in Vault Management or load a
                        deployed CaldaPQVault address below:
                      </div>
                      <div style={{ display: "flex", gap: 6, marginTop: 10 }}>
                        <input
                          type="text"
                          value={vaultLookupInput}
                          onChange={(e) => setVaultLookupInput(e.target.value)}
                          placeholder="0x... deployed vault"
                          className="mono"
                          style={{
                            flex: 1,
                            minWidth: 0,
                            padding: "6px 10px",
                            borderRadius: 10,
                            border: "1px solid rgba(255,255,255,0.18)",
                            background: "rgba(255,255,255,0.06)",
                            color: "#fff",
                            fontSize: 12,
                          }}
                        />
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={vaultLookupBusy}
                          style={{
                            background: "rgba(223,162,111,0.22)",
                            color: "#f6dec8",
                            borderColor: "rgba(223,162,111,0.45)",
                          }}
                          onClick={() => void handleInspectLiveVault()}
                        >
                          {vaultLookupBusy ? "..." : "Load"}
                        </button>
                      </div>
                    </>
                  )}
                </div>
              </div>

              <div className="glass-panel" style={{ padding: 20 }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 12 }}>
                  <h3 style={{ fontSize: 15, fontWeight: 700 }}>Recent Activity</h3>
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm"
                    onClick={() => onSelectTab("registry")}
                  >
                    Registry <ArrowRight size={13} />
                  </button>
                </div>
                <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                  {activityLog.length === 0 ? (
                    <p className="field-desc" style={{ paddingTop: 8 }}>
                      No session events recorded yet. Run a live scan or generate PQ keys.
                    </p>
                  ) : (
                    activityLog.slice(0, 2).map((ev) => (
                      <div
                        key={ev.id}
                        style={{
                          padding: "10px 0",
                          borderBottom: "1px solid var(--border)",
                        }}
                      >
                        <div style={{ display: "flex", justifyContent: "space-between", gap: 6, fontSize: 12.5, fontWeight: 600 }}>
                          <span>{ev.title}</span>
                          <span className="mono" style={{ color: "var(--teal)", fontSize: 12, flexShrink: 0 }}>
                            {ev.badge}
                          </span>
                        </div>
                        <div className="mono" style={{ fontSize: 12, color: "var(--muted-foreground)", marginTop: 3 }}>
                          {ev.detail}
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </div>

              <div
                className="glass-panel"
                style={{
                  padding: 20,
                  display: "flex",
                  flexDirection: "column",
                  justifyContent: "space-between",
                  gap: 14,
                  isolation: "isolate",
                  contain: "layout paint style",
                }}
              >
                <div>
                  <h3 className="serif" style={{ fontSize: 20, fontWeight: 600, marginBottom: 8 }}>
                    Native X Layer Precompiles
                  </h3>
                  <div className="mono" style={{ fontSize: 12, color: "var(--ink-soft)", lineHeight: 1.7 }}>
                    <div>{shortHex(XLAYER_PRECOMPILE_MLDSA65, 8, 4)} · ML-DSA-65 (9,006g)</div>
                    <div>{shortHex(XLAYER_PRECOMPILE_SLHDSA128S, 8, 4)} · SLH-DSA-128s (30,000g)</div>
                  </div>
                </div>
                <button
                  type="button"
                  className="btn btn-primary"
                  data-testid="open-cold-freeze-btn"
                  onClick={() => onSelectTab("recovery")}
                >
                  Open Cold Freeze
                  <ArrowRight size={14} />
                </button>
              </div>
            </div>
          </motion.div>
        )}

        {/* ================================================================= */}
        {/* VIEW 2: EXPOSURE INTELLIGENCE (LIVE 4D SCANNER)                   */}
        {/* ================================================================= */}
        {activeTab === "scanner" && (
          <motion.div
            key="scanner"
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.16 }}
            style={{ display: "flex", flexDirection: "column", gap: 16 }}
          >
            <div className="glass-panel" style={{ padding: 22 }}>
              <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 10 }}>
                <div>
                  <h1 className="serif" style={{ fontSize: 28 }}>4D Quantum Exposure Intelligence</h1>
                  <p className="field-desc">
                    Queries live X Layer RPC directly. Unknown or unsupported proxy/custom governance
                    patterns are explicitly flagged UNKNOWN and never converted to safe.
                  </p>
                </div>
                <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap", alignSelf: "flex-start" }}>
                  <span className="badge badge-emerald">Free · Read-Only · No Gas</span>
                  {scanReport && (
                    <span
                      className={
                        scanReport.overallStatus === "PQ_PROTECTED"
                          ? "badge badge-emerald"
                          : scanReport.overallStatus === "CONFIRMED_EXPOSURE"
                            ? "badge badge-critical"
                            : "badge badge-copper"
                      }
                    >
                      {scanReport.overallStatus}
                    </span>
                  )}
                </div>
              </div>

              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  void executeScan(searchInput, chainId);
                }}
                style={{ display: "flex", gap: 10, marginTop: 16, flexWrap: "wrap" }}
              >
                <input
                  type="text"
                  className="field-input mono"
                  style={{ flex: 1, minWidth: 260 }}
                  value={searchInput}
                  onChange={(e) => setSearchInput(e.target.value)}
                  placeholder="Enter any 0x EOA, vault, or contract address on X Layer..."
                />
                <button type="submit" className="btn btn-primary" disabled={scanLoading}>
                  {scanLoading ? <RefreshCw size={14} /> : <Search size={14} />}
                  {scanLoading ? "Inspecting Chain..." : "Run Live 4D Scan"}
                </button>
              </form>

              {scanError && (
                <div
                  role="alert"
                  style={{
                    marginTop: 12,
                    padding: 12,
                    borderRadius: 12,
                    background: "rgba(185,28,28,0.1)",
                    color: "#991b1b",
                    fontSize: 13,
                    fontWeight: 600,
                  }}
                >
                  {scanError}
                </div>
              )}
            </div>

            {scanReport && (
              <>
                <div className="desk-grid-4">
                  {[
                    { k: "checksAttempted", v: scanReport.coverage.checksAttempted, c: "var(--ink)" },
                    { k: "checksCompleted", v: scanReport.coverage.checksCompleted, c: "var(--emerald)" },
                    { k: "checksUnsupported", v: scanReport.coverage.checksUnsupported, c: "var(--risk-moderate)" },
                    { k: "checksFailed", v: scanReport.coverage.checksFailed, c: scanReport.coverage.checksFailed > 0 ? "var(--risk-critical)" : "var(--ink)" },
                  ].map((tile) => (
                    <div key={tile.k} className="glass-panel kpi-tile">
                      <div className="mono" style={{ fontSize: 12, color: "var(--muted-foreground)" }}>
                        {tile.k}
                      </div>
                      <div className="kpi-value num" style={{ color: tile.c }}>
                        {tile.v}
                      </div>
                    </div>
                  ))}
                </div>

                <div className="glass-panel" style={{ padding: 22 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 8, marginBottom: 14 }}>
                    <div className="mono" style={{ fontSize: 12.5 }}>
                      SUBJECT: <strong>{scanReport.subject}</strong> · {scanReport.subjectType} · Block #
                      {scanReport.observedAtBlock.toLocaleString()} ({scanReport.sourceMode})
                    </div>
                    <span className="mono" style={{ fontSize: 12, color: "var(--muted-foreground)" }}>
                      scanId: {scanReport.scanId}
                    </span>
                  </div>

                  <div className="desk-grid-2">
                    {[
                      {
                        title: "1. Public-Key Exposure (Risk 0-100)",
                        dim: scanReport.riskDimensions.publicKeyExposure,
                        isProtection: false,
                      },
                      {
                        title: "2. Authorization Weakness (Risk 0-100)",
                        dim: scanReport.riskDimensions.authorizationWeakness,
                        isProtection: false,
                      },
                      {
                        title: "3. Asset Exposure (Risk 0-100)",
                        dim: scanReport.riskDimensions.assetExposure,
                        isProtection: false,
                      },
                      {
                        title: "4. Existing PQ Protection (Protection 0-100)",
                        dim: scanReport.riskDimensions.pqProtection,
                        isProtection: true,
                      },
                    ].map((row) => {
                      const color = row.isProtection
                        ? row.dim.status === "VERIFIED"
                          ? "#0F766E"
                          : "#475569"
                        : row.dim.tier?.color || "#475569";
                      return (
                        <div
                          key={row.title}
                          style={{
                            padding: 16,
                            borderRadius: 14,
                            background: "rgba(255,255,255,0.76)",
                            border: "1px solid var(--border)",
                          }}
                        >
                          <div style={{ display: "flex", justifyContent: "space-between", gap: 8, alignItems: "center" }}>
                            <strong style={{ fontSize: 13.5 }}>{row.title}</strong>
                            <span
                              className={
                                row.isProtection
                                  ? row.dim.status === "VERIFIED"
                                    ? "badge badge-teal"
                                    : "badge badge-unknown"
                                  : tierBadgeClass(row.dim.tier?.id)
                              }
                            >
                              {row.dim.status}
                            </span>
                          </div>
                          <div className="mono" style={{ fontSize: 12.5, marginTop: 6, color }}>
                            Score: {row.dim.score === null ? "UNKNOWN (unscored)" : `${row.dim.score}/100`} ·
                            Confidence: {row.dim.confidence.toFixed(2)}
                          </div>
                          <div className="meter-track">
                            <div
                              className="meter-fill"
                              style={{
                                width: `${row.dim.score === null ? 100 : row.dim.score}%`,
                                background: color,
                                opacity: row.dim.score === null ? 0.3 : 1,
                              }}
                            />
                          </div>
                          <div className="mono" style={{ fontSize: 12, color: "var(--muted-foreground)" }}>
                            Evidence IDs: {row.dim.evidenceIds.length ? row.dim.evidenceIds.join(", ") : "None"}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>

                {/* Evidence Records & Limitations */}
                <div className="glass-panel" style={{ padding: 22 }}>
                  <div
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                      flexWrap: "wrap",
                      gap: 10,
                      marginBottom: 12,
                    }}
                  >
                    <h2 style={{ fontSize: 16, fontWeight: 700 }}>
                      Reproducible Evidence Ledger ({scanReport.evidence.length})
                    </h2>
                    <div style={{ display: "flex", gap: 8 }}>
                      <button
                        type="button"
                        className="btn btn-outline btn-sm"
                        onClick={handleExportScanJson}
                      >
                        <FileDown size={13} /> Export JSON
                      </button>
                      <button
                        type="button"
                        className="btn btn-outline btn-sm"
                        onClick={handleExportScanCsv}
                      >
                        <FileDown size={13} /> Export CSV
                      </button>
                    </div>
                  </div>
                  <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                    {scanReport.evidence.map((ev) => (
                      <div
                        key={ev.evidenceId}
                        style={{
                          padding: 13,
                          borderRadius: 12,
                          background: "rgba(255,255,255,0.72)",
                          border: "1px solid var(--border)",
                        }}
                      >
                        <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}>
                          <span className="mono" style={{ fontWeight: 700, fontSize: 12.5 }}>
                            {ev.evidenceId} · {ev.category} · {ev.sourceType}
                          </span>
                          <span className="mono" style={{ fontSize: 12, color: "var(--muted-foreground)" }}>
                            Block #{ev.observedAtBlock.toLocaleString()} · Conf {ev.confidence.toFixed(2)} ·
                            reproducible: {String(ev.reproducible)}
                          </span>
                        </div>
                        <p style={{ fontSize: 13, marginTop: 4 }}>{ev.finding}</p>
                        <div className="mono" style={{ fontSize: 12, color: "var(--muted-foreground)", marginTop: 4 }}>
                          Ref: {ev.sourceReference}
                        </div>
                      </div>
                    ))}
                  </div>

                  {scanReport.coverage.limitations.length > 0 && (
                    <div
                      style={{
                        marginTop: 14,
                        padding: 14,
                        borderRadius: 12,
                        background: "rgba(180,83,9,0.09)",
                        border: "1px solid rgba(180,83,9,0.28)",
                      }}
                    >
                      <strong style={{ fontSize: 13, color: "#92400e" }}>
                        Explicit Coverage Limitations (Honest Scope Disclosure)
                      </strong>
                      <ul style={{ paddingLeft: 18, marginTop: 6, fontSize: 12.5, color: "var(--ink-soft)" }}>
                        {scanReport.coverage.limitations.map((lim, i) => (
                          <li key={i}>{lim}</li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
              </>
            )}
          </motion.div>
        )}

        {/* ================================================================= */}
        {/* VIEW 3: VAULT MANAGEMENT (REAL CLIENT PQ CRYPTO & LIVE PRECOMPILE)*/}
        {/* ================================================================= */}
        {activeTab === "vaults" && (
          <motion.div
            key="vaults"
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.16 }}
            style={{ display: "flex", flexDirection: "column", gap: 16 }}
          >
            <div>
              <div className="subtabs-bar" role="tablist">
                {(
                  [
                    ["keys", "Create & Key Lifecycle"],
                    ["withdraw", "Withdraw & PQ Sign"],
                    ["deposit", "Deposit"],
                    ["policy", "Spending Policy"],
                  ] as Array<[VaultSubtab, string]>
                ).map(([id, label]) => (
                  <button
                    key={id}
                    type="button"
                    role="tab"
                    aria-selected={vaultSubtab === id}
                    className={`subtab-btn ${vaultSubtab === id ? "is-active" : ""}`}
                    onClick={() => setVaultSubtab(id)}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>

            {/* SUBTAB 1: REAL KEY LIFECYCLE */}
            {vaultSubtab === "keys" && (
              <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
                {/* Encrypted Local Keystore Unlock Banner (shown after refresh when locked) */}
                {localKeystore && (!mlCred || !slhCred) && (
                  <div
                    className="glass-panel"
                    style={{
                      padding: 20,
                      borderColor: "rgba(184, 93, 50, 0.45)",
                      background: "rgba(255, 252, 248, 0.92)",
                    }}
                  >
                    <div
                      style={{
                        display: "flex",
                        justifyContent: "space-between",
                        alignItems: "center",
                        flexWrap: "wrap",
                        gap: 10,
                        marginBottom: 10,
                      }}
                    >
                      <div>
                        <div style={{ fontWeight: 700, fontSize: 16, display: "flex", alignItems: "center", gap: 8 }}>
                          <Lock size={16} color="var(--copper)" />
                          Encrypted Local PQ Keystore Locked
                        </div>
                        <div className="field-desc">
                          Your AES-256-GCM encrypted ML-DSA-65 ({localKeystore.mlBackup ? shortHex(localKeystore.mlBackup.fingerprint) : "none"})
                          {" "}and SLH-DSA-128s ({localKeystore.slhBackup ? shortHex(localKeystore.slhBackup.fingerprint) : "none"})
                          {" "}keys are saved in this browser. Enter your passphrase to decrypt them into RAM.
                        </div>
                      </div>
                      <span className="badge badge-copper">Zero Plaintext On Disk</span>
                    </div>

                    <form
                      onSubmit={(e) => {
                        e.preventDefault();
                        void handleUnlockLocalKeystore();
                      }}
                      style={{ display: "flex", gap: 10, flexWrap: "wrap", alignItems: "center" }}
                    >
                      <input
                        type="password"
                        className="field-input"
                        style={{ flex: 1, minWidth: 240 }}
                        value={unlockPassphrase}
                        onChange={(e) => setUnlockPassphrase(e.target.value)}
                        placeholder="Enter your keystore passphrase to unlock PQ keys..."
                        aria-label="Unlock encrypted local PQ keystore passphrase"
                      />
                      <button
                        type="submit"
                        className="btn btn-primary"
                        disabled={keystoreBusy}
                      >
                        <KeyRound size={15} />
                        {keystoreBusy ? "Decrypting..." : "Unlock PQ Keys"}
                      </button>
                      {!confirmForget ? (
                        <button
                          type="button"
                          className="btn btn-outline btn-sm"
                          disabled={keystoreBusy}
                          onClick={() => setConfirmForget(true)}
                        >
                          <Trash2 size={13} />
                          Forget Local Keystore
                        </button>
                      ) : (
                        <div style={{ display: "inline-flex", gap: 6, alignItems: "center" }}>
                          <button
                            type="button"
                            className="btn btn-danger btn-sm"
                            disabled={keystoreBusy}
                            onClick={() => void handleForgetLocalKeystore()}
                          >
                            Confirm Forget?
                          </button>
                          <button
                            type="button"
                            className="btn btn-outline btn-sm"
                            disabled={keystoreBusy}
                            onClick={() => setConfirmForget(false)}
                          >
                            Cancel
                          </button>
                        </div>
                      )}
                    </form>
                    {keystoreError && (
                      <div
                        role="alert"
                        style={{
                          marginTop: 10,
                          color: "#991b1b",
                          fontSize: 12.5,
                          fontWeight: 600,
                        }}
                      >
                        {keystoreError}
                      </div>
                    )}
                  </div>
                )}

                <div className="desk-grid-2">
                  <div className="glass-panel" style={{ padding: 22 }}>
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 12, gap: 8, flexWrap: "wrap" }}>
                      <h2 className="serif" style={{ fontSize: 24 }}>Client PQ Key Lifecycle</h2>
                      <span className="badge badge-teal">Zero Backend Custody</span>
                    </div>
                    <p className="field-desc" style={{ marginBottom: 14 }}>
                      Generates independent NIST FIPS 204 (ML-DSA-65) and FIPS 205
                      (SLH-DSA-SHA2-128s) keypairs via WebCrypto CSPRNG in browser RAM. Plaintext
                      secrets are never saved; optionally lock an AES-256-GCM encrypted keystore
                      below to persist across page refreshes.
                    </p>

                    <div style={{ display: "flex", gap: 10, flexWrap: "wrap", marginBottom: 14 }}>
                      <button
                        type="button"
                        className="btn btn-primary"
                        disabled={keygenBusy}
                        onClick={() => void handleGenerateKeys()}
                      >
                        <KeyRound size={15} />
                        {keygenBusy ? "Generating..." : "Generate Independent PQ Keys"}
                      </button>
                      <button
                        type="button"
                        className="btn btn-danger btn-sm"
                        disabled={backupBusy || (!mlCred && !slhCred)}
                        onClick={() => void handleWipeKeys()}
                      >
                        <Trash2 size={14} />
                        Wipe RAM Keys
                      </button>
                    </div>

                    {/* Self-service RAM inactivity auto-wipe selector */}
                    <div
                      style={{
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "space-between",
                        gap: 10,
                        flexWrap: "wrap",
                        padding: "10px 12px",
                        borderRadius: 12,
                        background: "rgba(255,255,255,0.64)",
                        border: "1px solid var(--border)",
                        marginBottom: 14,
                        fontSize: 12.5,
                      }}
                    >
                      <span style={{ display: "inline-flex", alignItems: "center", gap: 6, fontWeight: 600 }}>
                        <Clock size={14} color="var(--teal)" />
                        RAM Auto-Wipe Timeout
                      </span>
                      <select
                        aria-label="RAM PQ key inactivity auto-wipe timeout"
                        className="field-select mono"
                        style={{ width: "auto", minHeight: 30, padding: "2px 10px", fontSize: 12 }}
                        value={autoLockMinutes}
                        onChange={(e) => setAutoLockMinutes(Number(e.target.value))}
                      >
                        <option value={5}>5 min inactivity</option>
                        <option value={15}>15 min inactivity (Default)</option>
                        <option value={30}>30 min inactivity</option>
                        <option value={0}>Manual wipe only</option>
                      </select>
                    </div>

                    <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                      <div
                        style={{
                          padding: 14,
                          borderRadius: 14,
                          background: "rgba(255,255,255,0.75)",
                          border: "1px solid var(--border)",
                        }}
                      >
                        <div style={{ display: "flex", justifyContent: "space-between", fontWeight: 600, fontSize: 13, gap: 8, flexWrap: "wrap" }}>
                          <span>ML-DSA-65 (Routine Auth · 1,952B pk)</span>
                          <div style={{ display: "flex", gap: 6 }}>
                            {mlBackedUp && <span className="badge badge-teal">Backed Up</span>}
                            <span className={mlCred ? "badge badge-emerald" : "badge badge-unknown"}>
                              {mlCred ? "Loaded in RAM" : "Not Generated"}
                            </span>
                          </div>
                        </div>
                        <div className="mono" style={{ fontSize: 12, color: "var(--muted-foreground)", marginTop: 6, wordBreak: "break-all" }}>
                          {mlCred
                            ? `keccak256(pk): ${mlCred.fingerprint}`
                            : "Vault stores only 1-slot keccak256(mlDsaPubKey) (96.7% storage savings)."}
                        </div>
                      </div>

                      <div
                        style={{
                          padding: 14,
                          borderRadius: 14,
                          background: "rgba(255,255,255,0.75)",
                          border: "1px solid var(--border)",
                        }}
                      >
                        <div style={{ display: "flex", justifyContent: "space-between", fontWeight: 600, fontSize: 13, gap: 8, flexWrap: "wrap" }}>
                          <span>SLH-DSA-SHA2-128s (Cold Reserve · 32B pk)</span>
                          <div style={{ display: "flex", gap: 6 }}>
                            {slhBackedUp && <span className="badge badge-teal">Backed Up</span>}
                            <span className={slhCred ? "badge badge-emerald" : "badge badge-unknown"}>
                              {slhCred ? "Loaded in RAM" : "Not Generated"}
                            </span>
                          </div>
                        </div>
                        <div className="mono" style={{ fontSize: 12, color: "var(--muted-foreground)", marginTop: 6, wordBreak: "break-all" }}>
                          {slhCred
                            ? `raw pk (32B): ${slhCred.publicKeyHex}`
                            : "Used for instant Cold Freeze, policy updates, and above-limit dual approval."}
                        </div>
                      </div>

                      {/* Optional Encrypted Local Keystore Saver (Survives Page Refresh Safely) */}
                      {mlCred && slhCred && (
                        <div
                          style={{
                            padding: 14,
                            borderRadius: 14,
                            background: "rgba(30, 115, 70, 0.06)",
                            border: "1px solid rgba(30, 115, 70, 0.28)",
                          }}
                        >
                          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap", marginBottom: 6 }}>
                            <strong style={{ fontSize: 13 }}>
                              Persist Encrypted Keystore in Browser (Survives Refresh)
                            </strong>
                            {localKeystore && (
                              <span className="badge badge-emerald">Encrypted Saved</span>
                            )}
                          </div>
                          <p className="field-desc" style={{ marginBottom: 10 }}>
                            Stores only PBKDF2 (310k) + AES-256-GCM ciphertext locally so you can
                            unlock with your passphrase after refreshing. Never saves plaintext.
                          </p>
                          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                            <input
                              type="password"
                              className="field-input"
                              style={{ flex: 1, minWidth: 180 }}
                              value={keystorePassphrase}
                              onChange={(e) => setKeystorePassphrase(e.target.value)}
                              placeholder="Set strong passphrase (min 10 chars)..."
                              aria-label="Passphrase for encrypted local PQ keystore"
                            />
                            <button
                              type="button"
                              className="btn btn-primary btn-sm"
                              disabled={keystoreBusy}
                              onClick={() => void handleSaveEncryptedLocalKeystore()}
                            >
                              <Lock size={13} />
                              {keystoreBusy ? "Encrypting..." : "Save Encrypted"}
                            </button>
                            {localKeystore && (
                              !confirmForget ? (
                                <button
                                  type="button"
                                  className="btn btn-outline btn-sm"
                                  disabled={keystoreBusy}
                                  onClick={() => setConfirmForget(true)}
                                >
                                  Forget
                                </button>
                              ) : (
                                <>
                                  <button
                                    type="button"
                                    className="btn btn-danger btn-sm"
                                    disabled={keystoreBusy}
                                    onClick={() => void handleForgetLocalKeystore()}
                                  >
                                    Confirm Forget?
                                  </button>
                                  <button
                                    type="button"
                                    className="btn btn-outline btn-sm"
                                    disabled={keystoreBusy}
                                    onClick={() => setConfirmForget(false)}
                                  >
                                    Cancel
                                  </button>
                                </>
                              )
                            )}
                          </div>
                          {keystoreError && (
                            <div style={{ marginTop: 8, color: "#991b1b", fontSize: 12, fontWeight: 600 }}>
                              {keystoreError}
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  </div>

                  {/* Encrypted Backup Export & Restore (Supports BOTH ML-DSA-65 & SLH-DSA-128s) */}
                  <div className="glass-panel" style={{ padding: 22 }}>
                    <h2 className="serif" style={{ fontSize: 24, marginBottom: 8 }}>
                      AES-256-GCM Offline Backup
                    </h2>
                    <p className="field-desc" style={{ marginBottom: 14 }}>
                      PBKDF2-SHA256 (310,000 rounds) + AES-256-GCM with AAD bound to algorithm and
                      fingerprint. Export and store both keys separately offline.
                    </p>

                    {withdrawalExceedsCap && (
                    <div
                      role="alert"
                      style={{
                        padding: 12,
                        borderRadius: 12,
                        background: "rgba(185,28,28,0.1)",
                        color: "#991b1b",
                        fontSize: 12.5,
                        fontWeight: 600,
                        marginBottom: 14,
                      }}
                    >
                      Amount ({withdrawAmountOkb} OKB) exceeds configured Per-Tx Cap (
                      {perTxLimitOkb} OKB) or 24h Bucket Cap ({periodLimitOkb} OKB) and will revert
                      onchain. Lower the amount or update Spending Policy.
                    </div>
                  )}

                  <div className="field-group">
                      <div className="field">
                        <label className="field-label">1. Choose Key to Back Up</label>
                        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                          <button
                            type="button"
                            className={`btn btn-sm ${
                              backupTargetAlg === "SLH-DSA-SHA2-128s" ? "btn-primary" : "btn-outline"
                            }`}
                            onClick={() => setBackupTargetAlg("SLH-DSA-SHA2-128s")}
                          >
                            SLH-DSA-128s (Cold Key)
                          </button>
                          <button
                            type="button"
                            className={`btn btn-sm ${
                              backupTargetAlg === "ML-DSA-65" ? "btn-primary" : "btn-outline"
                            }`}
                            onClick={() => setBackupTargetAlg("ML-DSA-65")}
                          >
                            ML-DSA-65 (Routine Key)
                          </button>
                        </div>
                      </div>

                      <div className="field">
                        <label className="field-label" htmlFor="backup-pass">
                          2. Export Passphrase (NIST SP 800-63B, min 10 chars, non-common)
                        </label>
                        <div style={{ display: "flex", gap: 8 }}>
                          <input
                            id="backup-pass"
                            type="password"
                            className="field-input"
                            value={backupPassphrase}
                            onChange={(e) => setBackupPassphrase(e.target.value)}
                            placeholder="Enter strong unique passphrase..."
                          />
                          <button
                            type="button"
                            className="btn btn-copper"
                            disabled={backupBusy}
                            onClick={() => void handleExportBackup()}
                          >
                            <Download size={14} />
                            Export
                          </button>
                        </div>
                        {backupPassphrase.length > 0 &&
                          !validateBackupPassphrase(backupPassphrase).valid && (
                            <span style={{ fontSize: 12, color: "var(--risk-critical)", fontWeight: 600 }}>
                              {validateBackupPassphrase(backupPassphrase).error}
                            </span>
                          )}
                      </div>

                      {exportedBackupJson && (
                        <div className="field">
                          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                            <label className="field-label">
                              Encrypted Backup Ready ({exportedFilename})
                            </label>
                            <div style={{ display: "flex", gap: 6 }}>
                              <button
                                type="button"
                                className="btn btn-outline btn-sm"
                                onClick={() => {
                                  void navigator.clipboard?.writeText(exportedBackupJson);
                                  pushToast("Copied encrypted backup JSON to clipboard.");
                                }}
                              >
                                <Copy size={13} /> Copy JSON
                              </button>
                              <button
                                type="button"
                                className="btn btn-primary btn-sm"
                                onClick={() => {
                                  downloadTextFile(
                                    exportedFilename || "caldapq-backup.json",
                                    exportedBackupJson,
                                    "application/json;charset=utf-8"
                                  );
                                  pushToast(`Downloaded ${exportedFilename || "caldapq-backup.json"}.`);
                                }}
                              >
                                <FileDown size={13} /> Download .json
                              </button>
                            </div>
                          </div>
                          <textarea
                            readOnly
                            rows={3}
                            className="field-textarea mono"
                            style={{ fontSize: 12 }}
                            value={exportedBackupJson}
                          />
                        </div>
                      )}

                      <div className="field" style={{ borderTop: "1px solid var(--border)", paddingTop: 14 }}>
                        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                          <label className="field-label" htmlFor="restore-json">
                            Restore Either Key From Encrypted Backup JSON
                          </label>
                          <div>
                            <input
                              ref={restoreFileInputRef}
                              type="file"
                              accept=".json,application/json"
                              style={{ display: "none" }}
                              onChange={(e) => void handleUploadBackupFile(e)}
                            />
                            <button
                              type="button"
                              className="btn btn-outline btn-sm"
                              onClick={() => restoreFileInputRef.current?.click()}
                            >
                              <Upload size={13} /> Upload .json File
                            </button>
                          </div>
                        </div>
                        <textarea
                          id="restore-json"
                          rows={3}
                          className="field-textarea mono"
                          style={{ fontSize: 12 }}
                          value={restoreJsonInput}
                          onChange={(e) => setRestoreJsonInput(e.target.value)}
                          placeholder="Paste encrypted CaldaPQ backup JSON or upload a .json file..."
                        />
                        <div style={{ display: "flex", gap: 8, marginTop: 6 }}>
                          <input
                            type="password"
                            className="field-input"
                            value={restorePassphrase}
                            onChange={(e) => setRestorePassphrase(e.target.value)}
                            placeholder="Backup passphrase..."
                          />
                          <button
                            type="button"
                            className="btn btn-outline"
                            disabled={backupBusy}
                            onClick={() => void handleRestoreBackup()}
                          >
                            <Upload size={14} />
                            Restore
                          </button>
                        </div>
                      </div>
                    </div>
                  </div>
                </div>

                {/* Interactive Backup & Recovery Checklist */}
                <div className="glass-panel" style={{ padding: 20 }}>
                  <div
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                      flexWrap: "wrap",
                      gap: 10,
                      marginBottom: 14,
                    }}
                  >
                    <div>
                      <div style={{ fontWeight: 700, fontSize: 15 }}>
                        Vault Recovery &amp; Offline Backup Checklist
                      </div>
                      <div className="field-desc">
                        Complete these 4 steps before depositing OKB or ERC-20 funds into a
                        non-upgradeable CaldaPQVault.
                      </div>
                    </div>
                    <button
                      type="button"
                      className="btn btn-outline btn-sm"
                      onClick={() => onSelectTab("recovery")}
                    >
                      Open Recovery Centre <ArrowRight size={13} />
                    </button>
                  </div>

                  <div className="desk-grid-4" style={{ marginBottom: 14 }}>
                    {[
                      {
                        step: "1. Generate PQ Keys",
                        done: Boolean(mlCred && slhCred),
                        note: "ML-DSA-65 + SLH-DSA-128s created in RAM",
                      },
                      {
                        step: "2. Back Up Routine Key",
                        done: mlBackedUp,
                        note: "Download encrypted ML-DSA-65 .json",
                      },
                      {
                        step: "3. Back Up Cold Key",
                        done: slhBackedUp,
                        note: "Store SLH-DSA-128s .json offline",
                      },
                      {
                        step: "4. Set PQ Guardians",
                        done: Boolean(
                          liveGuardianConfig?.enabled && liveGuardianConfig.guardians.length > 0
                        ),
                        note:
                          liveGuardianConfig?.enabled && liveGuardianConfig.guardians.length > 0
                            ? `${liveGuardianConfig.threshold}-of-${liveGuardianConfig.guardians.length} active on Chain ${chainId}`
                            : "Configure 2-of-3 guardians in Recovery Centre",
                      },
                    ].map((item) => (
                      <div
                        key={item.step}
                        style={{
                          padding: 12,
                          borderRadius: 12,
                          background: item.done
                            ? "rgba(30, 115, 70, 0.08)"
                            : "rgba(255,255,255,0.68)",
                          border: item.done
                            ? "1px solid rgba(30, 115, 70, 0.34)"
                            : "1px solid var(--border)",
                        }}
                      >
                        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 6 }}>
                          <strong style={{ fontSize: 12.5 }}>{item.step}</strong>
                          <span className={item.done ? "badge badge-emerald" : "badge badge-unknown"}>
                            {item.done ? "Done" : "Pending"}
                          </span>
                        </div>
                        <div style={{ fontSize: 12, color: "var(--ink-soft)", marginTop: 6 }}>
                          {item.note}
                        </div>
                      </div>
                    ))}
                  </div>

                  <div
                    className="desk-grid-3"
                    style={{
                      fontSize: 12.5,
                      color: "var(--ink-soft)",
                      paddingTop: 12,
                      borderTop: "1px solid var(--border)",
                    }}
                  >
                    <div>
                      <strong style={{ color: "var(--ink)" }}>Offline Encrypted Restore:</strong>{" "}
                      Upload or paste either <code className="mono">.json</code> backup with your
                      passphrase on any device to rebuild your exact keypair without any CaldaPQ
                      server.
                    </div>
                    <div>
                      <strong style={{ color: "var(--ink)" }}>Lost Routine Key (ML-DSA):</strong>{" "}
                      Use your Cold Reserve (<code className="mono">SLH-DSA-128s</code>) to activate
                      Cold Freeze and rotate in a new Routine key.
                    </div>
                    <div>
                      <strong style={{ color: "var(--ink)" }}>Lost or Stolen Cold Key (SLH):</strong>{" "}
                      Snapshotted 2-of-3 PQ Guardians in Recovery Centre rotate vault keys after
                      the 72h delay without needing the old SLH key.
                    </div>
                  </div>
                </div>

                {/* Live Onchain Actions: ERC-5192 Quantum-Ready SBT + Immutable Vault Deploy */}
                {(() => {
                  const dep = CALDAPQ_DEPLOYMENTS[chainId];
                  const canSbt = Boolean(dep.contracts.CaldaPQReadinessSBT);
                  const canDeploy = Boolean(dep.contracts.CaldaPQFactory);
                  return (
                    <div className="glass-panel" style={{ padding: 22 }}>
                      <div
                        style={{
                          display: "flex",
                          justifyContent: "space-between",
                          alignItems: "center",
                          flexWrap: "wrap",
                          gap: 10,
                          marginBottom: 14,
                        }}
                      >
                        <div>
                          <div style={{ fontWeight: 700, fontSize: 16 }}>
                            Onchain X Layer Actions · Official xlayer-pqc SDK &amp; OKX Wallet
                          </div>
                          <div className="field-desc">
                            Broadcast real dual-PQ transactions on {dep.networkName}. OKX Wallet
                            pays gas transport only while ML-DSA-65 + SLH-DSA-128s proofs verify
                            natively on X Layer precompiles.
                          </div>
                        </div>
                        <span className={canDeploy ? "badge badge-emerald" : "badge badge-copper"}>
                          {canDeploy ? `Chain ${chainId} Live` : "Pending Mainnet Deploy"}
                        </span>
                      </div>

                      {(!mlCred || !slhCred) && (
                        <div
                          style={{
                            padding: "10px 14px",
                            borderRadius: 12,
                            background: "rgba(184, 93, 50, 0.08)",
                            border: "1px solid rgba(184, 93, 50, 0.28)",
                            fontSize: 12.5,
                            color: "var(--ink)",
                            marginBottom: 14,
                          }}
                        >
                          <strong>Step 1 Required:</strong>{" "}
                          {localKeystore ? (
                            <>
                              <strong>Unlock your Encrypted Local PQ Keystore</strong> above (or
                              generate new keys) to mint SBTs or deploy a vault.
                            </>
                          ) : (
                            <>
                              Click <strong>Generate Independent PQ Keys</strong> above (or restore
                              a backup JSON) to unlock onchain SBT minting and vault deployment.
                            </>
                          )}
                        </div>
                      )}

                      {onchainError && (
                        <div
                          role="alert"
                          style={{
                            padding: "11px 14px",
                            borderRadius: 12,
                            background: "rgba(185, 28, 28, 0.09)",
                            border: "1px solid rgba(185, 28, 28, 0.34)",
                            fontSize: 12.5,
                            color: "#991b1b",
                            fontWeight: 600,
                            marginBottom: 14,
                          }}
                        >
                          {onchainError}
                        </div>
                      )}

                      <div className="desk-grid-2">
                        {/* Card A: ERC-5192 Quantum-Ready SBT */}
                        <div
                          style={{
                            padding: 16,
                            borderRadius: 14,
                            background: "rgba(255,255,255,0.74)",
                            border: "1px solid var(--border)",
                            display: "flex",
                            flexDirection: "column",
                            gap: 10,
                          }}
                        >
                          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                            <strong style={{ fontSize: 14 }}>Quantum-Ready SBT (ERC-5192)</strong>
                            <span className={sbtStatus?.tokenId ? "badge badge-emerald" : "badge badge-teal"}>
                              {sbtStatus?.tokenId ? `Minted #${sbtStatus.tokenId}` : "Soulbound"}
                            </span>
                          </div>
                          <p className="field-desc">
                            Non-transferable proof that your wallet verified live ML-DSA-65 +
                            SLH-DSA-128s signatures on X Layer native precompiles. Upgrades to{" "}
                            <code className="mono">IMMUTABLE_VAULT_GUARDIAN</code> when linked to
                            your CaldaPQVault.
                          </p>
                          {sbtStatus?.svgImageDataUrl && (
                            <img
                              src={sbtStatus.svgImageDataUrl}
                              alt={`CaldaPQ Quantum-Ready SBT #${sbtStatus.tokenId}`}
                              style={{
                                width: "100%",
                                maxWidth: 380,
                                borderRadius: 12,
                                border: "1px solid rgba(223,162,111,0.45)",
                              }}
                            />
                          )}
                          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                            <button
                              type="button"
                              className="btn btn-primary btn-sm"
                              disabled={!canSbt || sbtBusy || !mlCred || !slhCred || Boolean(sbtStatus?.tokenId)}
                              onClick={() => void handleMintReadinessSbt()}
                            >
                              <ShieldCheck size={14} />
                              {sbtStatus?.tokenId
                                ? `SBT #${sbtStatus.tokenId} Active`
                                : sbtBusy
                                  ? "Signing & Minting..."
                                  : "Mint PQ Readiness SBT"}
                            </button>
                            {sbtStatus?.tokenId &&
                              sbtStatus.tier !== "IMMUTABLE_VAULT_GUARDIAN" &&
                              liveVault && (
                                <button
                                  type="button"
                                  className="btn btn-copper btn-sm"
                                  disabled={sbtBusy}
                                  onClick={() => void handleLinkVaultToSbt()}
                                >
                                  {sbtBusy ? "Signing & Upgrading..." : "Upgrade SBT With Vault"}
                                </button>
                              )}
                          </div>
                          {sbtStatus?.tokenId &&
                            sbtStatus.tier !== "IMMUTABLE_VAULT_GUARDIAN" &&
                            liveVault &&
                            (sbtStatus.mlDsaPubKeyHash.toLowerCase() !==
                              liveVault.mlDsaPubKeyHash.toLowerCase() ||
                              sbtStatus.slhDsaPubKey.toLowerCase() !==
                                liveVault.slhDsaPubKey.toLowerCase()) &&
                            (!mlCred || !slhCred) && (
                              <div style={{ fontSize: 12, color: "var(--ink-soft)" }}>
                                Unlock this vault's PQ keys above to sign the Dual-PQ re-binding
                                proof when upgrading.
                              </div>
                            )}
                        </div>

                        {/* Card B: Deploy Immutable Vault Onchain */}
                        <div
                          style={{
                            padding: 16,
                            borderRadius: 14,
                            background: "rgba(255,255,255,0.74)",
                            border: "1px solid var(--border)",
                            display: "flex",
                            flexDirection: "column",
                            gap: 10,
                          }}
                        >
                          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                            <strong style={{ fontSize: 14 }}>Deploy Non-Upgradeable Vault</strong>
                            <span className="badge badge-copper">Zero EOA Override</span>
                          </div>
                          <p className="field-desc">
                            Deploys your dedicated immutable <code className="mono">CaldaPQVault</code>{" "}
                            and <code className="mono">OwnableAuthorityAdapter</code> via{" "}
                            <code className="mono">CaldaPQFactory</code> with dual-PQ
                            proof-of-possession and automatic Registry attestation.
                          </p>
                          <div className="mono" style={{ fontSize: 12, color: "var(--muted-foreground)" }}>
                            Initial Policy: Dual &gt; {dualThresholdOkb} OKB · Per-Tx {perTxLimitOkb} OKB ·
                            24h {periodLimitOkb} OKB
                          </div>
                          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                            <button
                              type="button"
                              className="btn btn-copper btn-sm"
                              disabled={!canDeploy || deployVaultBusy || !mlCred || !slhCred}
                              onClick={() => void handleDeployVaultOnchain()}
                            >
                              <Shield size={14} />
                              {deployVaultBusy
                                ? "Deploying Onchain..."
                                : `Deploy Vault on Chain ${chainId}`}
                            </button>
                          </div>
                          {lastOnchainTx && (
                            <a
                              href={`${dep.explorerBase}/tx/${lastOnchainTx.hash}`}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="mono"
                              style={{ fontSize: 12, color: "var(--emerald)", textDecoration: "underline" }}
                            >
                              {lastOnchainTx.label}: {shortHex(lastOnchainTx.hash, 12, 8)} -&gt; OKLink
                            </a>
                          )}
                        </div>
                      </div>
                    </div>
                  );
                })()}
              </div>
            )}

            {/* SUBTAB 2: WITHDRAW & LIVE X LAYER PRECOMPILE SIGNING */}
            {vaultSubtab === "withdraw" && (
              <div className="desk-grid-2">
                <div className="glass-panel" style={{ padding: 22 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 14 }}>
                    <h2 className="serif" style={{ fontSize: 24 }}>Canonical PQ Withdrawal</h2>
                    <span className={withdrawalRequiresDual ? "badge badge-copper" : "badge badge-emerald"}>
                      {withdrawalRequiresDual ? "2 PQ Signatures (ML + SLH)" : "1 PQ Signature (ML-DSA-65)"}
                    </span>
                  </div>

                  {vaultState !== "ACTIVE" && (
                    <div
                      style={{
                        padding: 12,
                        borderRadius: 12,
                        background: "rgba(185,28,28,0.1)",
                        color: "#991b1b",
                        fontSize: 12.5,
                        fontWeight: 600,
                        marginBottom: 14,
                      }}
                    >
                      Vault state is {vaultState}. Outgoing withdrawals are rejected onchain until
                      explicit SLH-DSA unfreeze.
                    </div>
                  )}

                  {withdrawalExceedsCap && (
                    <div
                      role="alert"
                      style={{
                        padding: 12,
                        borderRadius: 12,
                        background: "rgba(185,28,28,0.1)",
                        color: "#991b1b",
                        fontSize: 12.5,
                        fontWeight: 600,
                        marginBottom: 14,
                      }}
                    >
                      Amount ({withdrawAmountOkb} OKB) exceeds configured Per-Tx Cap (
                      {perTxLimitOkb} OKB) or 24h Bucket Cap ({periodLimitOkb} OKB) and will revert
                      onchain. Lower the amount or update Spending Policy.
                    </div>
                  )}

                  <div className="field-group">
                    <div className="field">
                      <label className="field-label" htmlFor="w-recipient">
                        Recipient EVM Address
                      </label>
                      <input
                        id="w-recipient"
                        type="text"
                        className="field-input mono"
                        value={withdrawRecipient}
                        onChange={(e) => {
                          setWithdrawRecipient(e.target.value);
                          if (signedProof) setSignedProof(null);
                        }}
                        placeholder="0x... recipient EVM address"
                      />
                    </div>
                    <div className="field">
                      <label className="field-label" htmlFor="w-amount">
                        Native OKB Amount (Dual-Approval Threshold: {dualThresholdOkb} OKB)
                      </label>
                      <input
                        id="w-amount"
                        type="text"
                        className="field-input mono"
                        value={withdrawAmountOkb}
                        onChange={(e) => {
                          setWithdrawAmountOkb(e.target.value);
                          if (signedProof) setSignedProof(null);
                        }}
                      />
                      <span className="field-desc">
                        Uses canonical ADR-002 native OKB sentinel ({shortHex(NATIVE_OKB_SENTINEL)}).
                        Amounts above {dualThresholdOkb} OKB automatically require SLH-DSA cold
                        co-signing.
                      </span>
                    </div>

                    <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
                      <button
                        type="button"
                        className="btn btn-primary"
                        disabled={signingBusy}
                        onClick={() => void handleSignWithdrawal()}
                      >
                        <Lock size={14} />
                        {signingBusy ? "Signing PQ Digest..." : "Sign Canonical Envelope"}
                      </button>

                      {signedProof && (
                        <button
                          type="button"
                          className="btn btn-copper"
                          disabled={verifyingLiveBusy}
                          onClick={() => void handleVerifyProofLiveOnXLayer()}
                        >
                          <ShieldCheck size={14} />
                          {verifyingLiveBusy
                            ? "Calling Chain Precompile..."
                            : `Verify Live on X Layer (${chainId})`}
                        </button>
                      )}

                      {liveVault && (
                        <button
                          type="button"
                          className="btn btn-outline"
                          disabled={withdrawBroadcastBusy || !mlCred}
                          onClick={() => void handleBroadcastWithdrawalOnchain()}
                        >
                          <Wallet size={14} />
                          {withdrawBroadcastBusy
                            ? "Broadcasting Onchain..."
                            : `Broadcast Withdrawal (Chain ${chainId})`}
                        </button>
                      )}
                    </div>
                    {onchainError && (
                      <div
                        role="alert"
                        style={{
                          marginTop: 10,
                          padding: "10px 12px",
                          borderRadius: 10,
                          background: "rgba(185,28,28,0.09)",
                          border: "1px solid rgba(185,28,28,0.32)",
                          color: "#991b1b",
                          fontSize: 12.5,
                          fontWeight: 600,
                        }}
                      >
                        {onchainError}
                      </div>
                    )}
                  </div>
                </div>

                {/* Section 14.3 Exact Decoded Preview & Live Precompile Proof */}
                <div className="obsidian-panel" style={{ padding: 22 }}>
                  <div className="mono" style={{ fontSize: 12, color: "var(--copper-hi)", marginBottom: 8 }}>
                    SECTION 14.3 DECODED CONTRACT MESSAGE PREVIEW
                  </div>
                  {withdrawPreview ? (
                    <div className="mono" style={{ fontSize: 12, lineHeight: 1.75, color: "#f4eee6" }}>
                      <div>operation: {withdrawPreview.operationLabel}</div>
                      <div>
                        chainId: {withdrawPreview.chainId} · vault: {shortHex(withdrawPreview.vault)}{" "}
                        {liveVault ? "(Onchain)" : "(Local Signing Sandbox)"}
                      </div>
                      <div>asset: {shortHex(withdrawPreview.asset)} (Native OKB)</div>
                      <div>recipient: {shortHex(withdrawPreview.recipient)}</div>
                      <div>amountRaw: {withdrawPreview.amountRaw} wei</div>
                      <div>nonce: {withdrawPreview.nonce} · policyVersion: v{withdrawPreview.policyVersion}</div>
                      <div style={{ color: "#dfa26f", wordBreak: "break-all", marginTop: 6 }}>
                        digest(32B): {withdrawPreview.digestHex}
                      </div>
                    </div>
                  ) : (
                    <div style={{ fontSize: 13, color: "rgba(244,238,230,0.72)" }}>
                      Enter a valid non-zero recipient and positive OKB amount to compute the exact
                      32-byte canonical digest.
                    </div>
                  )}

                  {signedProof && (
                    <div
                      style={{
                        marginTop: 16,
                        padding: 14,
                        borderRadius: 14,
                        background: "#1e1a18",
                        border: "1px solid rgba(52,179,113,0.4)",
                      }}
                    >
                      <div style={{ fontWeight: 700, fontSize: 13, color: "#4ade80" }}>
                        Client PQ Signature Generated
                      </div>
                      <div className="mono" style={{ fontSize: 12, marginTop: 6, color: "#f4eee6" }}>
                        <div>ML-DSA-65 sig: {signedProof.mlSigBytes.toLocaleString()} bytes</div>
                        {signedProof.requiresDual && (
                          <div>SLH-DSA-128s sig: {signedProof.slhSigBytes.toLocaleString()} bytes</div>
                        )}
                      </div>

                      {signedProof.liveVerifiedMl && (
                        <div
                          className="mono"
                          style={{
                            marginTop: 10,
                            paddingTop: 10,
                            borderTop: "1px solid rgba(255,255,255,0.12)",
                            fontSize: 12,
                          }}
                        >
                          <div style={{ color: signedProof.liveVerifiedMl.valid ? "#4ade80" : "#f87171" }}>
                            LIVE eth_call 0x786C...0100:{" "}
                            {signedProof.liveVerifiedMl.valid ? "0x...01 VALID" : "REJECTED"}{" "}
                            {signedProof.liveVerifiedMl.gas
                              ? `(${signedProof.liveVerifiedMl.gas} gas)`
                              : ""}
                          </div>
                          {signedProof.liveVerifiedSlh && (
                            <div
                              style={{
                                color: signedProof.liveVerifiedSlh.valid ? "#4ade80" : "#f87171",
                                marginTop: 4,
                              }}
                            >
                              LIVE eth_call 0x786C...0101:{" "}
                              {signedProof.liveVerifiedSlh.valid ? "0x...01 VALID" : "REJECTED"}{" "}
                              {signedProof.liveVerifiedSlh.gas
                                ? `(${signedProof.liveVerifiedSlh.gas} gas)`
                                : ""}
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              </div>
            )}

            {/* SUBTAB 3: DEPOSIT */}
            {vaultSubtab === "deposit" && (
              <div className="glass-panel" style={{ padding: 22, maxWidth: 680 }}>
                <h2 className="serif" style={{ fontSize: 24, marginBottom: 8 }}>
                  Deposit Native OKB or Allowlisted ERC-20
                </h2>
                <p className="field-desc" style={{ marginBottom: 16 }}>
                  Deposits remain enabled even when Emergency Cold Freeze is active (Section 8.2).
                  Fee-on-transfer and rebasing tokens are rejected on withdrawal via strict
                  pre/post balance-delta checks.
                </p>
                {liveVault ? (
                  <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
                    <div
                      style={{
                        padding: 14,
                        borderRadius: 14,
                        background: "rgba(255,255,255,0.78)",
                        border: "1px solid var(--border)",
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "space-between",
                        gap: 10,
                      }}
                    >
                      <div>
                        <div className="mono" style={{ fontSize: 13, wordBreak: "break-all", fontWeight: 600 }}>
                          {liveVault.vault}
                        </div>
                        <div className="field-desc" style={{ marginTop: 2 }}>
                          Verified onchain CaldaPQVault · Chain {liveVault.chainId} · Block #
                          {liveVault.observedAtBlock.toLocaleString()}
                        </div>
                      </div>
                      <button
                        type="button"
                        className="btn btn-outline btn-sm"
                        onClick={() => {
                          void navigator.clipboard?.writeText(liveVault.vault);
                          pushToast("Copied verified onchain vault address to clipboard.");
                        }}
                      >
                        <Copy size={13} /> Copy
                      </button>
                    </div>

                    <div
                      style={{
                        padding: 14,
                        borderRadius: 14,
                        background: "rgba(255,255,255,0.72)",
                        border: "1px solid var(--border)",
                        display: "flex",
                        gap: 10,
                        alignItems: "center",
                        flexWrap: "wrap",
                      }}
                    >
                      <input
                        type="text"
                        className="field-input mono"
                        style={{ flex: 1, minWidth: 160 }}
                        value={depositAmountOkb}
                        onChange={(e) => setDepositAmountOkb(e.target.value)}
                        placeholder="0.001"
                        aria-label="Deposit OKB amount"
                      />
                      <button
                        type="button"
                        className="btn btn-primary btn-sm"
                        disabled={depositBusy}
                        onClick={() => void handleDepositOkbOnchain()}
                      >
                        <Wallet size={14} />
                        {depositBusy
                          ? "Depositing..."
                          : `Deposit ${depositAmountOkb || "0"} OKB Onchain`}
                      </button>
                    </div>
                  </div>
                ) : (
                  <div
                    style={{
                      padding: 16,
                      borderRadius: 14,
                      background: "rgba(184, 93, 50, 0.08)",
                      border: "1px solid rgba(184, 93, 50, 0.28)",
                    }}
                  >
                    <strong style={{ fontSize: 13.5, color: "var(--copper)" }}>
                      No Deployed Vault Attached Yet
                    </strong>
                    <p className="field-desc" style={{ marginTop: 6, marginBottom: 12 }}>
                      To protect your funds, CaldaPQ never displays a placeholder deposit address.
                      Attach your deployed CaldaPQVault address below (or deploy one via
                      CaldaPQFactory first):
                    </p>
                    <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                      <input
                        type="text"
                        className="field-input mono"
                        style={{ flex: 1, minWidth: 240 }}
                        value={vaultLookupInput}
                        onChange={(e) => setVaultLookupInput(e.target.value)}
                        placeholder="0x... deployed CaldaPQVault address on X Layer"
                      />
                      <button
                        type="button"
                        className="btn btn-primary"
                        disabled={vaultLookupBusy}
                        onClick={() => void handleInspectLiveVault()}
                      >
                        {vaultLookupBusy ? "Verifying..." : "Attach Deployed Vault"}
                      </button>
                    </div>
                  </div>
                )}
              </div>
            )}

            {/* SUBTAB 4: SPENDING POLICY */}
            {vaultSubtab === "policy" && (
              <div className="glass-panel" style={{ padding: 22, maxWidth: 720 }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 12 }}>
                  <h2 className="serif" style={{ fontSize: 24 }}>Per-Asset Bucketed Policy</h2>
                  <span className="badge badge-copper">Requires Dual-PQ (ML + SLH)</span>
                </div>
                <p className="field-desc" style={{ marginBottom: 16 }}>
                  Updating asset limits increments policyVersion (currently v{policyVersion.toString()}),
                  immediately invalidating every previously signed authorization. Blocked while
                  vault is frozen.
                </p>
                <div className="desk-grid-3">
                  <div className="field">
                    <label className="field-label">Dual-Approval Threshold (OKB)</label>
                    <input
                      type="text"
                      className="field-input mono"
                      value={dualThresholdOkb}
                      onChange={(e) => setDualThresholdOkb(e.target.value)}
                    />
                  </div>
                  <div className="field">
                    <label className="field-label">Per-Tx Cap (OKB)</label>
                    <input
                      type="text"
                      className="field-input mono"
                      value={perTxLimitOkb}
                      onChange={(e) => setPerTxLimitOkb(e.target.value)}
                    />
                  </div>
                  <div className="field">
                    <label className="field-label">24h Bucket Cap (OKB)</label>
                    <input
                      type="text"
                      className="field-input mono"
                      value={periodLimitOkb}
                      onChange={(e) => setPeriodLimitOkb(e.target.value)}
                    />
                  </div>
                </div>
                {policyError && (
                  <div
                    style={{
                      marginTop: 14,
                      padding: "10px 12px",
                      borderRadius: 10,
                      background: "rgba(185,28,28,0.08)",
                      border: "1px solid rgba(185,28,28,0.28)",
                      color: "#991b1b",
                      fontSize: 12.5,
                    }}
                  >
                    {policyError}
                  </div>
                )}
                <button
                  type="button"
                  className="btn btn-primary"
                  style={{ marginTop: 16 }}
                  disabled={vaultState !== "ACTIVE" || policyUpdateBusy}
                  onClick={() => void handleApplyNativePolicy()}
                >
                  {policyUpdateBusy
                    ? "Signing Dual-PQ & Broadcasting..."
                    : liveVault
                      ? `Sign Dual-PQ & Update Policy on Chain ${chainId}`
                      : "Save Pre-Deploy Initial Limits"}
                </button>
              </div>
            )}
          </motion.div>
        )}

        {/* ================================================================= */}
        {/* VIEW 4: PROTOCOL PROTECTION (3-STEP OWNABLE ADAPTER WORKBENCH)    */}
        {/* ================================================================= */}
        {activeTab === "protocols" && (
          <motion.div
            key="protocols"
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.16 }}
            className="desk-grid-2"
          >
            <div className="glass-panel" style={{ padding: 22 }}>
              <h1 className="serif" style={{ fontSize: 26, marginBottom: 8 }}>
                3-Step Ownable Protocol Migration
              </h1>
              <p className="field-desc" style={{ marginBottom: 16 }}>
                Dedicated immutable OwnableAuthorityAdapter (ADR-010). Exposes zero arbitrary
                target.call(bytes) entrypoint; only allowlisted selectors execute behind vault PQ
                signatures.
              </p>

              <div className="field-group">
                <div className="field">
                  <label className="field-label" htmlFor="proto-addr">
                    Step 1: Candidate Ownable Contract Address (Chain {chainId})
                  </label>
                  <div style={{ display: "flex", gap: 8 }}>
                    <input
                      id="proto-addr"
                      type="text"
                      className="field-input mono"
                      value={protocolTarget}
                      onChange={(e) => setProtocolTarget(e.target.value)}
                      placeholder="0x... paste any Ownable contract address on X Layer"
                    />
                    <button
                      type="button"
                      className="btn btn-primary"
                      disabled={protocolBusy}
                      onClick={() => void handleInspectProtocol()}
                    >
                      {protocolBusy ? "Inspecting..." : "Inspect Live"}
                    </button>
                  </div>
                </div>

                {protocolReport && (
                  <div
                    style={{
                      padding: 14,
                      borderRadius: 14,
                      background: "rgba(255,255,255,0.78)",
                      border: "1px solid var(--border)",
                      fontSize: 12.5,
                    }}
                  >
                    <div className="mono">
                      <strong>Type:</strong> {protocolReport.subjectType} ·{" "}
                      <strong>EIP-1967 Proxy:</strong>{" "}
                      {protocolReport.meta.proxyDetected ? "YES (Unsupported in MVP)" : "No"}
                    </div>
                    <div className="mono" style={{ marginTop: 4 }}>
                      <strong>Live owner():</strong>{" "}
                      {protocolReport.meta.contractOwner || "Not Exposed / Reverted"}
                    </div>
                    <div style={{ marginTop: 6, color: "var(--ink-soft)" }}>
                      Status: <strong>{protocolReport.overallStatus}</strong>
                    </div>
                  </div>
                )}

                <div className="field" style={{ borderTop: "1px solid var(--border)", paddingTop: 14 }}>
                  <label className="field-label">Step 2: Explicit Function Selector Allowlist</label>
                  <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 13 }}>
                    <input
                      type="checkbox"
                      checked={allowPause}
                      onChange={(e) => setAllowPause(e.target.checked)}
                    />
                    <span className="mono">pause() · 0x8456cb59</span> (ML-DSA-65 Routine)
                  </label>
                  <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 13 }}>
                    <input
                      type="checkbox"
                      checked={allowUnpause}
                      onChange={(e) => setAllowUnpause(e.target.checked)}
                    />
                    <span className="mono">unpause() · 0x3f4ba83a</span> (Dual-PQ ML+SLH)
                  </label>
                  <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 13 }}>
                    <input
                      type="checkbox"
                      checked={allowSetFee}
                      onChange={(e) => setAllowSetFee(e.target.checked)}
                    />
                    <span className="mono">setFee(uint256) · 0x69fe0e2d</span> (Dual-PQ ML+SLH)
                  </label>
                </div>
              </div>
            </div>

            <div className="obsidian-panel" style={{ padding: 22 }}>
              <div className="mono" style={{ fontSize: 12, color: "var(--copper-hi)", marginBottom: 8 }}>
                STEP 3: ONCHAIN READ-BACK VERIFICATION INVARIANTS
              </div>
              <ol style={{ paddingLeft: 18, lineHeight: 1.85, fontSize: 13, color: "rgba(244,238,230,0.86)" }}>
                <li>Current EOA owner invokes target.transferOwnership(adapter) directly.</li>
                <li>Dual-PQ signed adapter.verifyMigration() checks target.code.length &gt; 0 and exact codeHash.</li>
                <li>Both OwnableAuthorityAdapter and CaldaPQRegistry independently read back IOwnable(target).owner() == adapter.</li>
                <li>Old EOA attempting pause() or setFee() reverts permanently with OnlyOwner.</li>
                <li>Any non-allowlisted selector reverts with SelectorNotAllowed (zero arbitrary call).</li>
              </ol>
            </div>
          </motion.div>
        )}

        {/* ================================================================= */}
        {/* VIEW 5: RECOVERY CENTRE (5-STATE FREEZE & GUARDIAN MACHINE)       */}
        {/* ================================================================= */}
        {activeTab === "recovery" && (
          <motion.div
            key="recovery"
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.16 }}
            style={{ display: "flex", flexDirection: "column", gap: 16 }}
          >
            <div className="glass-panel" style={{ padding: 22 }}>
              <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 10 }}>
                <div>
                  <h1 className="serif" style={{ fontSize: 28 }}>
                    Emergency Cold Freeze &amp; Independent Recovery
                  </h1>
                  <p className="field-desc">
                    5-state fail-closed machine: ACTIVE -&gt; FROZEN -&gt; RECOVERY_PENDING -&gt;
                    RECOVERY_EXECUTABLE -&gt; RECOVERY_COMPLETED. Execution never silently unfreezes.
                  </p>
                </div>
                <span
                  className={
                    vaultState === "ACTIVE" ? "badge badge-emerald" : "badge badge-critical"
                  }
                  style={{ alignSelf: "flex-start" }}
                >
                  State: {vaultState}
                </span>
              </div>

              {/* LIVE ONCHAIN PQ GUARDIAN CONFIGURATION (changeGuardianConfig) */}
              <div
                style={{
                  marginTop: 18,
                  padding: 20,
                  borderRadius: 16,
                  background: "rgba(255,255,255,0.82)",
                  border: "1px solid var(--border)",
                }}
              >
                <div
                  style={{
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "flex-start",
                    flexWrap: "wrap",
                    gap: 12,
                    marginBottom: 14,
                  }}
                >
                  <div>
                    <div
                      style={{
                        display: "flex",
                        alignItems: "center",
                        gap: 8,
                        fontWeight: 700,
                        fontSize: 16,
                      }}
                    >
                      <UserCheck size={18} color="#8b4d1d" />
                      Configure PQ Guardians Onchain
                    </div>
                    <p className="field-desc" style={{ marginTop: 4 }}>
                      Dual-PQ signed <code className="mono">changeGuardianConfig()</code> on X
                      Layer Chain {chainId}. Registers independent{" "}
                      <code className="mono">SLH-DSA-128s</code> guardian keys and timelock bounds
                      directly on your vault, incrementing <code className="mono">policyVersion</code>.
                    </p>
                  </div>
                  <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
                    <span className="badge badge-copper">Dual-PQ Required (ML + SLH)</span>
                    {liveVault ? (
                      <span
                        className={
                          liveGuardianConfig?.enabled ? "badge badge-emerald" : "badge badge-unknown"
                        }
                      >
                        {guardianConfigLoading
                          ? "Reading Chain..."
                          : liveGuardianConfig?.enabled
                            ? `Active: ${liveGuardianConfig.threshold}-of-${liveGuardianConfig.guardians.length} Guardians`
                            : "Guardians Disabled Onchain"}
                      </span>
                    ) : (
                      <span className="badge badge-unknown">No Vault Attached</span>
                    )}
                  </div>
                </div>

                {!liveVault ? (
                  <div
                    style={{
                      padding: 14,
                      borderRadius: 12,
                      background: "rgba(247,243,236,0.9)",
                      border: "1px solid var(--border)",
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                      flexWrap: "wrap",
                      gap: 10,
                    }}
                  >
                    <div style={{ fontSize: 13, color: "var(--ink-soft)" }}>
                      Deploy or attach a live <code className="mono">CaldaPQVault</code> on Chain{" "}
                      {chainId} first so your guardian set can be written onchain.
                    </div>
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      onClick={() => {
                        onSelectTab("vaults");
                        setVaultSubtab("keys");
                      }}
                    >
                      Go to Vault Setup <ArrowRight size={13} />
                    </button>
                  </div>
                ) : (
                  <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
                    <div
                      style={{
                        display: "flex",
                        justifyContent: "space-between",
                        alignItems: "center",
                        flexWrap: "wrap",
                        gap: 10,
                        padding: "10px 14px",
                        borderRadius: 12,
                        background: "rgba(247,243,236,0.85)",
                        border: "1px solid var(--border)",
                        fontSize: 12.5,
                      }}
                    >
                      <div className="mono">
                        Target Vault: <strong>{shortHex(liveVault.vault)}</strong> · Policy v
                        {liveVault.policyVersion} ·{" "}
                        {liveGuardianConfig?.enabled
                          ? `Delay ${Math.round(liveGuardianConfig.recoveryDelaySec / 3600)}h / Challenge ${Number((liveGuardianConfig.challengePeriodSec / 3600).toFixed(1))}h / Window ${Math.round(liveGuardianConfig.executionWindowSec / 3600)}h`
                          : "No guardians configured onchain yet"}
                      </div>
                      <label
                        style={{
                          display: "inline-flex",
                          alignItems: "center",
                          gap: 8,
                          fontWeight: 600,
                          cursor: "pointer",
                        }}
                      >
                        <input
                          type="checkbox"
                          checked={guardianEnableToggle}
                          onChange={(e) => {
                            setGuardianEnableToggle(e.target.checked);
                            setGuardianError(null);
                          }}
                        />
                        Enable PQ Guardians on Vault
                      </label>
                    </div>

                    {/* Recovery Bounds (ADR-005) */}
                    <div className="desk-grid-4">
                      <div className="field">
                        <label className="field-label" htmlFor="g-threshold">
                          Threshold (k of {guardianRows.length})
                        </label>
                        <input
                          id="g-threshold"
                          type="number"
                          min={1}
                          max={Math.max(1, guardianRows.length)}
                          className="field-input mono"
                          disabled={!guardianEnableToggle}
                          value={guardianEnableToggle ? guardianThresholdInput : "0"}
                          onChange={(e) => setGuardianThresholdInput(e.target.value)}
                        />
                      </div>
                      <div className="field">
                        <label className="field-label" htmlFor="g-delay">
                          Recovery Delay (1 to 720h)
                        </label>
                        <input
                          id="g-delay"
                          type="number"
                          min={1}
                          max={720}
                          className="field-input mono"
                          value={recoveryDelayHoursInput}
                          onChange={(e) => setRecoveryDelayHoursInput(e.target.value)}
                        />
                      </div>
                      <div className="field">
                        <label className="field-label" htmlFor="g-challenge">
                          Challenge Window (0.5h to delay)
                        </label>
                        <input
                          id="g-challenge"
                          type="number"
                          min={0.5}
                          step={0.5}
                          max={720}
                          className="field-input mono"
                          value={challengePeriodHoursInput}
                          onChange={(e) => setChallengePeriodHoursInput(e.target.value)}
                        />
                      </div>
                      <div className="field">
                        <label className="field-label" htmlFor="g-window">
                          Execution Window (1 to 720h)
                        </label>
                        <input
                          id="g-window"
                          type="number"
                          min={1}
                          max={720}
                          className="field-input mono"
                          value={executionWindowHoursInput}
                          onChange={(e) => setExecutionWindowHoursInput(e.target.value)}
                        />
                      </div>
                    </div>

                    {guardianEnableToggle && (
                      <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                        <div
                          style={{
                            display: "flex",
                            justifyContent: "space-between",
                            alignItems: "center",
                            flexWrap: "wrap",
                            gap: 8,
                          }}
                        >
                          <div style={{ fontSize: 13, fontWeight: 600 }}>
                            Guardian Directory ({guardianRows.length} / 15 max)
                          </div>
                          <button
                            type="button"
                            className="btn btn-outline btn-sm"
                            disabled={guardianRows.length >= 15}
                            onClick={() =>
                              setGuardianRows((prev) => [
                                ...prev,
                                {
                                  id: `g-${Date.now()}-${prev.length + 1}`,
                                  guardian: "",
                                  slhDsaPubKey: "",
                                  generatedCred: null,
                                },
                              ])
                            }
                          >
                            <Plus size={13} /> Add Guardian
                          </button>
                        </div>

                        {guardianRows.map((row, idx) => (
                          <div
                            key={row.id}
                            style={{
                              padding: 12,
                              borderRadius: 12,
                              background: "rgba(247,243,236,0.65)",
                              border: "1px solid var(--border)",
                              display: "flex",
                              flexDirection: "column",
                              gap: 8,
                            }}
                          >
                            <div
                              style={{
                                display: "flex",
                                justifyContent: "space-between",
                                alignItems: "center",
                                flexWrap: "wrap",
                                gap: 8,
                              }}
                            >
                              <strong style={{ fontSize: 12.5 }}>Guardian #{idx + 1}</strong>
                              <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                                <button
                                  type="button"
                                  className="btn btn-outline btn-sm"
                                  onClick={() => void handleGenerateGuardianSlhKey(row.id)}
                                >
                                  <KeyRound size={12} /> Generate SLH Key
                                </button>
                                {row.generatedCred && (
                                  <button
                                    type="button"
                                    className="btn btn-outline btn-sm"
                                    onClick={() => void handleDownloadGuardianBackup(row, idx)}
                                  >
                                    <Download size={12} /> Download Encrypted .json
                                  </button>
                                )}
                                {guardianRows.length > 1 && (
                                  <button
                                    type="button"
                                    className="btn btn-outline btn-sm"
                                    aria-label={`Remove Guardian ${idx + 1}`}
                                    onClick={() => {
                                      const nextRows = guardianRows.filter(
                                        (item) => item.id !== row.id
                                      );
                                      setGuardianRows(nextRows);
                                      const curThresh = Number(guardianThresholdInput);
                                      if (
                                        Number.isFinite(curThresh) &&
                                        curThresh > nextRows.length
                                      ) {
                                        setGuardianThresholdInput(
                                          String(Math.max(1, nextRows.length))
                                        );
                                      }
                                    }}
                                  >
                                    <Trash2 size={12} />
                                  </button>
                                )}
                              </div>
                            </div>

                            <div className="desk-grid-2">
                              <input
                                type="text"
                                className="field-input mono"
                                value={row.guardian}
                                onChange={(e) =>
                                  setGuardianRows((prev) =>
                                    prev.map((item) =>
                                      item.id === row.id
                                        ? { ...item, guardian: e.target.value }
                                        : item
                                    )
                                  )
                                }
                                placeholder="Guardian EVM identifier (0x... 40 hex chars)"
                              />
                              <input
                                type="text"
                                className="field-input mono"
                                value={row.slhDsaPubKey}
                                onChange={(e) =>
                                  setGuardianRows((prev) =>
                                    prev.map((item) =>
                                      item.id === row.id
                                        ? { ...item, slhDsaPubKey: e.target.value }
                                        : item
                                    )
                                  )
                                }
                                placeholder="SLH-DSA-128s 32-byte public key (0x... 64 hex chars)"
                              />
                            </div>
                          </div>
                        ))}

                        {guardianRows.some((r) => Boolean(r.generatedCred)) && (
                          <div
                            style={{
                              padding: 12,
                              borderRadius: 12,
                              background: "rgba(180,83,9,0.08)",
                              border: "1px solid rgba(180,83,9,0.28)",
                              display: "flex",
                              flexDirection: "column",
                              gap: 8,
                            }}
                          >
                            <div style={{ fontSize: 12.5, color: "#7c2d12" }}>
                              <strong>Offline Guardian Backup:</strong> Set a passphrase (10+
                              chars) below and click <strong>Download Encrypted .json</strong> on
                              each generated guardian row before handing it off. In production,
                              guardians can also generate keys on their own device and share only
                              their 32-byte public key.
                            </div>
                            <input
                              type="password"
                              className="field-input"
                              style={{ maxWidth: 380 }}
                              value={guardianPassphrase}
                              onChange={(e) => setGuardianPassphrase(e.target.value)}
                              placeholder="Passphrase to encrypt downloaded guardian .json (min 10 chars)"
                            />
                          </div>
                        )}
                      </div>
                    )}

                    {guardianError && (
                      <div
                        style={{
                          padding: "10px 12px",
                          borderRadius: 10,
                          background: "rgba(185,28,28,0.08)",
                          border: "1px solid rgba(185,28,28,0.28)",
                          color: "#991b1b",
                          fontSize: 12.5,
                        }}
                      >
                        {guardianError}
                      </div>
                    )}

                    <div style={{ display: "flex", gap: 10, flexWrap: "wrap", alignItems: "center" }}>
                      <button
                        type="button"
                        className="btn btn-primary"
                        style={{ maxWidth: "100%", whiteSpace: "normal", textAlign: "center" }}
                        disabled={guardianSaveBusy || vaultState !== "ACTIVE"}
                        onClick={() => void handleSaveGuardianConfigOnchain()}
                      >
                        <ShieldCheck size={15} />
                        {guardianSaveBusy
                          ? "Signing Dual-PQ & Broadcasting..."
                          : guardianEnableToggle
                            ? `Save PQ Guardians (Chain ${chainId})`
                            : `Disable PQ Guardians (Chain ${chainId})`}
                      </button>
                      {(!mlCred || !slhCred) && (
                        <span style={{ fontSize: 12.5, color: "var(--ink-soft)" }}>
                          Unlock your vault's ML-DSA-65 + SLH-DSA-128s keys in Vaults &gt; Key
                          Lifecycle to sign.
                        </span>
                      )}
                      {vaultState !== "ACTIVE" && (
                        <span style={{ fontSize: 12.5, color: "#991b1b" }}>
                          Vault must be ACTIVE (not FROZEN) to change guardian configuration.
                        </span>
                      )}
                    </div>
                  </div>
                )}
              </div>

              <div className="desk-grid-2" style={{ marginTop: 18 }}>
                <div
                  style={{
                    padding: 18,
                    borderRadius: 16,
                    background: "rgba(185,28,28,0.06)",
                    border: "1px solid rgba(185,28,28,0.25)",
                  }}
                >
                  <div style={{ display: "flex", alignItems: "center", gap: 8, fontWeight: 700, color: "#991b1b" }}>
                    <ShieldAlert size={18} />
                    SLH-DSA-128s Emergency Cold Freeze
                  </div>
                  <p className="field-desc" style={{ margin: "8px 0 14px" }}>
                    Idempotent immediate freeze signed with SLH-DSA-128s (0x786C...0101). Blocks
                    all withdrawals, policy updates, and protocol calls. Deposits stay enabled.
                  </p>
                  <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
                    <button
                      type="button"
                      className="btn btn-danger"
                      disabled={freezeBusy}
                      onClick={() => void handleEmergencyFreeze()}
                    >
                      {freezeBusy ? "Signing SLH-DSA..." : "Sign & Activate Cold Freeze"}
                    </button>
                    {vaultState !== "ACTIVE" &&
                      vaultState !== "RECOVERY_PENDING" &&
                      vaultState !== "RECOVERY_EXECUTABLE" && (
                        <button
                          type="button"
                          className="btn btn-outline"
                          disabled={freezeBusy}
                          onClick={() => void handleUnfreeze()}
                        >
                          Sign Explicit SLH Unfreeze
                        </button>
                      )}
                  </div>
                </div>

                <div
                  style={{
                    padding: 18,
                    borderRadius: 16,
                    background: "rgba(255,255,255,0.75)",
                    border: "1px solid var(--border)",
                  }}
                >
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                    <div style={{ fontWeight: 700, fontSize: 14 }}>
                      Independent Guardian Recovery (SLH Compromised Route)
                    </div>
                    <span className="badge badge-unknown">Interactive Walkthrough</span>
                  </div>
                  <p className="field-desc" style={{ margin: "6px 0 12px" }}>
                    Snapshotted PQ guardians (2-of-3 threshold) can rotate compromised SLH keys
                    without needing the old SLH key. Per ADR-004, a stolen SLH key alone cannot
                    cancel guardian recovery.
                  </p>
                  <div className="mono" style={{ fontSize: 12, marginBottom: 12 }}>
                    Guardian Approvals: {guardianApprovals} / 2 · Delay: 72h · Challenge Veto: Dual-PQ
                  </div>
                  <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                    <button
                      type="button"
                      className="btn btn-outline btn-sm"
                      disabled={
                        vaultState === "RECOVERY_PENDING" ||
                        vaultState === "RECOVERY_EXECUTABLE"
                      }
                      onClick={() => {
                        setVaultState("RECOVERY_PENDING");
                        setGuardianApprovals(1);
                        addActivity(
                          "Guardian Recovery Proposed (Snapshot Locked)",
                          "Guardian 1 signed ProposeRecovery; vault auto-frozen; old SLH not required.",
                          "1/2 Approved",
                          "copper"
                        );
                        pushToast("Guardian proposal opened (1/2). Vault frozen automatically.");
                      }}
                    >
                      1. Guardian Propose (1/2)
                    </button>
                    <button
                      type="button"
                      className="btn btn-outline btn-sm"
                      disabled={vaultState !== "RECOVERY_PENDING"}
                      onClick={() => {
                        setGuardianApprovals(2);
                        setVaultState("RECOVERY_EXECUTABLE");
                        addActivity(
                          "Guardian Quorum Reached (2/2)",
                          "Proposal ready for execution after recoveryDelay with NEW key proofs-of-possession.",
                          "EXECUTABLE",
                          "teal"
                        );
                        pushToast("2/2 guardian approvals met -> RECOVERY_EXECUTABLE.");
                      }}
                    >
                      2. Approve (2/2)
                    </button>
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      disabled={vaultState !== "RECOVERY_EXECUTABLE"}
                      onClick={() => {
                        setVaultState("RECOVERY_COMPLETED");
                        setPolicyVersion((v) => v + 1n);
                        addActivity(
                          "Recovery Executed (Remains Frozen)",
                          "New keys installed, policyVersion incremented; explicit SLH Unfreeze required.",
                          "COMPLETED",
                          "emerald"
                        );
                        pushToast("Recovery executed! Vault stays FROZEN until explicit Unfreeze.");
                      }}
                    >
                      3. Execute Recovery
                    </button>
                  </div>
                </div>
              </div>
            </div>
          </motion.div>
        )}

        {/* ================================================================= */}
        {/* VIEW 6: REGISTRY & ACTIVITY                                       */}
        {/* ================================================================= */}
        {activeTab === "registry" && (
          <motion.div
            key="registry"
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.16 }}
            style={{ display: "flex", flexDirection: "column", gap: 16 }}
          >
            <div className="desk-grid-3">
              {[
                {
                  name: "PQVaultActive",
                  badge: "badge-emerald",
                  desc: "Immutable CaldaPQVault deployed via factory with verified ML-DSA-65 + SLH-DSA-128s proof-of-possession. Superseded automatically on key rotation.",
                },
                {
                  name: "ProtocolAuthorityProtected",
                  badge: "badge-teal",
                  desc: "Specific Ownable owner() path migrated and verified via live read-back. Does not claim non-Ownable roles are covered.",
                },
                {
                  name: "PQCredentialRegistered",
                  badge: "badge-copper",
                  desc: "Public PQ key fingerprint self-registered onchain. Explicitly does NOT imply asset custody or treasury protection.",
                },
              ].map((cls) => (
                <div key={cls.name} className="glass-panel" style={{ padding: 18 }}>
                  <span className={`badge ${cls.badge}`}>{cls.name}</span>
                  <p style={{ fontSize: 13, color: "var(--ink-soft)", marginTop: 10 }}>{cls.desc}</p>
                </div>
              ))}
            </div>

            {/* Live Onchain Attestation Verifier */}
            <div className="glass-panel" style={{ padding: 22 }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 10 }}>
                <div>
                  <h1 className="serif" style={{ fontSize: 26 }}>Live Onchain Attestation Verifier</h1>
                  <p className="field-desc">
                    Independently reads live X Layer Chain {chainId} state to verify whether an
                    address is an active CaldaPQ vault or migrated Ownable protocol. Free &amp; read-only.
                  </p>
                </div>
                <span className="badge badge-emerald">
                  {liveBlock ? `Head Block #${liveBlock.toLocaleString()}` : `Chain ${chainId} Live`}
                </span>
              </div>

              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  void handleVerifyAttestation(attestationInput);
                }}
                style={{ display: "flex", gap: 10, marginTop: 14, flexWrap: "wrap" }}
              >
                <input
                  type="text"
                  className="field-input mono"
                  style={{ flex: 1, minWidth: 260 }}
                  value={attestationInput}
                  onChange={(e) => setAttestationInput(e.target.value)}
                  placeholder="0x... vault, EOA, or Ownable protocol address on X Layer"
                />
                <button type="submit" className="btn btn-primary" disabled={attestationBusy}>
                  <ShieldCheck size={14} />
                  {attestationBusy ? "Querying Chain..." : "Verify Onchain State"}
                </button>
              </form>

              {attestationResult && (
                <div
                  style={{
                    marginTop: 14,
                    padding: 16,
                    borderRadius: 14,
                    background: "rgba(255,255,255,0.78)",
                    border: "1px solid var(--border)",
                  }}
                >
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8 }}>
                    <span className="mono" style={{ fontWeight: 700, fontSize: 13 }}>
                      {attestationResult.subject} ({attestationResult.subjectType})
                    </span>
                    <span
                      className={
                        attestationResult.pqProtection.status === "VERIFIED"
                          ? "badge badge-emerald"
                          : attestationResult.pqProtection.status === "PARTIAL"
                            ? "badge badge-copper"
                            : "badge badge-unknown"
                      }
                    >
                      PQ Protection: {attestationResult.pqProtection.status}
                    </span>
                  </div>
                  <div className="mono" style={{ fontSize: 12, color: "var(--muted-foreground)", marginTop: 6 }}>
                    Chain {attestationResult.chainId} · Observed at Block #
                    {attestationResult.observedAtBlock.toLocaleString()} · Overall Status:{" "}
                    {attestationResult.overallStatus}
                  </div>
                  {attestationResult.evidence.length > 0 && (
                    <ul style={{ paddingLeft: 18, marginTop: 8, fontSize: 12.5, color: "var(--ink-soft)" }}>
                      {attestationResult.evidence.map((ev) => (
                        <li key={ev.evidenceId}>
                          <strong>{ev.evidenceId}:</strong> {ev.finding}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              )}
            </div>

            {/* Live Deployed Onchain Infrastructure Manifest */}
            {(() => {
              const dep = CALDAPQ_DEPLOYMENTS[chainId];
              return (
                <div className="glass-panel" style={{ padding: 22 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 10, marginBottom: 12 }}>
                    <div>
                      <h2 style={{ fontSize: 17, fontWeight: 700 }}>
                        Deployed CaldaPQ Contracts · {dep.networkName}
                      </h2>
                      <p className="field-desc">
                        Non-upgradeable Solidity 0.8.28 contracts verified directly against X Layer
                        native ML-DSA-65 and SLH-DSA-128s precompiles.
                      </p>
                    </div>
                    <span
                      className={
                        dep.contracts.CaldaPQFactory ? "badge badge-emerald" : "badge badge-copper"
                      }
                    >
                      {dep.contracts.CaldaPQFactory ? "Live Onchain" : "Awaiting Mainnet Deploy"}
                    </span>
                  </div>

                  {dep.contracts.CaldaPQFactory ? (
                    <div className="desk-grid-2">
                      {(
                        Object.entries(dep.contracts) as Array<[string, `0x${string}` | null]>
                      ).map(([name, addr]) =>
                        addr ? (
                          <div
                            key={name}
                            style={{
                              padding: "10px 12px",
                              borderRadius: 12,
                              background: "rgba(255,255,255,0.74)",
                              border: "1px solid var(--border)",
                              display: "flex",
                              justifyContent: "space-between",
                              alignItems: "center",
                              gap: 8,
                            }}
                          >
                            <div style={{ minWidth: 0 }}>
                              <div style={{ fontWeight: 600, fontSize: 12.5 }}>{name}</div>
                              <div className="mono" style={{ fontSize: 12, color: "var(--muted-foreground)" }}>
                                {shortHex(addr, 12, 8)}
                              </div>
                            </div>
                            <a
                              href={`${dep.explorerBase}/address/${addr}`}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="btn btn-outline btn-sm"
                            >
                              Explorer
                            </a>
                          </div>
                        ) : null
                      )}
                      {dep.demoVault && (
                        <div
                          style={{
                            padding: "10px 12px",
                            borderRadius: 12,
                            background: "rgba(30, 115, 70, 0.08)",
                            border: "1px solid rgba(30, 115, 70, 0.34)",
                            display: "flex",
                            justifyContent: "space-between",
                            alignItems: "center",
                            gap: 8,
                          }}
                        >
                            <div style={{ minWidth: 0 }}>
                              <div style={{ fontWeight: 600, fontSize: 12.5 }}>
                                Verified Live Vault (Chain {dep.chainId})
                              </div>
                              <div className="mono" style={{ fontSize: 12, color: "var(--emerald)" }}>
                                {shortHex(dep.demoVault.vault, 12, 8)}
                              </div>
                            </div>
                          <a
                            href={`${dep.explorerBase}/address/${dep.demoVault.vault}`}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="btn btn-outline btn-sm"
                          >
                            Explorer
                          </a>
                        </div>
                      )}
                    </div>
                  ) : (
                    <div
                      style={{
                        padding: 14,
                        borderRadius: 12,
                        background: "rgba(255,255,255,0.68)",
                        border: "1px dashed rgba(22,20,18,0.18)",
                        fontSize: 13,
                        color: "var(--ink-soft)",
                        display: "flex",
                        justifyContent: "space-between",
                        alignItems: "center",
                        flexWrap: "wrap",
                        gap: 10,
                      }}
                    >
                      <span>
                        Mainnet (196) factory deployment is pending funding. Full live contracts
                        and a verified PQ vault are live now on X Layer Testnet (1952).
                      </span>
                      <button
                        type="button"
                        className="btn btn-outline btn-sm"
                        onClick={() => void handleSwitchChain(1952)}
                      >
                        Switch to Testnet (1952)
                      </button>
                    </div>
                  )}
                </div>
              );
            })()}

            <div className="glass-panel" style={{ padding: 22 }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 10, marginBottom: 14 }}>
                <h2 style={{ fontSize: 17, fontWeight: 700 }}>
                  Session Cryptographic &amp; RPC Activity Log ({activityLog.length})
                </h2>
                {activityLog.length > 0 && (
                  <button
                    type="button"
                    className="btn btn-outline btn-sm"
                    onClick={() => setActivityLog([])}
                  >
                    Clear Log
                  </button>
                )}
              </div>
              {activityLog.length === 0 ? (
                <p className="field-desc">
                  No session events recorded yet. Run a live 4D scan, generate PQ keys, or verify an
                  onchain attestation above.
                </p>
              ) : (
                <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                  {activityLog.map((ev) => (
                    <div
                      key={ev.id}
                      style={{
                        padding: "13px 14px",
                        borderRadius: 12,
                        background: "rgba(255,255,255,0.74)",
                        border: "1px solid var(--border)",
                        display: "flex",
                        justifyContent: "space-between",
                        alignItems: "center",
                        gap: 14,
                      }}
                    >
                      <div style={{ minWidth: 0, flex: 1 }}>
                        <div style={{ fontWeight: 600, fontSize: 13.5 }}>{ev.title}</div>
                        <div
                          className="mono"
                          style={{
                            fontSize: 12,
                            color: "var(--muted-foreground)",
                            marginTop: 3,
                            wordBreak: "break-word",
                          }}
                        >
                          {ev.time} · {ev.detail}
                        </div>
                      </div>
                      <span
                        style={{ flexShrink: 0 }}
                        className={`badge ${
                          ev.tone === "critical"
                            ? "badge-critical"
                            : ev.tone === "copper"
                              ? "badge-copper"
                              : ev.tone === "teal"
                                ? "badge-teal"
                                : "badge-emerald"
                        }`}
                      >
                        {ev.badge}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </motion.div>
        )}
      </main>

      {/* Mobile Bottom Navigation Dock (<= 900px, native scroll with 104px bottom clearance) */}
      <nav className="mobile-dock" aria-label="Mobile Security Desk Navigation">
        {NAV_ITEMS.map((item) => (
          <button
            key={item.id}
            type="button"
            className={`mobile-dock-btn ${activeTab === item.id ? "is-active" : ""}`}
            onClick={() => onSelectTab(item.id)}
          >
            {item.icon}
            <span>{item.short}</span>
          </button>
        ))}
      </nav>

      {/* Non-Custodial Multi-Wallet Selector Modal (EIP-6963 + Injected EVM) */}
      {walletModalOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Connect Non-Custodial EVM Wallet"
          onClick={() => setWalletModalOpen(false)}
          style={{
            position: "fixed",
            inset: 0,
            zIndex: 80,
            background: "rgba(17, 15, 14, 0.48)",
            backdropFilter: "blur(8px)",
            WebkitBackdropFilter: "blur(8px)",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            padding: 16,
          }}
        >
          <div
            className="glass-panel"
            onClick={(e) => e.stopPropagation()}
            style={{
              width: "100%",
              maxWidth: 460,
              maxHeight: "88vh",
              overflowY: "auto",
              padding: 22,
              background: "rgba(247, 243, 236, 0.96)",
              border: "1px solid rgba(17, 15, 14, 0.14)",
              boxShadow: "0 24px 60px rgba(17, 15, 14, 0.24)",
            }}
          >
            <div
              style={{
                display: "flex",
                justifyContent: "space-between",
                alignItems: "flex-start",
                gap: 12,
                marginBottom: 14,
              }}
            >
              <div>
                <h2 className="serif" style={{ fontSize: 22, margin: 0 }}>
                  {wallet ? "Connected Gas-Payer Wallet" : "Connect Non-Custodial Wallet"}
                </h2>
                <p className="field-desc" style={{ marginTop: 4 }}>
                  Any EVM non-custodial wallet works on X Layer (Chain {chainId}). Pays OKB gas
                  only; all ML-DSA-65 + SLH-DSA-128s signing stays in client RAM.
                </p>
              </div>
              <button
                type="button"
                className="btn btn-outline btn-sm"
                aria-label="Close wallet selector"
                onClick={() => setWalletModalOpen(false)}
              >
                <X size={14} />
              </button>
            </div>

            {wallet && (
              <div
                style={{
                  padding: 14,
                  borderRadius: 12,
                  background: "rgba(30, 115, 70, 0.08)",
                  border: "1px solid rgba(30, 115, 70, 0.28)",
                  marginBottom: 14,
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  flexWrap: "wrap",
                  gap: 10,
                }}
              >
                <div>
                  <div style={{ fontSize: 13, fontWeight: 700, color: "var(--ink)" }}>
                    {wallet.providerLabel}
                  </div>
                  <div className="mono" style={{ fontSize: 12, color: "var(--ink-soft)", marginTop: 2 }}>
                    {shortHex(wallet.address, 10, 6)} · Chain {wallet.chainId} · {wallet.balanceOkb} OKB
                  </div>
                </div>
                <button
                  type="button"
                  className="btn btn-outline btn-sm"
                  onClick={handleDisconnectWallet}
                >
                  <LogOut size={13} /> Disconnect
                </button>
              </div>
            )}

            <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              <div
                className="mono"
                style={{
                  fontSize: 12,
                  fontWeight: 600,
                  color: "var(--ink-soft)",
                  textTransform: "uppercase",
                  letterSpacing: "0.04em",
                }}
              >
                Detected in Browser ({discoveredWallets.length})
              </div>

              {discoveredWallets.length === 0 ? (
                <div
                  style={{
                    padding: 12,
                    borderRadius: 12,
                    background: "rgba(255,255,255,0.72)",
                    border: "1px solid var(--border)",
                    fontSize: 12.5,
                    color: "var(--ink-soft)",
                  }}
                >
                  No browser wallet extension detected yet. Install any non-custodial X Layer EVM
                  wallet below, then refresh. (4D scanning and local PQ keygen work without any
                  wallet.)
                </div>
              ) : (
                discoveredWallets.map((w) => {
                  const isActive = wallet?.walletId === w.id;
                  const isBusy = walletConnectingId === w.id;
                  return (
                    <button
                      key={w.id}
                      type="button"
                      disabled={Boolean(walletConnectingId)}
                      onClick={() => void handleConnectWallet(w.id)}
                      style={{
                        width: "100%",
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "space-between",
                        gap: 10,
                        padding: "11px 14px",
                        borderRadius: 12,
                        background: isActive
                          ? "rgba(223, 162, 111, 0.16)"
                          : "rgba(255, 255, 255, 0.85)",
                        border: isActive
                          ? "1px solid rgba(184, 93, 50, 0.45)"
                          : "1px solid var(--border)",
                        cursor: "pointer",
                        textAlign: "left",
                      }}
                    >
                      <span style={{ display: "flex", alignItems: "center", gap: 10 }}>
                        {w.icon ? (
                          <img
                            src={w.icon}
                            alt={w.name}
                            width={24}
                            height={24}
                            style={{ borderRadius: 6, objectFit: "contain" }}
                          />
                        ) : (
                          <span
                            style={{
                              width: 24,
                              height: 24,
                              borderRadius: 6,
                              background: "rgba(17, 15, 14, 0.08)",
                              display: "grid",
                              placeItems: "center",
                            }}
                          >
                            <Wallet size={14} color="#110f0e" />
                          </span>
                        )}
                        <span style={{ fontWeight: 600, fontSize: 13.5, color: "var(--ink)" }}>
                          {w.name}
                        </span>
                      </span>

                      <span style={{ display: "flex", alignItems: "center", gap: 6 }}>
                        {w.recommended && (
                          <span className="badge badge-copper">X Layer Native</span>
                        )}
                        <span className={isActive ? "badge badge-emerald" : "badge badge-unknown"}>
                          {isBusy ? "Connecting..." : isActive ? "Active" : "Connect"}
                        </span>
                      </span>
                    </button>
                  );
                })
              )}

              {/* Catalog of other popular X Layer-compatible non-custodial wallets not yet detected */}
              {(() => {
                const detectedNames = new Set(
                  discoveredWallets.map((d) => d.name.toLowerCase().replace(/[^a-z0-9]/g, ""))
                );
                const detectedRdns = new Set(discoveredWallets.map((d) => d.rdns.toLowerCase()));
                const remaining = SUPPORTED_NON_CUSTODIAL_WALLETS.filter(
                  (item) =>
                    !detectedNames.has(item.name.toLowerCase().replace(/[^a-z0-9]/g, "")) &&
                    !item.rdnsHints.some((r) => detectedRdns.has(r))
                );
                if (remaining.length === 0) return null;
                return (
                  <div style={{ marginTop: 10, display: "flex", flexDirection: "column", gap: 6 }}>
                    <div
                      className="mono"
                      style={{
                        fontSize: 12,
                        fontWeight: 600,
                        color: "var(--ink-soft)",
                        textTransform: "uppercase",
                        letterSpacing: "0.04em",
                      }}
                    >
                      Also Compatible With X Layer (Install Extension)
                    </div>
                    <div
                      style={{
                        display: "grid",
                        gridTemplateColumns: "repeat(auto-fill, minmax(185px, 1fr))",
                        gap: 6,
                      }}
                    >
                      {remaining.map((item) => (
                        <a
                          key={item.id}
                          href={item.installUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          style={{
                            display: "flex",
                            justifyContent: "space-between",
                            alignItems: "center",
                            padding: "8px 11px",
                            borderRadius: 10,
                            background: "rgba(255,255,255,0.58)",
                            border: "1px solid var(--border)",
                            textDecoration: "none",
                            color: "var(--ink)",
                            fontSize: 12.5,
                          }}
                        >
                          <span style={{ fontWeight: 600 }}>{item.name}</span>
                          <span className="mono" style={{ fontSize: 12, color: "var(--copper)" }}>
                            Get -&gt;
                          </span>
                        </a>
                      ))}
                    </div>
                  </div>
                );
              })()}
            </div>
          </div>
        </div>
      )}

      {/* Non-blocking Toast Stack */}
      <div className="toast-stack" aria-live="polite">
        {toasts.map((t) => (
          <div key={t.id} className="toast-item">
            {t.text}
          </div>
        ))}
      </div>
    </div>
  );
};
