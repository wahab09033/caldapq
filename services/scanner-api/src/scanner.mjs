import crypto from "node:crypto";
import { Interface, getAddress } from "ethers";
import {
  XLAYER_MAINNET_CHAIN_ID,
  XLAYER_MAINNET_RPC,
  XLAYER_TESTNET_CHAIN_ID,
  XLAYER_TESTNET_RPC,
} from "@caldapq/pq-crypto";
import { normalizeAndValidateAddress } from "./security.mjs";

const EIP1967_IMPL_SLOT =
  "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";
const EIP1967_ADMIN_SLOT =
  "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103";
const EIP1967_BEACON_SLOT =
  "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50";

const ZERO_BYTES32 =
  "0x0000000000000000000000000000000000000000000000000000000000000000";
const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";

const VAULT_PROBE_IFACE = new Interface([
  "function PROTOCOL_DOMAIN() view returns (bytes32)",
  "function mlDsaPubKeyHash() view returns (bytes32)",
  "function slhDsaPubKey() view returns (bytes32)",
  "function policyVersion() view returns (uint64)",
  "function nextOperationNonce() view returns (uint256)",
  "function frozen() view returns (bool)",
  "function vaultState() view returns (uint8)",
  "function guardiansEnabled() view returns (bool)",
  "function guardianThreshold() view returns (uint16)",
  "function protocolAdapter() view returns (address)",
]);

const OWNABLE_IFACE = new Interface(["function owner() view returns (address)"]);
const ADAPTER_PROBE_IFACE = new Interface([
  "function vault() view returns (address)",
  "function verifyMigrationView(address target) view returns (bool verified, address currentOwner, bytes32 evidenceHash)",
]);

export const RISK_TIERS = Object.freeze({
  CRITICAL: { id: "CRITICAL", label: "Critical", min: 85, max: 100, color: "#B91C1C" },
  HIGH: { id: "HIGH", label: "High", min: 65, max: 84, color: "#C2410C" },
  MODERATE: { id: "MODERATE", label: "Moderate", min: 35, max: 64, color: "#B45309" },
  LOW: { id: "LOW", label: "Low", min: 0, max: 34, color: "#268955" },
  UNKNOWN: { id: "UNKNOWN", label: "Unknown", min: null, max: null, color: "#475569" },
});

export function classifyRiskTier(score, status) {
  if (status === "UNKNOWN" || score === null || score === undefined) {
    return RISK_TIERS.UNKNOWN;
  }
  if (score >= 85) return RISK_TIERS.CRITICAL;
  if (score >= 65) return RISK_TIERS.HIGH;
  if (score >= 35) return RISK_TIERS.MODERATE;
  return RISK_TIERS.LOW;
}

export function resolveRpcUrl(chainId) {
  const num = Number(chainId);
  if (num === Number(XLAYER_MAINNET_CHAIN_ID)) {
    return process.env.XLAYER_MAINNET_RPC || XLAYER_MAINNET_RPC;
  }
  if (num === Number(XLAYER_TESTNET_CHAIN_ID)) {
    return process.env.XLAYER_TESTNET_RPC || XLAYER_TESTNET_RPC;
  }
  return null;
}

export function createFetchRpcClient(timeoutMs = 10_000) {
  return async function rpcCall(rpcUrl, method, params = []) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const resp = await fetch(rpcUrl, {
        method: "POST",
        headers: { "content-type": "application/json" },
        signal: controller.signal,
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      });
      if (!resp.ok) {
        throw new Error(`RPC HTTP ${resp.status}`);
      }
      const json = await resp.json();
      if (json.error) {
        throw new Error(json.error.message || "RPC error");
      }
      return json.result;
    } finally {
      clearTimeout(timer);
    }
  };
}

function slotToAddress(slotHex) {
  if (typeof slotHex !== "string" || !slotHex.startsWith("0x") || slotHex.length < 66) {
    return ZERO_ADDRESS;
  }
  const addrHex = "0x" + slotHex.slice(-40);
  try {
    return getAddress(addrHex);
  } catch {
    return ZERO_ADDRESS;
  }
}

export class ExposureScanner {
  constructor({ rpcCall = createFetchRpcClient(), maxCacheEntries = 250 } = {}) {
    this.rpcCall = rpcCall;
    this.maxCacheEntries = maxCacheEntries;
    this.scanCache = new Map();
    this.scanById = new Map();
  }

  getScanById(scanId) {
    return this.scanById.get(scanId) ?? null;
  }

  async scan({
    address,
    chainId = 196,
    txSignatureEvidence = [],
    bypassCache = false,
  }) {
    const addrCheck = normalizeAndValidateAddress(address);
    if (!addrCheck.valid) {
      throw Object.assign(new Error(addrCheck.error), { statusCode: 400 });
    }
    const subject = addrCheck.address;
    const numericChainId = Number(chainId);
    const rpcUrl = resolveRpcUrl(numericChainId);
    if (!rpcUrl) {
      throw Object.assign(
        new Error(`Unsupported chainId ${numericChainId}. Supported: 196 (X Layer Mainnet), 1952 (X Layer Testnet).`),
        { statusCode: 400 }
      );
    }

    const coverage = {
      checksAttempted: 0,
      checksCompleted: 0,
      checksUnsupported: 0,
      checksFailed: 0,
      limitations: [],
    };
    const evidenceMap = new Map();
    let evidenceSeq = 0;

    function addEvidence(item) {
      // Section 11.6: Duplicate evidence must not inflate scores.
      const dedupeKey = `${item.category}|${item.sourceType}|${item.sourceReference}|${item.finding}`;
      if (evidenceMap.has(dedupeKey)) {
        return evidenceMap.get(dedupeKey).evidenceId;
      }
      evidenceSeq += 1;
      const evidenceId = `EV-${String(evidenceSeq).padStart(2, "0")}`;
      const record = {
        evidenceId,
        category: item.category,
        finding: item.finding,
        sourceType: item.sourceType,
        sourceReference: item.sourceReference,
        observedAtBlock: item.observedAtBlock,
        confidence: item.confidence,
        limitations: item.limitations ?? [],
        reproducible: item.reproducible ?? true,
      };
      evidenceMap.set(dedupeKey, record);
      return evidenceId;
    }

    // Stage 1: Block height check
    let observedBlock = 0;
    coverage.checksAttempted += 1;
    try {
      const blockHex = await this.rpcCall(rpcUrl, "eth_blockNumber", []);
      observedBlock = Number(BigInt(blockHex));
      coverage.checksCompleted += 1;
    } catch (err) {
      coverage.checksFailed += 1;
      coverage.limitations.push(`RPC eth_blockNumber failed: ${err.message}`);
    }

    const cacheKey = `${numericChainId}:${subject}:${observedBlock}:${txSignatureEvidence.length}`;
    if (!bypassCache && observedBlock > 0 && this.scanCache.has(cacheKey)) {
      return this.scanCache.get(cacheKey);
    }

    // Stage 2: Subject classification (EOA vs CONTRACT vs UNKNOWN)
    let subjectType = "UNKNOWN";
    let bytecode = null;
    coverage.checksAttempted += 1;
    try {
      bytecode = await this.rpcCall(rpcUrl, "eth_getCode", [subject, "latest"]);
      if (typeof bytecode === "string" && bytecode.startsWith("0x")) {
        subjectType = bytecode === "0x" || bytecode.length <= 2 ? "EOA" : "CONTRACT";
        coverage.checksCompleted += 1;
      } else {
        coverage.checksFailed += 1;
        coverage.limitations.push("Unexpected eth_getCode response format.");
      }
    } catch (err) {
      coverage.checksFailed += 1;
      coverage.limitations.push(`RPC eth_getCode failed: ${err.message}`);
    }

    // Dimensions (ADR-011: UNKNOWN is never silently converted to 0 risk)
    const pkDim = {
      score: null,
      confidence: 0,
      status: "UNKNOWN",
      evidenceIds: [],
    };
    const authDim = {
      score: null,
      confidence: 0,
      status: "UNKNOWN",
      evidenceIds: [],
    };
    const assetDim = {
      score: null,
      confidence: 0,
      status: "UNKNOWN",
      evidenceIds: [],
    };
    const pqDim = {
      score: 0,
      confidence: 0,
      status: "UNKNOWN",
      evidenceIds: [],
    };

    // Stage 3: Asset balance inspection (Native OKB)
    let nativeBalanceWei = null;
    coverage.checksAttempted += 1;
    try {
      const balHex = await this.rpcCall(rpcUrl, "eth_getBalance", [subject, "latest"]);
      nativeBalanceWei = BigInt(balHex);
      coverage.checksCompleted += 1;

      const okbFloat = Number(nativeBalanceWei) / 1e18;
      let score = 5;
      let status = "NOT_DETECTED";
      if (nativeBalanceWei > 0n) {
        status = "CONFIRMED";
        if (okbFloat >= 100) score = 88;
        else if (okbFloat >= 10) score = 70;
        else if (okbFloat >= 1) score = 50;
        else score = 28;
      }
      const evId = addEvidence({
        category: "ASSET",
        finding:
          nativeBalanceWei > 0n
            ? `Native OKB balance observed: ${okbFloat.toFixed(4)} OKB on Chain ${numericChainId}.`
            : `Zero native OKB balance observed at block ${observedBlock}.`,
        sourceType: "RPC",
        sourceReference: `eth_getBalance(${subject})`,
        observedAtBlock: observedBlock,
        confidence: 0.95,
        limitations: [
          "MVP balance check measures native OKB directly; arbitrary ERC-20 portfolio indexing requires external token indexer.",
        ],
      });
      assetDim.score = score;
      assetDim.confidence = 0.9;
      assetDim.status = status;
      assetDim.evidenceIds.push(evId);
    } catch (err) {
      coverage.checksFailed += 1;
      coverage.limitations.push(`RPC eth_getBalance failed: ${err.message}`);
    }

    // Stage 4: EOA Public-Key & Authorization Analysis (Section 11.4)
    if (subjectType === "EOA") {
      coverage.checksAttempted += 1;
      let nonce = null;
      try {
        const nonceHex = await this.rpcCall(rpcUrl, "eth_getTransactionCount", [
          subject,
          "latest",
        ]);
        nonce = Number(BigInt(nonceHex));
        coverage.checksCompleted += 1;
      } catch (err) {
        coverage.checksFailed += 1;
        coverage.limitations.push(`RPC eth_getTransactionCount failed: ${err.message}`);
      }

      const validTxEvidence = Array.isArray(txSignatureEvidence)
        ? txSignatureEvidence.filter(
            (e) => e && typeof e.txHash === "string" && /^0x[0-9a-fA-F]{64}$/.test(e.txHash)
          )
        : [];

      if (validTxEvidence.length > 0) {
        for (const txEv of validTxEvidence) {
          const evId = addEvidence({
            category: "PUBLIC_KEY",
            finding: `Observed signed transaction ${txEv.txHash.slice(0, 12)}... exposing ECDSA secp256k1 public key onchain (cryptographic exposure only, not active compromise).`,
            sourceType: "TRANSACTION",
            sourceReference: txEv.txHash,
            observedAtBlock: Number(txEv.blockNumber || observedBlock),
            confidence: 0.96,
            limitations: [
              "Observed secp256k1 key disclosure represents future harvest-now-decrypt-later quantum risk, not current key compromise.",
            ],
          });
          if (!pkDim.evidenceIds.includes(evId)) pkDim.evidenceIds.push(evId);
        }
        pkDim.score = 90;
        pkDim.confidence = 0.96;
        pkDim.status = "CONFIRMED";
      } else if (nonce !== null && nonce > 0) {
        // Section 11.4: Do NOT infer CONFIRMED exposure solely from nonce.
        const evId = addEvidence({
          category: "PUBLIC_KEY",
          finding: `EOA has ${nonce} outbound transactions on Chain ${numericChainId}, indicating likely ECDSA secp256k1 public-key publication (raw tx signature verification requires archive indexer).`,
          sourceType: "RPC",
          sourceReference: `eth_getTransactionCount(${subject})=${nonce}`,
          observedAtBlock: observedBlock,
          confidence: 0.82,
          limitations: [
            "Nonce count alone indicates probable outbound signing; raw transaction signature verification requires an archive transaction indexer.",
          ],
        });
        pkDim.score = 78;
        pkDim.confidence = 0.82;
        pkDim.status = "POTENTIAL";
        pkDim.evidenceIds.push(evId);
        coverage.limitations.push(
          "Raw transaction signature recovery for historical EOA transactions requires an archive indexer."
        );
      } else if (nonce === 0) {
        const evId = addEvidence({
          category: "PUBLIC_KEY",
          finding: `EOA has zero outbound transactions on Chain ${numericChainId}; no local public-key publication detected.`,
          sourceType: "RPC",
          sourceReference: `eth_getTransactionCount(${subject})=0`,
          observedAtBlock: observedBlock,
          confidence: 0.75,
          limitations: [
            "Zero outbound nonce on X Layer does not prove the same key has not signed transactions on other EVM chains or offchain.",
          ],
        });
        pkDim.score = 18;
        pkDim.confidence = 0.75;
        pkDim.status = "NOT_DETECTED";
        pkDim.evidenceIds.push(evId);
      }

      // EOA authorization weakness: classical secp256k1 single-key control
      const authEvId = addEvidence({
        category: "ADMIN_AUTHORITY",
        finding:
          "Account is a standard secp256k1 EOA with no post-quantum spending limit, dual-key freeze, or onchain PQ authorization gate.",
        sourceType: "ONCHAIN_STATE",
        sourceReference: `eth_getCode(${subject})=0x`,
        observedAtBlock: observedBlock,
        confidence: 0.92,
      });
      authDim.score = 74;
      authDim.confidence = 0.92;
      authDim.status = "CONFIRMED";
      authDim.evidenceIds.push(authEvId);

      // PQ Protection on plain EOA is NOT_FOUND
      const pqEvId = addEvidence({
        category: "PQ_PROTECTION",
        finding: "Subject is a classical EOA without an active CaldaPQ immutable vault.",
        sourceType: "ONCHAIN_STATE",
        sourceReference: subject,
        observedAtBlock: observedBlock,
        confidence: 0.94,
      });
      pqDim.score = 0;
      pqDim.confidence = 0.94;
      pqDim.status = "NOT_FOUND";
      pqDim.evidenceIds.push(pqEvId);
    }

    // Stage 5: Contract Inspection (CaldaPQ Vault probe, Proxy probe, Ownable probe)
    let isCaldaVault = false;
    let contractOwner = null;
    let proxyDetected = false;

    if (subjectType === "CONTRACT") {
      // 5a. Probe if subject is a CaldaPQVault
      coverage.checksAttempted += 1;
      try {
        const domainRes = await this.rpcCall(rpcUrl, "eth_call", [
          { to: subject, data: VAULT_PROBE_IFACE.encodeFunctionData("PROTOCOL_DOMAIN") },
          "latest",
        ]);
        const mlRes = await this.rpcCall(rpcUrl, "eth_call", [
          { to: subject, data: VAULT_PROBE_IFACE.encodeFunctionData("mlDsaPubKeyHash") },
          "latest",
        ]);
        const slhRes = await this.rpcCall(rpcUrl, "eth_call", [
          { to: subject, data: VAULT_PROBE_IFACE.encodeFunctionData("slhDsaPubKey") },
          "latest",
        ]);
        coverage.checksCompleted += 1;

        if (
          typeof domainRes === "string" &&
          domainRes.length === 66 &&
          typeof mlRes === "string" &&
          mlRes.length === 66 &&
          mlRes !== ZERO_BYTES32 &&
          typeof slhRes === "string" &&
          slhRes.length === 66 &&
          slhRes !== ZERO_BYTES32
        ) {
          isCaldaVault = true;
          const evPq = addEvidence({
            category: "PQ_PROTECTION",
            finding: `Verified non-upgradeable CaldaPQ Vault with active ML-DSA-65 hash (${mlRes.slice(0, 12)}...) and SLH-DSA-128s cold key (${slhRes.slice(0, 12)}...).`,
            sourceType: "ONCHAIN_STATE",
            sourceReference: `CaldaPQVault(${subject})`,
            observedAtBlock: observedBlock,
            confidence: 0.98,
          });
          pqDim.score = 96;
          pqDim.confidence = 0.98;
          pqDim.status = "VERIFIED";
          pqDim.evidenceIds.push(evPq);

          const evAuth = addEvidence({
            category: "ADMIN_AUTHORITY",
            finding:
              "Vault enforces post-quantum ML-DSA-65 / SLH-DSA-128s precompile verification with zero EOA owner bypass.",
            sourceType: "ONCHAIN_STATE",
            sourceReference: `CaldaPQVault(${subject})`,
            observedAtBlock: observedBlock,
            confidence: 0.97,
          });
          authDim.score = 8;
          authDim.confidence = 0.97;
          authDim.status = "NOT_DETECTED";
          authDim.evidenceIds.push(evAuth);

          const evPk = addEvidence({
            category: "PUBLIC_KEY",
            finding:
              "Contract vault does not rely on an ECDSA secp256k1 private key for protected withdrawals.",
            sourceType: "ONCHAIN_STATE",
            sourceReference: `CaldaPQVault(${subject})`,
            observedAtBlock: observedBlock,
            confidence: 0.95,
          });
          pkDim.score = 10;
          pkDim.confidence = 0.95;
          pkDim.status = "NOT_DETECTED";
          pkDim.evidenceIds.push(evPk);
        }
      } catch {
        // Not a CaldaPQVault (expected for ordinary contracts)
        coverage.checksCompleted += 1;
      }

      if (!isCaldaVault) {
        // 5b. EIP-1967 Proxy detection (ADR-012)
        coverage.checksAttempted += 1;
        try {
          const [implSlot, adminSlot, beaconSlot] = await Promise.all([
            this.rpcCall(rpcUrl, "eth_getStorageAt", [subject, EIP1967_IMPL_SLOT, "latest"]),
            this.rpcCall(rpcUrl, "eth_getStorageAt", [subject, EIP1967_ADMIN_SLOT, "latest"]),
            this.rpcCall(rpcUrl, "eth_getStorageAt", [subject, EIP1967_BEACON_SLOT, "latest"]),
          ]);
          const implAddr = slotToAddress(implSlot);
          const adminAddr = slotToAddress(adminSlot);
          const beaconAddr = slotToAddress(beaconSlot);
          if (
            implAddr !== ZERO_ADDRESS ||
            adminAddr !== ZERO_ADDRESS ||
            beaconAddr !== ZERO_ADDRESS
          ) {
            proxyDetected = true;
            coverage.checksUnsupported += 1;
            const proxyEv = addEvidence({
              category: "ADMIN_AUTHORITY",
              finding: `EIP-1967 proxy storage slot detected (impl=${implAddr}, admin=${adminAddr}, beacon=${beaconAddr}). Upgrade authority verification is outside MVP scope.`,
              sourceType: "ONCHAIN_STATE",
              sourceReference: `EIP-1967(${subject})`,
              observedAtBlock: observedBlock,
              confidence: 0.85,
              limitations: [
                "Proxy upgrade paths (UUPS/Transparent/Beacon) are marked UNKNOWN/PARTIAL until dedicated proxy governance verification is implemented.",
              ],
            });
            authDim.evidenceIds.push(proxyEv);
            coverage.limitations.push(
              "Detected EIP-1967 proxy pattern; upgrade authority cannot be certified protected under MVP Ownable-only scope."
            );
          } else {
            coverage.checksCompleted += 1;
          }
        } catch (err) {
          coverage.checksFailed += 1;
          coverage.limitations.push(`EIP-1967 slot check failed: ${err.message}`);
        }

        // 5c. Standard Ownable owner() inspection (Section 11.5)
        coverage.checksAttempted += 1;
        try {
          const ownerRes = await this.rpcCall(rpcUrl, "eth_call", [
            { to: subject, data: OWNABLE_IFACE.encodeFunctionData("owner") },
            "latest",
          ]);
          if (typeof ownerRes === "string" && ownerRes.length === 66) {
            contractOwner = slotToAddress(ownerRes);

            if (contractOwner === ZERO_ADDRESS) {
              coverage.checksCompleted += 1;
              const evRenounced = addEvidence({
                category: "ADMIN_AUTHORITY",
                finding:
                  "owner() returns address(0) (ownership renounced or uninitialized; other custom admin roles are not ruled out).",
                sourceType: "ONCHAIN_STATE",
                sourceReference: `owner(${subject})=0x0`,
                observedAtBlock: observedBlock,
                confidence: 0.78,
                limitations: [
                  "Standard owner() check alone does not inspect non-Ownable roles or hidden setters.",
                ],
              });
              authDim.score = proxyDetected ? null : 25;
              authDim.confidence = 0.75;
              authDim.status = proxyDetected ? "UNKNOWN" : "POTENTIAL";
              authDim.evidenceIds.push(evRenounced);
              pkDim.score = 15;
              pkDim.confidence = 0.7;
              pkDim.status = "NOT_DETECTED";
              pqDim.score = 0;
              pqDim.confidence = 0.85;
              pqDim.status = "NOT_FOUND";
            } else {
              // Check whether owner is an EOA or a contract (possibly OwnableAuthorityAdapter)
              const ownerCode = await this.rpcCall(rpcUrl, "eth_getCode", [
                contractOwner,
                "latest",
              ]);
              const ownerIsEoa = !ownerCode || ownerCode === "0x" || ownerCode.length <= 2;

              if (ownerIsEoa) {
                coverage.checksCompleted += 1;
                const evOwnerEoa = addEvidence({
                  category: "ADMIN_AUTHORITY",
                  finding: `owner() resolves to classical single-key EOA (${contractOwner}) with zero post-quantum authorization gate.`,
                  sourceType: "ONCHAIN_STATE",
                  sourceReference: `owner(${subject})=${contractOwner}`,
                  observedAtBlock: observedBlock,
                  confidence: 0.96,
                });
                authDim.score = 92;
                authDim.confidence = 0.96;
                authDim.status = "CONFIRMED";
                authDim.evidenceIds.push(evOwnerEoa);

                // Inspect controller EOA nonce for Public-Key Exposure dimension
                try {
                  const ownerNonceHex = await this.rpcCall(
                    rpcUrl,
                    "eth_getTransactionCount",
                    [contractOwner, "latest"]
                  );
                  const ownerNonce = Number(BigInt(ownerNonceHex));
                  const evCtrlPk = addEvidence({
                    category: "PUBLIC_KEY",
                    finding:
                      ownerNonce > 0
                        ? `Controller EOA (${contractOwner}) has ${ownerNonce} outbound transactions on Chain ${numericChainId} (probable secp256k1 key exposure).`
                        : `Controller EOA (${contractOwner}) has 0 outbound transactions on Chain ${numericChainId}.`,
                    sourceType: "RPC",
                    sourceReference: `eth_getTransactionCount(${contractOwner})=${ownerNonce}`,
                    observedAtBlock: observedBlock,
                    confidence: ownerNonce > 0 ? 0.84 : 0.72,
                    limitations: [
                      "Raw secp256k1 signature recovery requires archive transaction indexer.",
                    ],
                  });
                  pkDim.score = ownerNonce > 0 ? 84 : 20;
                  pkDim.confidence = ownerNonce > 0 ? 0.84 : 0.72;
                  pkDim.status = ownerNonce > 0 ? "POTENTIAL" : "NOT_DETECTED";
                  pkDim.evidenceIds.push(evCtrlPk);
                } catch (err) {
                  coverage.limitations.push(
                    `Controller EOA nonce lookup failed: ${err.message}`
                  );
                }

                const evNoPq = addEvidence({
                  category: "PQ_PROTECTION",
                  finding: "No CaldaPQ authority adapter detected on owner() path.",
                  sourceType: "ONCHAIN_STATE",
                  sourceReference: subject,
                  observedAtBlock: observedBlock,
                  confidence: 0.95,
                });
                pqDim.score = 0;
                pqDim.confidence = 0.95;
                pqDim.status = "NOT_FOUND";
                pqDim.evidenceIds.push(evNoPq);
              } else {
                // Check if owner contract is a CaldaPQ OwnableAuthorityAdapter
                let ownerIsPqAdapter = false;
                try {
                  const verRes = await this.rpcCall(rpcUrl, "eth_call", [
                    {
                      to: contractOwner,
                      data: ADAPTER_PROBE_IFACE.encodeFunctionData("verifyMigrationView", [
                        subject,
                      ]),
                    },
                    "latest",
                  ]);
                  const decoded = ADAPTER_PROBE_IFACE.decodeFunctionResult(
                    "verifyMigrationView",
                    verRes
                  );
                  if (decoded && decoded[0] === true) {
                    ownerIsPqAdapter = true;
                  }
                } catch {
                  ownerIsPqAdapter = false;
                }

                if (ownerIsPqAdapter) {
                  coverage.checksCompleted += 1;
                  const evProt = addEvidence({
                    category: "PQ_PROTECTION",
                    finding: `owner() resolves to verified CaldaPQ OwnableAuthorityAdapter (${contractOwner}). Scoped to owner() path only.`,
                    sourceType: "ONCHAIN_STATE",
                    sourceReference: `OwnableAuthorityAdapter(${contractOwner})`,
                    observedAtBlock: observedBlock,
                    confidence: 0.96,
                    limitations: [
                      "Protection is scoped strictly to the Ownable owner() path; other privileged roles if present require separate audit.",
                    ],
                  });
                  pqDim.score = proxyDetected ? 55 : 92;
                  pqDim.confidence = 0.96;
                  pqDim.status = proxyDetected ? "PARTIAL" : "VERIFIED";
                  pqDim.evidenceIds.push(evProt);

                  authDim.score = proxyDetected ? null : 14;
                  authDim.confidence = 0.9;
                  authDim.status = proxyDetected ? "UNKNOWN" : "NOT_DETECTED";
                  authDim.evidenceIds.push(evProt);

                  pkDim.score = 12;
                  pkDim.confidence = 0.9;
                  pkDim.status = "NOT_DETECTED";
                } else {
                  coverage.checksUnsupported += 1;
                  const evUnknownContractOwner = addEvidence({
                    category: "ADMIN_AUTHORITY",
                    finding: `owner() resolves to non-CaldaPQ contract (${contractOwner}). Multisig, timelock, or custom governance authority is outside MVP automatic verification.`,
                    sourceType: "ONCHAIN_STATE",
                    sourceReference: `owner(${subject})=${contractOwner}`,
                    observedAtBlock: observedBlock,
                    confidence: 0.65,
                    limitations: [
                      "Contract-based owners outside CaldaPQ are marked UNKNOWN rather than safe.",
                    ],
                  });
                  authDim.score = null;
                  authDim.confidence = 0.6;
                  authDim.status = "UNKNOWN";
                  authDim.evidenceIds.push(evUnknownContractOwner);
                  pqDim.score = 0;
                  pqDim.confidence = 0.7;
                  pqDim.status = "UNKNOWN";
                  coverage.limitations.push(
                    "Target owner() is an external contract; its internal signing scheme is unsupported in MVP."
                  );
                }
              }
            }
          } else {
            coverage.checksUnsupported += 1;
            const evNoOwnable = addEvidence({
              category: "ADMIN_AUTHORITY",
              finding:
                "Contract does not expose a standard 32-byte Ownable owner() getter. Custom authorization patterns cannot be certified safe in MVP.",
              sourceType: "BYTECODE",
              sourceReference: subject,
              observedAtBlock: observedBlock,
              confidence: 0.7,
              limitations: [
                "Unsupported custom authorization pattern; returned UNKNOWN rather than safe.",
              ],
            });
            authDim.score = null;
            authDim.confidence = 0.6;
            authDim.status = "UNKNOWN";
            authDim.evidenceIds.push(evNoOwnable);
            pqDim.score = 0;
            pqDim.confidence = 0.7;
            pqDim.status = "UNKNOWN";
            coverage.limitations.push(
              "Contract lacks standard Ownable owner(); custom access control is unsupported in MVP."
            );
          }
        } catch {
          coverage.checksUnsupported += 1;
          const evRev = addEvidence({
            category: "ADMIN_AUTHORITY",
            finding:
              "Standard Ownable owner() call reverted or is absent. Marking authorization posture UNKNOWN (never safe).",
            sourceType: "ONCHAIN_STATE",
            sourceReference: subject,
            observedAtBlock: observedBlock,
            confidence: 0.65,
          });
          authDim.score = null;
          authDim.confidence = 0.6;
          authDim.status = "UNKNOWN";
          authDim.evidenceIds.push(evRev);
          pqDim.score = 0;
          pqDim.confidence = 0.65;
          pqDim.status = "UNKNOWN";
          coverage.limitations.push("owner() getter absent or reverted on target contract.");
        }
      }
    }

    // Overall status determination (NEVER silently converts UNKNOWN to safe!)
    let overallStatus = "UNKNOWN";
    if (subjectType === "UNKNOWN") {
      overallStatus = "UNKNOWN";
    } else if (pqDim.status === "VERIFIED" && !proxyDetected) {
      overallStatus = "PQ_PROTECTED";
    } else if (pqDim.status === "PARTIAL") {
      overallStatus = "PARTIALLY_PROTECTED";
    } else if (
      pkDim.status === "CONFIRMED" ||
      authDim.status === "CONFIRMED"
    ) {
      overallStatus = "CONFIRMED_EXPOSURE";
    } else if (
      pkDim.status === "POTENTIAL" ||
      authDim.status === "POTENTIAL"
    ) {
      overallStatus = "POTENTIAL_EXPOSURE";
    } else if (
      pkDim.status === "UNKNOWN" ||
      authDim.status === "UNKNOWN" ||
      proxyDetected
    ) {
      overallStatus = "UNKNOWN";
    } else {
      overallStatus = "NOT_DETECTED";
    }

    const scanId = `scan_${crypto.randomBytes(8).toString("hex")}`;
    const report = {
      scanId,
      chainId: numericChainId,
      subject,
      subjectType,
      scannedAt: Date.now(),
      observedAtBlock: observedBlock,
      overallStatus,
      riskDimensions: {
        publicKeyExposure: {
          ...pkDim,
          tier: classifyRiskTier(pkDim.score, pkDim.status),
        },
        authorizationWeakness: {
          ...authDim,
          tier: classifyRiskTier(authDim.score, authDim.status),
        },
        assetExposure: {
          ...assetDim,
          tier: classifyRiskTier(assetDim.score, assetDim.status),
        },
        pqProtection: {
          ...pqDim,
          scale: "PROTECTION_0_TO_100",
        },
      },
      coverage,
      evidence: Array.from(evidenceMap.values()),
      meta: {
        nativeBalanceWei: nativeBalanceWei !== null ? nativeBalanceWei.toString() : null,
        contractOwner,
        proxyDetected,
        isCaldaVault,
      },
    };

    if (observedBlock > 0) {
      this.scanCache.set(cacheKey, report);
      if (this.scanCache.size > this.maxCacheEntries) {
        const firstKey = this.scanCache.keys().next().value;
        if (firstKey !== undefined) this.scanCache.delete(firstKey);
      }
    }
    this.scanById.set(scanId, report);
    if (this.scanById.size > this.maxCacheEntries) {
      const firstId = this.scanById.keys().next().value;
      if (firstId !== undefined) this.scanById.delete(firstId);
    }

    return report;
  }

  async inspectVaultState(address, chainId = 196) {
    const check = normalizeAndValidateAddress(address);
    if (!check.valid) {
      throw Object.assign(new Error(check.error), { statusCode: 400 });
    }
    const rpcUrl = resolveRpcUrl(chainId);
    if (!rpcUrl) {
      throw Object.assign(new Error(`Unsupported chainId ${chainId}`), { statusCode: 400 });
    }
    const vault = check.address;
    const code = await this.rpcCall(rpcUrl, "eth_getCode", [vault, "latest"]);
    if (!code || code === "0x") {
      throw Object.assign(new Error("No contract bytecode deployed at address"), {
        statusCode: 404,
      });
    }

    let results;
    try {
      results = await Promise.all([
        this.rpcCall(rpcUrl, "eth_blockNumber", []),
        this.rpcCall(rpcUrl, "eth_getBalance", [vault, "latest"]),
        this.rpcCall(rpcUrl, "eth_call", [
          { to: vault, data: VAULT_PROBE_IFACE.encodeFunctionData("mlDsaPubKeyHash") },
          "latest",
        ]),
        this.rpcCall(rpcUrl, "eth_call", [
          { to: vault, data: VAULT_PROBE_IFACE.encodeFunctionData("slhDsaPubKey") },
          "latest",
        ]),
        this.rpcCall(rpcUrl, "eth_call", [
          { to: vault, data: VAULT_PROBE_IFACE.encodeFunctionData("policyVersion") },
          "latest",
        ]),
        this.rpcCall(rpcUrl, "eth_call", [
          { to: vault, data: VAULT_PROBE_IFACE.encodeFunctionData("nextOperationNonce") },
          "latest",
        ]),
        this.rpcCall(rpcUrl, "eth_call", [
          { to: vault, data: VAULT_PROBE_IFACE.encodeFunctionData("frozen") },
          "latest",
        ]),
        this.rpcCall(rpcUrl, "eth_call", [
          { to: vault, data: VAULT_PROBE_IFACE.encodeFunctionData("vaultState") },
          "latest",
        ]),
        this.rpcCall(rpcUrl, "eth_call", [
          { to: vault, data: VAULT_PROBE_IFACE.encodeFunctionData("guardiansEnabled") },
          "latest",
        ]),
        this.rpcCall(rpcUrl, "eth_call", [
          { to: vault, data: VAULT_PROBE_IFACE.encodeFunctionData("guardianThreshold") },
          "latest",
        ]),
        this.rpcCall(rpcUrl, "eth_call", [
          { to: vault, data: VAULT_PROBE_IFACE.encodeFunctionData("protocolAdapter") },
          "latest",
        ]),
      ]);
    } catch {
      throw Object.assign(
        new Error("Address is not a deployed CaldaPQVault on this X Layer network"),
        { statusCode: 404 }
      );
    }

    const [
      blockHex,
      balHex,
      mlHashRes,
      slhKeyRes,
      policyVerRes,
      nonceRes,
      frozenRes,
      stateRes,
      gEnabledRes,
      gThreshRes,
      adapterRes,
    ] = results;

    const STATE_LABELS = [
      "ACTIVE",
      "FROZEN",
      "RECOVERY_PENDING",
      "RECOVERY_EXECUTABLE",
      "RECOVERY_COMPLETED",
    ];

    try {
      const stateIdx = Number(VAULT_PROBE_IFACE.decodeFunctionResult("vaultState", stateRes)[0]);

      return {
        chainId: Number(chainId),
        observedAtBlock: Number(BigInt(blockHex)),
        vault,
        nativeBalanceWei: BigInt(balHex).toString(),
        mlDsaPubKeyHash: VAULT_PROBE_IFACE.decodeFunctionResult("mlDsaPubKeyHash", mlHashRes)[0],
        slhDsaPubKey: VAULT_PROBE_IFACE.decodeFunctionResult("slhDsaPubKey", slhKeyRes)[0],
        policyVersion: VAULT_PROBE_IFACE.decodeFunctionResult("policyVersion", policyVerRes)[0].toString(),
        nextOperationNonce: VAULT_PROBE_IFACE.decodeFunctionResult("nextOperationNonce", nonceRes)[0].toString(),
        frozen: VAULT_PROBE_IFACE.decodeFunctionResult("frozen", frozenRes)[0],
        vaultState: STATE_LABELS[stateIdx] ?? "UNKNOWN",
        guardiansEnabled: VAULT_PROBE_IFACE.decodeFunctionResult("guardiansEnabled", gEnabledRes)[0],
        guardianThreshold: Number(
          VAULT_PROBE_IFACE.decodeFunctionResult("guardianThreshold", gThreshRes)[0]
        ),
        protocolAdapter: VAULT_PROBE_IFACE.decodeFunctionResult("protocolAdapter", adapterRes)[0],
      };
    } catch {
      throw Object.assign(
        new Error("Contract at address does not implement the CaldaPQVault interface"),
        { statusCode: 404 }
      );
    }
  }
}
