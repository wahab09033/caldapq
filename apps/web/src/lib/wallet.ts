import { formatEther, getAddress } from "ethers";

export interface ConnectedGasWallet {
  address: string;
  chainId: number;
  balanceOkb: string;
  providerLabel: string;
  walletId: string;
}

export interface DiscoveredWallet {
  id: string;
  rdns: string;
  name: string;
  icon?: string;
  provider: any;
  recommended?: boolean;
}

export interface SupportedWalletCatalogItem {
  id: string;
  name: string;
  rdnsHints: string[];
  installUrl: string;
  tag: string;
  recommended?: boolean;
}

export const SUPPORTED_NON_CUSTODIAL_WALLETS: SupportedWalletCatalogItem[] = [
  {
    id: "okx",
    name: "OKX Wallet",
    rdnsHints: ["com.okex.wallet", "com.okx.wallet"],
    installUrl: "https://www.okx.com/web3",
    tag: "X Layer Native",
    recommended: true,
  },
  {
    id: "metamask",
    name: "MetaMask",
    rdnsHints: ["io.metamask", "io.metamask.flask"],
    installUrl: "https://metamask.io/download/",
    tag: "EVM Non-Custodial",
  },
  {
    id: "rabby",
    name: "Rabby Wallet",
    rdnsHints: ["io.rabby"],
    installUrl: "https://rabby.io/",
    tag: "Security-First EVM",
  },
  {
    id: "coinbase",
    name: "Coinbase Wallet",
    rdnsHints: ["com.coinbase.wallet"],
    installUrl: "https://www.coinbase.com/wallet",
    tag: "EVM Non-Custodial",
  },
  {
    id: "trust",
    name: "Trust Wallet",
    rdnsHints: ["com.trustwallet.app"],
    installUrl: "https://trustwallet.com/download",
    tag: "EVM Non-Custodial",
  },
  {
    id: "phantom",
    name: "Phantom",
    rdnsHints: ["app.phantom"],
    installUrl: "https://phantom.app/download",
    tag: "Multi-Chain EVM",
  },
  {
    id: "bitget",
    name: "Bitget Wallet",
    rdnsHints: ["com.bitget.web3"],
    installUrl: "https://web3.bitget.com/",
    tag: "EVM Non-Custodial",
  },
];

declare global {
  interface Window {
    okxwallet?: any;
    ethereum?: any;
    phantom?: { ethereum?: any };
    bitkeep?: { ethereum?: any };
    trustwallet?: any;
    coinbaseWalletExtension?: any;
    rabby?: any;
  }
}

const SELECTED_WALLET_KEY = "caldapq_selected_wallet_id";
const DISCONNECTED_KEY = "caldapq_wallet_disconnected";

const eip6963Registry = new Map<string, DiscoveredWallet>();
let eip6963Initialized = false;
let activeWallet: DiscoveredWallet | null = null;
const discoveryListeners = new Set<() => void>();

function normalizeWalletName(name: string): string {
  return name.toLowerCase().replace(/[^a-z0-9]/g, "");
}

function isOkxNameOrRdns(name: string, rdns: string): boolean {
  const n = normalizeWalletName(name);
  const r = rdns.toLowerCase();
  return n.includes("okx") || n.includes("okex") || r.includes("okex") || r.includes("okx");
}

function walletPriority(w: DiscoveredWallet): number {
  const n = normalizeWalletName(w.name);
  const r = w.rdns.toLowerCase();
  if (isOkxNameOrRdns(w.name, w.rdns)) return 0;
  if (n.includes("metamask") || r.includes("metamask")) return 1;
  if (n.includes("rabby") || r.includes("rabby")) return 2;
  if (n.includes("coinbase") || r.includes("coinbase")) return 3;
  if (n.includes("trust") || r.includes("trust")) return 4;
  if (n.includes("phantom") || r.includes("phantom")) return 5;
  if (n.includes("bitget") || n.includes("bitkeep") || r.includes("bitget")) return 6;
  return 20;
}

export function initWalletDiscovery(): void {
  if (typeof window === "undefined" || eip6963Initialized) return;
  eip6963Initialized = true;

  window.addEventListener("eip6963:announceProvider", ((event: CustomEvent) => {
    const detail = event?.detail;
    if (!detail?.provider || !detail?.info?.name) return;
    const rdns = String(detail.info.rdns || detail.info.uuid || detail.info.name);
    const name = String(detail.info.name);
    const id = `eip6963:${rdns}`;
    eip6963Registry.set(id, {
      id,
      rdns,
      name,
      icon: typeof detail.info.icon === "string" ? detail.info.icon : undefined,
      provider: detail.provider,
      recommended: isOkxNameOrRdns(name, rdns),
    });
    discoveryListeners.forEach((cb) => cb());
  }) as EventListener);

  window.dispatchEvent(new Event("eip6963:requestProvider"));
}

export function subscribeWalletDiscovery(cb: () => void): () => void {
  initWalletDiscovery();
  discoveryListeners.add(cb);
  if (typeof window !== "undefined") {
    window.dispatchEvent(new Event("eip6963:requestProvider"));
  }
  return () => {
    discoveryListeners.delete(cb);
  };
}

function inferLegacyLabel(prov: any): { id: string; rdns: string; name: string } {
  if (prov?.isOkxWallet || prov?.isOKExWallet) {
    return { id: "legacy:okx", rdns: "com.okex.wallet", name: "OKX Wallet" };
  }
  if (prov?.isRabby) {
    return { id: "legacy:rabby", rdns: "io.rabby", name: "Rabby Wallet" };
  }
  if (prov?.isPhantom) {
    return { id: "legacy:phantom", rdns: "app.phantom", name: "Phantom" };
  }
  if (prov?.isCoinbaseWallet) {
    return { id: "legacy:coinbase", rdns: "com.coinbase.wallet", name: "Coinbase Wallet" };
  }
  if (prov?.isTrust || prov?.isTrustWallet) {
    return { id: "legacy:trust", rdns: "com.trustwallet.app", name: "Trust Wallet" };
  }
  if (prov?.isBitKeep || prov?.isBitgetWallet) {
    return { id: "legacy:bitget", rdns: "com.bitget.web3", name: "Bitget Wallet" };
  }
  if (prov?.isBraveWallet) {
    return { id: "legacy:brave", rdns: "com.brave.wallet", name: "Brave Wallet" };
  }
  if (prov?.isRainbow) {
    return { id: "legacy:rainbow", rdns: "me.rainbow", name: "Rainbow" };
  }
  if (prov?.isZerion) {
    return { id: "legacy:zerion", rdns: "io.zerion.wallet", name: "Zerion" };
  }
  if (prov?.isMetaMask) {
    return { id: "legacy:metamask", rdns: "io.metamask", name: "MetaMask" };
  }
  return { id: "legacy:injected", rdns: "injected.evm", name: "Browser EVM Wallet" };
}

/**
 * Discovers every installed non-custodial EVM wallet via EIP-6963 + legacy injected globals,
 * deduplicated cleanly and sorted with OKX Wallet first.
 */
export function discoverWallets(): DiscoveredWallet[] {
  if (typeof window === "undefined") return [];
  initWalletDiscovery();

  const list: DiscoveredWallet[] = [];
  const seenProviders = new Set<any>();
  const seenNames = new Set<string>();

  const addIfNew = (w: DiscoveredWallet) => {
    if (!w.provider || typeof w.provider.request !== "function") return;
    if (seenProviders.has(w.provider)) return;
    const norm = normalizeWalletName(w.name);
    if (seenNames.has(norm)) return;
    seenProviders.add(w.provider);
    seenNames.add(norm);
    list.push(w);
  };

  // 1. EIP-6963 providers take highest fidelity priority
  for (const w of eip6963Registry.values()) {
    addIfNew(w);
  }

  // 2. Explicit vendor globals
  if (window.okxwallet) {
    addIfNew({
      id: "legacy:okx",
      rdns: "com.okex.wallet",
      name: "OKX Wallet",
      provider: window.okxwallet,
      recommended: true,
    });
  }
  if (window.rabby) {
    addIfNew({
      id: "legacy:rabby",
      rdns: "io.rabby",
      name: "Rabby Wallet",
      provider: window.rabby,
    });
  }
  if (window.phantom?.ethereum) {
    addIfNew({
      id: "legacy:phantom",
      rdns: "app.phantom",
      name: "Phantom",
      provider: window.phantom.ethereum,
    });
  }
  if (window.coinbaseWalletExtension) {
    addIfNew({
      id: "legacy:coinbase",
      rdns: "com.coinbase.wallet",
      name: "Coinbase Wallet",
      provider: window.coinbaseWalletExtension,
    });
  }
  if (window.trustwallet) {
    addIfNew({
      id: "legacy:trust",
      rdns: "com.trustwallet.app",
      name: "Trust Wallet",
      provider: window.trustwallet,
    });
  }
  if (window.bitkeep?.ethereum) {
    addIfNew({
      id: "legacy:bitget",
      rdns: "com.bitget.web3",
      name: "Bitget Wallet",
      provider: window.bitkeep.ethereum,
    });
  }

  // 3. EIP-1193 multi-provider array (window.ethereum.providers) + root window.ethereum
  if (window.ethereum) {
    if (Array.isArray(window.ethereum.providers)) {
      for (const p of window.ethereum.providers) {
        const meta = inferLegacyLabel(p);
        addIfNew({
          ...meta,
          provider: p,
          recommended: isOkxNameOrRdns(meta.name, meta.rdns),
        });
      }
    }
    const rootMeta = inferLegacyLabel(window.ethereum);
    addIfNew({
      ...rootMeta,
      provider: window.ethereum,
      recommended: isOkxNameOrRdns(rootMeta.name, rootMeta.rdns),
    });
  }

  return list.sort((a, b) => {
    const pa = walletPriority(a);
    const pb = walletPriority(b);
    if (pa !== pb) return pa - pb;
    return a.name.localeCompare(b.name);
  });
}

function getSavedWalletId(): string | null {
  if (typeof window === "undefined") return null;
  try {
    return window.localStorage.getItem(SELECTED_WALLET_KEY);
  } catch {
    return null;
  }
}

function setSavedWalletId(id: string | null): void {
  if (typeof window === "undefined") return;
  try {
    if (!id) {
      window.localStorage.removeItem(SELECTED_WALLET_KEY);
    } else {
      window.localStorage.setItem(SELECTED_WALLET_KEY, id);
      window.localStorage.removeItem(DISCONNECTED_KEY);
    }
  } catch {
    // Ignore storage quota issues
  }
}

export function disconnectGasPayerWallet(): void {
  activeWallet = null;
  if (typeof window !== "undefined") {
    try {
      window.localStorage.removeItem(SELECTED_WALLET_KEY);
      window.localStorage.setItem(DISCONNECTED_KEY, "1");
    } catch {
      // Ignore storage errors
    }
  }
}

export function getInjectedProvider(): { provider: any; label: string; id: string } | null {
  if (typeof window === "undefined") return null;
  if (activeWallet) {
    return { provider: activeWallet.provider, label: activeWallet.name, id: activeWallet.id };
  }
  const wallets = discoverWallets();
  if (wallets.length === 0) return null;

  const savedId = getSavedWalletId();
  if (savedId) {
    const found = wallets.find((w) => w.id === savedId);
    if (found) {
      activeWallet = found;
      return { provider: found.provider, label: found.name, id: found.id };
    }
  }

  const first = wallets[0]!;
  return { provider: first.provider, label: first.name, id: first.id };
}

async function hydrateConnectedWallet(
  target: DiscoveredWallet,
  address: string
): Promise<ConnectedGasWallet> {
  const checksummed = getAddress(address);
  const chainIdHex: string = await target.provider
    .request({ method: "eth_chainId" })
    .catch(() => "0xc4");
  const chainId = Number(BigInt(chainIdHex || "0xc4"));
  const balHex: string = await target.provider
    .request({ method: "eth_getBalance", params: [checksummed, "latest"] })
    .catch(() => "0x0");
  return {
    address: checksummed,
    chainId,
    balanceOkb: Number(formatEther(BigInt(balHex || "0x0"))).toFixed(4),
    providerLabel: target.name,
    walletId: target.id,
  };
}

export async function connectGasPayerWallet(walletId?: string): Promise<ConnectedGasWallet> {
  const wallets = discoverWallets();
  if (wallets.length === 0) {
    throw new Error(
      "No non-custodial EVM wallet detected. Install OKX Wallet, MetaMask, Rabby, Coinbase Wallet, Trust Wallet, or Phantom to pay X Layer gas fees (PQ signing and 4D scanning still work offline in-browser)."
    );
  }

  const target =
    (walletId ? wallets.find((w) => w.id === walletId) : null) ||
    (activeWallet ? wallets.find((w) => w.id === activeWallet!.id) : null) ||
    wallets[0]!;

  const accounts: string[] = await target.provider.request({
    method: "eth_requestAccounts",
  });
  if (!accounts || accounts.length === 0) {
    throw new Error("Wallet connection rejected.");
  }

  activeWallet = target;
  setSavedWalletId(target.id);
  return hydrateConnectedWallet(target, accounts[0]!);
}

/**
 * Non-intrusive check for an already-authorized wallet account using eth_accounts.
 * Never triggers a wallet connection popup. Respects explicit user Disconnect.
 */
export async function getAlreadyConnectedWallet(): Promise<ConnectedGasWallet | null> {
  if (typeof window === "undefined") return null;
  try {
    if (window.localStorage.getItem(DISCONNECTED_KEY) === "1") {
      return null;
    }
  } catch {
    // Continue
  }

  const wallets = discoverWallets();
  if (wallets.length === 0) return null;

  const savedId = getSavedWalletId();
  const ordered = savedId
    ? [...wallets.filter((w) => w.id === savedId), ...wallets.filter((w) => w.id !== savedId)]
    : wallets;

  for (const candidate of ordered) {
    try {
      const accounts: string[] = await candidate.provider.request({
        method: "eth_accounts",
      });
      if (accounts && accounts.length > 0) {
        activeWallet = candidate;
        setSavedWalletId(candidate.id);
        return hydrateConnectedWallet(candidate, accounts[0]!);
      }
    } catch {
      // Try next installed wallet
    }
  }
  return null;
}

function isUnrecognizedChainError(err: any): boolean {
  const code =
    err?.code ??
    err?.data?.originalError?.code ??
    err?.info?.error?.code ??
    err?.error?.code;
  if (code === 4902 || code === -32603) return true;
  const msg = String(err?.message || err?.shortMessage || "").toLowerCase();
  return (
    msg.includes("unrecognized chain") ||
    msg.includes("unknown chain") ||
    msg.includes("not been added") ||
    msg.includes("4902")
  );
}

export async function switchToXLayerNetwork(targetChainId: 196 | 1952): Promise<void> {
  const detected = getInjectedProvider();
  if (!detected) {
    throw new Error("Connect a non-custodial EVM wallet first to switch X Layer networks.");
  }
  const hexChainId = targetChainId === 196 ? "0xc4" : "0x7a0";
  const currentHex: string = await detected.provider
    .request({ method: "eth_chainId" })
    .catch(() => "");
  if (currentHex && Number(BigInt(currentHex)) === targetChainId) {
    return;
  }

  try {
    await detected.provider.request({
      method: "wallet_switchEthereumChain",
      params: [{ chainId: hexChainId }],
    });
  } catch (err: any) {
    if (isUnrecognizedChainError(err)) {
      await detected.provider.request({
        method: "wallet_addEthereumChain",
        params: [
          targetChainId === 196
            ? {
                chainId: "0xc4",
                chainName: "X Layer Mainnet",
                nativeCurrency: { name: "OKB", symbol: "OKB", decimals: 18 },
                rpcUrls: ["https://rpc.xlayer.tech"],
                blockExplorerUrls: ["https://www.oklink.com/x-layer"],
              }
            : {
                chainId: "0x7a0",
                chainName: "X Layer Testnet",
                nativeCurrency: { name: "OKB", symbol: "OKB", decimals: 18 },
                rpcUrls: ["https://testrpc.xlayer.tech"],
                blockExplorerUrls: ["https://www.oklink.com/x-layer-testnet"],
              },
        ],
      });
    } else {
      throw err;
    }
  }
}
