import { formatEther, getAddress } from "ethers";

export interface ConnectedGasWallet {
  address: string;
  chainId: number;
  balanceOkb: string;
  providerLabel: string;
}

declare global {
  interface Window {
    okxwallet?: any;
    ethereum?: any;
  }
}

export function getInjectedProvider(): { provider: any; label: string } | null {
  if (typeof window === "undefined") return null;
  if (window.okxwallet) {
    return { provider: window.okxwallet, label: "OKX Wallet" };
  }
  if (window.ethereum) {
    if (window.ethereum.isOkxWallet) {
      return { provider: window.ethereum, label: "OKX Wallet" };
    }
    if (window.ethereum.isMetaMask) {
      return { provider: window.ethereum, label: "MetaMask" };
    }
    return { provider: window.ethereum, label: "EVM Wallet" };
  }
  return null;
}

export async function connectGasPayerWallet(): Promise<ConnectedGasWallet> {
  const detected = getInjectedProvider();
  if (!detected) {
    throw new Error(
      "No EVM wallet detected. Install OKX Wallet to pay X Layer gas fees (PQ signing and 4D scanning still work offline in-browser)."
    );
  }
  const accounts: string[] = await detected.provider.request({
    method: "eth_requestAccounts",
  });
  if (!accounts || accounts.length === 0) {
    throw new Error("Wallet connection rejected.");
  }
  const address = getAddress(accounts[0]!);
  const chainIdHex: string = await detected.provider
    .request({ method: "eth_chainId" })
    .catch(() => "0xc4");
  const chainId = Number(BigInt(chainIdHex || "0xc4"));
  const balHex: string = await detected.provider
    .request({ method: "eth_getBalance", params: [address, "latest"] })
    .catch(() => "0x0");
  return {
    address,
    chainId,
    balanceOkb: Number(formatEther(BigInt(balHex || "0x0"))).toFixed(4),
    providerLabel: detected.label,
  };
}

/**
 * Non-intrusive check for an already-authorized wallet account using eth_accounts.
 * Never triggers a wallet connection popup. Resilient to wallet proxy eth_getBalance faults.
 */
export async function getAlreadyConnectedWallet(): Promise<ConnectedGasWallet | null> {
  const detected = getInjectedProvider();
  if (!detected) return null;
  try {
    const accounts: string[] = await detected.provider.request({
      method: "eth_accounts",
    });
    if (!accounts || accounts.length === 0) return null;
    const address = getAddress(accounts[0]!);
    const chainIdHex: string = await detected.provider
      .request({ method: "eth_chainId" })
      .catch(() => "0xc4");
    const chainId = Number(BigInt(chainIdHex || "0xc4"));
    const balHex: string = await detected.provider
      .request({ method: "eth_getBalance", params: [address, "latest"] })
      .catch(() => "0x0");
    return {
      address,
      chainId,
      balanceOkb: Number(formatEther(BigInt(balHex || "0x0"))).toFixed(4),
      providerLabel: detected.label,
    };
  } catch {
    return null;
  }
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
    throw new Error("Connect OKX Wallet (or an EVM wallet) first to switch X Layer networks.");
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
