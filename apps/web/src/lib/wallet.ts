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
    return { provider: window.ethereum, label: "EVM Wallet" };
  }
  return null;
}

export async function connectGasPayerWallet(): Promise<ConnectedGasWallet> {
  const detected = getInjectedProvider();
  if (!detected) {
    throw new Error(
      "No EVM wallet detected. Install OKX Wallet to pay X Layer gas fees (PQ signing still works offline in-browser)."
    );
  }
  const accounts: string[] = await detected.provider.request({
    method: "eth_requestAccounts",
  });
  if (!accounts || accounts.length === 0) {
    throw new Error("Wallet connection rejected.");
  }
  const address = getAddress(accounts[0]!);
  const chainIdHex: string = await detected.provider.request({
    method: "eth_chainId",
  });
  const chainId = Number(BigInt(chainIdHex));
  const balHex: string = await detected.provider.request({
    method: "eth_getBalance",
    params: [address, "latest"],
  });
  return {
    address,
    chainId,
    balanceOkb: Number(formatEther(BigInt(balHex))).toFixed(4),
    providerLabel: detected.label,
  };
}

export async function switchToXLayerNetwork(targetChainId: 196 | 1952): Promise<void> {
  const detected = getInjectedProvider();
  if (!detected) {
    throw new Error("Connect OKX Wallet first to switch X Layer networks.");
  }
  const hexChainId = targetChainId === 196 ? "0xc4" : "0x7a0";
  try {
    await detected.provider.request({
      method: "wallet_switchEthereumChain",
      params: [{ chainId: hexChainId }],
    });
  } catch (err: any) {
    if (err?.code === 4902) {
      await detected.provider.request({
        method: "wallet_addEthereumChain",
        params: [
          targetChainId === 196
            ? {
                chainId: "0xc4",
                chainName: "X Layer Mainnet",
                nativeCurrency: { name: "OKB", symbol: "OKB", decimals: 18 },
                rpcUrls: ["https://rpc.xlayer.tech"],
                blockExplorerUrls: ["https://www.oklink.com/xlayer"],
              }
            : {
                chainId: "0x7a0",
                chainName: "X Layer Testnet",
                nativeCurrency: { name: "OKB", symbol: "OKB", decimals: 18 },
                rpcUrls: ["https://testrpc.xlayer.tech"],
                blockExplorerUrls: ["https://www.oklink.com/xlayer-test"],
              },
        ],
      });
    } else {
      throw err;
    }
  }
}
