export interface NetworkDeployment {
  chainId: 196 | 1952;
  networkName: string;
  explorerBase: string;
  status: "TESTNET_DEMO" | "UNAUDITED_MAINNET_BETA" | "NOT_DEPLOYED_YET";
  contracts: {
    PQVerifierAdapter: `0x${string}` | null;
    VaultDeployer: `0x${string}` | null;
    AdapterDeployer: `0x${string}` | null;
    CaldaPQFactory: `0x${string}` | null;
    CaldaPQRegistry: `0x${string}` | null;
  };
  demoVault?: {
    vault: `0x${string}`;
    adapter: `0x${string}`;
    createVaultTx: `0x${string}`;
    mlDsaWithdrawTx: `0x${string}`;
    slhDsaFreezeTx: `0x${string}`;
    slhDsaUnfreezeTx: `0x${string}`;
  };
}

export const CALDAPQ_DEPLOYMENTS: Record<196 | 1952, NetworkDeployment> = {
  1952: {
    chainId: 1952,
    networkName: "X Layer Testnet (1952)",
    explorerBase: "https://www.oklink.com/x-layer-testnet",
    status: "TESTNET_DEMO",
    contracts: {
      PQVerifierAdapter: "0xEf7FBAe4353067C70bC64F9c0e8150bddA77D91d",
      VaultDeployer: "0x01c2082506533aF1F4A93839842aC65B67c6DaBd",
      AdapterDeployer: "0xB19cb9E97BCba3d5d378A8Ef838901a37fA734FD",
      CaldaPQFactory: "0xccCA5b191e45F330334e9043E9a1657A23343C5A",
      CaldaPQRegistry: "0xDA275D7817DD492021B1d285a6B666E89aad6547",
    },
    demoVault: {
      vault: "0x29b3a16df96d3CE4c1930536fAD39d52335F6300",
      adapter: "0x505a9833DDb8264D836EaAF3303B5632e1254751",
      createVaultTx:
        "0x57d77b21b62811454f156f7b0a4ea0f56ac162c1db7f1c85e58ebad5582bdd34",
      mlDsaWithdrawTx:
        "0xc97213673e59ac72e4a2683ec9c93072fe24f118234e35ada633d13daf82e3fc",
      slhDsaFreezeTx:
        "0x3d6974214965e2b719a7024ef4317f23f2f71220aa750f00ac8db02c4d4f698e",
      slhDsaUnfreezeTx:
        "0x16cf6d5f0bef4de195a0df7cd253776cc4997f2f1131572e43ab6d3d9fa7976c",
    },
  },
  196: {
    chainId: 196,
    networkName: "X Layer Mainnet (196)",
    explorerBase: "https://www.oklink.com/x-layer",
    status: "NOT_DEPLOYED_YET",
    contracts: {
      PQVerifierAdapter: null,
      VaultDeployer: null,
      AdapterDeployer: null,
      CaldaPQFactory: null,
      CaldaPQRegistry: null,
    },
  },
};
