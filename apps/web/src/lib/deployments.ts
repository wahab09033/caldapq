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
    CaldaPQReadinessSBT: `0x${string}` | null;
  };
  demoVault?: {
    vault: `0x${string}`;
    adapter: `0x${string}`;
    createVaultTx: `0x${string}`;
    mlDsaWithdrawTx: `0x${string}`;
    slhDsaFreezeTx: `0x${string}`;
    slhDsaUnfreezeTx: `0x${string}`;
    sbtMintTx?: `0x${string}`;
    sbtLinkTx?: `0x${string}`;
  };
}

export const CALDAPQ_DEPLOYMENTS: Record<196 | 1952, NetworkDeployment> = {
  1952: {
    chainId: 1952,
    networkName: "X Layer Testnet (1952)",
    explorerBase: "https://www.oklink.com/x-layer-testnet",
    status: "TESTNET_DEMO",
    contracts: {
      PQVerifierAdapter: "0xD61d6Be3916faDe0F18A3d9BD2c55F0B546a803c",
      VaultDeployer: "0x97e76133032Eb10CcCd4c995b7bE8eC2Fb827e35",
      AdapterDeployer: "0x5921fF6A402266a1b2021E45554C8b344008B187",
      CaldaPQFactory: "0x327cd117627B1e29FF8a0D3C1628615b69ba22D6",
      CaldaPQRegistry: "0xE46C06DF384FBB294057129d7632492753EF6B42",
      CaldaPQReadinessSBT: "0xb39448123f9959c9823489cA80AE3b06adD1B505",
    },
    demoVault: {
      vault: "0x9D8Ced694EEd9218Bc9948fF21f146DA54a0fe8d",
      adapter: "0x9B5F06F8c93419D95B564d9FD47650aAbA08E7BB",
      createVaultTx:
        "0x95fb7d5a80038bbbcd7791e6a8bcf3a42255f0654f70109e92a4f4b021cebcfe",
      mlDsaWithdrawTx:
        "0x1045b806ced90958201cddd003189207e5a4f39130743890fe52daaec51c1c19",
      slhDsaFreezeTx:
        "0x9ed9e796af888f03135eeccb6e706f898d334dde129e7c941e32e8cded1b3bc9",
      slhDsaUnfreezeTx:
        "0xefbb0568e997e620a55f78eb427b38a8f44e2805d3c6c34dbe3b1ec7321f5798",
      sbtMintTx:
        "0x3e232089d0925abaeffe5f26bd98c4a05ec47de42a2db23928703294936c6d3b",
      sbtLinkTx:
        "0xe9ab3524505f41cf8f18c0dd896c97c615f8770f10593ea6d7cc91fdf06b0e32",
    },
  },
  196: {
    chainId: 196,
    networkName: "X Layer Mainnet (196)",
    explorerBase: "https://www.oklink.com/x-layer",
    status: "UNAUDITED_MAINNET_BETA",
    contracts: {
      PQVerifierAdapter: "0xEf7FBAe4353067C70bC64F9c0e8150bddA77D91d",
      VaultDeployer: "0x01c2082506533aF1F4A93839842aC65B67c6DaBd",
      AdapterDeployer: "0xB19cb9E97BCba3d5d378A8Ef838901a37fA734FD",
      CaldaPQFactory: "0xccCA5b191e45F330334e9043E9a1657A23343C5A",
      CaldaPQRegistry: "0xDA275D7817DD492021B1d285a6B666E89aad6547",
      CaldaPQReadinessSBT: "0xD61d6Be3916faDe0F18A3d9BD2c55F0B546a803c",
    },
    demoVault: {
      vault: "0x2A197cC82b16814642fD26899F49baC54c94B76D",
      adapter: "0x575e7cF57ae3894eFD88E5Bf6CdBc4beCf985B0f",
      createVaultTx:
        "0xfc22b4cc724c62e22b66b3a44fb8eb5916c5742423865fe31454d924363dfa29",
      mlDsaWithdrawTx:
        "0xff6b96b42d23843e8e80bc0007ef139f76b5d616a2fcf6919edf66c4bfc7b47f",
      slhDsaFreezeTx:
        "0x38d0ff7d66b4567b67fc271dc5269e243b9be40eb327fd1e0ac9b24a6fa5dac5",
      slhDsaUnfreezeTx:
        "0xcc6009dd415de25be8915076574f2df6ee4f4a57f92489d9d126bc849a890393",
      sbtMintTx:
        "0x275e06408f4db531d4653cd724a6891254f30f3feb608ed1c83d17ed7a955c7a",
      sbtLinkTx:
        "0xcd699d744f3c50895dc44397f9327157ebc9d3eb39742a125e327a0f7dc97667",
    },
  },
};
