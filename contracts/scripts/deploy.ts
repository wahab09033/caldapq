import { ethers, network } from "hardhat";
import fs from "node:fs";
import path from "node:path";

async function main() {
  const [deployer] = await ethers.getSigners();
  if (!deployer) {
    throw new Error(
      "No deployer signer configured. Set CALDAPQ_DEPLOYER_KEY in environment before deploying."
    );
  }

  const net = await ethers.provider.getNetwork();
  const balance = await ethers.provider.getBalance(deployer.address);
  console.log(`Deploying CaldaPQ on ${network.name} (chainId=${net.chainId})`);
  console.log(`Deployer: ${deployer.address} (balance=${ethers.formatEther(balance)} OKB)`);

  const Verifier = await ethers.getContractFactory("PQVerifierAdapter");
  const verifier = await Verifier.deploy();
  await verifier.waitForDeployment();
  const verifierAddress = await verifier.getAddress();

  const VDeployer = await ethers.getContractFactory("VaultDeployer");
  const vDeployer = await VDeployer.deploy();
  await vDeployer.waitForDeployment();
  const vDeployerAddress = await vDeployer.getAddress();

  const ADeployer = await ethers.getContractFactory("AdapterDeployer");
  const aDeployer = await ADeployer.deploy();
  await aDeployer.waitForDeployment();
  const aDeployerAddress = await aDeployer.getAddress();

  const Factory = await ethers.getContractFactory("CaldaPQFactory");
  const factory = await Factory.deploy(verifierAddress, vDeployerAddress, aDeployerAddress);
  await factory.waitForDeployment();
  const factoryAddress = await factory.getAddress();
  const registryAddress = await factory.registry();

  const Sbt = await ethers.getContractFactory("CaldaPQReadinessSBT");
  const sbt = await Sbt.deploy(verifierAddress, registryAddress);
  await sbt.waitForDeployment();
  const sbtAddress = await sbt.getAddress();

  const deployment = {
    network: network.name,
    chainId: Number(net.chainId),
    status: Number(net.chainId) === 196 ? "UNAUDITED_MAINNET_BETA" : "TESTNET_DEMO",
    deployedAt: new Date().toISOString(),
    deployer: deployer.address,
    contracts: {
      PQVerifierAdapter: verifierAddress,
      VaultDeployer: vDeployerAddress,
      AdapterDeployer: aDeployerAddress,
      CaldaPQFactory: factoryAddress,
      CaldaPQRegistry: registryAddress,
      CaldaPQReadinessSBT: sbtAddress,
    },
    precompiles: {
      mlDsa65: "0x786C617965720000000000000000000000000100",
      slhDsaSha2_128s: "0x786C617965720000000000000000000000000101",
    },
  };

  const outDir = path.resolve(__dirname, "..", "deployments");
  fs.mkdirSync(outDir, { recursive: true });
  const outPath = path.join(outDir, `${network.name}-${net.chainId}.json`);
  fs.writeFileSync(outPath, JSON.stringify(deployment, null, 2));

  console.log("Deployment complete:", JSON.stringify(deployment, null, 2));
  console.log(`Saved deployment manifest to ${outPath}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
