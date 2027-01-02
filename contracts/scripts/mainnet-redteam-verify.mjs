import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  Contract,
  Interface,
  JsonRpcProvider,
  getBytes,
  hexlify,
  id,
  keccak256,
  parseEther,
  randomBytes,
} from "ethers";
import * as mlDsa from "xlayer-pqc/ml-dsa";
import * as slhDsa from "xlayer-pqc/slh-dsa";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..", "..");

function assert(cond, msg) {
  if (!cond) throw new Error(`ASSERTION FAILED: ${msg}`);
}

async function expectCustomError(promise, iface, expectedName, label) {
  try {
    await promise;
    throw new Error(`Expected revert ${expectedName} for "${label}", but call succeeded!`);
  } catch (err) {
    const raw = err?.data || err?.info?.error?.data;
    if (typeof raw === "string" && raw.startsWith("0x") && raw.length >= 10) {
      const parsed = iface.parseError(raw);
      if (parsed?.name === expectedName) {
        console.log(`  [PASS] ${label} -> reverted cleanly with ${parsed.name}()`);
        return;
      }
      throw new Error(
        `${label}: expected ${expectedName}, got ${parsed?.name || raw}`
      );
    }
    throw new Error(`${label}: unexpected error without custom error data: ${err?.message}`);
  }
}

async function main() {
  const manifest = JSON.parse(
    fs.readFileSync(path.join(rootDir, "contracts/deployments/xlayerMainnet-196.json"), "utf8")
  );
  const provider = new JsonRpcProvider("https://rpc.xlayer.tech", 196);

  // Extract exported ABI arrays directly from apps/web/src/lib/onchainActions.ts
  const tsSrc = fs.readFileSync(
    path.join(rootDir, "apps/web/src/lib/onchainActions.ts"),
    "utf8"
  );
  const extractStrings = (constName) => {
    const m = tsSrc.match(new RegExp(`export const ${constName} = \\[([\\s\\S]*?)\\];`));
    assert(m, `Could not find ${constName} in onchainActions.ts`);
    return [...m[1].matchAll(/"([^"]+)"/g)].map((x) => x[1]);
  };

  const uiFactoryAbi = extractStrings("FACTORY_ABI");
  const uiSbtAbi = extractStrings("SBT_ABI");
  const uiVaultAbi = extractStrings("VAULT_ABI");

  const realFactoryArt = JSON.parse(
    fs.readFileSync(
      path.join(rootDir, "contracts/artifacts/contracts/CaldaPQFactory.sol/CaldaPQFactory.json"),
      "utf8"
    )
  );
  const realSbtArt = JSON.parse(
    fs.readFileSync(
      path.join(
        rootDir,
        "contracts/artifacts/contracts/CaldaPQReadinessSBT.sol/CaldaPQReadinessSBT.json"
      ),
      "utf8"
    )
  );
  const realVaultArt = JSON.parse(
    fs.readFileSync(
      path.join(rootDir, "contracts/artifacts/contracts/CaldaPQVault.sol/CaldaPQVault.json"),
      "utf8"
    )
  );
  const realRegArt = JSON.parse(
    fs.readFileSync(
      path.join(rootDir, "contracts/artifacts/contracts/CaldaPQRegistry.sol/CaldaPQRegistry.json"),
      "utf8"
    )
  );

  // 1. STRICT ABI SELECTOR PARITY CHECK (UI ABI vs Compiled Solidity Artifacts)
  console.log("=== PART 1: FRONTEND <-> SOLIDITY ABI SELECTOR PARITY ===");
  const checkParity = (label, uiAbi, realAbi) => {
    const uiIface = new Interface(uiAbi);
    const realIface = new Interface(realAbi);
    let checked = 0;
    for (const frag of uiIface.fragments) {
      if (frag.type === "function") {
        const realFn = realIface.getFunction(frag.name);
        assert(realFn, `${label}: function ${frag.name} missing in compiled artifact`);
        assert(
          frag.selector === realFn.selector,
          `${label}: selector mismatch for ${frag.name}: UI=${frag.selector} vs Solidity=${realFn.selector}`
        );
        checked++;
      } else if (frag.type === "event") {
        const realEv = realIface.getEvent(frag.name);
        assert(realEv, `${label}: event ${frag.name} missing in compiled artifact`);
        assert(
          frag.topicHash === realEv.topicHash,
          `${label}: event topic mismatch for ${frag.name}`
        );
        checked++;
      }
    }
    console.log(`  [PASS] ${label}: ${checked}/${checked} selectors & topics match 100%`);
  };

  checkParity("CaldaPQFactory", uiFactoryAbi, realFactoryArt.abi);
  checkParity("CaldaPQReadinessSBT", uiSbtAbi, realSbtArt.abi);
  checkParity("CaldaPQVault", uiVaultAbi, realVaultArt.abi);

  // 2. LIVE X LAYER MAINNET (196) ADVERSARIAL RED-TEAM SUITE
  console.log("\n=== PART 2: LIVE X LAYER MAINNET (196) 13-VECTOR RED-TEAM ===");
  const factory = new Contract(manifest.contracts.CaldaPQFactory, uiFactoryAbi, provider);
  const sbt = new Contract(manifest.contracts.CaldaPQReadinessSBT, realSbtArt.abi, provider);
  const sbtUi = new Contract(manifest.contracts.CaldaPQReadinessSBT, uiSbtAbi, provider);
  const vault = new Contract(manifest.demoVault.vault, uiVaultAbi, provider);
  const registry = new Contract(manifest.contracts.CaldaPQRegistry, realRegArt.abi, provider);

  const fullFactoryIface = new Interface([...realFactoryArt.abi, ...realVaultArt.abi]);
  const fullSbtIface = new Interface(realSbtArt.abi);
  const fullVaultIface = new Interface(realVaultArt.abi);
  const fullRegIface = new Interface(realRegArt.abi);

  const ml = mlDsa.generate();
  const slh = slhDsa.generate();
  const mlHash = keccak256(ml.publicKey);
  const slhPub = hexlify(slh.publicKey);
  const initSalt = hexlify(randomBytes(32));
  const initDigest = await factory.computeInitDigest(mlHash, slhPub, initSalt);
  const digestBytes = getBytes(initDigest);
  const mlSig = mlDsa.sign(ml.secretKey, digestBytes);
  const slhSig = slhDsa.sign(slh.secretKey, digestBytes);

  const validCreateParams = {
    mlDsaPubKey: ml.publicKey,
    slhDsaPubKey: slhPub,
    initSalt,
    mlDsaProofSig: mlSig,
    slhDsaProofSig: slhSig,
    nativePolicy: {
      enabled: true,
      dualApprovalThreshold: parseEther("2.0"),
      perTxLimit: parseEther("10.0"),
      periodLimit: parseEther("20.0"),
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

  // Vector 1: Tampered ML-DSA proof on Mainnet createVault
  const badMlSig = new Uint8Array(mlSig);
  badMlSig[0] ^= 0xff;
  await expectCustomError(
    factory.createVault.staticCall({ ...validCreateParams, mlDsaProofSig: badMlSig }),
    fullFactoryIface,
    "InvalidInitialMlDsaCredential",
    "V1: Factory rejects forged ML-DSA proof on Mainnet"
  );

  // Vector 2: Tampered SLH-DSA proof on Mainnet createVault
  const badSlhSig = new Uint8Array(slhSig);
  badSlhSig[0] ^= 0xff;
  await expectCustomError(
    factory.createVault.staticCall({ ...validCreateParams, slhDsaProofSig: badSlhSig }),
    fullFactoryIface,
    "InvalidInitialSlhDsaCredential",
    "V2: Factory rejects forged SLH-DSA proof on Mainnet"
  );

  // Vector 3: Invalid spending policy ordering
  await expectCustomError(
    factory.createVault.staticCall({
      ...validCreateParams,
      nativePolicy: {
        ...validCreateParams.nativePolicy,
        dualApprovalThreshold: parseEther("15.0"),
        perTxLimit: parseEther("10.0"),
      },
    }),
    fullFactoryIface,
    "InvalidAssetPolicy",
    "V3: Factory rejects invalid policy ordering on Mainnet"
  );

  // Vector 4: Valid frontend-ABI createVault simulation on Mainnet 196
  const simCreate = await factory.createVault.staticCall(validCreateParams);
  assert(simCreate[0] && simCreate[0].startsWith("0x"), "Missing predicted vault");
  console.log(
    `  [PASS] V4: Frontend FACTORY_ABI createVault.staticCall PASSED on Chain 196 -> ${simCreate[0]} (id=${simCreate[2]})`
  );

  // Vector 5: Soulbound transfer & approval blocks on SBT #1
  const holder1 = manifest.deployer;
  const attacker = "0x1111111111111111111111111111111111111111";
  await expectCustomError(
    sbt.transferFrom.staticCall(holder1, attacker, 1, { from: holder1 }),
    fullSbtIface,
    "SoulboundTokenNonTransferable",
    "V5a: SBT #1 blocks transferFrom on Mainnet"
  );
  await expectCustomError(
    sbt.approve.staticCall(attacker, 1, { from: holder1 }),
    fullSbtIface,
    "SoulboundTokenNonTransferable",
    "V5b: SBT #1 blocks approve on Mainnet"
  );

  // Vector 6: Duplicate SBT mint by deployer who holds SBT #1
  const sbtCh1 = await sbtUi.computeMintChallenge(holder1, mlHash, keccak256(slh.publicKey));
  const sbtMl1 = mlDsa.sign(ml.secretKey, getBytes(sbtCh1));
  const sbtSlh1 = slhDsa.sign(slh.secretKey, getBytes(sbtCh1));
  await expectCustomError(
    sbtUi.mintWithPQProof.staticCall(ml.publicKey, sbtMl1, slh.publicKey, sbtSlh1, {
      from: holder1,
    }),
    fullSbtIface,
    "AlreadyMinted",
    "V6: SBT rejects duplicate mint for existing holder on Mainnet"
  );

  // Vector 7: Forged ML-DSA sig on SBT mint
  const sbtChAtt = await sbtUi.computeMintChallenge(attacker, mlHash, keccak256(slh.publicKey));
  const sbtMlAtt = mlDsa.sign(ml.secretKey, getBytes(sbtChAtt));
  const sbtSlhAtt = slhDsa.sign(slh.secretKey, getBytes(sbtChAtt));
  const badSbtMl = new Uint8Array(sbtMlAtt);
  badSbtMl[1] ^= 0xff;
  await expectCustomError(
    sbtUi.mintWithPQProof.staticCall(ml.publicKey, badSbtMl, slh.publicKey, sbtSlhAtt, {
      from: attacker,
    }),
    fullSbtIface,
    "InvalidMlDsaProof",
    "V7: SBT rejects forged ML-DSA proof on Mainnet"
  );

  // Vector 8: Valid frontend-ABI SBT mint simulation on Mainnet 196
  const simSbtId = await sbtUi.mintWithPQProof.staticCall(
    ml.publicKey,
    sbtMlAtt,
    slh.publicKey,
    sbtSlhAtt,
    { from: attacker }
  );
  assert(simSbtId >= 2n, `Expected tokenId >= 2, got ${simSbtId}`);
  console.log(`  [PASS] V8: Frontend SBT_ABI mintWithPQProof.staticCall PASSED on Chain 196 -> tokenId=${simSbtId}`);

  // Vector 9: Wrong ML-DSA key attempting withdrawal from live Mainnet Vault #1
  const block = await provider.getBlock("latest");
  const now = BigInt(block.timestamp);
  await expectCustomError(
    vault.withdrawNative.staticCall(
      attacker,
      parseEther("0.0001"),
      now - 60n,
      now + 3600n,
      ml.publicKey,
      mlSig,
      "0x",
      { from: attacker }
    ),
    fullVaultIface,
    "InvalidMlDsaKeyHash",
    "V9: Live Mainnet Vault #1 rejects unauthorized ML-DSA key on withdrawNative"
  );

  // Vector 10: Forged SLH-DSA sig attempting emergencyFreeze on live Mainnet Vault #1
  await expectCustomError(
    vault.emergencyFreeze.staticCall(id("attack"), now - 60n, now + 3600n, slhSig, {
      from: attacker,
    }),
    fullVaultIface,
    "InvalidSlhDsaSignature",
    "V10: Live Mainnet Vault #1 rejects forged SLH-DSA emergencyFreeze"
  );

  // Vector 11: Unfreeze while Vault #1 is ACTIVE
  await expectCustomError(
    vault.unfreeze.staticCall(
      "0x0000000000000000000000000000000000000000000000000000000000000000",
      now - 60n,
      now + 3600n,
      slhSig,
      { from: attacker }
    ),
    fullVaultIface,
    "VaultNotFrozen",
    "V11: Live Mainnet Vault #1 rejects unfreeze while ACTIVE"
  );

  // Vector 12: Unauthorized registerVault call on live Mainnet Registry
  await expectCustomError(
    registry.registerVault.staticCall(attacker, mlHash, slhPub, 1, { from: attacker }),
    fullRegIface,
    "UnauthorizedFactory",
    "V12: Live Mainnet Registry rejects non-factory registerVault"
  );

  // Vector 13: Verify Vault #1 Registry status + SBT #1 linkedVault onchain
  const isReg = await registry.isRegisteredVault(manifest.demoVault.vault);
  const expectedSbtVault = manifest.demoVault.sbtLinkedVault || manifest.demoVault.vault;
  const [, sbtRec] = await sbtUi.getHolderRecord(holder1);
  assert(isReg === true, "Vault #1 must be registered in Mainnet Registry");
  assert(
    sbtRec.linkedVault.toLowerCase() === expectedSbtVault.toLowerCase() &&
      Number(sbtRec.tier) === 2,
    "SBT #1 must be upgraded to IMMUTABLE_VAULT_GUARDIAN linked to verified vault"
  );
  console.log(
    `  [PASS] V13: Live Mainnet Registry & SBT #1 IMMUTABLE_VAULT_GUARDIAN state verified 100%`
  );

  // Vector 14: Live Mainnet Vault #1 guardian config reads via UI VAULT_ABI
  const [gEnabled, gThresh, gDelay, gChallenge, gWindow, gList] = await Promise.all([
    vault.guardiansEnabled(),
    vault.guardianThreshold(),
    vault.recoveryDelay(),
    vault.challengePeriod(),
    vault.executionWindow(),
    vault.getGuardians(),
  ]);
  assert(typeof gEnabled === "boolean", "guardiansEnabled must return bool");
  assert(BigInt(gDelay) >= 3600n && BigInt(gChallenge) >= 1800n && BigInt(gWindow) >= 3600n, "Bounds must be valid");
  console.log(
    `  [PASS] V14: Live Mainnet Vault #1 guardian views verified (enabled=${gEnabled}, threshold=${gThresh}, count=${gList.length}, delay=${gDelay}s)`
  );

  // Vector 15: changeGuardianConfig adversarial checks via UI VAULT_ABI
  const g1 = slhDsa.generate();
  const g2 = slhDsa.generate();
  const g3 = slhDsa.generate();
  const guardianInputs = [
    { guardian: "0x1111111111111111111111111111111111111111", slhDsaPubKey: hexlify(g1.publicKey) },
    { guardian: "0x2222222222222222222222222222222222222222", slhDsaPubKey: hexlify(g2.publicKey) },
    { guardian: "0x3333333333333333333333333333333333333333", slhDsaPubKey: hexlify(g3.publicKey) },
  ];
  await expectCustomError(
    vault.changeGuardianConfig.staticCall(
      true,
      2,
      guardianInputs,
      600n, // invalid delay < 1h
      1800n,
      3600n,
      now - 60n,
      now + 3600n,
      ml.publicKey,
      mlSig,
      slhSig,
      { from: attacker }
    ),
    fullVaultIface,
    "InvalidRecoveryBounds",
    "V15a: Live Mainnet Vault #1 rejects invalid recoveryDelay (<1h) on changeGuardianConfig"
  );
  await expectCustomError(
    vault.changeGuardianConfig.staticCall(
      true,
      2,
      guardianInputs,
      72n * 3600n,
      24n * 3600n,
      72n * 3600n,
      now - 60n,
      now + 3600n,
      ml.publicKey,
      mlSig,
      slhSig,
      { from: attacker }
    ),
    fullVaultIface,
    "InvalidMlDsaKeyHash",
    "V15b: Live Mainnet Vault #1 rejects unauthorized ML-DSA key on changeGuardianConfig"
  );

  // Vector 16: Factory createVault with 2-of-3 PQ Guardians enabled passes staticCall on Chain 196
  const simGuarded = await factory.createVault.staticCall({
    ...validCreateParams,
    enableGuardians: true,
    guardianThreshold: 2,
    guardians: guardianInputs,
    recoveryDelay: 72n * 3600n,
    challengePeriod: 24n * 3600n,
    executionWindow: 72n * 3600n,
  });
  assert(simGuarded[0] && simGuarded[0].startsWith("0x"), "Missing predicted guarded vault");
  console.log(
    `  [PASS] V16: Frontend FACTORY_ABI createVault with 2-of-3 PQ Guardians PASSED on Chain 196 -> ${simGuarded[0]}`
  );

  console.log("\nALL 16 LIVE X LAYER MAINNET (196) RED-TEAM & ABI PARITY CHECKS PASSED!");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
