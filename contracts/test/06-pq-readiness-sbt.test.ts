import { expect } from "chai";
import { ethers } from "hardhat";
import {
  deployCoreFixture,
  loadPQCrypto,
  signMlDsaDigest,
  signSlhDsaDigest,
} from "./helpers";

describe("06 - CaldaPQReadinessSBT (ERC-5192 Dual-PQ Soulbound Token)", function () {
  it("mints with real ML-DSA-65 + SLH-DSA-128s proof, blocks all transfers, and upgrades on matching vault link", async function () {
    const { keys, verifier, registry, vaultAddr } = await deployCoreFixture();
    const pq = await loadPQCrypto();
    const [holder, attacker] = await ethers.getSigners();

    const Sbt = await ethers.getContractFactory("CaldaPQReadinessSBT");
    const sbt = await Sbt.deploy(
      await verifier.getAddress(),
      await registry.getAddress()
    );
    await sbt.waitForDeployment();
    const sbtAddr = await sbt.getAddress();

    // ERC-165, ERC-721, ERC-721 Metadata, ERC-5192 Minimal Soulbound interface checks
    expect(await sbt.supportsInterface("0x01ffc9a7")).to.equal(true);
    expect(await sbt.supportsInterface("0x80ac58cd")).to.equal(true);
    expect(await sbt.supportsInterface("0x5b5e139f")).to.equal(true);
    expect(await sbt.supportsInterface("0xb45a3c0e")).to.equal(true);

    const mlHash = ethers.keccak256(keys.ownerMl.publicKey);
    const slhHash = ethers.keccak256(keys.ownerSlh.publicKey);

    // Client-side hashSbtMintChallenge must match onchain computeMintChallenge byte-for-byte
    const onchainChallenge = await sbt.computeMintChallenge(
      holder.address,
      mlHash,
      slhHash
    );
    const clientChallenge = pq.hashSbtMintChallenge({
      chainId: 196n,
      sbtAddress: sbtAddr,
      holder: holder.address,
      mlDsaPubKeyHash: mlHash,
      slhDsaPubKeyHash: slhHash,
    });
    expect(clientChallenge.digestHex).to.equal(onchainChallenge);

    const mlSig = await signMlDsaDigest(onchainChallenge, keys.ownerMl);
    const slhSig = await signSlhDsaDigest(onchainChallenge, keys.ownerSlh);

    // Red-team: tampered ML-DSA signature must revert
    const badMlSig = new Uint8Array(mlSig);
    badMlSig[0] ^= 0xff;
    await expect(
      sbt.mintWithPQProof(
        keys.ownerMl.publicKey,
        badMlSig,
        keys.ownerSlh.publicKey,
        slhSig
      )
    ).to.be.revertedWithCustomError(sbt, "InvalidMlDsaProof");

    // Red-team: tampered SLH-DSA signature must revert
    const badSlhSig = new Uint8Array(slhSig);
    badSlhSig[0] ^= 0xff;
    await expect(
      sbt.mintWithPQProof(
        keys.ownerMl.publicKey,
        mlSig,
        keys.ownerSlh.publicKey,
        badSlhSig
      )
    ).to.be.revertedWithCustomError(sbt, "InvalidSlhDsaProof");

    // Legitimate dual-PQ mint
    await expect(
      sbt.mintWithPQProof(
        keys.ownerMl.publicKey,
        mlSig,
        keys.ownerSlh.publicKey,
        slhSig
      )
    )
      .to.emit(sbt, "Locked")
      .withArgs(1n)
      .and.to.emit(sbt, "PQReadinessMinted");

    expect(await sbt.totalSupply()).to.equal(1n);
    expect(await sbt.ownerOf(1n)).to.equal(holder.address);
    expect(await sbt.balanceOf(holder.address)).to.equal(1n);
    expect(await sbt.locked(1n)).to.equal(true);

    // Onchain Base64 JSON + SVG metadata verification
    const uriBefore = await sbt.tokenURI(1n);
    expect(uriBefore.startsWith("data:application/json;base64,")).to.equal(true);
    const metaBefore = JSON.parse(
      Buffer.from(uriBefore.slice("data:application/json;base64,".length), "base64").toString("utf8")
    );
    expect(metaBefore.name).to.equal("CaldaPQ Quantum-Ready SBT #1");
    expect(metaBefore.image.startsWith("data:image/svg+xml;base64,")).to.equal(true);
    const svgBefore = Buffer.from(
      metaBefore.image.slice("data:image/svg+xml;base64,".length),
      "base64"
    ).toString("utf8");
    expect(svgBefore).to.include("DUAL-PQ KEY VERIFIED");

    // Red-team: duplicate mint by same holder must revert
    await expect(
      sbt.mintWithPQProof(
        keys.ownerMl.publicKey,
        mlSig,
        keys.ownerSlh.publicKey,
        slhSig
      )
    ).to.be.revertedWithCustomError(sbt, "AlreadyMinted");

    // Red-team: sybil reuse of same PQ keys by a different wallet must revert
    const attackerChallenge = await sbt.computeMintChallenge(
      attacker.address,
      mlHash,
      slhHash
    );
    const attMlSig = await signMlDsaDigest(attackerChallenge, keys.ownerMl);
    const attSlhSig = await signSlhDsaDigest(attackerChallenge, keys.ownerSlh);
    await expect(
      sbt
        .connect(attacker)
        .mintWithPQProof(
          keys.ownerMl.publicKey,
          attMlSig,
          keys.ownerSlh.publicKey,
          attSlhSig
        )
    ).to.be.revertedWithCustomError(sbt, "PQKeyAlreadyClaimed");

    // Red-team: all ERC-721 transfer and approval paths must revert (ERC-5192)
    await expect(
      sbt.transferFrom(holder.address, attacker.address, 1n)
    ).to.be.revertedWithCustomError(sbt, "SoulboundTokenNonTransferable");
    await expect(
      sbt["safeTransferFrom(address,address,uint256)"](
        holder.address,
        attacker.address,
        1n
      )
    ).to.be.revertedWithCustomError(sbt, "SoulboundTokenNonTransferable");
    await expect(
      sbt.approve(attacker.address, 1n)
    ).to.be.revertedWithCustomError(sbt, "SoulboundTokenNonTransferable");
    await expect(
      sbt.setApprovalForAll(attacker.address, true)
    ).to.be.revertedWithCustomError(sbt, "SoulboundTokenNonTransferable");

    // Red-team: linking an unregistered address must revert
    await expect(
      sbt.linkVerifiedVault(attacker.address)
    ).to.be.revertedWithCustomError(sbt, "VaultNotRegistered");

    // Attacker mints with distinct keys and attempts to link holder's vault -> VaultKeyMismatch
    const nextMlHash = ethers.keccak256(keys.nextMl.publicKey);
    const nextSlhHash = ethers.keccak256(keys.nextSlh.publicKey);
    const nextChallenge = await sbt.computeMintChallenge(
      attacker.address,
      nextMlHash,
      nextSlhHash
    );
    const nextMlSig = await signMlDsaDigest(nextChallenge, keys.nextMl);
    const nextSlhSig = await signSlhDsaDigest(nextChallenge, keys.nextSlh);
    await sbt
      .connect(attacker)
      .mintWithPQProof(
        keys.nextMl.publicKey,
        nextMlSig,
        keys.nextSlh.publicKey,
        nextSlhSig
      );
    await expect(
      sbt.connect(attacker).linkVerifiedVault(vaultAddr)
    ).to.be.revertedWithCustomError(sbt, "VaultKeyMismatch");

    // Holder links their matching immutable CaldaPQVault -> upgrades to IMMUTABLE_VAULT_GUARDIAN
    await expect(sbt.linkVerifiedVault(vaultAddr))
      .to.emit(sbt, "PQReadinessVaultLinked")
      .withArgs(1n, holder.address, vaultAddr);

    const [tid, rec] = await sbt.getHolderRecord(holder.address);
    expect(tid).to.equal(1n);
    expect(rec.linkedVault).to.equal(vaultAddr);
    expect(rec.tier).to.equal(2n); // IMMUTABLE_VAULT_GUARDIAN

    const uriAfter = await sbt.tokenURI(1n);
    const metaAfter = JSON.parse(
      Buffer.from(uriAfter.slice("data:application/json;base64,".length), "base64").toString("utf8")
    );
    const svgAfter = Buffer.from(
      metaAfter.image.slice("data:image/svg+xml;base64,".length),
      "base64"
    ).toString("utf8");
    expect(svgAfter).to.include("IMMUTABLE VAULT GUARDIAN");

    // Cannot link twice
    await expect(sbt.linkVerifiedVault(vaultAddr)).to.be.revertedWithCustomError(
      sbt,
      "AlreadyUpgraded"
    );

    // Attacker cannot link holder's already-linked vault even via linkVerifiedVaultWithProof
    const stealCh = await sbt.computeVaultLinkChallenge(
      attacker.address,
      vaultAddr,
      mlHash,
      slhHash
    );
    const stealMl = await signMlDsaDigest(stealCh, keys.ownerMl);
    const stealSlh = await signSlhDsaDigest(stealCh, keys.ownerSlh);
    await expect(
      sbt
        .connect(attacker)
        .linkVerifiedVaultWithProof(
          vaultAddr,
          keys.ownerMl.publicKey,
          stealMl,
          keys.ownerSlh.publicKey,
          stealSlh
        )
    ).to.be.revertedWithCustomError(sbt, "VaultAlreadyLinked");
  });

  it("upgrades an SBT minted with older PQ keys to a newly deployed vault via linkVerifiedVaultWithProof", async function () {
    const { keys, verifier, registry, vaultAddr } = await deployCoreFixture();
    const [, user] = await ethers.getSigners();

    const Sbt = await ethers.getContractFactory("CaldaPQReadinessSBT");
    const sbt = await Sbt.deploy(
      await verifier.getAddress(),
      await registry.getAddress()
    );
    await sbt.waitForDeployment();

    // User mints SBT with Keypair A (nextMl + nextSlh), while deployed vaultAddr uses Keypair B (ownerMl + ownerSlh)
    const oldMlHash = ethers.keccak256(keys.nextMl.publicKey);
    const oldSlhHash = ethers.keccak256(keys.nextSlh.publicKey);
    const mintCh = await sbt.computeMintChallenge(user.address, oldMlHash, oldSlhHash);
    const mintMlSig = await signMlDsaDigest(mintCh, keys.nextMl);
    const mintSlhSig = await signSlhDsaDigest(mintCh, keys.nextSlh);
    await sbt
      .connect(user)
      .mintWithPQProof(
        keys.nextMl.publicKey,
        mintMlSig,
        keys.nextSlh.publicKey,
        mintSlhSig
      );

    // Plain linkVerifiedVault reverts with VaultKeyMismatch because SBT has Keypair A and vault has Keypair B
    await expect(sbt.connect(user).linkVerifiedVault(vaultAddr)).to.be.revertedWithCustomError(
      sbt,
      "VaultKeyMismatch"
    );

    // Compute Dual-PQ link challenge bound to (user, vaultAddr, vault's Keypair B)
    const newMlHash = ethers.keccak256(keys.ownerMl.publicKey);
    const newSlhHash = ethers.keccak256(keys.ownerSlh.publicKey);
    const linkCh = await sbt.computeVaultLinkChallenge(
      user.address,
      vaultAddr,
      newMlHash,
      newSlhHash
    );
    const linkMlSig = await signMlDsaDigest(linkCh, keys.ownerMl);
    const linkSlhSig = await signSlhDsaDigest(linkCh, keys.ownerSlh);

    // Tampered ML sig must revert
    const badMl = new Uint8Array(linkMlSig);
    badMl[0] ^= 0xff;
    await expect(
      sbt
        .connect(user)
        .linkVerifiedVaultWithProof(
          vaultAddr,
          keys.ownerMl.publicKey,
          badMl,
          keys.ownerSlh.publicKey,
          linkSlhSig
        )
    ).to.be.revertedWithCustomError(sbt, "InvalidMlDsaProof");

    // Genuine Dual-PQ proof re-binds SBT to Keypair B and upgrades to IMMUTABLE_VAULT_GUARDIAN!
    await expect(
      sbt
        .connect(user)
        .linkVerifiedVaultWithProof(
          vaultAddr,
          keys.ownerMl.publicKey,
          linkMlSig,
          keys.ownerSlh.publicKey,
          linkSlhSig
        )
    )
      .to.emit(sbt, "PQReadinessVaultLinked")
      .withArgs(1n, user.address, vaultAddr);

    const [tid, rec] = await sbt.getHolderRecord(user.address);
    expect(tid).to.equal(1n);
    expect(rec.linkedVault).to.equal(vaultAddr);
    expect(rec.mlDsaPubKeyHash).to.equal(newMlHash);
    expect(rec.slhDsaPubKey).to.equal(keys.ownerSlh.publicKeyHex);
    expect(rec.tier).to.equal(2n);
  });
});
