# CaldaPQ Demo Script (Under 3 Minutes)

Target Audience: **X Layer x Pump.fun: Post-Quantum Season Judges**
Core Thesis: CaldaPQ turns X Layer's native FIPS 204 (`0x786C...0100`) and FIPS 205 (`0x786C...0101`) precompiles into end-to-end post-quantum security infrastructure: 4D Exposure Intelligence, Non-Upgradeable Dual-PQ Vaults, Independent Recovery, and Selector-Scoped Ownable Protocol Protection.

---

## 0:00 - 0:25 | Landing Page & Problem Framing
1. Open `/` (`CaldaPQ` Landing Page).
2. Show the live 6-chapter showcase and point out the verified live Chain 196 gas numbers (`ML-DSA-65: 9,006 gas`, `SLH-DSA-128s: 30,000 gas`).
3. Paste a real live X Layer Mainnet contract address (for example `USDT0` `0x779Ded0c9e1022225f8E0630b35a9b54bE713736` or `WOKB`) into the hero scanner capsule and click **Scan Address ->**.

## 0:25 - 1:00 | Live 4D Quantum Exposure Scanner (`/app?tab=scanner`)
1. Show the live Chain 196 scan result with explicit block height, 4 separate dimensions (`Public-Key Exposure`, `Authorization Weakness`, `Asset Exposure`, `PQ Protection Scale`), and distinct 5-tier severity colors.
2. Highlight the `coverage` ledger (`checksAttempted`, `checksCompleted`, `checksUnsupported`, `checksFailed`) and reproducible `EvidenceRecord` list.
3. Point out CaldaPQ's honesty principle: unsupported proxy or custom governance patterns are explicitly labeled `UNKNOWN`, never silently converted to safe.

## 1:00 - 1:55 | Client PQ Key Lifecycle & Live Chain 196 Precompile Proof (`/app?tab=vaults`)
1. Open **Vault Management -> Create & Key Lifecycle**.
2. Click **Generate Independent PQ Keys**: real `@noble/post-quantum` ML-DSA-65 (`1,952B` public key stored as 1-slot `keccak256` hash) and SLH-DSA-SHA2-128s (`32B` cold reserve public key) are generated in browser RAM (zero `localStorage`, zero backend custody).
3. Export an AES-256-GCM PBKDF2 (`310,000` rounds) encrypted backup JSON.
4. Switch to **Withdraw & PQ Sign**: enter `1.25 OKB` (single ML-DSA routine) or `3.0 OKB` (Dual-PQ ML-DSA + SLH-DSA above threshold). Show the Section 14.3 exact decoded canonical 13-field envelope preview.
5. Click **Sign Canonical Envelope**, then click **Verify Live on X Layer (196)**: show the live `eth_call` to `0x786C...0100` (and `...0101`) returning `0x...01 VALID` directly from X Layer Mainnet!

## 1:55 - 2:30 | Cold Freeze, Independent Recovery & Selector-Scoped Protocol Guard
1. Open **Recovery Centre**: sign a real `SLH-DSA-128s` **Emergency Cold Freeze** (`FROZEN`), blocking withdrawals immediately while deposits remain open. Walk through the independent Guardian Recovery path (handling compromised SLH keys without needing the old SLH key, with Dual-PQ owner veto per `ADR-004` and mandatory explicit post-recovery `Unfreeze`).
2. Open **Protocol Protection**: run live `Inspect Live` on a target contract and show the 3-step `OwnableAuthorityAdapter` migration workflow (`pause()`, `setFee()` allowlisted only; zero arbitrary external call surface; dual read-back verification in Adapter + `CaldaPQRegistry`).

## 2:30 - 2:55 | Adversarial Verification & Close
1. Highlight the verified test suites: real `@noble/post-quantum` live Chain 196 interop, full Hardhat adversarial contract tests (malicious ERC-20s, precompile fault injection, replays, recovery attacks, and multi-step invariant fuzzing), and zero EOA admin keys.
2. Close on CaldaPQ's verifiable promise: protected operations execute strictly through onchain ML-DSA-65 and SLH-DSA-128s rules enforced by non-upgradeable contracts on X Layer.
