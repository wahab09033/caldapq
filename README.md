# CaldaPQ

**Non-Upgradeable Post-Quantum Security Infrastructure on X Layer Mainnet (`Chain ID 196`) & Testnet (`1952`)**

- **Live Production App:** https://caldapq.vercel.app
- **Security Desk:** https://caldapq.vercel.app/app
- **Source Repository:** https://github.com/wahab09033/caldapq

CaldaPQ combines X Layer's native NIST **ML-DSA-65 (FIPS 204)** and **SLH-DSA-SHA2-128s (FIPS 205)** precompiles, the official **`okx/xlayer-sdk` (`xlayer-pqc`)** JavaScript SDK, **OKX Wallet + EIP-6963 non-custodial multi-wallet** support, and non-upgradeable Solidity custody with 4D quantum exposure intelligence, an **ERC-5192 Quantum-Ready SBT**, and selector-scoped Ownable protocol authority protection.

> **Security & Scope Notice (Unaudited Mainnet Beta):** CaldaPQ contracts are strictly non-upgradeable and have zero classical EOA override. Protected operations execute only through onchain ML-DSA-65 and SLH-DSA-128s authorization rules. The 4D scanner reports only what was observed onchain alongside explicit coverage limitations; `UNKNOWN` is never silently converted to safe.

---

## Verified X Layer Native Precompiles & Official SDK Integration

CaldaPQ integrates the official **`okx/xlayer-sdk`** PQC JavaScript package (`xlayer-pqc/ml-dsa` and `xlayer-pqc/slh-dsa`) directly inside `@caldapq/pq-crypto` for NIST FIPS 204 / FIPS 205 key generation, signing, verification, and precompile calldata encoding:

| Algorithm | NIST Standard | X Layer Precompile Address | Exact Calldata Layout | Verified Live Gas (Chain 196) |
|---|---|---|---|---|
| **ML-DSA-65** | FIPS 204 | `0x786C617965720000000000000000000000000100` | `pk(1952) \|\| sig(3309) \|\| msg(32)` = `5,293B` | `9,006 gas` |
| **SLH-DSA-SHA2-128s** | FIPS 205 | `0x786C617965720000000000000000000000000101` | `pk(32) \|\| msg(32) \|\| sig(7856)` = `7,920B` | `30,000 gas` |

---

## Live X Layer Mainnet Deployment (`Chain ID 196`)

All 6 immutable core contracts, live verified `CaldaPQVault` instances, `OwnableAuthorityAdapter`, and ERC-5192 `CaldaPQReadinessSBT` (with Dual-PQ `linkVerifiedVaultWithProof` vault re-binding) are deployed on **X Layer Mainnet (`196`)**, verified `exact_match` on **Sourcify (8/8)** + **OKLink**, and recorded in [`contracts/deployments/xlayerMainnet-196.json`](contracts/deployments/xlayerMainnet-196.json):

| Contract | Live X Layer Mainnet (`196`) Address | Source Verification | Explorer |
|---|---|---|---|
| `PQVerifierAdapter` | `0xEf7FBAe4353067C70bC64F9c0e8150bddA77D91d` | OKLink + Sourcify `exact_match` | [OKLink](https://www.oklink.com/x-layer/address/0xEf7FBAe4353067C70bC64F9c0e8150bddA77D91d) |
| `VaultDeployer` | `0x01c2082506533aF1F4A93839842aC65B67c6DaBd` | Sourcify `exact_match` | [OKLink](https://www.oklink.com/x-layer/address/0x01c2082506533aF1F4A93839842aC65B67c6DaBd) |
| `AdapterDeployer` | `0xB19cb9E97BCba3d5d378A8Ef838901a37fA734FD` | OKLink + Sourcify `exact_match` | [OKLink](https://www.oklink.com/x-layer/address/0xB19cb9E97BCba3d5d378A8Ef838901a37fA734FD) |
| `CaldaPQFactory` | `0xccCA5b191e45F330334e9043E9a1657A23343C5A` | Sourcify `exact_match` | [OKLink](https://www.oklink.com/x-layer/address/0xccCA5b191e45F330334e9043E9a1657A23343C5A) |
| `CaldaPQRegistry` | `0xDA275D7817DD492021B1d285a6B666E89aad6547` | OKLink + Sourcify `exact_match` | [OKLink](https://www.oklink.com/x-layer/address/0xDA275D7817DD492021B1d285a6B666E89aad6547) |
| `CaldaPQReadinessSBT` (ERC-5192) | `0xD61d6Be3916faDe0F18A3d9BD2c55F0B546a803c` | OKLink + Sourcify `exact_match` | [OKLink](https://www.oklink.com/x-layer/address/0xD61d6Be3916faDe0F18A3d9BD2c55F0B546a803c) |
| Live Verified `CaldaPQVault #1` | `0x2A197cC82b16814642fD26899F49baC54c94B76D` | Sourcify `exact_match` | [OKLink](https://www.oklink.com/x-layer/address/0x2A197cC82b16814642fD26899F49baC54c94B76D) |
| Live `OwnableAuthorityAdapter` | `0x575e7cF57ae3894eFD88E5Bf6CdBc4beCf985B0f` | Sourcify `exact_match` | [OKLink](https://www.oklink.com/x-layer/address/0x575e7cF57ae3894eFD88E5Bf6CdBc4beCf985B0f) |

### Confirmed Live X Layer Mainnet (`196`) Post-Quantum Transactions
1. **ERC-5192 Quantum-Ready SBT `#1` Mint (`ML-DSA-65` + `SLH-DSA-128s` Precompile Proof):** [`0x275e0640...955c7a`](https://www.oklink.com/x-layer/tx/0x275e06408f4db531d4653cd724a6891254f30f3feb608ed1c83d17ed7a955c7a)
2. **Cross-Key Dual-PQ SBT `#1` Upgrade to `IMMUTABLE_VAULT_GUARDIAN` (`linkVerifiedVaultWithProof` -> Vault `#4` `0x7AfF...316F`):** [`0xcd699d74...c97667`](https://www.oklink.com/x-layer/tx/0xcd699d744f3c50895dc44397f9327157ebc9d3eb39742a125e327a0f7dc97667)
3. **Dual-PQ `createVault()` (`CaldaPQVault #1` + `OwnableAuthorityAdapter` + Registry Attestation):** [`0xfc22b4cc...63dfa29`](https://www.oklink.com/x-layer/tx/0xfc22b4cc724c62e22b66b3a44fb8eb5916c5742423865fe31454d924363dfa29)
4. **Native OKB Vault Deposit (`0.001 OKB`):** [`0x2f10fb6d...c6d388`](https://www.oklink.com/x-layer/tx/0x2f10fb6d3c8a6d621103f3ddd4e0257b31c63ca3acc9d3623b4410ecaec6d388)
5. **`ML-DSA-65` Signed `withdrawNative(0.0005 OKB)` via `0x786C...0100`:** [`0xff6b96b4...c7b47f`](https://www.oklink.com/x-layer/tx/0xff6b96b42d23843e8e80bc0007ef139f76b5d616a2fcf6919edf66c4bfc7b47f)
6. **`SLH-DSA-128s` Signed `emergencyFreeze()` via `0x786C...0101`:** [`0x38d0ff7d...a5dac5`](https://www.oklink.com/x-layer/tx/0x38d0ff7d66b4567b67fc271dc5269e243b9be40eb327fd1e0ac9b24a6fa5dac5)
7. **`SLH-DSA-128s` Signed `unfreeze()` via `0x786C...0101`:** [`0xcc6009dd...890393`](https://www.oklink.com/x-layer/tx/0xcc6009dd415de25be8915076574f2df6ee4f4a57f92489d9d126bc849a890393)

*(Full X Layer Testnet `1952` dress-rehearsal addresses and transactions are also recorded in [`contracts/deployments/xlayerTestnet-1952.json`](contracts/deployments/xlayerTestnet-1952.json).)*

---

## Target Users & Commercialization Model

CaldaPQ uses a **free-for-individuals, paid-for-protocols (B2B)** model designed for sustainable long-term operation on X Layer:

- **Individual Users ($0 forever):** Free 4D Quantum Exposure Scanning (read-only, zero wallet required), free non-upgradeable dual-PQ personal vaults (`CaldaPQVault`), free AES-256-GCM encrypted local keystore & offline backups, and free ERC-5192 Quantum-Ready SBTs (gas only on X Layer). Drives organic adoption and prepares users for OKX Wallet's post-quantum ecosystem.
- **DeFi Protocols, Treasuries & Security Teams (Paid B2B):** Recurring subscriptions and SLA tiers for **Ownable Protocol Protection** (selector-scoped `OwnableAuthorityAdapter` securing `owner()` admin keys like `pause()` and `setFee()`), **4D Exposure Intelligence REST API** for wallets/exchanges/auditors, and multi-guardian treasury coordination.

---

## Key Capabilities Shipped

- **Client-Side PQ Key Lifecycle:** Generates independent ML-DSA-65 + SLH-DSA-128s keys in browser RAM via WebCrypto CSPRNG + `xlayer-pqc`, with optional **AES-256-GCM + PBKDF2-SHA256 (310,000 rounds)** Encrypted Local Keystore (Lock/Unlock across refreshes, 2-step `Confirm Forget?` guard, inactivity RAM auto-wipe) and standalone offline `.json` backup/restore.
- **Live Onchain Vault Operations:** Real X Layer Mainnet `createVault()`, native OKB `deposit`, `ML-DSA-65` / Dual-PQ `withdrawNative()`, Dual-PQ `changeAssetPolicy()`, Dual-PQ `changeGuardianConfig()` (with per-guardian SLH-DSA key generation and mandatory encrypted backup guard), and `SLH-DSA-128s` `emergencyFreeze()` + `unfreeze()`.
- **EIP-6963 Non-Custodial Multi-Wallet Support:** Features **OKX Wallet** (`X Layer Native`) first alongside MetaMask, Rabby, Coinbase Wallet, Trust Wallet, Phantom, Bitget Wallet, and any EIP-6963 EVM wallet as gas transport only.
- **4D Quantum Exposure Intelligence:** Read-only live X Layer RPC + API scanner evaluating Public-Key Exposure, Authorization Weakness, Asset Exposure, and Existing PQ Protection with block-pinned reproducible evidence exports (JSON/CSV).

---

## Monorepo Architecture

```text
caldapq/
├── docs/
│   ├── ADRs.md                  # Locked ADR-001 through ADR-012
│   └── DEMO_SCRIPT.md           # X Layer Post-Quantum Season demo script
├── packages/xlayer-pqc/         # Official okx/xlayer-sdk PQC JS SDK (xlayer-pqc/ml-dsa & xlayer-pqc/slh-dsa)
├── packages/pq-crypto/          # @caldapq/pq-crypto (canonical 13-field envelope, SBT challenge hashing, AES-256-GCM backups)
├── contracts/                   # Non-upgradeable Solidity 0.8.28 (viaIR, paris) vault, verifier, Ownable adapter, registry, factory & ERC-5192 SBT
├── services/scanner-api/        # Read-only hardened 4D Exposure Scanner Engine & REST API
└── apps/web/                    # Production React + TypeScript + Vite Landing & 6-View Security Desk (EIP-6963 + OKX Wallet)
```

---

## Core Contracts (`contracts/contracts/`)

1. **`PQVerifierAdapter.sol`**: Immutable, fail-closed adapter calling X Layer's `...0100` and `...0101` precompiles with exact length validation and zero admin bypass.
2. **`CaldaPQVault.sol`**: Non-upgradeable treasury vault storing 1-slot `keccak256(mlDsaPubKey)` and 1-slot raw `slhDsaPubKey`. Enforces 13-field canonical digests, monotonic nonces, `policyVersion` invalidation, canonical `NATIVE_OKB` sentinel (`0xEeee...EEeE`), bucketed rolling limits, strict ERC-20 balance-delta checks, 5-state Cold Freeze, and snapshotted PQ guardian recovery (`ADR-003`..`ADR-006`).
3. **`OwnableAuthorityAdapter.sol`**: Dedicated immutable selector-scoped authority guard (`ADR-010`). Exposes zero arbitrary `target.call(bytes)` entrypoint; only allowlisted `(target, selector)` pairs registered via Dual-PQ vault authorization may execute after onchain `owner()` read-back verification.
4. **`CaldaPQRegistry.sol`**: Domain-bound onchain attestation registry (`PQCredentialRegistered`, `PQVaultActive`, `ProtocolAuthorityProtected`) with automatic superseding on credential rotation.
5. **`CaldaPQFactory.sol`**: Atomic vault + adapter deployment requiring initial ML-DSA + SLH-DSA proof-of-possession signatures, with zero ongoing admin powers over deployed vaults.
6. **`CaldaPQReadinessSBT.sol`**: Non-upgradeable, zero-admin ERC-721 + ERC-5192 Soulbound Token (`locked(tokenId) == true` permanently). Requires live ML-DSA-65 + SLH-DSA-128s proof-of-possession against X Layer native precompiles, enforces anti-Sybil unique PQ key & vault tracking, renders 100% onchain SVG metadata, and supports both fast `linkVerifiedVault` and Dual-PQ `linkVerifiedVaultWithProof` upgrades to `IMMUTABLE_VAULT_GUARDIAN`.

---

## Reproducible Verification Steps

### 1. Verify Live Mainnet (`196`) Deployment in Browser (No Wallet Required)
1. Open https://caldapq.vercel.app/app (defaults to **X Layer Mainnet 196**).
2. Paste the live Mainnet vault `0x2A197cC82b16814642fD26899F49baC54c94B76D` into the top search bar and click **Scan** -> confirms `PQ_PROTECTED` (`96/100 VERIFIED`) against live X Layer Mainnet RPC.
3. Open **Vault Management > Create & Key Lifecycle** -> click **Generate Independent PQ Keys** -> switch to **Withdraw & PQ Sign** -> sign a canonical envelope and click **Verify Live on X Layer (196)** -> calls `0x786C...0100` & `0x786C...0101` directly and returns `0x...01 VALID`.
4. Click **Connect Wallet** (OKX Wallet, MetaMask, Rabby, Coinbase, Trust, Phantom, or any EIP-6963 wallet) on X Layer Mainnet (`196`) to mint your own ERC-5192 **Quantum-Ready SBT** (`0xD61d6Be3916faDe0F18A3d9BD2c55F0B546a803c`), deploy a dedicated immutable `CaldaPQVault` via `CaldaPQFactory` (`0xccCA5b191e45F330334e9043E9a1657A23343C5A`), configure PQ Guardians or Spending Policy onchain, and upgrade your SBT to `IMMUTABLE_VAULT_GUARDIAN`.

### 2. Local Automated Tests & Live Mainnet Red-Team Verification
```bash
# Install monorepo workspaces (including vendored official xlayer-pqc SDK)
npm install

# Build & test @caldapq/pq-crypto (5/5 tests + live X Layer Mainnet 196 precompile interop)
npm run build:crypto
npm run test:crypto
npm run test:live --workspace=@caldapq/pq-crypto

# Compile & run all 16 adversarial Solidity security, SBT, guardian & policy tests
npm run compile:contracts
npm run test:contracts

# Run 16-vector live X Layer Mainnet (196) red-team & 37/37 frontend-to-Solidity ABI parity suite
node contracts/scripts/mainnet-redteam-verify.mjs

# Run 4D Exposure Scanner security & live X Layer Mainnet RPC tests (4/4)
npm run test:scanner

# Build production web bundle
npm run build:web
```
