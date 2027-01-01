# CaldaPQ

**Non-Upgradeable Post-Quantum Security Infrastructure on X Layer (`Chain ID 196` & Testnet `1952`)**

- **Live Production App:** https://caldapq.vercel.app
- **Security Desk:** https://caldapq.vercel.app/app
- **Source Repository:** https://github.com/wahab09033/caldapq

CaldaPQ combines X Layer's native NIST **ML-DSA-65 (FIPS 204)** and **SLH-DSA-SHA2-128s (FIPS 205)** precompiles with immutable Solidity custody, 4D quantum exposure intelligence, and selector-scoped Ownable protocol authority protection.

> **Security & Scope Notice (Unaudited Beta):** CaldaPQ contracts are strictly non-upgradeable and have no classical EOA override. Protected operations execute only through onchain ML-DSA-65 and SLH-DSA-128s authorization rules. The 4D scanner reports only what was observed onchain alongside explicit coverage limitations; `UNKNOWN` is never silently converted to safe.

---

## Verified X Layer Native Precompiles (ADR-001)

| Algorithm | NIST Standard | X Layer Precompile Address | Exact Calldata Layout | Verified Live Gas (Chain 196) |
|---|---|---|---|---|
| **ML-DSA-65** | FIPS 204 | `0x786C617965720000000000000000000000000100` | `pk(1952) \|\| sig(3309) \|\| msg(32)` = `5,293B` | `9,006 gas` |
| **SLH-DSA-SHA2-128s** | FIPS 205 | `0x786C617965720000000000000000000000000101` | `pk(32) \|\| msg(32) \|\| sig(7856)` = `7,920B` | `30,000 gas` |

---

## Monorepo Architecture

```text
caldapq/
├── docs/
│   ├── ADRs.md                  # Locked ADR-001 through ADR-012
│   └── DEMO_SCRIPT.md           # Under-3-minute X Layer Post-Quantum Season demo script
├── packages/pq-crypto/          # @caldapq/pq-crypto (ML-DSA-65 + SLH-DSA-128s, canonical 13-field envelope, AES-256-GCM backups)
├── contracts/                   # Non-upgradeable Solidity 0.8.28 (viaIR, paris) vault, verifier, Ownable adapter, registry & factory
├── services/scanner-api/        # Read-only hardened 4D Exposure Scanner Engine & REST API
└── apps/web/                    # Production React + TypeScript + Vite Landing & 6-View Security Desk
```

## Live X Layer Testnet Deployment (`Chain ID 1952`)

All core non-upgradeable contracts and a live verified `CaldaPQVault` are deployed on X Layer Testnet (`1952`) and recorded in [`contracts/deployments/xlayerTestnet-1952.json`](contracts/deployments/xlayerTestnet-1952.json):

| Contract | Live X Layer Testnet (`1952`) Address |
|---|---|
| `PQVerifierAdapter` | `0xEf7FBAe4353067C70bC64F9c0e8150bddA77D91d` |
| `VaultDeployer` | `0x01c2082506533aF1F4A93839842aC65B67c6DaBd` |
| `AdapterDeployer` | `0xB19cb9E97BCba3d5d378A8Ef838901a37fA734FD` |
| `CaldaPQFactory` | `0xccCA5b191e45F330334e9043E9a1657A23343C5A` |
| `CaldaPQRegistry` | `0xDA275D7817DD492021B1d285a6B666E89aad6547` |
| Live Verified `CaldaPQVault` | `0x29b3a16df96d3CE4c1930536fAD39d52335F6300` |
| Live `OwnableAuthorityAdapter` | `0x505a9833DDb8264D836EaAF3303B5632e1254751` |

### Confirmed Live Onchain Post-Quantum Transactions (`Chain ID 1952`)
- **Dual-PQ `createVault()` (`ML-DSA-65` + `SLH-DSA-128s` Proof-of-Possession + Registry registration):** `0x57d77b21b62811454f156f7b0a4ea0f56ac162c1db7f1c85e58ebad5582bdd34`
- **Native OKB Deposit (`0.02 OKB`):** `0x2792b8978aa0dc51a75e79f5dff812b6b3e75ed7cb8eb8f684bed9bc3ce3059a`
- **`ML-DSA-65` Signed `withdrawNative(0.005 OKB)` via `0x786C...0100`:** `0xc97213673e59ac72e4a2683ec9c93072fe24f118234e35ada633d13daf82e3fc`
- **`SLH-DSA-128s` Signed `emergencyFreeze()` via `0x786C...0101`:** `0x3d6974214965e2b719a7024ef4317f23f2f71220aa750f00ac8db02c4d4f698e`
- **`SLH-DSA-128s` Signed `unfreeze()` via `0x786C...0101` (`policyVersion = 2`):** `0x16cf6d5f0bef4de195a0df7cd253776cc4997f2f1131572e43ab6d3d9fa7976c`

---

## Core Contracts (`contracts/contracts/`)

1. **`PQVerifierAdapter.sol`**: Immutable, fail-closed adapter calling X Layer's `...0100` and `...0101` precompiles with exact length validation and zero admin bypass.
2. **`CaldaPQVault.sol`**: Non-upgradeable treasury vault storing 1-slot `keccak256(mlDsaPubKey)` and 1-slot raw `slhDsaPubKey`. Enforces 13-field canonical digests, monotonic nonces, `policyVersion` invalidation, canonical `NATIVE_OKB` sentinel (`0xEeee...EEeE`), bucketed rolling limits, strict ERC-20 balance-delta checks (rejecting fee-on-transfer and rebasing tokens), 5-state Cold Freeze, and optional snapshotted PQ guardian recovery (`ADR-003`..`ADR-006`).
3. **`OwnableAuthorityAdapter.sol`**: Dedicated immutable selector-scoped authority guard (`ADR-010`). Exposes zero arbitrary `target.call(bytes)` entrypoint; only allowlisted `(target, selector)` pairs registered via Dual-PQ vault authorization may execute after onchain `owner()` read-back verification.
4. **`CaldaPQRegistry.sol`**: Domain-bound onchain attestation registry (`PQCredentialRegistered`, `PQVaultActive`, `ProtocolAuthorityProtected`) with automatic superseding on credential rotation.
5. **`CaldaPQFactory.sol`**: Atomic vault + adapter deployment requiring initial ML-DSA + SLH-DSA proof-of-possession signatures, with zero ongoing admin powers over deployed vaults.

---

## Local Development & Verification

```bash
# Install monorepo workspaces
npm install

# Build & test PQ cryptography package (+ live Chain 196 precompile interop)
npm run build:crypto
npm run test:crypto
npm run test:live --workspace=@caldapq/pq-crypto

# Compile & run adversarial Solidity security test suite (Sections 16.1-16.7)
npm run compile:contracts
npm run test:contracts

# Run 4D Exposure Scanner security & live X Layer RPC tests
npm run test:scanner

# Run web app + scanner API locally
npm run start --workspace=@caldapq/scanner-api
npm run dev --workspace=@caldapq/web
```
