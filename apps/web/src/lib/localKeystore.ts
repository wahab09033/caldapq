import { EncryptedBackup } from "@caldapq/pq-crypto";

const KEYSTORE_STORAGE_KEY = "caldapq_encrypted_keystore_v1";
const LAST_VAULT_PREFIX = "caldapq_last_vault_chain_";

export interface LocalEncryptedKeystore {
  version: 1;
  savedAt: number;
  mlBackup: EncryptedBackup | null;
  slhBackup: EncryptedBackup | null;
}

function isValidEncryptedBackup(b: any, expectedAlg: "ML-DSA-65" | "SLH-DSA-SHA2-128s"): b is EncryptedBackup {
  return Boolean(
    b &&
      typeof b === "object" &&
      b.version === 2 &&
      b.kdf === "PBKDF2-SHA256" &&
      b.cipher === "AES-256-GCM" &&
      b.algorithm === expectedAlg &&
      typeof b.iterations === "number" &&
      b.iterations >= 100_000 &&
      typeof b.fingerprint === "string" &&
      typeof b.publicKeyHex === "string" &&
      typeof b.saltHex === "string" &&
      typeof b.ivHex === "string" &&
      typeof b.ciphertextHex === "string"
  );
}

/**
 * Loads ONLY AES-256-GCM encrypted backup blobs from localStorage.
 * Plaintext secret keys are NEVER persisted to browser storage.
 */
export function loadLocalKeystore(): LocalEncryptedKeystore | null {
  if (typeof window === "undefined") return null;
  try {
    const raw = window.localStorage.getItem(KEYSTORE_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    if (!parsed || parsed.version !== 1) return null;
    const mlBackup = isValidEncryptedBackup(parsed.mlBackup, "ML-DSA-65")
      ? parsed.mlBackup
      : null;
    const slhBackup = isValidEncryptedBackup(parsed.slhBackup, "SLH-DSA-SHA2-128s")
      ? parsed.slhBackup
      : null;
    if (!mlBackup && !slhBackup) return null;
    return {
      version: 1,
      savedAt: typeof parsed.savedAt === "number" ? parsed.savedAt : Date.now(),
      mlBackup,
      slhBackup,
    };
  } catch {
    return null;
  }
}

export function saveLocalKeystore(ks: LocalEncryptedKeystore): void {
  if (typeof window === "undefined") return;
  window.localStorage.setItem(KEYSTORE_STORAGE_KEY, JSON.stringify(ks));
}

export function clearLocalKeystore(): void {
  if (typeof window === "undefined") return;
  window.localStorage.removeItem(KEYSTORE_STORAGE_KEY);
}

export function loadSavedVaultAddress(chainId: 196 | 1952): string {
  if (typeof window === "undefined") return "";
  try {
    const v = window.localStorage.getItem(`${LAST_VAULT_PREFIX}${chainId}`) || "";
    return /^0x[0-9a-fA-F]{40}$/.test(v) ? v : "";
  } catch {
    return "";
  }
}

export function saveLastVaultAddress(chainId: 196 | 1952, addr: string | null): void {
  if (typeof window === "undefined") return;
  const key = `${LAST_VAULT_PREFIX}${chainId}`;
  if (!addr) {
    window.localStorage.removeItem(key);
  } else {
    window.localStorage.setItem(key, addr);
  }
}
