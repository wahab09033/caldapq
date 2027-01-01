import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { slh_dsa_sha2_128s } from "@noble/post-quantum/slh-dsa.js";
import { getBytes, hexlify, keccak256 } from "ethers";
import {
  MLDSA65_PK_BYTES,
  PQAlgorithm,
  SLHDSA128S_PK_BYTES,
} from "./constants.js";

const BACKUP_VERSION = 2;
const BACKUP_KDF = "PBKDF2-SHA256";
const BACKUP_CIPHER = "AES-256-GCM";
const DEFAULT_PBKDF2_ITERATIONS = 310_000;
const MIN_PASSPHRASE_LENGTH = 10;

const COMMON_WEAK_PASSPHRASES = new Set([
  "password123",
  "password1234",
  "password12345",
  "1234567890",
  "12345678901",
  "123456789012",
  "qwerty12345",
  "qwertyuiop",
  "admin12345",
  "letmein123",
  "welcome123",
  "iloveyou123",
  "caldapq123",
  "caldapq2026",
  "xlayer1234",
  "passphrase",
  "changeme123",
]);

export function validateBackupPassphrase(passphrase: string): {
  valid: boolean;
  error?: string;
} {
  if (typeof passphrase !== "string" || passphrase.length < MIN_PASSPHRASE_LENGTH) {
    return {
      valid: false,
      error: `Backup passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters`,
    };
  }
  const normalized = passphrase.trim().toLowerCase();
  if (COMMON_WEAK_PASSPHRASES.has(normalized)) {
    return {
      valid: false,
      error: "Passphrase is too common (NIST SP 800-63B). Choose a unique passphrase.",
    };
  }
  if (/^(.)\1+$/.test(normalized)) {
    return {
      valid: false,
      error: "Passphrase cannot consist of a single repeated character.",
    };
  }
  if ("01234567890123456789".includes(normalized) || "abcdefghijklmnopqrstuvwxyz".includes(normalized)) {
    return {
      valid: false,
      error: "Passphrase cannot be a simple sequential pattern.",
    };
  }
  return { valid: true };
}

export interface GeneratedCredential {
  algorithm: PQAlgorithm;
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  publicKeyHex: `0x${string}`;
  fingerprint: `0x${string}`;
  createdAt: number;
}

export interface BackupInput {
  credential: Pick<GeneratedCredential, "algorithm" | "publicKey" | "secretKey">;
  passphrase: string;
  label?: string;
  iterations?: number;
}

export interface EncryptedBackup {
  version: number;
  kdf: typeof BACKUP_KDF;
  iterations: number;
  cipher: typeof BACKUP_CIPHER;
  algorithm: PQAlgorithm;
  label: string;
  fingerprint: `0x${string}`;
  publicKeyHex: `0x${string}`;
  saltHex: `0x${string}`;
  ivHex: `0x${string}`;
  ciphertextHex: `0x${string}`;
  exportedAt: number;
}

export interface RestoreInput {
  backup: EncryptedBackup;
  passphrase: string;
}

export interface RestoredCredential extends GeneratedCredential {
  label: string;
  restoredAt: number;
}

export interface PQKeyManager {
  generateMlDsaCredential(): Promise<GeneratedCredential>;
  generateSlhDsaCredential(): Promise<GeneratedCredential>;
  exportEncryptedBackup(input: BackupInput): Promise<EncryptedBackup>;
  restoreEncryptedBackup(input: RestoreInput): Promise<RestoredCredential>;
  fingerprintPublicKey(publicKey: Uint8Array): Promise<`0x${string}`>;
  destroySessionKeyMaterial(): Promise<void>;
}

function getCrypto(): Crypto {
  if (!globalThis.crypto || !globalThis.crypto.subtle) {
    throw new Error("WebCrypto API (crypto.subtle) is required for CaldaPQ key management");
  }
  return globalThis.crypto;
}

export function isAllZero(bytes: Uint8Array): boolean {
  if (bytes.length === 0) return true;
  let acc = 0;
  for (let i = 0; i < bytes.length; i++) {
    acc |= bytes[i]!;
  }
  return acc === 0;
}

export function wipeBytes(bytes: Uint8Array | null | undefined): void {
  if (bytes instanceof Uint8Array) {
    bytes.fill(0);
  }
}

function expectedPublicKeyLength(algorithm: PQAlgorithm): number {
  return algorithm === "ML-DSA-65" ? MLDSA65_PK_BYTES : SLHDSA128S_PK_BYTES;
}

function buildBackupAad(
  version: number,
  algorithm: PQAlgorithm,
  fingerprint: string
): Uint8Array {
  return new TextEncoder().encode(
    `CALDAPQ-BACKUP-V${version}|${algorithm}|${fingerprint.toLowerCase()}`
  );
}

async function deriveAesKey(
  passphrase: string,
  salt: Uint8Array,
  iterations: number,
  usage: KeyUsage[]
): Promise<CryptoKey> {
  const cryptoApi = getCrypto();
  const keyMaterial = await cryptoApi.subtle.importKey(
    "raw",
    new TextEncoder().encode(passphrase),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return cryptoApi.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: salt as BufferSource,
      iterations,
      hash: "SHA-256",
    },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false,
    usage
  );
}

export class CaldaPQKeyManager implements PQKeyManager {
  private readonly trackedSecrets = new Set<Uint8Array>();

  private trackSecret(secret: Uint8Array): void {
    this.trackedSecrets.add(secret);
  }

  async fingerprintPublicKey(publicKey: Uint8Array): Promise<`0x${string}`> {
    if (!(publicKey instanceof Uint8Array) || publicKey.length === 0) {
      throw new TypeError("publicKey must be a non-empty Uint8Array");
    }
    if (isAllZero(publicKey)) {
      throw new RangeError("publicKey cannot be all zeros");
    }
    return keccak256(publicKey) as `0x${string}`;
  }

  async generateMlDsaCredential(): Promise<GeneratedCredential> {
    const cryptoApi = getCrypto();
    const seedLen = ml_dsa65.lengths.seed ?? 32;
    const seed = new Uint8Array(seedLen);
    cryptoApi.getRandomValues(seed);
    try {
      const { publicKey, secretKey } = ml_dsa65.keygen(seed);
      if (publicKey.length !== MLDSA65_PK_BYTES) {
        throw new Error(`Unexpected ML-DSA-65 publicKey length: ${publicKey.length}`);
      }
      this.trackSecret(secretKey);
      const fingerprint = await this.fingerprintPublicKey(publicKey);
      return {
        algorithm: "ML-DSA-65",
        publicKey,
        secretKey,
        publicKeyHex: hexlify(publicKey) as `0x${string}`,
        fingerprint,
        createdAt: Date.now(),
      };
    } finally {
      wipeBytes(seed);
    }
  }

  async generateSlhDsaCredential(): Promise<GeneratedCredential> {
    const cryptoApi = getCrypto();
    const seedLen = slh_dsa_sha2_128s.lengths.seed ?? 48;
    const seed = new Uint8Array(seedLen);
    cryptoApi.getRandomValues(seed);
    try {
      const { publicKey, secretKey } = slh_dsa_sha2_128s.keygen(seed);
      if (publicKey.length !== SLHDSA128S_PK_BYTES) {
        throw new Error(`Unexpected SLH-DSA-128s publicKey length: ${publicKey.length}`);
      }
      this.trackSecret(secretKey);
      const fingerprint = await this.fingerprintPublicKey(publicKey);
      return {
        algorithm: "SLH-DSA-SHA2-128s",
        publicKey,
        secretKey,
        publicKeyHex: hexlify(publicKey) as `0x${string}`,
        fingerprint,
        createdAt: Date.now(),
      };
    } finally {
      wipeBytes(seed);
    }
  }

  async exportEncryptedBackup(input: BackupInput): Promise<EncryptedBackup> {
    if (!input || !input.credential) {
      throw new TypeError("BackupInput.credential is required");
    }
    const { algorithm, publicKey, secretKey } = input.credential;
    if (algorithm !== "ML-DSA-65" && algorithm !== "SLH-DSA-SHA2-128s") {
      throw new TypeError(`Unsupported algorithm: ${String(algorithm)}`);
    }
    if (publicKey.length !== expectedPublicKeyLength(algorithm)) {
      throw new RangeError(`Invalid publicKey length for ${algorithm}`);
    }
    if (!(secretKey instanceof Uint8Array) || isAllZero(secretKey)) {
      throw new Error("Cannot export wiped or empty secret key material");
    }
    const passCheck = validateBackupPassphrase(input.passphrase);
    if (!passCheck.valid) {
      throw new RangeError(
        passCheck.error ??
          `Backup passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters`
      );
    }

    const iterations = input.iterations ?? DEFAULT_PBKDF2_ITERATIONS;
    if (!Number.isInteger(iterations) || iterations < 100_000) {
      throw new RangeError("PBKDF2 iterations must be at least 100,000");
    }

    const plaintextCopy = new Uint8Array(secretKey);
    try {
      const cryptoApi = getCrypto();
      const fingerprint = await this.fingerprintPublicKey(publicKey);
      const salt = new Uint8Array(16);
      const iv = new Uint8Array(12);
      cryptoApi.getRandomValues(salt);
      cryptoApi.getRandomValues(iv);

      const aesKey = await deriveAesKey(input.passphrase, salt, iterations, ["encrypt"]);
      const aad = buildBackupAad(BACKUP_VERSION, algorithm, fingerprint);
      const encryptedBuf = await cryptoApi.subtle.encrypt(
        { name: "AES-GCM", iv: iv as BufferSource, additionalData: aad as BufferSource },
        aesKey,
        plaintextCopy as BufferSource
      );

      return {
        version: BACKUP_VERSION,
        kdf: BACKUP_KDF,
        iterations,
        cipher: BACKUP_CIPHER,
        algorithm,
        label: (input.label ?? `${algorithm} Backup`).slice(0, 64),
        fingerprint,
        publicKeyHex: hexlify(publicKey) as `0x${string}`,
        saltHex: hexlify(salt) as `0x${string}`,
        ivHex: hexlify(iv) as `0x${string}`,
        ciphertextHex: hexlify(new Uint8Array(encryptedBuf)) as `0x${string}`,
        exportedAt: Date.now(),
      };
    } finally {
      wipeBytes(plaintextCopy);
    }
  }

  async restoreEncryptedBackup(input: RestoreInput): Promise<RestoredCredential> {
    if (!input || !input.backup) {
      throw new TypeError("RestoreInput.backup is required");
    }
    const { backup, passphrase } = input;
    if (
      backup.version !== BACKUP_VERSION ||
      backup.kdf !== BACKUP_KDF ||
      backup.cipher !== BACKUP_CIPHER
    ) {
      throw new Error("Unsupported or tampered backup format metadata");
    }
    if (backup.algorithm !== "ML-DSA-65" && backup.algorithm !== "SLH-DSA-SHA2-128s") {
      throw new Error(`Unsupported backup algorithm: ${String(backup.algorithm)}`);
    }
    if (!Number.isInteger(backup.iterations) || backup.iterations < 100_000) {
      throw new Error("Backup iteration count below minimum security floor");
    }
    if (typeof passphrase !== "string" || passphrase.length === 0) {
      throw new Error("Passphrase is required to restore backup");
    }

    const publicKey = getBytes(backup.publicKeyHex);
    if (publicKey.length !== expectedPublicKeyLength(backup.algorithm)) {
      throw new Error("Backup publicKey length mismatch");
    }
    const computedFingerprint = await this.fingerprintPublicKey(publicKey);
    if (computedFingerprint.toLowerCase() !== backup.fingerprint.toLowerCase()) {
      throw new Error("Backup fingerprint does not match publicKey");
    }

    const salt = getBytes(backup.saltHex);
    const iv = getBytes(backup.ivHex);
    const ciphertext = getBytes(backup.ciphertextHex);
    if (salt.length !== 16 || iv.length !== 12 || ciphertext.length < 32) {
      throw new Error("Malformed backup salt, IV, or ciphertext");
    }

    const cryptoApi = getCrypto();
    const aesKey = await deriveAesKey(passphrase, salt, backup.iterations, ["decrypt"]);
    const aad = buildBackupAad(backup.version, backup.algorithm, computedFingerprint);

    let decryptedBuf: ArrayBuffer;
    try {
      decryptedBuf = await cryptoApi.subtle.decrypt(
        { name: "AES-GCM", iv: iv as BufferSource, additionalData: aad as BufferSource },
        aesKey,
        ciphertext as BufferSource
      );
    } catch {
      throw new Error("Decryption failed: invalid passphrase or tampered backup");
    }

    const secretKey = new Uint8Array(decryptedBuf);
    if (isAllZero(secretKey)) {
      throw new Error("Restored secret key is empty or zeroed");
    }

    // Cryptographic consistency check: verify restored secretKey matches publicKey.
    const derivedPublicKey =
      backup.algorithm === "ML-DSA-65"
        ? ml_dsa65.getPublicKey(secretKey)
        : slh_dsa_sha2_128s.getPublicKey(secretKey);

    const derivedFingerprint = await this.fingerprintPublicKey(derivedPublicKey);
    if (derivedFingerprint.toLowerCase() !== computedFingerprint.toLowerCase()) {
      wipeBytes(secretKey);
      throw new Error("Restored secret key does not match backup public key");
    }

    this.trackSecret(secretKey);
    return {
      algorithm: backup.algorithm,
      publicKey,
      secretKey,
      publicKeyHex: hexlify(publicKey) as `0x${string}`,
      fingerprint: computedFingerprint,
      label: backup.label,
      createdAt: backup.exportedAt,
      restoredAt: Date.now(),
    };
  }

  async destroySessionKeyMaterial(): Promise<void> {
    for (const secret of this.trackedSecrets) {
      wipeBytes(secret);
    }
    this.trackedSecrets.clear();
  }
}
