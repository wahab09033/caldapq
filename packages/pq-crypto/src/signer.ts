import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { slh_dsa_sha2_128s } from "@noble/post-quantum/slh-dsa.js";
import {
  MLDSA65_PK_BYTES,
  MLDSA65_SIG_BYTES,
  PQAlgorithm,
  SLHDSA128S_PK_BYTES,
  SLHDSA128S_SIG_BYTES,
} from "./constants.js";
import { AuthorizationRequest, hashCanonicalEnvelope } from "./envelope.js";
import { GeneratedCredential, isAllZero } from "./keys.js";

export interface AuthorizationSigner {
  signRoutine(request: AuthorizationRequest): Promise<Uint8Array>;
  signEmergency(request: AuthorizationRequest): Promise<Uint8Array>;
  verifyLocally(
    request: AuthorizationRequest,
    signature: Uint8Array,
    algorithm: PQAlgorithm
  ): Promise<boolean>;
}

export interface SignerCredentials {
  mlDsa?: Pick<GeneratedCredential, "publicKey" | "secretKey">;
  slhDsa?: Pick<GeneratedCredential, "publicKey" | "secretKey">;
}

export function signDigestMlDsa65(
  digest32: Uint8Array,
  secretKey: Uint8Array,
  publicKey?: Uint8Array
): Uint8Array {
  if (!(digest32 instanceof Uint8Array) || digest32.length !== 32) {
    throw new RangeError("digest32 must be exactly 32 bytes");
  }
  if (!(secretKey instanceof Uint8Array) || isAllZero(secretKey)) {
    throw new Error("ML-DSA-65 secret key is missing or wiped");
  }
  const signature = ml_dsa65.sign(digest32, secretKey);
  if (signature.length !== MLDSA65_SIG_BYTES) {
    throw new Error(`Unexpected ML-DSA-65 signature length: ${signature.length}`);
  }
  if (publicKey) {
    if (!ml_dsa65.verify(signature, digest32, publicKey)) {
      throw new Error("ML-DSA-65 self-verification failed");
    }
  }
  return signature;
}

export function signDigestSlhDsa128s(
  digest32: Uint8Array,
  secretKey: Uint8Array,
  publicKey?: Uint8Array
): Uint8Array {
  if (!(digest32 instanceof Uint8Array) || digest32.length !== 32) {
    throw new RangeError("digest32 must be exactly 32 bytes");
  }
  if (!(secretKey instanceof Uint8Array) || isAllZero(secretKey)) {
    throw new Error("SLH-DSA-SHA2-128s secret key is missing or wiped");
  }
  const signature = slh_dsa_sha2_128s.sign(digest32, secretKey);
  if (signature.length !== SLHDSA128S_SIG_BYTES) {
    throw new Error(`Unexpected SLH-DSA-128s signature length: ${signature.length}`);
  }
  if (publicKey) {
    if (!slh_dsa_sha2_128s.verify(signature, digest32, publicKey)) {
      throw new Error("SLH-DSA-SHA2-128s self-verification failed");
    }
  }
  return signature;
}

export function verifyDigestLocally(
  digest32: Uint8Array,
  signature: Uint8Array,
  publicKey: Uint8Array,
  algorithm: PQAlgorithm
): boolean {
  try {
    if (!(digest32 instanceof Uint8Array) || digest32.length !== 32) {
      return false;
    }
    if (algorithm === "ML-DSA-65") {
      if (
        !(publicKey instanceof Uint8Array) ||
        publicKey.length !== MLDSA65_PK_BYTES ||
        !(signature instanceof Uint8Array) ||
        signature.length !== MLDSA65_SIG_BYTES ||
        isAllZero(publicKey)
      ) {
        return false;
      }
      return ml_dsa65.verify(signature, digest32, publicKey);
    }
    if (algorithm === "SLH-DSA-SHA2-128s") {
      if (
        !(publicKey instanceof Uint8Array) ||
        publicKey.length !== SLHDSA128S_PK_BYTES ||
        !(signature instanceof Uint8Array) ||
        signature.length !== SLHDSA128S_SIG_BYTES ||
        isAllZero(publicKey)
      ) {
        return false;
      }
      return slh_dsa_sha2_128s.verify(signature, digest32, publicKey);
    }
    return false;
  } catch {
    return false;
  }
}

export class CaldaPQAuthorizationSigner implements AuthorizationSigner {
  private readonly mlDsa?: Pick<GeneratedCredential, "publicKey" | "secretKey">;
  private readonly slhDsa?: Pick<GeneratedCredential, "publicKey" | "secretKey">;

  constructor(credentials: SignerCredentials) {
    this.mlDsa = credentials.mlDsa;
    this.slhDsa = credentials.slhDsa;
  }

  async signRoutine(request: AuthorizationRequest): Promise<Uint8Array> {
    if (!this.mlDsa) {
      throw new Error("ML-DSA-65 routine credential is not loaded");
    }
    const { digestBytes } = hashCanonicalEnvelope(request);
    return signDigestMlDsa65(digestBytes, this.mlDsa.secretKey, this.mlDsa.publicKey);
  }

  async signEmergency(request: AuthorizationRequest): Promise<Uint8Array> {
    if (!this.slhDsa) {
      throw new Error("SLH-DSA-SHA2-128s emergency credential is not loaded");
    }
    const { digestBytes } = hashCanonicalEnvelope(request);
    return signDigestSlhDsa128s(
      digestBytes,
      this.slhDsa.secretKey,
      this.slhDsa.publicKey
    );
  }

  async verifyLocally(
    request: AuthorizationRequest,
    signature: Uint8Array,
    algorithm: PQAlgorithm
  ): Promise<boolean> {
    try {
      const { digestBytes } = hashCanonicalEnvelope(request);
      if (algorithm === "ML-DSA-65") {
        if (!this.mlDsa) return false;
        return verifyDigestLocally(
          digestBytes,
          signature,
          this.mlDsa.publicKey,
          "ML-DSA-65"
        );
      }
      if (algorithm === "SLH-DSA-SHA2-128s") {
        if (!this.slhDsa) return false;
        return verifyDigestLocally(
          digestBytes,
          signature,
          this.slhDsa.publicKey,
          "SLH-DSA-SHA2-128s"
        );
      }
      return false;
    } catch {
      return false;
    }
  }
}
