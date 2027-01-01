import { getAddress, isAddress } from "ethers";

export const SECURITY_HEADERS = Object.freeze({
  "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
  "Content-Security-Policy":
    "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
});

const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

export function hasPrototypePollutionKey(value, depth = 0) {
  if (depth > 16 || value === null || typeof value !== "object") {
    return false;
  }
  if (Array.isArray(value)) {
    return value.some((item) => hasPrototypePollutionKey(item, depth + 1));
  }
  for (const key of Object.keys(value)) {
    if (FORBIDDEN_KEYS.has(key)) {
      return true;
    }
    if (hasPrototypePollutionKey(value[key], depth + 1)) {
      return true;
    }
  }
  return false;
}

export function normalizeAndValidateAddress(raw) {
  if (typeof raw !== "string") {
    return { valid: false, error: "Address must be a string" };
  }
  const trimmed = raw.trim();
  if (!/^0x[0-9a-fA-F]{40}$/.test(trimmed)) {
    return { valid: false, error: "Address must be a 40-hex-character 0x EVM address" };
  }
  if (!isAddress(trimmed)) {
    return { valid: false, error: "Invalid EIP-55 address checksum" };
  }
  try {
    return { valid: true, address: getAddress(trimmed) };
  } catch {
    return { valid: false, error: "Invalid EVM address" };
  }
}

export async function readJsonBody(req, maxBytes = 32_768) {
  return new Promise((resolve, reject) => {
    let size = 0;
    let settled = false;
    const chunks = [];
    req.on("data", (chunk) => {
      if (settled) return;
      size += chunk.length;
      if (size > maxBytes) {
        settled = true;
        chunks.length = 0;
        req.resume();
        reject(Object.assign(new Error("Request payload too large"), { statusCode: 413 }));
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (settled) return;
      settled = true;
      const text = Buffer.concat(chunks).toString("utf8").trim();
      if (!text) {
        resolve({});
        return;
      }
      try {
        // Detect raw __proto__ key even before JSON.parse strips it on plain object prototype
        if (/"(__proto__|constructor|prototype)"\s*:/.test(text)) {
          reject(
            Object.assign(new Error("Forbidden property key in request payload"), {
              statusCode: 400,
            })
          );
          return;
        }
        const parsed = JSON.parse(text);
        if (hasPrototypePollutionKey(parsed)) {
          reject(
            Object.assign(new Error("Forbidden property key in request payload"), {
              statusCode: 400,
            })
          );
          return;
        }
        resolve(parsed);
      } catch {
        reject(Object.assign(new Error("Invalid JSON request body"), { statusCode: 400 }));
      }
    });
    req.on("error", () => {
      if (settled) return;
      settled = true;
      reject(Object.assign(new Error("Failed to read request body"), { statusCode: 400 }));
    });
  });
}

export class SlidingWindowRateLimiter {
  constructor({ maxRequests = 60, windowMs = 60_000 } = {}) {
    this.maxRequests = maxRequests;
    this.windowMs = windowMs;
    this.buckets = new Map();
  }

  check(key) {
    const now = Date.now();
    const cutoff = now - this.windowMs;
    const list = this.buckets.get(key) ?? [];
    const active = list.filter((ts) => ts > cutoff);
    if (active.length >= this.maxRequests) {
      const oldest = active[0] ?? now;
      const retryAfterSec = Math.max(1, Math.ceil((oldest + this.windowMs - now) / 1000));
      this.buckets.set(key, active);
      return { allowed: false, remaining: 0, retryAfterSec };
    }
    active.push(now);
    this.buckets.set(key, active);
    if (this.buckets.size > 2000) {
      // Bound memory cleanly
      const firstKey = this.buckets.keys().next().value;
      if (firstKey !== undefined) this.buckets.delete(firstKey);
    }
    return {
      allowed: true,
      remaining: Math.max(0, this.maxRequests - active.length),
      retryAfterSec: 0,
    };
  }
}

export function sanitizeText(value, maxLen = 256) {
  if (typeof value !== "string") return "";
  return value.replace(/[<>"'`\u0000-\u001f]/g, "").trim().slice(0, maxLen);
}

export function applySecurityAndCorsHeaders(req, res, allowedOrigins) {
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) {
    res.setHeader(k, v);
  }
  const origin = req.headers.origin;
  if (origin && Array.isArray(allowedOrigins) && allowedOrigins.includes(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Vary", "Origin");
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  }
}

export function validateCsrfOrigin(req, allowedOrigins) {
  const method = (req.method || "GET").toUpperCase();
  if (method === "GET" || method === "HEAD" || method === "OPTIONS") {
    return { allowed: true };
  }
  const fetchSite = String(req.headers["sec-fetch-site"] || "").toLowerCase();
  if (fetchSite === "cross-site") {
    return {
      allowed: false,
      error: "Cross-site state-changing request blocked by Sec-Fetch-Site CSRF policy",
    };
  }
  const origin = req.headers.origin;
  if (origin && (!Array.isArray(allowedOrigins) || !allowedOrigins.includes(origin))) {
    return {
      allowed: false,
      error: "Request origin is not in the strict CORS allowlist",
    };
  }
  return { allowed: true };
}

export function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(body),
  });
  res.end(body);
}
