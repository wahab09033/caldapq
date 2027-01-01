import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { ExposureScanner } from "../src/scanner.mjs";
import { createScannerServer } from "../src/server.mjs";

const SAMPLE_EOA = "0x1111111111111111111111111111111111111111";
const SAMPLE_CONTRACT = "0x2222222222222222222222222222222222222222";
const SAMPLE_OWNER = "0x3333333333333333333333333333333333333333";
const ZERO_SLOT =
  "0x0000000000000000000000000000000000000000000000000000000000000000";

function padAddr(addr) {
  return "0x000000000000000000000000" + addr.slice(2).toLowerCase();
}

describe("Section 16.6: 4D Exposure Scanner Engine & API Hardening", () => {
  it("classifies EOA with signature evidence, EOA with nonce-only history, and EOA with nonce zero honestly", async () => {
    const mockRpc = async (_url, method, params) => {
      if (method === "eth_blockNumber") return "0x4ba0000";
      if (method === "eth_getCode") return "0x";
      if (method === "eth_getBalance") return "0x1bc16d674ec80000"; // 2 OKB
      if (method === "eth_getTransactionCount") return "0x59"; // 89 txs
      return ZERO_SLOT;
    };
    const scanner = new ExposureScanner({ rpcCall: mockRpc });

    // 1. EOA with nonce > 0 only -> POTENTIAL (never CONFIRMED solely from nonce!)
    const nonceOnly = await scanner.scan({ address: SAMPLE_EOA, chainId: 196 });
    assert.equal(nonceOnly.subjectType, "EOA");
    assert.equal(nonceOnly.riskDimensions.publicKeyExposure.status, "POTENTIAL");
    assert.ok(nonceOnly.coverage.limitations.length > 0);

    // 2. EOA with duplicate tx signature evidence -> CONFIRMED and deduplicated!
    const dupHash =
      "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const withSig = await scanner.scan({
      address: SAMPLE_EOA,
      chainId: 196,
      txSignatureEvidence: [
        { txHash: dupHash, blockNumber: 79283420 },
        { txHash: dupHash, blockNumber: 79283420 },
      ],
      bypassCache: true,
    });
    assert.equal(withSig.riskDimensions.publicKeyExposure.status, "CONFIRMED");
    assert.equal(
      withSig.riskDimensions.publicKeyExposure.evidenceIds.length,
      1,
      "Duplicate evidence MUST be deduplicated"
    );

    // 3. EOA with nonce 0 -> NOT_DETECTED with cross-chain limitation note
    const zeroNonceScanner = new ExposureScanner({
      rpcCall: async (_u, m) => {
        if (m === "eth_blockNumber") return "0x100";
        if (m === "eth_getCode") return "0x";
        if (m === "eth_getBalance") return "0x0";
        if (m === "eth_getTransactionCount") return "0x0";
        return ZERO_SLOT;
      },
    });
    const freshEoa = await zeroNonceScanner.scan({ address: SAMPLE_EOA, chainId: 196 });
    assert.equal(freshEoa.riskDimensions.publicKeyExposure.status, "NOT_DETECTED");
    assert.equal(freshEoa.riskDimensions.assetExposure.status, "NOT_DETECTED");
  });

  it("identifies standard Ownable EOA risk, EIP-1967 proxy as UNKNOWN (never safe), unsupported custom contract as UNKNOWN, and handles RPC failure cleanly", async () => {
    // 1. Standard Ownable owned by classical EOA
    const ownableScanner = new ExposureScanner({
      rpcCall: async (_u, method, params) => {
        if (method === "eth_blockNumber") return "0x200";
        if (method === "eth_getCode") {
          return params[0].toLowerCase() === SAMPLE_CONTRACT.toLowerCase()
            ? "0x60806040"
            : "0x";
        }
        if (method === "eth_getBalance") return "0xde0b6b3a7640000"; // 1 OKB
        if (method === "eth_getStorageAt") return ZERO_SLOT;
        if (method === "eth_call") {
          if (params[0].data === "0x8da5cb5b") return padAddr(SAMPLE_OWNER);
          throw new Error("not vault");
        }
        if (method === "eth_getTransactionCount") return "0x10";
        return ZERO_SLOT;
      },
    });
    const ownableReport = await ownableScanner.scan({
      address: SAMPLE_CONTRACT,
      chainId: 196,
    });
    assert.equal(ownableReport.overallStatus, "CONFIRMED_EXPOSURE");
    assert.equal(ownableReport.riskDimensions.authorizationWeakness.score, 92);
    assert.equal(ownableReport.riskDimensions.authorizationWeakness.tier.id, "CRITICAL");

    // 2. EIP-1967 proxy contract MUST NOT be labeled safe/PQ_PROTECTED!
    const proxyScanner = new ExposureScanner({
      rpcCall: async (_u, method, params) => {
        if (method === "eth_blockNumber") return "0x201";
        if (method === "eth_getCode") return "0x60806040";
        if (method === "eth_getBalance") return "0x0";
        if (method === "eth_getStorageAt") return padAddr(SAMPLE_OWNER); // non-zero EIP-1967 slot!
        if (method === "eth_call") throw new Error("no owner");
        return ZERO_SLOT;
      },
    });
    const proxyReport = await proxyScanner.scan({
      address: SAMPLE_CONTRACT,
      chainId: 196,
    });
    assert.equal(proxyReport.overallStatus, "UNKNOWN");
    assert.equal(proxyReport.meta.proxyDetected, true);
    assert.ok(proxyReport.coverage.checksUnsupported >= 1);
    assert.equal(proxyReport.riskDimensions.authorizationWeakness.score, null);
    assert.equal(proxyReport.riskDimensions.authorizationWeakness.tier.id, "UNKNOWN");

    // 3. Complete RPC failure -> overallStatus UNKNOWN, never silently 0 risk
    const failingScanner = new ExposureScanner({
      rpcCall: async () => {
        throw new Error("RPC timeout");
      },
    });
    const failReport = await failingScanner.scan({
      address: SAMPLE_CONTRACT,
      chainId: 196,
    });
    assert.equal(failReport.overallStatus, "UNKNOWN");
    assert.ok(failReport.coverage.checksFailed >= 2);
    assert.equal(failReport.riskDimensions.publicKeyExposure.score, null);
  });

  it("enforces HTTP security headers, prototype-pollution rejection, invalid address rejection, and 429 rate limiting", async () => {
    const mockScanner = new ExposureScanner({
      rpcCall: async (_u, m) => {
        if (m === "eth_blockNumber") return "0x300";
        if (m === "eth_getCode") return "0x";
        if (m === "eth_getBalance") return "0x0";
        if (m === "eth_getTransactionCount") return "0x0";
        return ZERO_SLOT;
      },
    });
    const server = createScannerServer({ scanner: mockScanner, rateLimitMax: 5 });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const { port } = server.address();
    const base = `http://127.0.0.1:${port}`;

    try {
      // 1. Health endpoint & security headers
      const hResp = await fetch(`${base}/v1/health`);
      assert.equal(hResp.status, 200);
      assert.equal(hResp.headers.get("x-frame-options"), "DENY");
      assert.equal(hResp.headers.get("x-content-type-options"), "nosniff");
      assert.ok(hResp.headers.get("strict-transport-security"));

      // 2. Prototype pollution payload rejected with 400
      const pollResp = await fetch(`${base}/v1/scans`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: `{"address":"${SAMPLE_EOA}","__proto__":{"polluted":true}}`,
      });
      assert.equal(pollResp.status, 400);

      // 2a. Oversized payload (>32KB) returns clean HTTP 413 without tearing down socket
      const bigResp = await fetch(`${base}/v1/scans`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ address: "0x" + "a".repeat(40000) }),
      });
      assert.equal(bigResp.status, 413);

      // 2b. Cross-site CSRF Sec-Fetch-Site and disallowed Origin rejected with 403
      const csrfResp = await fetch(`${base}/v1/scans`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "sec-fetch-site": "cross-site",
          origin: "https://evil.example",
        },
        body: JSON.stringify({ address: SAMPLE_EOA, chainId: 196 }),
      });
      assert.equal(csrfResp.status, 403);
      assert.equal(csrfResp.headers.get("access-control-allow-origin"), null);

      const badOriginResp = await fetch(`${base}/v1/scans`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://evil.example",
        },
        body: JSON.stringify({ address: SAMPLE_EOA, chainId: 196 }),
      });
      assert.equal(badOriginResp.status, 403);

      // 3. Valid POST /v1/scans with allowed Origin + GET /v1/scans/:scanId
      const sResp = await fetch(`${base}/v1/scans`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "http://127.0.0.1:5173",
        },
        body: JSON.stringify({ address: SAMPLE_EOA, chainId: 196 }),
      });
      assert.equal(sResp.status, 200);
      assert.equal(
        sResp.headers.get("access-control-allow-origin"),
        "http://127.0.0.1:5173"
      );
      const report = await sResp.json();
      assert.ok(report.scanId.startsWith("scan_"));

      const getResp = await fetch(`${base}/v1/scans/${report.scanId}`);
      assert.equal(getResp.status, 200);

      // 4. 5th request exceeds rateLimitMax=4 -> 429 Too Many Requests!
      const rlResp = await fetch(`${base}/v1/health`);
      assert.equal(rlResp.status, 429);
      assert.ok(rlResp.headers.get("retry-after"));
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  });

  it("scans real live X Layer Mainnet (Chain ID 196) contracts (USDT0 and WOKB) over live RPC", async () => {
    const liveScanner = new ExposureScanner();
    // Live X Layer Mainnet USDT0 & WOKB contracts
    const usdt0 = "0x779Ded0c9e1022225f8E0630b35a9b54bE713736";
    const wokb = "0xe538905cf8410324e03a5a23c1c177a474d59b2b";

    const rUsdt = await liveScanner.scan({ address: usdt0, chainId: 196 });
    assert.equal(rUsdt.chainId, 196);
    assert.equal(rUsdt.subjectType, "CONTRACT");
    assert.ok(rUsdt.observedAtBlock > 1_000_000);
    assert.ok(rUsdt.evidence.length >= 2);
    assert.equal(
      rUsdt.coverage.checksCompleted +
        rUsdt.coverage.checksUnsupported +
        rUsdt.coverage.checksFailed,
      rUsdt.coverage.checksAttempted,
      "Coverage counters must sum cleanly to checksAttempted"
    );

    const rWokb = await liveScanner.scan({ address: wokb, chainId: 196 });
    assert.equal(rWokb.chainId, 196);
    assert.equal(rWokb.subjectType, "CONTRACT");
    assert.ok(rWokb.observedAtBlock > 1_000_000);
  });
});
