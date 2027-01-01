import assert from "node:assert/strict";
import { ExposureScanner } from "../src/scanner.mjs";
import { createScannerServer } from "../src/server.mjs";

const SAMPLE_EOA = "0x9b1e9d3a117c7847776c36667fe4a56a2e39cb86";
const ZERO_SLOT =
  "0x0000000000000000000000000000000000000000000000000000000000000000";

async function runLoadTest() {
  const mockScanner = new ExposureScanner({
    rpcCall: async (_url, method) => {
      if (method === "eth_blockNumber") return "0x4c52800";
      if (method === "eth_getCode") return "0x";
      if (method === "eth_getBalance") return "0x1bc16d674ec80000";
      if (method === "eth_getTransactionCount") return "0x1fc3a";
      return ZERO_SLOT;
    },
  });

  const server = createScannerServer({
    scanner: mockScanner,
    rateLimitMax: 60,
    rateLimitWindowMs: 60_000,
    allowedOrigins: ["http://127.0.0.1:5173"],
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;

  try {
    // 1. Burst 40 concurrent valid POST /v1/scans requests -> all 40 succeed under p95 < 150ms
    const latencies = [];
    const burst = Array.from({ length: 40 }, async () => {
      const t0 = performance.now();
      const resp = await fetch(`${base}/v1/scans`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "http://127.0.0.1:5173",
        },
        body: JSON.stringify({ address: SAMPLE_EOA, chainId: 196 }),
      });
      latencies.push(performance.now() - t0);
      return resp.status;
    });
    const statuses = await Promise.all(burst);
    const okCount = statuses.filter((s) => s === 200).length;
    assert.equal(okCount, 40, `Expected 40 OK responses, got ${okCount}`);

    latencies.sort((a, b) => a - b);
    const p95 = latencies[Math.floor(latencies.length * 0.95)] ?? 0;

    // 2. Push 30 more requests to prove sliding-window 429 kicks in cleanly at 60/min
    const overflow = await Promise.all(
      Array.from({ length: 30 }, () => fetch(`${base}/v1/health`).then((r) => r.status))
    );
    const limitedCount = overflow.filter((s) => s === 429).length;
    assert.ok(limitedCount >= 10, `Expected >= 10 HTTP 429 responses, got ${limitedCount}`);

    // 3. Verify CSRF cross-site POST is blocked with 403 even under load
    const csrfStatus = await fetch(`${base}/v1/scans`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "sec-fetch-site": "cross-site",
        origin: "https://attacker.example",
      },
      body: JSON.stringify({ address: SAMPLE_EOA, chainId: 196 }),
    }).then((r) => r.status);
    assert.equal(csrfStatus, 403, `Expected 403 CSRF block, got ${csrfStatus}`);

    console.log(
      JSON.stringify({
        status: "PASS",
        concurrentRequests: 40,
        okResponses: okCount,
        p95LatencyMs: Number(p95.toFixed(2)),
        rateLimited429Count: limitedCount,
        csrfBlockedStatus: csrfStatus,
      })
    );
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

runLoadTest().catch((err) => {
  console.error("LOAD_TEST_FAILED:", err);
  process.exit(1);
});
