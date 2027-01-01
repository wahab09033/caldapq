import http from "node:http";
import { URL } from "node:url";
import { ExposureScanner } from "./scanner.mjs";
import {
  applySecurityAndCorsHeaders,
  normalizeAndValidateAddress,
  readJsonBody,
  sendJson,
  SlidingWindowRateLimiter,
  validateCsrfOrigin,
} from "./security.mjs";

export function createScannerServer({
  scanner = new ExposureScanner(),
  rateLimitMax = 60,
  rateLimitWindowMs = 60_000,
  allowedOrigins = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:4173",
    "http://127.0.0.1:4173",
  ],
} = {}) {
  const limiter = new SlidingWindowRateLimiter({
    maxRequests: rateLimitMax,
    windowMs: rateLimitWindowMs,
  });

  return http.createServer(async (req, res) => {
    applySecurityAndCorsHeaders(req, res, allowedOrigins);

    if (req.method === "OPTIONS") {
      res.writeHead(204);
      res.end();
      return;
    }

    const csrfCheck = validateCsrfOrigin(req, allowedOrigins);
    if (!csrfCheck.allowed) {
      sendJson(res, 403, { error: csrfCheck.error });
      return;
    }

    const clientIp =
      String(req.headers["x-forwarded-for"] || req.socket.remoteAddress || "local")
        .split(",")[0]
        .trim();
    const rate = limiter.check(clientIp);
    res.setHeader("X-RateLimit-Remaining", String(rate.remaining));
    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSec));
      sendJson(res, 429, {
        error: "Rate limit exceeded. Retry later.",
        retryAfterSeconds: rate.retryAfterSec,
      });
      return;
    }

    const parsedUrl = new URL(req.url || "/", "http://localhost");
    const pathname = parsedUrl.pathname.replace(/\/+$/, "") || "/";
    const chainIdParam = Number(parsedUrl.searchParams.get("chainId") || 196);

    try {
      // GET /v1/health
      if (req.method === "GET" && pathname === "/v1/health") {
        sendJson(res, 200, {
          status: "ok",
          service: "caldapq-scanner-api",
          version: "2.0.0",
          mode: "read-only-non-custodial",
          supportedChains: [196, 1952],
          timestamp: Date.now(),
        });
        return;
      }

      // POST /v1/scans
      if (req.method === "POST" && pathname === "/v1/scans") {
        const body = await readJsonBody(req);
        const report = await scanner.scan({
          address: body.address,
          chainId: body.chainId ?? 196,
          txSignatureEvidence: body.txSignatureEvidence ?? [],
          bypassCache: Boolean(body.bypassCache),
        });
        sendJson(res, 200, report);
        return;
      }

      // GET /v1/scans/:scanId
      const scanMatch = pathname.match(/^\/v1\/scans\/([a-zA-Z0-9_-]+)$/);
      if (req.method === "GET" && scanMatch) {
        const report = scanner.getScanById(scanMatch[1]);
        if (!report) {
          sendJson(res, 404, { error: "Scan report not found or expired from cache" });
          return;
        }
        sendJson(res, 200, report);
        return;
      }

      // GET /v1/vaults/:address
      const vaultMatch = pathname.match(/^\/v1\/vaults\/(0x[0-9a-fA-F]{40})$/);
      if (req.method === "GET" && vaultMatch) {
        const data = await scanner.inspectVaultState(vaultMatch[1], chainIdParam);
        sendJson(res, 200, data);
        return;
      }

      // GET /v1/vaults/:address/activity
      const actMatch = pathname.match(/^\/v1\/vaults\/(0x[0-9a-fA-F]{40})\/activity$/);
      if (req.method === "GET" && actMatch) {
        if (chainIdParam !== 196 && chainIdParam !== 1952) {
          sendJson(res, 400, { error: "Unsupported chainId. Use 196 (Mainnet) or 1952 (Testnet)." });
          return;
        }
        const check = normalizeAndValidateAddress(actMatch[1]);
        if (!check.valid) {
          sendJson(res, 400, { error: check.error });
          return;
        }
        sendJson(res, 200, {
          chainId: chainIdParam,
          vault: check.address,
          events: [],
          limitations: [
            "Real-time event stream queries live onchain contract logs directly from X Layer RPC when a deployed vault is attached.",
          ],
        });
        return;
      }

      // GET /v1/attestations/:subject
      const attMatch = pathname.match(/^\/v1\/attestations\/(0x[0-9a-fA-F]{40})$/);
      if (req.method === "GET" && attMatch) {
        const report = await scanner.scan({
          address: attMatch[1],
          chainId: chainIdParam,
        });
        sendJson(res, 200, {
          chainId: report.chainId,
          observedAtBlock: report.observedAtBlock,
          subject: report.subject,
          pqProtection: report.riskDimensions.pqProtection,
          overallStatus: report.overallStatus,
          evidence: report.evidence.filter((e) => e.category === "PQ_PROTECTION"),
          limitations: report.coverage.limitations,
        });
        return;
      }

      // GET /v1/protocols/:address/analysis
      const protoMatch = pathname.match(/^\/v1\/protocols\/(0x[0-9a-fA-F]{40})\/analysis$/);
      if (req.method === "GET" && protoMatch) {
        const report = await scanner.scan({
          address: protoMatch[1],
          chainId: chainIdParam,
        });
        sendJson(res, 200, {
          chainId: report.chainId,
          observedAtBlock: report.observedAtBlock,
          target: report.subject,
          subjectType: report.subjectType,
          contractOwner: report.meta.contractOwner,
          proxyDetected: report.meta.proxyDetected,
          authorizationWeakness: report.riskDimensions.authorizationWeakness,
          pqProtection: report.riskDimensions.pqProtection,
          coverage: report.coverage,
          evidence: report.evidence,
        });
        return;
      }

      sendJson(res, 404, { error: "Route not found" });
    } catch (err) {
      const code = Number(err.statusCode) || 500;
      sendJson(res, code, {
        error: code >= 500 ? "Internal scanner error" : err.message,
      });
    }
  });
}

// Start standalone HTTP server when invoked directly
const isMain =
  process.argv[1] &&
  import.meta.url.endsWith(process.argv[1].replace(/\\/g, "/").split("/").pop());

if (isMain) {
  const port = Number(process.env.PORT || 8787);
  const origins = process.env.ALLOWED_ORIGINS
    ? process.env.ALLOWED_ORIGINS.split(",")
        .map((s) => s.trim())
        .filter((s) => s && s !== "*")
    : [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:4173",
        "http://127.0.0.1:4173",
      ];
  const server = createScannerServer({ allowedOrigins: origins });
  server.listen(port, "127.0.0.1", () => {
    console.log(`CaldaPQ 4D Exposure Scanner API listening on http://127.0.0.1:${port}`);
  });
}
