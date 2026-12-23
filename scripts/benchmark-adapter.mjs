#!/usr/bin/env node
/**
 * Live Side-by-Side Benchmark: Node.js/TS Adapter vs Rust (axum + alloy) OIDC/OAuth Gateway
 *
 * Benchmarks against the REAL running 4-node Hyperledger Besu QBFT network:
 *   1. Node.js/TS `adapter/server.ts` (uncached `ethers.js`)
 *   2. Rust `rust-oauth-adapter` (`CACHE_MODE=off` — direct pooled `reqwest` + `alloy` ABI)
 *   3. Rust `rust-oauth-adapter` (`CACHE_MODE=block` — zero-stale QBFT block-synced cache)
 *
 * Verifies functional + AUTH-SEC-6 security parity BEFORE timing every engine!
 */
import assert from "node:assert/strict";
import { spawn, execSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");

const TOTAL_REQUESTS = Number(process.env.BENCH_REQUESTS ?? 400);
const CONCURRENCY = Number(process.env.BENCH_CONCURRENCY ?? 32);

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function getProcessRssMb(pid) {
  try {
    const out = execSync(`ps -o rss= -p ${pid}`, { encoding: "utf8" }).trim();
    const kb = Number.parseInt(out, 10);
    return Number.isFinite(kb) ? +(kb / 1024).toFixed(1) : null;
  } catch {
    return null;
  }
}

async function waitForHealth(url, timeoutMs = 15000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(`${url}/health`);
      if (res.ok) return await res.json();
    } catch {
      // retry
    }
    await sleep(150);
  }
  throw new Error(`Timed out waiting for ${url}/health`);
}

function percentile(sorted, p) {
  const idx = Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length));
  return sorted[idx];
}

async function runLoad(baseUrl, pathAndOpts, total, concurrency) {
  const latencies = [];
  let okCount = 0;
  let nextIdx = 0;
  const startAll = performance.now();

  async function worker() {
    while (true) {
      const i = nextIdx++;
      if (i >= total) break;
      const t0 = performance.now();
      const res = await fetch(`${baseUrl}${pathAndOpts.path}`, pathAndOpts.init);
      await res.text();
      const dt = performance.now() - t0;
      latencies.push(dt);
      if (res.status === pathAndOpts.expectedStatus) okCount++;
    }
  }

  await Promise.all(Array.from({ length: concurrency }, () => worker()));
  const elapsedSec = (performance.now() - startAll) / 1000;
  latencies.sort((a, b) => a - b);
  const mean = latencies.reduce((a, b) => a + b, 0) / latencies.length;

  return {
    rps: +(total / elapsedSec).toFixed(1),
    meanMs: +mean.toFixed(2),
    p50Ms: +percentile(latencies, 50).toFixed(2),
    p95Ms: +percentile(latencies, 95).toFixed(2),
    p99Ms: +percentile(latencies, 99).toFixed(2),
    okCount,
    total,
  };
}

async function benchmarkEngine(label, cmd, args, env, port) {
  const baseUrl = `http://127.0.0.1:${port}`;
  const child = spawn(cmd, args, {
    cwd: rootDir,
    detached: true,
    env: { ...process.env, ADAPTER_HOST: "127.0.0.1", ADAPTER_PORT: String(port), ...env },
    stdio: ["ignore", "pipe", "pipe"],
  });

  let stderr = "";
  child.stderr.on("data", (d) => { stderr += d.toString(); });

  try {
    await waitForHealth(baseUrl);

    // 1. Functional + W3C DID Core v1.0 + AUTH-SEC-6 + AUDIT-SEC-5 + DEEP-SEC-3 security parity check
    const disc = await fetch(`${baseUrl}/.well-known/openid-configuration`);
    assert.equal(disc.status, 200, `${label} discovery failed`);
    assert.ok(
      (disc.headers.get("strict-transport-security") ?? "").includes("max-age=31536000"),
      `${label} missing native HSTS header (DEEP-SEC-3)`
    );
    assert.ok(
      (disc.headers.get("content-security-policy") ?? "").includes("frame-ancestors 'none'"),
      `${label} missing native CSP header (DEEP-SEC-3)`
    );
    const didRes = await fetch(`${baseUrl}/did/did:besu:13370:handle:alice`);
    assert.equal(didRes.status, 200, `${label} W3C DID Resolution failed`);
    assert.ok(
      (didRes.headers.get("content-type") ?? "").includes("https://w3id.org/did-resolution"),
      `${label} W3C DID Resolution content-type mismatch`
    );
    const didJson = await didRes.json();
    assert.ok(
      Array.isArray(didJson?.didDocument?.["@context"]) &&
        didJson.didDocument["@context"].includes("https://www.w3.org/ns/did/v1"),
      `${label} W3C DID Core v1.0 @context missing`
    );
    const unauthUserInfo = await fetch(`${baseUrl}/oauth/userinfo`, {
      headers: { Authorization: "Bearer 0x" + "11".repeat(32) },
    });
    assert.equal(unauthUserInfo.status, 401, `${label} MUST reject unsigned /oauth/userinfo (AUTH-SEC-6)`);
    const badNullJson = await fetch(`${baseUrl}/oauth/verify-pop`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "null",
    });
    assert.equal(badNullJson.status, 400, `${label} MUST return 400 on non-object JSON body (AUDIT-SEC-5)`);

    // Warmup
    await runLoad(
      baseUrl,
      {
        path: "/oauth/introspect",
        init: {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: `token=0x${"ab".repeat(32)}`,
        },
        expectedStatus: 200,
      },
      20,
      4
    );

    const introspect = await runLoad(
      baseUrl,
      {
        path: "/oauth/introspect",
        init: {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: `token=0x${"ab".repeat(32)}`,
        },
        expectedStatus: 200,
      },
      TOTAL_REQUESTS,
      CONCURRENCY
    );

    const discovery = await runLoad(
      baseUrl,
      { path: "/.well-known/openid-configuration", init: { method: "GET" }, expectedStatus: 200 },
      TOTAL_REQUESTS,
      CONCURRENCY
    );

    // Let Nginx per-IP burst bucket recover before multi-call uncached DID resolution load
    await sleep(1200);
    const didResolution = await runLoad(
      baseUrl,
      { path: "/did/did:besu:13370:handle:alice", init: { method: "GET" }, expectedStatus: 200 },
      TOTAL_REQUESTS,
      CONCURRENCY
    );

    const rssMb = getProcessRssMb(child.pid);
    assert.equal(introspect.okCount, introspect.total, `${label} /oauth/introspect had non-200 errors (${introspect.okCount}/${introspect.total})`);
    assert.equal(discovery.okCount, discovery.total, `${label} /.well-known/openid-configuration had non-200 errors (${discovery.okCount}/${discovery.total})`);
    assert.equal(didResolution.okCount, didResolution.total, `${label} /did/... had non-200 errors (${didResolution.okCount}/${didResolution.total})`);
    return { label, rssMb, introspect, discovery, didResolution };
  } catch (err) {
    throw new Error(`${label} failed: ${err.message}\n${stderr}`);
  } finally {
    // Kill entire process group (-pid) so npx -> tsx -> node grandchildren never linger as orphans on Linux
    if (child.pid) {
      try { process.kill(-child.pid, "SIGTERM"); } catch {}
    } else {
      child.kill("SIGTERM");
    }
    await sleep(300);
    if (child.pid) {
      try { process.kill(-child.pid, "SIGKILL"); } catch {}
    }
    child.stdout?.destroy();
    child.stderr?.destroy();
  }
}

async function main() {
  const rustBin = path.join(rootDir, "rust-services", "target", "release", "rust-oauth-adapter");
  console.log(`\n================================================================================`);
  console.log(`  LIVE BENCHMARK: Node.js/TS Adapter vs Rust (axum + alloy) Gateway on Besu QBFT`);
  console.log(`  Load: ${TOTAL_REQUESTS} reqs/endpoint @ concurrency=${CONCURRENCY}`);
  console.log(`================================================================================\n`);

  const nodeRes = await benchmarkEngine(
    "Node.js/TS (adapter/server.ts)",
    "npx",
    ["tsx", "adapter/server.ts"],
    {},
    18080
  );
  await sleep(1500);
  const rustUncached = await benchmarkEngine(
    "Rust (axum+alloy, CACHE_MODE=off)",
    rustBin,
    [],
    { CACHE_MODE: "off" },
    18081
  );
  await sleep(1500);
  const rustCached = await benchmarkEngine(
    "Rust (axum+alloy, CACHE_MODE=block)",
    rustBin,
    [],
    { CACHE_MODE: "block" },
    18082
  );

  for (const r of [nodeRes, rustUncached, rustCached]) {
    console.log(`[${r.label}] RSS=${r.rssMb ?? "?"} MB`);
    console.log(
      `  POST /oauth/introspect                 : ${r.introspect.rps} req/s | mean=${r.introspect.meanMs}ms p50=${r.introspect.p50Ms}ms p95=${r.introspect.p95Ms}ms p99=${r.introspect.p99Ms}ms (${r.introspect.okCount}/${r.introspect.total} OK)`
    );
    console.log(
      `  GET  /.well-known/openid-configuration : ${r.discovery.rps} req/s | mean=${r.discovery.meanMs}ms p50=${r.discovery.p50Ms}ms p95=${r.discovery.p95Ms}ms p99=${r.discovery.p99Ms}ms (${r.discovery.okCount}/${r.discovery.total} OK)`
    );
    console.log(
      `  GET  /did/did:besu:13370:handle:alice  : ${r.didResolution.rps} req/s | mean=${r.didResolution.meanMs}ms p50=${r.didResolution.p50Ms}ms p95=${r.didResolution.p95Ms}ms p99=${r.didResolution.p99Ms}ms (${r.didResolution.okCount}/${r.didResolution.total} OK)`
    );
  }

  const speedupUncached = +(rustUncached.introspect.rps / nodeRes.introspect.rps).toFixed(2);
  const speedupCached = +(rustCached.introspect.rps / nodeRes.introspect.rps).toFixed(2);
  const speedupDid = +(rustCached.didResolution.rps / nodeRes.didResolution.rps).toFixed(2);
  console.log(`\nSpeedup vs Node.js:`);
  console.log(`  - /oauth/introspect (Rust direct RPC): ${speedupUncached}x RPS`);
  console.log(`  - /oauth/introspect (Rust block sync): ${speedupCached}x RPS`);
  console.log(`  - /did/{did} W3C DID (Rust block sync): ${speedupDid}x RPS\n`);
  process.exit(0);
}

main().catch((err) => {
  console.error("[benchmark-adapter] FAILED:", err);
  process.exit(1);
});
