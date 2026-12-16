#!/usr/bin/env tsx
/**
 * Optional 100% Stateless HTTP Standards Adapter for Legacy OAuth 2.0 Consumers
 *
 * ZERO database, ZERO in-memory token state, ZERO private keys!
 * Purely translates standard HTTP RFC 8414 / RFC 7662 / RFC 9449 read-only requests
 * into zero-gas `eth_call` smart contract queries against the Hyperledger Besu QBFT blockchain.
 *
 * Endpoints:
 *   GET  /health                               -> Live Besu QBFT block height & validator quorum
 *   GET  /.well-known/oauth-authorization-server -> RFC 8414 Authorization Server Metadata JSON
 *   POST /oauth/introspect                     -> RFC 7662 Token Introspection (form-urlencoded or JSON)
 *   POST /oauth/verify-pop                     -> RFC 9449 EIP-712 Proof-of-Possession view verification
 */
import http from "node:http";
import { URLSearchParams } from "node:url";
import { ethers } from "ethers";
import { OnChainOAuthClient, computeScopeId } from "../sdk/src/oauthClient";

const HOST = process.env.ADAPTER_HOST ?? "127.0.0.1";
const PORT = Number(process.env.ADAPTER_PORT ?? "8080");
const MAX_BODY_BYTES = 16 * 1024;

function sendJson(res: http.ServerResponse, status: number, payload: unknown) {
  const body = JSON.stringify(payload, (_k, v) => (typeof v === "bigint" ? v.toString() : v), 2);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "Pragma": "no-cache",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
  });
  res.end(body);
}

function readBody(req: http.IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on("data", (chunk: Buffer) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        reject(new Error("Payload too large"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function parseParams(contentType: string | undefined, raw: string): Record<string, string> {
  if (contentType && contentType.includes("application/json")) {
    return JSON.parse(raw || "{}") as Record<string, string>;
  }
  const params = new URLSearchParams(raw);
  const out: Record<string, string> = {};
  for (const [k, v] of params.entries()) out[k] = v;
  return out;
}

export function createStatelessOAuthAdapter(sdk?: OnChainOAuthClient) {
  const client = sdk ?? new OnChainOAuthClient();
  const scopeNameByHash = new Map<string, string>();
  for (const s of Object.values(client.manifest.scopes)) {
    scopeNameByHash.set(s.scopeId.toLowerCase(), s.name);
  }

  return http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? "/", `http://${HOST}:${PORT}`);

      if (req.method === "GET" && url.pathname === "/health") {
        const health = await client.getNetworkHealth();
        return sendJson(res, 200, {
          status: health.validators.length >= 3 ? "ok" : "degraded",
          stateless: true,
          chainId: health.chainId,
          blockNumber: health.blockNumber,
          peerCount: health.peerCount,
          activeValidators: health.validators.length,
        });
      }

      if (req.method === "GET" && url.pathname === "/.well-known/oauth-authorization-server") {
        const meta = await client.getServerMetadata();
        const issuer = `evm:${meta.chainId}:${meta.authorizationServer}`;
        return sendJson(res, 200, {
          issuer,
          protocol_version: meta.protocolVersion,
          blockchain_rpc_endpoint: client.manifest.network.rpcUrl,
          authorization_server_contract: meta.authorizationServer,
          token_manager_contract: meta.tokenManager,
          client_registry_contract: meta.clientRegistry,
          scope_registry_contract: meta.scopeRegistry,
          introspection_endpoint: `http://${HOST}:${PORT}/oauth/introspect`,
          pop_verification_endpoint: `http://${HOST}:${PORT}/oauth/verify-pop`,
          grant_types_supported: [
            "authorization_code",
            "client_credentials",
            "refresh_token",
            "urn:ietf:params:oauth:grant-type:device_code",
          ],
          code_challenge_methods_supported: [meta.pkceMethod],
          token_endpoint_auth_methods_supported: ["private_key_evm_sender", "eip712_signed_consent"],
          dpop_signing_alg_values_supported: ["secp256k1-EIP712", "ERC1271"],
          scopes_supported: Object.keys(client.manifest.scopes),
          eip712_domain_separator: meta.eip712DomainSeparator,
        });
      }

      if (req.method === "POST" && url.pathname === "/oauth/introspect") {
        const raw = await readBody(req);
        const body = parseParams(req.headers["content-type"], raw);
        const tokenId = (body.token ?? body.tokenId ?? "").trim();
        if (!/^0x[0-9a-fA-F]{64}$/.test(tokenId)) {
          return sendJson(res, 400, { error: "invalid_request", error_description: "token must be 32-byte hex" });
        }

        const info = await client.introspect(tokenId);
        if (!info.active) {
          return sendJson(res, 200, { active: false });
        }

        const scopeNames = Array.from(info.scopeIds as string[]).map(
          (h) => scopeNameByHash.get(h.toLowerCase()) ?? h
        );
        return sendJson(res, 200, {
          active: true,
          sub: info.subject,
          client_id: info.clientId,
          scope: scopeNames.join(" "),
          token_type: Number(info.tokenType) === 0 ? "DPoP" : "refresh_token",
          iat: Number(info.issuedAt),
          exp: Number(info.expiresAt),
          jti: info.tokenId,
          cnf: { evm_address: info.cnfKey },
          family_id: info.familyId,
        });
      }

      if (req.method === "POST" && url.pathname === "/oauth/verify-pop") {
        const raw = await readBody(req);
        const payload = JSON.parse(raw || "{}") as {
          pop?: {
            tokenId: string;
            targetResource: string;
            targetSelector: string;
            nonce: string | number;
            deadline: string | number;
          };
          requiredScope?: string;
          signature?: string;
        };
        if (!payload.pop || !payload.signature) {
          return sendJson(res, 400, { error: "invalid_request", error_description: "Missing pop or signature" });
        }
        const scopeHash = payload.requiredScope ? computeScopeId(payload.requiredScope) : ethers.ZeroHash;
        const [active, subject, clientId] = await client.tokenManager.verifyPopView(
          {
            tokenId: payload.pop.tokenId,
            targetResource: payload.pop.targetResource,
            targetSelector: payload.pop.targetSelector,
            nonce: BigInt(payload.pop.nonce),
            deadline: BigInt(payload.pop.deadline),
          },
          scopeHash,
          payload.signature
        );
        return sendJson(res, 200, { active, sub: subject, client_id: clientId });
      }

      return sendJson(res, 404, { error: "not_found" });
    } catch (err) {
      return sendJson(res, 500, {
        error: "server_error",
        error_description: err instanceof Error ? err.message : String(err),
      });
    }
  });
}

if (require.main === module) {
  const server = createStatelessOAuthAdapter();
  server.listen(PORT, HOST, () => {
    console.log(`[oauth-adapter] 100% Stateless HTTP->On-Chain OAuth 2.0 Adapter listening on http://${HOST}:${PORT}`);
    console.log(`  - GET  http://${HOST}:${PORT}/.well-known/oauth-authorization-server`);
    console.log(`  - POST http://${HOST}:${PORT}/oauth/introspect`);
    console.log(`  - POST http://${HOST}:${PORT}/oauth/verify-pop`);
    console.log(`  - GET  http://${HOST}:${PORT}/health`);
  });
}
