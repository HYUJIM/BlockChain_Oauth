#!/usr/bin/env tsx
/**
 * Optional 100% Stateless HTTP Standards Adapter for OAuth 2.0 + OpenID Connect (OIDC) Consumers
 *
 * ZERO database, ZERO in-memory token/session state, ZERO private keys!
 * Purely translates standard HTTP RFC 8414 / OIDC Discovery 1.0 / OIDC UserInfo /
 * RFC 7662 / RFC 9449 / Session Verification read-only requests into zero-gas `eth_call`
 * smart contract queries against the Hyperledger Besu QBFT blockchain.
 *
 * Endpoints:
 *   GET  /health                                  -> Live Besu QBFT block height & validator quorum
 *   GET  /.well-known/oauth-authorization-server  -> RFC 8414 Authorization Server Metadata JSON
 *   GET  /.well-known/openid-configuration        -> OpenID Connect Discovery 1.0 Metadata JSON
 *   GET  /oauth/userinfo                          -> OIDC Core §5.3 UserInfo (Bearer OAuth AT or X-Session-Id)
 *   POST /oauth/introspect                        -> RFC 7662 Token Introspection (form-urlencoded or JSON)
 *   POST /oauth/verify-pop                        -> RFC 9449 EIP-712 Proof-of-Possession view verification
 *   POST /auth/verify-session                     -> On-Chain Login Session & Session PoP verification
 */
import http from "node:http";
import { URLSearchParams } from "node:url";
import { ethers } from "ethers";
import { OnChainOAuthClient, computeScopeId } from "../sdk/src/oauthClient";
import { computeDomainHash, formatDid } from "../sdk/src/authClient";

const HOST = process.env.ADAPTER_HOST ?? "127.0.0.1";
const PORT = Number(process.env.ADAPTER_PORT ?? "8080");
const MAX_BODY_BYTES = 16 * 1024;
// AUTH-SEC-6 FIX: On-chain tokenId & sessionId are public event identifiers!
// By default, `/oauth/userinfo` and `/auth/verify-session` REQUIRE cryptographic Proof-of-Possession (PoP).
// Only enable unsigned lookup inside an isolated private backend network (never internet-facing).
const ALLOW_UNSIGNED_INTERNAL_LOOKUP = process.env.ALLOW_UNSIGNED_INTERNAL_LOOKUP === "true";
const SCOPE_OPENID = computeScopeId("openid");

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

      if (
        req.method === "GET" &&
        (url.pathname === "/.well-known/oauth-authorization-server" ||
          url.pathname === "/.well-known/openid-configuration")
      ) {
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
          identity_registry_contract: client.manifest.contracts.OnChainIdentityRegistry,
          session_manager_contract: client.manifest.contracts.OnChainSessionManager,
          userinfo_endpoint: `http://${HOST}:${PORT}/oauth/userinfo`,
          introspection_endpoint: `http://${HOST}:${PORT}/oauth/introspect`,
          pop_verification_endpoint: `http://${HOST}:${PORT}/oauth/verify-pop`,
          session_verification_endpoint: `http://${HOST}:${PORT}/auth/verify-session`,
          grant_types_supported: [
            "authorization_code",
            "client_credentials",
            "refresh_token",
            "urn:ietf:params:oauth:grant-type:device_code",
          ],
          response_types_supported: ["code"],
          subject_types_supported: ["public"],
          did_method_supported: `did:besu:${meta.chainId}`,
          acr_values_supported: [
            "urn:besu:acr:aal1:wallet",
            "urn:besu:acr:aal2:passkey",
            "urn:besu:acr:aal2:oauth-dpop",
            "urn:besu:acr:aal3:mfa",
          ],
          amr_values_supported: ["wallet_eip712", "webauthn_p256", "mfa_wallet_passkey", "oauth_dpop"],
          claims_supported: [
            "sub",
            "preferred_username",
            "identity_id",
            "evm_address",
            "roles",
            "auth_time",
            "exp",
            "acr",
            "amr",
            "mfa_enabled",
            "metadata_hash",
            "encrypted_metadata_uri",
          ],
          code_challenge_methods_supported: [meta.pkceMethod],
          token_endpoint_auth_methods_supported: ["private_key_evm_sender", "eip712_signed_consent"],
          dpop_signing_alg_values_supported: ["secp256k1-EIP712", "ERC1271", "ES256-WebAuthn"],
          scopes_supported: Object.keys(client.manifest.scopes),
          eip712_domain_separator: meta.eip712DomainSeparator,
        });
      }

      if ((req.method === "GET" || req.method === "POST") && url.pathname === "/oauth/userinfo") {
        // AUTH-SEC-6: Parse Proof-of-Possession assertion (from POST body or X-Pop-Assertion / X-Pop-Signature headers)
        let bodyObj: Record<string, unknown> = {};
        if (req.method === "POST") {
          const raw = await readBody(req);
          bodyObj = JSON.parse(raw || "{}") as Record<string, unknown>;
        } else if (req.headers["x-pop-assertion"] && req.headers["x-pop-signature"]) {
          const rawHeader = String(req.headers["x-pop-assertion"]);
          const decoded = rawHeader.trim().startsWith("{")
            ? rawHeader
            : Buffer.from(rawHeader, "base64url").toString("utf8");
          bodyObj = {
            pop: JSON.parse(decoded),
            signature: String(req.headers["x-pop-signature"]),
          };
        }

        let claims;
        if (bodyObj.pop && typeof bodyObj.signature === "string") {
          const pop = bodyObj.pop as Record<string, string | number>;
          if (typeof pop.tokenId === "string" && /^0x[0-9a-fA-F]{64}$/.test(pop.tokenId)) {
            // Cryptographic OAuth 2.0 DPoP verification (`cnfKey` signature + live `openid` scope)
            const [popOk] = await client.tokenManager.verifyPopView(
              {
                tokenId: pop.tokenId,
                targetResource: String(pop.targetResource),
                targetSelector: String(pop.targetSelector),
                nonce: BigInt(pop.nonce),
                deadline: BigInt(pop.deadline),
              },
              SCOPE_OPENID,
              bodyObj.signature
            );
            if (!popOk) {
              return sendJson(res, 401, { error: "invalid_pop", error_description: "OAuth DPoP signature verification failed" });
            }
            claims = await client.sessionManager.getOidcClaimsForOAuthToken(pop.tokenId);
          } else if (typeof pop.sessionId === "string" && /^0x[0-9a-fA-F]{64}$/.test(pop.sessionId)) {
            // Cryptographic On-Chain Session PoP verification (`sessionKey` signature + domainHash)
            const [sessPopOk] = await client.sessionManager.verifySessionPopView(
              {
                sessionId: pop.sessionId,
                domainHash: String(pop.domainHash),
                actionHash: String(pop.actionHash),
                nonce: BigInt(pop.nonce),
                deadline: BigInt(pop.deadline),
              },
              bodyObj.signature
            );
            if (!sessPopOk) {
              return sendJson(res, 401, { error: "invalid_pop", error_description: "Session PoP signature verification failed" });
            }
            claims = await client.sessionManager.getOidcClaims(pop.sessionId, String(pop.domainHash));
          } else {
            return sendJson(res, 400, { error: "invalid_request", error_description: "PoP must include 32-byte tokenId or sessionId" });
          }
        } else {
          if (!ALLOW_UNSIGNED_INTERNAL_LOOKUP) {
            return sendJson(res, 401, {
              error: "pop_required",
              error_description:
                "On-chain tokenId/sessionId are public identifiers; provide cryptographic PoP (POST {pop, signature} or X-Pop-Assertion + X-Pop-Signature headers).",
            });
          }
          const authHeader = String(req.headers["authorization"] ?? "").trim();
          const sessionHeader = String(req.headers["x-session-id"] ?? "").trim();
          const expectedDomain = String(req.headers["x-expected-domain"] ?? "").trim();
          if (authHeader.toLowerCase().startsWith("bearer ")) {
            const tokenId = authHeader.slice(7).trim();
            if (!/^0x[0-9a-fA-F]{64}$/.test(tokenId)) {
              return sendJson(res, 400, { error: "invalid_request", error_description: "Bearer token must be 32-byte hex" });
            }
            claims = await client.sessionManager.getOidcClaimsForOAuthToken(tokenId);
          } else if (/^0x[0-9a-fA-F]{64}$/.test(sessionHeader)) {
            const domainHash = expectedDomain ? computeDomainHash(expectedDomain) : ethers.ZeroHash;
            claims = await client.sessionManager.getOidcClaims(sessionHeader, domainHash);
          } else {
            return sendJson(res, 401, { error: "invalid_token", error_description: "Missing credential" });
          }
        }

        if (!claims.active) {
          return sendJson(res, 401, { error: "invalid_token", error_description: "Token/session inactive, frozen, or missing openid scope" });
        }

        const amrMap = ["wallet_eip712", "webauthn_p256", "mfa_wallet_passkey", "oauth_dpop"];
        const methodIdx = Number(claims.authMethod);
        return sendJson(res, 200, {
          sub: formatDid(client.manifest.network.chainId, claims.owner),
          preferred_username: claims.handle || undefined,
          identity_id: claims.identityId,
          evm_address: claims.owner,
          roles: claims.roles.toString(),
          auth_time: Number(claims.authTime),
          exp: Number(claims.expiresAt),
          acr: claims.acr,
          amr: [amrMap[methodIdx] ?? "unknown"],
          mfa_enabled: Boolean(claims.mfaEnabled),
          metadata_hash: claims.metadataHash,
          encrypted_metadata_uri: claims.encryptedMetadataUri || undefined,
        });
      }

      if (req.method === "POST" && url.pathname === "/auth/verify-session") {
        const raw = await readBody(req);
        const payload = JSON.parse(raw || "{}") as {
          sessionId?: string;
          expectedDomain?: string;
          pop?: {
            sessionId: string;
            domainHash: string;
            actionHash: string;
            nonce: string | number;
            deadline: string | number;
          };
          signature?: string;
        };

        if (payload.pop && payload.signature) {
          const [active, identityId, owner, roles] = await client.sessionManager.verifySessionPopView(
            {
              sessionId: payload.pop.sessionId,
              domainHash: payload.pop.domainHash,
              actionHash: payload.pop.actionHash,
              nonce: BigInt(payload.pop.nonce),
              deadline: BigInt(payload.pop.deadline),
            },
            payload.signature
          );
          return sendJson(res, 200, {
            active,
            identity_id: identityId,
            sub: active ? formatDid(client.manifest.network.chainId, owner) : null,
            evm_address: owner,
            roles: roles.toString(),
          });
        }

        if (!ALLOW_UNSIGNED_INTERNAL_LOOKUP) {
          return sendJson(res, 401, {
            error: "pop_required",
            error_description: "Provide { pop, signature } signed by sessionKey to verify a public on-chain sessionId.",
          });
        }

        const sessionId = (payload.sessionId ?? "").trim();
        if (!/^0x[0-9a-fA-F]{64}$/.test(sessionId)) {
          return sendJson(res, 400, { error: "invalid_request", error_description: "sessionId must be 32-byte hex" });
        }
        const domainHash = payload.expectedDomain ? computeDomainHash(payload.expectedDomain) : ethers.ZeroHash;
        const [active, identityId, owner, sessionKey, roles, authMethod, expiresAt] =
          await client.sessionManager.verifySession(sessionId, domainHash);
        if (!active) {
          return sendJson(res, 200, { active: false });
        }
        return sendJson(res, 200, {
          active: true,
          identity_id: identityId,
          sub: formatDid(client.manifest.network.chainId, owner),
          evm_address: owner,
          session_key: sessionKey,
          roles: roles.toString(),
          auth_method: Number(authMethod),
          exp: Number(expiresAt),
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

export function applyHttpHardening(server: http.Server): http.Server {
  server.headersTimeout = 10_000;
  server.requestTimeout = 15_000;
  server.keepAliveTimeout = 5_000;
  return server;
}

if (require.main === module) {
  const server = applyHttpHardening(createStatelessOAuthAdapter());
  server.listen(PORT, HOST, () => {
    console.log(`[oauth-adapter] 100% Stateless HTTP->On-Chain OAuth 2.0 + OIDC Adapter listening on http://${HOST}:${PORT}`);
    console.log(`  - GET  http://${HOST}:${PORT}/.well-known/openid-configuration`);
    console.log(`  - GET  http://${HOST}:${PORT}/.well-known/oauth-authorization-server`);
    console.log(`  - GET  http://${HOST}:${PORT}/oauth/userinfo`);
    console.log(`  - POST http://${HOST}:${PORT}/oauth/introspect`);
    console.log(`  - POST http://${HOST}:${PORT}/oauth/verify-pop`);
    console.log(`  - POST http://${HOST}:${PORT}/auth/verify-session`);
    console.log(`  - GET  http://${HOST}:${PORT}/health`);
  });
}
