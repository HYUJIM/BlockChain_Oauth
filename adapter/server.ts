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
import {
  resolveDidDocument,
  verifyOnChainVerifiableCredential,
  verifyVerifiablePresentation,
  buildBitstringStatusListCredential,
  W3C_DID_RESOLUTION_CONTENT_TYPE,
  OnChainVerifiableCredential,
  OnChainVerifiablePresentation,
} from "../sdk/src/w3c";

const HOST = process.env.ADAPTER_HOST ?? "127.0.0.1";
const PORT = Number(process.env.ADAPTER_PORT ?? "8080");
const MAX_BODY_BYTES = 16 * 1024;
// AUTH-SEC-6 FIX: On-chain tokenId & sessionId are public event identifiers!
// By default, `/oauth/userinfo` and `/auth/verify-session` REQUIRE cryptographic Proof-of-Possession (PoP).
// Only enable unsigned lookup inside an isolated private backend network (never internet-facing).
const ALLOW_UNSIGNED_INTERNAL_LOOKUP = process.env.ALLOW_UNSIGNED_INTERNAL_LOOKUP === "true";

function sendJson(res: http.ServerResponse, status: number, payload: unknown, contentType = "application/json; charset=utf-8") {
  const body = JSON.stringify(payload, (_k, v) => (typeof v === "bigint" ? v.toString() : v), 2);
  res.writeHead(status, {
    "Content-Type": contentType,
    "Cache-Control": "no-store",
    "Pragma": "no-cache",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Permissions-Policy": "camera=(), geolocation=(), microphone=()",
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

function parseJsonObject(raw: string): Record<string, unknown> | null {
  try {
    const parsed: unknown = JSON.parse(raw || "{}");
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      return null;
    }
    return parsed as Record<string, unknown>;
  } catch {
    return null;
  }
}

function parseUnsignedBigInt(val: unknown): bigint | null {
  if (typeof val === "number") {
    if (!Number.isSafeInteger(val) || val < 0) return null;
    return BigInt(val);
  }
  if (typeof val === "string" && /^(0x[0-9a-fA-F]+|[0-9]+)$/.test(val.trim())) {
    try {
      const b = BigInt(val.trim());
      return b >= 0n ? b : null;
    } catch {
      return null;
    }
  }
  return null;
}

function parseParams(contentType: string | undefined, raw: string): Record<string, string> | null {
  if (contentType && contentType.includes("application/json")) {
    const obj = parseJsonObject(raw);
    if (!obj) return null;
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(obj)) {
      if (typeof v === "string" || typeof v === "number") out[k] = String(v);
    }
    return out;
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
          did_vc_registry_contract: client.manifest.contracts.BesuDidVcRegistry ?? null,
          userinfo_endpoint: `http://${HOST}:${PORT}/oauth/userinfo`,
          introspection_endpoint: `http://${HOST}:${PORT}/oauth/introspect`,
          pop_verification_endpoint: `http://${HOST}:${PORT}/oauth/verify-pop`,
          session_verification_endpoint: `http://${HOST}:${PORT}/auth/verify-session`,
          did_resolution_endpoint: `http://${HOST}:${PORT}/did/`,
          verifiable_credential_verification_endpoint: `http://${HOST}:${PORT}/w3c/credentials/verify`,
          verifiable_presentation_verification_endpoint: `http://${HOST}:${PORT}/w3c/presentations/verify`,
          bitstring_status_list_endpoint: `http://${HOST}:${PORT}/w3c/status-list/`,
          w3c_standards_supported: [
            "DID-Core-1.0",
            "DID-Resolution-1.0",
            "VCDM-2.0",
            "VP-2.0",
            "BitstringStatusList-1.0",
            "WebAuthn-Level-3",
            "CAIP-10",
          ],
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

      // W3C DID Core v1.0 & DID Resolution v1 Endpoint (`GET /did/<did>`)
      if (req.method === "GET" && url.pathname.startsWith("/did/")) {
        const rawDid = decodeURIComponent(url.pathname.slice("/did/".length));
        const baseUrl = `http://${HOST}:${PORT}`;
        const resolution = await resolveDidDocument(client, rawDid, baseUrl);
        const errCode = resolution.didResolutionMetadata.error;
        const status =
          errCode === "notFound"
            ? 404
            : errCode === "invalidDid" || errCode === "methodNotSupported"
              ? 400
              : 200;
        return sendJson(res, status, resolution, W3C_DID_RESOLUTION_CONTENT_TYPE);
      }

      // W3C Verifiable Credentials Data Model v2.0 Stateless On-Chain Verification (`POST /w3c/credentials/verify`)
      if (req.method === "POST" && url.pathname === "/w3c/credentials/verify") {
        const raw = await readBody(req);
        const parsed = parseJsonObject(raw);
        if (!parsed) {
          return sendJson(res, 400, { error: "invalid_request", error_description: "Expected JSON object body" });
        }
        const vcCandidate = (parsed.verifiableCredential ?? parsed) as Partial<OnChainVerifiableCredential>;
        const result = await verifyOnChainVerifiableCredential(client, vcCandidate, {
          requireAnchored: parsed.requireAnchored === true,
          requireTrustedIssuer: parsed.requireTrustedIssuer === true,
        });
        return sendJson(res, 200, result);
      }

      // W3C Verifiable Presentation v2.0 Verification (`POST /w3c/presentations/verify`)
      if (req.method === "POST" && url.pathname === "/w3c/presentations/verify") {
        const raw = await readBody(req);
        const parsed = parseJsonObject(raw);
        if (!parsed) {
          return sendJson(res, 400, { error: "invalid_request", error_description: "Expected JSON object body" });
        }
        const vpCandidate = (parsed.verifiablePresentation ?? parsed) as Partial<OnChainVerifiablePresentation>;
        const result = await verifyVerifiablePresentation(client, vpCandidate, {
          expectedChallenge: typeof parsed.expectedChallenge === "string" ? parsed.expectedChallenge : undefined,
          expectedDomain: typeof parsed.expectedDomain === "string" ? parsed.expectedDomain : undefined,
          requireHolderBinding: parsed.requireHolderBinding !== false,
          requireAnchored: parsed.requireAnchored === true,
          requireTrustedIssuer: parsed.requireTrustedIssuer === true,
        });
        return sendJson(res, 200, result);
      }

      // W3C Bitstring Status List v1.0 Live Besu Credential Endpoint (`GET /w3c/status-list/<listId>`)
      if (req.method === "GET" && url.pathname.startsWith("/w3c/status-list/")) {
        const listId = decodeURIComponent(url.pathname.slice("/w3c/status-list/".length)).trim();
        if (!/^0x[0-9a-fA-F]{64}$/.test(listId)) {
          return sendJson(res, 400, { error: "invalid_request", error_description: "listId must be 32-byte hex" });
        }
        try {
          const baseUrl = `http://${HOST}:${PORT}`;
          const cred = await buildBitstringStatusListCredential(client, listId, baseUrl);
          return sendJson(res, 200, cred, "application/vc+ld+json; charset=utf-8");
        } catch (err) {
          return sendJson(res, 404, {
            error: "not_found",
            error_description: err instanceof Error ? err.message : "Status list not found",
          });
        }
      }

      if ((req.method === "GET" || req.method === "POST") && url.pathname === "/oauth/userinfo") {
        // AUTH-SEC-6: Parse Proof-of-Possession assertion (from POST body or X-Pop-Assertion / X-Pop-Signature headers)
        let bodyObj: Record<string, unknown> = {};
        if (req.method === "POST") {
          const raw = await readBody(req);
          const parsed = parseJsonObject(raw);
          if (!parsed) {
            return sendJson(res, 400, { error: "invalid_request", error_description: "Malformed JSON object" });
          }
          bodyObj = parsed;
        } else if (req.headers["x-pop-assertion"] && req.headers["x-pop-signature"]) {
          const rawHeader = String(req.headers["x-pop-assertion"]);
          const decoded = rawHeader.trim().startsWith("{")
            ? rawHeader
            : Buffer.from(rawHeader, "base64url").toString("utf8");
          const parsedHeader = parseJsonObject(decoded);
          if (!parsedHeader) {
            return sendJson(res, 400, { error: "invalid_request", error_description: "Malformed X-Pop-Assertion JSON" });
          }
          bodyObj = {
            pop: parsedHeader,
            signature: String(req.headers["x-pop-signature"]),
          };
        }

        let claims;
        if (bodyObj.pop && typeof bodyObj.signature === "string") {
          const pop = bodyObj.pop as Record<string, unknown>;
          const nonce = parseUnsignedBigInt(pop.nonce);
          const deadline = parseUnsignedBigInt(pop.deadline);
          if (nonce === null || deadline === null) {
            return sendJson(res, 400, { error: "invalid_request", error_description: "Invalid pop nonce or deadline" });
          }
          if (typeof pop.tokenId === "string" && /^0x[0-9a-fA-F]{64}$/.test(pop.tokenId)) {
            // OPT-PERF-2: Single-RPC atomic OAuth DPoP verification + OIDC UserInfo claims lookup
            const [popOk, oidcClaims] = await client.sessionManager.verifyOAuthPopAndGetOidcClaims(
              {
                tokenId: pop.tokenId,
                targetResource: String(pop.targetResource),
                targetSelector: String(pop.targetSelector),
                nonce,
                deadline,
              },
              bodyObj.signature
            );
            if (!popOk) {
              return sendJson(res, 401, { error: "invalid_pop", error_description: "OAuth DPoP signature verification failed" });
            }
            claims = oidcClaims;
          } else if (typeof pop.sessionId === "string" && /^0x[0-9a-fA-F]{64}$/.test(pop.sessionId)) {
            // OPT-PERF-2: Single-RPC atomic Session PoP verification + OIDC UserInfo claims lookup
            const [sessPopOk, oidcClaims] = await client.sessionManager.verifySessionPopAndGetOidcClaims(
              {
                sessionId: pop.sessionId,
                domainHash: String(pop.domainHash),
                actionHash: String(pop.actionHash),
                nonce,
                deadline,
              },
              bodyObj.signature
            );
            if (!sessPopOk) {
              return sendJson(res, 401, { error: "invalid_pop", error_description: "Session PoP signature verification failed" });
            }
            claims = oidcClaims;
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
        const parsedObj = parseJsonObject(raw);
        if (!parsedObj) {
          return sendJson(res, 400, { error: "invalid_request", error_description: "Malformed JSON object" });
        }
        const payload = parsedObj as {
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
          const nonce = parseUnsignedBigInt(payload.pop.nonce);
          const deadline = parseUnsignedBigInt(payload.pop.deadline);
          if (nonce === null || deadline === null) {
            return sendJson(res, 400, { error: "invalid_request", error_description: "Invalid pop nonce or deadline" });
          }
          const [active, identityId, owner, roles] = await client.sessionManager.verifySessionPopView(
            {
              sessionId: payload.pop.sessionId,
              domainHash: payload.pop.domainHash,
              actionHash: payload.pop.actionHash,
              nonce,
              deadline,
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
        if (!body) {
          return sendJson(res, 400, { error: "invalid_request", error_description: "Malformed request body" });
        }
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
        const parsedObj = parseJsonObject(raw);
        if (!parsedObj) {
          return sendJson(res, 400, { error: "invalid_request", error_description: "Malformed JSON object" });
        }
        const payload = parsedObj as {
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
        const nonce = parseUnsignedBigInt(payload.pop.nonce);
        const deadline = parseUnsignedBigInt(payload.pop.deadline);
        if (nonce === null || deadline === null) {
          return sendJson(res, 400, { error: "invalid_request", error_description: "Invalid pop nonce or deadline" });
        }
        const scopeHash = payload.requiredScope ? computeScopeId(payload.requiredScope) : ethers.ZeroHash;
        const [active, subject, clientId] = await client.tokenManager.verifyPopView(
          {
            tokenId: payload.pop.tokenId,
            targetResource: payload.pop.targetResource,
            targetSelector: payload.pop.targetSelector,
            nonce,
            deadline,
          },
          scopeHash,
          payload.signature
        );
        return sendJson(res, 200, { active, sub: subject, client_id: clientId });
      }

      return sendJson(res, 404, { error: "not_found" });
    } catch (err) {
      if (err instanceof Error && err.message === "Payload too large") {
        return sendJson(res, 413, { error: "payload_too_large", error_description: "Request body exceeds 16KB limit" });
      }
      // FINAL-SEC-3: Log full detail server-side only; NEVER leak internal Besu RPC URLs/stack details to HTTP callers!
      console.error("[oauth-adapter] Internal error:", err instanceof Error ? err.message : String(err));
      return sendJson(res, 500, {
        error: "server_error",
        error_description: "Internal upstream verification error",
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
