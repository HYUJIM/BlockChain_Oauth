use alloy_primitives::{Address, B256};
use alloy_sol_types::SolCall;
use axum::{
    body::Bytes as AxumBytes,
    extract::State,
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Router,
};
use base64::Engine as _;
use blockchain_oauth_rust_services::{
    format_did, keccak256_str, load_manifest, parse_address, parse_b256, parse_bytes4,
    parse_hex_bytes, parse_u256_value, parse_u64_value, resolve_rpc_urls,
    spawn_ws_new_heads_watcher, DeploymentManifest, IOAuthAuthorizationServerView,
    IOAuthTokenManagerView, IOnChainSessionManagerView, OidcClaims, PopAssertion, RpcClient,
    SessionPopAssertion,
};
use dashmap::DashMap;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::timeout::TimeoutLayer;

struct AppState {
    rpc: RpcClient,
    manifest: DeploymentManifest,
    auth_server: Address,
    token_manager: Address,
    session_manager: Address,
    scope_names_by_hash: HashMap<String, String>,
    base_url: String,
    allow_unsigned_internal: bool,
    cache_enabled: bool,
    ws_enabled: bool,
    current_block: Arc<AtomicU64>,
    // Zero-stale block-tagged response cache for deterministic public reads ONLY
    // (RUST-SEC-1: NEVER caches PoP endpoints to eliminate cache-eviction DoS & stale nonce windows!)
    block_cache: Arc<DashMap<String, Arc<String>>>,
    ws_heads_total: Arc<AtomicU64>,
    requests_total: AtomicU64,
    cache_hits_total: AtomicU64,
    cache_misses_total: AtomicU64,
    pop_direct_total: AtomicU64,
}

impl AppState {
    async fn cached_json<F, Fut>(&self, cache_key: &str, compute: F) -> Result<(StatusCode, String), String>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<(StatusCode, Value), String>>,
    {
        if self.cache_enabled {
            let blk = self.current_block.load(Ordering::Relaxed);
            let full_key = format!("{blk}:{cache_key}");
            if let Some(hit) = self.block_cache.get(&full_key) {
                self.cache_hits_total.fetch_add(1, Ordering::Relaxed);
                return Ok((StatusCode::OK, hit.as_ref().clone()));
            }
            self.cache_misses_total.fetch_add(1, Ordering::Relaxed);
            let (status, val) = compute().await?;
            let serialized = serde_json::to_string(&val).map_err(|e| e.to_string())?;
            if status == StatusCode::OK {
                if self.block_cache.len() > 10_000 {
                    self.block_cache.clear();
                }
                self.block_cache.insert(full_key, Arc::new(serialized.clone()));
            }
            Ok((status, serialized))
        } else {
            self.cache_misses_total.fetch_add(1, Ordering::Relaxed);
            let (status, val) = compute().await?;
            let serialized = serde_json::to_string(&val).map_err(|e| e.to_string())?;
            Ok((status, serialized))
        }
    }
}

fn json_response(status: StatusCode, body: String) -> Response {
    let mut res = (status, body).into_response();
    let h = res.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json; charset=utf-8"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    res
}

fn json_val(status: StatusCode, val: Value) -> Response {
    json_response(status, val.to_string())
}

fn err_json(status: StatusCode, code: &str, desc: impl Into<String>) -> Response {
    json_val(
        status,
        json!({ "error": code, "error_description": desc.into() }),
    )
}

async fn handle_health(State(state): State<Arc<AppState>>) -> Response {
    state.requests_total.fetch_add(1, Ordering::Relaxed);
    let (chain, block, peers, vals) = tokio::join!(
        state.rpc.chain_id(),
        state.rpc.block_number(),
        state.rpc.peer_count(),
        state.rpc.qbft_validators()
    );
    match (chain, block, peers, vals) {
        (Ok(chain_id), Ok(block_number), Ok(peer_count), Ok(validators)) => {
            state.current_block.store(block_number, Ordering::Relaxed);
            json_val(
                StatusCode::OK,
                json!({
                    "status": if validators.len() >= 3 { "ok" } else { "degraded" },
                    "engine": "rust-axum-alloy",
                    "stateless": true,
                    "cacheMode": if state.cache_enabled { "block-synced" } else { "off" },
                    "wsSync": state.ws_enabled,
                    "wsHeadsReceived": state.ws_heads_total.load(Ordering::Relaxed),
                    "rpcEndpoints": state.rpc.endpoint_count(),
                    "chainId": chain_id,
                    "blockNumber": block_number,
                    "peerCount": peer_count,
                    "activeValidators": validators.len()
                }),
            )
        }
        _ => err_json(StatusCode::SERVICE_UNAVAILABLE, "chain_unavailable", "Failed to query Besu QBFT"),
    }
}

async fn handle_discovery(State(state): State<Arc<AppState>>) -> Response {
    state.requests_total.fetch_add(1, Ordering::Relaxed);
    let res = state
        .cached_json("well-known-discovery", || async {
            let calldata = IOAuthAuthorizationServerView::getServerMetadataCall {}.abi_encode();
            let raw = state.rpc.eth_call(state.auth_server, &calldata).await?;
            let meta = IOAuthAuthorizationServerView::getServerMetadataCall::abi_decode_returns(&raw)
                .map_err(|e| format!("ABI decode metadata: {e}"))?;
            let issuer = format!("evm:{}:{:?}", meta.chainId, meta.authorizationServer);
            let mut scopes: Vec<String> = state.manifest.scopes.keys().cloned().collect();
            scopes.sort();
            Ok((
                StatusCode::OK,
                json!({
                    "issuer": issuer,
                    "engine": "rust-axum-alloy",
                    "protocol_version": meta.protocolVersion,
                    "blockchain_rpc_endpoint": state.manifest.network.rpc_url,
                    "authorization_server_contract": format!("{:?}", meta.authorizationServer),
                    "token_manager_contract": format!("{:?}", meta.tokenManager),
                    "client_registry_contract": format!("{:?}", meta.clientRegistry),
                    "scope_registry_contract": format!("{:?}", meta.scopeRegistry),
                    "identity_registry_contract": state.manifest.contracts.OnChainIdentityRegistry,
                    "session_manager_contract": state.manifest.contracts.OnChainSessionManager,
                    "userinfo_endpoint": format!("{}/oauth/userinfo", state.base_url),
                    "introspection_endpoint": format!("{}/oauth/introspect", state.base_url),
                    "pop_verification_endpoint": format!("{}/oauth/verify-pop", state.base_url),
                    "session_verification_endpoint": format!("{}/auth/verify-session", state.base_url),
                    "grant_types_supported": [
                        "authorization_code",
                        "client_credentials",
                        "refresh_token",
                        "urn:ietf:params:oauth:grant-type:device_code"
                    ],
                    "response_types_supported": ["code"],
                    "subject_types_supported": ["public"],
                    "did_method_supported": format!("did:besu:{}", meta.chainId),
                    "acr_values_supported": [
                        "urn:besu:acr:aal1:wallet",
                        "urn:besu:acr:aal2:passkey",
                        "urn:besu:acr:aal2:oauth-dpop",
                        "urn:besu:acr:aal3:mfa"
                    ],
                    "amr_values_supported": ["wallet_eip712", "webauthn_p256", "mfa_wallet_passkey", "oauth_dpop"],
                    "code_challenge_methods_supported": [meta.pkceMethod],
                    "token_endpoint_auth_methods_supported": ["private_key_evm_sender", "eip712_signed_consent"],
                    "dpop_signing_alg_values_supported": ["secp256k1-EIP712", "ERC1271", "ES256-WebAuthn"],
                    "scopes_supported": scopes,
                    "eip712_domain_separator": format!("{:?}", meta.eip712DomainSeparator)
                }),
            ))
        })
        .await;

    match res {
        Ok((status, body)) => json_response(status, body),
        Err(e) => err_json(StatusCode::INTERNAL_SERVER_ERROR, "server_error", e),
    }
}

async fn handle_introspect(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: AxumBytes,
) -> Response {
    state.requests_total.fetch_add(1, Ordering::Relaxed);
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let raw_str = match std::str::from_utf8(&body) {
        Ok(s) => s,
        Err(_) => return err_json(StatusCode::BAD_REQUEST, "invalid_request", "UTF-8 body required"),
    };

    let params: HashMap<String, String> = if content_type.contains("application/json") {
        match serde_json::from_str(raw_str) {
            Ok(m) => m,
            Err(e) => return err_json(StatusCode::BAD_REQUEST, "invalid_request", format!("Bad JSON: {e}")),
        }
    } else {
        match serde_urlencoded::from_str(raw_str) {
            Ok(m) => m,
            Err(e) => return err_json(StatusCode::BAD_REQUEST, "invalid_request", format!("Bad form body: {e}")),
        }
    };

    let token_str = params
        .get("token")
        .or_else(|| params.get("tokenId"))
        .map(|s| s.trim())
        .unwrap_or("");
    let token_id = match parse_b256(token_str) {
        Ok(id) => id,
        Err(_) => return err_json(StatusCode::BAD_REQUEST, "invalid_request", "token must be 32-byte hex"),
    };

    let cache_key = format!("introspect:{token_id:?}");
    let res = state
        .cached_json(&cache_key, || async {
            let calldata = IOAuthTokenManagerView::introspectCall { tokenId: token_id }.abi_encode();
            let raw = state.rpc.eth_call(state.token_manager, &calldata).await?;
            let info = IOAuthTokenManagerView::introspectCall::abi_decode_returns(&raw)
                .map_err(|e| format!("ABI decode introspect: {e}"))?;
            if !info.active {
                return Ok((StatusCode::OK, json!({ "active": false })));
            }
            let scope_names: Vec<String> = info
                .scopeIds
                .iter()
                .map(|h| {
                    let key = format!("{h:?}").to_lowercase();
                    state
                        .scope_names_by_hash
                        .get(&key)
                        .cloned()
                        .unwrap_or(key)
                })
                .collect();
            Ok((
                StatusCode::OK,
                json!({
                    "active": true,
                    "sub": format!("{:?}", info.subject),
                    "client_id": format!("{:?}", info.clientId),
                    "scope": scope_names.join(" "),
                    "token_type": if info.tokenType == 0 { "DPoP" } else { "refresh_token" },
                    "iat": info.issuedAt,
                    "exp": info.expiresAt,
                    "jti": format!("{:?}", info.tokenId),
                    "cnf": { "evm_address": format!("{:?}", info.cnfKey) },
                    "family_id": format!("{:?}", info.familyId)
                }),
            ))
        })
        .await;

    match res {
        Ok((status, body)) => json_response(status, body),
        Err(e) => err_json(StatusCode::INTERNAL_SERVER_ERROR, "server_error", e),
    }
}

/// RUST-SEC-1: PoP assertions carry per-request nonces/deadlines and MUST NEVER enter `block_cache`.
async fn handle_verify_pop(State(state): State<Arc<AppState>>, body: AxumBytes) -> Response {
    state.requests_total.fetch_add(1, Ordering::Relaxed);
    let payload: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return err_json(StatusCode::BAD_REQUEST, "invalid_request", format!("Bad JSON: {e}")),
    };
    let Some(pop_val) = payload.get("pop") else {
        return err_json(StatusCode::BAD_REQUEST, "invalid_request", "Missing pop");
    };
    let Some(sig_str) = payload.get("signature").and_then(|v| v.as_str()) else {
        return err_json(StatusCode::BAD_REQUEST, "invalid_request", "Missing signature");
    };

    let pop = match decode_oauth_pop(pop_val) {
        Ok(p) => p,
        Err(e) => return err_json(StatusCode::BAD_REQUEST, "invalid_request", e),
    };
    let sig = match parse_hex_bytes(sig_str) {
        Ok(s) => s,
        Err(e) => return err_json(StatusCode::BAD_REQUEST, "invalid_request", e),
    };
    let scope_hash = payload
        .get("requiredScope")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(keccak256_str)
        .unwrap_or(B256::ZERO);

    let calldata = IOAuthTokenManagerView::verifyPopViewCall {
        pop,
        requiredScopeId: scope_hash,
        signature: sig,
    }
    .abi_encode();

    state.pop_direct_total.fetch_add(1, Ordering::Relaxed);
    match state.rpc.eth_call(state.token_manager, &calldata).await {
        Ok(raw) => match IOAuthTokenManagerView::verifyPopViewCall::abi_decode_returns(&raw) {
            Ok(decoded) => json_val(
                StatusCode::OK,
                json!({
                    "active": decoded.active,
                    "sub": format!("{:?}", decoded.subject),
                    "client_id": format!("{:?}", decoded.clientId)
                }),
            ),
            Err(e) => err_json(StatusCode::INTERNAL_SERVER_ERROR, "server_error", format!("ABI decode verifyPopView: {e}")),
        },
        Err(e) => err_json(StatusCode::INTERNAL_SERVER_ERROR, "server_error", e),
    }
}

/// AUTH-SEC-6 + RUST-SEC-1 + OPT-PERF-2:
/// Mandatory cryptographic PoP (uncached direct micro-batched call) using single-RPC atomic
/// `verifyOAuthPopAndGetOidcClaims` / `verifySessionPopAndGetOidcClaims` (50% fewer RPCs, zero TOCTOU).
async fn handle_userinfo(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: AxumBytes,
) -> Response {
    state.requests_total.fetch_add(1, Ordering::Relaxed);

    let body_obj: Value = if !body.is_empty() {
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(e) => return err_json(StatusCode::BAD_REQUEST, "invalid_request", format!("Bad JSON: {e}")),
        }
    } else if let (Some(assert_h), Some(sig_h)) = (
        headers.get("x-pop-assertion").and_then(|v| v.to_str().ok()),
        headers.get("x-pop-signature").and_then(|v| v.to_str().ok()),
    ) {
        let trimmed = assert_h.trim();
        let decoded_str = if trimmed.starts_with('{') {
            trimmed.to_string()
        } else {
            match base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(trimmed)
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
            {
                Some(s) => s,
                None => return err_json(StatusCode::BAD_REQUEST, "invalid_request", "Invalid base64url X-Pop-Assertion"),
            }
        };
        let pop_val: Value = match serde_json::from_str(&decoded_str) {
            Ok(v) => v,
            Err(e) => return err_json(StatusCode::BAD_REQUEST, "invalid_request", format!("Bad X-Pop-Assertion JSON: {e}")),
        };
        json!({ "pop": pop_val, "signature": sig_h })
    } else {
        json!({})
    };

    if let (Some(pop_val), Some(sig_str)) = (
        body_obj.get("pop"),
        body_obj.get("signature").and_then(|v| v.as_str()),
    ) {
        let sig = match parse_hex_bytes(sig_str) {
            Ok(s) => s,
            Err(e) => return err_json(StatusCode::BAD_REQUEST, "invalid_request", e),
        };

        if pop_val.get("tokenId").is_some() {
            let pop = match decode_oauth_pop(pop_val) {
                Ok(p) => p,
                Err(e) => return err_json(StatusCode::BAD_REQUEST, "invalid_request", e),
            };
            // OPT-PERF-2 + RUST-SEC-1: Single atomic uncached eth_call (PoP + OIDC claims in one EVM execution)
            let calldata = IOnChainSessionManagerView::verifyOAuthPopAndGetOidcClaimsCall {
                pop,
                signature: sig,
            }
            .abi_encode();

            state.pop_direct_total.fetch_add(1, Ordering::Relaxed);
            return match state.rpc.eth_call(state.session_manager, &calldata).await {
                Ok(raw) => match IOnChainSessionManagerView::verifyOAuthPopAndGetOidcClaimsCall::abi_decode_returns(&raw) {
                    Ok(res) => {
                        if !res.popValid {
                            return err_json(
                                StatusCode::UNAUTHORIZED,
                                "invalid_pop",
                                "OAuth DPoP signature verification failed",
                            );
                        }
                        let (status, val) = format_oidc_claims(&state, res.claims);
                        json_val(status, val)
                    }
                    Err(e) => err_json(StatusCode::INTERNAL_SERVER_ERROR, "server_error", format!("ABI decode atomic OAuth PoP claims: {e}")),
                },
                Err(e) => err_json(StatusCode::INTERNAL_SERVER_ERROR, "server_error", e),
            };
        } else if pop_val.get("sessionId").is_some() {
            let pop = match decode_session_pop(pop_val) {
                Ok(p) => p,
                Err(e) => return err_json(StatusCode::BAD_REQUEST, "invalid_request", e),
            };
            // OPT-PERF-2 + RUST-SEC-1: Single atomic uncached eth_call (Session PoP + OIDC claims in one EVM execution)
            let calldata = IOnChainSessionManagerView::verifySessionPopAndGetOidcClaimsCall {
                pop,
                signature: sig,
            }
            .abi_encode();

            state.pop_direct_total.fetch_add(1, Ordering::Relaxed);
            return match state.rpc.eth_call(state.session_manager, &calldata).await {
                Ok(raw) => match IOnChainSessionManagerView::verifySessionPopAndGetOidcClaimsCall::abi_decode_returns(&raw) {
                    Ok(res) => {
                        if !res.popValid {
                            return err_json(
                                StatusCode::UNAUTHORIZED,
                                "invalid_pop",
                                "Session PoP signature verification failed",
                            );
                        }
                        let (status, val) = format_oidc_claims(&state, res.claims);
                        json_val(status, val)
                    }
                    Err(e) => err_json(StatusCode::INTERNAL_SERVER_ERROR, "server_error", format!("ABI decode atomic Session PoP claims: {e}")),
                },
                Err(e) => err_json(StatusCode::INTERNAL_SERVER_ERROR, "server_error", e),
            };
        }
        return err_json(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "PoP must include 32-byte tokenId or sessionId",
        );
    }

    if !state.allow_unsigned_internal {
        return err_json(
            StatusCode::UNAUTHORIZED,
            "pop_required",
            "On-chain tokenId/sessionId are public identifiers; provide cryptographic PoP (POST {pop, signature} or X-Pop-Assertion + X-Pop-Signature headers).",
        );
    }

    err_json(StatusCode::UNAUTHORIZED, "invalid_token", "Missing credential")
}

async fn handle_verify_session(State(state): State<Arc<AppState>>, body: AxumBytes) -> Response {
    state.requests_total.fetch_add(1, Ordering::Relaxed);
    let payload: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return err_json(StatusCode::BAD_REQUEST, "invalid_request", format!("Bad JSON: {e}")),
    };

    if let (Some(pop_val), Some(sig_str)) = (
        payload.get("pop"),
        payload.get("signature").and_then(|v| v.as_str()),
    ) {
        let pop = match decode_session_pop(pop_val) {
            Ok(p) => p,
            Err(e) => return err_json(StatusCode::BAD_REQUEST, "invalid_request", e),
        };
        let sig = match parse_hex_bytes(sig_str) {
            Ok(s) => s,
            Err(e) => return err_json(StatusCode::BAD_REQUEST, "invalid_request", e),
        };
        let calldata = IOnChainSessionManagerView::verifySessionPopViewCall {
            pop,
            signature: sig,
        }
        .abi_encode();

        // RUST-SEC-1: Never cache signed PoP responses
        state.pop_direct_total.fetch_add(1, Ordering::Relaxed);
        return match state.rpc.eth_call(state.session_manager, &calldata).await {
            Ok(raw) => match IOnChainSessionManagerView::verifySessionPopViewCall::abi_decode_returns(&raw) {
                Ok(d) => json_val(
                    StatusCode::OK,
                    json!({
                        "active": d.active,
                        "identity_id": format!("{:?}", d.identityId),
                        "sub": if d.active { Value::String(format_did(state.manifest.network.chain_id, d.owner)) } else { Value::Null },
                        "evm_address": format!("{:?}", d.owner),
                        "roles": d.roles.to_string()
                    }),
                ),
                Err(e) => err_json(StatusCode::INTERNAL_SERVER_ERROR, "server_error", format!("ABI decode verifySessionPopView: {e}")),
            },
            Err(e) => err_json(StatusCode::INTERNAL_SERVER_ERROR, "server_error", e),
        };
    }

    if !state.allow_unsigned_internal {
        return err_json(
            StatusCode::UNAUTHORIZED,
            "pop_required",
            "Provide { pop, signature } signed by sessionKey to verify a public on-chain sessionId.",
        );
    }

    let Some(sid_str) = payload.get("sessionId").and_then(|v| v.as_str()) else {
        return err_json(StatusCode::BAD_REQUEST, "invalid_request", "Missing sessionId");
    };
    let session_id = match parse_b256(sid_str) {
        Ok(id) => id,
        Err(e) => return err_json(StatusCode::BAD_REQUEST, "invalid_request", e),
    };
    let domain_hash = payload
        .get("expectedDomain")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(keccak256_str)
        .unwrap_or(B256::ZERO);

    let calldata = IOnChainSessionManagerView::verifySessionCall {
        sessionId: session_id,
        expectedDomainHash: domain_hash,
    }
    .abi_encode();
    let cache_key = format!("vsess:{session_id:?}:{domain_hash:?}");
    let res = state
        .cached_json(&cache_key, || async {
            let raw = state.rpc.eth_call(state.session_manager, &calldata).await?;
            let d = IOnChainSessionManagerView::verifySessionCall::abi_decode_returns(&raw)
                .map_err(|e| format!("ABI decode verifySession: {e}"))?;
            if !d.active {
                return Ok((StatusCode::OK, json!({ "active": false })));
            }
            Ok((
                StatusCode::OK,
                json!({
                    "active": true,
                    "identity_id": format!("{:?}", d.identityId),
                    "sub": format_did(state.manifest.network.chain_id, d.owner),
                    "evm_address": format!("{:?}", d.owner),
                    "session_key": format!("{:?}", d.sessionKey),
                    "roles": d.roles.to_string(),
                    "auth_method": d.authMethod,
                    "exp": d.expiresAt
                }),
            ))
        })
        .await;

    match res {
        Ok((status, body)) => json_response(status, body),
        Err(e) => err_json(StatusCode::INTERNAL_SERVER_ERROR, "server_error", e),
    }
}

async fn handle_metrics(State(state): State<Arc<AppState>>) -> Response {
    let body = format!(
        "# HELP rust_adapter_requests_total Total HTTP requests handled by Rust OIDC/OAuth adapter\n\
         # TYPE rust_adapter_requests_total counter\n\
         rust_adapter_requests_total {}\n\
         # HELP rust_adapter_cache_hits_total Block-synced zero-stale cache hits\n\
         # TYPE rust_adapter_cache_hits_total counter\n\
         rust_adapter_cache_hits_total {}\n\
         # HELP rust_adapter_cache_misses_total Direct Besu eth_call cache misses\n\
         # TYPE rust_adapter_cache_misses_total counter\n\
         rust_adapter_cache_misses_total {}\n\
         # HELP rust_adapter_pop_direct_total Direct uncached cryptographic PoP verifications\n\
         # TYPE rust_adapter_pop_direct_total counter\n\
         rust_adapter_pop_direct_total {}\n\
         # HELP rust_adapter_ws_heads_total WebSocket eth_subscribe(newHeads) notifications received\n\
         # TYPE rust_adapter_ws_heads_total counter\n\
         rust_adapter_ws_heads_total {}\n\
         # HELP rust_adapter_current_block Latest synchronized QBFT block number\n\
         # TYPE rust_adapter_current_block gauge\n\
         rust_adapter_current_block {}\n",
        state.requests_total.load(Ordering::Relaxed),
        state.cache_hits_total.load(Ordering::Relaxed),
        state.cache_misses_total.load(Ordering::Relaxed),
        state.pop_direct_total.load(Ordering::Relaxed),
        state.ws_heads_total.load(Ordering::Relaxed),
        state.current_block.load(Ordering::Relaxed),
    );
    let mut res = (StatusCode::OK, body).into_response();
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    res
}

fn format_oidc_claims(state: &AppState, claims: OidcClaims) -> (StatusCode, Value) {
    if !claims.active {
        return (
            StatusCode::UNAUTHORIZED,
            json!({
                "error": "invalid_token",
                "error_description": "Token/session inactive, frozen, or missing openid scope"
            }),
        );
    }
    let amr = match claims.authMethod {
        0 => "wallet_eip712",
        1 => "webauthn_p256",
        2 => "mfa_wallet_passkey",
        3 => "oauth_dpop",
        _ => "unknown",
    };
    let mut obj = json!({
        "sub": format_did(state.manifest.network.chain_id, claims.owner),
        "identity_id": format!("{:?}", claims.identityId),
        "evm_address": format!("{:?}", claims.owner),
        "roles": claims.roles.to_string(),
        "auth_time": claims.authTime,
        "exp": claims.expiresAt,
        "acr": claims.acr,
        "amr": [amr],
        "mfa_enabled": claims.mfaEnabled,
        "metadata_hash": format!("{:?}", claims.metadataHash)
    });
    if !claims.handle.is_empty() {
        obj["preferred_username"] = Value::String(claims.handle);
    }
    if !claims.encryptedMetadataUri.is_empty() {
        obj["encrypted_metadata_uri"] = Value::String(claims.encryptedMetadataUri);
    }
    (StatusCode::OK, obj)
}

fn decode_oauth_pop(v: &Value) -> Result<PopAssertion, String> {
    Ok(PopAssertion {
        tokenId: parse_b256(v.get("tokenId").and_then(|x| x.as_str()).unwrap_or(""))?,
        targetResource: parse_address(v.get("targetResource").and_then(|x| x.as_str()).unwrap_or(""))?,
        targetSelector: parse_bytes4(v.get("targetSelector").and_then(|x| x.as_str()).unwrap_or(""))?,
        nonce: parse_u256_value(v.get("nonce").ok_or("Missing pop.nonce")?)?,
        deadline: parse_u64_value(v.get("deadline").ok_or("Missing pop.deadline")?)?,
    })
}

fn decode_session_pop(v: &Value) -> Result<SessionPopAssertion, String> {
    Ok(SessionPopAssertion {
        sessionId: parse_b256(v.get("sessionId").and_then(|x| x.as_str()).unwrap_or(""))?,
        domainHash: parse_b256(v.get("domainHash").and_then(|x| x.as_str()).unwrap_or(""))?,
        actionHash: parse_b256(v.get("actionHash").and_then(|x| x.as_str()).unwrap_or(""))?,
        nonce: parse_u256_value(v.get("nonce").ok_or("Missing pop.nonce")?)?,
        deadline: parse_u64_value(v.get("deadline").ok_or("Missing pop.deadline")?)?,
    })
}

#[tokio::main]
async fn main() {
    let manifest = load_manifest().expect("Failed to load deployment manifest");
    let rpc_urls = resolve_rpc_urls(&manifest.network.rpc_url);
    let host = std::env::var("ADAPTER_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let port: u16 = std::env::var("ADAPTER_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(8081);
    let cache_mode = std::env::var("CACHE_MODE").unwrap_or_else(|_| "block".to_string());
    let cache_enabled = cache_mode.to_lowercase() != "off";
    let block_poll_ms: u64 = std::env::var("BLOCK_POLL_MS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(500);
    let ws_url_opt: Option<String> = match std::env::var("BESU_WS_URL") {
        Ok(v) if v.trim().is_empty() || v.eq_ignore_ascii_case("off") => None,
        Ok(v) => Some(v),
        Err(_) => manifest.network.ws_url.clone(),
    };
    let ws_enabled = cache_enabled && ws_url_opt.is_some();
    let allow_unsigned_internal = std::env::var("ALLOW_UNSIGNED_INTERNAL_LOOKUP")
        .map(|v| v == "true")
        .unwrap_or(false);

    let rpc = RpcClient::new_pool(rpc_urls).expect("Failed to create pooled RPC client");
    let auth_server = parse_address(&manifest.contracts.OAuthAuthorizationServer).expect("authServer addr");
    let token_manager = parse_address(&manifest.contracts.OAuthTokenManager).expect("tokenManager addr");
    let session_manager = parse_address(&manifest.contracts.OnChainSessionManager).expect("sessionManager addr");

    let mut scope_names_by_hash = HashMap::new();
    for entry in manifest.scopes.values() {
        scope_names_by_hash.insert(entry.scope_id.to_lowercase(), entry.name.clone());
    }

    let initial_block = rpc.block_number().await.unwrap_or(0);
    let current_block = Arc::new(AtomicU64::new(initial_block));
    let block_cache = Arc::new(DashMap::new());
    let ws_heads_total = Arc::new(AtomicU64::new(0));

    let state = Arc::new(AppState {
        rpc,
        manifest,
        auth_server,
        token_manager,
        session_manager,
        scope_names_by_hash,
        base_url: format!("http://{host}:{port}"),
        allow_unsigned_internal,
        cache_enabled,
        ws_enabled,
        current_block: Arc::clone(&current_block),
        block_cache: Arc::clone(&block_cache),
        ws_heads_total: Arc::clone(&ws_heads_total),
        requests_total: AtomicU64::new(0),
        cache_hits_total: AtomicU64::new(0),
        cache_misses_total: AtomicU64::new(0),
        pop_direct_total: AtomicU64::new(0),
    });

    // OPT-PERF-3: Instant push-based WebSocket `eth_subscribe("newHeads")` cache flush + safety HTTP poll
    if state.cache_enabled {
        if let Some(ws_url) = ws_url_opt {
            spawn_ws_new_heads_watcher(
                ws_url,
                Arc::clone(&current_block),
                Arc::clone(&block_cache),
                Arc::clone(&ws_heads_total),
            );
        }
        let bg = Arc::clone(&state);
        let effective_poll_ms = if ws_enabled {
            std::cmp::max(block_poll_ms, 5000)
        } else {
            block_poll_ms
        };
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_millis(effective_poll_ms));
            loop {
                ticker.tick().await;
                if let Ok(blk) = bg.rpc.block_number().await {
                    let prev = bg.current_block.swap(blk, Ordering::Relaxed);
                    if blk > prev {
                        bg.block_cache.clear();
                    }
                }
            }
        });
    }

    let app = Router::new()
        .route("/health", get(handle_health))
        .route("/metrics", get(handle_metrics))
        .route("/.well-known/oauth-authorization-server", get(handle_discovery))
        .route("/.well-known/openid-configuration", get(handle_discovery))
        .route("/oauth/introspect", post(handle_introspect))
        .route("/oauth/verify-pop", post(handle_verify_pop))
        .route("/oauth/userinfo", get(handle_userinfo).post(handle_userinfo))
        .route("/auth/verify-session", post(handle_verify_session))
        .layer(RequestBodyLimitLayer::new(16 * 1024))
        .layer(TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, Duration::from_secs(10)))
        .with_state(state);

    let addr: SocketAddr = format!("{host}:{port}").parse().expect("Invalid listen addr");
    println!(
        "[rust-oauth-adapter] High-Performance Stateless Rust OIDC + OAuth 2.0 Gateway listening on http://{addr} (cache={}, wsSync={})",
        if cache_enabled { "block-synced" } else { "off" },
        ws_enabled
    );
    let listener = tokio::net::TcpListener::bind(addr).await.expect("Failed to bind port");
    axum::serve(listener, app).await.expect("Server error");
}
