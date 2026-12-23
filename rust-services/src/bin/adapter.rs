use alloy_primitives::{keccak256, Address, B256, U256};
use alloy_sol_types::{SolCall, SolValue};
use axum::{
    body::Bytes as AxumBytes,
    extract::{Path as AxumPath, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Router,
};
use base64::Engine as _;
use blockchain_oauth_rust_services::{
    format_did, keccak256_str, load_manifest, parse_address, parse_b256, parse_bytes4,
    parse_hex_bytes, parse_u256_value, parse_u64_value, resolve_rpc_urls, shutdown_signal,
    spawn_ws_new_heads_watcher, DeploymentManifest, IBesuDidVcRegistryView,
    IOAuthAuthorizationServerView, IOAuthTokenManagerView, IOnChainIdentityRegistryView,
    IOnChainSessionManagerView, OidcClaims, PopAssertion, RpcClient, SessionPopAssertion,
};
use dashmap::DashMap;
use flate2::{write::GzEncoder, Compression};
use futures_util::future::join_all;
use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Write as _;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::OnceCell;
use tower::limit::ConcurrencyLimitLayer;
use tower_http::compression::predicate::{NotForContentType, Predicate, SizeAbove};
use tower_http::compression::CompressionLayer;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::timeout::TimeoutLayer;

type SingleflightCell = Arc<OnceCell<Result<(StatusCode, AxumBytes), String>>>;

const W3C_DID_RESOLUTION_CT: &str =
    "application/ld+json; profile=\"https://w3id.org/did-resolution\"; charset=utf-8";

struct AppState {
    rpc: RpcClient,
    manifest: DeploymentManifest,
    auth_server: Address,
    token_manager: Address,
    identity_registry: Address,
    session_manager: Address,
    did_vc_registry: Option<Address>,
    scope_names_by_hash: HashMap<String, String>,
    base_url: String,
    allow_unsigned_internal: bool,
    cache_enabled: bool,
    ws_enabled: bool,
    current_block: Arc<AtomicU64>,
    current_block_timestamp: Arc<AtomicU64>,
    // PERF-OPT-1 + DEEP-PERF-1: Zero-copy refcounted `AxumBytes` cache + Singleflight stampede coalescer
    // (RUST-SEC-1: NEVER caches PoP endpoints!)
    block_cache: Arc<DashMap<String, AxumBytes>>,
    inflight_cache: Arc<DashMap<String, SingleflightCell>>,
    ws_heads_total: Arc<AtomicU64>,
    requests_total: AtomicU64,
    cache_hits_total: AtomicU64,
    cache_misses_total: AtomicU64,
    singleflight_coalesced_total: AtomicU64,
    pop_direct_total: AtomicU64,
    did_resolutions_total: AtomicU64,
    vc_verifications_total: AtomicU64,
    vp_verifications_total: AtomicU64,
}

impl AppState {
    /// DEEP-PERF-2: Zero-RPC finalized QBFT block timestamp sourced from WS `newHeads` + fallback poller.
    async fn cached_block_timestamp(&self) -> Result<u64, String> {
        let ts = self.current_block_timestamp.load(Ordering::Relaxed);
        if self.cache_enabled && ts > 0 {
            return Ok(ts);
        }
        let (blk, fresh_ts) = self.rpc.block_number_and_timestamp().await?;
        if blk > 0 {
            self.current_block.store(blk, Ordering::Relaxed);
        }
        if fresh_ts > 0 {
            self.current_block_timestamp.store(fresh_ts, Ordering::Relaxed);
        }
        Ok(fresh_ts)
    }

    async fn cached_json<F, Fut>(
        &self,
        cache_key: &str,
        compute: F,
    ) -> Result<(StatusCode, AxumBytes), String>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<(StatusCode, Value), String>>,
    {
        if !self.cache_enabled {
            self.cache_misses_total.fetch_add(1, Ordering::Relaxed);
            let (status, val) = compute().await?;
            let bytes = serde_json::to_vec(&val).map_err(|e| e.to_string())?;
            return Ok((status, AxumBytes::from(bytes)));
        }

        let blk = self.current_block.load(Ordering::Relaxed);
        let full_key = format!("{blk}:{cache_key}");

        // Fast path: zero-allocation `AxumBytes` clone (atomic refcount bump only)
        if let Some(hit) = self.block_cache.get(&full_key) {
            self.cache_hits_total.fetch_add(1, Ordering::Relaxed);
            return Ok((StatusCode::OK, hit.value().clone()));
        }

        // Singleflight stampede protection: coalesce concurrent misses for the same block+key into 1 eth_call
        let mut is_leader = false;
        let cell = self
            .inflight_cache
            .entry(full_key.clone())
            .or_insert_with(|| {
                is_leader = true;
                Arc::new(OnceCell::new())
            })
            .clone();

        if !is_leader {
            self.singleflight_coalesced_total.fetch_add(1, Ordering::Relaxed);
        }

        let res = cell
            .get_or_init(|| async {
                self.cache_misses_total.fetch_add(1, Ordering::Relaxed);
                let (status, val) = compute().await?;
                let vec = serde_json::to_vec(&val).map_err(|e| e.to_string())?;
                let bytes = AxumBytes::from(vec);
                if status == StatusCode::OK {
                    if self.block_cache.len() > 10_000 {
                        self.block_cache.clear();
                    }
                    self.block_cache.insert(full_key.clone(), bytes.clone());
                }
                Ok((status, bytes))
            })
            .await
            .clone();

        self.inflight_cache.remove(&full_key);
        res
    }
}

fn bytes_response(status: StatusCode, body: AxumBytes, content_type: &'static str) -> Response {
    let mut res = (status, body).into_response();
    let h = res.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    // DEEP-SEC-3: Native HTTP security headers (eliminates Ingress configuration-snippet dependency)
    h.insert(
        header::STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static("max-age=31536000; includeSubDomains"),
    );
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
    );
    h.insert(
        header::HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), geolocation=(), microphone=()"),
    );
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    res
}

fn json_bytes_response(status: StatusCode, body: AxumBytes) -> Response {
    bytes_response(status, body, "application/json; charset=utf-8")
}

fn json_val(status: StatusCode, val: Value) -> Response {
    let bytes = serde_json::to_vec(&val).unwrap_or_else(|_| b"{}".to_vec());
    json_bytes_response(status, AxumBytes::from(bytes))
}

fn err_json(status: StatusCode, code: &str, desc: impl Into<String>) -> Response {
    json_val(
        status,
        json!({ "error": code, "error_description": desc.into() }),
    )
}

// Pure-Rust Howard Hinnant civil calendar UTC ISO-8601 formatter & parser (zero external date crates)
fn unix_to_iso8601(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}.000Z")
}

fn iso8601_to_unix(iso: &str) -> Option<u64> {
    let s = iso.trim().strip_suffix('Z')?;
    let (date_part, time_part) = s.split_once('T')?;
    let mut d_it = date_part.split('-');
    let year: i64 = d_it.next()?.parse().ok()?;
    let month: i64 = d_it.next()?.parse().ok()?;
    let day: i64 = d_it.next()?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let time_no_frac = time_part.split('.').next()?;
    let mut t_it = time_no_frac.split(':');
    let hour: u64 = t_it.next()?.parse().ok()?;
    let min: u64 = t_it.next()?.parse().ok()?;
    let sec: u64 = t_it.next()?.parse().ok()?;
    if hour > 23 || min > 59 || sec > 59 {
        return None;
    }

    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = (if month > 2 { month - 3 } else { month + 9 }) as u64;
    let doy = (153 * mp + 2) / 5 + (day as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    if days < 0 {
        return None;
    }
    Some((days as u64) * 86_400 + hour * 3600 + min * 60 + sec)
}

enum ParsedDid {
    Address(Address),
    Handle(String),
    IdentityId(B256),
}

fn parse_besu_did(raw_did: &str, expected_chain_id: u64) -> Result<ParsedDid, (&'static str, String)> {
    let trimmed = raw_did.trim();
    if !trimmed.starts_with("did:") {
        return Err(("invalidDid", "DID must start with 'did:'".to_string()));
    }
    let parts: Vec<&str> = trimmed.split(':').collect();
    if parts.len() < 4 {
        return Err(("invalidDid", "Malformed DID syntax".to_string()));
    }
    if parts[1] != "besu" {
        return Err(("methodNotSupported", format!("Unsupported DID method 'did:{}'", parts[1])));
    }
    let cid: u64 = parts[2]
        .parse()
        .map_err(|_| ("invalidDid", "Invalid chainId in did:besu".to_string()))?;
    if cid != expected_chain_id {
        return Err(("notFound", format!("Chain ID mismatch: expected {expected_chain_id}, got {cid}")));
    }

    if parts.len() == 4 {
        let addr_str = parts[3];
        if addr_str.len() != 42 || !addr_str.starts_with("0x") {
            return Err(("invalidDid", "Invalid 20-byte EVM address in did:besu".to_string()));
        }
        let addr = parse_address(addr_str).map_err(|e| ("invalidDid", e))?;
        return Ok(ParsedDid::Address(addr));
    }
    if parts.len() == 5 && parts[3] == "handle" {
        let h = parts[4];
        let valid = (3..=32).contains(&h.len())
            && !h.starts_with('.')
            && !h.starts_with('-')
            && !h.ends_with('.')
            && !h.ends_with('-')
            && h.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.' || c == b'-' || c == b'_');
        if !valid {
            return Err(("invalidDid", "Invalid handle syntax in did:besu".to_string()));
        }
        return Ok(ParsedDid::Handle(h.to_string()));
    }
    if parts.len() == 5 && parts[3] == "id" {
        let id = parse_b256(parts[4]).map_err(|e| ("invalidDid", e))?;
        return Ok(ParsedDid::IdentityId(id));
    }
    Err(("invalidDid", "Unsupported did:besu identifier format".to_string()))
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
                    "cacheMode": if state.cache_enabled { "block-synced-singleflight" } else { "off" },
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
                    "did_vc_registry_contract": state.manifest.contracts.BesuDidVcRegistry,
                    "userinfo_endpoint": format!("{}/oauth/userinfo", state.base_url),
                    "introspection_endpoint": format!("{}/oauth/introspect", state.base_url),
                    "pop_verification_endpoint": format!("{}/oauth/verify-pop", state.base_url),
                    "session_verification_endpoint": format!("{}/auth/verify-session", state.base_url),
                    "did_resolution_endpoint": format!("{}/did/", state.base_url),
                    "verifiable_credential_verification_endpoint": format!("{}/w3c/credentials/verify", state.base_url),
                    "verifiable_presentation_verification_endpoint": format!("{}/w3c/presentations/verify", state.base_url),
                    "bitstring_status_list_endpoint": format!("{}/w3c/status-list/", state.base_url),
                    "w3c_standards_supported": [
                        "DID-Core-1.0",
                        "DID-Resolution-1.0",
                        "VCDM-2.0",
                        "VP-2.0",
                        "BitstringStatusList-1.0",
                        "WebAuthn-Level-3",
                        "CAIP-10"
                    ],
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
        Ok((status, body)) => json_bytes_response(status, body),
        Err(e) => err_json(StatusCode::INTERNAL_SERVER_ERROR, "server_error", e),
    }
}

/// W3C DID Core v1.0 & DID Resolution v1 (`GET /did/{*did}`)
/// DEEP-PERF-1: Block-synced Zero-Copy `AxumBytes` + Singleflight cache (flushed instantly on WS `newHeads`).
async fn handle_resolve_did(
    State(state): State<Arc<AppState>>,
    AxumPath(raw_did): AxumPath<String>,
) -> Response {
    state.requests_total.fetch_add(1, Ordering::Relaxed);
    state.did_resolutions_total.fetch_add(1, Ordering::Relaxed);
    let chain_id = state.manifest.network.chain_id;

    let parsed = match parse_besu_did(&raw_did, chain_id) {
        Ok(p) => p,
        Err((code, msg)) => {
            let status = if code == "notFound" {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::BAD_REQUEST
            };
            let body = serde_json::to_vec(&json!({
                "@context": "https://w3id.org/did-resolution/v1",
                "didDocument": null,
                "didResolutionMetadata": { "error": code, "message": msg },
                "didDocumentMetadata": {}
            }))
            .unwrap_or_default();
            return bytes_response(status, AxumBytes::from(body), W3C_DID_RESOLUTION_CT);
        }
    };

    let cache_key = format!("did:{}", raw_did.trim().to_ascii_lowercase());
    let res = state
        .cached_json(&cache_key, || async {
            let contexts = json!([
                "https://www.w3.org/ns/did/v1",
                "https://w3id.org/security/suites/jws-2020/v1",
                "https://w3id.org/security/suites/secp256k1recovery-2020/v2",
                "https://w3id.org/security/multikey/v1"
            ]);

            let (identity_id, fallback_addr): (B256, Option<Address>) = match &parsed {
                ParsedDid::Handle(h) => {
                    let call = IOnChainIdentityRegistryView::getIdentityIdByHandleCall { handle: h.clone() }.abi_encode();
                    let raw = state.rpc.eth_call(state.identity_registry, &call).await?;
                    let id = IOnChainIdentityRegistryView::getIdentityIdByHandleCall::abi_decode_returns(&raw)
                        .unwrap_or(B256::ZERO);
                    if id == B256::ZERO {
                        return Ok((
                            StatusCode::NOT_FOUND,
                            json!({
                                "@context": "https://w3id.org/did-resolution/v1",
                                "didDocument": null,
                                "didResolutionMetadata": { "error": "notFound", "message": "Handle not registered" },
                                "didDocumentMetadata": {}
                            }),
                        ));
                    }
                    (id, None)
                }
                ParsedDid::IdentityId(id) => (*id, None),
                ParsedDid::Address(addr) => {
                    let call = IOnChainIdentityRegistryView::getIdentityIdByOwnerCall { owner: *addr }.abi_encode();
                    let raw = state.rpc.eth_call(state.identity_registry, &call).await?;
                    let id = IOnChainIdentityRegistryView::getIdentityIdByOwnerCall::abi_decode_returns(&raw)
                        .unwrap_or(B256::ZERO);
                    (id, Some(*addr))
                }
            };

            if identity_id != B256::ZERO {
                let id_call = IOnChainIdentityRegistryView::getIdentityCall { identityId: identity_id }.abi_encode();
                let id_view = match state.rpc.eth_call(state.identity_registry, &id_call).await {
                    Ok(raw) => IOnChainIdentityRegistryView::getIdentityCall::abi_decode_returns(&raw)
                        .map_err(|e| e.to_string())?,
                    Err(_) => {
                        return Ok((
                            StatusCode::NOT_FOUND,
                            json!({
                                "@context": "https://w3id.org/did-resolution/v1",
                                "didDocument": null,
                                "didResolutionMetadata": { "error": "notFound", "message": "Identity ID not found" },
                                "didDocumentMetadata": {}
                            }),
                        ));
                    }
                };

                let owner = id_view.owner;
                let checksum_addr = owner.to_checksum(None);
                let canonical_did = format_did(chain_id, owner);

                if !id_view.active || id_view.frozen {
                    let doc_id = if matches!(parsed, ParsedDid::IdentityId(_)) {
                        raw_did.trim().to_string()
                    } else {
                        canonical_did
                    };
                    return Ok((
                        StatusCode::OK,
                        json!({
                            "@context": "https://w3id.org/did-resolution/v1",
                            "didDocument": { "@context": contexts, "id": doc_id },
                            "didResolutionMetadata": { "contentType": "application/did+ld+json" },
                            "didDocumentMetadata": {
                                "created": unix_to_iso8601(id_view.createdAt),
                                "updated": unix_to_iso8601(id_view.updatedAt),
                                "deactivated": true,
                                "versionId": id_view.recoveryEpoch.to_string()
                            }
                        }),
                    ));
                }

                // DEEP-PERF-1: Skip getPasskeyIds when activePasskeyCount == 0 & parallelize with BesuDidVcRegistry!
                let pk_ids_fut = async {
                    if id_view.activePasskeyCount == 0 {
                        return Vec::new();
                    }
                    let pk_ids_call = IOnChainIdentityRegistryView::getPasskeyIdsCall { identityId: identity_id }.abi_encode();
                    match state.rpc.eth_call(state.identity_registry, &pk_ids_call).await {
                        Ok(raw) => IOnChainIdentityRegistryView::getPasskeyIdsCall::abi_decode_returns(&raw).unwrap_or_default(),
                        Err(_) => Vec::new(),
                    }
                };
                let did_vc_fut = async {
                    let Some(did_vc_addr) = state.did_vc_registry else {
                        return None;
                    };
                    let vm_call = IBesuDidVcRegistryView::getVerificationMethodsCall { controller: owner }.abi_encode();
                    let svc_call = IBesuDidVcRegistryView::getServiceEndpointsCall { controller: owner }.abi_encode();
                    let ver_call = IBesuDidVcRegistryView::getDidDocumentVersionCall { controller: owner }.abi_encode();
                    Some(tokio::join!(
                        state.rpc.eth_call(did_vc_addr, &vm_call),
                        state.rpc.eth_call(did_vc_addr, &svc_call),
                        state.rpc.eth_call(did_vc_addr, &ver_call),
                    ))
                };
                let (pk_ids, did_vc_res) = tokio::join!(pk_ids_fut, did_vc_fut);

                let passkeys = if pk_ids.is_empty() {
                    Vec::new()
                } else {
                    let pk_futs = pk_ids.into_iter().map(|pid| {
                        let rpc = state.rpc.clone();
                        let reg = state.identity_registry;
                        async move {
                            let c = IOnChainIdentityRegistryView::getPasskeyCall {
                                identityId: identity_id,
                                credentialIdHash: pid,
                            }
                            .abi_encode();
                            let raw = rpc.eth_call(reg, &c).await.ok()?;
                            IOnChainIdentityRegistryView::getPasskeyCall::abi_decode_returns(&raw).ok()
                        }
                    });
                    join_all(pk_futs).await
                };

                let ctrl_key_id = format!("{canonical_did}#controller-key");
                let mut vms = vec![json!({
                    "id": ctrl_key_id,
                    "type": "EcdsaSecp256k1RecoveryMethod2020",
                    "controller": canonical_did,
                    "blockchainAccountId": format!("eip155:{chain_id}:{checksum_addr}")
                })];
                let mut auth_refs = vec![ctrl_key_id.clone()];
                let mut assertion_refs = vec![ctrl_key_id.clone()];
                let mut key_agreement_refs: Vec<String> = Vec::new();
                let mut cap_invocation_refs = vec![ctrl_key_id.clone()];
                let mut cap_delegation_refs: Vec<String> = Vec::new();

                for pk in passkeys.into_iter().flatten() {
                    if !pk.active {
                        continue;
                    }
                    let cred_hex = hex::encode(pk.credentialIdHash.as_slice());
                    let vm_id = format!("{canonical_did}#passkey-{}", &cred_hex[..8]);
                    let x_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(pk.qx.as_slice());
                    let y_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(pk.qy.as_slice());
                    vms.push(json!({
                        "id": vm_id,
                        "type": "JsonWebKey2020",
                        "controller": canonical_did,
                        "publicKeyJwk": {
                            "kty": "EC",
                            "crv": "P-256",
                            "x": x_b64,
                            "y": y_b64
                        }
                    }));
                    auth_refs.push(vm_id.clone());
                    assertion_refs.push(vm_id);
                }

                let mut aka = vec![
                    format!("did:pkh:eip155:{chain_id}:{checksum_addr}"),
                    format!("urn:caip10:eip155:{chain_id}:{checksum_addr}"),
                    format!("urn:besu:identity:{identity_id:?}").to_lowercase(),
                ];
                if !id_view.handle.is_empty() {
                    aka.push(format!("urn:besu:handle:{}", id_view.handle));
                }

                let mut services = vec![
                    json!({
                        "id": format!("{canonical_did}#oauth2-server"),
                        "type": "OAuth2AuthorizationServer",
                        "serviceEndpoint": format!("{}/.well-known/oauth-authorization-server", state.base_url)
                    }),
                    json!({
                        "id": format!("{canonical_did}#oidc-userinfo"),
                        "type": "OpenIDConnectUserInfo",
                        "serviceEndpoint": format!("{}/oauth/userinfo", state.base_url)
                    }),
                ];
                if !id_view.encryptedMetadataUri.is_empty() {
                    services.push(json!({
                        "id": format!("{canonical_did}#encrypted-profile"),
                        "type": "EncryptedProfileVault",
                        "serviceEndpoint": id_view.encryptedMetadataUri
                    }));
                }

                // Merge on-chain W3C DID Core extensions from BesuDidVcRegistry (already fetched in parallel!)
                let mut version_id_num = id_view.recoveryEpoch;
                let mut updated_sec = id_view.updatedAt;
                if let Some((vm_raw, svc_raw, ver_raw)) = did_vc_res {
                    if let Ok(raw) = vm_raw {
                        if let Ok(methods) = IBesuDidVcRegistryView::getVerificationMethodsCall::abi_decode_returns(&raw) {
                            for m in methods {
                                if !m.active {
                                    continue;
                                }
                                let khex = hex::encode(m.keyId.as_slice());
                                let vm_id = format!("{canonical_did}#key-{}", &khex[..8]);
                                vms.push(json!({
                                    "id": vm_id,
                                    "type": m.methodType,
                                    "controller": canonical_did,
                                    "publicKeyMultibase": m.publicKeyMultibase
                                }));
                                if (m.relationships & 1) != 0 { auth_refs.push(vm_id.clone()); }
                                if (m.relationships & 2) != 0 { assertion_refs.push(vm_id.clone()); }
                                if (m.relationships & 4) != 0 { key_agreement_refs.push(vm_id.clone()); }
                                if (m.relationships & 8) != 0 { cap_invocation_refs.push(vm_id.clone()); }
                                if (m.relationships & 16) != 0 { cap_delegation_refs.push(vm_id); }
                            }
                        }
                    }
                    if let Ok(raw) = svc_raw {
                        if let Ok(svcs) = IBesuDidVcRegistryView::getServiceEndpointsCall::abi_decode_returns(&raw) {
                            for s in svcs {
                                if !s.active || s.endpointUri.is_empty() {
                                    continue;
                                }
                                let shex = hex::encode(s.serviceId.as_slice());
                                services.push(json!({
                                    "id": format!("{canonical_did}#svc-{}", &shex[..8]),
                                    "type": s.serviceType,
                                    "serviceEndpoint": s.endpointUri
                                }));
                            }
                        }
                    }
                    if let Ok(raw) = ver_raw {
                        if let Ok(v) = IBesuDidVcRegistryView::getDidDocumentVersionCall::abi_decode_returns(&raw) {
                            version_id_num = version_id_num.saturating_add(v.versionId);
                            if v.updatedAt > updated_sec {
                                updated_sec = v.updatedAt;
                            }
                        }
                    }
                }

                let mut did_doc = json!({
                    "@context": contexts,
                    "id": canonical_did,
                    "controller": canonical_did,
                    "alsoKnownAs": aka,
                    "verificationMethod": vms,
                    "authentication": auth_refs,
                    "assertionMethod": assertion_refs,
                    "capabilityInvocation": cap_invocation_refs,
                    "service": services
                });
                if !key_agreement_refs.is_empty() {
                    did_doc["keyAgreement"] = json!(key_agreement_refs);
                }
                if !cap_delegation_refs.is_empty() {
                    did_doc["capabilityDelegation"] = json!(cap_delegation_refs);
                }

                return Ok((
                    StatusCode::OK,
                    json!({
                        "@context": "https://w3id.org/did-resolution/v1",
                        "didDocument": did_doc,
                        "didResolutionMetadata": { "contentType": "application/did+ld+json" },
                        "didDocumentMetadata": {
                            "created": unix_to_iso8601(id_view.createdAt),
                            "updated": unix_to_iso8601(updated_sec),
                            "deactivated": false,
                            "versionId": version_id_num.to_string(),
                            "canonicalId": canonical_did
                        }
                    }),
                ));
            }

            let owner = fallback_addr.unwrap_or(Address::ZERO);
            let now_ts = state.cached_block_timestamp().await.unwrap_or(0);
            let usable_call = IOnChainIdentityRegistryView::isOwnerUsableForIssuedAtCall {
                owner,
                issuedAt: now_ts,
            }
            .abi_encode();
            let usable = match state.rpc.eth_call(state.identity_registry, &usable_call).await {
                Ok(raw) => IOnChainIdentityRegistryView::isOwnerUsableForIssuedAtCall::abi_decode_returns(&raw).unwrap_or(true),
                Err(_) => true,
            };

            let checksum_addr = owner.to_checksum(None);
            let canonical_did = format_did(chain_id, owner);
            if !usable {
                return Ok((
                    StatusCode::OK,
                    json!({
                        "@context": "https://w3id.org/did-resolution/v1",
                        "didDocument": { "@context": contexts, "id": canonical_did },
                        "didResolutionMetadata": { "contentType": "application/did+ld+json" },
                        "didDocumentMetadata": { "deactivated": true }
                    }),
                ));
            }

            let ctrl_key_id = format!("{canonical_did}#controller-key");
            Ok((
                StatusCode::OK,
                json!({
                    "@context": "https://w3id.org/did-resolution/v1",
                    "didDocument": {
                        "@context": contexts,
                        "id": canonical_did,
                        "controller": canonical_did,
                        "alsoKnownAs": [format!("did:pkh:eip155:{chain_id}:{checksum_addr}")],
                        "verificationMethod": [{
                            "id": ctrl_key_id,
                            "type": "EcdsaSecp256k1RecoveryMethod2020",
                            "controller": canonical_did,
                            "blockchainAccountId": format!("eip155:{chain_id}:{checksum_addr}")
                        }],
                        "authentication": [ctrl_key_id],
                        "assertionMethod": [ctrl_key_id],
                        "capabilityInvocation": [ctrl_key_id]
                    },
                    "didResolutionMetadata": { "contentType": "application/did+ld+json" },
                    "didDocumentMetadata": { "deactivated": false, "canonicalId": canonical_did }
                }),
            ))
        })
        .await;

    match res {
        Ok((status, body)) => bytes_response(status, body, W3C_DID_RESOLUTION_CT),
        Err(e) => err_json(StatusCode::INTERNAL_SERVER_ERROR, "server_error", e),
    }
}

fn recover_eip712_signer(digest: B256, proof_sig: &str) -> Result<Address, &'static str> {
    let sig_bytes = parse_hex_bytes(proof_sig).map_err(|_| "invalid_eip712_proof_signature")?;
    if sig_bytes.len() != 65 {
        return Err("invalid_eip712_proof_signature");
    }
    let rec_idx = match sig_bytes[64] {
        27 | 0 => 0u8,
        28 | 1 => 1u8,
        _ => return Err("invalid_eip712_proof_signature"),
    };
    let sig = Signature::from_slice(&sig_bytes[..64]).map_err(|_| "invalid_eip712_proof_signature")?;
    let rec_id = RecoveryId::from_byte(rec_idx).ok_or("invalid_eip712_proof_signature")?;
    let vk = VerifyingKey::recover_from_prehash(digest.as_slice(), &sig, rec_id)
        .map_err(|_| "invalid_eip712_proof_signature")?;
    let uncompressed = vk.to_encoded_point(false);
    let pub_hash = keccak256(&uncompressed.as_bytes()[1..]);
    Ok(Address::from_slice(&pub_hash.as_slice()[12..]))
}

fn compute_vc_credential_hash(
    vc_id: &str,
    issuer_did: &str,
    subject_did: &str,
    identity_id: B256,
    handle: &str,
    roles_u256: U256,
    valid_from: u64,
    valid_until: u64,
) -> B256 {
    let encoded = (
        vc_id.to_string(),
        issuer_did.to_string(),
        subject_did.to_string(),
        identity_id,
        handle.to_string(),
        roles_u256,
        valid_from,
        valid_until,
    )
        .abi_encode_params();
    keccak256(encoded)
}

async fn verify_vc_internal(
    state: &AppState,
    vc: &Value,
    require_anchored: bool,
    require_trusted_issuer: bool,
) -> Result<Value, String> {
    let has_ctx = vc
        .get("@context")
        .and_then(|c| c.as_array())
        .map(|arr| arr.iter().any(|x| x.as_str() == Some("https://www.w3.org/ns/credentials/v2")))
        .unwrap_or(false);
    if !has_ctx {
        return Ok(json!({ "verified": false, "reason": "missing_w3c_vc_v2_context" }));
    }
    let has_type = vc
        .get("type")
        .and_then(|t| t.as_array())
        .map(|arr| arr.iter().any(|x| x.as_str() == Some("VerifiableCredential")))
        .unwrap_or(false);
    if !has_type {
        return Ok(json!({ "verified": false, "reason": "missing_verifiable_credential_type" }));
    }

    let (Some(vc_id), Some(issuer_did), Some(valid_from_s), Some(valid_until_s), Some(subj), Some(proof_sig)) = (
        vc.get("id").and_then(|v| v.as_str()),
        vc.get("issuer").and_then(|v| v.as_str()),
        vc.get("validFrom").and_then(|v| v.as_str()),
        vc.get("validUntil").and_then(|v| v.as_str()),
        vc.get("credentialSubject"),
        vc.pointer("/proof/proofValue").and_then(|v| v.as_str()),
    ) else {
        return Ok(json!({ "verified": false, "reason": "missing_required_vc_properties" }));
    };

    let chain_id = state.manifest.network.chain_id;
    let Some(subject_did) = subj.get("id").and_then(|v| v.as_str()) else {
        return Ok(json!({ "verified": false, "reason": "missing_subject_did" }));
    };
    let (Ok(ParsedDid::Address(issuer_addr)), Ok(ParsedDid::Address(subject_addr))) = (
        parse_besu_did(issuer_did, chain_id),
        parse_besu_did(subject_did, chain_id),
    ) else {
        return Ok(json!({ "verified": false, "reason": "invalid_issuer_or_subject_did" }));
    };

    let (Some(valid_from), Some(valid_until)) = (iso8601_to_unix(valid_from_s), iso8601_to_unix(valid_until_s)) else {
        return Ok(json!({ "verified": false, "reason": "invalid_validity_timestamps" }));
    };
    if valid_until <= valid_from {
        return Ok(json!({ "verified": false, "reason": "invalid_validity_timestamps" }));
    }

    let now_ts = state.cached_block_timestamp().await?;
    if now_ts < valid_from {
        return Ok(json!({ "verified": false, "reason": "credential_not_yet_valid" }));
    }
    if now_ts >= valid_until {
        return Ok(json!({ "verified": false, "reason": "credential_expired" }));
    }

    let Ok(identity_id) = parse_b256(subj.get("identityId").and_then(|v| v.as_str()).unwrap_or("")) else {
        return Ok(json!({ "verified": false, "reason": "invalid_identity_id" }));
    };
    let handle = subj.get("handle").and_then(|v| v.as_str()).unwrap_or("");
    let roles_u256 = subj
        .get("roles")
        .ok_or_else(|| "missing".to_string())
        .and_then(parse_u256_value)
        .unwrap_or(U256::ZERO);

    let domain_typehash = keccak256_str("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    let domain_sep = keccak256(
        (
            domain_typehash,
            keccak256_str("OnChainVerifiableCredential"),
            keccak256_str("2.0"),
            U256::from(chain_id),
            state.identity_registry,
        )
            .abi_encode(),
    );
    let vc_typehash = keccak256_str(
        "VerifiableCredential(string id,string issuerDid,string subjectDid,bytes32 identityId,string handle,uint256 roles,uint64 validFrom,uint64 validUntil)",
    );
    let struct_hash = keccak256(
        (
            vc_typehash,
            keccak256_str(vc_id),
            keccak256_str(issuer_did),
            keccak256_str(subject_did),
            identity_id,
            keccak256_str(handle),
            roles_u256,
            U256::from(valid_from),
            U256::from(valid_until),
        )
            .abi_encode(),
    );
    let mut eip712_buf = [0u8; 66];
    eip712_buf[0] = 0x19;
    eip712_buf[1] = 0x01;
    eip712_buf[2..34].copy_from_slice(domain_sep.as_slice());
    eip712_buf[34..66].copy_from_slice(struct_hash.as_slice());
    let digest = keccak256(eip712_buf);

    let recovered_addr = match recover_eip712_signer(digest, proof_sig) {
        Ok(a) => a,
        Err(reason) => return Ok(json!({ "verified": false, "reason": reason })),
    };
    if recovered_addr != issuer_addr {
        return Ok(json!({ "verified": false, "reason": "proof_signer_mismatch" }));
    }

    let cred_hash = compute_vc_credential_hash(
        vc_id,
        issuer_did,
        subject_did,
        identity_id,
        handle,
        roles_u256,
        valid_from,
        valid_until,
    );

    // DEEP-SEC-1: Evaluate usability at min(proof.created, validFrom) to block post-dated freeze bypass
    let proof_created = vc
        .pointer("/proof/created")
        .and_then(|v| v.as_str())
        .and_then(iso8601_to_unix);
    let effective_issuance_ts = proof_created.map(|c| c.min(valid_from)).unwrap_or(valid_from);

    let ic = IOnChainIdentityRegistryView::isOwnerUsableForIssuedAtCall {
        owner: issuer_addr,
        issuedAt: effective_issuance_ts,
    }
    .abi_encode();
    let sc = IOnChainIdentityRegistryView::isOwnerUsableForIssuedAtCall {
        owner: subject_addr,
        issuedAt: effective_issuance_ts,
    }
    .abi_encode();
    let (iraw, sraw) = tokio::join!(
        state.rpc.eth_call(state.identity_registry, &ic),
        state.rpc.eth_call(state.identity_registry, &sc)
    );
    let issuer_ok = iraw
        .ok()
        .and_then(|r| IOnChainIdentityRegistryView::isOwnerUsableForIssuedAtCall::abi_decode_returns(&r).ok())
        .unwrap_or(false);
    let subject_ok = sraw
        .ok()
        .and_then(|r| IOnChainIdentityRegistryView::isOwnerUsableForIssuedAtCall::abi_decode_returns(&r).ok())
        .unwrap_or(false);

    if !issuer_ok {
        return Ok(json!({ "verified": false, "reason": "issuer_revoked_or_frozen_on_chain" }));
    }
    if !subject_ok {
        return Ok(json!({ "verified": false, "reason": "subject_revoked_or_frozen_on_chain" }));
    }

    let mut anchored = false;
    let mut issuer_accredited = false;
    if let Some(did_vc_addr) = state.did_vc_registry {
        let ac = IBesuDidVcRegistryView::verifyCredentialAnchorCall {
            credentialHash: cred_hash,
        }
        .abi_encode();
        let tc = IBesuDidVcRegistryView::isTrustedIssuerCall { issuer: issuer_addr }.abi_encode();
        let (araw, traw) = tokio::join!(
            state.rpc.eth_call(did_vc_addr, &ac),
            state.rpc.eth_call(did_vc_addr, &tc)
        );
        if let Ok(raw) = traw {
            issuer_accredited = IBesuDidVcRegistryView::isTrustedIssuerCall::abi_decode_returns(&raw).unwrap_or(false);
        }
        if let Ok(raw) = araw {
            if let Ok(av) = IBesuDidVcRegistryView::verifyCredentialAnchorCall::abi_decode_returns(&raw) {
                anchored = av.anchored;
                if require_trusted_issuer && !issuer_accredited {
                    return Ok(json!({ "verified": false, "anchored": anchored, "issuerAccredited": issuer_accredited, "credentialHash": format!("{cred_hash:?}"), "reason": "issuer_not_accredited" }));
                }
                if require_anchored && !anchored {
                    return Ok(json!({ "verified": false, "anchored": false, "issuerAccredited": issuer_accredited, "credentialHash": format!("{cred_hash:?}"), "reason": "credential_not_anchored_on_chain" }));
                }
                if anchored {
                    if av.issuer != issuer_addr {
                        return Ok(json!({ "verified": false, "anchored": true, "reason": "anchor_issuer_mismatch" }));
                    }
                    if av.subject != subject_addr {
                        return Ok(json!({ "verified": false, "anchored": true, "reason": "anchor_subject_mismatch" }));
                    }
                    if av.status == 3 || av.statusBitSet {
                        return Ok(json!({ "verified": false, "anchored": true, "reason": "credential_revoked_on_chain" }));
                    }
                    if av.status == 2 {
                        return Ok(json!({ "verified": false, "anchored": true, "reason": "credential_suspended_on_chain" }));
                    }
                    if !av.issuerUsable {
                        return Ok(json!({ "verified": false, "anchored": true, "reason": "issuer_revoked_or_frozen_on_chain" }));
                    }
                    if !av.subjectUsable {
                        return Ok(json!({ "verified": false, "anchored": true, "reason": "subject_revoked_or_frozen_on_chain" }));
                    }
                    if !av.valid {
                        return Ok(json!({ "verified": false, "anchored": true, "reason": "credential_anchor_invalid" }));
                    }
                }
            }
        }
    } else if require_anchored || require_trusted_issuer {
        return Ok(json!({ "verified": false, "reason": "did_vc_registry_unavailable" }));
    }

    Ok(json!({
        "verified": true,
        "issuer": format_did(chain_id, issuer_addr),
        "subject": format_did(chain_id, subject_addr),
        "credentialHash": format!("{cred_hash:?}"),
        "anchored": anchored,
        "issuerAccredited": issuer_accredited
    }))
}

/// W3C Verifiable Credentials Data Model v2.0 Stateless Verifier (`POST /w3c/credentials/verify`)
async fn handle_verify_vc(State(state): State<Arc<AppState>>, body: AxumBytes) -> Response {
    state.requests_total.fetch_add(1, Ordering::Relaxed);
    state.vc_verifications_total.fetch_add(1, Ordering::Relaxed);
    let root: Value = match serde_json::from_slice::<Value>(&body) {
        Ok(v) if v.is_object() => v,
        _ => return err_json(StatusCode::BAD_REQUEST, "invalid_request", "Expected JSON object body"),
    };
    let vc = root.get("verifiableCredential").unwrap_or(&root);
    let req_anchored = root.get("requireAnchored").and_then(|v| v.as_bool()).unwrap_or(false);
    let req_trusted = root.get("requireTrustedIssuer").and_then(|v| v.as_bool()).unwrap_or(false);

    match verify_vc_internal(&state, vc, req_anchored, req_trusted).await {
        Ok(val) => json_val(StatusCode::OK, val),
        Err(e) => err_json(StatusCode::INTERNAL_SERVER_ERROR, "server_error", e),
    }
}

/// W3C Verifiable Presentation v2.0 Verifier (`POST /w3c/presentations/verify`)
async fn handle_verify_vp(State(state): State<Arc<AppState>>, body: AxumBytes) -> Response {
    state.requests_total.fetch_add(1, Ordering::Relaxed);
    state.vp_verifications_total.fetch_add(1, Ordering::Relaxed);
    let root: Value = match serde_json::from_slice::<Value>(&body) {
        Ok(v) if v.is_object() => v,
        _ => return err_json(StatusCode::BAD_REQUEST, "invalid_request", "Expected JSON object body"),
    };
    let vp = root.get("verifiablePresentation").unwrap_or(&root);
    let expected_challenge = root.get("expectedChallenge").and_then(|v| v.as_str());
    let expected_domain = root.get("expectedDomain").and_then(|v| v.as_str());
    let require_binding = root.get("requireHolderBinding").and_then(|v| v.as_bool()).unwrap_or(true);
    let req_anchored = root.get("requireAnchored").and_then(|v| v.as_bool()).unwrap_or(false);
    let req_trusted = root.get("requireTrustedIssuer").and_then(|v| v.as_bool()).unwrap_or(false);

    let has_ctx = vp
        .get("@context")
        .and_then(|c| c.as_array())
        .map(|arr| arr.iter().any(|x| x.as_str() == Some("https://www.w3.org/ns/credentials/v2")))
        .unwrap_or(false);
    if !has_ctx {
        return json_val(StatusCode::OK, json!({ "verified": false, "reason": "missing_w3c_vc_v2_context" }));
    }
    let has_type = vp
        .get("type")
        .and_then(|t| t.as_array())
        .map(|arr| arr.iter().any(|x| x.as_str() == Some("VerifiablePresentation")))
        .unwrap_or(false);
    if !has_type {
        return json_val(StatusCode::OK, json!({ "verified": false, "reason": "missing_verifiable_presentation_type" }));
    }

    let (Some(holder_did), Some(vcs), Some(challenge), Some(domain), Some(valid_until_s), Some(proof_sig)) = (
        vp.get("holder").and_then(|v| v.as_str()),
        vp.get("verifiableCredential").and_then(|v| v.as_array()),
        vp.pointer("/proof/challenge").and_then(|v| v.as_str()),
        vp.pointer("/proof/domain").and_then(|v| v.as_str()),
        vp.pointer("/proof/validUntil").and_then(|v| v.as_str()),
        vp.pointer("/proof/proofValue").and_then(|v| v.as_str()),
    ) else {
        return json_val(StatusCode::OK, json!({ "verified": false, "reason": "missing_required_vp_properties" }));
    };
    if vcs.is_empty() {
        return json_val(StatusCode::OK, json!({ "verified": false, "reason": "missing_required_vp_properties" }));
    }
    if let Some(exp_c) = expected_challenge {
        if challenge != exp_c {
            return json_val(StatusCode::OK, json!({ "verified": false, "reason": "vp_challenge_mismatch" }));
        }
    }
    if let Some(exp_d) = expected_domain {
        if domain != exp_d {
            return json_val(StatusCode::OK, json!({ "verified": false, "reason": "vp_domain_mismatch" }));
        }
    }

    let chain_id = state.manifest.network.chain_id;
    let Ok(ParsedDid::Address(holder_addr)) = parse_besu_did(holder_did, chain_id) else {
        return json_val(StatusCode::OK, json!({ "verified": false, "reason": "invalid_holder_did" }));
    };
    let Some(valid_until) = iso8601_to_unix(valid_until_s) else {
        return json_val(StatusCode::OK, json!({ "verified": false, "reason": "invalid_vp_valid_until" }));
    };
    let now_ts = match state.cached_block_timestamp().await {
        Ok(v) => v,
        Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "server_error", e),
    };
    if now_ts >= valid_until {
        return json_val(StatusCode::OK, json!({ "verified": false, "reason": "vp_expired" }));
    }

    // Compute credentialsHash = keccak256(abi.encodePacked(bytes32[])) matching ethers.solidityPackedKeccak256
    let mut packed_hashes = Vec::with_capacity(vcs.len() * 32);
    for vc in vcs {
        let (Some(vid), Some(idid), Some(vf_s), Some(vu_s), Some(subj)) = (
            vc.get("id").and_then(|v| v.as_str()),
            vc.get("issuer").and_then(|v| v.as_str()),
            vc.get("validFrom").and_then(|v| v.as_str()),
            vc.get("validUntil").and_then(|v| v.as_str()),
            vc.get("credentialSubject"),
        ) else {
            return json_val(StatusCode::OK, json!({ "verified": false, "reason": "embedded_vc_failed:missing_required_vc_properties" }));
        };
        let sdid = subj.get("id").and_then(|v| v.as_str()).unwrap_or("");
        let Ok(iid) = parse_b256(subj.get("identityId").and_then(|v| v.as_str()).unwrap_or("")) else {
            return json_val(StatusCode::OK, json!({ "verified": false, "reason": "embedded_vc_failed:invalid_identity_id" }));
        };
        let handle = subj.get("handle").and_then(|v| v.as_str()).unwrap_or("");
        let roles = subj
            .get("roles")
            .ok_or_else(|| "missing".to_string())
            .and_then(parse_u256_value)
            .unwrap_or(U256::ZERO);
        let vf = iso8601_to_unix(vf_s).unwrap_or(0);
        let vu = iso8601_to_unix(vu_s).unwrap_or(0);
        let h = compute_vc_credential_hash(vid, idid, sdid, iid, handle, roles, vf, vu);
        packed_hashes.extend_from_slice(h.as_slice());
    }
    let credentials_hash = keccak256(&packed_hashes);

    let verifying_contract = state.did_vc_registry.unwrap_or(state.identity_registry);
    let domain_typehash = keccak256_str("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    let domain_sep = keccak256(
        (
            domain_typehash,
            keccak256_str("OnChainVerifiablePresentation"),
            keccak256_str("2.0"),
            U256::from(chain_id),
            verifying_contract,
        )
            .abi_encode(),
    );
    let vp_typehash = keccak256_str(
        "VerifiablePresentation(string holderDid,string challenge,string domain,bytes32 credentialsHash,uint64 validUntil)",
    );
    let struct_hash = keccak256(
        (
            vp_typehash,
            keccak256_str(holder_did),
            keccak256_str(challenge),
            keccak256_str(domain),
            credentials_hash,
            U256::from(valid_until),
        )
            .abi_encode(),
    );
    let mut eip712_buf = [0u8; 66];
    eip712_buf[0] = 0x19;
    eip712_buf[1] = 0x01;
    eip712_buf[2..34].copy_from_slice(domain_sep.as_slice());
    eip712_buf[34..66].copy_from_slice(struct_hash.as_slice());
    let digest = keccak256(eip712_buf);

    let recovered = match recover_eip712_signer(digest, proof_sig) {
        Ok(a) => a,
        Err(_) => return json_val(StatusCode::OK, json!({ "verified": false, "reason": "invalid_vp_eip712_signature" })),
    };
    if recovered != holder_addr {
        return json_val(StatusCode::OK, json!({ "verified": false, "reason": "vp_holder_signature_mismatch" }));
    }

    let hc = IOnChainIdentityRegistryView::isOwnerUsableForIssuedAtCall {
        owner: holder_addr,
        issuedAt: now_ts,
    }
    .abi_encode();
    let holder_ok = state
        .rpc
        .eth_call(state.identity_registry, &hc)
        .await
        .ok()
        .and_then(|r| IOnChainIdentityRegistryView::isOwnerUsableForIssuedAtCall::abi_decode_returns(&r).ok())
        .unwrap_or(false);
    if !holder_ok {
        return json_val(StatusCode::OK, json!({ "verified": false, "reason": "vp_holder_frozen_or_deactivated" }));
    }

    let canonical_holder = format_did(chain_id, holder_addr);
    for vc in vcs {
        match verify_vc_internal(&state, vc, req_anchored, req_trusted).await {
            Ok(v) => {
                if !v.get("verified").and_then(|b| b.as_bool()).unwrap_or(false) {
                    let r = v.get("reason").and_then(|s| s.as_str()).unwrap_or("unknown");
                    return json_val(StatusCode::OK, json!({ "verified": false, "reason": format!("embedded_vc_failed:{r}") }));
                }
                if require_binding && v.get("subject").and_then(|s| s.as_str()) != Some(canonical_holder.as_str()) {
                    return json_val(StatusCode::OK, json!({ "verified": false, "reason": "vp_holder_subject_mismatch" }));
                }
            }
            Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "server_error", e),
        }
    }

    json_val(
        StatusCode::OK,
        json!({
            "verified": true,
            "holder": canonical_holder,
            "credentialsVerified": vcs.len()
        }),
    )
}

/// W3C Bitstring Status List v1.0 Live Besu Credential (`GET /w3c/status-list/{list_id}`)
/// DEEP-PERF-1: Block-synced Zero-Copy `AxumBytes` + Singleflight cache (caches 512-word fetch + GZIP!).
async fn handle_status_list(
    State(state): State<Arc<AppState>>,
    AxumPath(raw_list_id): AxumPath<String>,
) -> Response {
    state.requests_total.fetch_add(1, Ordering::Relaxed);
    let Some(did_vc_addr) = state.did_vc_registry else {
        return err_json(StatusCode::NOT_FOUND, "not_found", "BesuDidVcRegistry not configured");
    };
    let Ok(list_id) = parse_b256(raw_list_id.trim()) else {
        return err_json(StatusCode::BAD_REQUEST, "invalid_request", "listId must be 32-byte hex");
    };

    let cache_key = format!("status-list:{list_id:?}");
    let res = state
        .cached_json(&cache_key, || async {
            let meta_call = IBesuDidVcRegistryView::getStatusListCall { listId: list_id }.abi_encode();
            let list_view = match state.rpc.eth_call(did_vc_addr, &meta_call).await {
                Ok(raw) => match IBesuDidVcRegistryView::getStatusListCall::abi_decode_returns(&raw) {
                    Ok(v) => v,
                    Err(_) => {
                        return Ok((
                            StatusCode::NOT_FOUND,
                            json!({ "error": "not_found", "error_description": "Status list not found" }),
                        ));
                    }
                },
                Err(_) => {
                    return Ok((
                        StatusCode::NOT_FOUND,
                        json!({ "error": "not_found", "error_description": "Status list not found" }),
                    ));
                }
            };

            let total_bits = list_view.size as usize;
            let total_words = list_view.size / 256;
            let words_call = IBesuDidVcRegistryView::getStatusListWordsCall {
                listId: list_id,
                startWord: 0,
                wordCount: total_words,
            }
            .abi_encode();
            let raw_words = state.rpc.eth_call(did_vc_addr, &words_call).await?;
            let words = IBesuDidVcRegistryView::getStatusListWordsCall::abi_decode_returns(&raw_words)
                .unwrap_or_default();

            let mut raw_bytes = vec![0u8; total_bits / 8];
            for (w_idx, word) in words.iter().enumerate() {
                if word.is_zero() {
                    continue;
                }
                for b in 0..256usize {
                    if word.bit(b) {
                        let bit_index = w_idx * 256 + b;
                        raw_bytes[bit_index >> 3] |= 0x80u8 >> (bit_index & 7);
                    }
                }
            }

            let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
            encoder
                .write_all(&raw_bytes)
                .map_err(|e| format!("gzip compression error: {e}"))?;
            let compressed = encoder
                .finish()
                .map_err(|e| format!("gzip finalize error: {e}"))?;
            let encoded_list = format!(
                "u{}",
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&compressed)
            );
            let chain_id = state.manifest.network.chain_id;
            let id_url = format!("{}/w3c/status-list/{list_id:?}", state.base_url);
            let purpose = if list_view.purpose == 1 { "suspension" } else { "revocation" };
            let valid_from = if list_view.updatedAt > 0 {
                list_view.updatedAt
            } else {
                list_view.createdAt
            };

            Ok((
                StatusCode::OK,
                json!({
                    "@context": ["https://www.w3.org/ns/credentials/v2"],
                    "id": id_url,
                    "type": ["VerifiableCredential", "BitstringStatusListCredential"],
                    "issuer": format_did(chain_id, list_view.issuer),
                    "validFrom": unix_to_iso8601(valid_from),
                    "credentialSubject": {
                        "id": format!("{id_url}#list"),
                        "type": "BitstringStatusList",
                        "statusPurpose": purpose,
                        "encodedList": encoded_list,
                        "statusSize": 1,
                        "bitstringLength": total_bits
                    }
                }),
            ))
        })
        .await;

    match res {
        Ok((status, body)) if status == StatusCode::OK => {
            bytes_response(status, body, "application/vc+ld+json; charset=utf-8")
        }
        Ok((status, body)) => json_bytes_response(status, body),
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
        Ok((status, body)) => json_bytes_response(status, body),
        Err(e) => err_json(StatusCode::INTERNAL_SERVER_ERROR, "server_error", e),
    }
}

/// RUST-SEC-1: PoP assertions carry per-request nonces/deadlines and MUST NEVER enter `block_cache`.
async fn handle_verify_pop(State(state): State<Arc<AppState>>, body: AxumBytes) -> Response {
    state.requests_total.fetch_add(1, Ordering::Relaxed);
    let payload: Value = match serde_json::from_slice::<Value>(&body) {
        Ok(v) if v.is_object() => v,
        _ => return err_json(StatusCode::BAD_REQUEST, "invalid_request", "Expected JSON object body"),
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
        match serde_json::from_slice::<Value>(&body) {
            Ok(v) if v.is_object() => v,
            _ => return err_json(StatusCode::BAD_REQUEST, "invalid_request", "Expected JSON object body"),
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
        let pop_val: Value = match serde_json::from_str::<Value>(&decoded_str) {
            Ok(v) if v.is_object() => v,
            _ => return err_json(StatusCode::BAD_REQUEST, "invalid_request", "Bad X-Pop-Assertion JSON"),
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
    let payload: Value = match serde_json::from_slice::<Value>(&body) {
        Ok(v) if v.is_object() => v,
        _ => return err_json(StatusCode::BAD_REQUEST, "invalid_request", "Expected JSON object body"),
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
        Ok((status, body)) => json_bytes_response(status, body),
        Err(e) => err_json(StatusCode::INTERNAL_SERVER_ERROR, "server_error", e),
    }
}

async fn handle_metrics(State(state): State<Arc<AppState>>) -> Response {
    let body = format!(
        "# HELP rust_adapter_requests_total Total HTTP requests handled by Rust OIDC/OAuth adapter\n\
         # TYPE rust_adapter_requests_total counter\n\
         rust_adapter_requests_total {}\n\
         # HELP rust_adapter_cache_hits_total Block-synced zero-copy cache hits\n\
         # TYPE rust_adapter_cache_hits_total counter\n\
         rust_adapter_cache_hits_total {}\n\
         # HELP rust_adapter_cache_misses_total Direct Besu eth_call cache misses\n\
         # TYPE rust_adapter_cache_misses_total counter\n\
         rust_adapter_cache_misses_total {}\n\
         # HELP rust_adapter_singleflight_coalesced_total Stampede requests coalesced into in-flight eth_call\n\
         # TYPE rust_adapter_singleflight_coalesced_total counter\n\
         rust_adapter_singleflight_coalesced_total {}\n\
         # HELP rust_adapter_pop_direct_total Direct uncached cryptographic PoP verifications\n\
         # TYPE rust_adapter_pop_direct_total counter\n\
         rust_adapter_pop_direct_total {}\n\
         # HELP rust_adapter_did_resolutions_total Total W3C DID Core v1.0 resolutions\n\
         # TYPE rust_adapter_did_resolutions_total counter\n\
         rust_adapter_did_resolutions_total {}\n\
         # HELP rust_adapter_vc_verifications_total Total W3C VCDM v2.0 credential verifications\n\
         # TYPE rust_adapter_vc_verifications_total counter\n\
         rust_adapter_vc_verifications_total {}\n\
         # HELP rust_adapter_vp_verifications_total Total W3C Verifiable Presentation v2.0 verifications\n\
         # TYPE rust_adapter_vp_verifications_total counter\n\
         rust_adapter_vp_verifications_total {}\n\
         # HELP rust_adapter_ws_heads_total WebSocket eth_subscribe(newHeads) notifications received\n\
         # TYPE rust_adapter_ws_heads_total counter\n\
         rust_adapter_ws_heads_total {}\n\
         # HELP rust_adapter_current_block Latest synchronized QBFT block number\n\
         # TYPE rust_adapter_current_block gauge\n\
         rust_adapter_current_block {}\n",
        state.requests_total.load(Ordering::Relaxed),
        state.cache_hits_total.load(Ordering::Relaxed),
        state.cache_misses_total.load(Ordering::Relaxed),
        state.singleflight_coalesced_total.load(Ordering::Relaxed),
        state.pop_direct_total.load(Ordering::Relaxed),
        state.did_resolutions_total.load(Ordering::Relaxed),
        state.vc_verifications_total.load(Ordering::Relaxed),
        state.vp_verifications_total.load(Ordering::Relaxed),
        state.ws_heads_total.load(Ordering::Relaxed),
        state.current_block.load(Ordering::Relaxed),
    );
    let mut res = (StatusCode::OK, body).into_response();
    let h = res.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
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
    let identity_registry = parse_address(&manifest.contracts.OnChainIdentityRegistry).expect("identityRegistry addr");
    let session_manager = parse_address(&manifest.contracts.OnChainSessionManager).expect("sessionManager addr");
    let did_vc_registry = manifest
        .contracts
        .BesuDidVcRegistry
        .as_deref()
        .and_then(|s| parse_address(s).ok());

    let mut scope_names_by_hash = HashMap::new();
    for entry in manifest.scopes.values() {
        scope_names_by_hash.insert(entry.scope_id.to_lowercase(), entry.name.clone());
    }

    let (initial_block, initial_ts) = rpc.block_number_and_timestamp().await.unwrap_or((0, 0));
    let current_block = Arc::new(AtomicU64::new(initial_block));
    let current_block_timestamp = Arc::new(AtomicU64::new(initial_ts));
    let block_cache = Arc::new(DashMap::new());
    let inflight_cache = Arc::new(DashMap::new());
    let ws_heads_total = Arc::new(AtomicU64::new(0));
    let max_in_flight: usize = std::env::var("MAX_IN_FLIGHT")
        .ok()
        .and_then(|s| s.parse().ok())
        .map(|v: usize| v.clamp(16, 8192))
        .unwrap_or(512);

    let state = Arc::new(AppState {
        rpc,
        manifest,
        auth_server,
        token_manager,
        identity_registry,
        session_manager,
        did_vc_registry,
        scope_names_by_hash,
        base_url: format!("http://{host}:{port}"),
        allow_unsigned_internal,
        cache_enabled,
        ws_enabled,
        current_block: Arc::clone(&current_block),
        current_block_timestamp: Arc::clone(&current_block_timestamp),
        block_cache: Arc::clone(&block_cache),
        inflight_cache: Arc::clone(&inflight_cache),
        ws_heads_total: Arc::clone(&ws_heads_total),
        requests_total: AtomicU64::new(0),
        cache_hits_total: AtomicU64::new(0),
        cache_misses_total: AtomicU64::new(0),
        singleflight_coalesced_total: AtomicU64::new(0),
        pop_direct_total: AtomicU64::new(0),
        did_resolutions_total: AtomicU64::new(0),
        vc_verifications_total: AtomicU64::new(0),
        vp_verifications_total: AtomicU64::new(0),
    });

    if state.cache_enabled {
        if let Some(ws_url) = ws_url_opt {
            let bc = Arc::clone(&block_cache);
            let ic = Arc::clone(&inflight_cache);
            spawn_ws_new_heads_watcher(
                ws_url,
                Arc::clone(&current_block),
                Arc::clone(&current_block_timestamp),
                Arc::clone(&ws_heads_total),
                Arc::new(move || {
                    bc.clear();
                    ic.clear();
                }),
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
                if let Ok((blk, ts)) = bg.rpc.block_number_and_timestamp().await {
                    if ts > 0 {
                        bg.current_block_timestamp.store(ts, Ordering::Relaxed);
                    }
                    let prev = bg.current_block.swap(blk, Ordering::Relaxed);
                    if blk > prev {
                        bg.block_cache.clear();
                        bg.inflight_cache.clear();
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
        .route("/did/{*did}", get(handle_resolve_did))
        .route("/w3c/credentials/verify", post(handle_verify_vc))
        .route("/w3c/presentations/verify", post(handle_verify_vp))
        .route("/w3c/status-list/{list_id}", get(handle_status_list))
        .route("/oauth/introspect", post(handle_introspect))
        .route("/oauth/verify-pop", post(handle_verify_pop))
        .route("/oauth/userinfo", get(handle_userinfo).post(handle_userinfo))
        .route("/auth/verify-session", post(handle_verify_session))
        .layer(
            CompressionLayer::new().compress_when(
                SizeAbove::new(512).and(NotForContentType::IMAGES),
            ),
        )
        .layer(ConcurrencyLimitLayer::new(max_in_flight))
        .layer(RequestBodyLimitLayer::new(16 * 1024))
        .layer(TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, Duration::from_secs(10)))
        .with_state(state);

    let addr: SocketAddr = format!("{host}:{port}").parse().expect("Invalid listen addr");
    println!(
        "[rust-oauth-adapter] High-Performance Stateless Rust W3C DID/VC + OIDC + OAuth 2.0 Gateway listening on http://{addr} (cache={}, wsSync={}, maxInFlight={max_in_flight})",
        if cache_enabled { "block-synced-singleflight" } else { "off" },
        ws_enabled
    );
    let listener = tokio::net::TcpListener::bind(addr).await.expect("Failed to bind port");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .expect("Server error");
}
