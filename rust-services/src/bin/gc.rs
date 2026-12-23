use alloy_primitives::{keccak256, Address, B256};
use alloy_rlp::{Encodable, Header};
use alloy_sol_types::SolCall;
use blockchain_oauth_rust_services::{
    keccak256_str, load_manifest, parse_address, parse_b256, parse_hex_u64, resolve_rpc_urls,
    shutdown_signal, IBesuDidVcRegistryView, IOAuthAuthorizationServerView, IOAuthTokenManagerView,
    IOnChainSessionManagerView, RpcClient,
};
use futures_util::future::join_all;
use k256::ecdsa::{RecoveryId, SigningKey};
use rand_core::OsRng;
use std::collections::{HashMap, HashSet};
use std::time::Duration;

const BATCH_SIZE: usize = 50;
const EVAL_CONCURRENCY: usize = 64;
const LOG_CHUNK_SIZE: u64 = 2000;
const GC_TX_GAS_LIMIT: u64 = 6_000_000;
/// FINAL-SEC-4: Hard memory ceiling per tracked pending set in long-running GC daemon mode.
const MAX_TRACKED_PENDING: usize = 50_000;

/// PERF-OPT-2: Incremental block cursor + active pending set tracker.
/// Eliminates O(genesis..head) full-chain `eth_getLogs` rescans across periodic daemon sweeps.
#[derive(Default)]
struct GcCursorState {
    last_scanned_block: Option<u64>,
    pending_auth_codes: HashSet<B256>,
    pending_device_codes: HashSet<B256>,
    pending_commits: HashMap<B256, u64>,
    pending_tokens: HashSet<B256>,
    pending_sessions: HashSet<B256>,
    pending_credentials: HashSet<B256>,
}

fn topic0(sig: &str) -> String {
    format!("{:?}", keccak256_str(sig)).to_lowercase()
}

fn address_from_signing_key(key: &SigningKey) -> Address {
    let verifying_key = key.verifying_key();
    let encoded = verifying_key.to_encoded_point(false);
    let pub_bytes = &encoded.as_bytes()[1..];
    let hash = keccak256(pub_bytes);
    Address::from_slice(&hash.as_slice()[12..])
}

fn rlp_bytes(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    b.encode(&mut out);
    out
}

fn rlp_u64(v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    v.encode(&mut out);
    out
}

fn rlp_be_uint(be: &[u8]) -> Vec<u8> {
    let first_nz = be.iter().position(|&b| b != 0).unwrap_or(be.len());
    rlp_bytes(&be[first_nz..])
}

fn rlp_encode_list(items: &[Vec<u8>]) -> Vec<u8> {
    let payload_len: usize = items.iter().map(Vec::len).sum();
    let mut out = Vec::with_capacity(payload_len + 9);
    Header {
        list: true,
        payload_length: payload_len,
    }
    .encode(&mut out);
    for item in items {
        out.extend_from_slice(item);
    }
    out
}

/// Sign an EIP-155 legacy zero-gas transaction (`gasPrice = 0`, `value = 0`) with canonical EIP-2 low-s.
fn sign_zero_gas_eip155_tx(
    signing_key: &SigningKey,
    chain_id: u64,
    nonce: u64,
    to: Address,
    calldata: &[u8],
) -> Result<Vec<u8>, String> {
    let unsigned_items = vec![
        rlp_u64(nonce),
        rlp_u64(0),
        rlp_u64(GC_TX_GAS_LIMIT),
        rlp_bytes(to.as_slice()),
        rlp_u64(0),
        rlp_bytes(calldata),
        rlp_u64(chain_id),
        rlp_u64(0),
        rlp_u64(0),
    ];
    let unsigned_rlp = rlp_encode_list(&unsigned_items);
    let sighash = keccak256(&unsigned_rlp);

    let (mut sig, mut rec_id) = signing_key
        .sign_prehash_recoverable(sighash.as_slice())
        .map_err(|e| format!("ECDSA sign error: {e}"))?;
    if let Some(norm) = sig.normalize_s() {
        sig = norm;
        rec_id = RecoveryId::new(!rec_id.is_y_odd(), rec_id.is_x_reduced());
    }

    let v = chain_id
        .checked_mul(2)
        .and_then(|x| x.checked_add(35))
        .and_then(|x| x.checked_add(u64::from(rec_id.is_y_odd())))
        .ok_or_else(|| "EIP-155 v overflow".to_string())?;
    let r_bytes = sig.r().to_bytes();
    let s_bytes = sig.s().to_bytes();

    let signed_items = vec![
        rlp_u64(nonce),
        rlp_u64(0),
        rlp_u64(GC_TX_GAS_LIMIT),
        rlp_bytes(to.as_slice()),
        rlp_u64(0),
        rlp_bytes(calldata),
        rlp_u64(v),
        rlp_be_uint(&r_bytes[..]),
        rlp_be_uint(&s_bytes[..]),
    ];
    Ok(rlp_encode_list(&signed_items))
}

async fn submit_prune_batches(
    rpc: &RpcClient,
    signing_key: &SigningKey,
    chain_id: u64,
    nonce: &mut u64,
    to: Address,
    label: &str,
    ids: &[B256],
    encode_batch: impl Fn(Vec<B256>) -> Vec<u8>,
) -> Result<usize, String> {
    let mut pruned_total = 0usize;
    for chunk in ids.chunks(BATCH_SIZE) {
        let calldata = encode_batch(chunk.to_vec());
        let raw_tx = sign_zero_gas_eip155_tx(signing_key, chain_id, *nonce, to, &calldata)?;
        let tx_hash = rpc.send_raw_transaction(&raw_tx).await?;
        let receipt = rpc.wait_for_receipt(&tx_hash, Duration::from_secs(30)).await?;
        let status_ok = receipt
            .get("status")
            .and_then(|v| v.as_str())
            .map(|s| s == "0x1")
            .unwrap_or(false);
        if !status_ok {
            return Err(format!("Prune tx {tx_hash} reverted for {label}"));
        }
        *nonce += 1;
        pruned_total += chunk.len();
        println!("[rust-storage-gc] Pruned {} {label} (tx {tx_hash})", chunk.len());
    }
    Ok(pruned_total)
}

#[derive(Clone, Copy)]
enum EvalDisposition {
    Prunable(B256),
    KeepPending,
    AlreadyGone(B256),
}

async fn run_gc_sweep(
    state: &mut GcCursorState,
    rpc: &RpcClient,
    signing_key: &SigningKey,
    pruner_addr: Address,
    chain_id: u64,
    auth_server_str: &str,
    token_manager_str: &str,
    session_manager_str: &str,
    did_vc_registry_str: Option<&str>,
    auth_server: Address,
    token_manager: Address,
    session_manager: Address,
    did_vc_registry: Option<Address>,
) -> Result<usize, String> {
    let (to_block, now_ts) = rpc.block_number_and_timestamp().await?;
    let from_block = state.last_scanned_block.map(|b| b + 1).unwrap_or(0);

    if from_block <= to_block {
        let t_auth = topic0("AuthorizationCodeIssued(bytes32,bytes32,address,address,bytes32,uint64)");
        let t_dev = topic0("DeviceCodeRequested(bytes32,bytes32,bytes32,uint64)");
        let t_commit = topic0("DeviceDecisionCommitted(bytes32,address,uint256)");
        let t_tok = topic0("TokenIssued(bytes32,bytes32,bytes32,address,address,uint8,uint64)");
        let t_sess = topic0("SessionCreated(bytes32,bytes32,address,address,bytes32,uint8,uint64)");

        let (auth_logs, dev_logs, commit_logs, tok_logs, sess_logs) = tokio::try_join!(
            rpc.get_logs_filtered_chunked(auth_server_str, &t_auth, from_block, to_block, LOG_CHUNK_SIZE),
            rpc.get_logs_filtered_chunked(auth_server_str, &t_dev, from_block, to_block, LOG_CHUNK_SIZE),
            rpc.get_logs_filtered_chunked(auth_server_str, &t_commit, from_block, to_block, LOG_CHUNK_SIZE),
            rpc.get_logs_filtered_chunked(token_manager_str, &t_tok, from_block, to_block, LOG_CHUNK_SIZE),
            rpc.get_logs_filtered_chunked(session_manager_str, &t_sess, from_block, to_block, LOG_CHUNK_SIZE),
        )?;

        for log in auth_logs {
            if state.pending_auth_codes.len() < MAX_TRACKED_PENDING {
                if let Some(id) = log.topics.get(1).and_then(|t| parse_b256(t).ok()) {
                    state.pending_auth_codes.insert(id);
                }
            }
        }
        for log in dev_logs {
            if state.pending_device_codes.len() < MAX_TRACKED_PENDING {
                if let Some(id) = log.topics.get(1).and_then(|t| parse_b256(t).ok()) {
                    state.pending_device_codes.insert(id);
                }
            }
        }
        for log in commit_logs {
            if state.pending_commits.len() < MAX_TRACKED_PENDING {
                if let Some(id) = log.topics.get(1).and_then(|t| parse_b256(t).ok()) {
                    let c_blk = parse_hex_u64(&log.block_number).unwrap_or(to_block);
                    state.pending_commits.entry(id).or_insert(c_blk);
                }
            }
        }
        for log in tok_logs {
            if state.pending_tokens.len() < MAX_TRACKED_PENDING {
                if let Some(id) = log.topics.get(1).and_then(|t| parse_b256(t).ok()) {
                    state.pending_tokens.insert(id);
                }
            }
        }
        for log in sess_logs {
            if state.pending_sessions.len() < MAX_TRACKED_PENDING {
                if let Some(id) = log.topics.get(1).and_then(|t| parse_b256(t).ok()) {
                    state.pending_sessions.insert(id);
                }
            }
        }
        if let Some(did_vc_str) = did_vc_registry_str {
            let t_cred = topic0(
                "CredentialAnchored(bytes32,address,address,bytes32,uint64,uint64,bytes32,uint32)",
            );
            let cred_logs = rpc
                .get_logs_filtered_chunked(did_vc_str, &t_cred, from_block, to_block, LOG_CHUNK_SIZE)
                .await?;
            for log in cred_logs {
                if state.pending_credentials.len() < MAX_TRACKED_PENDING {
                    if let Some(id) = log.topics.get(1).and_then(|t| parse_b256(t).ok()) {
                        state.pending_credentials.insert(id);
                    }
                }
            }
        }
        state.last_scanned_block = Some(to_block);
    }

    // 1. Evaluate pending Auth Codes concurrently in 64-call micro-batched groups
    let mut prunable_auth_codes = Vec::new();
    let auth_candidates: Vec<B256> = state.pending_auth_codes.iter().copied().collect();
    for group in auth_candidates.chunks(EVAL_CONCURRENCY) {
        let futs = group.iter().copied().map(|id| {
            let rpc = rpc.clone();
            async move {
                let calldata = IOAuthAuthorizationServerView::getAuthorizationCodeCall { authCodeId: id }.abi_encode();
                match rpc.eth_call(auth_server, &calldata).await {
                    Ok(raw) => match IOAuthAuthorizationServerView::getAuthorizationCodeCall::abi_decode_returns(&raw) {
                        Ok(code) if code.used || now_ts > code.expiresAt => EvalDisposition::Prunable(id),
                        Ok(_) => EvalDisposition::KeepPending,
                        Err(_) => EvalDisposition::AlreadyGone(id),
                    },
                    Err(_) => EvalDisposition::AlreadyGone(id),
                }
            }
        });
        for disp in join_all(futs).await {
            match disp {
                EvalDisposition::Prunable(id) => prunable_auth_codes.push(id),
                EvalDisposition::AlreadyGone(id) => { state.pending_auth_codes.remove(&id); }
                EvalDisposition::KeepPending => {}
            }
        }
    }

    // 2. Evaluate pending Device Codes concurrently
    let mut prunable_device_codes = Vec::new();
    let dev_candidates: Vec<B256> = state.pending_device_codes.iter().copied().collect();
    for group in dev_candidates.chunks(EVAL_CONCURRENCY) {
        let futs = group.iter().copied().map(|id| {
            let rpc = rpc.clone();
            async move {
                let calldata = IOAuthAuthorizationServerView::getDeviceAuthorizationCall { deviceCode: id }.abi_encode();
                match rpc.eth_call(auth_server, &calldata).await {
                    Ok(raw) => match IOAuthAuthorizationServerView::getDeviceAuthorizationCall::abi_decode_returns(&raw) {
                        Ok(rec) if rec.status == 3 || rec.status == 4 || now_ts > rec.expiresAt => EvalDisposition::Prunable(id),
                        Ok(_) => EvalDisposition::KeepPending,
                        Err(_) => EvalDisposition::AlreadyGone(id),
                    },
                    Err(_) => EvalDisposition::AlreadyGone(id),
                }
            }
        });
        for disp in join_all(futs).await {
            match disp {
                EvalDisposition::Prunable(id) => prunable_device_codes.push(id),
                EvalDisposition::AlreadyGone(id) => { state.pending_device_codes.remove(&id); }
                EvalDisposition::KeepPending => {}
            }
        }
    }

    // 3. Expired Device Commits (> 100 blocks old)
    let mut prunable_commits = Vec::new();
    for (&commitment, &c_block) in &state.pending_commits {
        if to_block > c_block.saturating_add(100) {
            prunable_commits.push(commitment);
        }
    }

    // 4. Evaluate pending Tokens concurrently (preserves unexpired consumed RTs for RFC 9700 breach detection)
    let mut prunable_tokens = Vec::new();
    let tok_candidates: Vec<B256> = state.pending_tokens.iter().copied().collect();
    for group in tok_candidates.chunks(EVAL_CONCURRENCY) {
        let futs = group.iter().copied().map(|id| {
            let rpc = rpc.clone();
            async move {
                let calldata = IOAuthTokenManagerView::introspectCall { tokenId: id }.abi_encode();
                let Ok(raw) = rpc.eth_call(token_manager, &calldata).await else {
                    return EvalDisposition::KeepPending;
                };
                let Ok(info) = IOAuthTokenManagerView::introspectCall::abi_decode_returns(&raw) else {
                    return EvalDisposition::KeepPending;
                };
                if info.tokenId == B256::ZERO {
                    return EvalDisposition::AlreadyGone(id);
                }
                let is_expired = info.expiresAt <= now_ts;
                let is_access = info.tokenType == 0;
                if is_access && (!info.active || is_expired || info.revoked) {
                    return EvalDisposition::Prunable(id);
                }
                if !is_access && is_expired {
                    return EvalDisposition::Prunable(id);
                }
                let fam_call = IOAuthTokenManagerView::isFamilyRevokedCall { familyId: info.familyId }.abi_encode();
                let fam_dead = rpc
                    .eth_call(token_manager, &fam_call)
                    .await
                    .ok()
                    .and_then(|f| IOAuthTokenManagerView::isFamilyRevokedCall::abi_decode_returns(&f).ok())
                    .unwrap_or(false);
                if fam_dead {
                    EvalDisposition::Prunable(id)
                } else {
                    EvalDisposition::KeepPending
                }
            }
        });
        for disp in join_all(futs).await {
            match disp {
                EvalDisposition::Prunable(id) => prunable_tokens.push(id),
                EvalDisposition::AlreadyGone(id) => { state.pending_tokens.remove(&id); }
                EvalDisposition::KeepPending => {}
            }
        }
    }

    // 5. Evaluate pending Login Sessions concurrently
    let mut prunable_sessions = Vec::new();
    let sess_candidates: Vec<B256> = state.pending_sessions.iter().copied().collect();
    for group in sess_candidates.chunks(EVAL_CONCURRENCY) {
        let futs = group.iter().copied().map(|id| {
            let rpc = rpc.clone();
            async move {
                let s_call = IOnChainSessionManagerView::getSessionCall { sessionId: id }.abi_encode();
                let Ok(raw) = rpc.eth_call(session_manager, &s_call).await else {
                    return EvalDisposition::AlreadyGone(id);
                };
                let Ok(s) = IOnChainSessionManagerView::getSessionCall::abi_decode_returns(&raw) else {
                    return EvalDisposition::AlreadyGone(id);
                };
                if s.revoked || now_ts >= s.expiresAt || !s.active {
                    let ep_call = IOnChainSessionManagerView::getSessionEpochCall { identityId: s.identityId }.abi_encode();
                    let current_epoch = rpc
                        .eth_call(session_manager, &ep_call)
                        .await
                        .ok()
                        .and_then(|e| IOnChainSessionManagerView::getSessionEpochCall::abi_decode_returns(&e).ok())
                        .unwrap_or(0);
                    if s.revoked || now_ts >= s.expiresAt || s.epoch < current_epoch {
                        return EvalDisposition::Prunable(id);
                    }
                }
                EvalDisposition::KeepPending
            }
        });
        for disp in join_all(futs).await {
            match disp {
                EvalDisposition::Prunable(id) => prunable_sessions.push(id),
                EvalDisposition::AlreadyGone(id) => { state.pending_sessions.remove(&id); }
                EvalDisposition::KeepPending => {}
            }
        }
    }

    // 6. DEEP-PERF-4: Evaluate pending W3C VC anchors concurrently (permanently preserves STATUS_REVOKED tombstones!)
    let mut prunable_credentials = Vec::new();
    if let Some(did_vc_addr) = did_vc_registry {
        let cred_candidates: Vec<B256> = state.pending_credentials.iter().copied().collect();
        for group in cred_candidates.chunks(EVAL_CONCURRENCY) {
            let futs = group.iter().copied().map(|id| {
                let rpc = rpc.clone();
                async move {
                    let c_call = IBesuDidVcRegistryView::getCredentialAnchorCall { credentialHash: id }.abi_encode();
                    let Ok(raw) = rpc.eth_call(did_vc_addr, &c_call).await else {
                        return EvalDisposition::AlreadyGone(id);
                    };
                    let Ok(cred) = IBesuDidVcRegistryView::getCredentialAnchorCall::abi_decode_returns(&raw) else {
                        return EvalDisposition::AlreadyGone(id);
                    };
                    // Status 3 == STATUS_REVOKED: immutable permanent tombstone, stop tracking
                    if cred.status == 0 || cred.status == 3 {
                        return EvalDisposition::AlreadyGone(id);
                    }
                    if now_ts >= cred.validUntil {
                        return EvalDisposition::Prunable(id);
                    }
                    EvalDisposition::KeepPending
                }
            });
            for disp in join_all(futs).await {
                match disp {
                    EvalDisposition::Prunable(id) => prunable_credentials.push(id),
                    EvalDisposition::AlreadyGone(id) => { state.pending_credentials.remove(&id); }
                    EvalDisposition::KeepPending => {}
                }
            }
        }
    }

    let mut total_pruned = 0usize;
    let has_work = !prunable_commits.is_empty()
        || !prunable_auth_codes.is_empty()
        || !prunable_device_codes.is_empty()
        || !prunable_tokens.is_empty()
        || !prunable_sessions.is_empty()
        || !prunable_credentials.is_empty();

    if has_work {
        let mut nonce = rpc.get_transaction_count(pruner_addr).await?;
        total_pruned += submit_prune_batches(
            rpc,
            signing_key,
            chain_id,
            &mut nonce,
            auth_server,
            "expired device commitment(s)",
            &prunable_commits,
            |batch| IOAuthAuthorizationServerView::pruneExpiredDeviceCommitsCall { commitments: batch }.abi_encode(),
        )
        .await?;
        for id in &prunable_commits {
            state.pending_commits.remove(id);
        }

        total_pruned += submit_prune_batches(
            rpc,
            signing_key,
            chain_id,
            &mut nonce,
            auth_server,
            "auth code(s)",
            &prunable_auth_codes,
            |batch| IOAuthAuthorizationServerView::pruneExpiredAuthCodesCall { authCodeIds: batch }.abi_encode(),
        )
        .await?;
        for id in &prunable_auth_codes {
            state.pending_auth_codes.remove(id);
        }

        total_pruned += submit_prune_batches(
            rpc,
            signing_key,
            chain_id,
            &mut nonce,
            auth_server,
            "device code(s)",
            &prunable_device_codes,
            |batch| IOAuthAuthorizationServerView::pruneExpiredDeviceCodesCall { deviceCodeIds: batch }.abi_encode(),
        )
        .await?;
        for id in &prunable_device_codes {
            state.pending_device_codes.remove(id);
        }

        total_pruned += submit_prune_batches(
            rpc,
            signing_key,
            chain_id,
            &mut nonce,
            token_manager,
            "expired/revoked token(s)",
            &prunable_tokens,
            |batch| IOAuthTokenManagerView::pruneExpiredTokensCall { tokenIds: batch }.abi_encode(),
        )
        .await?;
        for id in &prunable_tokens {
            state.pending_tokens.remove(id);
        }

        total_pruned += submit_prune_batches(
            rpc,
            signing_key,
            chain_id,
            &mut nonce,
            session_manager,
            "expired/revoked login session(s)",
            &prunable_sessions,
            |batch| IOnChainSessionManagerView::pruneExpiredSessionsCall { sessionIds: batch }.abi_encode(),
        )
        .await?;
        for id in &prunable_sessions {
            state.pending_sessions.remove(id);
        }

        if let Some(did_vc_addr) = did_vc_registry {
            total_pruned += submit_prune_batches(
                rpc,
                signing_key,
                chain_id,
                &mut nonce,
                did_vc_addr,
                "expired W3C VC anchor(s)",
                &prunable_credentials,
                |batch| IBesuDidVcRegistryView::pruneExpiredCredentialsCall { credentialHashes: batch }.abi_encode(),
            )
            .await?;
            for id in &prunable_credentials {
                state.pending_credentials.remove(id);
            }
        }
    }

    println!(
        "[rust-storage-gc] Sweep complete @ blocks {from_block}..={to_block}: candidates={{commit:{}, auth:{}, device:{}, token:{}, session:{}, vc:{}}}, pruned={total_pruned}",
        prunable_commits.len(),
        prunable_auth_codes.len(),
        prunable_device_codes.len(),
        prunable_tokens.len(),
        prunable_sessions.len(),
        prunable_credentials.len(),
    );
    Ok(total_pruned)
}

#[tokio::main]
async fn main() {
    let once_mode = std::env::args().any(|a| a == "--once");
    let interval_secs: u64 = std::env::var("GC_INTERVAL_SECONDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(30);

    let manifest = load_manifest().expect("Failed to load deployment manifest");
    let rpc_urls = resolve_rpc_urls(&manifest.network.rpc_url);
    let rpc = RpcClient::new_pool(rpc_urls).expect("Failed to init RPC client");
    let chain_id = rpc.chain_id().await.unwrap_or(manifest.network.chain_id);

    let auth_server = parse_address(&manifest.contracts.OAuthAuthorizationServer).expect("authServer addr");
    let token_manager = parse_address(&manifest.contracts.OAuthTokenManager).expect("tokenManager addr");
    let session_manager = parse_address(&manifest.contracts.OnChainSessionManager).expect("sessionManager addr");
    let did_vc_registry = manifest
        .contracts
        .BesuDidVcRegistry
        .as_deref()
        .and_then(|s| parse_address(s).ok());

    let signing_key = SigningKey::random(&mut OsRng);
    let pruner_addr = address_from_signing_key(&signing_key);
    let mut gc_state = GcCursorState::default();
    println!(
        "[rust-storage-gc] Pure-Rust Incremental Storage GC Worker started (pruner={pruner_addr:?}, 0 ETH, chainId={chain_id})"
    );

    if let Err(e) = run_gc_sweep(
        &mut gc_state,
        &rpc,
        &signing_key,
        pruner_addr,
        chain_id,
        &manifest.contracts.OAuthAuthorizationServer,
        &manifest.contracts.OAuthTokenManager,
        &manifest.contracts.OnChainSessionManager,
        manifest.contracts.BesuDidVcRegistry.as_deref(),
        auth_server,
        token_manager,
        session_manager,
        did_vc_registry,
    )
    .await
    {
        eprintln!("[rust-storage-gc] Sweep error: {e}");
        if once_mode {
            std::process::exit(1);
        }
    }

    if once_mode {
        return;
    }

    println!("[rust-storage-gc] Scheduled incremental sweeps every {interval_secs}s (graceful SIGTERM enabled)...");
    let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
    ticker.tick().await;
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => {
                println!("[rust-storage-gc] Received shutdown signal; exiting cleanly.");
                break;
            }
            _ = ticker.tick() => {
                if let Err(e) = run_gc_sweep(
                    &mut gc_state,
                    &rpc,
                    &signing_key,
                    pruner_addr,
                    chain_id,
                    &manifest.contracts.OAuthAuthorizationServer,
                    &manifest.contracts.OAuthTokenManager,
                    &manifest.contracts.OnChainSessionManager,
                    manifest.contracts.BesuDidVcRegistry.as_deref(),
                    auth_server,
                    token_manager,
                    session_manager,
                    did_vc_registry,
                )
                .await
                {
                    eprintln!("[rust-storage-gc] Sweep error: {e}");
                }
            }
        }
    }
}
