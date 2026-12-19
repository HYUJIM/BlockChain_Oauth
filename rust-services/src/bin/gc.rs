use alloy_primitives::{keccak256, Address, B256};
use alloy_rlp::{Encodable, Header};
use alloy_sol_types::SolCall;
use blockchain_oauth_rust_services::{
    keccak256_str, load_manifest, parse_address, parse_b256, parse_hex_u64, resolve_rpc_urls,
    IOAuthAuthorizationServerView, IOAuthTokenManagerView, IOnChainSessionManagerView, RpcClient,
};
use k256::ecdsa::{RecoveryId, SigningKey};
use rand_core::OsRng;
use std::collections::HashSet;
use std::time::Duration;

const BATCH_SIZE: usize = 50;
const LOG_CHUNK_SIZE: u64 = 2000;
const GC_TX_GAS_LIMIT: u64 = 6_000_000;

fn topic0(sig: &str) -> String {
    format!("{:?}", keccak256_str(sig)).to_lowercase()
}

fn address_from_signing_key(key: &SigningKey) -> Address {
    let verifying_key = key.verifying_key();
    let encoded = verifying_key.to_encoded_point(false);
    let pub_bytes = &encoded.as_bytes()[1..]; // 64 uncompressed bytes (X || Y)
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
        rlp_u64(0),               // gasPrice = 0 (Zero-Gas Besu QBFT)
        rlp_u64(GC_TX_GAS_LIMIT), // gasLimit
        rlp_bytes(to.as_slice()), // to (20 bytes)
        rlp_u64(0),               // value = 0
        rlp_bytes(calldata),      // data
        rlp_u64(chain_id),        // EIP-155 chainId
        rlp_u64(0),               // EIP-155 empty r
        rlp_u64(0),               // EIP-155 empty s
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

async fn run_gc_sweep(
    rpc: &RpcClient,
    signing_key: &SigningKey,
    pruner_addr: Address,
    chain_id: u64,
    auth_server_str: &str,
    token_manager_str: &str,
    session_manager_str: &str,
    auth_server: Address,
    token_manager: Address,
    session_manager: Address,
) -> Result<usize, String> {
    let (to_block, now_ts) = rpc.block_number_and_timestamp().await?;

    let t_auth = topic0("AuthorizationCodeIssued(bytes32,bytes32,address,address,bytes32,uint64)");
    let t_dev = topic0("DeviceCodeRequested(bytes32,bytes32,bytes32,uint64)");
    let t_commit = topic0("DeviceDecisionCommitted(bytes32,address,uint256)");
    let t_tok = topic0("TokenIssued(bytes32,bytes32,bytes32,address,address,uint8,uint64)");
    let t_sess = topic0("SessionCreated(bytes32,bytes32,address,address,bytes32,uint8,uint64)");

    let (auth_logs, dev_logs, commit_logs, tok_logs, sess_logs) = tokio::try_join!(
        rpc.get_logs_filtered_chunked(auth_server_str, &t_auth, 0, to_block, LOG_CHUNK_SIZE),
        rpc.get_logs_filtered_chunked(auth_server_str, &t_dev, 0, to_block, LOG_CHUNK_SIZE),
        rpc.get_logs_filtered_chunked(auth_server_str, &t_commit, 0, to_block, LOG_CHUNK_SIZE),
        rpc.get_logs_filtered_chunked(token_manager_str, &t_tok, 0, to_block, LOG_CHUNK_SIZE),
        rpc.get_logs_filtered_chunked(session_manager_str, &t_sess, 0, to_block, LOG_CHUNK_SIZE),
    )?;

    // 1. Prunable Authorization Codes (used OR expired)
    let mut prunable_auth_codes = Vec::new();
    let mut seen_auth = HashSet::new();
    for log in auth_logs {
        let Some(t1) = log.topics.get(1) else { continue };
        let Ok(id) = parse_b256(t1) else { continue };
        if !seen_auth.insert(id) {
            continue;
        }
        let calldata = IOAuthAuthorizationServerView::getAuthorizationCodeCall { authCodeId: id }.abi_encode();
        if let Ok(raw) = rpc.eth_call(auth_server, &calldata).await {
            if let Ok(code) = IOAuthAuthorizationServerView::getAuthorizationCodeCall::abi_decode_returns(&raw) {
                if code.used || now_ts > code.expiresAt {
                    prunable_auth_codes.push(id);
                }
            }
        }
    }

    // 2. Prunable Device Codes (DENIED=3, CONSUMED=4, OR expired)
    let mut prunable_device_codes = Vec::new();
    let mut seen_dev = HashSet::new();
    for log in dev_logs {
        let Some(t1) = log.topics.get(1) else { continue };
        let Ok(id) = parse_b256(t1) else { continue };
        if !seen_dev.insert(id) {
            continue;
        }
        let calldata = IOAuthAuthorizationServerView::getDeviceAuthorizationCall { deviceCode: id }.abi_encode();
        if let Ok(raw) = rpc.eth_call(auth_server, &calldata).await {
            if let Ok(rec) = IOAuthAuthorizationServerView::getDeviceAuthorizationCall::abi_decode_returns(&raw) {
                if rec.status == 3 || rec.status == 4 || now_ts > rec.expiresAt {
                    prunable_device_codes.push(id);
                }
            }
        }
    }

    // 3. Prunable Expired Device Commits (> 100 blocks old)
    let mut prunable_commits = Vec::new();
    let mut seen_commits = HashSet::new();
    for log in commit_logs {
        let Some(t1) = log.topics.get(1) else { continue };
        let Ok(commitment) = parse_b256(t1) else { continue };
        if !seen_commits.insert(commitment) {
            continue;
        }
        let c_block = parse_hex_u64(&log.block_number).unwrap_or(to_block);
        if to_block > c_block.saturating_add(100) {
            prunable_commits.push(commitment);
        }
    }

    // 4. Prunable Tokens (respects RFC 9700: retains unexpired consumed refresh tokens unless family revoked)
    let mut prunable_tokens = Vec::new();
    let mut seen_tok = HashSet::new();
    for log in tok_logs {
        let Some(t1) = log.topics.get(1) else { continue };
        let Ok(id) = parse_b256(t1) else { continue };
        if !seen_tok.insert(id) {
            continue;
        }
        let calldata = IOAuthTokenManagerView::introspectCall { tokenId: id }.abi_encode();
        if let Ok(raw) = rpc.eth_call(token_manager, &calldata).await {
            if let Ok(info) = IOAuthTokenManagerView::introspectCall::abi_decode_returns(&raw) {
                if info.tokenId == B256::ZERO {
                    continue; // Already pruned
                }
                let is_expired = info.expiresAt <= now_ts;
                let is_access = info.tokenType == 0;
                let fam_call = IOAuthTokenManagerView::isFamilyRevokedCall {
                    familyId: info.familyId,
                }
                .abi_encode();
                let fam_dead = match rpc.eth_call(token_manager, &fam_call).await {
                    Ok(fraw) => IOAuthTokenManagerView::isFamilyRevokedCall::abi_decode_returns(&fraw)
                        .unwrap_or(false),
                    Err(_) => false,
                };
                if (is_access && (!info.active || is_expired || info.revoked || fam_dead))
                    || (!is_access && (is_expired || fam_dead))
                {
                    prunable_tokens.push(id);
                }
            }
        }
    }

    // 5. Prunable On-Chain Login Sessions (revoked, expired, OR epoch-invalidated)
    let mut prunable_sessions = Vec::new();
    let mut seen_sess = HashSet::new();
    for log in sess_logs {
        let Some(t1) = log.topics.get(1) else { continue };
        let Ok(id) = parse_b256(t1) else { continue };
        if !seen_sess.insert(id) {
            continue;
        }
        let s_call = IOnChainSessionManagerView::getSessionCall { sessionId: id }.abi_encode();
        if let Ok(raw) = rpc.eth_call(session_manager, &s_call).await {
            if let Ok(s) = IOnChainSessionManagerView::getSessionCall::abi_decode_returns(&raw) {
                let ep_call = IOnChainSessionManagerView::getSessionEpochCall {
                    identityId: s.identityId,
                }
                .abi_encode();
                let current_epoch = match rpc.eth_call(session_manager, &ep_call).await {
                    Ok(eraw) => IOnChainSessionManagerView::getSessionEpochCall::abi_decode_returns(&eraw)
                        .unwrap_or(0),
                    Err(_) => 0,
                };
                if s.revoked || now_ts >= s.expiresAt || s.epoch < current_epoch {
                    prunable_sessions.push(id);
                }
            }
        }
    }

    let mut total_pruned = 0usize;
    let has_work = !prunable_commits.is_empty()
        || !prunable_auth_codes.is_empty()
        || !prunable_device_codes.is_empty()
        || !prunable_tokens.is_empty()
        || !prunable_sessions.is_empty();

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
    }

    println!(
        "[rust-storage-gc] Sweep complete @ block #{to_block}: candidates={{commit:{}, auth:{}, device:{}, token:{}, session:{}}}, pruned={total_pruned}",
        prunable_commits.len(),
        prunable_auth_codes.len(),
        prunable_device_codes.len(),
        prunable_tokens.len(),
        prunable_sessions.len(),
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

    // Ephemeral RAM-only 0-ETH signer — zero privileges, zero persisted private keys!
    let signing_key = SigningKey::random(&mut OsRng);
    let pruner_addr = address_from_signing_key(&signing_key);
    println!(
        "[rust-storage-gc] Pure-Rust Permissionless Storage GC Worker started (pruner={pruner_addr:?}, 0 ETH, chainId={chain_id})"
    );

    if let Err(e) = run_gc_sweep(
        &rpc,
        &signing_key,
        pruner_addr,
        chain_id,
        &manifest.contracts.OAuthAuthorizationServer,
        &manifest.contracts.OAuthTokenManager,
        &manifest.contracts.OnChainSessionManager,
        auth_server,
        token_manager,
        session_manager,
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

    println!("[rust-storage-gc] Scheduled every {interval_secs}s...");
    let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
    ticker.tick().await; // consume immediate first tick
    loop {
        ticker.tick().await;
        if let Err(e) = run_gc_sweep(
            &rpc,
            &signing_key,
            pruner_addr,
            chain_id,
            &manifest.contracts.OAuthAuthorizationServer,
            &manifest.contracts.OAuthTokenManager,
            &manifest.contracts.OnChainSessionManager,
            auth_server,
            token_manager,
            session_manager,
        )
        .await
        {
            eprintln!("[rust-storage-gc] Sweep error: {e}");
        }
    }
}
