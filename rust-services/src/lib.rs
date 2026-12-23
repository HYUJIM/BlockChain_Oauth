use alloy_primitives::{keccak256, Address, Bytes, FixedBytes, B256, U256};
use alloy_sol_types::sol;
use futures_util::{SinkExt, StreamExt};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::tungstenite::Message;

sol! {
    struct ServerMetadata {
        uint256 chainId;
        address authorizationServer;
        address scopeRegistry;
        address clientRegistry;
        address tokenManager;
        string pkceMethod;
        string protocolVersion;
        uint8 supportedGrants;
        uint64 authCodeTtl;
        uint64 accessTokenTtl;
        uint64 refreshTokenTtl;
        uint64 deviceCodeTtl;
        uint64 devicePollInterval;
        bytes32 eip712DomainSeparator;
    }

    struct AuthorizationCodeView {
        bytes32 authCodeId;
        bytes32 clientId;
        address subject;
        address cnfKey;
        bytes32 redirectUriHash;
        bytes32 codeChallenge;
        bytes32 stateHash;
        bytes32[] scopeIds;
        uint64 issuedAt;
        uint64 expiresAt;
        bool used;
        bool issueRefreshToken;
    }

    struct DeviceAuthView {
        bytes32 deviceCode;
        bytes32 userCodeHash;
        bytes32 clientId;
        address cnfKey;
        address subject;
        bytes32[] scopeIds;
        uint64 issuedAt;
        uint64 expiresAt;
        uint64 lastPolledAt;
        uint8 status;
    }

    struct IntrospectionResult {
        bool active;
        bytes32 tokenId;
        bytes32 familyId;
        bytes32 clientId;
        address subject;
        address cnfKey;
        uint8 tokenType;
        uint64 issuedAt;
        uint64 expiresAt;
        bool revoked;
        bytes32[] scopeIds;
    }

    struct PopAssertion {
        bytes32 tokenId;
        address targetResource;
        bytes4 targetSelector;
        uint256 nonce;
        uint64 deadline;
    }

    struct SessionPopAssertion {
        bytes32 sessionId;
        bytes32 domainHash;
        bytes32 actionHash;
        uint256 nonce;
        uint64 deadline;
    }

    struct SessionView {
        bytes32 sessionId;
        bytes32 identityId;
        address owner;
        address sessionKey;
        bytes32 domainHash;
        bytes32 deviceLabelHash;
        uint64 issuedAt;
        uint64 expiresAt;
        uint64 epoch;
        uint8 authMethod;
        bool revoked;
        bool active;
    }

    struct OidcClaims {
        bool active;
        bytes32 identityId;
        address owner;
        string handle;
        uint256 roles;
        bytes32 metadataHash;
        string encryptedMetadataUri;
        uint64 authTime;
        uint64 expiresAt;
        uint8 authMethod;
        bool mfaEnabled;
        string acr;
    }

    struct IdentityView {
        bytes32 identityId;
        address owner;
        string handle;
        bytes32 metadataHash;
        string encryptedMetadataUri;
        uint256 roles;
        uint64 createdAt;
        uint64 updatedAt;
        uint64 recoveryEpoch;
        uint32 activePasskeyCount;
        bool active;
        bool frozen;
        bool mfaRequired;
    }

    struct PasskeyView {
        bytes32 credentialIdHash;
        bytes32 qx;
        bytes32 qy;
        bytes32 rpIdHash;
        string label;
        uint64 createdAt;
        bool active;
    }

    struct VerificationMethodView {
        bytes32 keyId;
        string methodType;
        string publicKeyMultibase;
        uint8 relationships;
        uint64 createdAt;
        uint64 revokedAt;
        bool active;
    }

    struct ServiceEndpointView {
        bytes32 serviceId;
        string serviceType;
        string endpointUri;
        uint64 updatedAt;
        bool active;
    }

    struct StatusListView {
        bytes32 listId;
        address issuer;
        uint8 purpose;
        uint32 size;
        uint64 createdAt;
        uint64 updatedAt;
        bool active;
    }

    struct CredentialAnchorView {
        bytes32 credentialHash;
        address issuer;
        address subject;
        bytes32 schemaHash;
        uint64 validFrom;
        uint64 validUntil;
        uint64 anchoredAt;
        uint64 statusUpdatedAt;
        bytes32 statusListId;
        uint32 statusListIndex;
        bool hasStatusList;
        uint8 status;
    }

    struct CredentialVerificationView {
        bool anchored;
        bool valid;
        uint8 status;
        address issuer;
        address subject;
        bytes32 schemaHash;
        uint64 validFrom;
        uint64 validUntil;
        bool issuerAccredited;
        bool issuerUsable;
        bool subjectUsable;
        bool statusBitSet;
    }

    interface IBesuDidVcRegistryView {
        function getVerificationMethods(address controller) external view returns (VerificationMethodView[] memory);
        function getServiceEndpoints(address controller) external view returns (ServiceEndpointView[] memory);
        function getDidDocumentVersion(address controller) external view returns (uint64 versionId, uint64 updatedAt);
        function isTrustedIssuer(address issuer) external view returns (bool);
        function getStatusList(bytes32 listId) external view returns (StatusListView memory);
        function getStatusListWords(
            bytes32 listId,
            uint32 startWord,
            uint32 wordCount
        ) external view returns (uint256[] memory);
        function getCredentialAnchor(bytes32 credentialHash) external view returns (CredentialAnchorView memory);
        function verifyCredentialAnchor(bytes32 credentialHash) external view returns (CredentialVerificationView memory);
        function pruneExpiredCredentials(bytes32[] calldata credentialHashes) external returns (uint256 pruned);
    }

    interface IOnChainIdentityRegistryView {
        function getIdentity(bytes32 identityId) external view returns (IdentityView memory);
        function getIdentityIdByOwner(address owner) external view returns (bytes32);
        function getIdentityIdByHandle(string calldata handle) external view returns (bytes32);
        function getPasskeyIds(bytes32 identityId) external view returns (bytes32[] memory);
        function getPasskey(bytes32 identityId, bytes32 credentialIdHash) external view returns (PasskeyView memory);
        function isOwnerUsableForIssuedAt(address owner, uint64 issuedAt) external view returns (bool);
    }

    interface IOAuthAuthorizationServerView {
        function getServerMetadata() external view returns (ServerMetadata memory);
        function paused() external view returns (bool);
        function getAuthorizationCode(bytes32 authCodeId) external view returns (AuthorizationCodeView memory);
        function getDeviceAuthorization(bytes32 deviceCode) external view returns (DeviceAuthView memory);
        function pruneExpiredAuthCodes(bytes32[] calldata authCodeIds) external returns (uint256 prunedCount);
        function pruneExpiredDeviceCodes(bytes32[] calldata deviceCodeIds) external returns (uint256 prunedCount);
        function pruneExpiredDeviceCommits(bytes32[] calldata commitments) external returns (uint256 prunedCount);
    }

    interface IOAuthTokenManagerView {
        function introspect(bytes32 tokenId) external view returns (IntrospectionResult memory);
        function isFamilyRevoked(bytes32 familyId) external view returns (bool);
        function verifyPopView(
            PopAssertion calldata pop,
            bytes32 requiredScopeId,
            bytes calldata signature
        ) external view returns (bool active, address subject, bytes32 clientId);
        function pruneExpiredTokens(bytes32[] calldata tokenIds) external returns (uint256 prunedCount);
    }

    interface IOnChainSessionManagerView {
        function verifySession(
            bytes32 sessionId,
            bytes32 expectedDomainHash
        ) external view returns (
            bool active,
            bytes32 identityId,
            address owner,
            address sessionKey,
            uint256 roles,
            uint8 authMethod,
            uint64 expiresAt
        );
        function verifySessionPopView(
            SessionPopAssertion calldata pop,
            bytes calldata signature
        ) external view returns (bool active, bytes32 identityId, address owner, uint256 roles);
        function getOidcClaims(
            bytes32 sessionId,
            bytes32 expectedDomainHash
        ) external view returns (OidcClaims memory);
        function getOidcClaimsForOAuthToken(bytes32 accessTokenId) external view returns (OidcClaims memory);
        function verifyOAuthPopAndGetOidcClaims(
            PopAssertion calldata pop,
            bytes calldata signature
        ) external view returns (bool popValid, OidcClaims memory claims);
        function verifySessionPopAndGetOidcClaims(
            SessionPopAssertion calldata pop,
            bytes calldata signature
        ) external view returns (bool popValid, OidcClaims memory claims);
        function getSession(bytes32 sessionId) external view returns (SessionView memory);
        function getSessionEpoch(bytes32 identityId) external view returns (uint64);
        function pruneExpiredSessions(bytes32[] calldata sessionIds) external returns (uint256 pruned);
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeploymentManifest {
    pub network: NetworkManifest,
    pub governance: GovernanceManifest,
    pub contracts: ContractsManifest,
    pub scopes: HashMap<String, ScopeEntry>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkManifest {
    pub chain_id: u64,
    pub rpc_url: String,
    #[serde(default)]
    pub ws_url: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[allow(non_snake_case)]
pub struct GovernanceManifest {
    pub OAuthMultisig: String,
    pub OAuthTimelock: String,
}

#[derive(Debug, Clone, Deserialize)]
#[allow(non_snake_case)]
pub struct ContractsManifest {
    pub OAuthScopeRegistry: String,
    pub OAuthClientRegistry: String,
    pub OAuthTokenManager: String,
    pub OAuthAuthorizationServer: String,
    pub SampleResourceVault: String,
    pub OnChainIdentityRegistry: String,
    pub OnChainSessionManager: String,
    #[serde(default)]
    pub BesuDidVcRegistry: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopeEntry {
    pub name: String,
    pub scope_id: String,
}

pub fn load_manifest() -> Result<DeploymentManifest, String> {
    let manifest_path = std::env::var("MANIFEST_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            let direct = cwd.join("deployments/besu-qbft.json");
            if direct.exists() {
                direct
            } else {
                cwd.join("../deployments/besu-qbft.json")
            }
        });
    let raw = std::fs::read_to_string(&manifest_path)
        .map_err(|e| format!("Failed to read manifest at {}: {e}", manifest_path.display()))?;
    serde_json::from_str(&raw).map_err(|e| format!("Failed to parse manifest JSON: {e}"))
}

/// Resolve multi-validator RPC pool from `BESU_RPC_URLS` (comma-separated) or fallback to `BESU_RPC_URL` / manifest.
pub fn resolve_rpc_urls(default_url: &str) -> Vec<String> {
    if let Ok(raw) = std::env::var("BESU_RPC_URLS") {
        let urls: Vec<String> = raw
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if !urls.is_empty() {
            return urls;
        }
    }
    let single = std::env::var("BESU_RPC_URL").unwrap_or_else(|_| default_url.to_string());
    vec![single]
}

pub fn parse_address(s: &str) -> Result<Address, String> {
    s.parse::<Address>()
        .map_err(|e| format!("Invalid address '{s}': {e}"))
}

pub fn parse_b256(s: &str) -> Result<B256, String> {
    s.trim()
        .parse::<B256>()
        .map_err(|e| format!("Invalid bytes32 '{s}': {e}"))
}

pub fn parse_bytes4(s: &str) -> Result<FixedBytes<4>, String> {
    s.trim()
        .parse::<FixedBytes<4>>()
        .map_err(|e| format!("Invalid bytes4 '{s}': {e}"))
}

pub fn parse_u256_value(v: &Value) -> Result<U256, String> {
    match v {
        Value::String(s) => {
            if let Some(hex_str) = s.strip_prefix("0x") {
                U256::from_str_radix(hex_str, 16).map_err(|e| format!("Invalid hex u256: {e}"))
            } else {
                U256::from_str_radix(s, 10).map_err(|e| format!("Invalid dec u256: {e}"))
            }
        }
        Value::Number(n) => n
            .as_u64()
            .map(U256::from)
            .ok_or_else(|| "Invalid numeric u256".to_string()),
        _ => Err("Expected string or number for u256".to_string()),
    }
}

pub fn parse_u64_value(v: &Value) -> Result<u64, String> {
    match v {
        Value::String(s) => s.parse::<u64>().map_err(|e| format!("Invalid u64 '{s}': {e}")),
        Value::Number(n) => n.as_u64().ok_or_else(|| "Invalid numeric u64".to_string()),
        _ => Err("Expected string or number for u64".to_string()),
    }
}

pub fn parse_hex_bytes(s: &str) -> Result<Bytes, String> {
    let trimmed = s.trim().strip_prefix("0x").unwrap_or(s.trim());
    let raw = hex::decode(trimmed).map_err(|e| format!("Invalid hex bytes: {e}"))?;
    Ok(Bytes::from(raw))
}

pub fn keccak256_str(s: &str) -> B256 {
    keccak256(s.as_bytes())
}

pub fn format_did(chain_id: u64, owner: Address) -> String {
    format!("did:besu:{chain_id}:{owner:?}").to_lowercase()
}

#[derive(Debug, Clone)]
pub struct RpcClient {
    http: Client,
    rpc_urls: Arc<Vec<String>>,
    rr_cursor: Arc<AtomicUsize>,
    batch_tx: mpsc::Sender<BatchCallItem>,
}

struct BatchCallItem {
    to_hex: String,
    data_hex: String,
    reply: oneshot::Sender<Result<Vec<u8>, String>>,
}

#[derive(Debug, Deserialize)]
struct RpcEnvelope {
    id: Option<u64>,
    result: Option<Value>,
    error: Option<Value>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcLog {
    pub address: String,
    pub topics: Vec<String>,
    pub data: String,
    pub block_number: String,
    pub transaction_hash: String,
}

impl RpcClient {
    pub fn new(rpc_url: String) -> Result<Self, String> {
        Self::new_pool(vec![rpc_url])
    }

    pub fn new_pool(rpc_urls: Vec<String>) -> Result<Self, String> {
        if rpc_urls.is_empty() {
            return Err("At least one RPC URL is required".to_string());
        }
        let http = Client::builder()
            .pool_max_idle_per_host(64)
            .pool_idle_timeout(Duration::from_secs(60))
            .tcp_nodelay(true)
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| format!("Failed to build HTTP pool: {e}"))?;

        let rpc_urls = Arc::new(rpc_urls);
        let rr_cursor = Arc::new(AtomicUsize::new(0));
        let (batch_tx, mut batch_rx) = mpsc::channel::<BatchCallItem>(2048);
        let bg_http = http.clone();
        let bg_urls = Arc::clone(&rpc_urls);
        let bg_cursor = Arc::clone(&rr_cursor);

        // DEEP-PERF-3: High-throughput JSON-RPC micro-batcher with multi-validator round-robin & failover:
        // coalesces concurrent `eth_call`s into JSON-RPC batch arrays (<= 64 calls, default 1500µs stall window).
        let batch_stall_us: u64 = std::env::var("RPC_BATCH_STALL_US")
            .ok()
            .and_then(|s| s.parse().ok())
            .map(|v: u64| v.clamp(50, 5000))
            .unwrap_or(1500);
        tokio::spawn(async move {
            const MAX_BATCH: usize = 64;
            while let Some(first) = batch_rx.recv().await {
                let mut batch = Vec::with_capacity(MAX_BATCH);
                batch.push(first);
                let deadline = tokio::time::Instant::now() + Duration::from_micros(batch_stall_us);
                while batch.len() < MAX_BATCH {
                    match batch_rx.try_recv() {
                        Ok(item) => batch.push(item),
                        Err(_) => {
                            if tokio::time::Instant::now() >= deadline {
                                break;
                            }
                            match tokio::time::timeout_at(deadline, batch_rx.recv()).await {
                                Ok(Some(item)) => batch.push(item),
                                _ => break,
                            }
                        }
                    }
                }
                let http_c = bg_http.clone();
                let urls_c = Arc::clone(&bg_urls);
                let cur_c = Arc::clone(&bg_cursor);
                tokio::spawn(async move {
                    dispatch_eth_call_batch(&http_c, &urls_c, &cur_c, batch).await;
                });
            }
        });

        Ok(Self {
            http,
            rpc_urls,
            rr_cursor,
            batch_tx,
        })
    }

    pub fn url(&self) -> &str {
        &self.rpc_urls[0]
    }

    pub fn endpoint_count(&self) -> usize {
        self.rpc_urls.len()
    }

    pub async fn call_rpc(&self, method: &str, params: Value) -> Result<Value, String> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let total = self.rpc_urls.len();
        let start = self.rr_cursor.fetch_add(1, Ordering::Relaxed) % total;
        let mut last_err = String::new();

        for attempt in 0..total {
            let url = &self.rpc_urls[(start + attempt) % total];
            match self.http.post(url).json(&body).send().await {
                Ok(resp) if resp.status().is_success() => {
                    let env: RpcEnvelope = resp
                        .json()
                        .await
                        .map_err(|e| format!("RPC decode error ({method}): {e}"))?;
                    if let Some(err) = env.error {
                        return Err(format!("RPC error ({method}): {err}"));
                    }
                    return env
                        .result
                        .ok_or_else(|| format!("Missing RPC result for {method}"));
                }
                Ok(resp) => {
                    last_err = format!("RPC HTTP {} for {method} ({url})", resp.status());
                }
                Err(e) => {
                    last_err = format!("RPC transport error ({method} @ {url}): {e}");
                }
            }
        }
        Err(last_err)
    }

    pub async fn eth_call(&self, to: Address, calldata: &[u8]) -> Result<Vec<u8>, String> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.batch_tx
            .send(BatchCallItem {
                to_hex: format!("{to:?}"),
                data_hex: format!("0x{}", hex::encode(calldata)),
                reply: reply_tx,
            })
            .await
            .map_err(|_| "RPC batcher channel closed".to_string())?;
        reply_rx
            .await
            .map_err(|_| "RPC batcher dropped response".to_string())?
    }

    pub async fn block_number(&self) -> Result<u64, String> {
        let v = self.call_rpc("eth_blockNumber", json!([])).await?;
        parse_hex_u64(v.as_str().unwrap_or("0x0"))
    }

    pub async fn block_number_and_timestamp(&self) -> Result<(u64, u64), String> {
        let v = self
            .call_rpc("eth_getBlockByNumber", json!(["latest", false]))
            .await?;
        let num = parse_hex_u64(v.get("number").and_then(|x| x.as_str()).unwrap_or("0x0"))?;
        let ts = parse_hex_u64(v.get("timestamp").and_then(|x| x.as_str()).unwrap_or("0x0"))?;
        Ok((num, ts))
    }

    pub async fn chain_id(&self) -> Result<u64, String> {
        let v = self.call_rpc("eth_chainId", json!([])).await?;
        parse_hex_u64(v.as_str().unwrap_or("0x0"))
    }

    pub async fn peer_count(&self) -> Result<u64, String> {
        let v = self.call_rpc("net_peerCount", json!([])).await?;
        parse_hex_u64(v.as_str().unwrap_or("0x0"))
    }

    pub async fn qbft_validators(&self) -> Result<Vec<String>, String> {
        let v = self
            .call_rpc("qbft_getValidatorsByBlockNumber", json!(["latest"]))
            .await?;
        serde_json::from_value(v).map_err(|e| format!("Invalid validators array: {e}"))
    }

    pub async fn get_transaction_count(&self, addr: Address) -> Result<u64, String> {
        let v = self
            .call_rpc("eth_getTransactionCount", json!([format!("{addr:?}"), "pending"]))
            .await?;
        parse_hex_u64(v.as_str().unwrap_or("0x0"))
    }

    pub async fn send_raw_transaction(&self, raw_tx: &[u8]) -> Result<String, String> {
        let hex_tx = format!("0x{}", hex::encode(raw_tx));
        let v = self.call_rpc("eth_sendRawTransaction", json!([hex_tx])).await?;
        v.as_str()
            .map(|s| s.to_string())
            .ok_or_else(|| "Missing tx hash from eth_sendRawTransaction".to_string())
    }

    pub async fn wait_for_receipt(&self, tx_hash: &str, timeout: Duration) -> Result<Value, String> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let v = self
                .call_rpc("eth_getTransactionReceipt", json!([tx_hash]))
                .await;
            if let Ok(receipt) = v {
                if !receipt.is_null() {
                    return Ok(receipt);
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(format!("Timed out waiting for tx receipt {tx_hash}"));
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    /// Chunked eth_getLogs (<= 2000 blocks per RPC call) to respect Besu's 5000-block limit at any height.
    pub async fn get_logs_chunked(
        &self,
        addresses: &[String],
        from_block: u64,
        to_block: u64,
        chunk_size: u64,
    ) -> Result<Vec<RpcLog>, String> {
        let mut out = Vec::new();
        let mut start = from_block;
        while start <= to_block {
            let end = std::cmp::min(start + chunk_size - 1, to_block);
            let res = self
                .call_rpc(
                    "eth_getLogs",
                    json!([{
                        "address": addresses,
                        "fromBlock": format!("0x{start:x}"),
                        "toBlock": format!("0x{end:x}")
                    }]),
                )
                .await?;
            let mut batch: Vec<RpcLog> = serde_json::from_value(res)
                .map_err(|e| format!("Invalid eth_getLogs response: {e}"))?;
            out.append(&mut batch);
            if end == to_block {
                break;
            }
            start = end + 1;
        }
        Ok(out)
    }

    /// Chunked single-contract, single-topic0 eth_getLogs for fast storage GC sweeps.
    pub async fn get_logs_filtered_chunked(
        &self,
        address: &str,
        topic0: &str,
        from_block: u64,
        to_block: u64,
        chunk_size: u64,
    ) -> Result<Vec<RpcLog>, String> {
        let mut out = Vec::new();
        let mut start = from_block;
        while start <= to_block {
            let end = std::cmp::min(start + chunk_size - 1, to_block);
            let res = self
                .call_rpc(
                    "eth_getLogs",
                    json!([{
                        "address": address,
                        "topics": [topic0],
                        "fromBlock": format!("0x{start:x}"),
                        "toBlock": format!("0x{end:x}")
                    }]),
                )
                .await?;
            let mut batch: Vec<RpcLog> = serde_json::from_value(res)
                .map_err(|e| format!("Invalid filtered eth_getLogs response: {e}"))?;
            out.append(&mut batch);
            if end == to_block {
                break;
            }
            start = end + 1;
        }
        Ok(out)
    }
}

/// OPT-PERF-3 + DEEP-PERF-2: Push-based WebSocket `eth_subscribe("newHeads")` watcher.
/// Tracks BOTH finalized QBFT block number AND block timestamp (~1-2ms latency) for 0-RPC VC/VP checks.
pub fn spawn_ws_new_heads_watcher(
    ws_url: String,
    current_block: Arc<AtomicU64>,
    current_block_ts: Arc<AtomicU64>,
    ws_heads_total: Arc<AtomicU64>,
    on_new_block: Arc<dyn Fn() + Send + Sync>,
) {
    tokio::spawn(async move {
        let mut backoff_secs = 1u64;
        loop {
            match tokio_tungstenite::connect_async(&ws_url).await {
                Ok((ws_stream, _)) => {
                    backoff_secs = 1;
                    let (mut write, mut read) = ws_stream.split();
                    let sub_msg = json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "eth_subscribe",
                        "params": ["newHeads"]
                    })
                    .to_string();
                    if write.send(Message::Text(sub_msg.into())).await.is_err() {
                        tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
                        continue;
                    }
                    while let Some(frame) = read.next().await {
                        match frame {
                            Ok(Message::Text(text)) => {
                                if let Ok(v) = serde_json::from_str::<Value>(&text) {
                                    if v.get("method").and_then(|m| m.as_str()) == Some("eth_subscription") {
                                        if let Some(ts_hex) = v
                                            .pointer("/params/result/timestamp")
                                            .and_then(|t| t.as_str())
                                        {
                                            if let Ok(ts) = parse_hex_u64(ts_hex) {
                                                if ts > 0 {
                                                    current_block_ts.store(ts, Ordering::Relaxed);
                                                }
                                            }
                                        }
                                        if let Some(num_hex) = v
                                            .pointer("/params/result/number")
                                            .and_then(|n| n.as_str())
                                        {
                                            if let Ok(blk) = parse_hex_u64(num_hex) {
                                                let prev = current_block.swap(blk, Ordering::Relaxed);
                                                if blk > prev {
                                                    on_new_block();
                                                }
                                                ws_heads_total.fetch_add(1, Ordering::Relaxed);
                                            }
                                        }
                                    }
                                }
                            }
                            Ok(Message::Ping(payload)) => {
                                let _ = write.send(Message::Pong(payload)).await;
                            }
                            Ok(Message::Close(_)) | Err(_) => break,
                            _ => {}
                        }
                    }
                }
                Err(_) => {
                    // Fail silently and retry with capped exponential backoff; HTTP fallback poll remains active
                }
            }
            tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
            backoff_secs = std::cmp::min(backoff_secs * 2, 10);
        }
    });
}

/// DEEP-SEC-5: Graceful Kubernetes RollingUpdate / SIGTERM + SIGINT signal listener.
pub async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

pub fn parse_hex_u64(s: &str) -> Result<u64, String> {
    let stripped = s.strip_prefix("0x").unwrap_or(s);
    u64::from_str_radix(stripped, 16).map_err(|e| format!("Invalid hex u64 '{s}': {e}"))
}

async fn dispatch_eth_call_batch(
    http: &Client,
    rpc_urls: &[String],
    rr_cursor: &AtomicUsize,
    batch: Vec<BatchCallItem>,
) {
    let total = rpc_urls.len();
    let start = rr_cursor.fetch_add(1, Ordering::Relaxed) % total;

    if batch.len() == 1 {
        let item = batch.into_iter().next().unwrap();
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "eth_call",
            "params": [{ "to": item.to_hex, "data": item.data_hex }, "latest"]
        });
        let mut last_err = String::new();
        for attempt in 0..total {
            let url = &rpc_urls[(start + attempt) % total];
            match http.post(url).json(&body).send().await {
                Ok(resp) if resp.status().is_success() => {
                    let res = match resp.json::<RpcEnvelope>().await {
                        Ok(env) => decode_eth_call_envelope(env),
                        Err(e) => Err(format!("RPC decode error: {e}")),
                    };
                    let _ = item.reply.send(res);
                    return;
                }
                Ok(resp) => last_err = format!("RPC HTTP {} ({url})", resp.status()),
                Err(e) => last_err = format!("RPC transport error ({url}): {e}"),
            }
        }
        let _ = item.reply.send(Err(last_err));
        return;
    }

    let payload: Vec<Value> = batch
        .iter()
        .enumerate()
        .map(|(idx, item)| {
            json!({
                "jsonrpc": "2.0",
                "id": idx + 1,
                "method": "eth_call",
                "params": [{ "to": item.to_hex, "data": item.data_hex }, "latest"]
            })
        })
        .collect();

    let mut envelopes: Result<Vec<RpcEnvelope>, String> = Err("No RPC endpoints configured".to_string());
    for attempt in 0..total {
        let url = &rpc_urls[(start + attempt) % total];
        match http.post(url).json(&payload).send().await {
            Ok(resp) if resp.status().is_success() => {
                envelopes = resp
                    .json::<Vec<RpcEnvelope>>()
                    .await
                    .map_err(|e| format!("RPC batch decode error: {e}"));
                break;
            }
            Ok(resp) => {
                envelopes = Err(format!("RPC batch HTTP {} ({url})", resp.status()));
            }
            Err(e) => {
                envelopes = Err(format!("RPC batch transport error ({url}): {e}"));
            }
        }
    }

    match envelopes {
        Ok(list) => {
            let mut by_id: HashMap<u64, RpcEnvelope> = HashMap::with_capacity(list.len());
            for env in list {
                if let Some(id) = env.id {
                    by_id.insert(id, env);
                }
            }
            for (idx, item) in batch.into_iter().enumerate() {
                let res = match by_id.remove(&((idx + 1) as u64)) {
                    Some(env) => decode_eth_call_envelope(env),
                    None => Err("Missing batch response id".to_string()),
                };
                let _ = item.reply.send(res);
            }
        }
        Err(err) => {
            for item in batch {
                let _ = item.reply.send(Err(err.clone()));
            }
        }
    }
}

fn decode_eth_call_envelope(env: RpcEnvelope) -> Result<Vec<u8>, String> {
    if let Some(err) = env.error {
        return Err(format!("eth_call error: {err}"));
    }
    let hex_str = env
        .result
        .as_ref()
        .and_then(|v| v.as_str())
        .ok_or_else(|| "eth_call result is not hex string".to_string())?;
    let stripped = hex_str.strip_prefix("0x").unwrap_or(hex_str);
    hex::decode(stripped).map_err(|e| format!("Invalid eth_call hex: {e}"))
}
