use alloy_primitives::{keccak256, Address, Bytes, FixedBytes, B256, U256};
use alloy_sol_types::sol;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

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

    interface IOAuthAuthorizationServerView {
        function getServerMetadata() external view returns (ServerMetadata memory);
        function paused() external view returns (bool);
    }

    interface IOAuthTokenManagerView {
        function introspect(bytes32 tokenId) external view returns (IntrospectionResult memory);
        function verifyPopView(
            PopAssertion calldata pop,
            bytes32 requiredScopeId,
            bytes calldata signature
        ) external view returns (bool active, address subject, bytes32 clientId);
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
    rpc_url: String,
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
        let http = Client::builder()
            .pool_max_idle_per_host(64)
            .pool_idle_timeout(Duration::from_secs(60))
            .tcp_nodelay(true)
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| format!("Failed to build HTTP pool: {e}"))?;

        let (batch_tx, mut batch_rx) = mpsc::channel::<BatchCallItem>(2048);
        let bg_http = http.clone();
        let bg_url = rpc_url.clone();

        // High-throughput JSON-RPC micro-batcher: coalesces concurrent `eth_call`s into
        // single JSON-RPC batch arrays (<= 64 calls, 2ms flush window) so Nginx per-IP
        // rate limits are never tripped even under heavy uncached concurrency!
        tokio::spawn(async move {
            const MAX_BATCH: usize = 64;
            while let Some(first) = batch_rx.recv().await {
                let mut batch = Vec::with_capacity(MAX_BATCH);
                batch.push(first);
                let deadline = tokio::time::Instant::now() + Duration::from_millis(2);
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
                let url_c = bg_url.clone();
                tokio::spawn(async move {
                    dispatch_eth_call_batch(&http_c, &url_c, batch).await;
                });
            }
        });

        Ok(Self { http, rpc_url, batch_tx })
    }

    pub fn url(&self) -> &str {
        &self.rpc_url
    }

    pub async fn call_rpc(&self, method: &str, params: Value) -> Result<Value, String> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let resp = self
            .http
            .post(&self.rpc_url)
            .json(&body)
            .send()
            .await
            .map_err(|e| format!("RPC transport error ({method}): {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("RPC HTTP {} for {method}", resp.status()));
        }
        let env: RpcEnvelope = resp
            .json()
            .await
            .map_err(|e| format!("RPC decode error ({method}): {e}"))?;
        if let Some(err) = env.error {
            return Err(format!("RPC error ({method}): {err}"));
        }
        env.result
            .ok_or_else(|| format!("Missing RPC result for {method}"))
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
}

pub fn parse_hex_u64(s: &str) -> Result<u64, String> {
    let stripped = s.strip_prefix("0x").unwrap_or(s);
    u64::from_str_radix(stripped, 16).map_err(|e| format!("Invalid hex u64 '{s}': {e}"))
}

async fn dispatch_eth_call_batch(http: &Client, rpc_url: &str, batch: Vec<BatchCallItem>) {
    if batch.len() == 1 {
        let item = batch.into_iter().next().unwrap();
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "eth_call",
            "params": [{ "to": item.to_hex, "data": item.data_hex }, "latest"]
        });
        let res = match http.post(rpc_url).json(&body).send().await {
            Ok(resp) if resp.status().is_success() => match resp.json::<RpcEnvelope>().await {
                Ok(env) => decode_eth_call_envelope(env),
                Err(e) => Err(format!("RPC decode error: {e}")),
            },
            Ok(resp) => Err(format!("RPC HTTP {}", resp.status())),
            Err(e) => Err(format!("RPC transport error: {e}")),
        };
        let _ = item.reply.send(res);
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

    let envelopes: Result<Vec<RpcEnvelope>, String> = match http.post(rpc_url).json(&payload).send().await {
        Ok(resp) if resp.status().is_success() => resp
            .json::<Vec<RpcEnvelope>>()
            .await
            .map_err(|e| format!("RPC batch decode error: {e}")),
        Ok(resp) => Err(format!("RPC batch HTTP {}", resp.status())),
        Err(e) => Err(format!("RPC batch transport error: {e}")),
    };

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
