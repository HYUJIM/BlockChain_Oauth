use alloy_sol_types::SolCall;
use axum::{
    extract::State,
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use blockchain_oauth_rust_services::{
    keccak256_str, load_manifest, parse_address, parse_hex_u64, resolve_rpc_urls, shutdown_signal,
    IOAuthAuthorizationServerView, RpcClient,
};
use reqwest::{
    dns::{Addrs, Name, Resolve, Resolving},
    redirect::Policy,
    Client, Url,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

struct MonitorMetrics {
    block_height: AtomicU64,
    peer_count: AtomicU64,
    validator_count: AtomicU64,
    server_paused: AtomicU64,
    tokens_issued: AtomicU64,
    tokens_revoked: AtomicU64,
    refresh_breaches: AtomicU64,
    governance_events: AtomicU64,
    auth_logins: AtomicU64,
    auth_recoveries: AtomicU64,
    auth_frozen: AtomicU64,
    vc_anchored: AtomicU64,
    vc_revoked: AtomicU64,
    trusted_issuer_updates: AtomicU64,
    alerts_emitted: AtomicU64,
    webhooks_dispatched: AtomicU64,
}

impl MonitorMetrics {
    fn new() -> Self {
        Self {
            block_height: AtomicU64::new(0),
            peer_count: AtomicU64::new(0),
            validator_count: AtomicU64::new(0),
            server_paused: AtomicU64::new(0),
            tokens_issued: AtomicU64::new(0),
            tokens_revoked: AtomicU64::new(0),
            refresh_breaches: AtomicU64::new(0),
            governance_events: AtomicU64::new(0),
            auth_logins: AtomicU64::new(0),
            auth_recoveries: AtomicU64::new(0),
            auth_frozen: AtomicU64::new(0),
            vc_anchored: AtomicU64::new(0),
            vc_revoked: AtomicU64::new(0),
            trusted_issuer_updates: AtomicU64::new(0),
            alerts_emitted: AtomicU64::new(0),
            webhooks_dispatched: AtomicU64::new(0),
        }
    }

    fn render_prometheus(&self) -> String {
        format!(
            "# HELP oauth_chain_block_height Latest finalized QBFT block height\n\
             # TYPE oauth_chain_block_height gauge\n\
             oauth_chain_block_height {}\n\
             # HELP oauth_chain_peer_count Active Besu P2P peer count\n\
             # TYPE oauth_chain_peer_count gauge\n\
             oauth_chain_peer_count {}\n\
             # HELP oauth_chain_validator_count Active QBFT validator set size\n\
             # TYPE oauth_chain_validator_count gauge\n\
             oauth_chain_validator_count {}\n\
             # HELP oauth_server_paused Whether OAuthAuthorizationServer is emergency paused\n\
             # TYPE oauth_server_paused gauge\n\
             oauth_server_paused {}\n\
             # HELP oauth_tokens_issued_total Total on-chain OAuth tokens issued\n\
             # TYPE oauth_tokens_issued_total counter\n\
             oauth_tokens_issued_total {}\n\
             # HELP oauth_tokens_revoked_total Total on-chain token revocations\n\
             # TYPE oauth_tokens_revoked_total counter\n\
             oauth_tokens_revoked_total {}\n\
             # HELP oauth_refresh_breaches_total Total RFC 9700 refresh token reuse breaches\n\
             # TYPE oauth_refresh_breaches_total counter\n\
             oauth_refresh_breaches_total {}\n\
             # HELP oauth_governance_events_total Total Multisig/Timelock/UUPS governance events\n\
             # TYPE oauth_governance_events_total counter\n\
             oauth_governance_events_total {}\n\
             # HELP oauth_auth_logins_total Total on-chain login sessions created\n\
             # TYPE oauth_auth_logins_total counter\n\
             oauth_auth_logins_total {}\n\
             # HELP oauth_auth_recoveries_total Total social recovery / key rotation events\n\
             # TYPE oauth_auth_recoveries_total counter\n\
             oauth_auth_recoveries_total {}\n\
             # HELP oauth_auth_frozen_alerts_total Total account freeze events\n\
             # TYPE oauth_auth_frozen_alerts_total counter\n\
             oauth_auth_frozen_alerts_total {}\n\
             # HELP oauth_vc_anchored_total Total W3C Verifiable Credentials anchored on Besu\n\
             # TYPE oauth_vc_anchored_total counter\n\
             oauth_vc_anchored_total {}\n\
             # HELP oauth_vc_revoked_total Total W3C Verifiable Credentials revoked on Besu\n\
             # TYPE oauth_vc_revoked_total counter\n\
             oauth_vc_revoked_total {}\n\
             # HELP oauth_trusted_issuer_updates_total Total W3C Trusted Issuer accreditation updates\n\
             # TYPE oauth_trusted_issuer_updates_total counter\n\
             oauth_trusted_issuer_updates_total {}\n\
             # HELP oauth_security_alerts_total Total security alerts emitted\n\
             # TYPE oauth_security_alerts_total counter\n\
             oauth_security_alerts_total {}\n\
             # HELP oauth_alert_webhooks_dispatched_total Total SIEM/Slack webhook alerts dispatched\n\
             # TYPE oauth_alert_webhooks_dispatched_total counter\n\
             oauth_alert_webhooks_dispatched_total {}\n",
            self.block_height.load(Ordering::Relaxed),
            self.peer_count.load(Ordering::Relaxed),
            self.validator_count.load(Ordering::Relaxed),
            self.server_paused.load(Ordering::Relaxed),
            self.tokens_issued.load(Ordering::Relaxed),
            self.tokens_revoked.load(Ordering::Relaxed),
            self.refresh_breaches.load(Ordering::Relaxed),
            self.governance_events.load(Ordering::Relaxed),
            self.auth_logins.load(Ordering::Relaxed),
            self.auth_recoveries.load(Ordering::Relaxed),
            self.auth_frozen.load(Ordering::Relaxed),
            self.vc_anchored.load(Ordering::Relaxed),
            self.vc_revoked.load(Ordering::Relaxed),
            self.trusted_issuer_updates.load(Ordering::Relaxed),
            self.alerts_emitted.load(Ordering::Relaxed),
            self.webhooks_dispatched.load(Ordering::Relaxed),
        )
    }
}

fn topic0(sig: &str) -> String {
    format!("{:?}", keccak256_str(sig)).to_lowercase()
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn append_ndjson(log_path: &PathBuf, line: &str) {
    if let Some(parent) = log_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(log_path) {
        let _ = writeln!(f, "{line}");
    }
}

fn is_forbidden_ipv4(ip: Ipv4Addr, allow_private: bool) -> bool {
    let oct = ip.octets();
    let is_cgnat = oct[0] == 100 && (oct[1] & 0xc0) == 64; // 100.64.0.0/10
    if ip.is_link_local() || ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast() || ip.is_documentation() {
        return true;
    }
    if !allow_private && (ip.is_private() || is_cgnat) {
        return true;
    }
    false
}

fn is_forbidden_ipv6(ip: Ipv6Addr, allow_private: bool) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_forbidden_ipv4(v4, allow_private) || v4.is_loopback();
    }
    let seg0 = ip.segments()[0];
    let is_ula = (seg0 & 0xfe00) == 0xfc00; // fc00::/7
    let is_link_local = (seg0 & 0xffc0) == 0xfe80; // fe80::/10
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || is_link_local {
        return true;
    }
    if !allow_private && is_ula {
        return true;
    }
    false
}

/// AUDIT-SEC-5 + DEEP-SEC-4: Strict SSRF URL validation (blocks cloud metadata, RFC1918/CGNAT/ULA,
/// IPv4-mapped IPv6 literals, non-HTTPS remote URLs; paired with `Policy::none()` redirect disable).
fn validate_webhook_url_with_opts(url: &str, allow_private: bool) -> Result<(), String> {
    let parsed = Url::parse(url).map_err(|e| format!("Invalid ALERT_WEBHOOK_URL '{url}': {e}"))?;
    let scheme = parsed.scheme();
    let host_raw = parsed
        .host_str()
        .ok_or_else(|| format!("ALERT_WEBHOOK_URL missing host: '{url}'"))?;
    let host_lower = host_raw.to_ascii_lowercase();

    if host_lower == "metadata.google.internal"
        || host_lower == "metadata.goog"
        || host_lower.ends_with(".internal")
        || host_lower.contains("169.254.")
    {
        return Err(format!("ALERT_WEBHOOK_URL targets forbidden metadata host: '{url}'"));
    }

    let is_loopback_host = host_lower == "localhost" || host_lower == "127.0.0.1";
    match scheme {
        "https" => {}
        "http" if is_loopback_host => {}
        _ => {
            return Err(format!(
                "ALERT_WEBHOOK_URL must use https:// (or loopback http://127.0.0.1 / http://localhost), got '{url}'"
            ));
        }
    }

    let unbracketed = host_raw.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                if v4.is_loopback() {
                    return Ok(());
                }
                if is_forbidden_ipv4(v4, allow_private) {
                    return Err(format!("ALERT_WEBHOOK_URL targets forbidden/private IPv4 '{v4}'"));
                }
            }
            IpAddr::V6(v6) => {
                if is_forbidden_ipv6(v6, allow_private) {
                    return Err(format!("ALERT_WEBHOOK_URL targets forbidden/private IPv6 '{v6}'"));
                }
            }
        }
    }
    Ok(())
}

fn is_allowed_webhook_ip(ip: IpAddr, allow_private: bool, is_loopback_host: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_loopback() {
                return is_loopback_host;
            }
            !is_forbidden_ipv4(v4, allow_private)
        }
        IpAddr::V6(v6) => !is_forbidden_ipv6(v6, allow_private),
    }
}

/// FINAL-SEC-2: Connect-time DNS Rebinding SSRF guard.
/// Intercepts every outbound webhook DNS resolution and rejects any resolved IP targeting
/// Cloud IMDS (169.254/16), RFC1918, CGNAT, IPv6 ULA/link-local, or unauthorized loopback BEFORE TCP SYN.
struct SsrfSafeDnsResolver {
    allow_private: bool,
}

impl Resolve for SsrfSafeDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        let allow_private = self.allow_private;
        Box::pin(async move {
            let host_lower = host.to_ascii_lowercase();
            let is_loopback_host = host_lower == "localhost" || host_lower == "127.0.0.1";
            let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?
                .collect();
            if resolved.is_empty() {
                return Err(Box::new(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!("DNS resolution returned zero addresses for '{host}'"),
                )) as Box<dyn std::error::Error + Send + Sync>);
            }
            for addr in &resolved {
                if !is_allowed_webhook_ip(addr.ip(), allow_private, is_loopback_host) {
                    return Err(Box::new(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "SSRF DNS rebinding blocked: webhook host '{host}' resolved to forbidden IP {}",
                            addr.ip()
                        ),
                    )) as Box<dyn std::error::Error + Send + Sync>);
                }
            }
            let iter: Addrs = Box::new(resolved.into_iter());
            Ok(iter)
        })
    }
}

fn validate_webhook_url(url: &str) -> Result<(), String> {
    let allow_private = std::env::var("ALLOW_PRIVATE_WEBHOOK")
        .map(|v| v == "true")
        .unwrap_or(false);
    validate_webhook_url_with_opts(url, allow_private)
}

fn dispatch_webhook(
    http: &Client,
    webhook_url: &str,
    bearer_token: Option<String>,
    payload: Value,
    metrics: Arc<MonitorMetrics>,
) {
    let client = http.clone();
    let url = webhook_url.to_string();
    tokio::spawn(async move {
        let mut req = client.post(&url).json(&payload);
        if let Some(tok) = bearer_token {
            req = req.bearer_auth(tok);
        }
        match req.send().await {
            Ok(resp) if resp.status().is_success() => {
                metrics.webhooks_dispatched.fetch_add(1, Ordering::Relaxed);
            }
            Ok(resp) => {
                eprintln!("[rust-security-monitor] Webhook HTTP {} for {}", resp.status(), url);
            }
            Err(e) => {
                eprintln!("[rust-security-monitor] Webhook delivery failed: {e}");
            }
        }
    });
}

async fn handle_metrics(State(metrics): State<Arc<MonitorMetrics>>) -> Response {
    let mut res = (StatusCode::OK, metrics.render_prometheus()).into_response();
    let h = res.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    res
}

#[tokio::main]
async fn main() {
    let once_mode = std::env::args().any(|a| a == "--once");
    let manifest = load_manifest().expect("Failed to load deployment manifest");
    let rpc_urls = resolve_rpc_urls(&manifest.network.rpc_url);
    let rpc = RpcClient::new_pool(rpc_urls).expect("Failed to init RPC client");
    let auth_server_addr = parse_address(&manifest.contracts.OAuthAuthorizationServer).expect("authServer addr");
    let webhook_url = std::env::var("ALERT_WEBHOOK_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(ref url) = webhook_url {
        validate_webhook_url(url).expect("Unsafe ALERT_WEBHOOK_URL");
    }
    let webhook_bearer = std::env::var("ALERT_WEBHOOK_BEARER_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let allow_private_webhook = std::env::var("ALLOW_PRIVATE_WEBHOOK")
        .map(|v| v == "true")
        .unwrap_or(false);
    // DEEP-SEC-4 + FINAL-SEC-2: Disable HTTP 3xx redirects AND enforce connect-time DNS Rebinding SSRF guard!
    let webhook_http = Client::builder()
        .redirect(Policy::none())
        .dns_resolver(Arc::new(SsrfSafeDnsResolver {
            allow_private: allow_private_webhook,
        }))
        .timeout(Duration::from_secs(5))
        .build()
        .expect("Failed to init webhook HTTP client");

    let mut watched_addresses = vec![
        manifest.contracts.OAuthTokenManager.clone(),
        manifest.contracts.OAuthAuthorizationServer.clone(),
        manifest.contracts.OAuthClientRegistry.clone(),
        manifest.contracts.OnChainIdentityRegistry.clone(),
        manifest.contracts.OnChainSessionManager.clone(),
        manifest.governance.OAuthMultisig.clone(),
        manifest.governance.OAuthTimelock.clone(),
    ];
    if let Some(ref did_vc) = manifest.contracts.BesuDidVcRegistry {
        watched_addresses.push(did_vc.clone());
    }

    let mut sig_map: HashMap<String, (&'static str, &'static str)> = HashMap::new();
    sig_map.insert(topic0("TokenIssued(bytes32,bytes32,bytes32,address,address,uint8,uint64)"), ("TokenIssued", "INFO"));
    sig_map.insert(topic0("TokenRevoked(bytes32,bytes32,address)"), ("TokenRevoked", "INFO"));
    sig_map.insert(topic0("ClientAllTokensRevoked(bytes32,uint64)"), ("ClientAllTokensRevoked", "HIGH"));
    sig_map.insert(topic0("TokenFamilyCompromised(bytes32,bytes32,bytes32,address,address)"), ("TokenFamilyCompromised", "CRITICAL"));
    sig_map.insert(topic0("Paused(address)"), ("Paused", "CRITICAL"));
    sig_map.insert(topic0("Unpaused(address)"), ("Unpaused", "HIGH"));
    sig_map.insert(topic0("Upgraded(address)"), ("Upgraded", "CRITICAL"));
    sig_map.insert(topic0("SessionCreated(bytes32,bytes32,address,address,bytes32,uint8,uint64)"), ("SessionCreated", "INFO"));
    sig_map.insert(topic0("GlobalLogoutExecuted(bytes32,uint64,address)"), ("GlobalLogoutExecuted", "MEDIUM"));
    sig_map.insert(topic0("AccountFrozen(bytes32,bool,address)"), ("AccountFrozen", "CRITICAL"));
    sig_map.insert(topic0("RecoveryConfigured(bytes32,uint8,uint64,uint256)"), ("RecoveryConfigured", "CRITICAL"));
    sig_map.insert(topic0("RecoveryInitiated(bytes32,bytes32,address,address,uint64)"), ("RecoveryInitiated", "CRITICAL"));
    sig_map.insert(topic0("RecoveryExecuted(bytes32,bytes32,address,address)"), ("RecoveryExecuted", "CRITICAL"));
    sig_map.insert(topic0("OwnerKeyRotated(bytes32,address,address)"), ("OwnerKeyRotated", "CRITICAL"));
    sig_map.insert(topic0("PasskeyAdded(bytes32,bytes32,bytes32,string)"), ("PasskeyAdded", "HIGH"));
    sig_map.insert(topic0("PasskeyRevoked(bytes32,bytes32)"), ("PasskeyRevoked", "HIGH"));
    sig_map.insert(topic0("AccountDeactivated(bytes32,address)"), ("AccountDeactivated", "HIGH"));
    sig_map.insert(topic0("CredentialAnchored(bytes32,address,address,bytes32,uint64,uint64,bytes32,uint32)"), ("CredentialAnchored", "INFO"));
    sig_map.insert(topic0("CredentialRevoked(bytes32,address,address,bytes32)"), ("CredentialRevoked", "HIGH"));
    sig_map.insert(topic0("TrustedIssuerUpdated(address,bool,string,address)"), ("TrustedIssuerUpdated", "CRITICAL"));
    sig_map.insert(topic0("AnchoringPolicyUpdated(bool,address)"), ("AnchoringPolicyUpdated", "CRITICAL"));
    sig_map.insert(topic0("VerificationMethodRevoked(address,bytes32,address)"), ("VerificationMethodRevoked", "HIGH"));

    let log_path = std::env::var("AUDIT_LOG_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("ops/logs/rust-security-alerts.ndjson"));

    let metrics = Arc::new(MonitorMetrics::new());
    let mut last_block: Option<u64> = None;

    let scan = move |last_block: &mut Option<u64>,
                rpc: &RpcClient,
                metrics: &Arc<MonitorMetrics>,
                watched_addresses: &[String],
                sig_map: &HashMap<String, (&'static str, &'static str)>,
                log_path: &PathBuf,
                webhook_url: &Option<String>,
                webhook_bearer: &Option<String>,
                webhook_http: &Client| {
        let from_start = last_block.map(|b| b + 1).unwrap_or(0);
        let rpc = rpc.clone();
        let metrics = Arc::clone(metrics);
        let addrs = watched_addresses.to_vec();
        let sig_map = sig_map.clone();
        let log_path = log_path.clone();
        let webhook_url = webhook_url.clone();
        let webhook_bearer = webhook_bearer.clone();
        let webhook_http = webhook_http.clone();
        async move {
            let (blk, peers, vals) = tokio::join!(
                rpc.block_number(),
                rpc.peer_count(),
                rpc.qbft_validators()
            );
            let to_block = blk?;
            metrics.block_height.store(to_block, Ordering::Relaxed);
            metrics.peer_count.store(peers.unwrap_or(0), Ordering::Relaxed);
            metrics.validator_count.store(vals.map(|v| v.len() as u64).unwrap_or(0), Ordering::Relaxed);

            let paused_call = IOAuthAuthorizationServerView::pausedCall {}.abi_encode();
            if let Ok(raw) = rpc.eth_call(auth_server_addr, &paused_call).await {
                if let Ok(is_paused) = IOAuthAuthorizationServerView::pausedCall::abi_decode_returns(&raw) {
                    metrics.server_paused.store(u64::from(is_paused), Ordering::Relaxed);
                }
            }

            if from_start > to_block {
                return Ok::<u64, String>(to_block);
            }

            let logs = rpc.get_logs_chunked(&addrs, from_start, to_block, 2000).await?;
            for log in logs {
                let Some(t0) = log.topics.first() else { continue };
                let Some(&(ev_name, severity)) = sig_map.get(&t0.to_lowercase()) else { continue };

                match ev_name {
                    "TokenIssued" => { metrics.tokens_issued.fetch_add(1, Ordering::Relaxed); }
                    "TokenRevoked" | "ClientAllTokensRevoked" => { metrics.tokens_revoked.fetch_add(1, Ordering::Relaxed); }
                    "TokenFamilyCompromised" => { metrics.refresh_breaches.fetch_add(1, Ordering::Relaxed); }
                    "Upgraded" => { metrics.governance_events.fetch_add(1, Ordering::Relaxed); }
                    "SessionCreated" => { metrics.auth_logins.fetch_add(1, Ordering::Relaxed); }
                    "RecoveryConfigured" | "RecoveryInitiated" | "RecoveryExecuted" | "OwnerKeyRotated" => {
                        metrics.auth_recoveries.fetch_add(1, Ordering::Relaxed);
                    }
                    "AccountFrozen" => { metrics.auth_frozen.fetch_add(1, Ordering::Relaxed); }
                    "CredentialAnchored" => { metrics.vc_anchored.fetch_add(1, Ordering::Relaxed); }
                    "CredentialRevoked" => { metrics.vc_revoked.fetch_add(1, Ordering::Relaxed); }
                    "TrustedIssuerUpdated" => { metrics.trusted_issuer_updates.fetch_add(1, Ordering::Relaxed); }
                    _ => {}
                }

                if severity != "INFO" {
                    metrics.alerts_emitted.fetch_add(1, Ordering::Relaxed);
                    let blk_num = parse_hex_u64(&log.block_number).unwrap_or(0);
                    let entry = json!({
                        "timestamp": now_unix_secs(),
                        "engine": "rust-security-monitor",
                        "severity": severity,
                        "event": ev_name,
                        "blockNumber": blk_num,
                        "contract": log.address,
                        "txHash": log.transaction_hash
                    });
                    let line = entry.to_string();
                    append_ndjson(&log_path, &line);
                    println!("[rust-security-monitor] [{severity}] {ev_name} (block #{blk_num}) tx={}", log.transaction_hash);
                    if let Some(ref url) = webhook_url {
                        dispatch_webhook(
                            &webhook_http,
                            url,
                            webhook_bearer.clone(),
                            entry,
                            Arc::clone(&metrics),
                        );
                    }
                }
            }

            Ok(to_block)
        }
    };

    match scan(
        &mut last_block,
        &rpc,
        &metrics,
        &watched_addresses,
        &sig_map,
        &log_path,
        &webhook_url,
        &webhook_bearer,
        &webhook_http,
    )
    .await
    {
        Ok(b) => last_block = Some(b),
        Err(e) => {
            eprintln!("[rust-security-monitor] Scan error: {e}");
            std::process::exit(1);
        }
    }

    if once_mode {
        // Give any in-flight async webhook tasks a brief moment to complete in --once mode
        if webhook_url.is_some() {
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        println!("[rust-security-monitor] --once scan complete. Prometheus metrics snapshot:\n");
        println!("{}", metrics.render_prometheus());
        return;
    }

    let host = std::env::var("MONITOR_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let port: u16 = std::env::var("MONITOR_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(9101);
    let poll_ms: u64 = std::env::var("MONITOR_POLL_MS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(3000);

    let bg_metrics = Arc::clone(&metrics);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_millis(poll_ms));
        loop {
            ticker.tick().await;
            if let Ok(b) = scan(
                &mut last_block,
                &rpc,
                &bg_metrics,
                &watched_addresses,
                &sig_map,
                &log_path,
                &webhook_url,
                &webhook_bearer,
                &webhook_http,
            )
            .await
            {
                last_block = Some(b);
            }
        }
    });

    let app = Router::new()
        .route("/metrics", get(handle_metrics))
        .with_state(metrics);
    let addr: SocketAddr = format!("{host}:{port}").parse().expect("Invalid monitor listen addr");
    println!(
        "[rust-security-monitor] Listening on http://{addr}/metrics (poll={poll_ms}ms, webhook={})",
        if std::env::var("ALERT_WEBHOOK_URL").ok().filter(|s| !s.trim().is_empty()).is_some() {
            "enabled"
        } else {
            "off"
        }
    );
    let listener = tokio::net::TcpListener::bind(addr).await.expect("Failed to bind monitor port");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .expect("Monitor server error");
}

#[cfg(test)]
mod tests {
    use super::{is_allowed_webhook_ip, validate_webhook_url_with_opts};
    use std::net::IpAddr;

    #[test]
    fn webhook_ssrf_guard_blocks_imds_and_rfc1918() {
        assert!(validate_webhook_url_with_opts("https://hooks.slack.com/services/T/B/X", false).is_ok());
        assert!(validate_webhook_url_with_opts("http://127.0.0.1:9999/hook", false).is_ok());
        assert!(validate_webhook_url_with_opts("http://localhost:8080/hook", false).is_ok());
        assert!(validate_webhook_url_with_opts("http://evil.example/hook", false).is_err());
        assert!(validate_webhook_url_with_opts("https://169.254.169.254/latest/meta-data", false).is_err());
        assert!(validate_webhook_url_with_opts("https://metadata.google.internal/computeMetadata/v1", false).is_err());
        assert!(validate_webhook_url_with_opts("https://10.0.0.5/hook", false).is_err());
        assert!(validate_webhook_url_with_opts("https://172.16.1.2/hook", false).is_err());
        assert!(validate_webhook_url_with_opts("https://192.168.1.10/hook", false).is_err());
        assert!(validate_webhook_url_with_opts("https://100.64.0.1/hook", false).is_err());
        assert!(validate_webhook_url_with_opts("https://0.0.0.0/hook", false).is_err());
        assert!(validate_webhook_url_with_opts("https://[::1]/hook", false).is_err());
        assert!(validate_webhook_url_with_opts("https://[::ffff:169.254.169.254]/hook", false).is_err());
        assert!(validate_webhook_url_with_opts("https://[fc00::1]/hook", false).is_err());
        assert!(validate_webhook_url_with_opts("https://[fe80::1]/hook", false).is_err());
        // Private RFC1918 allowed ONLY when explicitly opted in, while IMDS stays permanently blocked!
        assert!(validate_webhook_url_with_opts("https://10.0.0.5/hook", true).is_ok());
        assert!(validate_webhook_url_with_opts("https://169.254.169.254/latest", true).is_err());
    }

    #[test]
    fn dns_rebinding_ip_filter_blocks_rebound_hostnames() {
        let public_ip: IpAddr = "1.1.1.1".parse().unwrap();
        let loopback_ip: IpAddr = "127.0.0.1".parse().unwrap();
        let imds_ip: IpAddr = "169.254.169.254".parse().unwrap();
        let rfc1918_ip: IpAddr = "10.0.0.9".parse().unwrap();
        let mapped_imds: IpAddr = "::ffff:169.254.169.254".parse().unwrap();

        assert!(is_allowed_webhook_ip(public_ip, false, false));
        // A remote hostname like rebind.evil.com resolving to 127.0.0.1 MUST be rejected!
        assert!(!is_allowed_webhook_ip(loopback_ip, false, false));
        assert!(is_allowed_webhook_ip(loopback_ip, false, true));
        assert!(!is_allowed_webhook_ip(imds_ip, false, false));
        assert!(!is_allowed_webhook_ip(imds_ip, true, false));
        assert!(!is_allowed_webhook_ip(rfc1918_ip, false, false));
        assert!(is_allowed_webhook_ip(rfc1918_ip, true, false));
        assert!(!is_allowed_webhook_ip(mapped_imds, true, false));
    }
}
