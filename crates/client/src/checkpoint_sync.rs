// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::configuration::Configuration;
use axum::{
    body::{Body, Bytes},
    extract::State,
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use cfx_types::H256;
use cfxcore::{
    block_data_manager::BlockDataManager,
    consensus::pos_handler::PosVerifier,
    pow::{PowComputer, ProofOfWorkConfig},
    sync::{
        is_fresh_for_checkpoint_sync, CheckpointStatus, EraCheckpointBundle,
        ExtractCheckpointError,
    },
    verification::VerificationConfig,
    NodeType,
};
use log::{info, warn};
use reqwest::{redirect, Url};
use std::{
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::runtime::Runtime as TokioRuntime;

pub const CHECKPOINT_LATEST_PATH: &str = "/v1/checkpoint/latest";
pub const CHECKPOINT_STATUS_PATH: &str = "/v1/checkpoint/status";

const DEFAULT_FETCH_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CHECKPOINT_BUNDLE_BYTES: usize = 32 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;
const MAX_CONCURRENT_CHECKPOINT_REQUESTS: usize = 16;
const MAX_CONCURRENT_BLOCKING_TASKS: usize = 2;
const MAX_CONCURRENT_CONNECTIONS: usize = 64;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONNECTION_DURATION: Duration = Duration::from_secs(60);
const MIN_AUTH_TOKEN_LEN: usize = 16;
const STATUS_CACHE_TTL: Duration = Duration::from_secs(2);
const SERVER_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
const RESPONSE_STREAM_CHUNK_BYTES: usize = 64 * 1024;

const MAX_ERA_CHANGE_RETRIES: usize = 3;

struct CachedSnapshot {
    era_pivot_hash: H256,
    stable_hash: H256,
    status: CheckpointStatus,
    payload: Bytes,
}

enum CachedSnapshotEntry {
    Ready(CachedSnapshot),
    Oversized {
        era_pivot_hash: H256,
        stable_hash: H256,
        status: CheckpointStatus,
        err: String,
    },
    Failed {
        era_pivot_hash: H256,
        stable_hash: H256,
        fetched_at: Instant,
        status: CheckpointStatus,
        err: String,
    },
}

enum BundleBuildError {
    Oversized {
        era_pivot_hash: H256,
        stable_hash: H256,
        err: String,
    },
    ExtractFailed(String),
    Transient(String),
    Cancelled,
}

#[derive(Clone)]
struct CheckpointServerState {
    data_man: Arc<BlockDataManager>,
    pos_verifier: Option<Arc<PosVerifier>>,
    era_epoch_count: u64,
    pow_config: ProofOfWorkConfig,
    max_bundle_bytes: usize,
    auth_token: Option<Arc<Vec<u8>>>,
    snapshot_cache: Arc<parking_lot::RwLock<Option<CachedSnapshotEntry>>>,
    snapshot_build_lock: Arc<tokio::sync::Mutex<()>>,
    in_flight_requests: Arc<tokio::sync::Semaphore>,
    blocking_permits: Arc<tokio::sync::Semaphore>,
    active_builds: Arc<parking_lot::Mutex<Vec<tokio::task::JoinHandle<()>>>>,
    shutdown_cancel: Arc<AtomicBool>,
}

/// Read a bearer auth token from `path`, stripping trailing `\r`/`\n` line
/// endings. Never includes file contents in error messages.
pub fn load_auth_token_from_file(path: &str) -> Result<String, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| {
        format!(
            "failed to read checkpoint sync auth token file {}: {}",
            path, e
        )
    })?;
    let trimmed = raw.trim_end_matches(&['\r', '\n'][..]);
    if trimmed.is_empty() {
        return Err(format!(
            "checkpoint sync auth token file {} is empty",
            path
        ));
    }
    validate_auth_token(trimmed)?;
    Ok(trimmed.to_string())
}

fn validate_auth_token(token: &str) -> Result<Vec<u8>, String> {
    if token.len() < MIN_AUTH_TOKEN_LEN {
        return Err(format!(
            "checkpoint_sync_auth_token must be at least {} bytes long",
            MIN_AUTH_TOKEN_LEN
        ));
    }
    if !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(
            "checkpoint_sync_auth_token must contain only printable non-whitespace ASCII characters"
                .into(),
        );
    }
    Ok(token.as_bytes().to_vec())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    bool::from(a.ct_eq(b))
}

fn authorize_request(
    headers: &HeaderMap, expected_token: Option<&[u8]>,
) -> bool {
    let Some(expected) = expected_token else {
        return true;
    };
    let Some(raw) = headers.get(header::AUTHORIZATION) else {
        return false;
    };
    let Ok(val) = raw.to_str() else {
        return false;
    };
    let Some((scheme, provided)) = val.split_once(' ') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("Bearer") {
        return false;
    }
    let provided = provided.trim_start_matches(' ');
    constant_time_eq(provided.as_bytes(), expected)
}

fn unauthorized_response() -> Response {
    let body = serde_json::json!({ "error": "unauthorized" }).to_string();
    (
        StatusCode::UNAUTHORIZED,
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::WWW_AUTHENTICATE, "Bearer"),
        ],
        Bytes::from(body),
    )
        .into_response()
}

/// Owned handle to a running checkpoint sync HTTP server.
///
/// Dropping this handle triggers graceful shutdown (waiting briefly when
/// dropped outside an active Tokio runtime) so the server never outlives the
/// node or holds `Arc<BlockDataManager>` indefinitely.
pub struct CheckpointSyncServerHandle {
    local_addr: SocketAddr,
    runtime_handle: tokio::runtime::Handle,
    shutdown_timeout: Duration,
    shutdown_cancel: Arc<AtomicBool>,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
    join_handle: Option<tokio::task::JoinHandle<Result<(), String>>>,
}

impl CheckpointSyncServerHandle {
    pub fn local_addr(&self) -> SocketAddr { self.local_addr }

    pub fn is_finished(&self) -> bool {
        self.join_handle
            .as_ref()
            .is_none_or(|handle| handle.is_finished())
    }

    pub async fn shutdown(mut self) -> Result<(), String> {
        self.shutdown_cancel.store(true, Ordering::Release);
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let deadline = self.shutdown_timeout + Duration::from_secs(1);
        if let Some(handle) = self.join_handle.as_mut() {
            match tokio::time::timeout(deadline, handle).await {
                Ok(Ok(res)) => {
                    self.join_handle = None;
                    res
                }
                Ok(Err(join_err)) => {
                    self.join_handle = None;
                    Err(format!(
                        "checkpoint sync HTTP server task failed: {}",
                        join_err
                    ))
                }
                Err(_) => {
                    warn!(
                        "Checkpoint sync HTTP server shutdown timed out after {:?}; aborting",
                        deadline
                    );
                    if let Some(handle) = self.join_handle.take() {
                        handle.abort();
                    }
                    Err(format!(
                        "checkpoint sync HTTP server shutdown timed out after {:?}",
                        deadline
                    ))
                }
            }
        } else {
            Ok(())
        }
    }
}

impl Drop for CheckpointSyncServerHandle {
    fn drop(&mut self) {
        self.shutdown_cancel.store(true, Ordering::Release);
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let shutdown_timeout = self.shutdown_timeout;
        if let Some(mut handle) = self.join_handle.take() {
            if tokio::runtime::Handle::try_current().is_err() {
                if self.runtime_handle.runtime_flavor()
                    == tokio::runtime::RuntimeFlavor::CurrentThread
                {
                    // Calling `block_on` on a `CurrentThread` runtime handle
                    // from outside the runtime can hang indefinitely if the
                    // runtime is not actively being driven.
                    handle.abort();
                    return;
                }
                let res = self.runtime_handle.block_on(async {
                    tokio::time::timeout(shutdown_timeout, &mut handle).await
                });
                match res {
                    Ok(Ok(Ok(()))) => {}
                    Ok(Ok(Err(err))) => {
                        warn!(
                            "Checkpoint sync HTTP server stopped with error: {}",
                            err
                        );
                    }
                    Ok(Err(join_err)) => {
                        warn!(
                            "Checkpoint sync HTTP server task join failed: {}",
                            join_err
                        );
                    }
                    Err(_) => {
                        warn!(
                            "Checkpoint sync HTTP server shutdown timed out after {:?}; aborting",
                            shutdown_timeout
                        );
                        handle.abort();
                    }
                }
            } else {
                self.runtime_handle.spawn(async move {
                    match tokio::time::timeout(shutdown_timeout, &mut handle)
                        .await
                    {
                        Ok(Ok(Ok(()))) => {}
                        Ok(Ok(Err(err))) => {
                            warn!(
                                "Checkpoint sync HTTP server stopped with error: {}",
                                err
                            );
                        }
                        Ok(Err(join_err)) => {
                            warn!(
                                "Checkpoint sync HTTP server task join failed: {}",
                                join_err
                            );
                        }
                        Err(_) => {
                            warn!(
                                "Checkpoint sync HTTP server shutdown timed out after {:?}; aborting",
                                shutdown_timeout
                            );
                            handle.abort();
                        }
                    }
                });
            }
        }
    }
}

fn is_loopback_parsed(parsed: &Url) -> bool {
    let Some(host) = parsed.host_str() else {
        return false;
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let trimmed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    trimmed
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

fn is_loopback_host(url: &str) -> bool {
    Url::parse(url).is_ok_and(|parsed| is_loopback_parsed(&parsed))
}

/// Return only the origin (`scheme://host[:port]`) of `raw_url` for safe
/// logging, stripping userinfo, path, query parameters, and fragments.
pub fn redact_url_for_log(raw_url: &str) -> String {
    let Ok(parsed) = Url::parse(raw_url.trim()) else {
        return "<invalid-url>".into();
    };
    let Some(host) = parsed.host_str() else {
        return "<invalid-url>".into();
    };
    match parsed.port() {
        Some(port) => format!("{}://{}:{}", parsed.scheme(), host, port),
        None => format!("{}://{}", parsed.scheme(), host),
    }
}

/// Normalize a user-supplied checkpoint sync URL.
///
/// Accepts `https://` for any host and `http://` only for loopback addresses
/// (`localhost`, `127.0.0.0/8`, `::1`). If the path is empty or `/`, it is
/// rewritten to [`CHECKPOINT_LATEST_PATH`]; otherwise the path is preserved.
pub fn normalize_checkpoint_bundle_url(raw_url: &str) -> Result<String, String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err("checkpoint_sync_url must not be empty".into());
    }
    let mut parsed = Url::parse(trimmed)
        .map_err(|e| format!("invalid checkpoint_sync_url: {}", e))?;
    if parsed.host_str().is_none() {
        return Err("checkpoint_sync_url must include a host".into());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(
            "checkpoint_sync_url must not contain embedded credentials (userinfo); use checkpoint_sync_client_auth_token_file instead"
                .into(),
        );
    }
    if parsed.query().is_some() {
        return Err(
            "checkpoint_sync_url must not contain query parameters; use checkpoint_sync_client_auth_token_file for authentication"
                .into(),
        );
    }
    if parsed.fragment().is_some() {
        return Err(
            "checkpoint_sync_url must not contain a URL fragment".into(),
        );
    }
    match parsed.scheme() {
        "https" => {}
        "http" => {
            if !is_loopback_parsed(&parsed) {
                return Err(
                    "checkpoint_sync_url must use https:// for non-loopback hosts (http:// is only allowed for loopback addresses)"
                        .into(),
                );
            }
        }
        scheme => {
            return Err(format!(
                "unsupported checkpoint_sync_url scheme {:?}; expected https (or http for loopback)",
                scheme
            ));
        }
    }
    if parsed.path().is_empty() || parsed.path() == "/" {
        parsed.set_path(CHECKPOINT_LATEST_PATH);
    }
    Ok(parsed.into())
}

async fn read_body_bounded(
    mut response: reqwest::Response, max_bytes: usize,
    reject_on_overflow: bool,
) -> Result<Vec<u8>, String> {
    if reject_on_overflow {
        if let Some(content_len) = response.content_length() {
            if content_len > max_bytes as u64 {
                return Err(format!(
                    "response content-length {} exceeds maximum allowed {} bytes",
                    content_len, max_bytes
                ));
            }
        }
    }
    let mut buf = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| format!("{}", e.without_url()))?
    {
        if reject_on_overflow {
            if buf.len().saturating_add(chunk.len()) > max_bytes {
                return Err(format!(
                    "response body exceeds maximum allowed {} bytes",
                    max_bytes
                ));
            }
            buf.extend_from_slice(&chunk);
        } else {
            let remaining = max_bytes.saturating_sub(buf.len());
            if remaining == 0 {
                break;
            }
            let take = remaining.min(chunk.len());
            buf.extend_from_slice(&chunk[..take]);
            if buf.len() >= max_bytes {
                break;
            }
        }
    }
    Ok(buf)
}

fn checkpoint_redirect_policy() -> redirect::Policy {
    redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= MAX_REDIRECTS {
            return attempt.error("too many redirects");
        }
        let target = attempt.url();
        if target.host_str().is_none() {
            return attempt.error("redirect URL missing host");
        }
        let Some(initial_origin) =
            attempt.previous().first().map(|u| u.origin())
        else {
            return attempt.error("redirect missing initial origin");
        };
        match target.scheme() {
            "https" => {
                if target.origin() != initial_origin {
                    return attempt
                        .error("refusing redirect to a different HTTPS origin");
                }
                attempt.follow()
            }
            "http" => {
                if attempt.previous().iter().any(|u| u.scheme() == "https") {
                    return attempt
                        .error("refusing HTTPS-to-HTTP redirect downgrade");
                }
                if !is_loopback_parsed(target) {
                    return attempt
                        .error("refusing redirect to non-loopback HTTP URL");
                }
                if target.origin() != initial_origin {
                    return attempt
                        .error("refusing redirect to a different HTTP origin");
                }
                attempt.follow()
            }
            _ => attempt.error("refusing redirect to unsupported URL scheme"),
        }
    })
}

async fn fetch_checkpoint_bundle_with_limit(
    url: &str, timeout: Duration, max_bundle_bytes: usize,
    auth_token: Option<&str>,
) -> Result<EraCheckpointBundle, String> {
    let normalized_url = normalize_checkpoint_bundle_url(url)?;
    let safe_origin = redact_url_for_log(&normalized_url);
    let mut client_builder = reqwest::Client::builder()
        .timeout(timeout)
        .redirect(checkpoint_redirect_policy());
    if is_loopback_host(&normalized_url) {
        client_builder = client_builder.no_proxy();
    }
    let client = client_builder
        .build()
        .map_err(|e| format!("failed to build HTTP client: {}", e.without_url()))?;

    let mut request = client.get(&normalized_url);
    if let Some(token) = auth_token {
        if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(
                "checkpoint_sync_auth_token must contain only printable non-whitespace ASCII characters"
                    .into(),
            );
        }
        request = request.bearer_auth(token);
    }

    let response = request.send().await.map_err(|e| {
        format!(
            "failed to fetch checkpoint bundle from {}: {}",
            safe_origin,
            e.without_url()
        )
    })?;

    let status = response.status();
    if !status.is_success() {
        return Err(format!(
            "checkpoint sync server {} returned HTTP {}",
            safe_origin, status
        ));
    }

    let body = read_body_bounded(response, max_bundle_bytes, true)
        .await
        .map_err(|e| {
            format!(
                "failed to read checkpoint bundle body from {}: {}",
                safe_origin, e
            )
        })?;
    serde_json::from_slice::<EraCheckpointBundle>(&body).map_err(|e| {
        format!(
            "failed to decode checkpoint bundle JSON from {}: {:?} at line {} column {}",
            safe_origin,
            e.classify(),
            e.line(),
            e.column()
        )
    })
}

/// Fetch and deserialize an [`EraCheckpointBundle`] from an HTTP(S) endpoint.
pub async fn fetch_checkpoint_bundle(
    url: &str, timeout: Duration,
) -> Result<EraCheckpointBundle, String> {
    fetch_checkpoint_bundle_with_limit(
        url,
        timeout,
        MAX_CHECKPOINT_BUNDLE_BYTES,
        None,
    )
    .await
}

/// Fetch and deserialize an [`EraCheckpointBundle`] using an optional bearer
/// token.
pub async fn fetch_checkpoint_bundle_with_auth(
    url: &str, timeout: Duration, auth_token: Option<&str>,
) -> Result<EraCheckpointBundle, String> {
    fetch_checkpoint_bundle_with_limit(
        url,
        timeout,
        MAX_CHECKPOINT_BUNDLE_BYTES,
        auth_token,
    )
    .await
}

/// Validate checkpoint sync settings against the node type before opening
/// databases or starting bootstrap.
pub fn validate_checkpoint_sync_node_config(
    conf: &Configuration, node_type: NodeType,
) -> Result<(), String> {
    if conf.raw_conf.checkpoint_sync_listen_addr.is_some() {
        if matches!(node_type, NodeType::Light) {
            return Err(
                "checkpoint_sync_listen_addr is not supported for Light nodes"
                    .into(),
            );
        }
        let has_token_file = conf
            .raw_conf
            .checkpoint_sync_auth_token_file
            .as_deref()
            .is_some_and(|p| !p.trim().is_empty());
        if !has_token_file {
            return Err(
                "checkpoint_sync_listen_addr requires checkpoint_sync_auth_token_file to authenticate local requests"
                    .into(),
            );
        }
    }
    if let Some(path) =
        conf.raw_conf.checkpoint_sync_client_auth_token_file.as_deref()
    {
        if path.trim().is_empty() {
            return Err(
                "checkpoint_sync_client_auth_token_file must not be empty"
                    .into(),
            );
        }
    }
    Ok(())
}

/// Resolve the optional bearer token for outbound requests to
/// `checkpoint_sync_url`.
///
/// Only `checkpoint_sync_client_auth_token_file` is read here; the local
/// listener credential `checkpoint_sync_auth_token_file` is intentionally
/// never forwarded to an upstream origin.
fn resolve_checkpoint_sync_client_auth_token(
    conf: &Configuration,
) -> Result<Option<String>, String> {
    match conf.raw_conf.checkpoint_sync_client_auth_token_file.as_deref() {
        Some(path) => {
            let trimmed = path.trim();
            if trimmed.is_empty() {
                return Err(
                    "checkpoint_sync_client_auth_token_file must not be empty"
                        .into(),
                );
            }
            Ok(Some(load_auth_token_from_file(trimmed)?))
        }
        None => Ok(None),
    }
}

/// Bootstrap a fresh database from `conf.raw_conf.checkpoint_sync_url` before
/// `ConsensusGraph` and `SynchronizationGraph` are initialized.
///
/// Returns `Ok(true)` if the database was anchored, or `Ok(false)` if
/// checkpoint sync was not configured or the database is already populated
/// (idempotent restart, making no network request).
pub fn bootstrap_from_checkpoint_sync_url(
    tokio_runtime: &TokioRuntime, data_man: &BlockDataManager,
    conf: &Configuration, node_type: NodeType,
    verification_config: &VerificationConfig, pow: &PowComputer,
) -> Result<bool, String> {
    // Always recover any interrupted bootstrap journal before checking whether
    // `checkpoint_sync_url` is configured so disabling checkpoint sync after a
    // crash never lets consensus start on a partially written database.
    data_man.recover_incomplete_checkpoint_bootstrap()?;

    let Some(raw_url) = conf.raw_conf.checkpoint_sync_url.as_deref() else {
        return Ok(false);
    };
    if matches!(node_type, NodeType::Archive) {
        return Err(
            "checkpoint_sync_url cannot be used with Archive nodes".into(),
        );
    }
    if conf.raw_conf.weak_subjectivity_era_epoch.is_some() {
        return Err(
            "checkpoint_sync_url cannot be combined with weak_subjectivity_era_epoch"
                .into(),
        );
    }
    let trusted_hash = conf.checkpoint_sync_trusted_hash()?.ok_or_else(|| {
        "checkpoint_sync_url requires checkpoint_sync_trusted_hash to be configured as an independent trust anchor"
            .to_string()
    })?;
    let safe_origin = redact_url_for_log(raw_url);

    if !is_fresh_for_checkpoint_sync(data_man)? {
        info!(
            "Skipping checkpoint sync from {}: database is already anchored or contains terminals",
            safe_origin
        );
        return Ok(false);
    }

    let auth_token = resolve_checkpoint_sync_client_auth_token(conf)?;

    let normalized_url = normalize_checkpoint_bundle_url(raw_url)?;
    info!(
        "Bootstrapping fresh database from checkpoint sync origin: {}",
        safe_origin
    );
    let bundle = tokio_runtime.block_on(fetch_checkpoint_bundle_with_auth(
        &normalized_url,
        DEFAULT_FETCH_TIMEOUT,
        auth_token.as_deref(),
    ))?;

    let applied = bundle.apply_to_fresh_db(
        data_man,
        conf.raw_conf.era_epoch_count,
        trusted_hash,
        verification_config,
        &conf.pow_config(),
        pow,
        conf.raw_conf.is_consortium,
    )?;
    if applied {
        info!(
            "Checkpoint sync bootstrap complete! origin={} era_epoch={} era_pivot_hash={:?} \
             advertised_stable_epoch={} advertised_stable_hash={:?} stable_state_root={:?} \
             boundary_headers={} executed_epoch_sets={}",
            safe_origin,
            bundle.era_epoch,
            bundle.era_pivot_hash,
            bundle.stable_epoch,
            bundle.stable_hash,
            bundle.stable_state_root,
            bundle.boundary_headers.len(),
            bundle.executed_epoch_sets.len(),
        );
    }
    Ok(applied)
}

pub fn build_checkpoint_sync_router(
    data_man: Arc<BlockDataManager>,
    pos_verifier: Option<Arc<PosVerifier>>, era_epoch_count: u64,
    pow_config: ProofOfWorkConfig,
) -> Router {
    build_checkpoint_sync_router_with_options(
        data_man,
        pos_verifier,
        era_epoch_count,
        pow_config,
        MAX_CHECKPOINT_BUNDLE_BYTES,
        None,
    )
}

fn build_checkpoint_sync_state(
    data_man: Arc<BlockDataManager>,
    pos_verifier: Option<Arc<PosVerifier>>, era_epoch_count: u64,
    pow_config: ProofOfWorkConfig, max_bundle_bytes: usize,
    auth_token: Option<Arc<Vec<u8>>>,
) -> CheckpointServerState {
    CheckpointServerState {
        data_man,
        pos_verifier,
        era_epoch_count,
        pow_config,
        max_bundle_bytes,
        auth_token,
        snapshot_cache: Arc::new(parking_lot::RwLock::new(None)),
        snapshot_build_lock: Arc::new(tokio::sync::Mutex::new(())),
        in_flight_requests: Arc::new(tokio::sync::Semaphore::new(
            MAX_CONCURRENT_CHECKPOINT_REQUESTS,
        )),
        blocking_permits: Arc::new(tokio::sync::Semaphore::new(
            MAX_CONCURRENT_BLOCKING_TASKS,
        )),
        active_builds: Arc::new(parking_lot::Mutex::new(Vec::new())),
        shutdown_cancel: Arc::new(AtomicBool::new(false)),
    }
}

fn build_checkpoint_sync_router_from_state(
    state: CheckpointServerState,
) -> Router {
    Router::new()
        .route(CHECKPOINT_LATEST_PATH, get(handle_latest))
        .route(CHECKPOINT_STATUS_PATH, get(handle_status))
        .with_state(state)
}

fn build_checkpoint_sync_router_with_options(
    data_man: Arc<BlockDataManager>,
    pos_verifier: Option<Arc<PosVerifier>>, era_epoch_count: u64,
    pow_config: ProofOfWorkConfig, max_bundle_bytes: usize,
    auth_token: Option<Arc<Vec<u8>>>,
) -> Router {
    build_checkpoint_sync_router_from_state(build_checkpoint_sync_state(
        data_man,
        pos_verifier,
        era_epoch_count,
        pow_config,
        max_bundle_bytes,
        auth_token,
    ))
}

fn lookup_pos_min_pivot_epoch(
    data_man: &BlockDataManager, pos_verifier: Option<&PosVerifier>,
    era_pivot_hash: H256,
) -> Result<Option<u64>, String> {
    let Some(pos) = pos_verifier else {
        return Ok(None);
    };
    let era_header =
        data_man.block_header_by_hash(&era_pivot_hash).ok_or_else(|| {
            format!("missing era genesis block header {:?}", era_pivot_hash)
        })?;
    let Some(pos_ref) = era_header.pos_reference() else {
        return Ok(None);
    };
    let pivot_decision = pos.get_pivot_decision(pos_ref).ok_or_else(|| {
        "PoS pivot decision for era genesis is not committed yet".to_string()
    })?;
    let height = data_man.block_height_by_hash(&pivot_decision).ok_or_else(
        || {
            format!(
                "missing PoW header for era genesis PoS pivot decision {:?}",
                pivot_decision
            )
        },
    )?;
    Ok(Some(height))
}

struct LimitedVecWriter<'a> {
    buf: Vec<u8>,
    limit: usize,
    cancel: Option<&'a AtomicBool>,
    cancelled: bool,
}

impl<'a> LimitedVecWriter<'a> {
    fn new_with_cancel(limit: usize, cancel: Option<&'a AtomicBool>) -> Self {
        Self {
            buf: Vec::new(),
            limit,
            cancel,
            cancelled: false,
        }
    }
}

impl std::io::Write for LimitedVecWriter<'_> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            self.cancelled = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::Other,
                "checkpoint serialization cancelled",
            ));
        }
        let next_len = self.buf.len().checked_add(data.len()).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "checkpoint bundle size overflow",
            )
        })?;
        if next_len > self.limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "checkpoint bundle size limit exceeded",
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
}

#[cfg(test)]
fn extract_and_serialize_latest_bundle(
    data_man: &BlockDataManager, pos_verifier: Option<&PosVerifier>,
    era_epoch_count: u64, pow_config: &ProofOfWorkConfig,
    max_bundle_bytes: usize,
) -> Result<(EraCheckpointBundle, Bytes), BundleBuildError> {
    extract_and_serialize_latest_bundle_with_cancel(
        data_man,
        pos_verifier,
        era_epoch_count,
        pow_config,
        max_bundle_bytes,
        None,
    )
}

fn extract_and_serialize_latest_bundle_with_cancel(
    data_man: &BlockDataManager, pos_verifier: Option<&PosVerifier>,
    era_epoch_count: u64, pow_config: &ProofOfWorkConfig,
    max_bundle_bytes: usize, cancel: Option<&AtomicBool>,
) -> Result<(EraCheckpointBundle, Bytes), BundleBuildError> {
    let true_genesis_hash = data_man.true_genesis.hash();
    for _ in 0..MAX_ERA_CHANGE_RETRIES {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(BundleBuildError::Cancelled);
        }
        let era_pivot_hash = data_man.get_cur_consensus_era_genesis_hash();
        let stable_hash = data_man.get_cur_consensus_era_stable_hash();
        if era_pivot_hash == true_genesis_hash {
            return Err(BundleBuildError::Transient(
                "No non-zero era checkpoint is available yet".into(),
            ));
        }
        // Check stable checkpoint commitment before performing expensive PoS
        // lookup or DAG boundary extraction.
        if data_man
            .get_epoch_execution_commitment_with_db(&stable_hash)
            .is_none()
        {
            if data_man.get_cur_consensus_era_genesis_hash() != era_pivot_hash
                || data_man.get_cur_consensus_era_stable_hash() != stable_hash
            {
                continue;
            }
            return Err(BundleBuildError::Transient(
                "stable checkpoint execution commitment is not yet available"
                    .into(),
            ));
        }
        let min_pivot_epoch = match lookup_pos_min_pivot_epoch(
            data_man,
            pos_verifier,
            era_pivot_hash,
        ) {
            Ok(min_ep) => min_ep,
            Err(err) => {
                if data_man.get_cur_consensus_era_genesis_hash()
                    != era_pivot_hash
                {
                    continue;
                }
                return Err(BundleBuildError::Transient(err));
            }
        };

        match EraCheckpointBundle::extract_from_data_manager_for_era_with_cancel(
            data_man,
            era_epoch_count,
            pow_config,
            None,
            min_pivot_epoch,
            Some(era_pivot_hash),
            cancel,
        ) {
            Ok(bundle) => {
                if bundle.stable_state_root.is_none() {
                    return Err(BundleBuildError::Transient(
                        "stable checkpoint execution commitment is not yet available"
                            .into(),
                    ));
                }
                let mut writer =
                    LimitedVecWriter::new_with_cancel(max_bundle_bytes, cancel);
                if let Err(err) = serde_json::to_writer(&mut writer, &bundle) {
                    if writer.cancelled {
                        return Err(BundleBuildError::Cancelled);
                    }
                    if err.io_error_kind()
                        == Some(std::io::ErrorKind::InvalidData)
                    {
                        return Err(BundleBuildError::Oversized {
                            era_pivot_hash: bundle.era_pivot_hash,
                            stable_hash: bundle.stable_hash,
                            err: format!(
                                "serialized checkpoint bundle exceeds maximum allowed size ({} bytes)",
                                max_bundle_bytes
                            ),
                        });
                    }
                    return Err(BundleBuildError::ExtractFailed(format!(
                        "failed to serialize checkpoint bundle: {}",
                        err
                    )));
                }
                return Ok((bundle, Bytes::from(writer.buf)));
            }
            Err(ExtractCheckpointError::EraChanged) => continue,
            Err(ExtractCheckpointError::Cancelled) => {
                return Err(BundleBuildError::Cancelled);
            }
            Err(ExtractCheckpointError::Failed(err)) => {
                return Err(BundleBuildError::ExtractFailed(err));
            }
        }
    }
    Err(BundleBuildError::Transient(
        "consensus era advanced repeatedly during checkpoint bundle extraction"
            .into(),
    ))
}

struct PermitBytesStream {
    payload: Bytes,
    offset: usize,
    chunk_size: usize,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl futures::Stream for PermitBytesStream {
    type Item = Result<Bytes, std::convert::Infallible>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        if self.offset >= self.payload.len() {
            return std::task::Poll::Ready(None);
        }
        let end = self
            .offset
            .saturating_add(self.chunk_size)
            .min(self.payload.len());
        let chunk = self.payload.slice(self.offset..end);
        self.offset = end;
        std::task::Poll::Ready(Some(Ok(chunk)))
    }
}

fn json_error_response(status: StatusCode, err: impl Into<String>) -> Response {
    let body = serde_json::json!({ "error": err.into() }).to_string();
    (
        status,
        [(header::CONTENT_TYPE, "application/json")],
        Bytes::from(body),
    )
        .into_response()
}

fn permit_json_response(
    status: StatusCode, payload: Bytes,
    permit: tokio::sync::OwnedSemaphorePermit,
) -> Response {
    let content_len = payload.len();
    let stream = PermitBytesStream {
        payload,
        offset: 0,
        chunk_size: RESPONSE_STREAM_CHUNK_BYTES,
        _permit: permit,
    };
    let mut resp = Response::new(Body::from_stream(stream));
    *resp.status_mut() = status;
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    if let Ok(len_val) = header::HeaderValue::from_str(&content_len.to_string())
    {
        headers.insert(header::CONTENT_LENGTH, len_val);
    }
    resp
}

enum SnapshotFetchError {
    Unavailable(CheckpointStatus, String),
    ShuttingDown,
    JoinError(String),
}

#[cfg(test)]
fn build_checkpoint_status_with_limit(
    data_man: &BlockDataManager, pos_verifier: Option<&PosVerifier>,
    era_epoch_count: u64, pow_config: &ProofOfWorkConfig,
    max_bundle_bytes: usize,
) -> (CheckpointStatus, bool) {
    match extract_and_serialize_latest_bundle(
        data_man,
        pos_verifier,
        era_epoch_count,
        pow_config,
        max_bundle_bytes,
    ) {
        Ok((bundle, _)) => (CheckpointStatus::from_bundle(&bundle), true),
        Err(_) => (
            CheckpointStatus::unavailable(data_man, era_epoch_count),
            false,
        ),
    }
}

fn try_get_cached_snapshot(
    cache: &parking_lot::RwLock<Option<CachedSnapshotEntry>>, cur_era: H256,
    cur_stable: H256,
) -> Option<Result<(CheckpointStatus, Bytes), (CheckpointStatus, String)>> {
    let guard = cache.read();
    match guard.as_ref()? {
        CachedSnapshotEntry::Ready(cached) => {
            if cached.era_pivot_hash == cur_era
                && cached.stable_hash == cur_stable
                && cached.status.ready
                && cached.status.checkpoint_commitment.is_some()
                && cached.status.stable_state_root.is_some()
            {
                Some(Ok((cached.status.clone(), cached.payload.clone())))
            } else {
                None
            }
        }
        CachedSnapshotEntry::Oversized {
            era_pivot_hash,
            stable_hash,
            status,
            err,
        } => {
            if *era_pivot_hash == cur_era && *stable_hash == cur_stable {
                Some(Err((status.clone(), err.clone())))
            } else {
                None
            }
        }
        CachedSnapshotEntry::Failed {
            era_pivot_hash,
            stable_hash,
            fetched_at,
            status,
            err,
        } => {
            if *era_pivot_hash == cur_era
                && *stable_hash == cur_stable
                && fetched_at.elapsed() < STATUS_CACHE_TTL
            {
                Some(Err((status.clone(), err.clone())))
            } else {
                None
            }
        }
    }
}

async fn get_or_build_snapshot(
    state: &CheckpointServerState,
) -> Result<(CheckpointStatus, Bytes), SnapshotFetchError> {
    if state.shutdown_cancel.load(Ordering::Acquire) {
        return Err(SnapshotFetchError::ShuttingDown);
    }
    // Fast path: serve cache hits (including deterministic oversized failures)
    // without waiting for any in-flight build or blocking permit.
    let cur_era = state.data_man.get_cur_consensus_era_genesis_hash();
    let cur_stable = state.data_man.get_cur_consensus_era_stable_hash();
    if let Some(cached) =
        try_get_cached_snapshot(&state.snapshot_cache, cur_era, cur_stable)
    {
        return cached
            .map_err(|(status, err)| SnapshotFetchError::Unavailable(status, err));
    }

    // Single-flight rebuild shared by `/status` and `/latest`. Move the owned
    // lock guard into `spawn_blocking` so disconnecting clients cannot drop
    // the guard while extraction is still running.
    let single_flight = state.snapshot_build_lock.clone().lock_owned().await;
    if state.shutdown_cancel.load(Ordering::Acquire) {
        return Err(SnapshotFetchError::ShuttingDown);
    }
    let cur_era = state.data_man.get_cur_consensus_era_genesis_hash();
    let cur_stable = state.data_man.get_cur_consensus_era_stable_hash();
    if let Some(cached) =
        try_get_cached_snapshot(&state.snapshot_cache, cur_era, cur_stable)
    {
        return cached
            .map_err(|(status, err)| SnapshotFetchError::Unavailable(status, err));
    }

    let Ok(blocking_permit) =
        state.blocking_permits.clone().acquire_owned().await
    else {
        return Err(SnapshotFetchError::ShuttingDown);
    };
    if state.shutdown_cancel.load(Ordering::Acquire) {
        return Err(SnapshotFetchError::ShuttingDown);
    }

    let data_man = state.data_man.clone();
    let pos_verifier = state.pos_verifier.clone();
    let era_epoch_count = state.era_epoch_count;
    let pow_config = state.pow_config.clone();
    let max_bundle_bytes = state.max_bundle_bytes;
    let snapshot_cache = state.snapshot_cache.clone();
    let shutdown_cancel = state.shutdown_cancel.clone();
    let (res_tx, res_rx) =
        tokio::sync::oneshot::channel::<Result<(CheckpointStatus, Bytes), SnapshotFetchError>>();
    let handle = tokio::task::spawn_blocking(move || {
        let _single_flight = single_flight;
        let _blocking_permit = blocking_permit;
        let result = match extract_and_serialize_latest_bundle_with_cancel(
            &data_man,
            pos_verifier.as_deref(),
            era_epoch_count,
            &pow_config,
            max_bundle_bytes,
            Some(shutdown_cancel.as_ref()),
        ) {
            Ok((bundle, payload)) => {
                let status = CheckpointStatus::from_bundle(&bundle);
                *snapshot_cache.write() =
                    Some(CachedSnapshotEntry::Ready(CachedSnapshot {
                        era_pivot_hash: status.era_pivot_hash,
                        stable_hash: status.stable_hash,
                        status: status.clone(),
                        payload: payload.clone(),
                    }));
                Ok((status, payload))
            }
            Err(BundleBuildError::Oversized {
                era_pivot_hash,
                stable_hash,
                err,
            }) => {
                let status =
                    CheckpointStatus::unavailable(&data_man, era_epoch_count);
                *snapshot_cache.write() =
                    Some(CachedSnapshotEntry::Oversized {
                        era_pivot_hash,
                        stable_hash,
                        status: status.clone(),
                        err: err.clone(),
                    });
                Err(SnapshotFetchError::Unavailable(status, err))
            }
            Err(BundleBuildError::ExtractFailed(err)) => {
                let status =
                    CheckpointStatus::unavailable(&data_man, era_epoch_count);
                *snapshot_cache.write() =
                    Some(CachedSnapshotEntry::Failed {
                        era_pivot_hash: cur_era,
                        stable_hash: cur_stable,
                        fetched_at: Instant::now(),
                        status: status.clone(),
                        err: err.clone(),
                    });
                Err(SnapshotFetchError::Unavailable(status, err))
            }
            Err(BundleBuildError::Transient(err)) => {
                Err(SnapshotFetchError::Unavailable(
                    CheckpointStatus::unavailable(&data_man, era_epoch_count),
                    err,
                ))
            }
            Err(BundleBuildError::Cancelled) => {
                Err(SnapshotFetchError::ShuttingDown)
            }
        };
        let _ = res_tx.send(result);
    });
    {
        let mut active = state.active_builds.lock();
        active.retain(|h| !h.is_finished());
        active.push(handle);
    }

    match res_rx.await {
        Ok(res) => res,
        Err(recv_err) => Err(SnapshotFetchError::JoinError(format!(
            "checkpoint extraction task failed: {}",
            recv_err
        ))),
    }
}

async fn handle_latest(
    State(state): State<CheckpointServerState>, headers: HeaderMap,
) -> Response {
    if !authorize_request(
        &headers,
        state.auth_token.as_deref().map(|v| v.as_slice()),
    ) {
        return unauthorized_response();
    }
    let Ok(req_permit) = state.in_flight_requests.clone().try_acquire_owned()
    else {
        return json_error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "too many concurrent checkpoint requests",
        );
    };

    match get_or_build_snapshot(&state).await {
        Ok((_, payload)) => {
            permit_json_response(StatusCode::OK, payload, req_permit)
        }
        Err(SnapshotFetchError::Unavailable(_, err)) => {
            json_error_response(StatusCode::SERVICE_UNAVAILABLE, err)
        }
        Err(SnapshotFetchError::ShuttingDown) => json_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "checkpoint server is shutting down",
        ),
        Err(SnapshotFetchError::JoinError(err)) => {
            json_error_response(StatusCode::INTERNAL_SERVER_ERROR, err)
        }
    }
}

async fn handle_status(
    State(state): State<CheckpointServerState>, headers: HeaderMap,
) -> Response {
    if !authorize_request(
        &headers,
        state.auth_token.as_deref().map(|v| v.as_slice()),
    ) {
        return unauthorized_response();
    }
    let Ok(req_permit) = state.in_flight_requests.clone().try_acquire_owned()
    else {
        return json_error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "too many concurrent checkpoint requests",
        );
    };

    let status = match get_or_build_snapshot(&state).await {
        Ok((status, _)) => status,
        Err(SnapshotFetchError::Unavailable(status, _)) => status,
        Err(SnapshotFetchError::ShuttingDown) => {
            return json_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "checkpoint server is shutting down",
            );
        }
        Err(SnapshotFetchError::JoinError(err)) => {
            return json_error_response(StatusCode::INTERNAL_SERVER_ERROR, err);
        }
    };
    let payload = match serde_json::to_vec(&status) {
        Ok(bytes) => Bytes::from(bytes),
        Err(err) => {
            return json_error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("failed to serialize checkpoint status: {}", err),
            );
        }
    };
    permit_json_response(StatusCode::OK, payload, req_permit)
}

pub async fn start_checkpoint_sync_server(
    addr: &str, auth_token: Option<String>,
    data_man: Arc<BlockDataManager>, pos_verifier: Option<Arc<PosVerifier>>,
    era_epoch_count: u64, pow_config: ProofOfWorkConfig,
) -> Result<CheckpointSyncServerHandle, String> {
    start_checkpoint_sync_server_with_options(
        addr,
        auth_token,
        data_man,
        pos_verifier,
        era_epoch_count,
        pow_config,
        SERVER_SHUTDOWN_TIMEOUT,
        HEADER_READ_TIMEOUT,
        MAX_CONNECTION_DURATION,
        MAX_CONCURRENT_CONNECTIONS,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn start_checkpoint_sync_server_with_options(
    addr: &str, auth_token: Option<String>,
    data_man: Arc<BlockDataManager>, pos_verifier: Option<Arc<PosVerifier>>,
    era_epoch_count: u64, pow_config: ProofOfWorkConfig,
    shutdown_timeout: Duration, header_read_timeout: Duration,
    max_connection_duration: Duration, max_connections: usize,
) -> Result<CheckpointSyncServerHandle, String> {
    let validated_auth_token = match auth_token {
        Some(token) => Some(Arc::new(validate_auth_token(&token)?)),
        None => None,
    };
    let resolved: Vec<SocketAddr> = tokio::net::lookup_host(addr)
        .await
        .map_err(|e| {
            format!("failed to resolve checkpoint sync server addr {}: {}", addr, e)
        })?
        .collect();
    if resolved.is_empty() {
        return Err(format!(
            "checkpoint sync server addr {} resolved to no socket addresses",
            addr
        ));
    }
    if resolved.iter().any(|sock| !sock.ip().is_loopback()) {
        return Err(format!(
            "refusing to bind checkpoint sync HTTP server to non-loopback address {}; \
             bind to a loopback address (e.g. 127.0.0.1:12540) and terminate TLS behind an HTTPS reverse proxy",
            addr
        ));
    }

    let state = build_checkpoint_sync_state(
        data_man,
        pos_verifier,
        era_epoch_count,
        pow_config,
        MAX_CHECKPOINT_BUNDLE_BYTES,
        validated_auth_token.clone(),
    );
    let blocking_permits = state.blocking_permits.clone();
    let active_builds = state.active_builds.clone();
    let shutdown_cancel = state.shutdown_cancel.clone();
    let router = build_checkpoint_sync_router_from_state(state);
    let listener = tokio::net::TcpListener::bind(resolved.as_slice())
        .await
        .map_err(|e| {
            format!("failed to bind checkpoint sync server {}: {}", addr, e)
        })?;
    let local_addr = listener.local_addr().map_err(|e| {
        format!("failed to query checkpoint sync server addr: {}", e)
    })?;
    if !local_addr.ip().is_loopback() {
        return Err(format!(
            "refusing to expose checkpoint sync HTTP server on non-loopback address {}; \
             bind to a loopback address (e.g. 127.0.0.1:12540) and terminate TLS behind an HTTPS reverse proxy",
            local_addr
        ));
    }
    info!(
        "Checkpoint sync HTTP server listening on http://{}",
        local_addr
    );

    let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel();
    let (conn_shutdown_tx, _) = tokio::sync::watch::channel(false);
    let conn_permits = Arc::new(tokio::sync::Semaphore::new(max_connections));
    let runtime_handle = tokio::runtime::Handle::current();
    let task_shutdown_cancel = shutdown_cancel.clone();
    let join_handle = tokio::spawn(async move {
        let mut conn_tasks = tokio::task::JoinSet::new();
        loop {
            while conn_tasks.try_join_next().is_some() {}
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accept_res = listener.accept() => {
                    let (stream, _remote) = match accept_res {
                        Ok(pair) => pair,
                        Err(err) => {
                            warn!(
                                "Checkpoint sync HTTP server accept error: {}",
                                err
                            );
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            continue;
                        }
                    };
                    let Ok(conn_permit) = conn_permits.clone().try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let svc = hyper_util::service::TowerToHyperService::new(
                        router.clone(),
                    );
                    let io = hyper_util::rt::TokioIo::new(stream);
                    let mut conn_shutdown = conn_shutdown_tx.subscribe();
                    conn_tasks.spawn(async move {
                        let _conn_permit = conn_permit;
                        let mut http1 = hyper::server::conn::http1::Builder::new();
                        http1
                            .timer(hyper_util::rt::TokioTimer::new())
                            .header_read_timeout(header_read_timeout)
                            .keep_alive(false);
                        let conn = http1.serve_connection(io, svc);
                        tokio::pin!(conn);
                        tokio::select! {
                            _ = conn.as_mut() => {}
                            _ = tokio::time::sleep(max_connection_duration) => {}
                            _ = conn_shutdown.changed() => {
                                conn.as_mut().graceful_shutdown();
                                let _ = conn.await;
                            }
                        }
                    });
                }
            }
        }
        task_shutdown_cancel.store(true, Ordering::Release);
        blocking_permits.close();
        drop(listener);
        let _ = conn_shutdown_tx.send(true);
        let now = tokio::time::Instant::now();
        let final_deadline = now + shutdown_timeout;
        let drain_timeout = shutdown_timeout - shutdown_timeout / 4;
        let drain_deadline = now + drain_timeout;
        let drained = tokio::time::timeout_at(drain_deadline, async {
            while conn_tasks.join_next().await.is_some() {}
        })
        .await;
        if drained.is_err() {
            conn_tasks.abort_all();
            if tokio::time::timeout_at(final_deadline, async {
                while conn_tasks.join_next().await.is_some() {}
            })
            .await
            .is_err()
            {
                return Err(
                    "checkpoint sync HTTP server shutdown timed out waiting for connection tasks to terminate"
                        .into(),
                );
            }
        }

        let pending_builds: Vec<_> = active_builds.lock().drain(..).collect();
        for build_handle in pending_builds {
            if !build_handle.is_finished() {
                match tokio::time::timeout_at(final_deadline, build_handle)
                    .await
                {
                    Ok(_) => {}
                    Err(_) => {
                        return Err(
                            "checkpoint sync HTTP server shutdown timed out waiting for active extraction task"
                                .into(),
                        );
                    }
                }
            }
        }
        Ok(())
    });

    Ok(CheckpointSyncServerHandle {
        local_addr,
        runtime_handle,
        shutdown_timeout,
        shutdown_cancel,
        shutdown_tx: Some(shutdown_tx),
        join_handle: Some(join_handle),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use cfx_executor::machine::VmFactory;
    use cfx_types::{H256, U256};
    use cfxcore::{
        block_data_manager::{
            BlockStatus, DbType, EpochExecutionContext, LocalBlockInfo,
        },
        pow::PowComputer,
        sync::utils::{create_simple_block_impl, initialize_data_manager},
    };
    use std::{fs, path::PathBuf};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "cfx_ckpt_sync_http_test_{}_{}",
                std::process::id(),
                rand_08::random::<u64>()
            ));
            fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }

        fn path(&self) -> &std::path::Path { &self.0 }
    }

    impl Drop for TempDir {
        fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
    }

    fn make_test_pow() -> Arc<PowComputer> { Arc::new(PowComputer::new(false)) }

    fn make_test_pow_config() -> ProofOfWorkConfig {
        ProofOfWorkConfig::new(
            true,
            false,
            "disable",
            Some(10),
            String::new(),
            0,
            None,
            1,
            0,
        )
    }

    fn make_test_conf(era_epoch_count: u64) -> Configuration {
        let mut conf = Configuration::default();
        conf.raw_conf.mode = Some("test".into());
        conf.raw_conf.initial_difficulty = Some(10);
        conf.raw_conf.use_octopus_in_test_mode = false;
        conf.raw_conf.era_epoch_count = era_epoch_count;
        conf.raw_conf.cip1559_transition_height = Some(u64::MAX);
        conf
    }

    fn make_test_verification_config(
        conf: &Configuration,
    ) -> VerificationConfig {
        let mut params = cfx_executor::spec::CommonParams::default();
        params.transition_heights.cip40 = u64::MAX;
        params.transition_heights.cip94h = u64::MAX;
        params.transition_heights.cip112 = u64::MAX;
        params.transition_heights.cip1559 = u64::MAX;
        let machine = Arc::new(cfx_executor::machine::Machine::new_with_builtin(
            params,
            VmFactory::new(1024 * 32),
        ));
        VerificationConfig::new(
            conf.is_test_mode(),
            conf.raw_conf.referee_bound,
            conf.raw_conf.max_block_size_in_bytes,
            conf.raw_conf.transaction_epoch_bound,
            conf.raw_conf.tx_pool_nonce_bits,
            conf.raw_conf.pos_reference_enable_height,
            conf.raw_conf.initial_difficulty.unwrap_or(10),
            machine,
        )
    }

    fn mine_sample_block(
        pow: &PowComputer, vc: &VerificationConfig, parent: H256, height: u64,
        start_nonce: u64,
    ) -> (H256, primitives::Block) {
        let mut nonce = start_nonce;
        loop {
            let (hash, mut block) = create_simple_block_impl(
                parent,
                vec![],
                height,
                U256::from(nonce),
                U256::from(10),
                1,
                false,
            );
            block.block_header.pow_hash = None;
            if vc.verify_pow(pow, &mut block.block_header).is_ok() {
                return (hash, block);
            }
            nonce += 1;
        }
    }

    fn make_data_man(dir: &std::path::Path) -> Arc<BlockDataManager> {
        initialize_data_manager(
            dir.to_str().unwrap(),
            DbType::Rocksdb,
            make_test_pow(),
            VmFactory::new(1024 * 32),
        )
        .0
    }

    fn anchor_sample_source(
        data_man: &BlockDataManager, era_epoch_count: u64,
        vc: &VerificationConfig, pow: &PowComputer,
    ) -> (H256, H256) {
        let (era_hash, stable_hash) = anchor_sample_source_without_state_root(
            data_man,
            era_epoch_count,
            vc,
            pow,
        );
        data_man.insert_epoch_execution_commitment(
            stable_hash,
            data_man.true_genesis_state_root(),
            H256::zero(),
            H256::zero(),
        );
        (era_hash, stable_hash)
    }

    fn anchor_sample_source_without_state_root(
        data_man: &BlockDataManager, era_epoch_count: u64,
        vc: &VerificationConfig, pow: &PowComputer,
    ) -> (H256, H256) {
        let genesis_hash = data_man.true_genesis.hash();
        let mut parent = genesis_hash;
        for height in 1..era_epoch_count {
            let (hash, block) =
                mine_sample_block(pow, vc, parent, height, height * 1000);
            data_man.insert_block_header(
                hash,
                Arc::new(block.block_header.clone()),
                true,
            );
            data_man.insert_local_block_info(
                &hash,
                LocalBlockInfo::new(
                    BlockStatus::Valid,
                    height,
                    data_man.get_instance_id(),
                ),
            );
            data_man.insert_executed_epoch_set_hashes_to_db(height, &vec![hash]);
            parent = hash;
        }

        let (era_hash, era_block) = mine_sample_block(
            pow,
            vc,
            parent,
            era_epoch_count,
            era_epoch_count * 1000,
        );
        data_man.insert_block_header(
            era_hash,
            Arc::new(era_block.block_header.clone()),
            true,
        );
        data_man.insert_local_block_info(
            &era_hash,
            LocalBlockInfo::new(
                BlockStatus::Valid,
                era_epoch_count,
                data_man.get_instance_id(),
            ),
        );
        data_man.insert_epoch_execution_context(
            era_hash,
            EpochExecutionContext {
                start_block_number: era_epoch_count,
            },
            true,
        );
        data_man.insert_executed_epoch_set_hashes_to_db(
            era_epoch_count,
            &vec![era_hash],
        );

        let stable_epoch = era_epoch_count * 2;
        let (stable_hash, stable_block) = mine_sample_block(
            pow,
            vc,
            era_hash,
            stable_epoch,
            stable_epoch * 1000,
        );
        data_man.insert_block_header(
            stable_hash,
            Arc::new(stable_block.block_header.clone()),
            true,
        );
        data_man.insert_local_block_info(
            &stable_hash,
            LocalBlockInfo::new(
                BlockStatus::Valid,
                stable_epoch,
                data_man.get_instance_id(),
            ),
        );
        data_man.insert_executed_epoch_set_hashes_to_db(
            stable_epoch,
            &vec![stable_hash],
        );

        data_man.set_cur_consensus_era_genesis_hash(&era_hash, &stable_hash);
        (era_hash, stable_hash)
    }

    #[test]
    fn test_normalize_and_redact_checkpoint_url() {
        assert_eq!(
            normalize_checkpoint_bundle_url("http://127.0.0.1:12540").unwrap(),
            "http://127.0.0.1:12540/v1/checkpoint/latest"
        );
        assert_eq!(
            normalize_checkpoint_bundle_url("http://localhost:12540").unwrap(),
            "http://localhost:12540/v1/checkpoint/latest"
        );
        assert_eq!(
            normalize_checkpoint_bundle_url("http://[::1]:12540").unwrap(),
            "http://[::1]:12540/v1/checkpoint/latest"
        );
        assert_eq!(
            normalize_checkpoint_bundle_url("https://ckpt.example.com/")
                .unwrap(),
            "https://ckpt.example.com/v1/checkpoint/latest"
        );
        assert_eq!(
            normalize_checkpoint_bundle_url(
                "https://ckpt.example.com/custom/bundle.json"
            )
            .unwrap(),
            "https://ckpt.example.com/custom/bundle.json"
        );
        // Remote plaintext HTTP must be rejected.
        assert!(
            normalize_checkpoint_bundle_url("http://ckpt.example.com:12540")
                .is_err()
        );
        assert!(normalize_checkpoint_bundle_url("ftp://example.com").is_err());
        assert!(normalize_checkpoint_bundle_url("").is_err());
        // Embedded credentials, query strings, and fragments must be rejected.
        for rejected in [
            "https://user:pass@ckpt.example.com/v1/checkpoint/latest",
            "https://user@ckpt.example.com/",
            "https://ckpt.example.com/v1/checkpoint/latest?token=abc",
            "https://ckpt.example.com/v1/checkpoint/latest#frag",
        ] {
            let err = normalize_checkpoint_bundle_url(rejected)
                .expect_err(&format!("must reject {}", rejected));
            assert!(!err.contains("pass"), "leaked password: {}", err);
            assert!(!err.contains("token=abc"), "leaked query: {}", err);
        }
        let parse_err = normalize_checkpoint_bundle_url(
            "https://user:supersecret@not valid url?token=abc",
        )
        .unwrap_err();
        assert!(!parse_err.contains("supersecret"));
        assert!(!parse_err.contains("token=abc"));

        assert_eq!(
            redact_url_for_log(
                "https://user:pass@ckpt.example.com:8443/v1/checkpoint/latest?sig=secret#frag"
            ),
            "https://ckpt.example.com:8443"
        );
        assert_eq!(
            redact_url_for_log("http://[::1]:12540/?token=secret"),
            "http://[::1]:12540"
        );
        assert_eq!(redact_url_for_log("not a url"), "<invalid-url>");
    }

    #[test]
    fn test_fetch_checkpoint_bundle_rejects_oversized_body() {
        let runtime = TokioRuntime::new().expect("tokio runtime");
        let router = Router::new().route(
            CHECKPOINT_LATEST_PATH,
            get(|| async { vec![b'a'; 4096] }),
        );
        let (addr, server_handle) = runtime.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let addr = listener.local_addr().expect("addr");
            let handle = tokio::spawn(async move {
                let _ = axum::serve(listener, router).await;
            });
            (addr, handle)
        });
        let url = format!("http://{}", addr);
        let err = runtime
            .block_on(fetch_checkpoint_bundle_with_limit(
                &url,
                Duration::from_secs(5),
                1024,
                None,
            ))
            .unwrap_err();
        assert!(err.contains("exceeds maximum allowed"), "got: {}", err);
        server_handle.abort();
    }

    #[test]
    fn test_fetch_checkpoint_bundle_rejects_insecure_redirect() {
        let runtime = TokioRuntime::new().expect("tokio runtime");
        let router = Router::new().route(
            CHECKPOINT_LATEST_PATH,
            get(|| async {
                (
                    StatusCode::FOUND,
                    [(header::LOCATION, "http://example.com/v1/checkpoint/latest")],
                    "",
                )
            }),
        );
        let (addr, server_handle) = runtime.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let addr = listener.local_addr().expect("addr");
            let handle = tokio::spawn(async move {
                let _ = axum::serve(listener, router).await;
            });
            (addr, handle)
        });
        let url = format!("http://{}", addr);
        let err = runtime
            .block_on(fetch_checkpoint_bundle(&url, Duration::from_secs(5)))
            .unwrap_err();
        assert!(
            err.contains("redirect"),
            "expected redirect policy rejection, got: {}",
            err
        );
        server_handle.abort();
    }

    #[test]
    fn test_checkpoint_sync_http_end_to_end() {
        primitives::block_header::CIP112_TRANSITION_HEIGHT
            .get_or_init(|| u64::MAX);
        let era_epoch_count = 20;
        let runtime = TokioRuntime::new().expect("tokio runtime");
        let base_conf = make_test_conf(era_epoch_count);
        let vc = make_test_verification_config(&base_conf);
        let pow = make_test_pow();
        let pow_cfg = make_test_pow_config();

        let src_dir = TempDir::new();
        let src_dm = make_data_man(src_dir.path());
        let src_dm_weak = Arc::downgrade(&src_dm);
        let (era_hash, stable_hash) =
            anchor_sample_source(&src_dm, era_epoch_count, &vc, &pow);

        // Non-loopback binds must always be rejected (TLS must be terminated
        // behind a reverse proxy).
        assert!(runtime
            .block_on(start_checkpoint_sync_server(
                "0.0.0.0:0",
                None,
                src_dm.clone(),
                None,
                era_epoch_count,
                pow_cfg.clone(),
            ))
            .is_err());

        let server_handle = runtime
            .block_on(start_checkpoint_sync_server(
                "127.0.0.1:0",
                None,
                src_dm.clone(),
                None,
                era_epoch_count,
                pow_cfg.clone(),
            ))
            .expect("start server");
        let base_url = format!("http://{}", server_handle.local_addr());

        // Status endpoint reports ready with a canonical checkpoint_commitment.
        let http_client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("http client");
        let status: CheckpointStatus = runtime.block_on(async {
            let resp = http_client
                .get(format!("{}{}", base_url, CHECKPOINT_STATUS_PATH))
                .send()
                .await
                .expect("status request");
            let status_code = resp.status();
            let bytes = resp.bytes().await.expect("status bytes");
            assert_eq!(
                status_code,
                reqwest::StatusCode::OK,
                "unexpected status body: {:?}",
                String::from_utf8_lossy(&bytes)
            );
            serde_json::from_slice(&bytes).expect("status json")
        });
        assert!(status.ready);
        assert_eq!(status.era_pivot_hash, era_hash);
        assert_eq!(status.stable_hash, stable_hash);
        let commitment = status
            .checkpoint_commitment
            .expect("checkpoint_commitment present");

        // Archive node rejected.
        let archive_dir = TempDir::new();
        let archive_dm = make_data_man(archive_dir.path());
        let mut archive_conf = make_test_conf(era_epoch_count);
        archive_conf.raw_conf.checkpoint_sync_url = Some(base_url.clone());
        archive_conf.raw_conf.checkpoint_sync_trusted_hash =
            Some(format!("{:#x}", commitment));
        assert!(bootstrap_from_checkpoint_sync_url(
            &runtime,
            &archive_dm,
            &archive_conf,
            NodeType::Archive,
            &vc,
            &pow,
        )
        .is_err());

        // Omitting checkpoint_sync_trusted_hash must fail without touching DB.
        let untrusted_dir = TempDir::new();
        let untrusted_dm = make_data_man(untrusted_dir.path());
        let mut untrusted_conf = make_test_conf(era_epoch_count);
        untrusted_conf.raw_conf.checkpoint_sync_url = Some(base_url.clone());
        assert!(bootstrap_from_checkpoint_sync_url(
            &runtime,
            &untrusted_dm,
            &untrusted_conf,
            NodeType::Full,
            &vc,
            &pow,
        )
        .is_err());
        assert!(is_fresh_for_checkpoint_sync(&untrusted_dm).unwrap());

        // Mismatched trusted hash fails and leaves DB untouched.
        let bad_dir = TempDir::new();
        let bad_dm = make_data_man(bad_dir.path());
        let mut bad_conf = make_test_conf(era_epoch_count);
        bad_conf.raw_conf.checkpoint_sync_url = Some(base_url.clone());
        bad_conf.raw_conf.checkpoint_sync_trusted_hash =
            Some(format!("{:#x}", H256::from_low_u64_be(0xdead)));
        assert!(bootstrap_from_checkpoint_sync_url(
            &runtime,
            &bad_dm,
            &bad_conf,
            NodeType::Full,
            &vc,
            &pow,
        )
        .is_err());
        assert!(is_fresh_for_checkpoint_sync(&bad_dm).unwrap());

        // Fresh Full node bootstraps cleanly from base URL.
        let dst_dir = TempDir::new();
        let dst_dm = make_data_man(dst_dir.path());
        let mut dst_conf = make_test_conf(era_epoch_count);
        dst_conf.raw_conf.checkpoint_sync_url = Some(base_url);
        dst_conf.raw_conf.checkpoint_sync_trusted_hash =
            Some(format!("{:#x}", commitment));
        assert!(bootstrap_from_checkpoint_sync_url(
            &runtime,
            &dst_dm,
            &dst_conf,
            NodeType::Full,
            &vc,
            &pow,
        )
        .expect("bootstrap"));
        assert_eq!(dst_dm.get_cur_consensus_era_genesis_hash(), era_hash);
        // Distinct stable block adoption must be deferred until local consensus
        // confirms its ancestry.
        assert_eq!(dst_dm.get_cur_consensus_era_stable_hash(), era_hash);
        assert!(dst_dm.block_header_by_hash(&era_hash).is_some());
        assert!(dst_dm.local_block_info_by_hash(&stable_hash).is_none());
        assert_eq!(
            dst_dm
                .get_epoch_execution_context(&era_hash)
                .unwrap()
                .start_block_number,
            era_epoch_count
        );
        assert!(dst_dm
            .executed_epoch_set_hashes_from_db(era_epoch_count)
            .is_some());

        // Restarting with the same anchored DB skips network fetch completely.
        dst_conf.raw_conf.checkpoint_sync_url =
            Some("http://127.0.0.1:1/unreachable".into());
        assert!(!bootstrap_from_checkpoint_sync_url(
            &runtime,
            &dst_dm,
            &dst_conf,
            NodeType::Full,
            &vc,
            &pow,
        )
        .expect("idempotent restart"));

        // Graceful shutdown stops the server and releases Arc<BlockDataManager>.
        drop(src_dm);
        assert!(src_dm_weak.upgrade().is_some());
        runtime
            .block_on(server_handle.shutdown())
            .expect("graceful shutdown");
        assert!(src_dm_weak.upgrade().is_none());
    }

    #[test]
    fn test_checkpoint_sync_server_status_cache_and_concurrency_limit() {
        let era_epoch_count = 20;
        let runtime = TokioRuntime::new().expect("tokio runtime");
        let base_conf = make_test_conf(era_epoch_count);
        let vc = make_test_verification_config(&base_conf);
        let pow = make_test_pow();

        let src_dir = TempDir::new();
        let src_dm = make_data_man(src_dir.path());
        let (era_hash, _) =
            anchor_sample_source(&src_dm, era_epoch_count, &vc, &pow);

        let pow_cfg = make_test_pow_config();
        let exhausted_sem = Arc::new(tokio::sync::Semaphore::new(0));
        let state = CheckpointServerState {
            data_man: src_dm.clone(),
            pos_verifier: None,
            era_epoch_count,
            pow_config: pow_cfg.clone(),
            max_bundle_bytes: MAX_CHECKPOINT_BUNDLE_BYTES,
            auth_token: None,
            snapshot_cache: Arc::new(parking_lot::RwLock::new(None)),
            snapshot_build_lock: Arc::new(tokio::sync::Mutex::new(())),
            in_flight_requests: exhausted_sem,
            blocking_permits: Arc::new(tokio::sync::Semaphore::new(1)),
            active_builds: Arc::new(parking_lot::Mutex::new(Vec::new())),
            shutdown_cancel: Arc::new(AtomicBool::new(false)),
        };
        let router = Router::new()
            .route(CHECKPOINT_STATUS_PATH, get(handle_status))
            .route(CHECKPOINT_LATEST_PATH, get(handle_latest))
            .with_state(state.clone());

        let (addr, server_handle) = runtime.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let addr = listener.local_addr().expect("addr");
            let handle = tokio::spawn(async move {
                let _ = axum::serve(listener, router).await;
            });
            (addr, handle)
        });
        let http_client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("http client");

        // When request permits are exhausted, both endpoints return 429.
        let (s_code, l_code) = runtime.block_on(async {
            let s = http_client
                .get(format!("http://{}{}", addr, CHECKPOINT_STATUS_PATH))
                .send()
                .await
                .expect("status");
            let l = http_client
                .get(format!("http://{}{}", addr, CHECKPOINT_LATEST_PATH))
                .send()
                .await
                .expect("latest");
            (s.status(), l.status())
        });
        assert_eq!(s_code, reqwest::StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(l_code, reqwest::StatusCode::TOO_MANY_REQUESTS);
        server_handle.abort();

        // Status and latest share a single snapshot cache and build.
        let cached_state = CheckpointServerState {
            data_man: src_dm,
            pos_verifier: None,
            era_epoch_count,
            pow_config: pow_cfg,
            max_bundle_bytes: MAX_CHECKPOINT_BUNDLE_BYTES,
            auth_token: None,
            snapshot_cache: Arc::new(parking_lot::RwLock::new(None)),
            snapshot_build_lock: Arc::new(tokio::sync::Mutex::new(())),
            in_flight_requests: Arc::new(tokio::sync::Semaphore::new(4)),
            blocking_permits: Arc::new(tokio::sync::Semaphore::new(1)),
            active_builds: Arc::new(parking_lot::Mutex::new(Vec::new())),
            shutdown_cancel: Arc::new(AtomicBool::new(false)),
        };
        let cached_router = Router::new()
            .route(CHECKPOINT_STATUS_PATH, get(handle_status))
            .route(CHECKPOINT_LATEST_PATH, get(handle_latest))
            .with_state(cached_state.clone());
        let (c_addr, c_handle) = runtime.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let addr = listener.local_addr().expect("addr");
            let handle = tokio::spawn(async move {
                let _ = axum::serve(listener, cached_router).await;
            });
            (addr, handle)
        });
        runtime.block_on(async {
            let status_url =
                format!("http://{}{}", c_addr, CHECKPOINT_STATUS_PATH);
            let latest_url =
                format!("http://{}{}", c_addr, CHECKPOINT_LATEST_PATH);
            let r1 = http_client.get(&status_url).send().await.expect("r1");
            assert_eq!(r1.status(), reqwest::StatusCode::OK);
            let p1 = match cached_state.snapshot_cache.read().as_ref() {
                Some(CachedSnapshotEntry::Ready(snap)) => {
                    assert_eq!(snap.era_pivot_hash, era_hash);
                    snap.payload.as_ptr()
                }
                _ => panic!("expected ready snapshot cached"),
            };
            let r2 = http_client.get(&status_url).send().await.expect("r2");
            assert_eq!(r2.status(), reqwest::StatusCode::OK);
            let r3 = http_client.get(&latest_url).send().await.expect("r3");
            assert_eq!(r3.status(), reqwest::StatusCode::OK);
            let p3 = match cached_state.snapshot_cache.read().as_ref() {
                Some(CachedSnapshotEntry::Ready(snap)) => snap.payload.as_ptr(),
                _ => panic!("expected ready snapshot cached"),
            };
            assert_eq!(
                p1, p3,
                "subsequent status and latest calls should reuse shared snapshot cache"
            );
        });
        c_handle.abort();
    }

    #[test]
    fn test_checkpoint_sync_server_genesis_only_returns_503() {
        let era_epoch_count = 20;
        let runtime = TokioRuntime::new().expect("tokio runtime");
        let pow_cfg = make_test_pow_config();

        let genesis_dir = TempDir::new();
        let genesis_dm = make_data_man(genesis_dir.path());
        let server_handle = runtime
            .block_on(start_checkpoint_sync_server(
                "127.0.0.1:0",
                None,
                genesis_dm,
                None,
                era_epoch_count,
                pow_cfg,
            ))
            .expect("start server");
        let base_url = format!("http://{}", server_handle.local_addr());

        let http_client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("http client");
        let (status_code, status_json) = runtime.block_on(async {
            let resp = http_client
                .get(format!("{}{}", base_url, CHECKPOINT_STATUS_PATH))
                .send()
                .await
                .expect("status request");
            let code = resp.status();
            let bytes = resp.bytes().await.expect("status bytes");
            assert_eq!(
                code,
                reqwest::StatusCode::OK,
                "unexpected status body: {:?}",
                String::from_utf8_lossy(&bytes)
            );
            let status: CheckpointStatus =
                serde_json::from_slice(&bytes).expect("status json");
            let latest_resp = http_client
                .get(format!("{}{}", base_url, CHECKPOINT_LATEST_PATH))
                .send()
                .await
                .expect("latest request");
            (latest_resp.status(), status)
        });
        assert!(!status_json.ready);
        assert_eq!(status_code, reqwest::StatusCode::SERVICE_UNAVAILABLE);

        runtime
            .block_on(server_handle.shutdown())
            .expect("graceful shutdown");
    }

    #[test]
    fn test_bootstrap_recovers_journal_even_without_url() {
        let era_epoch_count = 20;
        let runtime = TokioRuntime::new().expect("tokio runtime");
        let conf = make_test_conf(era_epoch_count);
        let vc = make_test_verification_config(&conf);
        let pow = make_test_pow();

        let dir = TempDir::new();
        let dm = make_data_man(dir.path());
        let fake_era = H256::from_low_u64_be(0xabcd);
        let fake_boundary = H256::from_low_u64_be(0x1234);
        dm.insert_local_block_info(
            &fake_boundary,
            LocalBlockInfo::new(BlockStatus::Valid, 1, 0),
        );
        let journal_json = serde_json::json!({
            "era_pivot_hash": fake_era,
            "boundary_hashes": [fake_boundary],
            "epochs": [era_epoch_count],
        });
        dm.db_manager
            .insert_checkpoint_sync_in_progress_to_db(
                serde_json::to_vec(&journal_json).unwrap(),
            )
            .unwrap();
        assert!(dm.has_incomplete_checkpoint_bootstrap().unwrap());

        assert!(!bootstrap_from_checkpoint_sync_url(
            &runtime,
            &dm,
            &conf,
            NodeType::Full,
            &vc,
            &pow,
        )
        .expect("recover without url"));
        assert!(!dm.has_incomplete_checkpoint_bootstrap().unwrap());
        assert!(dm.local_block_info_by_hash(&fake_boundary).is_none());
    }

    #[test]
    fn test_server_withholds_ready_until_stable_state_root_available() {
        let era_epoch_count = 20;
        let runtime = TokioRuntime::new().expect("tokio runtime");
        let base_conf = make_test_conf(era_epoch_count);
        let vc = make_test_verification_config(&base_conf);
        let pow = make_test_pow();
        let pow_cfg = make_test_pow_config();

        let src_dir = TempDir::new();
        let src_dm = make_data_man(src_dir.path());
        let (_, stable_hash) = anchor_sample_source_without_state_root(
            &src_dm,
            era_epoch_count,
            &vc,
            &pow,
        );

        let state = CheckpointServerState {
            data_man: src_dm.clone(),
            pos_verifier: None,
            era_epoch_count,
            pow_config: pow_cfg,
            max_bundle_bytes: MAX_CHECKPOINT_BUNDLE_BYTES,
            auth_token: None,
            snapshot_cache: Arc::new(parking_lot::RwLock::new(None)),
            snapshot_build_lock: Arc::new(tokio::sync::Mutex::new(())),
            in_flight_requests: Arc::new(tokio::sync::Semaphore::new(4)),
            blocking_permits: Arc::new(tokio::sync::Semaphore::new(1)),
            active_builds: Arc::new(parking_lot::Mutex::new(Vec::new())),
            shutdown_cancel: Arc::new(AtomicBool::new(false)),
        };
        let router = Router::new()
            .route(CHECKPOINT_STATUS_PATH, get(handle_status))
            .route(CHECKPOINT_LATEST_PATH, get(handle_latest))
            .with_state(state.clone());

        let (addr, server_handle) = runtime.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let addr = listener.local_addr().expect("addr");
            let handle = tokio::spawn(async move {
                let _ = axum::serve(listener, router).await;
            });
            (addr, handle)
        });
        let http_client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("http client");
        let status_url = format!("http://{}{}", addr, CHECKPOINT_STATUS_PATH);
        let latest_url = format!("http://{}{}", addr, CHECKPOINT_LATEST_PATH);

        // Without execution commitment, /status must not advertise ready or a
        // commitment, and /latest must return 503.
        let (s1, l1_code): (CheckpointStatus, reqwest::StatusCode) = runtime
            .block_on(async {
                let s: CheckpointStatus = http_client
                    .get(&status_url)
                    .send()
                    .await
                    .expect("s1")
                    .json()
                    .await
                    .expect("s1 json");
                let l = http_client.get(&latest_url).send().await.expect("l1");
                (s, l.status())
            });
        assert!(!s1.ready);
        assert_eq!(s1.checkpoint_commitment, None);
        assert_eq!(l1_code, reqwest::StatusCode::SERVICE_UNAVAILABLE);

        // Once execution commitment is available, /status and /latest agree on
        // the exact same stable_state_root and checkpoint_commitment.
        src_dm.insert_epoch_execution_commitment(
            stable_hash,
            src_dm.true_genesis_state_root(),
            H256::zero(),
            H256::zero(),
        );
        let (s2, b2): (CheckpointStatus, EraCheckpointBundle) = runtime
            .block_on(async {
                let s: CheckpointStatus = http_client
                    .get(&status_url)
                    .send()
                    .await
                    .expect("s2")
                    .json()
                    .await
                    .expect("s2 json");
                let resp = http_client.get(&latest_url).send().await.expect("b2");
                assert_eq!(resp.status(), reqwest::StatusCode::OK);
                let b: EraCheckpointBundle = resp.json().await.expect("b2 json");
                (s, b)
            });
        assert!(s2.ready);
        assert!(s2.stable_state_root.is_some());
        assert_eq!(s2.stable_state_root, b2.stable_state_root);
        assert_eq!(s2.checkpoint_commitment, Some(b2.checkpoint_commitment));
        server_handle.abort();
    }

    #[test]
    fn test_fetch_checkpoint_bundle_redirect_origin_policy() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let runtime = TokioRuntime::new().expect("tokio runtime");

        // 1. Cross-origin HTTPS redirect is rejected.
        let https_router = Router::new().route(
            CHECKPOINT_LATEST_PATH,
            get(|| async {
                (
                    StatusCode::FOUND,
                    [(
                        header::LOCATION,
                        "https://other.example.com/v1/checkpoint/latest",
                    )],
                    "",
                )
            }),
        );
        let (https_addr, https_handle) = runtime.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let addr = listener.local_addr().expect("addr");
            let handle = tokio::spawn(async move {
                let _ = axum::serve(listener, https_router).await;
            });
            (addr, handle)
        });
        let err = runtime
            .block_on(fetch_checkpoint_bundle(
                &format!("http://{}", https_addr),
                Duration::from_secs(5),
            ))
            .unwrap_err();
        assert!(
            err.contains("redirect"),
            "expected cross-origin HTTPS redirect rejection, got: {}",
            err
        );
        https_handle.abort();

        // 2. Cross-origin loopback HTTP redirect (different port) is rejected.
        let other_port_router = Router::new().route(
            CHECKPOINT_LATEST_PATH,
            get(|| async { (StatusCode::OK, "should-not-hit") }),
        );
        let (other_addr, other_handle) = runtime.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let addr = listener.local_addr().expect("addr");
            let handle = tokio::spawn(async move {
                let _ = axum::serve(listener, other_port_router).await;
            });
            (addr, handle)
        });
        let target_url =
            format!("http://{}{}", other_addr, CHECKPOINT_LATEST_PATH);
        let cross_http_router = Router::new().route(
            CHECKPOINT_LATEST_PATH,
            get(move || {
                let target_url = target_url.clone();
                async move {
                    (StatusCode::FOUND, [(header::LOCATION, target_url)], "")
                }
            }),
        );
        let (cross_addr, cross_handle) = runtime.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let addr = listener.local_addr().expect("addr");
            let handle = tokio::spawn(async move {
                let _ = axum::serve(listener, cross_http_router).await;
            });
            (addr, handle)
        });
        let err = runtime
            .block_on(fetch_checkpoint_bundle(
                &format!("http://{}", cross_addr),
                Duration::from_secs(5),
            ))
            .unwrap_err();
        assert!(
            err.contains("redirect"),
            "expected cross-origin HTTP redirect rejection, got: {}",
            err
        );
        cross_handle.abort();
        other_handle.abort();

        // 3. Same-origin redirect is followed.
        let hit = Arc::new(AtomicBool::new(false));
        let hit_clone = hit.clone();
        let same_origin_router = Router::new()
            .route(
                CHECKPOINT_LATEST_PATH,
                get(|| async {
                    (StatusCode::FOUND, [(header::LOCATION, "/redirected")], "")
                }),
            )
            .route(
                "/redirected",
                get(move || {
                    let hit_clone = hit_clone.clone();
                    async move {
                        hit_clone.store(true, Ordering::SeqCst);
                        (StatusCode::SERVICE_UNAVAILABLE, "followed")
                    }
                }),
            );
        let (same_addr, same_handle) = runtime.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let addr = listener.local_addr().expect("addr");
            let handle = tokio::spawn(async move {
                let _ = axum::serve(listener, same_origin_router).await;
            });
            (addr, handle)
        });
        let err = runtime
            .block_on(fetch_checkpoint_bundle(
                &format!("http://{}", same_addr),
                Duration::from_secs(5),
            ))
            .unwrap_err();
        assert!(hit.load(Ordering::SeqCst), "same-origin redirect must be followed");
        assert!(
            !err.contains("redirect"),
            "same-origin redirect must not be rejected by policy, got: {}",
            err
        );
        same_handle.abort();
    }

    #[test]
    fn test_drop_server_handle_in_runtime_drains_inflight_request() {
        let runtime = TokioRuntime::new().expect("tokio runtime");
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let resource = Arc::new(());
        let resource_weak = Arc::downgrade(&resource);

        let entered_req = entered.clone();
        let release_req = release.clone();
        let router = Router::new().route(
            "/slow",
            get(move || {
                let entered_req = entered_req.clone();
                let release_req = release_req.clone();
                let _keep_alive = resource.clone();
                async move {
                    entered_req.notify_one();
                    release_req.notified().await;
                    (StatusCode::OK, "drained")
                }
            }),
        );

        runtime.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let local_addr = listener.local_addr().expect("addr");
            let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
            let runtime_handle = tokio::runtime::Handle::current();
            let join_handle = tokio::spawn(async move {
                axum::serve(listener, router)
                    .with_graceful_shutdown(async move {
                        let _ = shutdown_rx.await;
                    })
                    .await
                    .map_err(|e| e.to_string())
            });
            let handle = CheckpointSyncServerHandle {
                local_addr,
                runtime_handle,
                shutdown_timeout: SERVER_SHUTDOWN_TIMEOUT,
                shutdown_cancel: Arc::new(AtomicBool::new(false)),
                shutdown_tx: Some(shutdown_tx),
                join_handle: Some(join_handle),
            };

            let client = reqwest::Client::builder()
                .no_proxy()
                .build()
                .expect("client");
            let url = format!("http://{}/slow", local_addr);
            let req_task = tokio::spawn(async move {
                let resp = client.get(url).send().await.expect("send slow req");
                let status = resp.status();
                let body = resp.text().await.expect("read body");
                (status, body)
            });

            // Wait until the server handler has actually entered.
            entered.notified().await;
            // Drop handle while inside the Tokio runtime: must gracefully drain,
            // NOT abort the in-flight request.
            drop(handle);
            tokio::time::sleep(Duration::from_millis(50)).await;
            release.notify_one();

            let (status, body) = req_task.await.expect("req task join");
            assert_eq!(status, reqwest::StatusCode::OK);
            assert_eq!(body, "drained");

            // Wait for the server task to finish and release captured resources.
            let deadline = Instant::now() + Duration::from_secs(2);
            while resource_weak.upgrade().is_some()
                && Instant::now() < deadline
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(
                resource_weak.upgrade().is_none(),
                "server task should exit and release captured Arc after drain"
            );
        });
    }

    #[test]
    fn test_pending_pos_decision_returns_uncached_unavailable_status() {
        use cfxcore::consensus::pos_handler::{PosConfiguration, PosVerifier};
        use diem_config::keys::ConfigKey;
        use diem_crypto::Uniform;
        use diem_types::validator_config::{
            ConsensusPrivateKey, ConsensusVRFPrivateKey,
        };
        use rand_08::{prelude::StdRng, SeedableRng};

        let era_epoch_count = 20u64;
        let base_conf = make_test_conf(era_epoch_count);
        let vc = make_test_verification_config(&base_conf);
        let pow = make_test_pow();
        let pow_cfg = make_test_pow_config();

        let dir = TempDir::new();
        let dm = make_data_man(dir.path());
        let genesis_hash = dm.true_genesis.hash();

        let mut parent = genesis_hash;
        for height in 1..era_epoch_count {
            let (hash, block) =
                mine_sample_block(&pow, &vc, parent, height, height * 1000);
            dm.insert_block_header(
                hash,
                Arc::new(block.block_header.clone()),
                true,
            );
            dm.insert_local_block_info(
                &hash,
                LocalBlockInfo::new(
                    BlockStatus::Valid,
                    height,
                    dm.get_instance_id(),
                ),
            );
            dm.insert_executed_epoch_set_hashes_to_db(height, &vec![hash]);
            parent = hash;
        }

        // Era genesis carries a PoS reference whose pivot decision is NOT yet
        // committed in `PosVerifier`.
        let mut nonce = era_epoch_count * 1000;
        let (era_hash, era_block) = loop {
            let mut header = primitives::BlockHeaderBuilder::new()
                .with_parent_hash(parent)
                .with_height(era_epoch_count)
                .with_gas_limit(cfx_parameters::consensus::GENESIS_GAS_LIMIT.into())
                .with_nonce(nonce.into())
                .with_difficulty(10.into())
                .with_pos_reference(Some(H256::repeat_byte(0x77)))
                .build();
            header.pow_hash = None;
            if vc.verify_pow(&pow, &mut header).is_ok() {
                header.compute_hash();
                let h = header.hash();
                break (
                    h,
                    primitives::Block::new(header, vec![]),
                );
            }
            nonce += 1;
        };
        dm.insert_block_header(
            era_hash,
            Arc::new(era_block.block_header.clone()),
            true,
        );
        dm.insert_local_block_info(
            &era_hash,
            LocalBlockInfo::new(
                BlockStatus::Valid,
                era_epoch_count,
                dm.get_instance_id(),
            ),
        );
        dm.insert_epoch_execution_context(
            era_hash,
            EpochExecutionContext {
                start_block_number: era_epoch_count,
            },
            true,
        );
        dm.insert_epoch_execution_commitment(
            era_hash,
            dm.true_genesis_state_root(),
            H256::zero(),
            H256::zero(),
        );
        dm.insert_executed_epoch_set_hashes_to_db(
            era_epoch_count,
            &vec![era_hash],
        );
        dm.set_cur_consensus_era_genesis_hash(&era_hash, &era_hash);

        let mut rng = StdRng::from_seed([0u8; 32]);
        let pos_verifier = PosVerifier::new(
            None,
            PosConfiguration {
                bls_key: ConfigKey::new(ConsensusPrivateKey::generate(&mut rng)),
                vrf_key: ConfigKey::new(ConsensusVRFPrivateKey::generate(
                    &mut rng,
                )),
                diem_conf_path: Default::default(),
                protocol_conf: Default::default(),
                pos_initial_nodes_path: String::new(),
                vrf_proposal_threshold: Default::default(),
                pos_state_config: Default::default(),
            },
            1,
        );

        match extract_and_serialize_latest_bundle(
            &dm,
            Some(&pos_verifier),
            era_epoch_count,
            &pow_cfg,
            MAX_CHECKPOINT_BUNDLE_BYTES,
        ) {
            Err(BundleBuildError::Transient(msg)) => {
                assert!(
                    msg.contains("PoS pivot decision"),
                    "expected pending PoS decision error, got: {}",
                    msg
                );
            }
            Ok(_) => panic!("expected pending PoS decision Transient error"),
            Err(BundleBuildError::Oversized { err: msg, .. }) => {
                panic!("expected Transient error, got Oversized: {}", msg)
            }
            Err(BundleBuildError::ExtractFailed(msg)) => {
                panic!("expected Transient error, got ExtractFailed: {}", msg)
            }
            Err(BundleBuildError::Cancelled) => {
                panic!("expected Transient error, got Cancelled")
            }
        }

        let (status, cacheable) = build_checkpoint_status_with_limit(
            &dm,
            Some(&pos_verifier),
            era_epoch_count,
            &pow_cfg,
            MAX_CHECKPOINT_BUNDLE_BYTES,
        );
        assert!(!cacheable);
        assert!(!status.ready);
        assert_eq!(status.checkpoint_commitment, None);
    }

    #[test]
    fn test_cache_hit_does_not_block_on_exhausted_blocking_permits() {
        let era_epoch_count = 20u64;
        let runtime = TokioRuntime::new().expect("tokio runtime");
        let base_conf = make_test_conf(era_epoch_count);
        let vc = make_test_verification_config(&base_conf);
        let pow = make_test_pow();
        let pow_cfg = make_test_pow_config();

        let src_dir = TempDir::new();
        let src_dm = make_data_man(src_dir.path());
        let (era_hash, stable_hash) =
            anchor_sample_source(&src_dm, era_epoch_count, &vc, &pow);
        let status = CheckpointStatus::from_data_manager(
            &src_dm,
            era_epoch_count,
            &pow_cfg,
            None,
        );
        assert!(status.ready);

        // Pre-populate shared snapshot cache and leave zero blocking permits
        // while holding the single-flight build lock.
        let state = CheckpointServerState {
            data_man: src_dm,
            pos_verifier: None,
            era_epoch_count,
            pow_config: pow_cfg,
            max_bundle_bytes: MAX_CHECKPOINT_BUNDLE_BYTES,
            auth_token: None,
            snapshot_cache: Arc::new(parking_lot::RwLock::new(Some(
                CachedSnapshotEntry::Ready(CachedSnapshot {
                    era_pivot_hash: era_hash,
                    stable_hash,
                    status,
                    payload: Bytes::from_static(b"{\"cached\":true}"),
                }),
            ))),
            snapshot_build_lock: Arc::new(tokio::sync::Mutex::new(())),
            in_flight_requests: Arc::new(tokio::sync::Semaphore::new(4)),
            blocking_permits: Arc::new(tokio::sync::Semaphore::new(0)),
            active_builds: Arc::new(parking_lot::Mutex::new(Vec::new())),
            shutdown_cancel: Arc::new(AtomicBool::new(false)),
        };

        let router = Router::new()
            .route(CHECKPOINT_LATEST_PATH, get(handle_latest))
            .route(CHECKPOINT_STATUS_PATH, get(handle_status))
            .with_state(state.clone());

        runtime.block_on(async {
            let _held_snapshot_build = state.snapshot_build_lock.lock().await;

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let addr = listener.local_addr().expect("addr");
            let server_handle = tokio::spawn(async move {
                let _ = axum::serve(listener, router).await;
            });

            let http_client = reqwest::Client::builder()
                .no_proxy()
                .build()
                .expect("http client");

            let (latest_res, status_res) = tokio::time::timeout(
                Duration::from_secs(1),
                async {
                    let l = http_client
                        .get(format!("http://{}{}", addr, CHECKPOINT_LATEST_PATH))
                        .send()
                        .await
                        .expect("latest req");
                    let s = http_client
                        .get(format!("http://{}{}", addr, CHECKPOINT_STATUS_PATH))
                        .send()
                        .await
                        .expect("status req");
                    (l, s)
                },
            )
            .await
            .expect("cache hits must not block on build lock or blocking_permits");

            assert_eq!(latest_res.status(), reqwest::StatusCode::OK);
            assert_eq!(
                latest_res.bytes().await.unwrap().as_ref(),
                b"{\"cached\":true}"
            );
            assert_eq!(status_res.status(), reqwest::StatusCode::OK);
            server_handle.abort();
        });
    }

    #[test]
    fn test_checkpoint_server_rejects_oversized_bundle_and_marks_status_not_ready()
    {
        let era_epoch_count = 20u64;
        let base_conf = make_test_conf(era_epoch_count);
        let vc = make_test_verification_config(&base_conf);
        let pow = make_test_pow();
        let pow_cfg = make_test_pow_config();
        let src_dir = TempDir::new();
        let src_dm = make_data_man(src_dir.path());
        anchor_sample_source(&src_dm, era_epoch_count, &vc, &pow);
        let runtime = TokioRuntime::new().expect("tokio runtime");
        let router = build_checkpoint_sync_router_with_options(
            src_dm,
            None,
            era_epoch_count,
            pow_cfg,
            128,
            None,
        );

        runtime.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let addr = listener.local_addr().expect("addr");
            let server_handle = tokio::spawn(async move {
                let _ = axum::serve(listener, router).await;
            });

            let http_client = reqwest::Client::builder()
                .no_proxy()
                .build()
                .expect("http client");

            let status_res = http_client
                .get(format!("http://{}{}", addr, CHECKPOINT_STATUS_PATH))
                .send()
                .await
                .expect("status req");
            assert_eq!(status_res.status(), reqwest::StatusCode::OK);
            let status: CheckpointStatus =
                status_res.json().await.expect("parse status");
            assert!(!status.ready);
            assert_eq!(status.checkpoint_commitment, None);

            let latest_res = http_client
                .get(format!("http://{}{}", addr, CHECKPOINT_LATEST_PATH))
                .send()
                .await
                .expect("latest req");
            assert_eq!(
                latest_res.status(),
                reqwest::StatusCode::SERVICE_UNAVAILABLE
            );
            let body = latest_res.text().await.expect("latest body");
            assert!(
                body.contains("exceeds maximum allowed size"),
                "unexpected body: {}",
                body
            );

            server_handle.abort();
        });
    }

    #[test]
    fn test_fetch_checkpoint_bundle_omits_error_response_body() {
        let runtime = TokioRuntime::new().expect("tokio runtime");
        let secret = "super-secret-proxy-echo-token-987654";
        let router = Router::new().route(
            CHECKPOINT_LATEST_PATH,
            get(move || async move {
                (
                    StatusCode::BAD_REQUEST,
                    format!("upstream rejected URI containing {}", secret),
                )
            }),
        );
        let (addr, server_handle) = runtime.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let addr = listener.local_addr().expect("addr");
            let handle = tokio::spawn(async move {
                let _ = axum::serve(listener, router).await;
            });
            (addr, handle)
        });
        let url = format!("http://{}{}", addr, CHECKPOINT_LATEST_PATH);
        let err = runtime
            .block_on(fetch_checkpoint_bundle(&url, Duration::from_secs(5)))
            .expect_err("non-2xx response must return error");
        assert!(
            err.contains("HTTP 400"),
            "expected HTTP status in error: {}",
            err
        );
        assert!(
            !err.contains(secret),
            "error leaked echoed secret from response body: {}",
            err
        );
        server_handle.abort();
    }

    #[test]
    fn test_in_flight_permit_held_during_active_download_and_released_on_cancel()
    {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let era_epoch_count = 20u64;
        let runtime = TokioRuntime::new().expect("tokio runtime");
        let base_conf = make_test_conf(era_epoch_count);
        let vc = make_test_verification_config(&base_conf);
        let pow = make_test_pow();
        let pow_cfg = make_test_pow_config();

        let src_dir = TempDir::new();
        let src_dm = make_data_man(src_dir.path());
        let (era_hash, stable_hash) =
            anchor_sample_source(&src_dm, era_epoch_count, &vc, &pow);
        let status = CheckpointStatus::from_data_manager(
            &src_dm,
            era_epoch_count,
            &pow_cfg,
            None,
        );
        let large_payload = Bytes::from(vec![b'x'; 8 * 1024 * 1024]);
        let state = CheckpointServerState {
            data_man: src_dm,
            pos_verifier: None,
            era_epoch_count,
            pow_config: pow_cfg,
            max_bundle_bytes: MAX_CHECKPOINT_BUNDLE_BYTES,
            auth_token: None,
            snapshot_cache: Arc::new(parking_lot::RwLock::new(Some(
                CachedSnapshotEntry::Ready(CachedSnapshot {
                    era_pivot_hash: era_hash,
                    stable_hash,
                    status,
                    payload: large_payload,
                }),
            ))),
            snapshot_build_lock: Arc::new(tokio::sync::Mutex::new(())),
            in_flight_requests: Arc::new(tokio::sync::Semaphore::new(1)),
            blocking_permits: Arc::new(tokio::sync::Semaphore::new(0)),
            active_builds: Arc::new(parking_lot::Mutex::new(Vec::new())),
            shutdown_cancel: Arc::new(AtomicBool::new(false)),
        };
        let router = Router::new()
            .route(CHECKPOINT_LATEST_PATH, get(handle_latest))
            .with_state(state);

        runtime.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let addr = listener.local_addr().expect("addr");
            let server_handle = tokio::spawn(async move {
                let _ = axum::serve(listener, router).await;
            });

            // Open raw stream, send request, and read headers only without
            // draining the 8 MiB body.
            let mut stream = tokio::net::TcpStream::connect(addr)
                .await
                .expect("connect");
            stream
                .write_all(
                    format!(
                        "GET {} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
                        CHECKPOINT_LATEST_PATH
                    )
                    .as_bytes(),
                )
                .await
                .expect("write req");
            let mut reader = BufReader::new(stream);
            let mut status_line = String::new();
            reader
                .read_line(&mut status_line)
                .await
                .expect("read status line");
            assert!(
                status_line.contains("200 OK"),
                "expected 200 OK, got {}",
                status_line
            );
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).await.expect("read header");
                if line == "\r\n" || line.is_empty() {
                    break;
                }
            }

            let http_client = reqwest::Client::builder()
                .no_proxy()
                .build()
                .expect("http client");
            let latest_url =
                format!("http://{}{}", addr, CHECKPOINT_LATEST_PATH);

            // While the first download is still open, the second request must
            // receive 429 Too Many Requests.
            let r_busy = http_client
                .get(&latest_url)
                .send()
                .await
                .expect("busy request");
            assert_eq!(r_busy.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);

            // Disconnect the first client and verify the permit is released.
            drop(reader);
            let mut released = false;
            for _ in 0..40 {
                let resp = http_client
                    .get(&latest_url)
                    .send()
                    .await
                    .expect("retry request");
                if resp.status() == reqwest::StatusCode::OK {
                    released = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert!(
                released,
                "in-flight permit was not released after client disconnect"
            );

            server_handle.abort();
        });
    }

    #[test]
    fn test_json_decode_error_omits_untrusted_values() {
        let runtime = TokioRuntime::new().expect("tokio runtime");
        let secret_token = "UNTRUSTED_SECRET_PAYLOAD_98765";
        let router = Router::new().route(
            CHECKPOINT_LATEST_PATH,
            get(move || async move {
                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "application/json")],
                    format!("{{\"version\":\"{}\"}}", secret_token),
                )
            }),
        );
        let (addr, server_handle) = runtime.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let addr = listener.local_addr().expect("addr");
            let handle = tokio::spawn(async move {
                let _ = axum::serve(listener, router).await;
            });
            (addr, handle)
        });
        let err = runtime
            .block_on(fetch_checkpoint_bundle(
                &format!("http://{}{}", addr, CHECKPOINT_LATEST_PATH),
                Duration::from_secs(5),
            ))
            .expect_err("invalid JSON should fail");
        server_handle.abort();
        assert!(
            !err.contains(secret_token),
            "error leaked untrusted JSON payload: {}",
            err
        );
        assert!(err.contains("line 1 column"), "unexpected error: {}", err);
    }

    #[test]
    fn test_oversized_bundle_failure_is_cached() {
        let era_epoch_count = 20;
        let runtime = TokioRuntime::new().expect("tokio runtime");
        let base_conf = make_test_conf(era_epoch_count);
        let vc = make_test_verification_config(&base_conf);
        let pow = make_test_pow();

        let src_dir = TempDir::new();
        let src_dm = make_data_man(src_dir.path());
        let (era_hash, stable_hash) =
            anchor_sample_source(&src_dm, era_epoch_count, &vc, &pow);
        let pow_cfg = make_test_pow_config();

        let state = CheckpointServerState {
            data_man: src_dm,
            pos_verifier: None,
            era_epoch_count,
            pow_config: pow_cfg,
            max_bundle_bytes: 16,
            auth_token: None,
            snapshot_cache: Arc::new(parking_lot::RwLock::new(None)),
            snapshot_build_lock: Arc::new(tokio::sync::Mutex::new(())),
            in_flight_requests: Arc::new(tokio::sync::Semaphore::new(4)),
            blocking_permits: Arc::new(tokio::sync::Semaphore::new(1)),
            active_builds: Arc::new(parking_lot::Mutex::new(Vec::new())),
            shutdown_cancel: Arc::new(AtomicBool::new(false)),
        };

        runtime.block_on(async {
            let e1 = get_or_build_snapshot(&state).await;
            assert!(matches!(e1, Err(SnapshotFetchError::Unavailable(_, _))));
            match state.snapshot_cache.read().as_ref() {
                Some(CachedSnapshotEntry::Oversized {
                    era_pivot_hash,
                    stable_hash: cached_stable,
                    ..
                }) => {
                    assert_eq!(*era_pivot_hash, era_hash);
                    assert_eq!(*cached_stable, stable_hash);
                }
                _ => panic!("expected oversized failure to be cached as Oversized"),
            }

            // Even with zero blocking permits available, repeat callers hit
            // the cached oversized failure without re-extracting.
            let _held = state
                .blocking_permits
                .clone()
                .acquire_owned()
                .await
                .unwrap();
            let e2 = tokio::time::timeout(
                Duration::from_secs(1),
                get_or_build_snapshot(&state),
            )
            .await
            .expect(
                "second lookup should hit oversized cache without waiting on blocking_permits",
            );
            assert!(matches!(e2, Err(SnapshotFetchError::Unavailable(_, _))));
            assert!(matches!(
                state.snapshot_cache.read().as_ref(),
                Some(CachedSnapshotEntry::Oversized {
                    era_pivot_hash,
                    stable_hash: cached_stable,
                    ..
                }) if *era_pivot_hash == era_hash && *cached_stable == stable_hash
            ));
        });
    }

    #[test]
    fn test_extract_failure_is_cached_while_readiness_stays_uncached() {
        let era_epoch_count = 20;
        let runtime = TokioRuntime::new().expect("tokio runtime");
        let base_conf = make_test_conf(era_epoch_count);
        let vc = make_test_verification_config(&base_conf);
        let pow = make_test_pow();

        let src_dir = TempDir::new();
        let src_dm = make_data_man(src_dir.path());
        let (era_hash, stable_hash) =
            anchor_sample_source(&src_dm, era_epoch_count, &vc, &pow);
        // Break extraction while keeping `stable_commitment` intact so the
        // failure comes from `ExtractCheckpointError::Failed`.
        src_dm
            .db_manager
            .remove_all_epoch_set_hashes_from_db(era_epoch_count);
        let pow_cfg = make_test_pow_config();

        let state = CheckpointServerState {
            data_man: src_dm,
            pos_verifier: None,
            era_epoch_count,
            pow_config: pow_cfg,
            max_bundle_bytes: MAX_CHECKPOINT_BUNDLE_BYTES,
            auth_token: None,
            snapshot_cache: Arc::new(parking_lot::RwLock::new(None)),
            snapshot_build_lock: Arc::new(tokio::sync::Mutex::new(())),
            in_flight_requests: Arc::new(tokio::sync::Semaphore::new(4)),
            blocking_permits: Arc::new(tokio::sync::Semaphore::new(1)),
            active_builds: Arc::new(parking_lot::Mutex::new(Vec::new())),
            shutdown_cancel: Arc::new(AtomicBool::new(false)),
        };

        runtime.block_on(async {
            let e1 = get_or_build_snapshot(&state).await;
            assert!(matches!(e1, Err(SnapshotFetchError::Unavailable(_, _))));
            let cached_time = match state.snapshot_cache.read().as_ref() {
                Some(CachedSnapshotEntry::Failed {
                    era_pivot_hash,
                    stable_hash: cached_stable,
                    fetched_at,
                    ..
                }) => {
                    assert_eq!(*era_pivot_hash, era_hash);
                    assert_eq!(*cached_stable, stable_hash);
                    *fetched_at
                }
                _ => panic!("expected extraction failure to be cached"),
            };

            let _held = state
                .blocking_permits
                .clone()
                .acquire_owned()
                .await
                .unwrap();
            let e2 = tokio::time::timeout(
                Duration::from_secs(1),
                get_or_build_snapshot(&state),
            )
            .await
            .expect(
                "second lookup should hit failure cache without waiting on blocking_permits",
            );
            assert!(matches!(e2, Err(SnapshotFetchError::Unavailable(_, _))));
            match state.snapshot_cache.read().as_ref() {
                Some(CachedSnapshotEntry::Failed { fetched_at, .. }) => {
                    assert_eq!(*fetched_at, cached_time);
                }
                _ => panic!("expected cached failure entry"),
            }
        });

        // Cheap readiness failure (missing stable commitment) must NOT populate
        // the cache.
        let unready_dir = TempDir::new();
        let unready_dm = make_data_man(unready_dir.path());
        let unready_state = CheckpointServerState {
            data_man: unready_dm,
            pos_verifier: None,
            era_epoch_count,
            pow_config: make_test_pow_config(),
            max_bundle_bytes: MAX_CHECKPOINT_BUNDLE_BYTES,
            auth_token: None,
            snapshot_cache: Arc::new(parking_lot::RwLock::new(None)),
            snapshot_build_lock: Arc::new(tokio::sync::Mutex::new(())),
            in_flight_requests: Arc::new(tokio::sync::Semaphore::new(4)),
            blocking_permits: Arc::new(tokio::sync::Semaphore::new(1)),
            active_builds: Arc::new(parking_lot::Mutex::new(Vec::new())),
            shutdown_cancel: Arc::new(AtomicBool::new(false)),
        };
        runtime.block_on(async {
            let e = get_or_build_snapshot(&unready_state).await;
            assert!(matches!(e, Err(SnapshotFetchError::Unavailable(_, _))));
            assert!(unready_state.snapshot_cache.read().is_none());
        });
    }

    #[test]
    fn test_server_shutdown_bounds_stalled_connection() {
        use tokio::io::AsyncWriteExt;
        let era_epoch_count = 20;
        let runtime = TokioRuntime::new().expect("tokio runtime");
        let src_dir = TempDir::new();
        let src_dm = make_data_man(src_dir.path());
        let pow_cfg = make_test_pow_config();

        runtime.block_on(async {
            let server_handle =
                start_checkpoint_sync_server_with_options(
                    "127.0.0.1:0",
                    None,
                    src_dm,
                    None,
                    era_epoch_count,
                    pow_cfg,
                    Duration::from_millis(200),
                    HEADER_READ_TIMEOUT,
                    MAX_CONNECTION_DURATION,
                    MAX_CONCURRENT_CONNECTIONS,
                )
                .await
                .expect("start server");
            let addr = server_handle.local_addr();

            // Open a TCP connection and send a partial HTTP request without
            // finishing headers or closing the socket.
            let mut stalled = tokio::net::TcpStream::connect(addr)
                .await
                .expect("connect");
            stalled
                .write_all(b"GET /v1/checkpoint/status HTTP/1.1\r\n")
                .await
                .expect("partial write");

            let start = Instant::now();
            server_handle.shutdown().await.expect("shutdown completes");
            let elapsed = start.elapsed();
            assert!(
                elapsed < Duration::from_secs(2),
                "shutdown hung on stalled connection: {:?}",
                elapsed
            );
            drop(stalled);
        });
    }

    #[test]
    fn test_server_bearer_auth_and_client_fetch() {
        let era_epoch_count = 20;
        let runtime = TokioRuntime::new().expect("tokio runtime");
        let base_conf = make_test_conf(era_epoch_count);
        let vc = make_test_verification_config(&base_conf);
        let pow = make_test_pow();
        let pow_cfg = make_test_pow_config();

        let src_dir = TempDir::new();
        let src_dm = make_data_man(src_dir.path());
        let (era_hash, stable_hash) =
            anchor_sample_source(&src_dm, era_epoch_count, &vc, &pow);
        let token = "valid-checkpoint-bearer-token-0123";

        // Too-short auth token is rejected without echoing the secret.
        let short_err = runtime
            .block_on(start_checkpoint_sync_server(
                "127.0.0.1:0",
                Some("short-secret".into()),
                src_dm.clone(),
                None,
                era_epoch_count,
                pow_cfg.clone(),
            ))
            .err()
            .expect("short token must fail");
        assert!(!short_err.contains("short-secret"));

        // Non-ASCII auth token is rejected on both server and client.
        let non_ascii = "valid-prefix-non-ascii-\u{00e9}-012345";
        assert!(validate_auth_token(non_ascii).is_err());
        let client_non_ascii_err = runtime
            .block_on(fetch_checkpoint_bundle_with_auth(
                "http://127.0.0.1:1/v1/checkpoint/latest",
                Duration::from_secs(1),
                Some(non_ascii),
            ))
            .err()
            .expect("client must reject non-ASCII token");
        assert!(!client_non_ascii_err.contains(non_ascii));

        let server_handle = runtime
            .block_on(start_checkpoint_sync_server(
                "127.0.0.1:0",
                Some(token.into()),
                src_dm,
                None,
                era_epoch_count,
                pow_cfg,
            ))
            .expect("start authenticated server");
        let base_url = format!("http://{}", server_handle.local_addr());

        let http_client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("http client");

        // Missing or wrong token returns 401 with WWW-Authenticate: Bearer.
        runtime.block_on(async {
            for path in [CHECKPOINT_STATUS_PATH, CHECKPOINT_LATEST_PATH] {
                let r1 = http_client
                    .get(format!("{}{}", base_url, path))
                    .send()
                    .await
                    .expect("unauth request");
                assert_eq!(r1.status(), reqwest::StatusCode::UNAUTHORIZED);
                assert_eq!(
                    r1.headers()
                        .get(header::WWW_AUTHENTICATE)
                        .and_then(|v| v.to_str().ok()),
                    Some("Bearer")
                );

                let r2 = http_client
                    .get(format!("{}{}", base_url, path))
                    .bearer_auth("wrong-checkpoint-bearer-token-9999")
                    .send()
                    .await
                    .expect("wrong token request");
                assert_eq!(r2.status(), reqwest::StatusCode::UNAUTHORIZED);

                // Wrong scheme must fail.
                let r_basic = http_client
                    .get(format!("{}{}", base_url, path))
                    .header(header::AUTHORIZATION, format!("Basic {}", token))
                    .send()
                    .await
                    .expect("basic scheme request");
                assert_eq!(r_basic.status(), reqwest::StatusCode::UNAUTHORIZED);

                // Direct check confirms `authorize_request` keeps the token
                // comparison byte-exact (no trailing-space trimming; note that
                // HTTP wire parsing strips optional trailing whitespace per RFC).
                let mut trailing_headers = HeaderMap::new();
                trailing_headers.insert(
                    header::AUTHORIZATION,
                    header::HeaderValue::from_str(&format!("Bearer {} ", token))
                        .unwrap(),
                );
                assert!(!authorize_request(
                    &trailing_headers,
                    Some(token.as_bytes()),
                ));

                // Case-insensitive Bearer scheme and multiple separating spaces
                // must succeed.
                let r_lower = http_client
                    .get(format!("{}{}", base_url, path))
                    .header(header::AUTHORIZATION, format!("bearer {}", token))
                    .send()
                    .await
                    .expect("lowercase bearer request");
                assert_eq!(r_lower.status(), reqwest::StatusCode::OK);

                let r_multi = http_client
                    .get(format!("{}{}", base_url, path))
                    .header(
                        header::AUTHORIZATION,
                        format!("BEARER   {}", token),
                    )
                    .send()
                    .await
                    .expect("multi-space uppercase bearer request");
                assert_eq!(r_multi.status(), reqwest::StatusCode::OK);
            }
        });

        // Client helper with matching token succeeds.
        let bundle = runtime
            .block_on(fetch_checkpoint_bundle_with_auth(
                &base_url,
                Duration::from_secs(5),
                Some(token),
            ))
            .expect("authenticated fetch succeeds");
        assert_eq!(bundle.era_pivot_hash, era_hash);
        assert_eq!(bundle.stable_hash, stable_hash);
        assert!(bundle.stable_state_root.is_some());
    }

    #[test]
    fn test_server_header_read_timeout_and_connection_cap() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let era_epoch_count = 20;
        let runtime = TokioRuntime::new().expect("tokio runtime");
        let src_dir = TempDir::new();
        let src_dm = make_data_man(src_dir.path());
        let pow_cfg = make_test_pow_config();

        runtime.block_on(async {
            // Sub-test 1: slowloris partial header times out quickly.
            let header_timeout_server =
                start_checkpoint_sync_server_with_options(
                    "127.0.0.1:0",
                    None,
                    src_dm.clone(),
                    None,
                    era_epoch_count,
                    pow_cfg.clone(),
                    Duration::from_millis(300),
                    Duration::from_millis(150),
                    Duration::from_secs(5),
                    2,
                )
                .await
                .expect("start header-timeout server");
            let addr = header_timeout_server.local_addr();

            let mut slow = tokio::net::TcpStream::connect(addr)
                .await
                .expect("connect slow");
            slow.write_all(b"GET /v1/checkpoint/status HTTP/1.1\r\n")
                .await
                .expect("partial write");

            let mut buf = [0u8; 64];
            let read_res =
                tokio::time::timeout(Duration::from_secs(2), slow.read(&mut buf))
                    .await
                    .expect("slowloris connection must close before 2s");
            assert!(
                matches!(read_res, Ok(0) | Err(_)),
                "expected EOF or reset, got {:?}",
                read_res
            );
            header_timeout_server.shutdown().await.expect("shutdown");

            // Sub-test 2: with a long header timeout, filling the connection
            // cap (2) drops a 3rd complete HTTP request with EOF/reset and 0
            // response bytes.
            let cap_server = start_checkpoint_sync_server_with_options(
                "127.0.0.1:0",
                None,
                src_dm,
                None,
                era_epoch_count,
                pow_cfg,
                Duration::from_millis(300),
                Duration::from_secs(5),
                Duration::from_secs(5),
                2,
            )
            .await
            .expect("start cap server");
            let cap_addr = cap_server.local_addr();

            let c1 = tokio::net::TcpStream::connect(cap_addr)
                .await
                .expect("c1");
            let c2 = tokio::net::TcpStream::connect(cap_addr)
                .await
                .expect("c2");
            tokio::time::sleep(Duration::from_millis(30)).await;
            let mut c3 = tokio::net::TcpStream::connect(cap_addr)
                .await
                .expect("c3");
            let _ = c3
                .write_all(
                    b"GET /v1/checkpoint/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                )
                .await;
            let c3_res =
                tokio::time::timeout(Duration::from_millis(500), c3.read(&mut buf))
                    .await
                    .expect("excess connection must be closed immediately");
            assert!(
                matches!(c3_res, Ok(0) | Err(_)),
                "expected EOF or reset on excess connection, got {:?}",
                c3_res
            );
            drop((c1, c2, c3));

            cap_server.shutdown().await.expect("shutdown");
        });
    }

    #[test]
    fn test_drop_server_handle_on_current_thread_runtime_does_not_hang() {
        let era_epoch_count = 20;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("current_thread runtime");
        let src_dir = TempDir::new();
        let src_dm = make_data_man(src_dir.path());
        let pow_cfg = make_test_pow_config();

        let server_handle = runtime
            .block_on(start_checkpoint_sync_server(
                "127.0.0.1:0",
                None,
                src_dm,
                None,
                era_epoch_count,
                pow_cfg,
            ))
            .expect("start server");

        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            drop(server_handle);
            let _ = done_tx.send(());
        });
        done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("dropping server handle outside CurrentThread runtime must not hang");
    }

    #[test]
    fn test_load_auth_token_from_file_validation() {
        let dir = TempDir::new();
        let valid_path = dir.path().join("valid.token");
        fs::write(&valid_path, "super-secret-bearer-token-1234\r\n").unwrap();
        assert_eq!(
            load_auth_token_from_file(valid_path.to_str().unwrap()).unwrap(),
            "super-secret-bearer-token-1234"
        );

        let empty_path = dir.path().join("empty.token");
        fs::write(&empty_path, "\n").unwrap();
        assert!(load_auth_token_from_file(empty_path.to_str().unwrap()).is_err());

        let short_path = dir.path().join("short.token");
        fs::write(&short_path, "short-token\n").unwrap();
        let short_err = load_auth_token_from_file(short_path.to_str().unwrap())
            .unwrap_err();
        assert!(short_err.contains(&MIN_AUTH_TOKEN_LEN.to_string()));
        assert!(!short_err.contains("short-token"));

        let non_ascii_path = dir.path().join("non_ascii.token");
        fs::write(&non_ascii_path, "secret-token-\u{00e9}-0123456\n").unwrap();
        let err = load_auth_token_from_file(non_ascii_path.to_str().unwrap())
            .unwrap_err();
        assert!(!err.contains("secret-token"));

        let missing_path = dir.path().join("missing.token");
        assert!(
            load_auth_token_from_file(missing_path.to_str().unwrap()).is_err()
        );
    }

    #[test]
    fn test_pre_extraction_missing_stable_commitment_returns_unavailable() {
        let era_epoch_count = 20;
        let dir = TempDir::new();
        let dm = make_data_man(dir.path());
        let pow = make_test_pow();
        let pow_cfg = make_test_pow_config();
        let conf = make_test_conf(era_epoch_count);
        let vc = make_test_verification_config(&conf);

        let (era_hash, era_block) = mine_sample_block(
            &pow,
            &vc,
            dm.true_genesis.hash(),
            era_epoch_count,
            era_epoch_count * 1000,
        );
        // Set era genesis and stable hash WITHOUT inserting an execution
        // commitment for `era_hash`, and WITHOUT even populating pre-era
        // epoch sets; pre-extraction check should fail fast with Transient.
        dm.insert_block_header(
            era_hash,
            Arc::new(era_block.block_header.clone()),
            true,
        );
        dm.set_cur_consensus_era_genesis_hash(&era_hash, &era_hash);

        match extract_and_serialize_latest_bundle(
            &dm,
            None,
            era_epoch_count,
            &pow_cfg,
            MAX_CHECKPOINT_BUNDLE_BYTES,
        ) {
            Err(BundleBuildError::Transient(msg)) => {
                assert!(
                    msg.contains("execution commitment"),
                    "unexpected error: {}",
                    msg
                );
            }
            Ok(_) => panic!("expected Transient error"),
            Err(BundleBuildError::Oversized { err: msg, .. }) => {
                panic!("expected Transient error, got Oversized: {}", msg)
            }
            Err(BundleBuildError::ExtractFailed(msg)) => {
                panic!("expected Transient error, got ExtractFailed: {}", msg)
            }
            Err(BundleBuildError::Cancelled) => {
                panic!("expected Transient error, got Cancelled")
            }
        }
    }

    #[test]
    fn test_cancellation_aborts_extraction_and_serde_writer_as_cancelled() {
        let era_epoch_count = 20;
        let dir = TempDir::new();
        let dm = make_data_man(dir.path());
        let pow_cfg = make_test_pow_config();
        let cancel = AtomicBool::new(true);

        let mut writer =
            LimitedVecWriter::new_with_cancel(1024, Some(&cancel));
        let write_err =
            serde_json::to_writer(&mut writer, &serde_json::json!({"key": "value"}))
                .unwrap_err();
        assert_eq!(write_err.io_error_kind(), Some(std::io::ErrorKind::Other));
        assert!(writer.cancelled);

        match extract_and_serialize_latest_bundle_with_cancel(
            &dm,
            None,
            era_epoch_count,
            &pow_cfg,
            MAX_CHECKPOINT_BUNDLE_BYTES,
            Some(&cancel),
        ) {
            Err(BundleBuildError::Cancelled) => {}
            Ok(_) => panic!("expected Cancelled error"),
            Err(BundleBuildError::Transient(msg)) => {
                panic!("expected Cancelled error, got Transient: {}", msg)
            }
            Err(BundleBuildError::Oversized { err: msg, .. }) => {
                panic!("expected Cancelled error, got Oversized: {}", msg)
            }
            Err(BundleBuildError::ExtractFailed(msg)) => {
                panic!("expected Cancelled error, got ExtractFailed: {}", msg)
            }
        }
    }

    #[test]
    fn test_shutdown_returns_503_on_latest_and_status_without_db_fallback() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        let era_epoch_count = 20;
        let dir = TempDir::new();
        let dm = make_data_man(dir.path());
        let pow_cfg = make_test_pow_config();

        for (shutdown_flag, close_permits) in [(true, false), (false, true)] {
            let blocking_permits = Arc::new(tokio::sync::Semaphore::new(1));
            if close_permits {
                blocking_permits.close();
            }
            let state = CheckpointServerState {
                data_man: dm.clone(),
                pos_verifier: None,
                era_epoch_count,
                pow_config: pow_cfg.clone(),
                max_bundle_bytes: MAX_CHECKPOINT_BUNDLE_BYTES,
                auth_token: None,
                snapshot_cache: Arc::new(parking_lot::RwLock::new(None)),
                snapshot_build_lock: Arc::new(tokio::sync::Mutex::new(())),
                in_flight_requests: Arc::new(tokio::sync::Semaphore::new(4)),
                blocking_permits,
                active_builds: Arc::new(parking_lot::Mutex::new(Vec::new())),
                shutdown_cancel: Arc::new(AtomicBool::new(shutdown_flag)),
            };

            runtime.block_on(async {
                let latest_resp =
                    handle_latest(State(state.clone()), HeaderMap::new()).await;
                assert_eq!(latest_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
                let latest_body = axum::body::to_bytes(
                    latest_resp.into_body(),
                    1024,
                )
                .await
                .unwrap();
                let latest_json: serde_json::Value =
                    serde_json::from_slice(&latest_body).unwrap();
                assert_eq!(
                    latest_json["error"].as_str(),
                    Some("checkpoint server is shutting down")
                );

                let status_resp =
                    handle_status(State(state), HeaderMap::new()).await;
                assert_eq!(status_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
                let status_body = axum::body::to_bytes(
                    status_resp.into_body(),
                    1024,
                )
                .await
                .unwrap();
                let status_json: serde_json::Value =
                    serde_json::from_slice(&status_body).unwrap();
                assert_eq!(
                    status_json["error"].as_str(),
                    Some("checkpoint server is shutting down")
                );
            });
        }
    }

    #[test]
    fn test_validate_checkpoint_sync_node_config_rejects_light_listener() {
        let mut conf = Configuration::default();
        assert!(validate_checkpoint_sync_node_config(&conf, NodeType::Light).is_ok());
        conf.raw_conf.checkpoint_sync_listen_addr = Some("127.0.0.1:0".into());
        let err = validate_checkpoint_sync_node_config(&conf, NodeType::Light)
            .expect_err("light node with listener must be rejected");
        assert!(err.contains("Light"), "unexpected error: {}", err);

        for node_type in [NodeType::Full, NodeType::Archive] {
            let err = validate_checkpoint_sync_node_config(&conf, node_type)
                .expect_err("listener without auth token file must be rejected");
            assert!(
                err.contains("checkpoint_sync_auth_token_file"),
                "unexpected error: {}",
                err
            );
        }

        conf.raw_conf.checkpoint_sync_auth_token_file = Some("   ".into());
        let err = validate_checkpoint_sync_node_config(&conf, NodeType::Full)
            .expect_err("listener with blank auth token file must be rejected");
        assert!(
            err.contains("checkpoint_sync_auth_token_file"),
            "unexpected error: {}",
            err
        );

        conf.raw_conf.checkpoint_sync_auth_token_file =
            Some("/run/secrets/checkpoint-sync.token".into());
        assert!(validate_checkpoint_sync_node_config(&conf, NodeType::Full).is_ok());
        assert!(validate_checkpoint_sync_node_config(&conf, NodeType::Archive).is_ok());

        conf.raw_conf.checkpoint_sync_client_auth_token_file =
            Some("   ".into());
        let err = validate_checkpoint_sync_node_config(&conf, NodeType::Full)
            .expect_err("blank client auth token file must be rejected");
        assert!(
            err.contains("checkpoint_sync_client_auth_token_file"),
            "unexpected error: {}",
            err
        );

        conf.raw_conf.checkpoint_sync_client_auth_token_file =
            Some("/run/secrets/checkpoint-sync-client.token".into());
        assert!(validate_checkpoint_sync_node_config(&conf, NodeType::Full).is_ok());
    }

    #[test]
    fn test_client_auth_token_is_isolated_from_listener_token() {
        let dir = TempDir::new();
        let listener_token = "listener-only-secret-token-0123456789";
        let client_token = "upstream-client-secret-token-9876543210";
        let listener_path = dir.path().join("listener.token");
        let client_path = dir.path().join("client.token");
        fs::write(&listener_path, format!("{}\n", listener_token)).unwrap();
        fs::write(&client_path, format!("{}\n", client_token)).unwrap();

        let runtime = TokioRuntime::new().expect("tokio runtime");
        let captured = Arc::new(parking_lot::Mutex::new(Vec::<Option<String>>::new()));
        let captured_handler = captured.clone();
        let router = Router::new().route(
            CHECKPOINT_LATEST_PATH,
            get(move |headers: HeaderMap| {
                let auth = headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string());
                captured_handler.lock().push(auth);
                async move { (StatusCode::SERVICE_UNAVAILABLE, "stop") }
            }),
        );
        let (addr, server_handle) = runtime.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let addr = listener.local_addr().expect("addr");
            let handle = tokio::spawn(async move {
                let _ = axum::serve(listener, router).await;
            });
            (addr, handle)
        });

        let mut conf = make_test_conf(20);
        conf.raw_conf.checkpoint_sync_listen_addr = Some("127.0.0.1:0".into());
        conf.raw_conf.checkpoint_sync_auth_token_file =
            Some(listener_path.to_str().unwrap().to_string());
        conf.raw_conf.checkpoint_sync_url = Some(format!("http://{}", addr));
        conf.raw_conf.checkpoint_sync_trusted_hash =
            Some(format!("{:#x}", H256::from_low_u64_be(42)));

        let db_dir = TempDir::new();
        let dm = make_data_man(db_dir.path());
        let vc = make_test_verification_config(&conf);
        let pow = make_test_pow();

        // Listener token alone must NEVER be forwarded upstream.
        assert_eq!(resolve_checkpoint_sync_client_auth_token(&conf).unwrap(), None);
        let err = bootstrap_from_checkpoint_sync_url(
            &runtime,
            &dm,
            &conf,
            NodeType::Full,
            &vc,
            &pow,
        )
        .expect_err("mock upstream returns 503");
        assert!(err.contains("503"), "unexpected error: {}", err);
        assert_eq!(captured.lock().as_slice(), &[None]);

        // Blank client token path must be rejected before making any request.
        conf.raw_conf.checkpoint_sync_client_auth_token_file =
            Some("   ".into());
        let blank_err = resolve_checkpoint_sync_client_auth_token(&conf)
            .expect_err("blank client token path must fail");
        assert!(blank_err.contains("checkpoint_sync_client_auth_token_file"));

        // Distinct client token must be forwarded instead of the listener token.
        conf.raw_conf.checkpoint_sync_client_auth_token_file =
            Some(client_path.to_str().unwrap().to_string());
        assert_eq!(
            resolve_checkpoint_sync_client_auth_token(&conf).unwrap(),
            Some(client_token.to_string())
        );
        let err = bootstrap_from_checkpoint_sync_url(
            &runtime,
            &dm,
            &conf,
            NodeType::Full,
            &vc,
            &pow,
        )
        .expect_err("mock upstream returns 503");
        assert!(err.contains("503"), "unexpected error: {}", err);
        assert_eq!(
            captured.lock().as_slice(),
            &[None, Some(format!("Bearer {}", client_token))]
        );

        server_handle.abort();
    }
}
