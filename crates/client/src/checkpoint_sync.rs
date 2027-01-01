// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::configuration::Configuration;
use axum::{
    body::Bytes,
    extract::State,
    http::{header, StatusCode},
    response::IntoResponse,
    routing::get,
    Json, Router,
};
use cfx_tasks::TaskExecutor;
use cfx_types::H256;
use cfxcore::{
    block_data_manager::BlockDataManager,
    pow::ProofOfWorkConfig,
    sync::{
        era_checkpoint::CHECKPOINT_BUNDLE_VERSION,
        is_fresh_for_checkpoint_sync, CheckpointStatus, EraCheckpointBundle,
    },
    NodeType,
};
use log::{info, warn};
use reqwest::Url;
use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::runtime::Runtime as TokioRuntime;

pub const CHECKPOINT_LATEST_PATH: &str = "/v1/checkpoint/latest";
pub const CHECKPOINT_STATUS_PATH: &str = "/v1/checkpoint/status";

const DEFAULT_FETCH_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_BUNDLE_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
const MAX_HTTP_REDIRECTS: usize = 5;
const NOT_READY_CACHE_TTL: Duration = Duration::from_secs(5);

#[derive(Clone)]
struct CachedLatestBundle {
    era_pivot_hash: H256,
    era_epoch: u64,
    bundle_hash: H256,
    json_bytes: Bytes,
}

#[derive(Clone)]
enum LatestBundleOutcome {
    Ready(CachedLatestBundle),
    NotReady {
        era_pivot_hash: H256,
        era_epoch: u64,
        error: String,
    },
    TaskFailed(String),
}

struct LatestBundleCacheState {
    cached: Option<CachedLatestBundle>,
    last_not_ready: Option<(H256, Instant, LatestBundleOutcome)>,
    in_flight: Option<(
        H256,
        tokio::sync::watch::Receiver<Option<LatestBundleOutcome>>,
    )>,
}

#[derive(Clone)]
struct CheckpointServerState {
    data_man: Arc<BlockDataManager>,
    era_epoch_count: u64,
    pow_config: ProofOfWorkConfig,
    latest_cache: Arc<std::sync::Mutex<LatestBundleCacheState>>,
    #[cfg(test)]
    on_export_start: Option<Arc<dyn Fn() + Send + Sync>>,
}

fn serialize_bundle_with_limit(
    bundle: &EraCheckpointBundle, max_bytes: usize,
) -> Result<Bytes, String> {
    let json_bytes = serde_json::to_vec(bundle)
        .map_err(|e| format!("failed to serialize checkpoint bundle: {}", e))?;
    if json_bytes.len() > max_bytes {
        return Err(format!(
            "serialized checkpoint bundle exceeds limit ({} > {} bytes)",
            json_bytes.len(),
            max_bytes
        ));
    }
    Ok(Bytes::from(json_bytes))
}

fn redact_url_for_display(raw_url: &str) -> String {
    Url::parse(raw_url)
        .ok()
        .filter(|parsed| {
            matches!(parsed.scheme(), "http" | "https")
                && parsed.host_str().is_some()
        })
        .map(|parsed| parsed.origin().ascii_serialization())
        .unwrap_or_else(|| "<invalid-url>".into())
}

fn is_loopback_url(parsed: &Url) -> bool {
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

fn validate_redirect_target(
    seen_https: bool, initial_url: &Url, allow_remote_http: bool,
    target_url: &Url,
) -> Result<(), String> {
    let initial_is_loopback = is_loopback_url(initial_url);
    match target_url.scheme() {
        "https" if !initial_is_loopback && is_loopback_url(target_url) => Err(
            "refusing checkpoint sync redirect from remote host to loopback"
                .into(),
        ),
        "https" => Ok(()),
        "http" if seen_https => Err(
            "refusing HTTPS-to-HTTP redirect downgrade for checkpoint sync URL"
                .into(),
        ),
        "http" if initial_is_loopback && !is_loopback_url(target_url) => Err(
            "refusing checkpoint sync redirect from loopback HTTP to remote HTTP"
                .into(),
        ),
        "http" if !allow_remote_http && !is_loopback_url(target_url) => Err(
            "refusing unpinned checkpoint sync redirect to remote HTTP".into(),
        ),
        "http" if target_url.origin() != initial_url.origin() => Err(
            "refusing cross-origin HTTP redirect for checkpoint sync URL"
                .into(),
        ),
        "http" => Ok(()),
        other => Err(format!(
            "refusing checkpoint sync redirect to unsupported scheme {:?}",
            other
        )),
    }
}

fn build_checkpoint_http_client(
    normalized_url: &str, timeout: Duration, allow_remote_http: bool,
) -> Result<reqwest::Client, String> {
    let parsed_initial = Url::parse(normalized_url)
        .map_err(|e| format!("invalid checkpoint sync URL: {}", e))?;
    let initial_is_https = parsed_initial.scheme() == "https";
    let initial_is_loopback = is_loopback_url(&parsed_initial);
    let redirect_policy = reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() >= MAX_HTTP_REDIRECTS {
            return attempt.error("too many redirects");
        }
        let seen_https = initial_is_https
            || attempt.previous().iter().any(|u| u.scheme() == "https");
        match validate_redirect_target(
            seen_https,
            &parsed_initial,
            allow_remote_http,
            attempt.url(),
        ) {
            Ok(()) => attempt.follow(),
            Err(msg) => attempt.error(msg),
        }
    });
    let mut client_builder = reqwest::Client::builder()
        .timeout(timeout)
        .https_only(initial_is_https)
        .referer(false)
        .redirect(redirect_policy);
    if initial_is_loopback {
        client_builder = client_builder.no_proxy();
    }
    client_builder
        .build()
        .map_err(|e| format!("failed to build HTTP client: {}", e.without_url()))
}

/// Normalize a user-supplied checkpoint sync URL.
///
/// Accepts `http://` or `https://` URLs with a host and no embedded
/// credentials. Fragments are cleared. If the path is empty or `/`, it is
/// rewritten to [`CHECKPOINT_LATEST_PATH`]; otherwise the path is preserved.
pub fn normalize_checkpoint_bundle_url(raw_url: &str) -> Result<String, String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err("checkpoint_sync_url must not be empty".into());
    }
    let mut parsed = Url::parse(trimmed).map_err(|e| {
        format!(
            "invalid checkpoint_sync_url {}: {}",
            redact_url_for_display(trimmed),
            e
        )
    })?;
    match parsed.scheme() {
        "http" | "https" => {}
        scheme => {
            return Err(format!(
                "unsupported checkpoint_sync_url scheme {:?}; expected http or https",
                scheme
            ));
        }
    }
    if parsed.host_str().is_none() {
        return Err(format!(
            "checkpoint_sync_url {} must include a host",
            redact_url_for_display(trimmed)
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(
            "checkpoint_sync_url must not contain embedded credentials".into(),
        );
    }
    parsed.set_fragment(None);
    if parsed.path().is_empty() || parsed.path() == "/" {
        parsed.set_path(CHECKPOINT_LATEST_PATH);
    }
    Ok(parsed.into())
}

fn is_loopback_host(url: &str) -> bool {
    Url::parse(url).is_ok_and(|parsed| is_loopback_url(&parsed))
}

async fn read_body_with_limit(
    response: &mut reqwest::Response, max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if let Some(len) = response.content_length() {
        if len > max_bytes as u64 {
            return Err(format!(
                "response Content-Length {} exceeds limit {} bytes",
                len, max_bytes
            ));
        }
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| {
        format!("failed to read HTTP response chunk: {}", e.without_url())
    })? {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!(
                "response body exceeds limit {} bytes",
                max_bytes
            ));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Fetch and deserialize an [`EraCheckpointBundle`] from an HTTP(S) endpoint.
pub async fn fetch_checkpoint_bundle(
    url: &str, timeout: Duration,
) -> Result<EraCheckpointBundle, String> {
    fetch_checkpoint_bundle_with_limit(
        url,
        timeout,
        MAX_BUNDLE_RESPONSE_BYTES,
        false,
    )
    .await
}

async fn fetch_checkpoint_bundle_with_limit(
    url: &str, timeout: Duration, max_bytes: usize, allow_remote_http: bool,
) -> Result<EraCheckpointBundle, String> {
    let normalized_url = normalize_checkpoint_bundle_url(url)?;
    let display_url = redact_url_for_display(&normalized_url);
    if !allow_remote_http
        && Url::parse(&normalized_url)
            .is_ok_and(|u| u.scheme() == "http" && !is_loopback_url(&u))
    {
        return Err(format!(
            "refusing unpinned remote HTTP checkpoint_sync_url {}; use https:// or pinned bootstrap",
            display_url
        ));
    }
    let client = build_checkpoint_http_client(
        &normalized_url,
        timeout,
        allow_remote_http,
    )?;

    let mut response = client.get(&normalized_url).send().await.map_err(|e| {
        format!(
            "failed to fetch checkpoint bundle from {}: {}",
            display_url,
            e.without_url()
        )
    })?;

    let status = response.status();
    if !status.is_success() {
        return Err(format!(
            "checkpoint sync server {} returned HTTP {}",
            display_url, status
        ));
    }

    let body = read_body_with_limit(&mut response, max_bytes).await.map_err(
        |e| {
            format!(
                "failed to read checkpoint bundle body from {}: {}",
                display_url, e
            )
        },
    )?;
    serde_json::from_slice::<EraCheckpointBundle>(&body).map_err(|e| {
        format!(
            "failed to decode checkpoint bundle JSON from {}: {:?} at line {} column {}",
            display_url,
            e.classify(),
            e.line(),
            e.column()
        )
    })
}

/// Bootstrap a fresh Full-node database from `conf.raw_conf.checkpoint_sync_url`
/// before `ConsensusGraph` and `SynchronizationGraph` are initialized.
///
/// Returns `Ok(true)` if the database was anchored, or `Ok(false)` if
/// checkpoint sync was not configured or the database is already populated
/// (idempotent restart, making no network request).
pub fn bootstrap_from_checkpoint_sync_url(
    tokio_runtime: &TokioRuntime, data_man: &BlockDataManager,
    conf: &Configuration, node_type: NodeType,
) -> Result<bool, String> {
    if conf.raw_conf.checkpoint_sync_listen_addr.is_some()
        && matches!(node_type, NodeType::Light)
    {
        return Err(
            "checkpoint_sync_listen_addr is not supported for Light nodes"
                .into(),
        );
    }
    let Some(raw_url) = conf.raw_conf.checkpoint_sync_url.as_deref() else {
        return Ok(false);
    };
    if !matches!(node_type, NodeType::Full) {
        return Err("checkpoint_sync_url is only supported for Full nodes".into());
    }
    if conf.raw_conf.weak_subjectivity_era_epoch.is_some() {
        return Err(
            "checkpoint_sync_url cannot be combined with weak_subjectivity_era_epoch"
                .into(),
        );
    }
    if conf.raw_conf.sync_state_starting_epoch.is_some() {
        return Err(
            "checkpoint_sync_url cannot be combined with sync_state_starting_epoch"
                .into(),
        );
    }
    if conf.raw_conf.enable_static_files
        || conf
            .raw_conf
            .storage_profile
            .as_deref()
            .is_some_and(|p| p.eq_ignore_ascii_case("archive"))
    {
        return Err(
            "checkpoint_sync_url cannot be combined with enable_static_files or archive storage_profile"
                .into(),
        );
    }
    let normalized_url = normalize_checkpoint_bundle_url(raw_url)?;
    let display_url = redact_url_for_display(&normalized_url);

    if !is_fresh_for_checkpoint_sync(data_man) {
        info!(
            "Skipping checkpoint sync from {}: database is already anchored or contains terminals",
            display_url
        );
        return Ok(false);
    }

    let trusted_hash = conf.checkpoint_sync_trusted_hash()?.ok_or_else(|| {
        "checkpoint_sync_url requires --checkpoint-sync-trusted-hash to authenticate the checkpoint bundle"
            .to_string()
    })?;

    info!(
        "Bootstrapping fresh database from checkpoint sync URL: {}",
        display_url
    );
    let allow_remote_http = Url::parse(&normalized_url)
        .is_ok_and(|parsed| parsed.scheme() == "http")
        && !is_loopback_host(&normalized_url);
    let bundle = tokio_runtime.block_on(fetch_checkpoint_bundle_with_limit(
        &normalized_url,
        DEFAULT_FETCH_TIMEOUT,
        MAX_BUNDLE_RESPONSE_BYTES,
        allow_remote_http,
    ))?;

    let pow_config = conf.pow_config();
    let applied = bundle.apply_to_fresh_db(
        data_man,
        conf.raw_conf.era_epoch_count,
        &pow_config,
        trusted_hash,
    )?;
    if applied {
        let bundle_hash = bundle.bundle_hash();
        info!(
            "Checkpoint sync bootstrap complete! url={} era_epoch={} era_pivot_hash={:?} \
             bundle_hash={:?} boundary_headers={} executed_epoch_sets={}",
            display_url,
            bundle.era_epoch,
            bundle.era_pivot_hash,
            bundle_hash,
            bundle.boundary_headers.len(),
            bundle.executed_epoch_sets.len(),
        );
    }
    Ok(applied)
}

pub fn build_checkpoint_sync_router(
    data_man: Arc<BlockDataManager>, era_epoch_count: u64,
    pow_config: ProofOfWorkConfig,
) -> Router {
    let state = CheckpointServerState {
        data_man,
        era_epoch_count,
        pow_config,
        latest_cache: Arc::new(std::sync::Mutex::new(LatestBundleCacheState {
            cached: None,
            last_not_ready: None,
            in_flight: None,
        })),
        #[cfg(test)]
        on_export_start: None,
    };
    Router::new()
        .route(CHECKPOINT_LATEST_PATH, get(handle_latest))
        .route(CHECKPOINT_STATUS_PATH, get(handle_status))
        .with_state(state)
}

async fn get_or_build_latest_bundle(
    state: &CheckpointServerState,
) -> LatestBundleOutcome {
    let target_era_pivot = state.data_man.get_cur_consensus_era_genesis_hash();
    let true_genesis = state.data_man.true_genesis.hash();

    let mut rx = {
        let mut guard = state
            .latest_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if target_era_pivot == true_genesis {
            guard.cached = None;
            guard.last_not_ready = None;
            return LatestBundleOutcome::NotReady {
                era_pivot_hash: true_genesis,
                era_epoch: 0,
                error: "No non-zero era checkpoint is available yet".into(),
            };
        }
        if let Some(entry) = guard
            .cached
            .as_ref()
            .filter(|c| c.era_pivot_hash == target_era_pivot)
        {
            return LatestBundleOutcome::Ready(entry.clone());
        }
        if let Some((_, _, outcome)) = guard.last_not_ready.as_ref().filter(
            |(pivot, at, _)| {
                *pivot == target_era_pivot
                    && at.elapsed() < NOT_READY_CACHE_TTL
            },
        ) {
            return outcome.clone();
        }
        if let Some((_, existing_rx)) = guard
            .in_flight
            .as_ref()
            .filter(|(pivot, _)| *pivot == target_era_pivot)
        {
            existing_rx.clone()
        } else {
            let (tx, rx) = tokio::sync::watch::channel(None);
            guard.in_flight = Some((target_era_pivot, rx.clone()));
            drop(guard);

            let data_man = state.data_man.clone();
            let era_epoch_count = state.era_epoch_count;
            let pow_config = state.pow_config.clone();
            let cache = state.latest_cache.clone();
            #[cfg(test)]
            let on_export_start = state.on_export_start.clone();
            // Run the rebuild independently of the requesting client so
            // cancellation still completes and publishes the cached bundle.
            tokio::spawn(async move {
                let blocking_data_man = data_man.clone();
                let res = tokio::task::spawn_blocking(move || {
                    #[cfg(test)]
                    if let Some(hook) = &on_export_start {
                        hook();
                    }
                    match EraCheckpointBundle::extract_from_data_manager(
                        &blocking_data_man,
                        era_epoch_count,
                        &pow_config,
                    ) {
                        Ok(bundle) => {
                            let bundle_hash = bundle.bundle_hash();
                            match serialize_bundle_with_limit(
                                &bundle,
                                MAX_BUNDLE_RESPONSE_BYTES,
                            ) {
                                Ok(json_bytes) => LatestBundleOutcome::Ready(
                                    CachedLatestBundle {
                                        era_pivot_hash: bundle.era_pivot_hash,
                                        era_epoch: bundle.era_epoch,
                                        bundle_hash,
                                        json_bytes,
                                    },
                                ),
                                Err(error) => LatestBundleOutcome::NotReady {
                                    era_pivot_hash: bundle.era_pivot_hash,
                                    era_epoch: bundle.era_epoch,
                                    error,
                                },
                            }
                        }
                        Err(error) => {
                            let era_pivot_hash = blocking_data_man
                                .get_cur_consensus_era_genesis_hash();
                            let era_epoch = blocking_data_man
                                .block_header_by_hash(&era_pivot_hash)
                                .map(|h| h.height())
                                .unwrap_or(0);
                            LatestBundleOutcome::NotReady {
                                era_pivot_hash,
                                era_epoch,
                                error,
                            }
                        }
                    }
                })
                .await;

                let outcome = match res {
                    Ok(outcome) => outcome,
                    Err(join_err) => LatestBundleOutcome::TaskFailed(format!(
                        "checkpoint export task failed: {}",
                        join_err
                    )),
                };
                {
                    let mut guard =
                        cache.lock().unwrap_or_else(|e| e.into_inner());
                    let is_current_in_flight = guard
                        .in_flight
                        .as_ref()
                        .is_some_and(|(pivot, _)| *pivot == target_era_pivot);
                    if is_current_in_flight {
                        let current_era_pivot =
                            data_man.get_cur_consensus_era_genesis_hash();
                        match &outcome {
                            LatestBundleOutcome::Ready(entry) => {
                                if entry.era_pivot_hash == target_era_pivot
                                    && entry.era_pivot_hash == current_era_pivot
                                {
                                    guard.cached = Some(entry.clone());
                                    guard.last_not_ready = None;
                                }
                            }
                            LatestBundleOutcome::NotReady {
                                era_pivot_hash,
                                ..
                            } => {
                                if guard.cached.as_ref().is_some_and(|c| {
                                    c.era_pivot_hash == target_era_pivot
                                }) {
                                    guard.cached = None;
                                }
                                if *era_pivot_hash == target_era_pivot
                                    && target_era_pivot == current_era_pivot
                                {
                                    guard.last_not_ready = Some((
                                        target_era_pivot,
                                        Instant::now(),
                                        outcome.clone(),
                                    ));
                                }
                            }
                            LatestBundleOutcome::TaskFailed(_) => {}
                        }
                        guard.in_flight = None;
                    }
                }
                let _ = tx.send(Some(outcome));
            });

            rx
        }
    };

    let outcome = match rx.wait_for(|v| v.is_some()).await {
        Ok(guard) => guard.clone().unwrap_or_else(|| {
            LatestBundleOutcome::TaskFailed(
                "checkpoint export channel unexpectedly empty".into(),
            )
        }),
        Err(_) => LatestBundleOutcome::TaskFailed(
            "checkpoint export task terminated before publishing result".into(),
        ),
    };
    outcome
}

async fn handle_latest(
    State(state): State<CheckpointServerState>,
) -> impl IntoResponse {
    match get_or_build_latest_bundle(&state).await {
        LatestBundleOutcome::Ready(entry) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            entry.json_bytes,
        )
            .into_response(),
        LatestBundleOutcome::NotReady { error, .. } => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "error": error })),
        )
            .into_response(),
        LatestBundleOutcome::TaskFailed(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": error })),
        )
            .into_response(),
    }
}

async fn handle_status(
    State(state): State<CheckpointServerState>,
) -> impl IntoResponse {
    let true_genesis_hash = state.data_man.true_genesis.hash();
    let era_epoch_count = state.era_epoch_count;
    match get_or_build_latest_bundle(&state).await {
        LatestBundleOutcome::Ready(entry) => (
            StatusCode::OK,
            Json(CheckpointStatus {
                version: CHECKPOINT_BUNDLE_VERSION,
                ready: true,
                true_genesis_hash,
                era_epoch_count,
                era_epoch: entry.era_epoch,
                era_pivot_hash: entry.era_pivot_hash,
                bundle_hash: Some(entry.bundle_hash),
            }),
        )
            .into_response(),
        LatestBundleOutcome::NotReady {
            era_pivot_hash,
            era_epoch,
            ..
        } => (
            StatusCode::OK,
            Json(CheckpointStatus {
                version: CHECKPOINT_BUNDLE_VERSION,
                ready: false,
                true_genesis_hash,
                era_epoch_count,
                era_epoch,
                era_pivot_hash,
                bundle_hash: None,
            }),
        )
            .into_response(),
        LatestBundleOutcome::TaskFailed(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": error })),
        )
            .into_response(),
    }
}

pub async fn start_checkpoint_sync_server(
    addr: &str, data_man: Arc<BlockDataManager>, era_epoch_count: u64,
    pow_config: ProofOfWorkConfig, task_executor: TaskExecutor,
) -> Result<SocketAddr, String> {
    let router =
        build_checkpoint_sync_router(data_man, era_epoch_count, pow_config);
    let listener = tokio::net::TcpListener::bind(addr).await.map_err(|e| {
        format!("failed to bind checkpoint sync server {}: {}", addr, e)
    })?;
    let local_addr = listener.local_addr().map_err(|e| {
        format!("failed to query checkpoint sync server addr: {}", e)
    })?;
    info!(
        "Checkpoint sync HTTP server listening on http://{}",
        local_addr
    );
    task_executor.spawn_with_graceful_shutdown_signal(|shutdown| async move {
        let (guard_tx, guard_rx) = tokio::sync::oneshot::channel();
        let server = axum::serve(listener, router).with_graceful_shutdown(
            async move {
                let guard = shutdown.await;
                let _ = guard_tx.send(guard);
            },
        );
        if let Err(e) = server.await {
            warn!("Checkpoint sync HTTP server stopped with error: {}", e);
        }
        drop(guard_rx.await);
    });
    Ok(local_addr)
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
        sync::{
            era_checkpoint::DEFAULT_BOUNDARY_HEADER_WINDOW,
            utils::{create_simple_block_impl, initialize_data_manager},
        },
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

    fn make_data_man(dir: &std::path::Path) -> Arc<BlockDataManager> {
        primitives::block_header::CIP112_TRANSITION_HEIGHT
            .get_or_init(|| u64::MAX);
        initialize_data_manager(
            dir.to_str().unwrap(),
            DbType::Rocksdb,
            Arc::new(PowComputer::new(true)),
            VmFactory::new(1024 * 32),
        )
        .0
    }

    fn test_pow_config() -> ProofOfWorkConfig {
        ProofOfWorkConfig::new(
            false,
            false,
            "disable",
            None,
            String::new(),
            0,
            None,
            100,
            0,
        )
    }

    async fn start_test_server(
        data_man: Arc<BlockDataManager>, era_epoch_count: u64,
    ) -> (
        SocketAddr,
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<()>,
    ) {
        let router = build_checkpoint_sync_router(
            data_man,
            era_epoch_count,
            test_pow_config(),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test server");
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router)
                .with_graceful_shutdown(async move {
                    let _ = rx.await;
                })
                .await;
        });
        (addr, tx, handle)
    }

    fn anchor_sample_source(
        data_man: &BlockDataManager, era_epoch_count: u64,
    ) -> (H256, H256) {
        let genesis_hash = data_man.true_genesis.hash();
        let boundary_start = era_epoch_count
            .saturating_sub(DEFAULT_BOUNDARY_HEADER_WINDOW)
            .max(1);
        let mut parent = genesis_hash;
        for epoch in boundary_start..era_epoch_count {
            let offset = epoch - boundary_start;
            let (hash, block) = create_simple_block_impl(
                parent,
                vec![],
                epoch,
                U256::from(1),
                U256::from(10),
                (offset + 1) as u32,
                false,
            );
            data_man.insert_block_header(
                hash,
                Arc::new(block.block_header.clone()),
                true,
            );
            data_man.insert_local_block_info(
                &hash,
                LocalBlockInfo::new(
                    BlockStatus::Valid,
                    10 + offset,
                    data_man.get_instance_id(),
                ),
            );
            data_man.insert_executed_epoch_set_hashes_to_db(epoch, &vec![hash]);
            data_man.insert_skipped_epoch_set_hashes_to_db(epoch, &vec![]);
            parent = hash;
        }

        let era_seq = DEFAULT_BOUNDARY_HEADER_WINDOW + 100;
        let (era_hash, era_block) = create_simple_block_impl(
            parent,
            vec![],
            era_epoch_count,
            U256::from(2),
            U256::from(10),
            (DEFAULT_BOUNDARY_HEADER_WINDOW + 2) as u32,
            false,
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
                era_seq,
                data_man.get_instance_id(),
            ),
        );
        data_man.insert_epoch_execution_context(
            era_hash,
            EpochExecutionContext {
                start_block_number: 100,
            },
            true,
        );
        data_man.insert_executed_epoch_set_hashes_to_db(
            era_epoch_count,
            &vec![era_hash],
        );
        data_man
            .insert_skipped_epoch_set_hashes_to_db(era_epoch_count, &vec![]);

        let (child_hash, child_block) = create_simple_block_impl(
            era_hash,
            vec![],
            era_epoch_count + 1,
            U256::from(3),
            U256::from(10),
            (DEFAULT_BOUNDARY_HEADER_WINDOW + 3) as u32,
            false,
        );
        data_man.insert_block_header(
            child_hash,
            Arc::new(child_block.block_header.clone()),
            true,
        );
        data_man.insert_local_block_info(
            &child_hash,
            LocalBlockInfo::new(
                BlockStatus::Valid,
                era_seq + 1,
                data_man.get_instance_id(),
            ),
        );
        data_man.insert_executed_epoch_set_hashes_to_db(
            era_epoch_count + 1,
            &vec![child_hash],
        );
        data_man
            .insert_skipped_epoch_set_hashes_to_db(era_epoch_count + 1, &vec![]);

        let (stable_hash, stable_block) = create_simple_block_impl(
            child_hash,
            vec![],
            era_epoch_count + 4,
            U256::from(4),
            U256::from(10),
            (DEFAULT_BOUNDARY_HEADER_WINDOW + 4) as u32,
            false,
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
                era_seq + 4,
                data_man.get_instance_id(),
            ),
        );

        data_man.set_cur_consensus_era_genesis_hash(&era_hash, &stable_hash);
        (era_hash, stable_hash)
    }

    #[test]
    fn test_normalize_checkpoint_bundle_url() {
        assert_eq!(
            normalize_checkpoint_bundle_url("http://127.0.0.1:12540").unwrap(),
            "http://127.0.0.1:12540/v1/checkpoint/latest"
        );
        assert_eq!(
            normalize_checkpoint_bundle_url("https://example.com/").unwrap(),
            "https://example.com/v1/checkpoint/latest"
        );
        assert_eq!(
            normalize_checkpoint_bundle_url(
                "https://example.com/custom/ckpt.json#frag"
            )
            .unwrap(),
            "https://example.com/custom/ckpt.json"
        );
        assert!(normalize_checkpoint_bundle_url("").is_err());
        assert!(normalize_checkpoint_bundle_url("ftp://example.com").is_err());
        assert!(
            normalize_checkpoint_bundle_url("http://user:pass@example.com")
                .is_err()
        );
    }

    #[test]
    fn test_bootstrap_guards_reject_non_full_and_weak_subjectivity() {
        let dir = TempDir::new();
        let data_man = make_data_man(dir.path());
        let rt = TokioRuntime::new().unwrap();

        let mut conf = Configuration::default();
        conf.raw_conf.checkpoint_sync_url =
            Some("http://127.0.0.1:12540".into());
        assert!(bootstrap_from_checkpoint_sync_url(
            &rt,
            &data_man,
            &conf,
            NodeType::Archive
        )
        .is_err());
        assert!(bootstrap_from_checkpoint_sync_url(
            &rt,
            &data_man,
            &conf,
            NodeType::Light
        )
        .is_err());

        conf.raw_conf.weak_subjectivity_era_epoch = Some(20_000);
        assert!(bootstrap_from_checkpoint_sync_url(
            &rt,
            &data_man,
            &conf,
            NodeType::Full
        )
        .is_err());
    }

    #[test]
    fn test_fetch_rejects_oversized_response_body() {
        let rt = TokioRuntime::new().unwrap();
        let (addr, shutdown_tx, handle) = rt.block_on(async {
            let router = Router::new().route(
                CHECKPOINT_LATEST_PATH,
                get(|| async { "x".repeat(2048) }),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .unwrap();
            let addr = listener.local_addr().unwrap();
            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            let handle = tokio::spawn(async move {
                let _ = axum::serve(listener, router)
                    .with_graceful_shutdown(async move {
                        let _ = rx.await;
                    })
                    .await;
            });
            (addr, tx, handle)
        });

        let url = format!("http://{}", addr);
        let err = rt
            .block_on(fetch_checkpoint_bundle_with_limit(
                &url,
                Duration::from_secs(5),
                1024,
                false,
            ))
            .expect_err("oversized body must be rejected");
        assert!(err.contains("exceeds limit"), "unexpected error: {}", err);

        let _ = shutdown_tx.send(());
        let _ = rt.block_on(handle);
    }

    #[test]
    fn test_http_server_and_client_bootstrap_end_to_end_and_idempotent() {
        let era_epoch_count = 20_000;
        let src_dir = TempDir::new();
        let src_dm = make_data_man(src_dir.path());
        let rt = TokioRuntime::new().unwrap();

        let (addr, shutdown_tx, server_handle) =
            rt.block_on(start_test_server(src_dm.clone(), era_epoch_count));
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let base_url = format!("http://{}", addr);

        // Before anchoring: status is ready=false, latest returns 503.
        let status: CheckpointStatus = rt
            .block_on(async {
                client
                    .get(format!("{}{}", base_url, CHECKPOINT_STATUS_PATH))
                    .send()
                    .await
                    .unwrap()
                    .json()
                    .await
                    .unwrap()
            });
        assert!(!status.ready);
        assert!(status.bundle_hash.is_none());
        let resp = rt.block_on(async {
            client
                .get(format!("{}{}", base_url, CHECKPOINT_LATEST_PATH))
                .send()
                .await
                .unwrap()
        });
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

        // Anchor source DB and verify status flips to ready=true.
        let (era_hash, _stable_hash) =
            anchor_sample_source(&src_dm, era_epoch_count);
        let status: CheckpointStatus = rt
            .block_on(async {
                client
                    .get(format!("{}{}", base_url, CHECKPOINT_STATUS_PATH))
                    .send()
                    .await
                    .unwrap()
                    .json()
                    .await
                    .unwrap()
            });
        assert!(status.ready);
        assert_eq!(status.era_pivot_hash, era_hash);
        let bundle_hash = status
            .bundle_hash
            .expect("ready status must include bundle_hash");

        // Bootstrap fresh client DB from the live HTTP server.
        let dst_dir = TempDir::new();
        let dst_dm = make_data_man(dst_dir.path());
        let mut conf = Configuration::default();
        conf.raw_conf.era_epoch_count = era_epoch_count;
        conf.raw_conf.checkpoint_sync_url = Some(base_url.clone());
        conf.raw_conf.checkpoint_sync_trusted_hash =
            Some(format!("0x{:x}", bundle_hash));

        assert!(bootstrap_from_checkpoint_sync_url(
            &rt,
            &dst_dm,
            &conf,
            NodeType::Full
        )
        .expect("bootstrap succeeds"));
        assert_eq!(dst_dm.get_cur_consensus_era_genesis_hash(), era_hash);
        // Distinct stable_hash is deferred until header sync establishes it.
        assert_eq!(dst_dm.get_cur_consensus_era_stable_hash(), era_hash);

        // Shut down server and drop trusted_hash, then verify restart skips
        // network and trusted-hash requirement completely.
        let _ = shutdown_tx.send(());
        let _ = rt.block_on(server_handle);
        conf.raw_conf.checkpoint_sync_trusted_hash = None;
        assert!(!bootstrap_from_checkpoint_sync_url(
            &rt,
            &dst_dm,
            &conf,
            NodeType::Full
        )
        .expect("idempotent restart skips HTTP and trusted-hash check"));
    }

    #[test]
    fn test_bootstrap_rejects_trusted_hash_mismatch_without_anchoring() {
        let era_epoch_count = 20_000;
        let src_dir = TempDir::new();
        let src_dm = make_data_man(src_dir.path());
        anchor_sample_source(&src_dm, era_epoch_count);
        let rt = TokioRuntime::new().unwrap();

        let (addr, shutdown_tx, server_handle) =
            rt.block_on(start_test_server(src_dm, era_epoch_count));

        let dst_dir = TempDir::new();
        let dst_dm = make_data_man(dst_dir.path());
        let mut conf = Configuration::default();
        conf.raw_conf.era_epoch_count = era_epoch_count;
        conf.raw_conf.checkpoint_sync_url = Some(format!("http://{}", addr));
        conf.raw_conf.checkpoint_sync_trusted_hash = Some(format!(
            "0x{:x}",
            H256::from_low_u64_be(0xdeadbeef)
        ));

        let err = bootstrap_from_checkpoint_sync_url(
            &rt,
            &dst_dm,
            &conf,
            NodeType::Full
        )
        .expect_err("trusted hash mismatch must fail");
        assert!(err.contains("mismatch"), "unexpected error: {}", err);
        assert!(is_fresh_for_checkpoint_sync(&dst_dm));

        let _ = shutdown_tx.send(());
        let _ = rt.block_on(server_handle);
    }

    #[test]
    fn test_bootstrap_rejects_listen_addr_on_light_node() {
        let dir = TempDir::new();
        let data_man = make_data_man(dir.path());
        let rt = TokioRuntime::new().unwrap();

        let mut conf = Configuration::default();
        conf.raw_conf.checkpoint_sync_listen_addr =
            Some("127.0.0.1:0".into());
        let err = bootstrap_from_checkpoint_sync_url(
            &rt,
            &data_man,
            &conf,
            NodeType::Light,
        )
        .expect_err("light node with checkpoint_sync_listen_addr must fail");
        assert!(err.contains("Light"), "unexpected error: {}", err);
    }

    #[test]
    fn test_redact_url_for_display() {
        assert_eq!(
            redact_url_for_display(
                "https://example.com:8443/v1/checkpoint/latest?token=secret#frag"
            ),
            "https://example.com:8443"
        );
        assert_eq!(
            redact_url_for_display("http://127.0.0.1:12540/path?key=abc"),
            "http://127.0.0.1:12540"
        );
        assert_eq!(redact_url_for_display("ftp://example.com/x"), "<invalid-url>");
        assert_eq!(redact_url_for_display("not-a-url"), "<invalid-url>");
    }

    #[test]
    fn test_redirect_scheme_and_https_only_client() {
        let https_url =
            Url::parse("https://example.com/v1/checkpoint/latest").unwrap();
        let cdn_https_url =
            Url::parse("https://cdn.example.com/v1/checkpoint/latest").unwrap();
        let loopback_https_url =
            Url::parse("https://127.0.0.1:8443/v1/checkpoint/latest").unwrap();
        let remote_http_start = Url::parse("http://example.com/a").unwrap();
        let remote_http_url =
            Url::parse("http://example.com/v1/checkpoint/latest").unwrap();
        let other_remote_http_url =
            Url::parse("http://other.example.com/v1/checkpoint/latest")
                .unwrap();
        let metadata_http_url =
            Url::parse("http://169.254.169.254/latest/meta-data/").unwrap();
        let loopback_http_url =
            Url::parse("http://127.0.0.1:12540/v1/checkpoint/latest").unwrap();
        let ftp_url = Url::parse("ftp://example.com/x").unwrap();
        let file_url = Url::parse("file:///etc/passwd").unwrap();

        assert!(validate_redirect_target(true, &https_url, false, &https_url)
            .is_ok());
        assert!(
            validate_redirect_target(true, &https_url, false, &cdn_https_url)
                .is_ok()
        );
        assert!(validate_redirect_target(
            true,
            &https_url,
            false,
            &loopback_https_url
        )
        .is_err());
        assert!(validate_redirect_target(
            true,
            &https_url,
            true,
            &remote_http_url
        )
        .is_err());
        // Multi-hop HTTP -> HTTPS -> HTTP downgrade must also be rejected when
        // seen_https is true even if allow_remote_http is true.
        assert!(validate_redirect_target(
            true,
            &remote_http_start,
            true,
            &loopback_http_url
        )
        .is_err());
        assert!(
            validate_redirect_target(true, &https_url, false, &ftp_url)
                .is_err()
        );
        // Loopback HTTP must never redirect to remote HTTP even when
        // allow_remote_http is true.
        assert!(validate_redirect_target(
            false,
            &loopback_http_url,
            true,
            &remote_http_url
        )
        .is_err());
        assert!(validate_redirect_target(
            false,
            &loopback_http_url,
            false,
            &loopback_http_url
        )
        .is_ok());
        assert!(validate_redirect_target(
            false,
            &loopback_http_url,
            false,
            &https_url
        )
        .is_ok());
        assert!(validate_redirect_target(
            false,
            &remote_http_start,
            false,
            &remote_http_url
        )
        .is_err());
        // Same-origin remote HTTP redirect is allowed when explicitly opted in.
        assert!(validate_redirect_target(
            false,
            &remote_http_start,
            true,
            &remote_http_url
        )
        .is_ok());
        // Remote HTTP must not redirect to loopback, metadata/private, or
        // cross-origin HTTP even when allow_remote_http is true.
        assert!(validate_redirect_target(
            false,
            &remote_http_start,
            true,
            &loopback_http_url
        )
        .is_err());
        assert!(validate_redirect_target(
            false,
            &remote_http_start,
            true,
            &metadata_http_url
        )
        .is_err());
        assert!(validate_redirect_target(
            false,
            &remote_http_start,
            true,
            &other_remote_http_url
        )
        .is_err());
        assert!(validate_redirect_target(
            false,
            &remote_http_start,
            true,
            &file_url
        )
        .is_err());

        let rt = TokioRuntime::new().unwrap();
        let client = build_checkpoint_http_client(
            "https://example.com/v1/checkpoint/latest",
            Duration::from_secs(5),
            false,
        )
        .expect("build https-only client");
        let err = rt
            .block_on(client.get("http://127.0.0.1:1/").send())
            .expect_err("https-only client must reject plain http");
        assert!(!err.is_timeout());

        // End-to-end: loopback HTTP redirecting to remote HTTP must be rejected.
        let (addr, shutdown_tx, handle) = rt.block_on(async {
            let router = Router::new().route(
                CHECKPOINT_LATEST_PATH,
                get(|| async {
                    (
                        StatusCode::FOUND,
                        [(
                            header::LOCATION,
                            "http://example.com/v1/checkpoint/latest",
                        )],
                    )
                }),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .unwrap();
            let addr = listener.local_addr().unwrap();
            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            let handle = tokio::spawn(async move {
                let _ = axum::serve(listener, router)
                    .with_graceful_shutdown(async move {
                        let _ = rx.await;
                    })
                    .await;
            });
            (addr, tx, handle)
        });
        let err = rt
            .block_on(fetch_checkpoint_bundle_with_limit(
                &format!("http://{}", addr),
                Duration::from_secs(5),
                MAX_BUNDLE_RESPONSE_BYTES,
                true,
            ))
            .expect_err("loopback-to-remote HTTP redirect must be rejected");
        assert!(
            err.contains("loopback") || err.contains("redirect"),
            "unexpected error: {}",
            err
        );
        let _ = shutdown_tx.send(());
        let _ = rt.block_on(handle);
    }

    #[test]
    fn test_concurrent_latest_requests_share_cached_json() {
        let era_epoch_count = 20_000;
        let src_dir = TempDir::new();
        let src_dm = make_data_man(src_dir.path());
        let (era_hash, _) = anchor_sample_source(&src_dm, era_epoch_count);
        let rt = TokioRuntime::new().unwrap();

        let (addr, shutdown_tx, server_handle) =
            rt.block_on(start_test_server(src_dm, era_epoch_count));
        let url = format!("http://{}{}", addr, CHECKPOINT_LATEST_PATH);

        let bodies: Vec<Vec<u8>> = rt.block_on(async {
            let client = reqwest::Client::builder().no_proxy().build().unwrap();
            let mut handles = Vec::new();
            for _ in 0..8 {
                let c = client.clone();
                let u = url.clone();
                handles.push(tokio::spawn(async move {
                    let resp = c.get(&u).send().await.unwrap();
                    assert_eq!(resp.status(), StatusCode::OK);
                    resp.bytes().await.unwrap().to_vec()
                }));
            }
            let mut out = Vec::with_capacity(handles.len());
            for h in handles {
                out.push(h.await.unwrap());
            }
            out
        });

        assert_eq!(bodies.len(), 8);
        for body in &bodies[1..] {
            assert_eq!(body, &bodies[0]);
        }
        let bundle: EraCheckpointBundle =
            serde_json::from_slice(&bodies[0]).expect("valid bundle JSON");
        assert_eq!(bundle.era_pivot_hash, era_hash);

        let _ = shutdown_tx.send(());
        let _ = rt.block_on(server_handle);
    }

    #[test]
    fn test_bootstrap_requires_trusted_hash() {
        let dir = TempDir::new();
        let data_man = make_data_man(dir.path());
        let rt = TokioRuntime::new().unwrap();

        for url in [
            "http://example.com/v1/checkpoint/latest",
            "https://example.com/v1/checkpoint/latest",
            "http://127.0.0.1:12540/v1/checkpoint/latest",
        ] {
            let mut conf = Configuration::default();
            conf.raw_conf.checkpoint_sync_url = Some(url.into());
            let err = bootstrap_from_checkpoint_sync_url(
                &rt,
                &data_man,
                &conf,
                NodeType::Full,
            )
            .expect_err("missing trusted hash must be rejected");
            assert!(
                err.contains("checkpoint-sync-trusted-hash"),
                "unexpected error for {}: {}",
                url,
                err
            );
        }
        assert!(is_fresh_for_checkpoint_sync(&data_man));
    }

    #[test]
    fn test_fetch_disables_referer_on_redirect_and_omits_error_body() {
        let rt = TokioRuntime::new().unwrap();
        let saw_referer = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_referer_clone = saw_referer.clone();

        let (addr, shutdown_tx, handle) = rt.block_on(async {
            let router = Router::new()
                .route(
                    "/start",
                    get(|| async {
                        (
                            StatusCode::FOUND,
                            [(header::LOCATION, "/final")],
                        )
                    }),
                )
                .route(
                    "/bad-json",
                    get(|| async {
                        (
                            StatusCode::OK,
                            [(header::CONTENT_TYPE, "application/json")],
                            "\"echoed ?token=supersecret\"",
                        )
                    }),
                )
                .route(
                    "/final",
                    get(move |headers: axum::http::HeaderMap| {
                        let flag = saw_referer_clone.clone();
                        async move {
                            if headers.contains_key(header::REFERER) {
                                flag.store(
                                    true,
                                    std::sync::atomic::Ordering::SeqCst,
                                );
                            }
                            (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "echoed ?token=supersecret",
                            )
                        }
                    }),
                );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .unwrap();
            let addr = listener.local_addr().unwrap();
            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            let handle = tokio::spawn(async move {
                let _ = axum::serve(listener, router)
                    .with_graceful_shutdown(async move {
                        let _ = rx.await;
                    })
                    .await;
            });
            (addr, tx, handle)
        });

        let url = format!("http://{}/start?token=secret", addr);
        let err = rt
            .block_on(fetch_checkpoint_bundle(&url, Duration::from_secs(5)))
            .expect_err("500 response must fail");
        assert!(
            !saw_referer.load(std::sync::atomic::Ordering::SeqCst),
            "Referer header must not be sent on redirect"
        );
        assert!(err.contains("500"), "expected status code in error: {}", err);
        assert!(
            !err.contains("supersecret") && !err.contains("echoed"),
            "error must omit response body: {}",
            err
        );

        let bad_json_url = format!("http://{}/bad-json?token=secret", addr);
        let err = rt
            .block_on(fetch_checkpoint_bundle(
                &bad_json_url,
                Duration::from_secs(5),
            ))
            .expect_err("invalid bundle JSON must fail");
        assert!(
            err.contains("line 1"),
            "expected decode position in error: {}",
            err
        );
        assert!(
            !err.contains("supersecret") && !err.contains("echoed"),
            "decode error must omit response content: {}",
            err
        );

        let _ = shutdown_tx.send(());
        let _ = rt.block_on(handle);
    }

    #[test]
    fn test_cancelled_latest_request_still_populates_cache() {
        let era_epoch_count = 20_000;
        let src_dir = TempDir::new();
        let src_dm = make_data_man(src_dir.path());
        let (era_hash, _) = anchor_sample_source(&src_dm, era_epoch_count);

        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let started_tx = std::sync::Mutex::new(Some(started_tx));
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let release_rx = std::sync::Mutex::new(release_rx);

        let state = CheckpointServerState {
            data_man: src_dm,
            era_epoch_count,
            pow_config: test_pow_config(),
            latest_cache: Arc::new(std::sync::Mutex::new(
                LatestBundleCacheState {
                    cached: None,
                    last_not_ready: None,
                    in_flight: None,
                },
            )),
            on_export_start: Some(Arc::new(move || {
                if let Some(tx) = started_tx.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                let _ = release_rx.lock().unwrap().recv();
            })),
        };

        let rt = TokioRuntime::new().unwrap();
        rt.block_on(async {
            let state_clone = state.clone();
            let req = tokio::spawn(async move {
                get_or_build_latest_bundle(&state_clone).await
            });
            // Wait deterministically until the detached rebuild has started.
            tokio::time::timeout(Duration::from_secs(5), started_rx)
                .await
                .expect("rebuild should start")
                .expect("started channel");
            req.abort();
            let _ = req.await;
            // Release the detached rebuild so it finishes and populates cache.
            let _ = release_tx.send(());

            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let populated = state
                        .latest_cache
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .cached
                        .as_ref()
                        .is_some_and(|c| c.era_pivot_hash == era_hash);
                    if populated {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("detached rebuild must populate cache after cancel");

            match get_or_build_latest_bundle(&state).await {
                LatestBundleOutcome::Ready(entry) => {
                    assert_eq!(entry.era_pivot_hash, era_hash);
                }
                _ => panic!("expected cache hit"),
            }
        });
    }

    #[test]
    fn test_stale_pivot_export_does_not_evict_newer_cached_pivot() {
        let era_epoch_count = 20_000;
        let src_dir = TempDir::new();
        let src_dm = make_data_man(src_dir.path());
        let (era_a, _) = anchor_sample_source(&src_dm, era_epoch_count);

        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let started_tx = std::sync::Mutex::new(Some(started_tx));
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let release_rx = std::sync::Mutex::new(release_rx);

        let state = CheckpointServerState {
            data_man: src_dm.clone(),
            era_epoch_count,
            pow_config: test_pow_config(),
            latest_cache: Arc::new(std::sync::Mutex::new(
                LatestBundleCacheState {
                    cached: None,
                    last_not_ready: None,
                    in_flight: None,
                },
            )),
            on_export_start: Some(Arc::new(move || {
                if let Some(tx) = started_tx.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                let _ = release_rx.lock().unwrap().recv();
            })),
        };

        let rt = TokioRuntime::new().unwrap();
        rt.block_on(async {
            let state_clone = state.clone();
            let stale_req = tokio::spawn(async move {
                get_or_build_latest_bundle(&state_clone).await
            });
            tokio::time::timeout(Duration::from_secs(5), started_rx)
                .await
                .expect("stale rebuild should start")
                .expect("started channel");

            // Advance to pivot B and simulate B already being cached and owning
            // `in_flight` while pivot A's export is still paused.
            let era_b = H256::from_low_u64_be(0xbbbb);
            let cached_b = CachedLatestBundle {
                era_pivot_hash: era_b,
                era_epoch: era_epoch_count * 2,
                bundle_hash: H256::from_low_u64_be(0xcccc),
                json_bytes: Bytes::from_static(b"{}"),
            };
            {
                let mut guard = state.latest_cache.lock().unwrap();
                guard.cached = Some(cached_b.clone());
                let (_tx, rx) = tokio::sync::watch::channel(None);
                guard.in_flight = Some((era_b, rx));
            }
            let _ = release_tx.send(());

            // Original waiter still receives its outcome for pivot A.
            match stale_req.await.unwrap() {
                LatestBundleOutcome::Ready(entry) => {
                    assert_eq!(entry.era_pivot_hash, era_a);
                }
                _ => panic!("expected original waiter to receive pivot A"),
            }
            // Pivot B must remain cached.
            let guard = state.latest_cache.lock().unwrap();
            assert_eq!(
                guard.cached.as_ref().map(|c| c.era_pivot_hash),
                Some(era_b)
            );
            assert_eq!(
                guard.in_flight.as_ref().map(|(p, _)| *p),
                Some(era_b)
            );
        });
    }

    #[test]
    fn test_fetch_rejects_unpinned_remote_http_initial_url() {
        let rt = TokioRuntime::new().unwrap();
        let err = rt
            .block_on(fetch_checkpoint_bundle(
                "http://example.com/v1/checkpoint/latest",
                Duration::from_secs(1),
            ))
            .expect_err("unpinned remote HTTP initial URL must fail");
        assert!(
            err.contains("refusing unpinned remote HTTP"),
            "unexpected error: {}",
            err
        );
    }

    #[test]
    fn test_bootstrap_rejects_sync_state_starting_epoch() {
        let dir = TempDir::new();
        let data_man = make_data_man(dir.path());
        let rt = TokioRuntime::new().unwrap();

        let mut conf = Configuration::default();
        conf.raw_conf.checkpoint_sync_url =
            Some("https://example.com/v1/checkpoint/latest".into());
        conf.raw_conf.sync_state_starting_epoch = Some(20_000);
        let err = bootstrap_from_checkpoint_sync_url(
            &rt,
            &data_man,
            &conf,
            NodeType::Full,
        )
        .expect_err("sync_state_starting_epoch must be rejected");
        assert!(
            err.contains("sync_state_starting_epoch"),
            "unexpected error: {}",
            err
        );
    }

    #[test]
    fn test_not_ready_outcome_is_cached_briefly_per_pivot() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let era_epoch_count = 20_000;
        let src_dir = TempDir::new();
        let src_dm = make_data_man(src_dir.path());
        let fake_pivot_a = H256::from_low_u64_be(0xaaaa);
        let fake_pivot_b = H256::from_low_u64_be(0xbbbb);
        src_dm.set_cur_consensus_era_genesis_hash(&fake_pivot_a, &fake_pivot_a);

        let calls = Arc::new(AtomicUsize::new(0));
        let calls_hook = calls.clone();
        let state = CheckpointServerState {
            data_man: src_dm.clone(),
            era_epoch_count,
            pow_config: test_pow_config(),
            latest_cache: Arc::new(std::sync::Mutex::new(
                LatestBundleCacheState {
                    cached: None,
                    last_not_ready: None,
                    in_flight: None,
                },
            )),
            on_export_start: Some(Arc::new(move || {
                calls_hook.fetch_add(1, Ordering::SeqCst);
            })),
        };

        let rt = TokioRuntime::new().unwrap();
        rt.block_on(async {
            assert!(matches!(
                get_or_build_latest_bundle(&state).await,
                LatestBundleOutcome::NotReady { .. }
            ));
            assert_eq!(calls.load(Ordering::SeqCst), 1);

            // Second request for the same non-ready pivot hits TTL cache.
            assert!(matches!(
                get_or_build_latest_bundle(&state).await,
                LatestBundleOutcome::NotReady { .. }
            ));
            assert_eq!(calls.load(Ordering::SeqCst), 1);

            // Switching pivot bypasses the negative cache immediately.
            src_dm
                .set_cur_consensus_era_genesis_hash(&fake_pivot_b, &fake_pivot_b);
            assert!(matches!(
                get_or_build_latest_bundle(&state).await,
                LatestBundleOutcome::NotReady { .. }
            ));
            assert_eq!(calls.load(Ordering::SeqCst), 2);
        });
    }

    #[test]
    fn test_server_enforces_bundle_size_limit_and_pow_compatibility() {
        let era_epoch_count = 4_000;
        let src_dir = TempDir::new();
        let src_dm = make_data_man(src_dir.path());
        anchor_sample_source(&src_dm, era_epoch_count);

        // 1. Misaligned PoW config (pre-CIP86 period 5000 vs era_epoch 4000)
        //    must report NotReady via /status and 503 via /latest.
        let pre_cip86 = ProofOfWorkConfig::new(
            false,
            false,
            "disable",
            None,
            String::new(),
            0,
            None,
            100,
            u64::MAX,
        );
        let state_misaligned = CheckpointServerState {
            data_man: src_dm.clone(),
            era_epoch_count,
            pow_config: pre_cip86,
            latest_cache: Arc::new(std::sync::Mutex::new(
                LatestBundleCacheState {
                    cached: None,
                    last_not_ready: None,
                    in_flight: None,
                },
            )),
            on_export_start: None,
        };
        let rt = TokioRuntime::new().unwrap();
        rt.block_on(async {
            match get_or_build_latest_bundle(&state_misaligned).await {
                LatestBundleOutcome::NotReady { error, .. } => {
                    assert!(
                        error.contains("PoW difficulty adjustment period"),
                        "unexpected error: {}",
                        error
                    );
                }
                _ => panic!("expected NotReady for misaligned PoW config"),
            }
        });

        // 2. Oversized serialized JSON must fail instead of being cached ready.
        let bundle = EraCheckpointBundle::extract_from_data_manager(
            &src_dm,
            era_epoch_count,
            &test_pow_config(),
        )
        .expect("extract valid bundle");
        let err = serialize_bundle_with_limit(&bundle, 16)
            .expect_err("oversized serialized bundle must be rejected");
        assert!(
            err.contains("exceeds limit"),
            "unexpected error: {}",
            err
        );
    }

    #[test]
    fn test_bootstrap_rejects_enable_static_files() {
        let dir = TempDir::new();
        let data_man = make_data_man(dir.path());
        let rt = TokioRuntime::new().unwrap();

        let mut conf_static = Configuration::default();
        conf_static.raw_conf.checkpoint_sync_url =
            Some("http://127.0.0.1:12540/v1/checkpoint/latest".into());
        conf_static.raw_conf.enable_static_files = true;
        let err = bootstrap_from_checkpoint_sync_url(
            &rt,
            &data_man,
            &conf_static,
            NodeType::Full,
        )
        .expect_err("enable_static_files must be rejected");
        assert!(
            err.contains("enable_static_files"),
            "unexpected error: {}",
            err
        );
        assert!(is_fresh_for_checkpoint_sync(&data_man));

        let mut conf_archive = Configuration::default();
        conf_archive.raw_conf.checkpoint_sync_url =
            Some("http://127.0.0.1:12540/v1/checkpoint/latest".into());
        conf_archive.raw_conf.storage_profile = Some("archive".into());
        let err = bootstrap_from_checkpoint_sync_url(
            &rt,
            &data_man,
            &conf_archive,
            NodeType::Full,
        )
        .expect_err("archive storage_profile must be rejected");
        assert!(
            err.contains("archive"),
            "unexpected error: {}",
            err
        );
        assert!(is_fresh_for_checkpoint_sync(&data_man));
    }
}
