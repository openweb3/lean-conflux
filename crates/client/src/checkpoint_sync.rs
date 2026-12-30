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
use cfx_types::H256;
use cfxcore::{
    block_data_manager::BlockDataManager,
    consensus::pos_handler::PosVerifier,
    sync::{
        is_fresh_for_checkpoint_sync, CheckpointStatus, EraCheckpointBundle,
    },
    NodeType,
};
use log::{info, warn};
use reqwest::{redirect, Url};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::runtime::Runtime as TokioRuntime;

pub const CHECKPOINT_LATEST_PATH: &str = "/v1/checkpoint/latest";
pub const CHECKPOINT_STATUS_PATH: &str = "/v1/checkpoint/status";

const DEFAULT_FETCH_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CHECKPOINT_BUNDLE_BYTES: usize = 32 * 1024 * 1024;
const MAX_ERROR_BODY_BYTES: usize = 1024;
const MAX_REDIRECTS: usize = 5;

struct CachedBundle {
    era_pivot_hash: H256,
    stable_hash: H256,
    payload: Bytes,
}

#[derive(Clone)]
struct CheckpointServerState {
    data_man: Arc<BlockDataManager>,
    pos_verifier: Option<Arc<PosVerifier>>,
    era_epoch_count: u64,
    bundle_cache: Arc<tokio::sync::Mutex<Option<CachedBundle>>>,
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
        match target.scheme() {
            "https" => attempt.follow(),
            "http" => {
                if attempt.previous().iter().any(|u| u.scheme() == "https") {
                    return attempt
                        .error("refusing HTTPS-to-HTTP redirect downgrade");
                }
                if !is_loopback_parsed(target) {
                    return attempt
                        .error("refusing redirect to non-loopback HTTP URL");
                }
                attempt.follow()
            }
            _ => attempt.error("refusing redirect to unsupported URL scheme"),
        }
    })
}

async fn fetch_checkpoint_bundle_with_limit(
    url: &str, timeout: Duration, max_bundle_bytes: usize,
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

    let response = client.get(&normalized_url).send().await.map_err(|e| {
        format!(
            "failed to fetch checkpoint bundle from {}: {}",
            safe_origin,
            e.without_url()
        )
    })?;

    let status = response.status();
    if !status.is_success() {
        let err_bytes =
            read_body_bounded(response, MAX_ERROR_BODY_BYTES, false)
                .await
                .unwrap_or_default();
        let snippet = String::from_utf8_lossy(&err_bytes);
        return Err(format!(
            "checkpoint sync server {} returned HTTP {}: {}",
            safe_origin, status, snippet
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
            "failed to decode checkpoint bundle JSON from {}: {}",
            safe_origin, e
        )
    })
}

/// Fetch and deserialize an [`EraCheckpointBundle`] from an HTTP(S) endpoint.
pub async fn fetch_checkpoint_bundle(
    url: &str, timeout: Duration,
) -> Result<EraCheckpointBundle, String> {
    fetch_checkpoint_bundle_with_limit(url, timeout, MAX_CHECKPOINT_BUNDLE_BYTES)
        .await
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
) -> Result<bool, String> {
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
    let trusted_hash = conf.checkpoint_sync_trusted_hash()?;
    let safe_origin = redact_url_for_log(raw_url);

    if !is_fresh_for_checkpoint_sync(data_man) {
        info!(
            "Skipping checkpoint sync from {}: database is already anchored or contains terminals",
            safe_origin
        );
        return Ok(false);
    }

    let normalized_url = normalize_checkpoint_bundle_url(raw_url)?;
    info!(
        "Bootstrapping fresh database from checkpoint sync origin: {}",
        safe_origin
    );
    let bundle = tokio_runtime.block_on(fetch_checkpoint_bundle(
        &normalized_url,
        DEFAULT_FETCH_TIMEOUT,
    ))?;

    let applied = bundle.apply_to_fresh_db(
        data_man,
        conf.raw_conf.era_epoch_count,
        trusted_hash,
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
        if trusted_hash.is_none() {
            warn!(
                "No checkpoint_sync_trusted_hash was configured; verify era_pivot_hash={:?} \
                 at era_epoch={} against an independent source",
                bundle.era_pivot_hash, bundle.era_epoch
            );
        }
    }
    Ok(applied)
}

pub fn build_checkpoint_sync_router(
    data_man: Arc<BlockDataManager>,
    pos_verifier: Option<Arc<PosVerifier>>, era_epoch_count: u64,
) -> Router {
    let state = CheckpointServerState {
        data_man,
        pos_verifier,
        era_epoch_count,
        bundle_cache: Arc::new(tokio::sync::Mutex::new(None)),
    };
    Router::new()
        .route(CHECKPOINT_LATEST_PATH, get(handle_latest))
        .route(CHECKPOINT_STATUS_PATH, get(handle_status))
        .with_state(state)
}

fn build_latest_bundle_bytes(
    data_man: &BlockDataManager, pos_verifier: Option<&PosVerifier>,
    era_epoch_count: u64,
) -> Result<(H256, H256, Bytes), String> {
    let true_genesis_hash = data_man.true_genesis.hash();
    let era_pivot_hash = data_man.get_cur_consensus_era_genesis_hash();
    if era_pivot_hash == true_genesis_hash {
        return Err("No non-zero era checkpoint is available yet".into());
    }
    let min_pivot_epoch = match pos_verifier {
        Some(pos) => {
            let era_header = data_man
                .block_header_by_hash(&era_pivot_hash)
                .ok_or_else(|| {
                    format!(
                        "missing era genesis block header {:?}",
                        era_pivot_hash
                    )
                })?;
            match era_header.pos_reference() {
                Some(pos_ref) => {
                    let pivot_decision = pos
                        .get_pivot_decision(pos_ref)
                        .ok_or_else(|| {
                            "PoS pivot decision for era genesis is not committed yet"
                                .to_string()
                        })?;
                    let height = data_man
                        .block_height_by_hash(&pivot_decision)
                        .ok_or_else(|| {
                            format!(
                                "missing PoW header for era genesis PoS pivot decision {:?}",
                                pivot_decision
                            )
                        })?;
                    Some(height)
                }
                None => None,
            }
        }
        None => None,
    };

    let bundle = EraCheckpointBundle::extract_from_data_manager(
        data_man,
        era_epoch_count,
        None,
        min_pivot_epoch,
    )?;
    let bytes = serde_json::to_vec(&bundle)
        .map_err(|e| format!("failed to serialize checkpoint bundle: {}", e))?;
    Ok((bundle.era_pivot_hash, bundle.stable_hash, Bytes::from(bytes)))
}

async fn handle_latest(
    State(state): State<CheckpointServerState>,
) -> impl IntoResponse {
    // Serialize concurrent builds for the same checkpoint so only one blocking
    // DB extraction runs at a time, and reuse the serialized payload while the
    // checkpoint hashes remain unchanged.
    let mut cache = state.bundle_cache.lock().await;
    let cur_era = state.data_man.get_cur_consensus_era_genesis_hash();
    let cur_stable = state.data_man.get_cur_consensus_era_stable_hash();
    if let Some(cached) = cache.as_ref() {
        if cached.era_pivot_hash == cur_era
            && cached.stable_hash == cur_stable
        {
            return (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/json")],
                cached.payload.clone(),
            )
                .into_response();
        }
    }

    let data_man = state.data_man.clone();
    let pos_verifier = state.pos_verifier.clone();
    let era_epoch_count = state.era_epoch_count;
    let build_res = tokio::task::spawn_blocking(move || {
        build_latest_bundle_bytes(
            &data_man,
            pos_verifier.as_deref(),
            era_epoch_count,
        )
    })
    .await;

    match build_res {
        Ok(Ok((era_pivot_hash, stable_hash, payload))) => {
            *cache = Some(CachedBundle {
                era_pivot_hash,
                stable_hash,
                payload: payload.clone(),
            });
            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/json")],
                payload,
            )
                .into_response()
        }
        Ok(Err(err)) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "error": err })),
        )
            .into_response(),
        Err(join_err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "error": format!("checkpoint extraction task failed: {}", join_err)
            })),
        )
            .into_response(),
    }
}

async fn handle_status(
    State(state): State<CheckpointServerState>,
) -> impl IntoResponse {
    let data_man = state.data_man.clone();
    let era_epoch_count = state.era_epoch_count;
    match tokio::task::spawn_blocking(move || {
        CheckpointStatus::from_data_manager(&data_man, era_epoch_count)
    })
    .await
    {
        Ok(status) => (StatusCode::OK, Json(status)).into_response(),
        Err(join_err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "error": format!("checkpoint status task failed: {}", join_err)
            })),
        )
            .into_response(),
    }
}

pub async fn start_checkpoint_sync_server(
    addr: &str, data_man: Arc<BlockDataManager>,
    pos_verifier: Option<Arc<PosVerifier>>, era_epoch_count: u64,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), String> {
    let router =
        build_checkpoint_sync_router(data_man, pos_verifier, era_epoch_count);
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| format!("failed to bind checkpoint sync server {}: {}", addr, e))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("failed to query checkpoint sync server addr: {}", e))?;
    info!(
        "Checkpoint sync HTTP server listening on http://{}",
        local_addr
    );
    let handle = tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, router).await {
            warn!("Checkpoint sync HTTP server stopped with error: {}", e);
        }
    });
    Ok((local_addr, handle))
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

    fn make_data_man(dir: &std::path::Path) -> Arc<BlockDataManager> {
        initialize_data_manager(
            dir.to_str().unwrap(),
            DbType::Rocksdb,
            Arc::new(PowComputer::new(true)),
            VmFactory::new(1024 * 32),
        )
        .0
    }

    fn anchor_sample_source(
        data_man: &BlockDataManager, era_epoch_count: u64,
    ) -> (H256, H256) {
        let genesis_hash = data_man.true_genesis.hash();
        let mut parent = genesis_hash;
        for height in 1..era_epoch_count {
            let (hash, block) = create_simple_block_impl(
                parent,
                vec![],
                height,
                U256::from(height),
                U256::from(10),
                1,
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
                    height,
                    data_man.get_instance_id(),
                ),
            );
            data_man.insert_executed_epoch_set_hashes_to_db(height, &vec![hash]);
            parent = hash;
        }

        let (era_hash, era_block) = create_simple_block_impl(
            parent,
            vec![],
            era_epoch_count,
            U256::from(era_epoch_count),
            U256::from(10),
            1,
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
                era_epoch_count,
                data_man.get_instance_id(),
            ),
        );
        data_man.insert_epoch_execution_context(
            era_hash,
            EpochExecutionContext {
                start_block_number: 42,
            },
            true,
        );
        data_man.insert_executed_epoch_set_hashes_to_db(
            era_epoch_count,
            &vec![era_hash],
        );

        let stable_epoch = era_epoch_count * 2;
        let (stable_hash, stable_block) = create_simple_block_impl(
            era_hash,
            vec![],
            stable_epoch,
            U256::from(stable_epoch),
            U256::from(10),
            1,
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
        let era_epoch_count = 20;
        let runtime = TokioRuntime::new().expect("tokio runtime");

        let src_dir = TempDir::new();
        let src_dm = make_data_man(src_dir.path());
        let (era_hash, stable_hash) =
            anchor_sample_source(&src_dm, era_epoch_count);

        let (addr, server_handle) = runtime
            .block_on(start_checkpoint_sync_server(
                "127.0.0.1:0",
                src_dm.clone(),
                None,
                era_epoch_count,
            ))
            .expect("start server");
        let base_url = format!("http://{}", addr);

        // Status endpoint reports ready.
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

        // Archive node rejected.
        let archive_dir = TempDir::new();
        let archive_dm = make_data_man(archive_dir.path());
        let mut archive_conf = Configuration::default();
        archive_conf.raw_conf.era_epoch_count = era_epoch_count;
        archive_conf.raw_conf.checkpoint_sync_url = Some(base_url.clone());
        assert!(bootstrap_from_checkpoint_sync_url(
            &runtime,
            &archive_dm,
            &archive_conf,
            NodeType::Archive,
        )
        .is_err());

        // Mismatched trusted hash fails and leaves DB untouched.
        let bad_dir = TempDir::new();
        let bad_dm = make_data_man(bad_dir.path());
        let mut bad_conf = Configuration::default();
        bad_conf.raw_conf.era_epoch_count = era_epoch_count;
        bad_conf.raw_conf.checkpoint_sync_url = Some(base_url.clone());
        bad_conf.raw_conf.checkpoint_sync_trusted_hash =
            Some(format!("{:#x}", H256::from_low_u64_be(0xdead)));
        assert!(bootstrap_from_checkpoint_sync_url(
            &runtime,
            &bad_dm,
            &bad_conf,
            NodeType::Full,
        )
        .is_err());
        assert!(is_fresh_for_checkpoint_sync(&bad_dm));

        // Fresh Full node bootstraps cleanly from base URL.
        let dst_dir = TempDir::new();
        let dst_dm = make_data_man(dst_dir.path());
        let mut dst_conf = Configuration::default();
        dst_conf.raw_conf.era_epoch_count = era_epoch_count;
        dst_conf.raw_conf.checkpoint_sync_url = Some(base_url);
        dst_conf.raw_conf.checkpoint_sync_trusted_hash =
            Some(format!("{:#x}", era_hash));
        assert!(bootstrap_from_checkpoint_sync_url(
            &runtime,
            &dst_dm,
            &dst_conf,
            NodeType::Full,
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
            42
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
        )
        .expect("idempotent restart"));

        server_handle.abort();
    }

    #[test]
    fn test_checkpoint_sync_server_genesis_only_returns_503() {
        let era_epoch_count = 20;
        let runtime = TokioRuntime::new().expect("tokio runtime");

        let genesis_dir = TempDir::new();
        let genesis_dm = make_data_man(genesis_dir.path());
        let (addr, server_handle) = runtime
            .block_on(start_checkpoint_sync_server(
                "127.0.0.1:0",
                genesis_dm,
                None,
                era_epoch_count,
            ))
            .expect("start server");
        let base_url = format!("http://{}", addr);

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

        server_handle.abort();
    }
}
