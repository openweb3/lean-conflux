// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::configuration::Configuration;
use axum::{
    extract::State, http::StatusCode, response::IntoResponse, routing::get,
    Json, Router,
};
use cfx_tasks::TaskExecutor;
use cfxcore::{
    block_data_manager::BlockDataManager,
    sync::{
        is_fresh_for_checkpoint_sync, CheckpointStatus, EraCheckpointBundle,
    },
    NodeType,
};
use log::{info, warn};
use reqwest::Url;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::runtime::Runtime as TokioRuntime;

pub const CHECKPOINT_LATEST_PATH: &str = "/v1/checkpoint/latest";
pub const CHECKPOINT_STATUS_PATH: &str = "/v1/checkpoint/status";

const DEFAULT_FETCH_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_BUNDLE_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
const MAX_ERROR_BODY_BYTES: usize = 4 * 1024;
const ERROR_BODY_SNIPPET_LEN: usize = 256;
const MAX_HTTP_REDIRECTS: usize = 5;

#[derive(Clone)]
struct CheckpointServerState {
    data_man: Arc<BlockDataManager>,
    era_epoch_count: u64,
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
        format!("invalid checkpoint_sync_url {:?}: {}", raw_url, e)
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
            "checkpoint_sync_url {:?} must include a host",
            raw_url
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
    let Ok(parsed) = Url::parse(url) else {
        return false;
    };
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
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| format!("failed to read HTTP response chunk: {}", e))?
    {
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
    fetch_checkpoint_bundle_with_limit(url, timeout, MAX_BUNDLE_RESPONSE_BYTES)
        .await
}

async fn fetch_checkpoint_bundle_with_limit(
    url: &str, timeout: Duration, max_bytes: usize,
) -> Result<EraCheckpointBundle, String> {
    let normalized_url = normalize_checkpoint_bundle_url(url)?;
    let mut client_builder = reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::limited(MAX_HTTP_REDIRECTS));
    if is_loopback_host(&normalized_url) {
        client_builder = client_builder.no_proxy();
    }
    let client = client_builder
        .build()
        .map_err(|e| format!("failed to build HTTP client: {}", e))?;

    let mut response = client.get(&normalized_url).send().await.map_err(|e| {
        format!(
            "failed to fetch checkpoint bundle from {}: {}",
            normalized_url, e
        )
    })?;

    let status = response.status();
    if !status.is_success() {
        let mut snippet_bytes = Vec::new();
        while let Ok(Some(chunk)) = response.chunk().await {
            let remaining = MAX_ERROR_BODY_BYTES.saturating_sub(snippet_bytes.len());
            if remaining == 0 {
                break;
            }
            let take = remaining.min(chunk.len());
            snippet_bytes.extend_from_slice(&chunk[..take]);
            if snippet_bytes.len() >= MAX_ERROR_BODY_BYTES {
                break;
            }
        }
        let body = String::from_utf8_lossy(&snippet_bytes);
        let snippet: String = body.chars().take(ERROR_BODY_SNIPPET_LEN).collect();
        return Err(format!(
            "checkpoint sync server {} returned HTTP {}: {}",
            normalized_url, status, snippet
        ));
    }

    let body = read_body_with_limit(&mut response, max_bytes).await.map_err(
        |e| {
            format!(
                "failed to read checkpoint bundle body from {}: {}",
                normalized_url, e
            )
        },
    )?;
    serde_json::from_slice::<EraCheckpointBundle>(&body).map_err(|e| {
        format!(
            "failed to decode checkpoint bundle JSON from {}: {}",
            normalized_url, e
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
    let trusted_hash = conf.checkpoint_sync_trusted_hash()?;
    let normalized_url = normalize_checkpoint_bundle_url(raw_url)?;

    if !is_fresh_for_checkpoint_sync(data_man) {
        info!(
            "Skipping checkpoint sync from {}: database is already anchored or contains terminals",
            normalized_url
        );
        return Ok(false);
    }

    info!(
        "Bootstrapping fresh database from checkpoint sync URL: {}",
        normalized_url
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
            "Checkpoint sync bootstrap complete! url={} era_epoch={} era_pivot_hash={:?} \
             stable_epoch={} stable_hash={:?} stable_state_root={:?} \
             boundary_headers={} executed_epoch_sets={}",
            normalized_url,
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
    data_man: Arc<BlockDataManager>, era_epoch_count: u64,
) -> Router {
    let state = CheckpointServerState {
        data_man,
        era_epoch_count,
    };
    Router::new()
        .route(CHECKPOINT_LATEST_PATH, get(handle_latest))
        .route(CHECKPOINT_STATUS_PATH, get(handle_status))
        .with_state(state)
}

async fn handle_latest(
    State(state): State<CheckpointServerState>,
) -> impl IntoResponse {
    let data_man = state.data_man.clone();
    let era_epoch_count = state.era_epoch_count;
    let res = tokio::task::spawn_blocking(move || {
        EraCheckpointBundle::extract_from_data_manager(
            &data_man,
            era_epoch_count,
            None,
        )
    })
    .await;
    match res {
        Ok(Ok(bundle)) => (StatusCode::OK, Json(bundle)).into_response(),
        Ok(Err(err)) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "error": err })),
        )
            .into_response(),
        Err(join_err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "error": format!("checkpoint export task failed: {}", join_err)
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
    let res = tokio::task::spawn_blocking(move || {
        CheckpointStatus::from_data_manager(&data_man, era_epoch_count)
    })
    .await;
    match res {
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
    addr: &str, data_man: Arc<BlockDataManager>, era_epoch_count: u64,
    task_executor: TaskExecutor,
) -> Result<SocketAddr, String> {
    let router = build_checkpoint_sync_router(data_man, era_epoch_count);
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

    async fn start_test_server(
        data_man: Arc<BlockDataManager>, era_epoch_count: u64,
    ) -> (
        SocketAddr,
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<()>,
    ) {
        let router = build_checkpoint_sync_router(data_man, era_epoch_count);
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
        let (boundary_hash, boundary_block) = create_simple_block_impl(
            genesis_hash,
            vec![],
            era_epoch_count - 1,
            U256::from(1),
            U256::from(10),
            1,
            false,
        );
        data_man.insert_block_header(
            boundary_hash,
            Arc::new(boundary_block.block_header.clone()),
            true,
        );
        data_man.insert_local_block_info(
            &boundary_hash,
            LocalBlockInfo::new(
                BlockStatus::Valid,
                10,
                data_man.get_instance_id(),
            ),
        );
        data_man.insert_executed_epoch_set_hashes_to_db(
            era_epoch_count - 1,
            &vec![boundary_hash],
        );

        let (era_hash, era_block) = create_simple_block_impl(
            boundary_hash,
            vec![],
            era_epoch_count,
            U256::from(2),
            U256::from(10),
            2,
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
                20,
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

        let (stable_hash, stable_block) = create_simple_block_impl(
            era_hash,
            vec![],
            era_epoch_count + 4,
            U256::from(3),
            U256::from(10),
            3,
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
                24,
                data_man.get_instance_id(),
            ),
        );
        data_man.insert_executed_epoch_set_hashes_to_db(
            era_epoch_count + 4,
            &vec![stable_hash],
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
        let resp = rt.block_on(async {
            client
                .get(format!("{}{}", base_url, CHECKPOINT_LATEST_PATH))
                .send()
                .await
                .unwrap()
        });
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

        // Anchor source DB and verify status flips to ready=true.
        let (era_hash, stable_hash) =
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
        assert_eq!(status.stable_hash, stable_hash);

        // Bootstrap fresh client DB from the live HTTP server.
        let dst_dir = TempDir::new();
        let dst_dm = make_data_man(dst_dir.path());
        let mut conf = Configuration::default();
        conf.raw_conf.era_epoch_count = era_epoch_count;
        conf.raw_conf.checkpoint_sync_url = Some(base_url.clone());
        conf.raw_conf.checkpoint_sync_trusted_hash =
            Some(format!("0x{:x}", era_hash));

        assert!(bootstrap_from_checkpoint_sync_url(
            &rt,
            &dst_dm,
            &conf,
            NodeType::Full
        )
        .expect("bootstrap succeeds"));
        assert_eq!(dst_dm.get_cur_consensus_era_genesis_hash(), era_hash);
        assert_eq!(dst_dm.get_cur_consensus_era_stable_hash(), stable_hash);

        // Shut down server, then verify restart skips network completely.
        let _ = shutdown_tx.send(());
        let _ = rt.block_on(server_handle);
        assert!(!bootstrap_from_checkpoint_sync_url(
            &rt,
            &dst_dm,
            &conf,
            NodeType::Full
        )
        .expect("idempotent restart skips HTTP"));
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
}
