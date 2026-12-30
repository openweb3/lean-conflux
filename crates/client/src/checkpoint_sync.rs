// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::configuration::Configuration;
use axum::{
    extract::State, http::StatusCode, response::IntoResponse, routing::get,
    Json, Router,
};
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
const ERROR_BODY_SNIPPET_LEN: usize = 256;

#[derive(Clone)]
struct CheckpointServerState {
    data_man: Arc<BlockDataManager>,
    era_epoch_count: u64,
}

/// Normalize a user-supplied checkpoint sync URL.
///
/// Accepts `http://` or `https://` URLs. If the path is empty or `/`, it is
/// rewritten to [`CHECKPOINT_LATEST_PATH`]; otherwise the path is preserved.
pub fn normalize_checkpoint_bundle_url(raw_url: &str) -> Result<String, String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err("checkpoint_sync_url must not be empty".into());
    }
    let mut parsed = Url::parse(trimmed)
        .map_err(|e| format!("invalid checkpoint_sync_url {:?}: {}", raw_url, e))?;
    match parsed.scheme() {
        "http" | "https" => {}
        scheme => {
            return Err(format!(
                "unsupported checkpoint_sync_url scheme {:?}; expected http or https",
                scheme
            ));
        }
    }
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

/// Fetch and deserialize an [`EraCheckpointBundle`] from an HTTP(S) endpoint.
pub async fn fetch_checkpoint_bundle(
    url: &str, timeout: Duration,
) -> Result<EraCheckpointBundle, String> {
    let normalized_url = normalize_checkpoint_bundle_url(url)?;
    let mut client_builder = reqwest::Client::builder().timeout(timeout);
    if is_loopback_host(&normalized_url) {
        client_builder = client_builder.no_proxy();
    }
    let client = client_builder
        .build()
        .map_err(|e| format!("failed to build HTTP client: {}", e))?;

    let response = client
        .get(&normalized_url)
        .send()
        .await
        .map_err(|e| {
            format!(
                "failed to fetch checkpoint bundle from {}: {}",
                normalized_url, e
            )
        })?;

    let status = response.status();
    if !status.is_success() {
        let body = response.text().await.unwrap_or_default();
        let snippet: String = body.chars().take(ERROR_BODY_SNIPPET_LEN).collect();
        return Err(format!(
            "checkpoint sync server {} returned HTTP {}: {}",
            normalized_url, status, snippet
        ));
    }

    let body = response.bytes().await.map_err(|e| {
        format!(
            "failed to read checkpoint bundle body from {}: {}",
            normalized_url, e
        )
    })?;
    serde_json::from_slice::<EraCheckpointBundle>(&body).map_err(|e| {
        format!(
            "failed to decode checkpoint bundle JSON from {}: {}",
            normalized_url, e
        )
    })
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

    if !is_fresh_for_checkpoint_sync(data_man) {
        info!(
            "Skipping checkpoint sync from {}: database is already anchored or contains terminals",
            raw_url
        );
        return Ok(false);
    }

    let normalized_url = normalize_checkpoint_bundle_url(raw_url)?;
    info!(
        "Bootstrapping fresh database from checkpoint sync URL: {}",
        normalized_url
    );
    let bundle = tokio_runtime
        .block_on(fetch_checkpoint_bundle(&normalized_url, DEFAULT_FETCH_TIMEOUT))?;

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
    match EraCheckpointBundle::extract_from_data_manager(
        &state.data_man,
        state.era_epoch_count,
        None,
    ) {
        Ok(bundle) => (StatusCode::OK, Json(bundle)).into_response(),
        Err(err) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "error": err })),
        )
            .into_response(),
    }
}

async fn handle_status(
    State(state): State<CheckpointServerState>,
) -> impl IntoResponse {
    let status = CheckpointStatus::from_data_manager(
        &state.data_man,
        state.era_epoch_count,
    );
    (StatusCode::OK, Json(status))
}

pub async fn start_checkpoint_sync_server(
    addr: &str, data_man: Arc<BlockDataManager>, era_epoch_count: u64,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), String> {
    let router = build_checkpoint_sync_router(data_man, era_epoch_count);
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
                11,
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
            U256::from(3),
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
                20,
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
    fn test_normalize_checkpoint_bundle_url() {
        assert_eq!(
            normalize_checkpoint_bundle_url("http://127.0.0.1:12540").unwrap(),
            "http://127.0.0.1:12540/v1/checkpoint/latest"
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
        assert!(normalize_checkpoint_bundle_url("ftp://example.com").is_err());
        assert!(normalize_checkpoint_bundle_url("").is_err());
        assert!(normalize_checkpoint_bundle_url("not a url").is_err());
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
        assert_eq!(dst_dm.get_cur_consensus_era_stable_hash(), stable_hash);
        assert!(dst_dm.block_header_by_hash(&era_hash).is_some());
        assert!(dst_dm.block_header_by_hash(&stable_hash).is_some());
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
