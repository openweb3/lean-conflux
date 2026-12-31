// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{
    ip_utils::{map_external_address, select_public_address},
    node_table::NodeEndpoint,
    NatType, NetworkConfiguration,
};
use log::{debug, info, warn};
use parking_lot::RwLock;
use std::{sync::Arc, time::Duration};
use tokio::{
    runtime::Handle,
    sync::{oneshot, watch},
};

pub(crate) const NAT_MAPPING_TIMEOUT: Duration = Duration::from_secs(10);

async fn wait_shutdown(shutdown_rx: &mut watch::Receiver<bool>) {
    loop {
        if *shutdown_rx.borrow() {
            return;
        }
        if shutdown_rx.changed().await.is_err() {
            return;
        }
    }
}

/// Compute the initial public endpoint without blocking the event loop on
/// UPnP/NAT-PMP discovery.
pub fn resolve_initial_public_endpoint(
    config: &NetworkConfiguration, local_endpoint: &NodeEndpoint,
) -> NodeEndpoint {
    match config.public_address {
        Some(addr) => NodeEndpoint {
            address: addr,
            udp_port: local_endpoint.udp_port,
        },
        None => {
            let public_address =
                select_public_address(local_endpoint.address.port());
            NodeEndpoint {
                address: public_address,
                udp_port: local_endpoint.udp_port,
            }
        }
    }
}

/// Spawn a non-blocking background task to attempt NAT port mapping when
/// enabled and no explicit `public_address` is configured. Returns a watch
/// receiver that flips to `true` once mapping finishes, times out, or shuts
/// down (or immediately if disabled).
///
/// The blocking UPnP/NAT-PMP probe runs on a dedicated OS thread rather than
/// Tokio's blocking pool so an unresponsive gateway cannot stall
/// `Runtime::shutdown_timeout`, and late results arriving after timeout or
/// shutdown are discarded without mutating `public_endpoint`.
pub fn spawn_nat_mapping(
    rt: &Handle, config: &NetworkConfiguration, local_endpoint: NodeEndpoint,
    public_endpoint: Arc<RwLock<NodeEndpoint>>,
    shutdown_rx: watch::Receiver<bool>,
) -> watch::Receiver<bool> {
    spawn_nat_mapping_with_mapper(
        rt,
        config,
        local_endpoint,
        public_endpoint,
        shutdown_rx,
        NAT_MAPPING_TIMEOUT,
        |ep| map_external_address(&ep, &NatType::Any),
    )
}

fn spawn_nat_mapping_with_mapper<F>(
    rt: &Handle, config: &NetworkConfiguration, local_endpoint: NodeEndpoint,
    public_endpoint: Arc<RwLock<NodeEndpoint>>,
    mut shutdown_rx: watch::Receiver<bool>, timeout: Duration, mapper: F,
) -> watch::Receiver<bool>
where
    F: FnOnce(NodeEndpoint) -> Option<NodeEndpoint> + Send + 'static,
{
    if !config.nat_enabled
        || config.public_address.is_some()
        || *shutdown_rx.borrow()
    {
        let (_tx, rx) = watch::channel(true);
        return rx;
    }

    let deadline = tokio::time::Instant::now() + timeout;
    let (ready_tx, ready_rx) = watch::channel(false);
    let (result_tx, result_rx) = oneshot::channel();
    if let Err(e) = std::thread::Builder::new()
        .name("p2p-nat-map".into())
        .spawn(move || {
            let _ = result_tx.send(mapper(local_endpoint));
        })
    {
        warn!("Failed to spawn p2p-nat-map thread ({:?}); skipping NAT mapping", e);
        let (_tx, rx) = watch::channel(true);
        return rx;
    }

    rt.spawn(async move {
        tokio::select! {
            biased;
            _ = wait_shutdown(&mut shutdown_rx) => {
                debug!("NAT mapping aborted due to shutdown");
            }
            res = result_rx => {
                if !*shutdown_rx.borrow()
                    && tokio::time::Instant::now() < deadline
                {
                    if let Ok(Some(endpoint)) = res {
                        info!("NAT mapped to external address {}", endpoint.address);
                        *public_endpoint.write() = endpoint;
                    }
                }
            }
            _ = tokio::time::sleep_until(deadline) => {
                debug!("NAT mapping timed out after {:?}", timeout);
            }
        }
        let _ = ready_tx.send(true);
    });
    ready_rx
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DiscoveryConfiguration;

    fn test_nat_config() -> NetworkConfiguration {
        let mut cfg =
            NetworkConfiguration::new(1, DiscoveryConfiguration::default());
        cfg.nat_enabled = true;
        cfg.public_address = None;
        cfg
    }

    #[tokio::test]
    async fn nat_mapping_timeout_marks_ready_and_ignores_late_result() {
        let cfg = test_nat_config();
        let initial = NodeEndpoint {
            address: "127.0.0.1:32323".parse().unwrap(),
            udp_port: 32323,
        };
        let mapped = NodeEndpoint {
            address: "203.0.113.10:32323".parse().unwrap(),
            udp_port: 32323,
        };
        let public_endpoint = Arc::new(RwLock::new(initial.clone()));
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);

        let mut ready_rx = spawn_nat_mapping_with_mapper(
            &Handle::current(),
            &cfg,
            initial.clone(),
            public_endpoint.clone(),
            shutdown_rx,
            Duration::from_millis(50),
            move |_| {
                std::thread::sleep(Duration::from_millis(150));
                Some(mapped)
            },
        );

        tokio::time::timeout(Duration::from_secs(1), async {
            while !*ready_rx.borrow() {
                ready_rx.changed().await.unwrap();
            }
        })
        .await
        .expect("ready_rx should flip true on timeout");

        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(public_endpoint.read().address, initial.address);
    }

    #[tokio::test]
    async fn nat_mapping_shutdown_marks_ready_and_suppresses_update() {
        let cfg = test_nat_config();
        let initial = NodeEndpoint {
            address: "127.0.0.1:32323".parse().unwrap(),
            udp_port: 32323,
        };
        let mapped = NodeEndpoint {
            address: "203.0.113.11:32323".parse().unwrap(),
            udp_port: 32323,
        };
        let public_endpoint = Arc::new(RwLock::new(initial.clone()));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (gate_tx, gate_rx) = std::sync::mpsc::sync_channel(0);

        let mut ready_rx = spawn_nat_mapping_with_mapper(
            &Handle::current(),
            &cfg,
            initial.clone(),
            public_endpoint.clone(),
            shutdown_rx,
            Duration::from_secs(5),
            move |_| {
                let _ = gate_rx.recv();
                Some(mapped)
            },
        );

        let _ = shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_secs(1), async {
            while !*ready_rx.borrow() {
                ready_rx.changed().await.unwrap();
            }
        })
        .await
        .expect("ready_rx should flip true on shutdown");

        let _ = gate_tx.send(());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(public_endpoint.read().address, initial.address);
    }

    #[tokio::test]
    async fn nat_mapping_discards_result_ready_past_deadline() {
        let cfg = test_nat_config();
        let initial = NodeEndpoint {
            address: "127.0.0.1:32323".parse().unwrap(),
            udp_port: 32323,
        };
        let mapped = NodeEndpoint {
            address: "203.0.113.12:32323".parse().unwrap(),
            udp_port: 32323,
        };
        let public_endpoint = Arc::new(RwLock::new(initial.clone()));
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);

        let mut ready_rx = spawn_nat_mapping_with_mapper(
            &Handle::current(),
            &cfg,
            initial.clone(),
            public_endpoint.clone(),
            shutdown_rx,
            Duration::ZERO,
            move |_| Some(mapped),
        );

        tokio::time::timeout(Duration::from_secs(1), async {
            while !*ready_rx.borrow() {
                ready_rx.changed().await.unwrap();
            }
        })
        .await
        .expect("ready_rx should flip true immediately");

        assert_eq!(public_endpoint.read().address, initial.address);
    }
}
