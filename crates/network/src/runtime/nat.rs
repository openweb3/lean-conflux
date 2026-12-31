// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{
    ip_utils::{
        map_external_address_cancellable, select_public_address,
        MappedExternalAddress, NatMappingControl,
    },
    node_table::NodeEndpoint,
    NatType, NetworkConfiguration,
};
use log::{debug, info, warn};
use parking_lot::{Condvar, Mutex, RwLock};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    runtime::Handle,
    sync::{oneshot, watch},
};

pub(crate) const NAT_MAPPING_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const NAT_CLEANUP_SHUTDOWN_TIMEOUT: Duration =
    Duration::from_secs(2);

/// Tracks active NAT mapping tasks and in-flight `p2p-nat-unmap` threads so
/// synchronous shutdown can wait boundedly for port unmapping to finish.
#[derive(Clone, Default)]
pub(crate) struct NatCleanupTracker(Arc<(Mutex<usize>, Condvar)>);

struct NatCleanupGuard(NatCleanupTracker);

impl Drop for NatCleanupGuard {
    fn drop(&mut self) {
        let mut count = self.0 .0 .0.lock();
        *count = count.saturating_sub(1);
        if *count == 0 {
            self.0 .0 .1.notify_all();
        }
    }
}

impl NatCleanupTracker {
    pub(crate) fn new() -> Self { Self::default() }

    fn acquire(&self) -> NatCleanupGuard {
        let mut count = self.0 .0.lock();
        *count += 1;
        NatCleanupGuard(self.clone())
    }

    pub(crate) fn wait_timeout(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut count = self.0 .0.lock();
        while *count > 0 {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            if self.0 .1.wait_for(&mut count, deadline - now).timed_out() {
                return *count == 0;
            }
        }
        true
    }
}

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

fn spawn_nat_cleanup(mapped: MappedExternalAddress, guard: NatCleanupGuard) {
    if std::thread::Builder::new()
        .name("p2p-nat-unmap".into())
        .spawn(move || {
            let _guard = guard;
            mapped.cleanup();
        })
        .is_err()
    {
        warn!("Failed to spawn p2p-nat-unmap thread; skipping NAT cleanup");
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
/// `Runtime::shutdown_timeout`, receives cancellation/deadline state to avoid
/// creating unowned leases after timeout or shutdown, and cleans up any
/// mappings that are discarded or active at shutdown.
pub(crate) fn spawn_nat_mapping(
    rt: &Handle, config: &NetworkConfiguration, local_endpoint: NodeEndpoint,
    public_endpoint: Arc<RwLock<NodeEndpoint>>,
    shutdown_rx: watch::Receiver<bool>,
) -> (watch::Receiver<bool>, NatCleanupTracker) {
    spawn_nat_mapping_with_mapper(
        rt,
        config,
        local_endpoint,
        public_endpoint,
        shutdown_rx,
        NAT_MAPPING_TIMEOUT,
        |ep, ctrl| map_external_address_cancellable(&ep, &NatType::Any, &ctrl),
    )
}

fn renewal_delay(lifetime: Duration) -> Duration {
    (lifetime / 2).max(Duration::from_millis(10))
}

fn spawn_nat_mapping_with_mapper<F>(
    rt: &Handle, config: &NetworkConfiguration, local_endpoint: NodeEndpoint,
    public_endpoint: Arc<RwLock<NodeEndpoint>>,
    mut shutdown_rx: watch::Receiver<bool>, timeout: Duration, mapper: F,
) -> (watch::Receiver<bool>, NatCleanupTracker)
where
    F: Fn(NodeEndpoint, Arc<NatMappingControl>) -> Option<MappedExternalAddress>
        + Send
        + Sync
        + 'static,
{
    let tracker = NatCleanupTracker::new();
    if !config.nat_enabled
        || config.public_address.is_some()
        || *shutdown_rx.borrow()
    {
        let (_tx, rx) = watch::channel(true);
        return (rx, tracker);
    }

    let fallback_endpoint = public_endpoint.read().clone();
    let mapper = Arc::new(mapper);
    let initial_mapper = mapper.clone();
    let initial_local = local_endpoint.clone();
    let deadline = tokio::time::Instant::now() + timeout;
    let control = Arc::new(NatMappingControl::new(
        std::time::Instant::now() + timeout,
    ));
    let control_for_thread = control.clone();
    let mapper_guard = tracker.acquire();
    let (ready_tx, ready_rx) = watch::channel(false);
    let (result_tx, mut result_rx) = oneshot::channel();
    if let Err(e) = std::thread::Builder::new()
        .name("p2p-nat-map".into())
        .spawn(move || {
            let _mapper_guard = mapper_guard;
            if let Some(mapped) =
                initial_mapper(initial_local, control_for_thread.clone())
            {
                if control_for_thread.is_cancelled() {
                    mapped.cleanup();
                } else if let Err(dropped) = result_tx.send(mapped) {
                    dropped.cleanup();
                }
            }
        })
    {
        warn!("Failed to spawn p2p-nat-map thread ({:?}); skipping NAT mapping", e);
        let (_tx, rx) = watch::channel(true);
        return (rx, tracker);
    }

    struct CancelOnDrop(Arc<NatMappingControl>);
    impl Drop for CancelOnDrop {
        fn drop(&mut self) { self.0.cancel(); }
    }
    let cancel_on_drop = CancelOnDrop(control.clone());
    let task_guard = tracker.acquire();
    let task_tracker = tracker.clone();

    rt.spawn(async move {
        let _task_guard = task_guard;
        let _cancel_on_drop = cancel_on_drop;
        let active_mapping = tokio::select! {
            biased;
            _ = wait_shutdown(&mut shutdown_rx) => {
                debug!("NAT mapping aborted due to shutdown");
                control.cancel();
                result_rx.close();
                if let Ok(late) = result_rx.try_recv() {
                    spawn_nat_cleanup(late, task_tracker.acquire());
                }
                None
            }
            res = &mut result_rx => {
                if *shutdown_rx.borrow()
                    || tokio::time::Instant::now() >= deadline
                {
                    control.cancel();
                    if let Ok(mapped) = res {
                        spawn_nat_cleanup(mapped, task_tracker.acquire());
                    }
                    None
                } else if let Ok(mapped) = res {
                    info!("NAT mapped to external address {}", mapped.endpoint.address);
                    *public_endpoint.write() = mapped.endpoint.clone();
                    Some(mapped)
                } else {
                    None
                }
            }
            _ = tokio::time::sleep_until(deadline) => {
                debug!("NAT mapping timed out after {:?}", timeout);
                control.cancel();
                result_rx.close();
                if let Ok(late) = result_rx.try_recv() {
                    spawn_nat_cleanup(late, task_tracker.acquire());
                }
                None
            }
        };
        let _ = ready_tx.send(true);
        if let Some(mut mapped) = active_mapping {
            loop {
                let Some(lifetime) = mapped.lease_lifetime else {
                    wait_shutdown(&mut shutdown_rx).await;
                    spawn_nat_cleanup(mapped, task_tracker.acquire());
                    break;
                };
                let renew_at =
                    tokio::time::Instant::now() + renewal_delay(lifetime);
                tokio::select! {
                    biased;
                    _ = wait_shutdown(&mut shutdown_rx) => {
                        spawn_nat_cleanup(mapped, task_tracker.acquire());
                        break;
                    }
                    _ = tokio::time::sleep_until(renew_at) => {}
                }

                let renew_ctrl = Arc::new(NatMappingControl::new(
                    std::time::Instant::now() + timeout,
                ));
                let renew_deadline = tokio::time::Instant::now() + timeout;
                let renew_ctrl_t = renew_ctrl.clone();
                let renew_mapper = mapper.clone();
                let renew_local = local_endpoint.clone();
                let renew_guard = task_tracker.acquire();
                let (renew_tx, mut renew_rx) = oneshot::channel();
                if let Err(e) = std::thread::Builder::new()
                    .name("p2p-nat-renew".into())
                    .spawn(move || {
                        let _renew_guard = renew_guard;
                        if let Some(new_mapped) =
                            renew_mapper(renew_local, renew_ctrl_t.clone())
                        {
                            if renew_ctrl_t.is_cancelled() {
                                new_mapped.cleanup();
                            } else if let Err(dropped) =
                                renew_tx.send(new_mapped)
                            {
                                dropped.cleanup();
                            }
                        }
                    })
                {
                    warn!(
                        "Failed to spawn p2p-nat-renew thread ({:?}); reverting public endpoint",
                        e
                    );
                    *public_endpoint.write() = fallback_endpoint.clone();
                    spawn_nat_cleanup(mapped, task_tracker.acquire());
                    break;
                }

                let renew_outcome = tokio::select! {
                    biased;
                    _ = wait_shutdown(&mut shutdown_rx) => {
                        renew_ctrl.cancel();
                        renew_rx.close();
                        if let Ok(late) = renew_rx.try_recv() {
                            spawn_nat_cleanup(late, task_tracker.acquire());
                        }
                        spawn_nat_cleanup(mapped, task_tracker.acquire());
                        break;
                    }
                    res = &mut renew_rx => {
                        if *shutdown_rx.borrow()
                            || tokio::time::Instant::now() >= renew_deadline
                        {
                            renew_ctrl.cancel();
                            if let Ok(late) = res {
                                spawn_nat_cleanup(late, task_tracker.acquire());
                            }
                            None
                        } else {
                            res.ok()
                        }
                    }
                    _ = tokio::time::sleep_until(renew_deadline) => {
                        renew_ctrl.cancel();
                        renew_rx.close();
                        if let Ok(late) = renew_rx.try_recv() {
                            spawn_nat_cleanup(late, task_tracker.acquire());
                        }
                        None
                    }
                };

                if let Some(new_mapped) = renew_outcome {
                    // Disarm the old cleanup handle before replacing it so
                    // dropping the previous mapping never unmaps the renewed
                    // lease on the same local port.
                    mapped.disarm_cleanup();
                    if new_mapped.endpoint != *public_endpoint.read() {
                        info!(
                            "NAT mapping renewed with updated external address {}",
                            new_mapped.endpoint.address
                        );
                        *public_endpoint.write() = new_mapped.endpoint.clone();
                    }
                    mapped = new_mapped;
                } else {
                    warn!("NAT lease renewal failed; reverting public endpoint");
                    *public_endpoint.write() = fallback_endpoint.clone();
                    spawn_nat_cleanup(mapped, task_tracker.acquire());
                    break;
                }
            }
        }
    });
    (ready_rx, tracker)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DiscoveryConfiguration;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    fn test_nat_config() -> NetworkConfiguration {
        let mut cfg =
            NetworkConfiguration::new(1, DiscoveryConfiguration::default());
        cfg.nat_enabled = true;
        cfg.public_address = None;
        cfg
    }

    #[tokio::test]
    async fn nat_mapping_timeout_marks_ready_cancels_and_cleans_up_late_result() {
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
        let saw_cancelled = Arc::new(AtomicBool::new(false));
        let cleanup_calls = Arc::new(AtomicUsize::new(0));
        let (cleanup_tx, cleanup_rx) = oneshot::channel();
        let cleanup_tx = Arc::new(parking_lot::Mutex::new(Some(cleanup_tx)));
        let saw_cancelled_t = saw_cancelled.clone();
        let cleanup_calls_t = cleanup_calls.clone();

        let (mut ready_rx, _tracker) = spawn_nat_mapping_with_mapper(
            &Handle::current(),
            &cfg,
            initial.clone(),
            public_endpoint.clone(),
            shutdown_rx,
            Duration::from_millis(50),
            move |_, ctrl| {
                std::thread::sleep(Duration::from_millis(150));
                saw_cancelled_t.store(ctrl.is_cancelled(), Ordering::Release);
                let cleanup_calls_t = cleanup_calls_t.clone();
                let cleanup_tx = cleanup_tx.clone();
                Some(MappedExternalAddress::with_cleanup(mapped.clone(), move || {
                    cleanup_calls_t.fetch_add(1, Ordering::SeqCst);
                    if let Some(tx) = cleanup_tx.lock().take() {
                        let _ = tx.send(());
                    }
                }))
            },
        );

        tokio::time::timeout(Duration::from_secs(1), async {
            while !*ready_rx.borrow() {
                ready_rx.changed().await.unwrap();
            }
        })
        .await
        .expect("ready_rx should flip true on timeout");

        tokio::time::timeout(Duration::from_secs(2), cleanup_rx)
            .await
            .expect("cleanup callback should run after timeout")
            .unwrap();
        assert_eq!(public_endpoint.read().address, initial.address);
        assert!(saw_cancelled.load(Ordering::Acquire));
        assert_eq!(cleanup_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn nat_mapping_shutdown_marks_ready_cancels_and_cleans_up() {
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
        let gate_rx = Arc::new(parking_lot::Mutex::new(gate_rx));
        let saw_cancelled = Arc::new(AtomicBool::new(false));
        let cleanup_calls = Arc::new(AtomicUsize::new(0));
        let (cleanup_tx, cleanup_rx) = oneshot::channel();
        let cleanup_tx = Arc::new(parking_lot::Mutex::new(Some(cleanup_tx)));
        let saw_cancelled_t = saw_cancelled.clone();
        let cleanup_calls_t = cleanup_calls.clone();

        let (mut ready_rx, _tracker) = spawn_nat_mapping_with_mapper(
            &Handle::current(),
            &cfg,
            initial.clone(),
            public_endpoint.clone(),
            shutdown_rx,
            Duration::from_secs(5),
            move |_, ctrl| {
                let _ = gate_rx.lock().recv();
                saw_cancelled_t.store(ctrl.is_cancelled(), Ordering::Release);
                let cleanup_calls_t = cleanup_calls_t.clone();
                let cleanup_tx = cleanup_tx.clone();
                Some(MappedExternalAddress::with_cleanup(mapped.clone(), move || {
                    cleanup_calls_t.fetch_add(1, Ordering::SeqCst);
                    if let Some(tx) = cleanup_tx.lock().take() {
                        let _ = tx.send(());
                    }
                }))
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
        tokio::time::timeout(Duration::from_secs(2), cleanup_rx)
            .await
            .expect("cleanup callback should run after shutdown")
            .unwrap();
        assert_eq!(public_endpoint.read().address, initial.address);
        assert!(saw_cancelled.load(Ordering::Acquire));
        assert_eq!(cleanup_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn nat_mapping_discards_and_cleans_up_result_ready_past_deadline() {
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
        let cleanup_calls = Arc::new(AtomicUsize::new(0));
        let (cleanup_tx, cleanup_rx) = oneshot::channel();
        let cleanup_tx = Arc::new(parking_lot::Mutex::new(Some(cleanup_tx)));
        let cleanup_calls_t = cleanup_calls.clone();

        let (mut ready_rx, _tracker) = spawn_nat_mapping_with_mapper(
            &Handle::current(),
            &cfg,
            initial.clone(),
            public_endpoint.clone(),
            shutdown_rx,
            Duration::ZERO,
            move |_, _| {
                let cleanup_calls_t = cleanup_calls_t.clone();
                let cleanup_tx = cleanup_tx.clone();
                Some(MappedExternalAddress::with_cleanup(mapped.clone(), move || {
                    cleanup_calls_t.fetch_add(1, Ordering::SeqCst);
                    if let Some(tx) = cleanup_tx.lock().take() {
                        let _ = tx.send(());
                    }
                }))
            },
        );

        tokio::time::timeout(Duration::from_secs(1), async {
            while !*ready_rx.borrow() {
                ready_rx.changed().await.unwrap();
            }
        })
        .await
        .expect("ready_rx should flip true immediately");

        tokio::time::timeout(Duration::from_secs(2), cleanup_rx)
            .await
            .expect("cleanup callback should run for late result")
            .unwrap();
        assert_eq!(public_endpoint.read().address, initial.address);
        assert_eq!(cleanup_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn nat_mapping_cleans_up_active_mapping_on_shutdown() {
        let cfg = test_nat_config();
        let initial = NodeEndpoint {
            address: "127.0.0.1:32323".parse().unwrap(),
            udp_port: 32323,
        };
        let mapped = NodeEndpoint {
            address: "203.0.113.13:32323".parse().unwrap(),
            udp_port: 32323,
        };
        let public_endpoint = Arc::new(RwLock::new(initial));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let cleanup_calls = Arc::new(AtomicUsize::new(0));
        let (cleanup_tx, cleanup_rx) = oneshot::channel();
        let cleanup_tx = Arc::new(parking_lot::Mutex::new(Some(cleanup_tx)));
        let cleanup_calls_t = cleanup_calls.clone();

        let (mut ready_rx, _tracker) = spawn_nat_mapping_with_mapper(
            &Handle::current(),
            &cfg,
            mapped.clone(),
            public_endpoint.clone(),
            shutdown_rx,
            Duration::from_secs(5),
            move |_, _| {
                let cleanup_calls_t = cleanup_calls_t.clone();
                let cleanup_tx = cleanup_tx.clone();
                Some(MappedExternalAddress::with_cleanup(mapped.clone(), move || {
                    cleanup_calls_t.fetch_add(1, Ordering::SeqCst);
                    if let Some(tx) = cleanup_tx.lock().take() {
                        let _ = tx.send(());
                    }
                }))
            },
        );

        tokio::time::timeout(Duration::from_secs(1), async {
            while !*ready_rx.borrow() {
                ready_rx.changed().await.unwrap();
            }
        })
        .await
        .unwrap();
        assert_eq!(
            public_endpoint.read().address,
            "203.0.113.13:32323".parse::<std::net::SocketAddr>().unwrap()
        );
        assert_eq!(cleanup_calls.load(Ordering::SeqCst), 0);

        let _ = shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_secs(2), cleanup_rx)
            .await
            .expect("cleanup callback should run on shutdown")
            .unwrap();
        assert_eq!(cleanup_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn nat_mapping_cleans_up_when_task_dropped_without_shutdown_signal() {
        let cfg = test_nat_config();
        let initial = NodeEndpoint {
            address: "127.0.0.1:32323".parse().unwrap(),
            udp_port: 32323,
        };
        let mapped = NodeEndpoint {
            address: "203.0.113.14:32323".parse().unwrap(),
            udp_port: 32323,
        };
        let public_endpoint = Arc::new(RwLock::new(initial));
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let cleanup_calls = Arc::new(AtomicUsize::new(0));
        let (cleanup_tx, cleanup_rx) = oneshot::channel();
        let cleanup_tx = Arc::new(parking_lot::Mutex::new(Some(cleanup_tx)));
        let cleanup_calls_t = cleanup_calls.clone();

        let sub_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let (mut ready_rx, _tracker) = spawn_nat_mapping_with_mapper(
            sub_rt.handle(),
            &cfg,
            mapped.clone(),
            public_endpoint.clone(),
            shutdown_rx,
            Duration::from_secs(5),
            move |_, _| {
                let cleanup_calls_t = cleanup_calls_t.clone();
                let cleanup_tx = cleanup_tx.clone();
                Some(MappedExternalAddress::with_cleanup(mapped.clone(), move || {
                    cleanup_calls_t.fetch_add(1, Ordering::SeqCst);
                    if let Some(tx) = cleanup_tx.lock().take() {
                        let _ = tx.send(());
                    }
                }))
            },
        );

        tokio::time::timeout(Duration::from_secs(1), async {
            while !*ready_rx.borrow() {
                ready_rx.changed().await.unwrap();
            }
        })
        .await
        .unwrap();
        assert_eq!(cleanup_calls.load(Ordering::SeqCst), 0);

        // Shut down the runtime without sending shutdown_tx so the task future
        // holding the active MappedExternalAddress is dropped directly.
        tokio::task::spawn_blocking(move || {
            sub_rt.shutdown_timeout(Duration::from_millis(200));
        })
        .await
        .unwrap();

        tokio::time::timeout(Duration::from_secs(2), cleanup_rx)
            .await
            .expect("Drop must schedule NAT cleanup when task is dropped")
            .unwrap();
        assert_eq!(cleanup_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn nat_cleanup_tracker_waits_for_shutdown_unmap() {
        let cfg = test_nat_config();
        let initial = NodeEndpoint {
            address: "127.0.0.1:32323".parse().unwrap(),
            udp_port: 32323,
        };
        let mapped = NodeEndpoint {
            address: "203.0.113.15:32323".parse().unwrap(),
            udp_port: 32323,
        };
        let public_endpoint = Arc::new(RwLock::new(initial));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let cleanup_done = Arc::new(AtomicBool::new(false));
        let cleanup_done_t = cleanup_done.clone();

        let (mut ready_rx, tracker) = spawn_nat_mapping_with_mapper(
            &Handle::current(),
            &cfg,
            mapped.clone(),
            public_endpoint,
            shutdown_rx,
            Duration::from_secs(5),
            move |_, _| {
                let cleanup_done_t = cleanup_done_t.clone();
                Some(MappedExternalAddress::with_cleanup(mapped.clone(), move || {
                    std::thread::sleep(Duration::from_millis(150));
                    cleanup_done_t.store(true, Ordering::Release);
                }))
            },
        );

        tokio::time::timeout(Duration::from_secs(1), async {
            while !*ready_rx.borrow() {
                ready_rx.changed().await.unwrap();
            }
        })
        .await
        .unwrap();

        let _ = shutdown_tx.send(true);
        let finished = tokio::task::spawn_blocking(move || {
            tracker.wait_timeout(Duration::from_secs(2))
        })
        .await
        .unwrap();
        assert!(finished);
        assert!(cleanup_done.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn nat_cleanup_tracker_waits_for_mapper_internal_cancellation_cleanup()
    {
        let cfg = test_nat_config();
        let initial = NodeEndpoint {
            address: "127.0.0.1:32323".parse().unwrap(),
            udp_port: 32323,
        };
        let public_endpoint = Arc::new(RwLock::new(initial.clone()));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let internal_cleanup_done = Arc::new(AtomicBool::new(false));
        let internal_cleanup_done_t = internal_cleanup_done.clone();

        let (mut ready_rx, tracker) = spawn_nat_mapping_with_mapper(
            &Handle::current(),
            &cfg,
            initial,
            public_endpoint,
            shutdown_rx,
            Duration::from_secs(5),
            move |_, ctrl| {
                while !ctrl.is_cancelled() {
                    std::thread::sleep(Duration::from_millis(10));
                }
                std::thread::sleep(Duration::from_millis(120));
                internal_cleanup_done_t.store(true, Ordering::Release);
                None
            },
        );

        let _ = shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_secs(1), async {
            while !*ready_rx.borrow() {
                ready_rx.changed().await.unwrap();
            }
        })
        .await
        .unwrap();

        let finished = tokio::task::spawn_blocking(move || {
            tracker.wait_timeout(Duration::from_secs(2))
        })
        .await
        .unwrap();
        assert!(finished);
        assert!(internal_cleanup_done.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn nat_mapping_renews_finite_lease_and_updates_endpoint() {
        let cfg = test_nat_config();
        let initial = NodeEndpoint {
            address: "127.0.0.1:32323".parse().unwrap(),
            udp_port: 32323,
        };
        let ep1 = NodeEndpoint {
            address: "203.0.113.21:32323".parse().unwrap(),
            udp_port: 32323,
        };
        let ep2 = NodeEndpoint {
            address: "203.0.113.22:32324".parse().unwrap(),
            udp_port: 32325,
        };
        let public_endpoint = Arc::new(RwLock::new(initial));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let calls = Arc::new(AtomicUsize::new(0));
        let ep1_cleanups = Arc::new(AtomicUsize::new(0));
        let ep2_cleanups = Arc::new(AtomicUsize::new(0));
        let calls_t = calls.clone();
        let ep1_cleanups_t = ep1_cleanups.clone();
        let ep2_cleanups_t = ep2_cleanups.clone();

        let (mut ready_rx, tracker) = spawn_nat_mapping_with_mapper(
            &Handle::current(),
            &cfg,
            ep1.clone(),
            public_endpoint.clone(),
            shutdown_rx,
            Duration::from_secs(5),
            move |_, _| {
                if calls_t.fetch_add(1, Ordering::SeqCst) == 0 {
                    let c = ep1_cleanups_t.clone();
                    Some(MappedExternalAddress::with_cleanup_and_lifetime(
                        ep1.clone(),
                        Duration::from_millis(120),
                        move || {
                            c.fetch_add(1, Ordering::SeqCst);
                        },
                    ))
                } else {
                    let c = ep2_cleanups_t.clone();
                    Some(MappedExternalAddress::with_cleanup_and_lifetime(
                        ep2.clone(),
                        Duration::from_secs(60),
                        move || {
                            c.fetch_add(1, Ordering::SeqCst);
                        },
                    ))
                }
            },
        );

        tokio::time::timeout(Duration::from_secs(1), async {
            while !*ready_rx.borrow() {
                ready_rx.changed().await.unwrap();
            }
        })
        .await
        .unwrap();

        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if public_endpoint.read().address
                    == "203.0.113.22:32324".parse::<std::net::SocketAddr>().unwrap()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("public endpoint should update on lease renewal");
        assert_eq!(ep1_cleanups.load(Ordering::SeqCst), 0);
        assert_eq!(ep2_cleanups.load(Ordering::SeqCst), 0);

        let _ = shutdown_tx.send(true);
        assert!(
            tokio::task::spawn_blocking(move || {
                tracker.wait_timeout(Duration::from_secs(2))
            })
            .await
            .unwrap()
        );
        assert_eq!(ep1_cleanups.load(Ordering::SeqCst), 0);
        assert_eq!(ep2_cleanups.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn nat_mapping_reverts_public_endpoint_when_renewal_fails() {
        let cfg = test_nat_config();
        let initial = NodeEndpoint {
            address: "127.0.0.1:32323".parse().unwrap(),
            udp_port: 32323,
        };
        let ep1 = NodeEndpoint {
            address: "203.0.113.31:32323".parse().unwrap(),
            udp_port: 32323,
        };
        let public_endpoint = Arc::new(RwLock::new(initial.clone()));
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let calls = Arc::new(AtomicUsize::new(0));
        let ep1_cleanups = Arc::new(AtomicUsize::new(0));
        let calls_t = calls.clone();
        let ep1_cleanups_t = ep1_cleanups.clone();

        let (mut ready_rx, tracker) = spawn_nat_mapping_with_mapper(
            &Handle::current(),
            &cfg,
            initial.clone(),
            public_endpoint.clone(),
            shutdown_rx,
            Duration::from_secs(5),
            move |_, _| {
                if calls_t.fetch_add(1, Ordering::SeqCst) == 0 {
                    let c = ep1_cleanups_t.clone();
                    Some(MappedExternalAddress::with_cleanup_and_lifetime(
                        ep1.clone(),
                        Duration::from_millis(120),
                        move || {
                            c.fetch_add(1, Ordering::SeqCst);
                        },
                    ))
                } else {
                    None
                }
            },
        );

        tokio::time::timeout(Duration::from_secs(1), async {
            while !*ready_rx.borrow() {
                ready_rx.changed().await.unwrap();
            }
        })
        .await
        .unwrap();

        assert!(
            tokio::task::spawn_blocking(move || {
                tracker.wait_timeout(Duration::from_secs(2))
            })
            .await
            .unwrap()
        );
        assert_eq!(public_endpoint.read().address, initial.address);
        assert_eq!(ep1_cleanups.load(Ordering::SeqCst), 1);
    }
}
