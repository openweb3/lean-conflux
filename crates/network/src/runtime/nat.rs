// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{
    ip_utils::{
        map_or_renew_external_address, select_public_address,
        MappedExternalAddress, NatMappingControl, NatRenewalTarget,
    },
    node_table::NodeEndpoint,
    NetworkConfiguration,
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
const NAT_RENEW_RETRY_INITIAL_BACKOFF: Duration = Duration::from_secs(5);
const NAT_RENEW_RETRY_MAX_BACKOFF: Duration = Duration::from_secs(60);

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

fn spawn_nat_cleanup(
    mapped: MappedExternalAddress, guard: NatCleanupGuard,
) -> Option<watch::Receiver<bool>> {
    if !mapped.has_exclusive_cleanup_owner() {
        drop(mapped);
        return None;
    }
    let done_rx = mapped.cleanup_done_rx();
    if std::thread::Builder::new()
        .name("p2p-nat-unmap".into())
        .spawn(move || {
            let _guard = guard;
            mapped.cleanup();
        })
        .is_err()
    {
        warn!("Failed to spawn p2p-nat-unmap thread; falling back to drop cleanup");
    }
    done_rx
}

fn expire_current_lease_if_due(
    current: &mut Option<(MappedExternalAddress, tokio::time::Instant)>,
    public_endpoint: &Arc<RwLock<NodeEndpoint>>,
    fallback_endpoint: &NodeEndpoint, task_tracker: &NatCleanupTracker,
    pending_cleanups: &mut Vec<watch::Receiver<bool>>,
    now: tokio::time::Instant,
) {
    if current.as_ref().is_some_and(|(_, exp)| now >= *exp) {
        warn!("NAT lease expired before renewal succeeded; reverting public endpoint");
        *public_endpoint.write() = fallback_endpoint.clone();
        if let Some((expired, _)) = current.take() {
            if let Some(done_rx) =
                spawn_nat_cleanup(expired, task_tracker.acquire())
            {
                pending_cleanups.push(done_rx);
            }
        }
    }
}

async fn wait_pending_before_remap(
    pending_cleanups: &mut Vec<watch::Receiver<bool>>,
    pending_workers: &mut Vec<oneshot::Receiver<()>>,
    current: &mut Option<(MappedExternalAddress, tokio::time::Instant)>,
    public_endpoint: &Arc<RwLock<NodeEndpoint>>,
    fallback_endpoint: &NodeEndpoint, task_tracker: &NatCleanupTracker,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> bool {
    loop {
        expire_current_lease_if_due(
            current,
            public_endpoint,
            fallback_endpoint,
            task_tracker,
            pending_cleanups,
            tokio::time::Instant::now(),
        );
        let lease_expiry_fut = async {
            match current.as_ref().map(|(_, exp)| *exp) {
                Some(exp) => tokio::time::sleep_until(exp).await,
                None => std::future::pending::<()>().await,
            }
        };
        if let Some(worker_rx) = pending_workers.last_mut() {
            tokio::select! {
                biased;
                _ = wait_shutdown(shutdown_rx) => return false,
                _ = lease_expiry_fut => {}
                _ = worker_rx => {
                    pending_workers.pop();
                }
            }
            continue;
        }
        if let Some(done_rx) = pending_cleanups.last_mut() {
            if *done_rx.borrow() {
                pending_cleanups.pop();
                continue;
            }
            tokio::select! {
                biased;
                _ = wait_shutdown(shutdown_rx) => return false,
                _ = lease_expiry_fut => {}
                res = done_rx.changed() => {
                    if res.is_err() || *done_rx.borrow() {
                        pending_cleanups.pop();
                    }
                }
            }
            continue;
        }
        return true;
    }
}

fn attach_drop_guard(
    mapped: &mut MappedExternalAddress, tracker: &NatCleanupTracker,
) {
    let tracker = tracker.clone();
    mapped.set_drop_guard_factory(move || Box::new(tracker.acquire()));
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
        |ep, target, ctrl| map_or_renew_external_address(&ep, target, &ctrl),
    )
}

fn mapped_expiry_instant(
    mapped: &MappedExternalAddress, now: tokio::time::Instant,
) -> Option<tokio::time::Instant> {
    if let Some(exp) = mapped.lease_expires_at {
        Some(tokio::time::Instant::from_std(exp))
    } else {
        mapped.lease_lifetime.map(|lt| now + lt)
    }
}

fn renewal_delay(lifetime: Duration) -> Duration {
    (lifetime / 2).max(Duration::from_millis(10))
}

fn initial_retry_backoff(lifetime: Duration) -> Duration {
    (lifetime / 4)
        .max(Duration::from_millis(10))
        .min(NAT_RENEW_RETRY_INITIAL_BACKOFF)
}

fn spawn_nat_mapping_with_mapper<F>(
    rt: &Handle, config: &NetworkConfiguration, local_endpoint: NodeEndpoint,
    public_endpoint: Arc<RwLock<NodeEndpoint>>,
    mut shutdown_rx: watch::Receiver<bool>, timeout: Duration, mapper: F,
) -> (watch::Receiver<bool>, NatCleanupTracker)
where
    F: Fn(
            NodeEndpoint,
            NatRenewalTarget,
            Arc<NatMappingControl>,
        ) -> Option<MappedExternalAddress>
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
    let initial_tracker = tracker.clone();
    let (ready_tx, ready_rx) = watch::channel(false);
    let (result_tx, mut result_rx) = oneshot::channel();
    if let Err(e) = std::thread::Builder::new()
        .name("p2p-nat-map".into())
        .spawn(move || {
            let _mapper_guard = mapper_guard;
            if let Some(mut mapped) = initial_mapper(
                initial_local,
                NatRenewalTarget::Any,
                control_for_thread.clone(),
            ) {
                attach_drop_guard(&mut mapped, &initial_tracker);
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
        // Declared first so any active `MappedExternalAddress` drops and
        // attaches its fallback cleanup tracker guard before `_task_guard`
        // releases its count.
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
                let now = tokio::time::Instant::now();
                if *shutdown_rx.borrow() || now >= deadline {
                    control.cancel();
                    if let Ok(mapped) = res {
                        spawn_nat_cleanup(mapped, task_tracker.acquire());
                    }
                    None
                } else if let Ok(mapped) = res {
                    if mapped_expiry_instant(&mapped, now)
                        .is_some_and(|exp| exp <= now)
                    {
                        warn!("NAT mapping arrived already expired; discarding");
                        spawn_nat_cleanup(mapped, task_tracker.acquire());
                        None
                    } else {
                        info!("NAT mapped to external address {}", mapped.endpoint.address);
                        *public_endpoint.write() = mapped.endpoint.clone();
                        Some(mapped)
                    }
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
        if let Some(mapped) = active_mapping {
            let now = tokio::time::Instant::now();
            let Some(initial_exp) = mapped_expiry_instant(&mapped, now) else {
                wait_shutdown(&mut shutdown_rx).await;
                spawn_nat_cleanup(mapped, task_tracker.acquire());
                return;
            };

            let initial_remaining = initial_exp.saturating_duration_since(now);
            let mut base_backoff = initial_retry_backoff(initial_remaining);
            let mut retry_backoff = base_backoff;
            let mut max_backoff = NAT_RENEW_RETRY_MAX_BACKOFF.max(base_backoff);
            let mut next_attempt_at =
                (now + renewal_delay(initial_remaining)).min(initial_exp);
            let mut current: Option<(
                MappedExternalAddress,
                tokio::time::Instant,
            )> = Some((mapped, initial_exp));
            let mut pending_cleanups: Vec<watch::Receiver<bool>> = Vec::new();
            let mut pending_workers: Vec<oneshot::Receiver<()>> = Vec::new();

            loop {
                if current
                    .as_ref()
                    .is_some_and(|(m, _)| m.lease_lifetime.is_none())
                {
                    wait_shutdown(&mut shutdown_rx).await;
                    if let Some((active, _)) = current.take() {
                        let _ = spawn_nat_cleanup(active, task_tracker.acquire());
                    }
                    break;
                }

                let wake_at = match current.as_ref() {
                    Some((_, exp)) => next_attempt_at.min(*exp),
                    None => next_attempt_at,
                };
                tokio::select! {
                    biased;
                    _ = wait_shutdown(&mut shutdown_rx) => {
                        if let Some((active, _)) = current.take() {
                            let _ = spawn_nat_cleanup(active, task_tracker.acquire());
                        }
                        break;
                    }
                    _ = tokio::time::sleep_until(wake_at) => {}
                }

                let now = tokio::time::Instant::now();
                if current.as_ref().is_some_and(|(_, exp)| now >= *exp) {
                    warn!("NAT lease expired before renewal succeeded; reverting public endpoint");
                    *public_endpoint.write() = fallback_endpoint.clone();
                    if let Some((expired, _)) = current.take() {
                        if let Some(done_rx) =
                            spawn_nat_cleanup(expired, task_tracker.acquire())
                        {
                            pending_cleanups.push(done_rx);
                        }
                    }
                }
                if now < next_attempt_at {
                    continue;
                }

                if !wait_pending_before_remap(
                    &mut pending_cleanups,
                    &mut pending_workers,
                    &mut current,
                    &public_endpoint,
                    &fallback_endpoint,
                    &task_tracker,
                    &mut shutdown_rx,
                )
                .await
                {
                    if let Some((active, _)) = current.take() {
                        let _ =
                            spawn_nat_cleanup(active, task_tracker.acquire());
                    }
                    break;
                }

                let target = current
                    .as_ref()
                    .map_or(NatRenewalTarget::Any, |(m, _)| m.renewal_target());
                let existing_owner = current
                    .as_ref()
                    .and_then(|(m, _)| m.weak_cleanup_owner());
                let renew_ctrl = Arc::new(NatMappingControl::new(
                    std::time::Instant::now() + timeout,
                ));
                let _cancel_renew_on_drop = CancelOnDrop(renew_ctrl.clone());
                let renew_deadline = tokio::time::Instant::now() + timeout;
                let renew_ctrl_t = renew_ctrl.clone();
                let renew_mapper = mapper.clone();
                let renew_local = local_endpoint.clone();
                let renew_guard = task_tracker.acquire();
                let worker_tracker = task_tracker.clone();
                let (worker_done_tx, worker_done_rx) = oneshot::channel();
                let (renew_tx, mut renew_rx) = oneshot::channel();
                if let Err(e) = std::thread::Builder::new()
                    .name("p2p-nat-renew".into())
                    .spawn(move || {
                        let _renew_guard = renew_guard;
                        let _worker_done_tx = worker_done_tx;
                        if let Some(mut new_mapped) = renew_mapper(
                            renew_local,
                            target,
                            renew_ctrl_t.clone(),
                        ) {
                            attach_drop_guard(&mut new_mapped, &worker_tracker);
                            if let Some(ref existing) = existing_owner {
                                new_mapped
                                    .adopt_existing_owner_if_same_key(existing);
                            }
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
                        "Failed to spawn p2p-nat-renew thread ({:?}); will retry",
                        e
                    );
                    let now = tokio::time::Instant::now();
                    if current.as_ref().is_some_and(|(_, exp)| now >= *exp) {
                        *public_endpoint.write() = fallback_endpoint.clone();
                        if let Some((expired, _)) = current.take() {
                            if let Some(done_rx) = spawn_nat_cleanup(
                                expired,
                                task_tracker.acquire(),
                            ) {
                                pending_cleanups.push(done_rx);
                            }
                        }
                    }
                    next_attempt_at = now + retry_backoff;
                    retry_backoff = (retry_backoff * 2).min(max_backoff);
                    continue;
                }

                let mut expired_published = false;
                let mut shutdown_now = false;
                let renew_outcome = loop {
                    let expiry_deadline = if !expired_published {
                        current.as_ref().map(|(_, exp)| *exp)
                    } else {
                        None
                    };
                    let lease_expiry_fut = async {
                        match expiry_deadline {
                            Some(exp) => tokio::time::sleep_until(exp).await,
                            None => std::future::pending::<()>().await,
                        }
                    };
                    tokio::select! {
                        biased;
                        _ = wait_shutdown(&mut shutdown_rx) => {
                            renew_ctrl.cancel();
                            renew_rx.close();
                            if let Ok(late) = renew_rx.try_recv() {
                                let _ = spawn_nat_cleanup(late, task_tracker.acquire());
                            }
                            if let Some((active, _)) = current.take() {
                                let _ = spawn_nat_cleanup(active, task_tracker.acquire());
                            }
                            shutdown_now = true;
                            break None;
                        }
                        res = &mut renew_rx => {
                            if *shutdown_rx.borrow()
                                || tokio::time::Instant::now() >= renew_deadline
                            {
                                renew_ctrl.cancel();
                                if let Ok(late) = res {
                                    if let Some(done_rx) = spawn_nat_cleanup(
                                        late,
                                        task_tracker.acquire(),
                                    ) {
                                        pending_cleanups.push(done_rx);
                                    }
                                }
                                pending_workers.push(worker_done_rx);
                                break None;
                            }
                            break res.ok();
                        }
                        _ = tokio::time::sleep_until(renew_deadline) => {
                            renew_ctrl.cancel();
                            renew_rx.close();
                            if let Ok(late) = renew_rx.try_recv() {
                                if let Some(done_rx) = spawn_nat_cleanup(
                                    late,
                                    task_tracker.acquire(),
                                ) {
                                    pending_cleanups.push(done_rx);
                                }
                            }
                            pending_workers.push(worker_done_rx);
                            break None;
                        }
                        _ = lease_expiry_fut => {
                            warn!("NAT lease expired while renewal was in flight; publishing fallback");
                            *public_endpoint.write() = fallback_endpoint.clone();
                            expired_published = true;
                        }
                    }
                };
                if shutdown_now {
                    break;
                }

                let now = tokio::time::Instant::now();
                let accepted_new = match renew_outcome {
                    Some(new_mapped) => {
                        if mapped_expiry_instant(&new_mapped, now)
                            .is_some_and(|exp| exp <= now)
                        {
                            warn!("NAT renewal arrived already expired; discarding");
                            if let Some(done_rx) = spawn_nat_cleanup(
                                new_mapped,
                                task_tracker.acquire(),
                            ) {
                                pending_cleanups.push(done_rx);
                            }
                            None
                        } else {
                            Some(new_mapped)
                        }
                    }
                    None => None,
                };
                if let Some(new_mapped) = accepted_new {
                    if new_mapped.endpoint != *public_endpoint.read() {
                        info!(
                            "NAT mapping renewed with updated external address {}",
                            new_mapped.endpoint.address
                        );
                        *public_endpoint.write() = new_mapped.endpoint.clone();
                    }
                    if let Some((old_mapped, _)) = current.take() {
                        let same_lease = old_mapped.lease_key().is_some()
                            && old_mapped.lease_key() == new_mapped.lease_key();
                        if same_lease {
                            // Shared cleanup owner keeps refcount > 0 on `new_mapped`.
                            drop(old_mapped);
                        } else if let Some(done_rx) = spawn_nat_cleanup(
                            old_mapped,
                            task_tracker.acquire(),
                        ) {
                            pending_cleanups.push(done_rx);
                        }
                    }
                    if let Some(new_exp) =
                        mapped_expiry_instant(&new_mapped, now)
                    {
                        let remaining = new_exp.saturating_duration_since(now);
                        base_backoff = initial_retry_backoff(remaining);
                        retry_backoff = base_backoff;
                        max_backoff =
                            NAT_RENEW_RETRY_MAX_BACKOFF.max(base_backoff);
                        next_attempt_at =
                            (now + renewal_delay(remaining)).min(new_exp);
                        current = Some((new_mapped, new_exp));
                    } else {
                        current = Some((new_mapped, now));
                    }
                } else {
                    if expired_published
                        || current.as_ref().is_some_and(|(_, exp)| now >= *exp)
                    {
                        warn!("NAT lease renewal failed past expiry; reverting public endpoint and retrying");
                        *public_endpoint.write() = fallback_endpoint.clone();
                        if let Some((expired, _)) = current.take() {
                            if let Some(done_rx) = spawn_nat_cleanup(
                                expired,
                                task_tracker.acquire(),
                            ) {
                                pending_cleanups.push(done_rx);
                            }
                        }
                    } else {
                        debug!(
                            "NAT lease renewal failed transiently; keeping current mapping and retrying in {:?}",
                            retry_backoff
                        );
                    }
                    next_attempt_at = now + retry_backoff;
                    retry_backoff = (retry_backoff * 2).min(max_backoff);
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
            move |_, _, ctrl| {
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
            move |_, _, ctrl| {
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
            move |_, _, _| {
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
            move |_, _, _| {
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

        let cleanup_done = Arc::new(AtomicBool::new(false));
        let cleanup_done_t = cleanup_done.clone();

        let sub_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let (mut ready_rx, tracker) = spawn_nat_mapping_with_mapper(
            sub_rt.handle(),
            &cfg,
            mapped.clone(),
            public_endpoint.clone(),
            shutdown_rx,
            Duration::from_secs(5),
            move |_, _, _| {
                let cleanup_calls_t = cleanup_calls_t.clone();
                let cleanup_done_t = cleanup_done_t.clone();
                let cleanup_tx = cleanup_tx.clone();
                Some(MappedExternalAddress::with_cleanup(mapped.clone(), move || {
                    std::thread::sleep(Duration::from_millis(150));
                    cleanup_calls_t.fetch_add(1, Ordering::SeqCst);
                    cleanup_done_t.store(true, Ordering::Release);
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

        let finished = tokio::task::spawn_blocking(move || {
            tracker.wait_timeout(Duration::from_secs(2))
        })
        .await
        .unwrap();
        assert!(finished);
        assert!(cleanup_done.load(Ordering::Acquire));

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
            move |_, _, _| {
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
            move |_, _, ctrl| {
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
            move |_, _, _| {
                if calls_t.fetch_add(1, Ordering::SeqCst) == 0 {
                    let c = ep1_cleanups_t.clone();
                    Some(MappedExternalAddress::with_cleanup_lifetime_and_key(
                        ep1.clone(),
                        Duration::from_millis(120),
                        42,
                        move || {
                            c.fetch_add(1, Ordering::SeqCst);
                        },
                    ))
                } else {
                    let c = ep2_cleanups_t.clone();
                    Some(MappedExternalAddress::with_cleanup_lifetime_and_key(
                        ep2.clone(),
                        Duration::from_secs(60),
                        42,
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
        // Same lease_id=42 shares the single cleanup owner adopted from `ep1`.
        assert_eq!(ep1_cleanups.load(Ordering::SeqCst), 1);
        assert_eq!(ep2_cleanups.load(Ordering::SeqCst), 0);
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
        let ep2 = NodeEndpoint {
            address: "203.0.113.32:32323".parse().unwrap(),
            udp_port: 32323,
        };
        let public_endpoint = Arc::new(RwLock::new(initial.clone()));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let calls = Arc::new(AtomicUsize::new(0));
        let ep1_cleanups = Arc::new(AtomicUsize::new(0));
        let ep2_cleanups = Arc::new(AtomicUsize::new(0));
        let calls_t = calls.clone();
        let ep1_cleanups_t = ep1_cleanups.clone();
        let ep2_cleanups_t = ep2_cleanups.clone();
        let ep1_t = ep1.clone();
        let ep2_t = ep2.clone();

        let (mut ready_rx, tracker) = spawn_nat_mapping_with_mapper(
            &Handle::current(),
            &cfg,
            initial.clone(),
            public_endpoint.clone(),
            shutdown_rx,
            Duration::from_secs(5),
            move |_, _, _| {
                let n = calls_t.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    let c = ep1_cleanups_t.clone();
                    Some(MappedExternalAddress::with_cleanup_lifetime_and_key(
                        ep1_t.clone(),
                        Duration::from_millis(180),
                        7,
                        move || {
                            c.fetch_add(1, Ordering::SeqCst);
                        },
                    ))
                } else if n <= 2 {
                    None
                } else {
                    let c = ep2_cleanups_t.clone();
                    Some(MappedExternalAddress::with_cleanup_lifetime_and_key(
                        ep2_t.clone(),
                        Duration::from_secs(60),
                        8,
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

        // First renewal fails transiently while the lease is still valid;
        // endpoint and mapping must be preserved.
        tokio::time::timeout(Duration::from_secs(1), async {
            while calls.load(Ordering::SeqCst) < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(public_endpoint.read().address, ep1.address);
        assert_eq!(ep1_cleanups.load(Ordering::SeqCst), 0);

        // Once the lease expires without renewal succeeding, endpoint reverts
        // to fallback and cleanup runs, then retry loop reacquires a mapping.
        tokio::time::timeout(Duration::from_secs(2), async {
            while ep1_cleanups.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("expired lease should be cleaned up");
        tokio::time::timeout(Duration::from_secs(2), async {
            while public_endpoint.read().address != ep2.address {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("renewal loop should reacquire mapping after expiry");

        let _ = shutdown_tx.send(true);
        assert!(
            tokio::task::spawn_blocking(move || {
                tracker.wait_timeout(Duration::from_secs(2))
            })
            .await
            .unwrap()
        );
        assert_eq!(ep1_cleanups.load(Ordering::SeqCst), 1);
        assert_eq!(ep2_cleanups.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn nat_renewal_cleans_up_old_mapping_when_lease_key_changes() {
        let cfg = test_nat_config();
        let initial = NodeEndpoint {
            address: "127.0.0.1:32323".parse().unwrap(),
            udp_port: 32323,
        };
        let ep1 = NodeEndpoint {
            address: "203.0.113.41:32323".parse().unwrap(),
            udp_port: 32323,
        };
        let ep2 = NodeEndpoint {
            address: "203.0.113.42:32323".parse().unwrap(),
            udp_port: 32323,
        };
        let public_endpoint = Arc::new(RwLock::new(initial.clone()));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let calls = Arc::new(AtomicUsize::new(0));
        let ep1_cleanups = Arc::new(AtomicUsize::new(0));
        let ep2_cleanups = Arc::new(AtomicUsize::new(0));
        let calls_t = calls.clone();
        let ep1_cleanups_t = ep1_cleanups.clone();
        let ep2_cleanups_t = ep2_cleanups.clone();
        let ep2_t = ep2.clone();

        let (mut ready_rx, tracker) = spawn_nat_mapping_with_mapper(
            &Handle::current(),
            &cfg,
            initial,
            public_endpoint.clone(),
            shutdown_rx,
            Duration::from_secs(5),
            move |_, _, _| {
                if calls_t.fetch_add(1, Ordering::SeqCst) == 0 {
                    let c = ep1_cleanups_t.clone();
                    Some(MappedExternalAddress::with_cleanup_lifetime_and_key(
                        ep1.clone(),
                        Duration::from_millis(120),
                        1,
                        move || {
                            c.fetch_add(1, Ordering::SeqCst);
                        },
                    ))
                } else {
                    let c = ep2_cleanups_t.clone();
                    Some(MappedExternalAddress::with_cleanup_lifetime_and_key(
                        ep2_t.clone(),
                        Duration::from_secs(60),
                        2,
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
            while public_endpoint.read().address != ep2.address
                || ep1_cleanups.load(Ordering::SeqCst) == 0
            {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("old distinct lease must be cleaned up on replacement");
        assert_eq!(ep1_cleanups.load(Ordering::SeqCst), 1);
        assert_eq!(ep2_cleanups.load(Ordering::SeqCst), 0);

        let _ = shutdown_tx.send(true);
        assert!(
            tokio::task::spawn_blocking(move || {
                tracker.wait_timeout(Duration::from_secs(2))
            })
            .await
            .unwrap()
        );
        assert_eq!(ep2_cleanups.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn nat_reacquisition_waits_for_expired_cleanup_completion() {
        let cfg = test_nat_config();
        let initial = NodeEndpoint {
            address: "127.0.0.1:32323".parse().unwrap(),
            udp_port: 32323,
        };
        let ep1 = NodeEndpoint {
            address: "203.0.113.61:32323".parse().unwrap(),
            udp_port: 32323,
        };
        let ep2 = NodeEndpoint {
            address: "203.0.113.62:32323".parse().unwrap(),
            udp_port: 32323,
        };
        let public_endpoint = Arc::new(RwLock::new(initial.clone()));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let calls = Arc::new(AtomicUsize::new(0));
        let cleanup_finished = Arc::new(AtomicBool::new(false));
        let saw_cleanup_done_before_remap = Arc::new(AtomicBool::new(false));
        let calls_t = calls.clone();
        let cf_t = cleanup_finished.clone();
        let saw_t = saw_cleanup_done_before_remap.clone();
        let ep1_t = ep1.clone();
        let ep2_t = ep2.clone();

        let (mut ready_rx, tracker) = spawn_nat_mapping_with_mapper(
            &Handle::current(),
            &cfg,
            initial,
            public_endpoint.clone(),
            shutdown_rx,
            Duration::from_secs(5),
            move |_, _, _| {
                let n = calls_t.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    let cf = cf_t.clone();
                    Some(MappedExternalAddress::with_cleanup_lifetime_and_key(
                        ep1_t.clone(),
                        Duration::from_millis(120),
                        10,
                        move || {
                            std::thread::sleep(Duration::from_millis(180));
                            cf.store(true, Ordering::Release);
                        },
                    ))
                } else if n == 1 {
                    std::thread::sleep(Duration::from_millis(120));
                    None
                } else {
                    saw_t.store(cf_t.load(Ordering::Acquire), Ordering::Release);
                    Some(MappedExternalAddress::with_cleanup_lifetime_and_key(
                        ep2_t.clone(),
                        Duration::from_secs(60),
                        11,
                        || {},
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

        tokio::time::timeout(Duration::from_secs(3), async {
            while public_endpoint.read().address != ep2.address {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("reacquisition should complete after expiry cleanup");
        assert!(
            saw_cleanup_done_before_remap.load(Ordering::Acquire),
            "reacquisition must wait until expired lease cleanup finishes"
        );

        let _ = shutdown_tx.send(true);
        assert!(
            tokio::task::spawn_blocking(move || {
                tracker.wait_timeout(Duration::from_secs(2))
            })
            .await
            .unwrap()
        );
    }

    #[tokio::test]
    async fn nat_slow_renewal_publishes_fallback_at_expiry_and_keeps_same_key_alive_on_timeout()
    {
        let cfg = test_nat_config();
        let initial = NodeEndpoint {
            address: "127.0.0.1:32323".parse().unwrap(),
            udp_port: 32323,
        };
        let ep1 = NodeEndpoint {
            address: "203.0.113.71:32323".parse().unwrap(),
            udp_port: 32323,
        };
        let public_endpoint = Arc::new(RwLock::new(initial.clone()));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let calls = Arc::new(AtomicUsize::new(0));
        let cleanups = Arc::new(AtomicUsize::new(0));
        let (fallback_seen_tx, fallback_seen_rx) = oneshot::channel();
        let fallback_seen_tx =
            Arc::new(parking_lot::Mutex::new(Some(fallback_seen_tx)));
        let calls_t = calls.clone();
        let cleanups_t = cleanups.clone();
        let ep1_t = ep1.clone();
        let initial_addr = initial.address;
        let pub_t = public_endpoint.clone();

        let (mut ready_rx, tracker) = spawn_nat_mapping_with_mapper(
            &Handle::current(),
            &cfg,
            initial,
            public_endpoint.clone(),
            shutdown_rx,
            Duration::from_millis(600),
            move |_, _, _| {
                let n = calls_t.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    let c = cleanups_t.clone();
                    Some(MappedExternalAddress::with_cleanup_lifetime_and_key(
                        ep1_t.clone(),
                        Duration::from_millis(120),
                        21,
                        move || {
                            c.fetch_add(1, Ordering::SeqCst);
                        },
                    ))
                } else {
                    std::thread::sleep(Duration::from_millis(260));
                    if pub_t.read().address == initial_addr {
                        if let Some(tx) = fallback_seen_tx.lock().take() {
                            let _ = tx.send(());
                        }
                    }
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

        tokio::time::timeout(Duration::from_secs(1), fallback_seen_rx)
            .await
            .expect("fallback must be published at lease expiry while renewal is in flight")
            .unwrap();

        let _ = shutdown_tx.send(true);
        assert!(
            tokio::task::spawn_blocking(move || {
                tracker.wait_timeout(Duration::from_secs(2))
            })
            .await
            .unwrap()
        );
        assert_eq!(cleanups.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn nat_task_drop_cancels_in_flight_renewal() {
        let cfg = test_nat_config();
        let initial = NodeEndpoint {
            address: "127.0.0.1:32323".parse().unwrap(),
            udp_port: 32323,
        };
        let ep1 = NodeEndpoint {
            address: "203.0.113.81:32323".parse().unwrap(),
            udp_port: 32323,
        };
        let public_endpoint = Arc::new(RwLock::new(initial.clone()));
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let calls = Arc::new(AtomicUsize::new(0));
        let (in_renew_tx, in_renew_rx) = oneshot::channel();
        let in_renew_tx = Arc::new(parking_lot::Mutex::new(Some(in_renew_tx)));
        let (cancelled_tx, cancelled_rx) = oneshot::channel();
        let cancelled_tx =
            Arc::new(parking_lot::Mutex::new(Some(cancelled_tx)));
        let calls_t = calls.clone();
        let ep1_t = ep1.clone();

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let (mut ready_rx, tracker) = spawn_nat_mapping_with_mapper(
            rt.handle(),
            &cfg,
            initial,
            public_endpoint,
            shutdown_rx,
            Duration::from_secs(5),
            move |_, _, ctrl| {
                let n = calls_t.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    Some(MappedExternalAddress::with_cleanup_lifetime_and_key(
                        ep1_t.clone(),
                        Duration::from_millis(80),
                        31,
                        || {},
                    ))
                } else {
                    if let Some(tx) = in_renew_tx.lock().take() {
                        let _ = tx.send(());
                    }
                    let deadline =
                        std::time::Instant::now() + Duration::from_secs(2);
                    while !ctrl.is_cancelled()
                        && std::time::Instant::now() < deadline
                    {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    if let Some(tx) = cancelled_tx.lock().take() {
                        let _ = tx.send(ctrl.is_cancelled());
                    }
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
        tokio::time::timeout(Duration::from_secs(1), in_renew_rx)
            .await
            .unwrap()
            .unwrap();

        rt.shutdown_background();
        let saw_cancelled =
            tokio::time::timeout(Duration::from_secs(2), cancelled_rx)
                .await
                .unwrap()
                .unwrap();
        assert!(saw_cancelled, "dropping task must cancel in-flight renewal");
        assert!(
            tokio::task::spawn_blocking(move || {
                tracker.wait_timeout(Duration::from_secs(2))
            })
            .await
            .unwrap()
        );
    }

    #[tokio::test]
    async fn nat_uses_earliest_grant_deadline_and_rejects_already_expired_mapping()
    {
        let cfg = test_nat_config();
        let initial = NodeEndpoint {
            address: "127.0.0.1:32323".parse().unwrap(),
            udp_port: 32323,
        };
        let expired_ep = NodeEndpoint {
            address: "203.0.113.91:32323".parse().unwrap(),
            udp_port: 32323,
        };
        let public_endpoint = Arc::new(RwLock::new(initial.clone()));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let cleanups = Arc::new(AtomicUsize::new(0));
        let cleanups_t = cleanups.clone();
        let expired_ep_t = expired_ep.clone();

        let (mut ready_rx, tracker) = spawn_nat_mapping_with_mapper(
            &Handle::current(),
            &cfg,
            initial.clone(),
            public_endpoint.clone(),
            shutdown_rx,
            Duration::from_secs(2),
            move |_, _, _| {
                let c = cleanups_t.clone();
                // Simulate a large nominal lifetime whose absolute grant deadline
                // has already passed (e.g. TCP lease expired while UDP retried).
                Some(MappedExternalAddress::with_cleanup_expiry_and_key(
                    expired_ep_t.clone(),
                    Duration::from_secs(60),
                    std::time::Instant::now() - Duration::from_millis(10),
                    55,
                    move || {
                        c.fetch_add(1, Ordering::SeqCst);
                    },
                ))
            },
        );

        tokio::time::timeout(Duration::from_secs(1), async {
            while !*ready_rx.borrow() {
                ready_rx.changed().await.unwrap();
            }
        })
        .await
        .unwrap();
        assert_eq!(*public_endpoint.read(), initial);
        let _ = shutdown_tx.send(true);
        assert!(
            tokio::task::spawn_blocking(move || {
                tracker.wait_timeout(Duration::from_secs(2))
            })
            .await
            .unwrap()
        );
        assert_eq!(cleanups.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn nat_late_reacquisition_cleanup_blocks_subsequent_remap() {
        let cfg = test_nat_config();
        let initial = NodeEndpoint {
            address: "127.0.0.1:32323".parse().unwrap(),
            udp_port: 32323,
        };
        let ep1 = NodeEndpoint {
            address: "203.0.113.92:32323".parse().unwrap(),
            udp_port: 32323,
        };
        let ep2 = NodeEndpoint {
            address: "203.0.113.93:32323".parse().unwrap(),
            udp_port: 32323,
        };
        let public_endpoint = Arc::new(RwLock::new(initial.clone()));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let calls = Arc::new(AtomicUsize::new(0));
        let late_cleanup_done = Arc::new(AtomicBool::new(false));
        let saw_cleanup_done_before_retry = Arc::new(AtomicBool::new(false));
        let saw_fallback_before_retry = Arc::new(AtomicBool::new(false));
        let third_target_was_any = Arc::new(AtomicBool::new(false));
        let (third_call_tx, third_call_rx) = oneshot::channel();
        let third_call_tx =
            Arc::new(parking_lot::Mutex::new(Some(third_call_tx)));

        let calls_t = calls.clone();
        let late_done_t = late_cleanup_done.clone();
        let saw_t = saw_cleanup_done_before_retry.clone();
        let saw_fb_t = saw_fallback_before_retry.clone();
        let target_any_t = third_target_was_any.clone();
        let pub_t = public_endpoint.clone();
        let initial_t = initial.clone();
        let (mut ready_rx, tracker) = spawn_nat_mapping_with_mapper(
            &Handle::current(),
            &cfg,
            initial,
            public_endpoint.clone(),
            shutdown_rx,
            Duration::from_millis(120),
            move |_, target, _| {
                let n = calls_t.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    Some(MappedExternalAddress::with_cleanup_lifetime_and_key(
                        ep1.clone(),
                        Duration::from_millis(70),
                        60,
                        || {},
                    ))
                } else if n == 1 {
                    // Deliver an already-expired renewal before the timeout so the worker
                    // exits immediately and cleanup runs on an independent thread tracked
                    // only via `pending_cleanups`.
                    let done = late_done_t.clone();
                    Some(MappedExternalAddress::with_cleanup_expiry_and_key(
                        ep2.clone(),
                        Duration::from_secs(60),
                        std::time::Instant::now() - Duration::from_millis(5),
                        61,
                        move || {
                            std::thread::sleep(Duration::from_millis(120));
                            done.store(true, Ordering::SeqCst);
                        },
                    ))
                } else {
                    saw_t.store(
                        late_done_t.load(Ordering::SeqCst),
                        Ordering::SeqCst,
                    );
                    saw_fb_t.store(
                        *pub_t.read() == initial_t,
                        Ordering::SeqCst,
                    );
                    target_any_t.store(
                        matches!(target, NatRenewalTarget::Any),
                        Ordering::SeqCst,
                    );
                    if let Some(tx) = third_call_tx.lock().take() {
                        let _ = tx.send(());
                    }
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
        tokio::time::timeout(Duration::from_secs(2), third_call_rx)
            .await
            .unwrap()
            .unwrap();
        assert!(
            saw_cleanup_done_before_retry.load(Ordering::SeqCst),
            "subsequent remap must wait for late cleanup completion"
        );
        assert!(
            saw_fallback_before_retry.load(Ordering::SeqCst),
            "expired lease must revert public_endpoint to fallback during cleanup wait"
        );
        assert!(
            third_target_was_any.load(Ordering::SeqCst),
            "fresh remap after expiry during cleanup wait must use NatRenewalTarget::Any"
        );
        let _ = shutdown_tx.send(true);
        assert!(
            tokio::task::spawn_blocking(move || {
                tracker.wait_timeout(Duration::from_secs(2))
            })
            .await
            .unwrap()
        );
    }
}
