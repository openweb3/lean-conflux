// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{
    node_table::NodeId,
    runtime::{
        session_router::ActiveSessionHandle, TokioNetworkContext,
        TokioSharedState,
    },
    HandlerWorkType, NetworkProtocolHandler, ProtocolId, ProtocolInfo,
    SessionId, TimerToken,
};
use bytes::Bytes;
use diem_types::validator_config::{ConsensusPublicKey, ConsensusVRFPublicKey};
use log::warn;
use parking_lot::{Condvar, Mutex};
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use tokio::sync::mpsc;

pub const DISPATCH_SHARD_CAPACITY: usize = 4096;
const GENERAL_WORKERS: usize = 4;
const SHUTDOWN_JOIN_TIMEOUT: Duration = Duration::from_secs(5);

struct WorkerExitGuard {
    finished: Arc<AtomicBool>,
    active_workers: Arc<(Mutex<usize>, Condvar)>,
}

impl Drop for WorkerExitGuard {
    fn drop(&mut self) {
        self.finished.store(true, Ordering::Release);
        let mut active = self.active_workers.0.lock();
        *active = active.saturating_sub(1);
        self.active_workers.1.notify_all();
    }
}

pub enum SessionCallback {
    Connected {
        handle: Arc<ActiveSessionHandle>,
        session_id: SessionId,
        node_id: NodeId,
        peer_protocols: Vec<ProtocolInfo>,
        pos_public_key: Option<(ConsensusPublicKey, ConsensusVRFPublicKey)>,
    },
    Message {
        protocol: ProtocolId,
        session_id: SessionId,
        node_id: NodeId,
        data: Bytes,
    },
    Disconnected {
        session_id: SessionId,
        node_id: NodeId,
        peer_protocols: Vec<ProtocolInfo>,
    },
}

pub enum GeneralCallback {
    Initialize {
        protocol: ProtocolId,
        handler: Arc<dyn NetworkProtocolHandler + Sync>,
        ack: std::sync::mpsc::SyncSender<()>,
    },
    Timeout {
        protocol: ProtocolId,
        token: TimerToken,
    },
    Work {
        protocol: ProtocolId,
        work_type: HandlerWorkType,
    },
}

/// Isolated thread pools executing synchronous `NetworkProtocolHandler`
/// callbacks off the Tokio network IO worker threads.
///
/// - `shard_senders`: sharded per-`NodeId` bounded FIFO queues guaranteeing
///   strict `on_peer_connected` -> `on_message*` -> `on_peer_disconnected`
///   ordering across sessions for the same peer.
/// - `general_tx`: shared pool for `initialize`, `on_timeout`, and
///   `on_work_dispatch`.
pub struct DispatchPool {
    shard_senders: Mutex<Option<Vec<mpsc::Sender<SessionCallback>>>>,
    general_tx: Mutex<Option<crossbeam_channel::Sender<GeneralCallback>>>,
    threads: Mutex<Vec<(JoinHandle<()>, Arc<AtomicBool>)>>,
    active_workers: Arc<(Mutex<usize>, Condvar)>,
}

impl DispatchPool {
    pub fn start(shared: Arc<TokioSharedState>) -> Self {
        let num_shards = std::thread::available_parallelism()
            .map(|n| n.get().clamp(4, 16))
            .unwrap_or(4);

        let total_workers = num_shards + GENERAL_WORKERS;
        let active_workers = Arc::new((Mutex::new(total_workers), Condvar::new()));
        let mut shard_senders = Vec::with_capacity(num_shards);
        let mut threads = Vec::with_capacity(total_workers);

        for idx in 0..num_shards {
            let (tx, mut rx) = mpsc::channel(DISPATCH_SHARD_CAPACITY);
            shard_senders.push(tx);
            let state = shared.clone();
            let finished = Arc::new(AtomicBool::new(false));
            let guard_finished = finished.clone();
            let guard_active = active_workers.clone();
            let handle = thread::Builder::new()
                .name(format!("p2p-dispatch-{idx}"))
                .spawn(move || {
                    let _exit = WorkerExitGuard {
                        finished: guard_finished,
                        active_workers: guard_active,
                    };
                    while let Some(cb) = rx.blocking_recv() {
                        handle_session_callback(&state, cb);
                    }
                })
                .expect("failed to spawn p2p-dispatch thread");
            threads.push((handle, finished));
        }

        let (general_tx, general_rx) =
            crossbeam_channel::unbounded::<GeneralCallback>();
        for idx in 0..GENERAL_WORKERS {
            let rx = general_rx.clone();
            let state = shared.clone();
            let finished = Arc::new(AtomicBool::new(false));
            let guard_finished = finished.clone();
            let guard_active = active_workers.clone();
            let handle = thread::Builder::new()
                .name(format!("p2p-worker-{idx}"))
                .spawn(move || {
                    let _exit = WorkerExitGuard {
                        finished: guard_finished,
                        active_workers: guard_active,
                    };
                    while let Ok(cb) = rx.recv() {
                        handle_general_callback(&state, cb);
                    }
                })
                .expect("failed to spawn p2p-worker thread");
            threads.push((handle, finished));
        }

        Self {
            shard_senders: Mutex::new(Some(shard_senders)),
            general_tx: Mutex::new(Some(general_tx)),
            threads: Mutex::new(threads),
            active_workers,
        }
    }

    pub fn shard_sender(
        &self, node_id: &NodeId,
    ) -> Option<mpsc::Sender<SessionCallback>> {
        let guard = self.shard_senders.lock();
        let senders = guard.as_ref()?;
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in node_id.as_bytes() {
            hash ^= b as u64;
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
        Some(senders[(hash as usize) % senders.len()].clone())
    }

    pub fn send_general(&self, cb: GeneralCallback) -> bool {
        let guard = self.general_tx.lock();
        match guard.as_ref() {
            Some(tx) => tx.send(cb).is_ok(),
            None => false,
        }
    }

    pub fn is_pool_thread(&self) -> bool {
        let cur = thread::current().id();
        self.threads.lock().iter().any(|(h, _)| h.thread().id() == cur)
    }

    pub fn shutdown(&self) {
        self.shard_senders.lock().take();
        self.general_tx.lock().take();
        let cur = thread::current().id();
        let threads: Vec<_> = self.threads.lock().drain(..).collect();
        let expected_remaining =
            usize::from(threads.iter().any(|(h, _)| h.thread().id() == cur));
        let deadline = Instant::now() + SHUTDOWN_JOIN_TIMEOUT;
        {
            let (lock, cvar) = &*self.active_workers;
            let mut active = lock.lock();
            while *active > expected_remaining {
                if cvar.wait_until(&mut active, deadline).timed_out() {
                    break;
                }
            }
        }
        for (handle, finished) in threads {
            if handle.thread().id() == cur {
                continue;
            }
            if finished.load(Ordering::Acquire) {
                let _ = handle.join();
            } else {
                warn!(
                    "Dispatch worker {:?} did not exit within {:?}; detaching",
                    handle.thread().name(),
                    SHUTDOWN_JOIN_TIMEOUT
                );
            }
        }
    }
}

fn handle_session_callback(state: &Arc<TokioSharedState>, cb: SessionCallback) {
    match cb {
        SessionCallback::Connected {
            handle,
            session_id,
            node_id,
            peer_protocols,
            pos_public_key,
        } => {
            // Publish the replacement into `router` strictly on the NodeId's
            // FIFO dispatch shard after all callbacks from any previous
            // session for this NodeId have completed.
            state.router.insert_if_live(handle);
            for proto in peer_protocols {
                let handler = state.handlers.read().get(&proto.protocol).cloned();
                if let Some(handler) = handler {
                    let ctx = TokioNetworkContext::new(
                        state,
                        handler.clone(),
                        proto.protocol,
                        Some(&session_id),
                        Some(node_id),
                    );
                    handler.on_peer_connected(
                        &ctx,
                        &node_id,
                        proto.version,
                        pos_public_key.clone(),
                    );
                }
            }
        }
        SessionCallback::Message {
            protocol,
            session_id,
            node_id,
            data,
        } => {
            let handler = state.handlers.read().get(&protocol).cloned();
            if let Some(handler) = handler {
                let ctx = TokioNetworkContext::new(
                    state,
                    handler.clone(),
                    protocol,
                    Some(&session_id),
                    Some(node_id),
                );
                handler.on_message(&ctx, &node_id, &data);
            } else {
                warn!("Work is handled by unknown handler {:?}", protocol);
            }
        }
        SessionCallback::Disconnected {
            session_id,
            node_id,
            peer_protocols,
        } => {
            for proto in peer_protocols {
                let handler = state.handlers.read().get(&proto.protocol).cloned();
                if let Some(handler) = handler {
                    let ctx = TokioNetworkContext::new(
                        state,
                        handler.clone(),
                        proto.protocol,
                        Some(&session_id),
                        Some(node_id),
                    );
                    handler.on_peer_disconnected(&ctx, &node_id);
                }
            }
        }
    }
}

fn handle_general_callback(state: &Arc<TokioSharedState>, cb: GeneralCallback) {
    match cb {
        GeneralCallback::Initialize {
            protocol,
            handler,
            ack,
        } => {
            let ctx = TokioNetworkContext::new(
                state,
                handler.clone(),
                protocol,
                None,
                None,
            );
            handler.initialize(&ctx);
            let _ = ack.send(());
        }
        GeneralCallback::Timeout { protocol, token } => {
            let handler = state.handlers.read().get(&protocol).cloned();
            if let Some(handler) = handler {
                let ctx = TokioNetworkContext::new(
                    state,
                    handler.clone(),
                    protocol,
                    None,
                    None,
                );
                handler.on_timeout(&ctx, token);
            }
        }
        GeneralCallback::Work {
            protocol,
            work_type,
        } => {
            let handler = state.handlers.read().get(&protocol).cloned();
            if let Some(handler) = handler {
                let ctx = TokioNetworkContext::new(
                    state,
                    handler.clone(),
                    protocol,
                    None,
                    None,
                );
                handler.on_work_dispatch(&ctx, work_type);
            } else {
                warn!("Work is dispatched to unknown handler {:?}", protocol);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shard_sender_is_stable_per_node_id() {
        let mut senders = Vec::new();
        let mut receivers = Vec::new();
        for _ in 0..8 {
            let (tx, rx) = mpsc::channel(4);
            senders.push(tx);
            receivers.push(rx);
        }
        let pool = DispatchPool {
            shard_senders: Mutex::new(Some(senders)),
            general_tx: Mutex::new(None),
            threads: Mutex::new(Vec::new()),
            active_workers: Arc::new((Mutex::new(0), Condvar::new())),
        };

        let node_id = NodeId::from_low_u64_be(42);
        let tx1 = pool.shard_sender(&node_id).unwrap();
        let tx2 = pool.shard_sender(&node_id).unwrap();
        assert!(tx1.same_channel(&tx2));
    }

    #[test]
    fn shutdown_from_pool_thread_does_not_panic() {
        let (tx, rx) = std::sync::mpsc::channel::<Arc<DispatchPool>>();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let finished = Arc::new(AtomicBool::new(false));
        let active_workers = Arc::new((Mutex::new(1), Condvar::new()));
        let guard_finished = finished.clone();
        let guard_active = active_workers.clone();
        let handle = thread::Builder::new()
            .name("p2p-worker-test".into())
            .spawn(move || {
                let _exit = WorkerExitGuard {
                    finished: guard_finished,
                    active_workers: guard_active,
                };
                let pool = rx.recv().unwrap();
                assert!(pool.is_pool_thread());
                pool.shutdown();
                let _ = done_tx.send(());
            })
            .unwrap();
        let pool = Arc::new(DispatchPool {
            shard_senders: Mutex::new(Some(Vec::new())),
            general_tx: Mutex::new(None),
            threads: Mutex::new(vec![(handle, finished)]),
            active_workers,
        });
        tx.send(pool.clone()).unwrap();
        done_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("shutdown from pool thread should return without deadlocking");
    }
}
