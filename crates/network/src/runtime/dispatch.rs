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
use log::{error, warn};
use parking_lot::{Condvar, Mutex};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    panic::{catch_unwind, AssertUnwindSafe},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};

pub const DISPATCH_SHARD_CAPACITY: usize = 4096;
pub const DISPATCH_SHARD_BYTE_BUDGET: usize = 32 * 1024 * 1024;
const GENERAL_WORKERS: usize = 4;
const SHUTDOWN_JOIN_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub struct ShardHandle {
    pub tx: mpsc::Sender<SessionCallback>,
    pub byte_budget: Arc<Semaphore>,
}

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
        peer_id: usize,
        session_id: SessionId,
        node_id: NodeId,
        data: Bytes,
        _byte_permit: Option<OwnedSemaphorePermit>,
    },
    Disconnected {
        peer_id: usize,
        session_id: SessionId,
        node_id: NodeId,
        peer_protocols: Vec<ProtocolInfo>,
    },
}

pub enum GeneralCallback {
    Initialize {
        protocol: ProtocolId,
        handler: Arc<dyn NetworkProtocolHandler + Sync>,
        ack: std::sync::mpsc::SyncSender<Result<(), String>>,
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

type InitEntry = (
    ProtocolId,
    Arc<dyn NetworkProtocolHandler + Sync>,
    std::sync::mpsc::SyncSender<Result<(), String>>,
);

#[derive(Default)]
struct GeneralQueueState {
    inits: VecDeque<InitEntry>,
    work_counts: HashMap<(ProtocolId, HandlerWorkType), usize>,
    work_order: VecDeque<(ProtocolId, HandlerWorkType)>,
    pending_timeouts: HashSet<(ProtocolId, TimerToken)>,
    timeout_order: VecDeque<(ProtocolId, TimerToken)>,
    closed: bool,
}

#[derive(Clone, Default)]
struct GeneralQueue {
    inner: Arc<(Mutex<GeneralQueueState>, Condvar)>,
}

impl GeneralQueue {
    fn push(&self, cb: GeneralCallback) -> bool {
        let (lock, cvar) = &*self.inner;
        let mut state = lock.lock();
        if state.closed {
            return false;
        }
        match cb {
            GeneralCallback::Initialize {
                protocol,
                handler,
                ack,
            } => {
                state.inits.push_back((protocol, handler, ack));
            }
            GeneralCallback::Work {
                protocol,
                work_type,
            } => {
                let key = (protocol, work_type);
                let count = state.work_counts.entry(key).or_insert(0);
                *count += 1;
                if *count == 1 {
                    state.work_order.push_back(key);
                }
            }
            GeneralCallback::Timeout { protocol, token } => {
                let key = (protocol, token);
                if state.pending_timeouts.insert(key) {
                    state.timeout_order.push_back(key);
                }
            }
        }
        cvar.notify_one();
        true
    }

    fn pop_blocking(&self) -> Option<GeneralCallback> {
        let (lock, cvar) = &*self.inner;
        let mut state = lock.lock();
        loop {
            if state.closed {
                return None;
            }
            if let Some((protocol, handler, ack)) = state.inits.pop_front() {
                return Some(GeneralCallback::Initialize {
                    protocol,
                    handler,
                    ack,
                });
            }
            if let Some(key @ (protocol, token)) =
                state.timeout_order.pop_front()
            {
                state.pending_timeouts.remove(&key);
                return Some(GeneralCallback::Timeout { protocol, token });
            }
            if let Some(key @ (protocol, work_type)) =
                state.work_order.pop_front()
            {
                let remaining = match state.work_counts.get_mut(&key) {
                    Some(count) => {
                        *count = count.saturating_sub(1);
                        *count
                    }
                    None => 0,
                };
                if remaining > 0 {
                    state.work_order.push_back(key);
                    cvar.notify_one();
                } else {
                    state.work_counts.remove(&key);
                }
                return Some(GeneralCallback::Work {
                    protocol,
                    work_type,
                });
            }
            cvar.wait(&mut state);
        }
    }

    fn close(&self) {
        let (lock, cvar) = &*self.inner;
        let mut state = lock.lock();
        state.closed = true;
        state.inits.clear();
        cvar.notify_all();
    }
}

/// Isolated thread pools executing synchronous `NetworkProtocolHandler`
/// callbacks off the Tokio network IO worker threads.
///
/// - `shard_senders`: sharded per-`NodeId` bounded FIFO queues guaranteeing
///   strict `on_peer_connected` -> `on_message*` -> `on_peer_disconnected`
///   ordering across sessions for the same peer.
/// - `general_queue`: shared non-blocking queue with lossless `Work` counting
///   and coalesced `Timeout` delivery.
pub struct DispatchPool {
    shard_senders: Mutex<Option<Vec<ShardHandle>>>,
    shard_byte_budgets: Vec<Arc<Semaphore>>,
    general_queue: GeneralQueue,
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
        let mut shard_byte_budgets = Vec::with_capacity(num_shards);
        let mut threads = Vec::with_capacity(total_workers);

        for idx in 0..num_shards {
            let (tx, mut rx) = mpsc::channel(DISPATCH_SHARD_CAPACITY);
            let byte_budget =
                Arc::new(Semaphore::new(DISPATCH_SHARD_BYTE_BUDGET));
            shard_byte_budgets.push(byte_budget.clone());
            shard_senders.push(ShardHandle { tx, byte_budget });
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
                    let mut notified_peers = HashSet::new();
                    while let Some(cb) = rx.blocking_recv() {
                        handle_session_callback(&state, cb, &mut notified_peers);
                    }
                })
                .expect("failed to spawn p2p-dispatch thread");
            threads.push((handle, finished));
        }

        let general_queue = GeneralQueue::default();
        for idx in 0..GENERAL_WORKERS {
            let queue = general_queue.clone();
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
                    while let Some(cb) = queue.pop_blocking() {
                        handle_general_callback(&state, cb);
                    }
                })
                .expect("failed to spawn p2p-worker thread");
            threads.push((handle, finished));
        }

        Self {
            shard_senders: Mutex::new(Some(shard_senders)),
            shard_byte_budgets,
            general_queue,
            threads: Mutex::new(threads),
            active_workers,
        }
    }

    pub fn shard_sender(&self, node_id: &NodeId) -> Option<ShardHandle> {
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
        self.general_queue.push(cb)
    }

    #[cfg(test)]
    pub fn is_pool_thread(&self) -> bool {
        let cur = thread::current().id();
        self.threads.lock().iter().any(|(h, _)| h.thread().id() == cur)
    }

    pub fn shutdown(&self) {
        self.shard_senders.lock().take();
        for sem in &self.shard_byte_budgets {
            sem.close();
        }
        self.general_queue.close();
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

fn panic_payload_to_string(
    payload: Box<dyn std::any::Any + Send>,
) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_string()
    }
}

fn handle_session_callback(
    state: &Arc<TokioSharedState>, cb: SessionCallback,
    notified_peers: &mut HashSet<usize>,
) {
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
            let peer_id = handle.peer_id;
            if !state.router.insert_if_live(handle) {
                return;
            }
            notified_peers.insert(peer_id);
            for proto in peer_protocols {
                let handler = state.handlers.read().get(&proto.protocol).cloned();
                if let Some(handler) = handler {
                    let ctx = TokioNetworkContext::new(
                        state,
                        handler.clone(),
                        proto.protocol,
                        Some(&session_id),
                        Some(node_id),
                        Some(peer_id),
                    );
                    if let Err(payload) = catch_unwind(AssertUnwindSafe(|| {
                        handler.on_peer_connected(
                            &ctx,
                            &node_id,
                            proto.version,
                            pos_public_key.clone(),
                        );
                    })) {
                        error!(
                            "Protocol {:?} on_peer_connected panicked: {}",
                            proto.protocol,
                            panic_payload_to_string(payload)
                        );
                    }
                }
            }
        }
        SessionCallback::Message {
            protocol,
            peer_id,
            session_id,
            node_id,
            data,
            _byte_permit: _,
        } => {
            if !notified_peers.contains(&peer_id) {
                return;
            }
            let handler = state.handlers.read().get(&protocol).cloned();
            if let Some(handler) = handler {
                let ctx = TokioNetworkContext::new(
                    state,
                    handler.clone(),
                    protocol,
                    Some(&session_id),
                    Some(node_id),
                    Some(peer_id),
                );
                if let Err(payload) = catch_unwind(AssertUnwindSafe(|| {
                    handler.on_message(&ctx, &node_id, &data);
                })) {
                    error!(
                        "Protocol {:?} on_message panicked: {}",
                        protocol,
                        panic_payload_to_string(payload)
                    );
                }
            } else {
                warn!("Work is handled by unknown handler {:?}", protocol);
            }
        }
        SessionCallback::Disconnected {
            peer_id,
            session_id,
            node_id,
            peer_protocols,
        } => {
            if !notified_peers.remove(&peer_id) {
                return;
            }
            for proto in peer_protocols {
                let handler = state.handlers.read().get(&proto.protocol).cloned();
                if let Some(handler) = handler {
                    let ctx = TokioNetworkContext::new(
                        state,
                        handler.clone(),
                        proto.protocol,
                        Some(&session_id),
                        Some(node_id),
                        Some(peer_id),
                    );
                    if let Err(payload) = catch_unwind(AssertUnwindSafe(|| {
                        handler.on_peer_disconnected(&ctx, &node_id);
                    })) {
                        error!(
                            "Protocol {:?} on_peer_disconnected panicked: {}",
                            proto.protocol,
                            panic_payload_to_string(payload)
                        );
                    }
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
                None,
            );
            let res = catch_unwind(AssertUnwindSafe(|| {
                handler.initialize(&ctx);
            }))
            .map_err(panic_payload_to_string);
            if let Err(ref msg) = res {
                error!("Protocol {:?} initialize panicked: {}", protocol, msg);
            }
            let _ = ack.send(res);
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
                    None,
                );
                if let Err(payload) = catch_unwind(AssertUnwindSafe(|| {
                    handler.on_timeout(&ctx, token);
                })) {
                    error!(
                        "Protocol {:?} on_timeout panicked: {}",
                        protocol,
                        panic_payload_to_string(payload)
                    );
                }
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
                    None,
                );
                if let Err(payload) = catch_unwind(AssertUnwindSafe(|| {
                    handler.on_work_dispatch(&ctx, work_type);
                })) {
                    error!(
                        "Protocol {:?} on_work_dispatch panicked: {}",
                        protocol,
                        panic_payload_to_string(payload)
                    );
                }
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
        let mut budgets = Vec::new();
        let mut receivers = Vec::new();
        for _ in 0..8 {
            let (tx, rx) = mpsc::channel(4);
            let byte_budget =
                Arc::new(Semaphore::new(DISPATCH_SHARD_BYTE_BUDGET));
            budgets.push(byte_budget.clone());
            senders.push(ShardHandle { tx, byte_budget });
            receivers.push(rx);
        }
        let pool = DispatchPool {
            shard_senders: Mutex::new(Some(senders)),
            shard_byte_budgets: budgets,
            general_queue: GeneralQueue::default(),
            threads: Mutex::new(Vec::new()),
            active_workers: Arc::new((Mutex::new(0), Condvar::new())),
        };

        let node_id = NodeId::from_low_u64_be(42);
        let h1 = pool.shard_sender(&node_id).unwrap();
        let h2 = pool.shard_sender(&node_id).unwrap();
        assert!(h1.tx.same_channel(&h2.tx));
    }

    #[test]
    fn general_queue_preserves_all_work_counts_and_coalesces_timeouts() {
        let pool = DispatchPool {
            shard_senders: Mutex::new(Some(Vec::new())),
            shard_byte_budgets: Vec::new(),
            general_queue: GeneralQueue::default(),
            threads: Mutex::new(Vec::new()),
            active_workers: Arc::new((Mutex::new(0), Condvar::new())),
        };
        for _ in 0..10_000 {
            assert!(pool.send_general(GeneralCallback::Work {
                protocol: *b"cfx",
                work_type: 1,
            }));
        }
        for _ in 0..100 {
            assert!(pool.send_general(GeneralCallback::Timeout {
                protocol: *b"cfx",
                token: 7,
            }));
        }
        let mut work_seen = 0usize;
        let mut timeout_seen = 0usize;
        for _ in 0..10_001 {
            match pool.general_queue.pop_blocking().unwrap() {
                GeneralCallback::Work {
                    protocol,
                    work_type,
                } => {
                    assert_eq!(protocol, *b"cfx");
                    assert_eq!(work_type, 1);
                    work_seen += 1;
                }
                GeneralCallback::Timeout { protocol, token } => {
                    assert_eq!(protocol, *b"cfx");
                    assert_eq!(token, 7);
                    timeout_seen += 1;
                }
                GeneralCallback::Initialize { .. } => panic!("unexpected init"),
            }
        }
        assert_eq!(work_seen, 10_000);
        assert_eq!(timeout_seen, 1);
        let state = pool.general_queue.inner.0.lock();
        assert!(state.work_counts.is_empty());
        assert!(state.pending_timeouts.is_empty());
    }

    #[tokio::test]
    async fn shard_worker_survives_handler_panic_and_suppresses_stale_peer() {
        use crate::{
            keylib::{Generator, Random},
            node_database::NodeDatabase,
            node_table::NodeEndpoint,
            runtime::{nat::resolve_initial_public_endpoint, session_router::SessionRouter},
            NetworkConfiguration, ProtocolVersion,
        };
        use std::sync::atomic::AtomicUsize;

        struct TestHandler {
            connected: AtomicUsize,
            messages: AtomicUsize,
            disconnected: AtomicUsize,
        }
        impl NetworkProtocolHandler for TestHandler {
            fn minimum_supported_version(&self) -> ProtocolVersion {
                ProtocolVersion(1)
            }
            fn initialize(&self, _io: &dyn crate::NetworkContext) {}
            fn on_message(
                &self, _io: &dyn crate::NetworkContext, _peer: &NodeId,
                data: &[u8],
            ) {
                self.messages.fetch_add(1, Ordering::Relaxed);
                if data == b"panic" {
                    panic!("boom");
                }
            }
            fn on_peer_connected(
                &self, _io: &dyn crate::NetworkContext, _peer: &NodeId,
                _ver: ProtocolVersion,
                _pos: Option<(ConsensusPublicKey, ConsensusVRFPublicKey)>,
            ) {
                self.connected.fetch_add(1, Ordering::Relaxed);
            }
            fn on_peer_disconnected(
                &self, _io: &dyn crate::NetworkContext, _peer: &NodeId,
            ) {
                self.disconnected.fetch_add(1, Ordering::Relaxed);
            }
            fn on_timeout(&self, _io: &dyn crate::NetworkContext, _t: TimerToken) {}
            fn send_local_message(
                &self, _io: &dyn crate::NetworkContext, _m: Vec<u8>,
            ) {
            }
            fn on_work_dispatch(
                &self, _io: &dyn crate::NetworkContext, _w: HandlerWorkType,
            ) {
            }
        }

        let cfg = NetworkConfiguration::new_with_port(
            1,
            0,
            crate::DiscoveryConfiguration::default(),
        );
        let keys = Random.generate().unwrap();
        let addr = "127.0.0.1:32323".parse().unwrap();
        let pub_ep = resolve_initial_public_endpoint(
            &cfg,
            &NodeEndpoint {
                address: addr,
                udp_port: 32323,
            },
        );
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let (swarm_tx, _swarm_rx) = mpsc::unbounded_channel();
        let (_nat_tx, nat_ready) = tokio::sync::watch::channel(true);
        let shared = Arc::new(TokioSharedState {
            network_id: 1,
            keys,
            config: cfg,
            local_address: addr,
            public_endpoint: Arc::new(parking_lot::RwLock::new(pub_ep)),
            protocols: parking_lot::RwLock::new(vec![]),
            minimum_peer_protocol_version: parking_lot::RwLock::new(vec![]),
            handlers: parking_lot::RwLock::new(HashMap::new()),
            router: SessionRouter::new(),
            node_db: Arc::new(parking_lot::RwLock::new(NodeDatabase::new(None, 0))),
            reserved_nodes: parking_lot::RwLock::new(HashSet::new()),
            pos_public_key: None,
            delay: None,
            swarm_tx,
            dispatch: std::sync::OnceLock::new(),
            rt_handle: tokio::runtime::Handle::current(),
            shutdown_rx,
            nat_ready,
        });
        let handler = Arc::new(TestHandler {
            connected: AtomicUsize::new(0),
            messages: AtomicUsize::new(0),
            disconnected: AtomicUsize::new(0),
        });
        shared.handlers.write().insert(*b"cfx", handler.clone());
        let protos = vec![ProtocolInfo {
            protocol: *b"cfx",
            version: ProtocolVersion(1),
        }];
        let mut notified = HashSet::new();

        // Expired handle must suppress Connected, Message, and Disconnected.
        let (expired_h, ..) = ActiveSessionHandle::new(
            1,
            SessionId::default(),
            NodeId::from_low_u64_be(1),
            addr,
            true,
            protos.clone(),
            0,
        );
        expired_h.mark_expired();
        handle_session_callback(
            &shared,
            SessionCallback::Connected {
                handle: expired_h.clone(),
                session_id: expired_h.session_id.clone(),
                node_id: expired_h.node_id,
                peer_protocols: protos.clone(),
                pos_public_key: None,
            },
            &mut notified,
        );
        handle_session_callback(
            &shared,
            SessionCallback::Message {
                protocol: *b"cfx",
                peer_id: 1,
                session_id: expired_h.session_id.clone(),
                node_id: expired_h.node_id,
                data: Bytes::from_static(b"ignored"),
                _byte_permit: None,
            },
            &mut notified,
        );
        handle_session_callback(
            &shared,
            SessionCallback::Disconnected {
                peer_id: 1,
                session_id: expired_h.session_id.clone(),
                node_id: expired_h.node_id,
                peer_protocols: protos.clone(),
            },
            &mut notified,
        );
        assert_eq!(handler.connected.load(Ordering::Relaxed), 0);
        assert_eq!(handler.messages.load(Ordering::Relaxed), 0);
        assert_eq!(handler.disconnected.load(Ordering::Relaxed), 0);

        // Live handle survives a panicking message callback and processes the next.
        let (live_h, ..) = ActiveSessionHandle::new(
            2,
            SessionId::default(),
            NodeId::from_low_u64_be(2),
            addr,
            true,
            protos.clone(),
            0,
        );
        handle_session_callback(
            &shared,
            SessionCallback::Connected {
                handle: live_h.clone(),
                session_id: live_h.session_id.clone(),
                node_id: live_h.node_id,
                peer_protocols: protos.clone(),
                pos_public_key: None,
            },
            &mut notified,
        );
        handle_session_callback(
            &shared,
            SessionCallback::Message {
                protocol: *b"cfx",
                peer_id: 2,
                session_id: live_h.session_id.clone(),
                node_id: live_h.node_id,
                data: Bytes::from_static(b"panic"),
                _byte_permit: None,
            },
            &mut notified,
        );
        handle_session_callback(
            &shared,
            SessionCallback::Message {
                protocol: *b"cfx",
                peer_id: 2,
                session_id: live_h.session_id.clone(),
                node_id: live_h.node_id,
                data: Bytes::from_static(b"ok"),
                _byte_permit: None,
            },
            &mut notified,
        );
        handle_session_callback(
            &shared,
            SessionCallback::Disconnected {
                peer_id: 2,
                session_id: live_h.session_id.clone(),
                node_id: live_h.node_id,
                peer_protocols: protos,
            },
            &mut notified,
        );
        assert_eq!(handler.connected.load(Ordering::Relaxed), 1);
        assert_eq!(handler.messages.load(Ordering::Relaxed), 2);
        assert_eq!(handler.disconnected.load(Ordering::Relaxed), 1);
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
            shard_byte_budgets: Vec::new(),
            general_queue: GeneralQueue::default(),
            threads: Mutex::new(vec![(handle, finished)]),
            active_workers,
        });
        tx.send(pool.clone()).unwrap();
        done_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("shutdown from pool thread should return without deadlocking");
    }
}
