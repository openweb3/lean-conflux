// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{
    node_table::NodeId,
    runtime::{
        session_router::ActiveSessionHandle, swarm::SwarmCommand,
        HandlerRegistration, TokioNetworkContext, TokioSharedState,
    },
    DisconnectReason, HandlerWorkType, NetworkProtocolHandler, ProtocolId,
    ProtocolInfo, SessionId, TimerToken,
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
use tokio::sync::{mpsc, Notify, OwnedSemaphorePermit, Semaphore};

pub const DISPATCH_SHARD_CAPACITY: usize = 4096;
pub const DISPATCH_SHARD_BYTE_BUDGET: usize = 64 * 1024 * 1024;
pub const DISPATCH_GENERAL_WORK_CAPACITY: usize = 4096;
const GENERAL_WORKERS: usize = 4;
const WORK_BURST_BEFORE_TIMEOUT: usize = 8;
const SHUTDOWN_JOIN_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub struct ShardHandle {
    pub tx: mpsc::Sender<SessionCallback>,
    pub byte_budget: Arc<Semaphore>,
    pub closed: Arc<AtomicBool>,
}

impl ShardHandle {
    pub async fn send(&self, cb: SessionCallback) -> Result<(), SessionCallback> {
        if self.closed.load(Ordering::Acquire) {
            return Err(cb);
        }
        self.tx.send(cb).await.map_err(|e| e.0)
    }

    pub async fn reserve_owned(
        &self,
    ) -> Result<mpsc::OwnedPermit<SessionCallback>, ()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(());
        }
        self.tx.clone().reserve_owned().await.map_err(|_| ())
    }
}

struct WorkRun {
    seq: u64,
    protocol: ProtocolId,
    work_type: HandlerWorkType,
    reg: Option<Arc<HandlerRegistration>>,
    count: usize,
}

#[derive(Default)]
struct ProtocolGeneralQueue {
    init: VecDeque<GeneralCallback>,
    timeouts: VecDeque<(u64, GeneralCallback)>,
    work: VecDeque<WorkRun>,
    work_pending: usize,
    next_seq: u64,
    consecutive_work: usize,
}

impl ProtocolGeneralQueue {
    fn is_empty(&self) -> bool {
        self.init.is_empty() && self.timeouts.is_empty() && self.work.is_empty()
    }

    fn push_back(&mut self, cb: GeneralCallback) {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        match cb {
            GeneralCallback::Initialize { .. } => self.init.push_back(cb),
            GeneralCallback::Timeout { .. } => {
                self.timeouts.push_back((seq, cb));
            }
            GeneralCallback::Work {
                protocol,
                work_type,
                reg,
            } => {
                self.work_pending = self.work_pending.saturating_add(1);
                let reg_id = reg.as_ref().map_or(0, |r| r.id);
                let last_timeout_seq = self.timeouts.back().map(|(s, _)| *s);
                if let Some(back) = self.work.back_mut() {
                    let back_reg_id = back.reg.as_ref().map_or(0, |r| r.id);
                    if back.work_type == work_type
                        && back_reg_id == reg_id
                        && last_timeout_seq.is_none_or(|ts| ts < back.seq)
                        && back.count < usize::MAX
                    {
                        back.count += 1;
                        return;
                    }
                }
                self.work.push_back(WorkRun {
                    seq,
                    protocol,
                    work_type,
                    reg,
                    count: 1,
                });
            }
        }
    }

    fn pop_next(&mut self) -> Option<GeneralCallback> {
        if let Some(cb) = self.init.pop_front() {
            self.consecutive_work = 0;
            return Some(cb);
        }
        let pick_timeout = match (self.timeouts.front(), self.work.front()) {
            (Some((t_seq, _)), Some(w)) => {
                self.consecutive_work >= WORK_BURST_BEFORE_TIMEOUT
                    || *t_seq < w.seq
            }
            (Some(_), None) => true,
            (None, _) => false,
        };
        if pick_timeout {
            self.consecutive_work = 0;
            self.timeouts.pop_front().map(|(_, cb)| cb)
        } else {
            let cb = if let Some(front) = self.work.front_mut() {
                self.work_pending = self.work_pending.saturating_sub(1);
                if front.count > 1 {
                    front.count -= 1;
                    Some(GeneralCallback::Work {
                        protocol: front.protocol,
                        work_type: front.work_type,
                        reg: front.reg.clone(),
                    })
                } else {
                    self.work.pop_front().map(|w| GeneralCallback::Work {
                        protocol: w.protocol,
                        work_type: w.work_type,
                        reg: w.reg,
                    })
                }
            } else {
                None
            };
            if cb.is_some() {
                self.consecutive_work += 1;
            }
            cb
        }
    }
}

struct GeneralQueueState {
    per_protocol: HashMap<ProtocolId, ProtocolGeneralQueue>,
    ready_order: VecDeque<ProtocolId>,
    in_flight: HashSet<ProtocolId>,
    pending_timeouts: HashSet<(ProtocolId, TimerToken, u64)>,
    draining: bool,
    closed: bool,
    aborted: bool,
}

impl GeneralQueueState {
    fn is_drained(&self) -> bool {
        self.in_flight.is_empty() && (self.aborted || self.ready_order.is_empty())
    }
}

#[derive(Clone)]
struct GeneralQueue {
    inner: Arc<(Mutex<GeneralQueueState>, Condvar)>,
    idle_notify: Arc<Notify>,
}

struct ProtocolLease {
    queue: GeneralQueue,
    protocol: ProtocolId,
    timeout_key: Option<(ProtocolId, TimerToken, u64)>,
}

impl Drop for ProtocolLease {
    fn drop(&mut self) {
        let mut state = self.queue.inner.0.lock();
        if let Some(key) = self.timeout_key.take() {
            state.pending_timeouts.remove(&key);
        }
        state.in_flight.remove(&self.protocol);
        if state.aborted {
            if state.in_flight.is_empty() {
                drop(state);
                self.queue.inner.1.notify_all();
                self.queue.idle_notify.notify_waiters();
            }
            return;
        }
        let has_more = state
            .per_protocol
            .get(&self.protocol)
            .is_some_and(|q| !q.is_empty());
        if has_more {
            state.ready_order.push_back(self.protocol);
            drop(state);
            self.queue.inner.1.notify_one();
        } else {
            state.per_protocol.remove(&self.protocol);
            if (state.closed || state.draining) && state.is_drained() {
                state.closed = true;
                drop(state);
                self.queue.inner.1.notify_all();
                self.queue.idle_notify.notify_waiters();
            }
        }
    }
}

impl GeneralQueue {
    fn new() -> Self {
        Self {
            inner: Arc::new((
                Mutex::new(GeneralQueueState {
                    per_protocol: HashMap::new(),
                    ready_order: VecDeque::new(),
                    in_flight: HashSet::new(),
                    pending_timeouts: HashSet::new(),
                    draining: false,
                    closed: false,
                    aborted: false,
                }),
                Condvar::new(),
            )),
            idle_notify: Arc::new(Notify::new()),
        }
    }

    fn push(&self, cb: GeneralCallback) -> bool {
        let mut state = self.inner.0.lock();
        self.push_locked(&mut state, cb)
    }

    fn try_push_work(&self, cb: GeneralCallback, limit: usize) -> bool {
        let mut state = self.inner.0.lock();
        if state.closed || state.aborted {
            return false;
        }
        let protocol = cb.protocol();
        let pending = state
            .per_protocol
            .get(&protocol)
            .map_or(0, |q| q.work_pending);
        if pending >= limit {
            return false;
        }
        self.push_locked(&mut state, cb)
    }

    fn work_backlog(&self, protocol: ProtocolId) -> usize {
        self.inner
            .0
            .lock()
            .per_protocol
            .get(&protocol)
            .map_or(0, |q| q.work_pending)
    }

    fn push_locked(
        &self, state: &mut GeneralQueueState, cb: GeneralCallback,
    ) -> bool {
        if state.closed || state.aborted {
            return false;
        }
        // While draining, allow in-flight callbacks to enqueue follow-up Work,
        // but reject external Initialize/Timeout submissions so draining can
        // converge deterministically.
        if state.draining && !matches!(cb, GeneralCallback::Work { .. }) {
            return false;
        }
        // Only coalesce timer ticks; Work callbacks are counting notifications
        // (e.g. AsyncTaskQueue::dispatch pops one task per callback).
        if let GeneralCallback::Timeout {
            protocol,
            token,
            reg,
        } = &cb
        {
            let reg_id = reg.as_ref().map_or(0, |r| r.id);
            if !state.pending_timeouts.insert((*protocol, *token, reg_id)) {
                return true;
            }
        }
        let protocol = cb.protocol();
        let became_ready = {
            let entry = state.per_protocol.entry(protocol).or_default();
            let was_empty = entry.is_empty();
            entry.push_back(cb);
            was_empty && !state.in_flight.contains(&protocol)
        };
        if became_ready {
            state.ready_order.push_back(protocol);
            self.inner.1.notify_one();
        }
        true
    }

    fn pop(&self) -> Option<(GeneralCallback, ProtocolLease)> {
        let mut state = self.inner.0.lock();
        loop {
            if state.aborted {
                return None;
            }
            if let Some(protocol) = state.ready_order.pop_front() {
                let cb = state
                    .per_protocol
                    .get_mut(&protocol)
                    .and_then(|q| q.pop_next());
                let Some(cb) = cb else {
                    state.per_protocol.remove(&protocol);
                    continue;
                };
                let timeout_key = if let GeneralCallback::Timeout {
                    protocol,
                    token,
                    reg,
                } = &cb
                {
                    let reg_id = reg.as_ref().map_or(0, |r| r.id);
                    Some((*protocol, *token, reg_id))
                } else {
                    None
                };
                state.in_flight.insert(protocol);
                return Some((
                    cb,
                    ProtocolLease {
                        queue: self.clone(),
                        protocol,
                        timeout_key,
                    },
                ));
            }
            if (state.closed || state.draining) && state.in_flight.is_empty() {
                state.closed = true;
                drop(state);
                self.inner.1.notify_all();
                self.idle_notify.notify_waiters();
                return None;
            }
            self.inner.1.wait(&mut state);
        }
    }

    fn begin_drain(&self) {
        let mut state = self.inner.0.lock();
        if state.closed {
            return;
        }
        state.draining = true;
        if state.is_drained() {
            state.closed = true;
            drop(state);
            self.inner.1.notify_all();
            self.idle_notify.notify_waiters();
        }
    }

    fn close(&self) {
        let mut state = self.inner.0.lock();
        state.draining = true;
        state.closed = true;
        let drained = state.is_drained();
        drop(state);
        self.inner.1.notify_all();
        if drained {
            self.idle_notify.notify_waiters();
        }
    }

    fn is_closed_and_drained(&self) -> bool {
        let state = self.inner.0.lock();
        state.closed && state.is_drained()
    }

    fn force_abort(&self) {
        let mut state = self.inner.0.lock();
        state.closed = true;
        state.aborted = true;
        state.per_protocol.clear();
        state.ready_order.clear();
        state.pending_timeouts.clear();
        let drained = state.in_flight.is_empty();
        drop(state);
        self.inner.1.notify_all();
        if drained {
            self.idle_notify.notify_waiters();
        }
    }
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
        on_connected_done: Option<tokio::sync::oneshot::Sender<()>>,
    },
    Message {
        protocol: ProtocolId,
        peer_id: usize,
        session_id: SessionId,
        node_id: NodeId,
        drop_seq: u64,
        superseded: Arc<AtomicBool>,
        data: Bytes,
        _byte_permit: Option<OwnedSemaphorePermit>,
    },
    Disconnected {
        peer_id: usize,
        session_id: SessionId,
        node_id: NodeId,
        drop_seq: u64,
        superseded: Arc<AtomicBool>,
        peer_protocols: Vec<ProtocolInfo>,
    },
    Barrier(tokio::sync::oneshot::Sender<()>),
    Stop,
}

pub enum GeneralCallback {
    Initialize {
        protocol: ProtocolId,
        handler: Arc<dyn NetworkProtocolHandler + Sync>,
        reg: Arc<HandlerRegistration>,
        ack: std::sync::mpsc::SyncSender<Result<crate::ProtocolVersion, String>>,
    },
    Timeout {
        protocol: ProtocolId,
        token: TimerToken,
        reg: Option<Arc<HandlerRegistration>>,
    },
    Work {
        protocol: ProtocolId,
        work_type: HandlerWorkType,
        reg: Option<Arc<HandlerRegistration>>,
    },
}

impl GeneralCallback {
    fn protocol(&self) -> ProtocolId {
        match self {
            GeneralCallback::Initialize { protocol, .. }
            | GeneralCallback::Timeout { protocol, .. }
            | GeneralCallback::Work { protocol, .. } => *protocol,
        }
    }
}

/// Isolated thread pools executing synchronous `NetworkProtocolHandler`
/// callbacks off the Tokio network IO worker threads.
///
/// - `shard_senders`: sharded per-`NodeId` bounded FIFO queues (plus a
///   per-shard byte semaphore) guaranteeing strict
///   `on_peer_connected` -> `on_message*` -> `on_peer_disconnected` ordering
///   across sessions for the same peer.
/// - `general_queue`: coalescing shared pool for `initialize`, `on_timeout`,
///   and `on_work_dispatch`.
pub struct DispatchPool {
    shard_senders: Mutex<Option<Vec<ShardHandle>>>,
    shard_stop_senders: Mutex<Vec<mpsc::Sender<SessionCallback>>>,
    shard_byte_budgets: Vec<Arc<Semaphore>>,
    shards_closed: Arc<AtomicBool>,
    general_queue: GeneralQueue,
    threads: Mutex<Vec<(JoinHandle<()>, Arc<AtomicBool>)>>,
    active_workers: Arc<(Mutex<usize>, Condvar)>,
    force_stop: Arc<AtomicBool>,
}

fn wake_shard_workers(
    shard_stop_senders: &Mutex<Vec<mpsc::Sender<SessionCallback>>>,
    shard_byte_budgets: &[Arc<Semaphore>], shards_closed: &AtomicBool,
) {
    shards_closed.store(true, Ordering::Release);
    for tx in shard_stop_senders.lock().drain(..) {
        let _ = tx.try_send(SessionCallback::Stop);
    }
    for sem in shard_byte_budgets {
        sem.close();
    }
}

fn join_workers_with_timeout(
    threads: Vec<(JoinHandle<()>, Arc<AtomicBool>)>,
    active_workers: &Arc<(Mutex<usize>, Condvar)>, force_stop: &AtomicBool,
    shards_closed: &AtomicBool,
    shard_stop_senders: &Mutex<Vec<mpsc::Sender<SessionCallback>>>,
    shard_byte_budgets: &[Arc<Semaphore>], general_queue: &GeneralQueue,
    timeout: Duration,
) {
    let cur = thread::current().id();
    let expected_remaining =
        usize::from(threads.iter().any(|(h, _)| h.thread().id() == cur));
    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    {
        let (lock, cvar) = &**active_workers;
        let mut active = lock.lock();
        while *active > expected_remaining {
            if cvar.wait_until(&mut active, deadline).timed_out() {
                timed_out = true;
                break;
            }
        }
    }
    if timed_out {
        force_stop.store(true, Ordering::Release);
        wake_shard_workers(
            shard_stop_senders,
            shard_byte_budgets,
            shards_closed,
        );
        general_queue.force_abort();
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
                timeout
            );
        }
    }
}

impl DispatchPool {
    pub fn start(shared: Arc<TokioSharedState>) -> std::io::Result<Self> {
        let num_shards = std::thread::available_parallelism()
            .map(|n| n.get().clamp(4, 16))
            .unwrap_or(4);

        let total_workers = num_shards + GENERAL_WORKERS;
        let active_workers = Arc::new((Mutex::new(0), Condvar::new()));
        let force_stop = Arc::new(AtomicBool::new(false));
        let shards_closed = Arc::new(AtomicBool::new(false));
        let mut shard_senders = Vec::with_capacity(num_shards);
        let shard_stop_senders = Mutex::new(Vec::with_capacity(num_shards));
        let mut shard_byte_budgets = Vec::with_capacity(num_shards);
        let mut threads = Vec::with_capacity(total_workers);
        let general_queue = GeneralQueue::new();

        for idx in 0..num_shards {
            let (tx, mut rx) = mpsc::channel(DISPATCH_SHARD_CAPACITY);
            let byte_budget =
                Arc::new(Semaphore::new(DISPATCH_SHARD_BYTE_BUDGET));
            shard_stop_senders.lock().push(tx.clone());
            shard_byte_budgets.push(byte_budget.clone());
            shard_senders.push(ShardHandle {
                tx,
                byte_budget,
                closed: shards_closed.clone(),
            });
            let state = shared.clone();
            let shard_stop = force_stop.clone();
            let finished = Arc::new(AtomicBool::new(false));
            let guard_finished = finished.clone();
            let guard_active = active_workers.clone();
            {
                *active_workers.0.lock() += 1;
            }
            match thread::Builder::new()
                .name(format!("p2p-dispatch-{idx}"))
                .spawn(move || {
                    let _exit = WorkerExitGuard {
                        finished: guard_finished,
                        active_workers: guard_active,
                    };
                    while let Some(cb) = rx.blocking_recv() {
                        if shard_stop.load(Ordering::Acquire) {
                            break;
                        }
                        match cb {
                            SessionCallback::Stop => break,
                            SessionCallback::Barrier(tx) => {
                                let _ = tx.send(());
                                // Stop executing anything that raced from a
                                // cloned ShardHandle behind the barrier.
                                break;
                            }
                            other => {
                                handle_session_callback_guarded(
                                    &state,
                                    other,
                                    &shard_stop,
                                );
                            }
                        }
                    }
                }) {
                Ok(handle) => threads.push((handle, finished)),
                Err(e) => {
                    let mut active = active_workers.0.lock();
                    *active = active.saturating_sub(1);
                    drop(active);
                    force_stop.store(true, Ordering::Release);
                    wake_shard_workers(
                        &shard_stop_senders,
                        &shard_byte_budgets,
                        &shards_closed,
                    );
                    drop(shard_senders);
                    general_queue.close();
                    join_workers_with_timeout(
                        threads,
                        &active_workers,
                        &force_stop,
                        &shards_closed,
                        &shard_stop_senders,
                        &shard_byte_budgets,
                        &general_queue,
                        SHUTDOWN_JOIN_TIMEOUT,
                    );
                    return Err(e);
                }
            }
        }

        for idx in 0..GENERAL_WORKERS {
            let queue = general_queue.clone();
            let state = shared.clone();
            let worker_stop = force_stop.clone();
            let finished = Arc::new(AtomicBool::new(false));
            let guard_finished = finished.clone();
            let guard_active = active_workers.clone();
            {
                *active_workers.0.lock() += 1;
            }
            match thread::Builder::new()
                .name(format!("p2p-worker-{idx}"))
                .spawn(move || {
                    let _exit = WorkerExitGuard {
                        finished: guard_finished,
                        active_workers: guard_active,
                    };
                    while let Some((cb, _lease)) = queue.pop() {
                        if worker_stop.load(Ordering::Acquire) {
                            break;
                        }
                        handle_general_callback_guarded(&state, cb);
                    }
                }) {
                Ok(handle) => threads.push((handle, finished)),
                Err(e) => {
                    let mut active = active_workers.0.lock();
                    *active = active.saturating_sub(1);
                    drop(active);
                    force_stop.store(true, Ordering::Release);
                    wake_shard_workers(
                        &shard_stop_senders,
                        &shard_byte_budgets,
                        &shards_closed,
                    );
                    drop(shard_senders);
                    general_queue.close();
                    join_workers_with_timeout(
                        threads,
                        &active_workers,
                        &force_stop,
                        &shards_closed,
                        &shard_stop_senders,
                        &shard_byte_budgets,
                        &general_queue,
                        SHUTDOWN_JOIN_TIMEOUT,
                    );
                    return Err(e);
                }
            }
        }

        Ok(Self {
            shard_senders: Mutex::new(Some(shard_senders)),
            shard_stop_senders,
            shard_byte_budgets,
            shards_closed,
            general_queue,
            threads: Mutex::new(threads),
            active_workers,
            force_stop,
        })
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

    pub fn try_send_work(&self, cb: GeneralCallback) -> bool {
        self.try_send_work_with_limit(cb, DISPATCH_GENERAL_WORK_CAPACITY)
    }

    pub fn try_send_work_with_limit(
        &self, cb: GeneralCallback, limit: usize,
    ) -> bool {
        self.general_queue.try_push_work(cb, limit)
    }

    pub fn work_backlog(&self, protocol: ProtocolId) -> usize {
        self.general_queue.work_backlog(protocol)
    }

    /// Stop accepting new shard callbacks and wait until every dispatch shard
    /// finishes all callbacks queued before shutdown (bounded by `timeout`).
    /// Returns `true` if all shards drained before the deadline.
    pub async fn wait_shards_barrier(&self, timeout: Duration) -> bool {
        self.shards_closed.store(true, Ordering::Release);
        let senders: Vec<ShardHandle> = match self.shard_senders.lock().take() {
            Some(s) => s,
            None => return true,
        };
        let mut rxs = Vec::with_capacity(senders.len());
        let deadline = tokio::time::Instant::now() + timeout;
        let mut timed_out = false;
        for shard in senders {
            let (tx, rx) = tokio::sync::oneshot::channel();
            match tokio::time::timeout_at(
                deadline,
                shard.tx.send(SessionCallback::Barrier(tx)),
            )
            .await
            {
                Ok(Ok(())) => rxs.push(rx),
                Ok(Err(_)) => {}
                Err(_) => {
                    timed_out = true;
                    break;
                }
            }
        }
        if timed_out {
            return false;
        }
        for rx in rxs {
            if tokio::time::timeout_at(deadline, rx).await.is_err() {
                return false;
            }
        }
        true
    }

    /// Transition the general queue into draining mode (still accepting
    /// follow-up `Work` from in-flight callbacks, rejecting external
    /// `Initialize`/`Timeout`) and wait until all queued and in-flight general
    /// worker callbacks finish (bounded by `timeout`). Returns `true` if the
    /// queue closed and drained cleanly before the deadline.
    pub async fn close_and_wait_general(&self, timeout: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        self.general_queue.begin_drain();
        loop {
            let notified = self.general_queue.idle_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.general_queue.is_closed_and_drained() {
                return true;
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return self.general_queue.is_closed_and_drained();
            }
        }
    }

    /// Force-stop all dispatch shards and general workers and abort queued
    /// callbacks after a shutdown drain timeout.
    pub fn force_stop_callbacks(&self) {
        self.force_stop.store(true, Ordering::Release);
        self.shard_senders.lock().take();
        wake_shard_workers(
            &self.shard_stop_senders,
            &self.shard_byte_budgets,
            &self.shards_closed,
        );
        self.general_queue.force_abort();
    }

    pub fn is_pool_thread(&self) -> bool {
        let cur = thread::current().id();
        self.threads.lock().iter().any(|(h, _)| h.thread().id() == cur)
    }

    pub fn shutdown(&self) {
        self.shutdown_with_timeout(SHUTDOWN_JOIN_TIMEOUT);
    }

    fn shutdown_with_timeout(&self, timeout: Duration) {
        self.shard_senders.lock().take();
        wake_shard_workers(
            &self.shard_stop_senders,
            &self.shard_byte_budgets,
            &self.shards_closed,
        );
        self.general_queue.close();
        let threads: Vec<_> = self.threads.lock().drain(..).collect();
        join_workers_with_timeout(
            threads,
            &self.active_workers,
            &self.force_stop,
            &self.shards_closed,
            &self.shard_stop_senders,
            &self.shard_byte_budgets,
            &self.general_queue,
            timeout,
        );
    }
}

fn retire_panicked_session(
    state: &Arc<TokioSharedState>, node_id: NodeId, session_id: &SessionId,
    connected_handle: Option<&Arc<ActiveSessionHandle>>,
) {
    let removed = state.router.remove_if_matches(&node_id, session_id);
    let target = removed.or_else(|| connected_handle.cloned());
    if let Some(handle) = target {
        if handle.mark_expired() {
            if state
                .swarm_tx
                .send(SwarmCommand::Disconnect {
                    peer_id: Some(handle.peer_id),
                    node_id,
                    drop_seq: Some(handle.drop_seq()),
                    superseded: Some(handle.superseded_flag()),
                    op: None,
                    reason: "protocol handler panic".into(),
                    cancelled: None,
                    ack: None,
                })
                .is_err()
            {
                handle.trigger_disconnect(DisconnectReason::Custom(
                    "protocol handler panic".into(),
                ));
            }
        }
    }
}

fn handle_session_callback_guarded(
    state: &Arc<TokioSharedState>, cb: SessionCallback, force_stop: &AtomicBool,
) {
    if let SessionCallback::Barrier(tx) = cb {
        let _ = tx.send(());
        return;
    }
    let (node_id, session_id, connected_handle) = match &cb {
        SessionCallback::Connected {
            handle,
            session_id,
            node_id,
            ..
        } => (*node_id, session_id.clone(), Some(handle.clone())),
        SessionCallback::Message {
            session_id,
            node_id,
            ..
        }
        | SessionCallback::Disconnected {
            session_id,
            node_id,
            ..
        } => (*node_id, session_id.clone(), None),
        SessionCallback::Barrier(_) | SessionCallback::Stop => unreachable!(),
    };

    if let Err(payload) = catch_unwind(AssertUnwindSafe(|| {
        handle_session_callback(state, cb, force_stop)
    })) {
        let msg = payload
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| payload.downcast_ref::<String>().map(|s| s.as_str()))
            .unwrap_or("non-string panic payload");
        error!(
            "Dispatch session callback panicked for node={:?}, session={:?}: {}",
            node_id, session_id, msg
        );
        retire_panicked_session(
            state,
            node_id,
            &session_id,
            connected_handle.as_ref(),
        );
    }
}

fn handle_general_callback_guarded(
    state: &Arc<TokioSharedState>, cb: GeneralCallback,
) {
    if let Err(payload) =
        catch_unwind(AssertUnwindSafe(|| handle_general_callback(state, cb)))
    {
        let msg = payload
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| payload.downcast_ref::<String>().map(|s| s.as_str()))
            .unwrap_or("non-string panic payload");
        error!("Dispatch general callback panicked: {}", msg);
    }
}

fn handle_session_callback(
    state: &Arc<TokioSharedState>, cb: SessionCallback, force_stop: &AtomicBool,
) {
    match cb {
        SessionCallback::Connected {
            handle,
            session_id,
            node_id,
            peer_protocols,
            pos_public_key,
            on_connected_done,
        } => {
            struct ConnectedDoneGuard {
                tx: Option<tokio::sync::oneshot::Sender<()>>,
                state: Arc<TokioSharedState>,
                peer_id: usize,
            }
            impl Drop for ConnectedDoneGuard {
                fn drop(&mut self) {
                    let _ = self.state.swarm_tx.send(
                        SwarmCommand::SessionConnectedCompleted {
                            peer_id: self.peer_id,
                        },
                    );
                    if let Some(tx) = self.tx.take() {
                        let _ = tx.send(());
                    }
                }
            }
            let peer_id = handle.peer_id;
            let _connected_done = ConnectedDoneGuard {
                tx: on_connected_done,
                state: state.clone(),
                peer_id,
            };
            // Publish the replacement into `router` strictly on the NodeId's
            // FIFO dispatch shard after all callbacks from any previous
            // session for this NodeId have completed.
            let drop_seq = handle.drop_seq();
            let handle_for_retire = handle.clone();
            state.router.insert_if_live(handle);
            let mut connect_panicked = false;
            for proto in peer_protocols {
                if force_stop.load(Ordering::Acquire) {
                    break;
                }
                let handler = state.handlers.read().get(&proto.protocol).cloned();
                if let Some(handler) = handler {
                    let ctx = TokioNetworkContext::new_with_superseded(
                        state,
                        handler.clone(),
                        proto.protocol,
                        Some(&session_id),
                        Some(node_id),
                        Some(peer_id),
                        Some(drop_seq),
                        Some(handle_for_retire.superseded_flag()),
                    );
                    if let Err(payload) = catch_unwind(AssertUnwindSafe(|| {
                        handler.on_peer_connected(
                            &ctx,
                            &node_id,
                            proto.version,
                            pos_public_key.clone(),
                        );
                    })) {
                        let msg = payload
                            .downcast_ref::<&str>()
                            .copied()
                            .or_else(|| {
                                payload
                                    .downcast_ref::<String>()
                                    .map(|s| s.as_str())
                            })
                            .unwrap_or("non-string panic payload");
                        error!(
                            "Connect handler panicked for protocol={:?}, node={:?}, peer={}: {}",
                            proto.protocol, node_id, peer_id, msg
                        );
                        connect_panicked = true;
                    }
                }
            }
            if connect_panicked && !force_stop.load(Ordering::Acquire) {
                retire_panicked_session(
                    state,
                    node_id,
                    &session_id,
                    Some(&handle_for_retire),
                );
            }
        }
        SessionCallback::Message {
            protocol,
            peer_id,
            session_id,
            node_id,
            drop_seq,
            superseded,
            data,
            _byte_permit,
        } => {
            let handler = state.handlers.read().get(&protocol).cloned();
            if let Some(handler) = handler {
                let ctx = TokioNetworkContext::new_with_superseded(
                    state,
                    handler.clone(),
                    protocol,
                    Some(&session_id),
                    Some(node_id),
                    Some(peer_id),
                    Some(drop_seq),
                    Some(superseded),
                );
                handler.on_message(&ctx, &node_id, &data);
            } else {
                warn!("Work is handled by unknown handler {:?}", protocol);
            }
            drop(_byte_permit);
        }
        SessionCallback::Disconnected {
            peer_id,
            session_id,
            node_id,
            drop_seq,
            superseded,
            peer_protocols,
        } => {
            for proto in peer_protocols {
                if force_stop.load(Ordering::Acquire) {
                    break;
                }
                let handler = state.handlers.read().get(&proto.protocol).cloned();
                if let Some(handler) = handler {
                    let ctx = TokioNetworkContext::new_with_superseded(
                        state,
                        handler.clone(),
                        proto.protocol,
                        Some(&session_id),
                        Some(node_id),
                        Some(peer_id),
                        Some(drop_seq),
                        Some(superseded.clone()),
                    );
                    if let Err(payload) = catch_unwind(AssertUnwindSafe(|| {
                        handler.on_peer_disconnected(&ctx, &node_id);
                    })) {
                        let msg = payload
                            .downcast_ref::<&str>()
                            .copied()
                            .or_else(|| {
                                payload
                                    .downcast_ref::<String>()
                                    .map(|s| s.as_str())
                            })
                            .unwrap_or("non-string panic payload");
                        error!(
                            "Disconnect handler panicked for protocol={:?}, node={:?}, peer={}: {}",
                            proto.protocol, node_id, peer_id, msg
                        );
                    }
                }
            }
        }
        SessionCallback::Barrier(tx) => {
            let _ = tx.send(());
        }
        SessionCallback::Stop => {}
    }
}

fn handle_general_callback(state: &Arc<TokioSharedState>, cb: GeneralCallback) {
    match cb {
        GeneralCallback::Initialize {
            protocol,
            handler,
            reg,
            ack,
        } => {
            if !reg.is_active() {
                let _ = ack.try_send(Err("registration cancelled".into()));
                return;
            }
            let init_res = catch_unwind(AssertUnwindSafe(|| {
                let ctx = TokioNetworkContext::new_with_registration(
                    state,
                    handler.clone(),
                    protocol,
                    None,
                    None,
                    None,
                    None,
                    Some(reg.clone()),
                );
                handler.initialize(&ctx);
            }))
            .map_err(|payload| {
                payload
                    .downcast_ref::<&str>()
                    .copied()
                    .or_else(|| {
                        payload.downcast_ref::<String>().map(|s| s.as_str())
                    })
                    .unwrap_or("non-string panic payload")
                    .to_string()
            });
            if let Err(msg) = init_res {
                reg.cancel();
                error!(
                    "Protocol {:?} initialize panicked: {}",
                    protocol, msg
                );
                let _ = ack.try_send(Err(format!("initialize panicked: {}", msg)));
                return;
            }
            let min_ver_res = catch_unwind(AssertUnwindSafe(|| {
                handler.minimum_supported_version()
            }))
            .map_err(|payload| {
                payload
                    .downcast_ref::<&str>()
                    .copied()
                    .or_else(|| {
                        payload.downcast_ref::<String>().map(|s| s.as_str())
                    })
                    .unwrap_or("non-string panic payload")
                    .to_string()
            });
            if let Err(msg) = min_ver_res {
                reg.cancel();
                error!(
                    "Protocol {:?} minimum_supported_version panicked: {}",
                    protocol, msg
                );
                let _ = ack.try_send(Err(format!(
                    "minimum_supported_version panicked: {}",
                    msg
                )));
                return;
            }
            let _ = ack.try_send(min_ver_res);
        }
        GeneralCallback::Timeout {
            protocol,
            token,
            reg,
        } => {
            if reg.as_ref().is_some_and(|r| !r.is_active()) {
                return;
            }
            let handler = state.handlers.read().get(&protocol).cloned();
            if let Some(handler) = handler {
                let ctx = TokioNetworkContext::new_with_registration(
                    state,
                    handler.clone(),
                    protocol,
                    None,
                    None,
                    None,
                    None,
                    reg,
                );
                handler.on_timeout(&ctx, token);
            }
        }
        GeneralCallback::Work {
            protocol,
            work_type,
            reg,
        } => {
            if reg.as_ref().is_some_and(|r| !r.is_active()) {
                return;
            }
            let handler = state.handlers.read().get(&protocol).cloned();
            if let Some(handler) = handler {
                let ctx = TokioNetworkContext::new_with_registration(
                    state,
                    handler.clone(),
                    protocol,
                    None,
                    None,
                    None,
                    None,
                    reg,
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
    use crate::{
        keylib::{Generator, Random},
        node_database::NodeDatabase,
        node_table::NodeEndpoint,
        runtime::{nat::resolve_initial_public_endpoint, session_router::SessionRouter},
        NetworkConfiguration, NetworkContext, ProtocolVersion,
    };
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    struct PanicOnMessageHandler {
        seen_second: Arc<AtomicBool>,
    }

    impl NetworkProtocolHandler for PanicOnMessageHandler {
        fn minimum_supported_version(&self) -> ProtocolVersion {
            ProtocolVersion(1)
        }

        fn initialize(&self, _io: &dyn NetworkContext) {}

        fn on_peer_connected(
            &self, _io: &dyn NetworkContext, _node_id: &NodeId,
            _peer_protocol_version: ProtocolVersion,
            _pos_public_key: Option<(ConsensusPublicKey, ConsensusVRFPublicKey)>,
        ) {
        }

        fn on_peer_disconnected(
            &self, _io: &dyn NetworkContext, _node_id: &NodeId,
        ) {
        }

        fn on_timeout(&self, _io: &dyn NetworkContext, _timer: TimerToken) {}

        fn send_local_message(
            &self, _io: &dyn NetworkContext, _message: Vec<u8>,
        ) {
        }

        fn on_work_dispatch(
            &self, _io: &dyn NetworkContext, _work_type: HandlerWorkType,
        ) {
        }

        fn on_message(
            &self, _io: &dyn NetworkContext, _node: &NodeId, data: &[u8],
        ) {
            if data == b"panic" {
                panic!("boom");
            }
            self.seen_second.store(true, Ordering::Release);
        }
    }

    #[test]
    fn shard_sender_is_stable_per_node_id() {
        let mut senders = Vec::new();
        let mut receivers = Vec::new();
        let closed = Arc::new(AtomicBool::new(false));
        for _ in 0..8 {
            let (tx, rx) = mpsc::channel(4);
            senders.push(ShardHandle {
                tx,
                byte_budget: Arc::new(Semaphore::new(1024)),
                closed: closed.clone(),
            });
            receivers.push(rx);
        }
        let pool = DispatchPool {
            shard_senders: Mutex::new(Some(senders)),
            shard_stop_senders: Mutex::new(Vec::new()),
            shard_byte_budgets: Vec::new(),
            shards_closed: closed,
            general_queue: GeneralQueue::new(),
            threads: Mutex::new(Vec::new()),
            active_workers: Arc::new((Mutex::new(0), Condvar::new())),
            force_stop: Arc::new(AtomicBool::new(false)),
        };

        let node_id = NodeId::from_low_u64_be(42);
        let h1 = pool.shard_sender(&node_id).unwrap();
        let h2 = pool.shard_sender(&node_id).unwrap();
        assert!(h1.tx.same_channel(&h2.tx));
        assert!(Arc::ptr_eq(&h1.byte_budget, &h2.byte_budget));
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
            shard_stop_senders: Mutex::new(Vec::new()),
            shard_byte_budgets: Vec::new(),
            shards_closed: Arc::new(AtomicBool::new(false)),
            general_queue: GeneralQueue::new(),
            threads: Mutex::new(vec![(handle, finished)]),
            active_workers,
            force_stop: Arc::new(AtomicBool::new(false)),
        });
        tx.send(pool.clone()).unwrap();
        done_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("shutdown from pool thread should return without deadlocking");
    }

    #[test]
    fn general_queue_coalesces_duplicate_timeouts_but_preserves_work() {
        let q = GeneralQueue::new();
        let proto = *b"cfx";
        assert!(q.push(GeneralCallback::Timeout {
            protocol: proto,
            token: 1,
            reg: None,
        }));
        assert!(q.push(GeneralCallback::Timeout {
            protocol: proto,
            token: 1,
            reg: None,
        }));
        assert!(q.push(GeneralCallback::Timeout {
            protocol: proto,
            token: 2,
            reg: None,
        }));
        assert!(q.push(GeneralCallback::Work {
            protocol: proto,
            work_type: 7,
            reg: None,
        }));
        assert!(q.push(GeneralCallback::Work {
            protocol: proto,
            work_type: 7,
            reg: None,
        }));
        assert!(q.push(GeneralCallback::Work {
            protocol: proto,
            work_type: 7,
            reg: None,
        }));
        q.close();

        let mut timeouts = Vec::new();
        let mut works = Vec::new();
        while let Some((cb, lease)) = q.pop() {
            match cb {
                GeneralCallback::Timeout { token, .. } => timeouts.push(token),
                GeneralCallback::Work { work_type, .. } => works.push(work_type),
                GeneralCallback::Initialize { .. } => {}
            }
            drop(lease);
        }
        assert_eq!(timeouts, vec![1, 2]);
        assert_eq!(works, vec![7, 7, 7]);
    }

    struct PanicOnDisconnectHandler;
    impl NetworkProtocolHandler for PanicOnDisconnectHandler {
        fn minimum_supported_version(&self) -> ProtocolVersion {
            ProtocolVersion(1)
        }
        fn initialize(&self, _io: &dyn NetworkContext) {}
        fn on_peer_connected(
            &self, _io: &dyn NetworkContext, _node_id: &NodeId,
            _peer_protocol_version: ProtocolVersion,
            _pos_public_key: Option<(ConsensusPublicKey, ConsensusVRFPublicKey)>,
        ) {
        }
        fn on_peer_disconnected(
            &self, _io: &dyn NetworkContext, _node_id: &NodeId,
        ) {
            panic!("disconnect boom");
        }
        fn on_timeout(&self, _io: &dyn NetworkContext, _timer: TimerToken) {}
        fn send_local_message(
            &self, _io: &dyn NetworkContext, _message: Vec<u8>,
        ) {
        }
        fn on_work_dispatch(
            &self, _io: &dyn NetworkContext, _work_type: HandlerWorkType,
        ) {
        }
        fn on_message(
            &self, _io: &dyn NetworkContext, _node: &NodeId, _data: &[u8],
        ) {
        }
    }

    struct RecordDisconnectHandler {
        called: Arc<AtomicBool>,
    }
    impl NetworkProtocolHandler for RecordDisconnectHandler {
        fn minimum_supported_version(&self) -> ProtocolVersion {
            ProtocolVersion(1)
        }
        fn initialize(&self, _io: &dyn NetworkContext) {}
        fn on_peer_connected(
            &self, _io: &dyn NetworkContext, _node_id: &NodeId,
            _peer_protocol_version: ProtocolVersion,
            _pos_public_key: Option<(ConsensusPublicKey, ConsensusVRFPublicKey)>,
        ) {
        }
        fn on_peer_disconnected(
            &self, _io: &dyn NetworkContext, _node_id: &NodeId,
        ) {
            self.called.store(true, Ordering::Release);
        }
        fn on_timeout(&self, _io: &dyn NetworkContext, _timer: TimerToken) {}
        fn send_local_message(
            &self, _io: &dyn NetworkContext, _message: Vec<u8>,
        ) {
        }
        fn on_work_dispatch(
            &self, _io: &dyn NetworkContext, _work_type: HandlerWorkType,
        ) {
        }
        fn on_message(
            &self, _io: &dyn NetworkContext, _node: &NodeId, _data: &[u8],
        ) {
        }
    }

    struct RemoveOnMessageHandler;
    impl NetworkProtocolHandler for RemoveOnMessageHandler {
        fn minimum_supported_version(&self) -> ProtocolVersion {
            ProtocolVersion(1)
        }
        fn initialize(&self, _io: &dyn NetworkContext) {}
        fn on_peer_connected(
            &self, _io: &dyn NetworkContext, _node_id: &NodeId,
            _peer_protocol_version: ProtocolVersion,
            _pos_public_key: Option<(ConsensusPublicKey, ConsensusVRFPublicKey)>,
        ) {
        }
        fn on_peer_disconnected(
            &self, _io: &dyn NetworkContext, _node_id: &NodeId,
        ) {
        }
        fn on_timeout(&self, _io: &dyn NetworkContext, _timer: TimerToken) {}
        fn send_local_message(
            &self, _io: &dyn NetworkContext, _message: Vec<u8>,
        ) {
        }
        fn on_work_dispatch(
            &self, _io: &dyn NetworkContext, _work_type: HandlerWorkType,
        ) {
        }
        fn on_message(
            &self, io: &dyn NetworkContext, node: &NodeId, _data: &[u8],
        ) {
            io.disconnect_peer(
                node,
                Some(crate::UpdateNodeOperation::Remove),
                "bad frame",
            );
        }
    }

    fn make_test_shared(
        rt_handle: tokio::runtime::Handle,
    ) -> (Arc<TokioSharedState>, mpsc::UnboundedReceiver<SwarmCommand>) {
        let cfg = NetworkConfiguration::new_with_port(
            1,
            0,
            crate::DiscoveryConfiguration::default(),
        );
        let keys = Random.generate().unwrap();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);
        let local_ep = NodeEndpoint {
            address: addr,
            udp_port: 32323,
        };
        let pub_ep = resolve_initial_public_endpoint(&cfg, &local_ep);
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let (swarm_tx, swarm_rx) = mpsc::unbounded_channel();
        let (_nat_tx, nat_ready) = tokio::sync::watch::channel(true);
        let shared = Arc::new(TokioSharedState {
            network_id: 1,
            keys,
            config: cfg,
            local_address: addr,
            public_endpoint: Arc::new(parking_lot::RwLock::new(pub_ep)),
            protocols: parking_lot::RwLock::new(vec![]),
            minimum_peer_protocol_version: parking_lot::RwLock::new(vec![]),
            handlers: parking_lot::RwLock::new(std::collections::HashMap::new()),
            handler_regs: parking_lot::RwLock::new(std::collections::HashMap::new()),
            next_handler_reg_id: std::sync::atomic::AtomicU64::new(1),
            router: SessionRouter::new(),
            node_db: Arc::new(parking_lot::RwLock::new(NodeDatabase::new(None, 1))),
            reserved_nodes: parking_lot::RwLock::new(HashSet::new()),
            pos_public_key: None,
            delay: None,
            swarm_tx,
            dispatch: std::sync::OnceLock::new(),
            rt_handle,
            shutdown_rx,
            nat_ready,
            receive_byte_budget: Arc::new(tokio::sync::Semaphore::new(crate::runtime::session_active::AGGREGATE_RECEIVE_BYTE_BUDGET)),
        });
        (shared, swarm_rx)
    }

    #[test]
    fn disconnected_callback_panic_does_not_skip_other_protocols() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (shared, _swarm_rx) = make_test_shared(rt.handle().clone());
        let p1 = *b"aaa";
        let p2 = *b"bbb";
        let second_called = Arc::new(AtomicBool::new(false));
        shared
            .handlers
            .write()
            .insert(p1, Arc::new(PanicOnDisconnectHandler));
        shared.handlers.write().insert(
            p2,
            Arc::new(RecordDisconnectHandler {
                called: second_called.clone(),
            }),
        );

        handle_session_callback_guarded(
            &shared,
            SessionCallback::Disconnected {
                peer_id: 1,
                session_id: SessionId::default(),
                node_id: NodeId::from_low_u64_be(9),
                drop_seq: 0,
                superseded: Arc::new(AtomicBool::new(false)),
                peer_protocols: vec![
                    ProtocolInfo {
                        protocol: p1,
                        version: ProtocolVersion(1),
                    },
                    ProtocolInfo {
                        protocol: p2,
                        version: ProtocolVersion(1),
                    },
                ],
            },
            &AtomicBool::new(false),
        );
        assert!(second_called.load(Ordering::Acquire));
    }

    #[test]
    fn disconnect_peer_forwards_remove_after_transport_eof_without_affecting_replacement() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (shared, mut swarm_rx) = make_test_shared(rt.handle().clone());
        let proto = *b"cfx";
        shared
            .handlers
            .write()
            .insert(proto, Arc::new(RemoveOnMessageHandler));

        let node_id = NodeId::from_low_u64_be(12);
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);
        let old_sid = SessionId::default();
        let new_sid = SessionId::default();
        let (new_handle, ..) = ActiveSessionHandle::new(
            22,
            new_sid,
            node_id,
            addr,
            false,
            vec![],
            0,
        );
        shared.router.insert_if_live(new_handle.clone());

        // Queued message for already-expired/replaced peer_id 11 still forwards
        // Remove for peer_id 11 without touching replacement peer_id 22.
        handle_session_callback_guarded(
            &shared,
            SessionCallback::Message {
                protocol: proto,
                peer_id: 11,
                session_id: old_sid,
                node_id,
                drop_seq: 0,
                superseded: Arc::new(AtomicBool::new(false)),
                data: Bytes::from_static(b"bad"),
                _byte_permit: None,
            },
            &AtomicBool::new(false),
        );

        assert!(!new_handle.is_expired());
        assert!(shared.router.get_by_id(&node_id).is_some_and(|h| h.peer_id == 22));
        assert!(matches!(
            swarm_rx.try_recv().unwrap(),
            SwarmCommand::Disconnect {
                peer_id: Some(11),
                op: Some(crate::UpdateNodeOperation::Remove),
                ..
            }
        ));
    }

    struct PanicOnConnectHandler;
    impl NetworkProtocolHandler for PanicOnConnectHandler {
        fn minimum_supported_version(&self) -> ProtocolVersion {
            ProtocolVersion(1)
        }
        fn initialize(&self, _io: &dyn NetworkContext) {}
        fn on_peer_connected(
            &self, _io: &dyn NetworkContext, _node_id: &NodeId,
            _peer_protocol_version: ProtocolVersion,
            _pos_public_key: Option<(ConsensusPublicKey, ConsensusVRFPublicKey)>,
        ) {
            panic!("connect boom");
        }
        fn on_peer_disconnected(
            &self, _io: &dyn NetworkContext, _node_id: &NodeId,
        ) {
        }
        fn on_timeout(&self, _io: &dyn NetworkContext, _timer: TimerToken) {}
        fn send_local_message(
            &self, _io: &dyn NetworkContext, _message: Vec<u8>,
        ) {
        }
        fn on_work_dispatch(
            &self, _io: &dyn NetworkContext, _work_type: HandlerWorkType,
        ) {
        }
        fn on_message(
            &self, _io: &dyn NetworkContext, _node: &NodeId, _data: &[u8],
        ) {
        }
    }

    struct RecordConnectHandler {
        called: Arc<AtomicBool>,
    }
    impl NetworkProtocolHandler for RecordConnectHandler {
        fn minimum_supported_version(&self) -> ProtocolVersion {
            ProtocolVersion(1)
        }
        fn initialize(&self, _io: &dyn NetworkContext) {}
        fn on_peer_connected(
            &self, _io: &dyn NetworkContext, _node_id: &NodeId,
            _peer_protocol_version: ProtocolVersion,
            _pos_public_key: Option<(ConsensusPublicKey, ConsensusVRFPublicKey)>,
        ) {
            self.called.store(true, Ordering::Release);
        }
        fn on_peer_disconnected(
            &self, _io: &dyn NetworkContext, _node_id: &NodeId,
        ) {
        }
        fn on_timeout(&self, _io: &dyn NetworkContext, _timer: TimerToken) {}
        fn send_local_message(
            &self, _io: &dyn NetworkContext, _message: Vec<u8>,
        ) {
        }
        fn on_work_dispatch(
            &self, _io: &dyn NetworkContext, _work_type: HandlerWorkType,
        ) {
        }
        fn on_message(
            &self, _io: &dyn NetworkContext, _node: &NodeId, _data: &[u8],
        ) {
        }
    }

    struct PanicOnInitHandler;
    impl NetworkProtocolHandler for PanicOnInitHandler {
        fn minimum_supported_version(&self) -> ProtocolVersion {
            ProtocolVersion(1)
        }
        fn initialize(&self, _io: &dyn NetworkContext) {
            panic!("init boom");
        }
        fn on_peer_connected(
            &self, _io: &dyn NetworkContext, _node_id: &NodeId,
            _peer_protocol_version: ProtocolVersion,
            _pos_public_key: Option<(ConsensusPublicKey, ConsensusVRFPublicKey)>,
        ) {
        }
        fn on_peer_disconnected(
            &self, _io: &dyn NetworkContext, _node_id: &NodeId,
        ) {
        }
        fn on_timeout(&self, _io: &dyn NetworkContext, _timer: TimerToken) {}
        fn send_local_message(
            &self, _io: &dyn NetworkContext, _message: Vec<u8>,
        ) {
        }
        fn on_work_dispatch(
            &self, _io: &dyn NetworkContext, _work_type: HandlerWorkType,
        ) {
        }
        fn on_message(
            &self, _io: &dyn NetworkContext, _node: &NodeId, _data: &[u8],
        ) {
        }
    }

    #[test]
    fn connected_callback_panic_notifies_other_protocols_and_retires_session() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (shared, mut swarm_rx) = make_test_shared(rt.handle().clone());
        let p1 = *b"aaa";
        let p2 = *b"bbb";
        let second_called = Arc::new(AtomicBool::new(false));
        shared
            .handlers
            .write()
            .insert(p1, Arc::new(PanicOnConnectHandler));
        shared.handlers.write().insert(
            p2,
            Arc::new(RecordConnectHandler {
                called: second_called.clone(),
            }),
        );

        let node_id = NodeId::from_low_u64_be(33);
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);
        let sid = SessionId::default();
        let (handle, ..) =
            ActiveSessionHandle::new(33, sid.clone(), node_id, addr, true, vec![], 0);

        handle_session_callback_guarded(
            &shared,
            SessionCallback::Connected {
                handle: handle.clone(),
                session_id: sid,
                node_id,
                peer_protocols: vec![
                    ProtocolInfo {
                        protocol: p1,
                        version: ProtocolVersion(1),
                    },
                    ProtocolInfo {
                        protocol: p2,
                        version: ProtocolVersion(1),
                    },
                ],
                pos_public_key: None,
                on_connected_done: None,
            },
            &AtomicBool::new(false),
        );
        assert!(second_called.load(Ordering::Acquire));
        assert!(handle.is_expired());
        assert!(shared.router.get_by_id(&node_id).is_none());
        assert!(matches!(
            swarm_rx.try_recv().unwrap(),
            SwarmCommand::Disconnect { peer_id: Some(33), .. }
        ));
    }

    #[test]
    fn initialize_panic_returns_error_on_ack_channel() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (shared, _swarm_rx) = make_test_shared(rt.handle().clone());
        let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel(1);
        handle_general_callback_guarded(
            &shared,
            GeneralCallback::Initialize {
                protocol: *b"cfx",
                handler: Arc::new(PanicOnInitHandler),
                reg: Arc::new(HandlerRegistration::new(1)),
                ack: ack_tx,
            },
        );
        let res = ack_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("init boom"));
    }

    #[test]
    fn cancelled_registration_skips_queued_timeout_and_work() {
        use std::sync::atomic::AtomicUsize;
        struct CountingHandler {
            timeouts: Arc<AtomicUsize>,
            works: Arc<AtomicUsize>,
        }
        impl NetworkProtocolHandler for CountingHandler {
            fn minimum_supported_version(&self) -> ProtocolVersion {
                ProtocolVersion(1)
            }
            fn initialize(&self, _io: &dyn NetworkContext) {}
            fn on_peer_connected(
                &self, _io: &dyn NetworkContext, _node_id: &NodeId,
                _peer_protocol_version: ProtocolVersion,
                _pos_public_key: Option<(
                    ConsensusPublicKey,
                    ConsensusVRFPublicKey,
                )>,
            ) {
            }
            fn on_message(
                &self, _io: &dyn NetworkContext, _node_id: &NodeId, _data: &[u8],
            ) {
            }
            fn on_peer_disconnected(
                &self, _io: &dyn NetworkContext, _node_id: &NodeId,
            ) {
            }
            fn on_timeout(&self, _io: &dyn NetworkContext, _timer: TimerToken) {
                self.timeouts.fetch_add(1, Ordering::Relaxed);
            }
            fn on_work_dispatch(
                &self, _io: &dyn NetworkContext, _work_type: HandlerWorkType,
            ) {
                self.works.fetch_add(1, Ordering::Relaxed);
            }
            fn send_local_message(
                &self, _io: &dyn NetworkContext, _message: Vec<u8>,
            ) {
            }
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (shared, _swarm_rx) = make_test_shared(rt.handle().clone());
        let proto = *b"cfx";
        let timeouts = Arc::new(AtomicUsize::new(0));
        let works = Arc::new(AtomicUsize::new(0));
        shared.handlers.write().insert(
            proto,
            Arc::new(CountingHandler {
                timeouts: timeouts.clone(),
                works: works.clone(),
            }),
        );

        let reg_old = Arc::new(HandlerRegistration::new(1));
        let reg_new = Arc::new(HandlerRegistration::new(2));
        reg_old.cancel();

        // Queued callbacks from failed old registration must not coalesce with
        // or block the retry registration, and must be dropped on execution.
        let q = GeneralQueue::new();
        assert!(q.push(GeneralCallback::Timeout {
            protocol: proto,
            token: 42,
            reg: Some(reg_old.clone()),
        }));
        assert!(q.push(GeneralCallback::Timeout {
            protocol: proto,
            token: 42,
            reg: Some(reg_new.clone()),
        }));
        assert!(q.push(GeneralCallback::Work {
            protocol: proto,
            work_type: 9,
            reg: Some(reg_old),
        }));
        assert!(q.push(GeneralCallback::Work {
            protocol: proto,
            work_type: 9,
            reg: Some(reg_new),
        }));
        q.close();

        while let Some((cb, lease)) = q.pop() {
            handle_general_callback_guarded(&shared, cb);
            drop(lease);
        }
        assert_eq!(timeouts.load(Ordering::Relaxed), 1);
        assert_eq!(works.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn general_queue_serializes_per_protocol_and_runs_distinct_protocols_parallel() {
        use std::sync::atomic::AtomicUsize;

        struct SerialTestHandler {
            in_init: Arc<AtomicBool>,
            init_entered_tx: Mutex<Option<std::sync::mpsc::SyncSender<()>>>,
            init_release_rx: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
            active: Arc<AtomicUsize>,
            saw_overlap: Arc<AtomicBool>,
            saw_cb_during_init: Arc<AtomicBool>,
            events: Arc<Mutex<Vec<&'static str>>>,
            other_done_tx: Mutex<Option<std::sync::mpsc::SyncSender<()>>>,
        }
        impl NetworkProtocolHandler for SerialTestHandler {
            fn minimum_supported_version(&self) -> ProtocolVersion {
                ProtocolVersion(1)
            }
            fn initialize(&self, _io: &dyn NetworkContext) {
                self.in_init.store(true, Ordering::Release);
                self.events.lock().push("init_start");
                if let Some(tx) = self.init_entered_tx.lock().take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = self.init_release_rx.lock().take() {
                    let _ = rx.recv_timeout(Duration::from_secs(2));
                }
                self.events.lock().push("init_end");
                self.in_init.store(false, Ordering::Release);
            }
            fn on_peer_connected(
                &self, _io: &dyn NetworkContext, _node_id: &NodeId,
                _peer_protocol_version: ProtocolVersion,
                _pos_public_key: Option<(
                    ConsensusPublicKey,
                    ConsensusVRFPublicKey,
                )>,
            ) {
            }
            fn on_message(
                &self, _io: &dyn NetworkContext, _node_id: &NodeId, _data: &[u8],
            ) {
            }
            fn on_peer_disconnected(
                &self, _io: &dyn NetworkContext, _node_id: &NodeId,
            ) {
            }
            fn on_timeout(&self, _io: &dyn NetworkContext, _timer: TimerToken) {
                if self.in_init.load(Ordering::Acquire) {
                    self.saw_cb_during_init.store(true, Ordering::Release);
                }
                if self.active.fetch_add(1, Ordering::AcqRel) > 0 {
                    self.saw_overlap.store(true, Ordering::Release);
                }
                self.events.lock().push("timeout");
                if let Some(tx) = self.other_done_tx.lock().take() {
                    let _ = tx.send(());
                }
                thread::sleep(Duration::from_millis(10));
                self.active.fetch_sub(1, Ordering::AcqRel);
            }
            fn on_work_dispatch(
                &self, _io: &dyn NetworkContext, _work_type: HandlerWorkType,
            ) {
                if self.in_init.load(Ordering::Acquire) {
                    self.saw_cb_during_init.store(true, Ordering::Release);
                }
                if self.active.fetch_add(1, Ordering::AcqRel) > 0 {
                    self.saw_overlap.store(true, Ordering::Release);
                }
                self.events.lock().push("work");
                thread::sleep(Duration::from_millis(10));
                self.active.fetch_sub(1, Ordering::AcqRel);
            }
            fn send_local_message(
                &self, _io: &dyn NetworkContext, _message: Vec<u8>,
            ) {
            }
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (shared, _swarm_rx) = make_test_shared(rt.handle().clone());
        let p1 = *b"p01";
        let p2 = *b"p02";

        let (init_entered_tx, init_entered_rx) = std::sync::mpsc::sync_channel(1);
        let (init_release_tx, init_release_rx) = std::sync::mpsc::sync_channel(1);
        let (p2_done_tx, p2_done_rx) = std::sync::mpsc::sync_channel(1);

        let p1_events = Arc::new(Mutex::new(Vec::new()));
        let p1_overlap = Arc::new(AtomicBool::new(false));
        let p1_cb_during_init = Arc::new(AtomicBool::new(false));

        let h1 = Arc::new(SerialTestHandler {
            in_init: Arc::new(AtomicBool::new(false)),
            init_entered_tx: Mutex::new(Some(init_entered_tx)),
            init_release_rx: Mutex::new(Some(init_release_rx)),
            active: Arc::new(AtomicUsize::new(0)),
            saw_overlap: p1_overlap.clone(),
            saw_cb_during_init: p1_cb_during_init.clone(),
            events: p1_events.clone(),
            other_done_tx: Mutex::new(None),
        });
        let h2 = Arc::new(SerialTestHandler {
            in_init: Arc::new(AtomicBool::new(false)),
            init_entered_tx: Mutex::new(None),
            init_release_rx: Mutex::new(None),
            active: Arc::new(AtomicUsize::new(0)),
            saw_overlap: Arc::new(AtomicBool::new(false)),
            saw_cb_during_init: Arc::new(AtomicBool::new(false)),
            events: Arc::new(Mutex::new(Vec::new())),
            other_done_tx: Mutex::new(Some(p2_done_tx)),
        });
        shared.handlers.write().insert(p1, h1.clone());
        shared.handlers.write().insert(p2, h2);

        let pool = DispatchPool::start(shared).unwrap();
        let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel(1);
        let reg = Arc::new(HandlerRegistration::new(1));
        assert!(pool.send_general(GeneralCallback::Initialize {
            protocol: p1,
            handler: h1,
            reg: reg.clone(),
            ack: ack_tx,
        }));
        init_entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        // Enqueue p1 timeout + work while p1::initialize is still running;
        // they must wait until init returns.
        assert!(pool.send_general(GeneralCallback::Timeout {
            protocol: p1,
            token: 1,
            reg: Some(reg.clone()),
        }));
        assert!(pool.send_general(GeneralCallback::Work {
            protocol: p1,
            work_type: 2,
            reg: Some(reg),
        }));
        // Enqueue p2 timeout; it must run in parallel while p1 is still blocked.
        assert!(pool.send_general(GeneralCallback::Timeout {
            protocol: p2,
            token: 99,
            reg: None,
        }));
        p2_done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("distinct protocol must not be blocked by p1 initialize");

        // Now release p1::initialize and wait for shutdown to drain p1 callbacks.
        init_release_tx.send(()).unwrap();
        ack_rx.recv_timeout(Duration::from_secs(2)).unwrap().unwrap();
        pool.shutdown();

        assert!(!p1_cb_during_init.load(Ordering::Acquire));
        assert!(!p1_overlap.load(Ordering::Acquire));
        assert_eq!(
            *p1_events.lock(),
            vec!["init_start", "init_end", "timeout", "work"]
        );
    }

    #[test]
    fn session_callback_panic_retires_session_and_preserves_worker() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (shared, mut swarm_rx) = make_test_shared(rt.handle().clone());
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);

        let seen_second = Arc::new(AtomicBool::new(false));
        let proto = *b"cfx";
        shared.handlers.write().insert(
            proto,
            Arc::new(PanicOnMessageHandler {
                seen_second: seen_second.clone(),
            }),
        );

        let node_id = NodeId::from_low_u64_be(5);
        let session_id = SessionId::default();
        let (handle, ..) = ActiveSessionHandle::new(
            1,
            session_id.clone(),
            node_id,
            addr,
            true,
            vec![ProtocolInfo {
                protocol: proto,
                version: ProtocolVersion(1),
            }],
            0,
        );
        shared.router.insert_if_live(handle.clone());

        handle_session_callback_guarded(
            &shared,
            SessionCallback::Message {
                protocol: proto,
                peer_id: 1,
                session_id: session_id.clone(),
                node_id,
                drop_seq: 0,
                superseded: Arc::new(AtomicBool::new(false)),
                data: Bytes::from_static(b"panic"),
                _byte_permit: None,
            },
            &AtomicBool::new(false),
        );
        assert!(handle.is_expired());
        assert!(shared.router.get_by_id(&node_id).is_none());
        assert!(matches!(
            swarm_rx.try_recv().unwrap(),
            SwarmCommand::Disconnect { peer_id: Some(1), .. }
        ));

        handle_session_callback_guarded(
            &shared,
            SessionCallback::Message {
                protocol: proto,
                peer_id: 1,
                session_id,
                node_id,
                drop_seq: 0,
                superseded: Arc::new(AtomicBool::new(false)),
                data: Bytes::from_static(b"ok"),
                _byte_permit: None,
            },
            &AtomicBool::new(false),
        );
        assert!(seen_second.load(Ordering::Acquire));
    }

    #[test]
    fn initialize_panic_cancels_registration_before_releasing_lease() {
        struct PanicInitQueueWork {
            work_called: Arc<AtomicBool>,
        }
        impl NetworkProtocolHandler for PanicInitQueueWork {
            fn minimum_supported_version(&self) -> ProtocolVersion {
                ProtocolVersion(1)
            }
            fn initialize(&self, io: &dyn NetworkContext) {
                io.dispatch_work(7);
                panic!("boom during init");
            }
            fn on_message(
                &self, _io: &dyn NetworkContext, _node: &NodeId, _data: &[u8],
            ) {
            }
            fn on_peer_connected(
                &self, _io: &dyn NetworkContext, _node: &NodeId,
                _peer_protocol_version: ProtocolVersion,
                _pos_public_key: Option<(ConsensusPublicKey, ConsensusVRFPublicKey)>,
            ) {
            }
            fn on_peer_disconnected(
                &self, _io: &dyn NetworkContext, _node: &NodeId,
            ) {
            }
            fn on_timeout(&self, _io: &dyn NetworkContext, _token: TimerToken) {}
            fn send_local_message(
                &self, _io: &dyn NetworkContext, _message: Vec<u8>,
            ) {
            }
            fn on_work_dispatch(
                &self, _io: &dyn NetworkContext, _work_type: HandlerWorkType,
            ) {
                self.work_called.store(true, Ordering::Release);
            }
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (shared, _swarm_rx) = make_test_shared(rt.handle().clone());
        let pool = Arc::new(DispatchPool::start(shared.clone()).unwrap());
        let _ = shared.dispatch.set(pool.clone());

        let proto = *b"ini";
        let work_called = Arc::new(AtomicBool::new(false));
        let handler: Arc<dyn NetworkProtocolHandler + Sync> =
            Arc::new(PanicInitQueueWork {
                work_called: work_called.clone(),
            });
        let reg = Arc::new(HandlerRegistration::new(1));
        shared.handlers.write().insert(proto, handler.clone());
        shared.handler_regs.write().insert(proto, reg.clone());

        let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel(1);
        assert!(pool.send_general(GeneralCallback::Initialize {
            protocol: proto,
            handler,
            reg: reg.clone(),
            ack: ack_tx,
        }));

        let res = ack_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(res.is_err());
        assert!(
            !reg.is_active(),
            "registration must be cancelled before init ack/lease release"
        );
        // Shutdown drains general workers; queued Work must never execute.
        pool.shutdown();
        assert!(
            !work_called.load(Ordering::Acquire),
            "queued work must not run after initialize panicked"
        );
    }

    #[test]
    fn shutdown_timeout_stops_detached_workers_from_starting_queued_callbacks() {
        use std::sync::atomic::AtomicUsize;

        struct GateHandler {
            gate: Arc<(Mutex<bool>, Condvar)>,
            msg_entered_tx: std::sync::mpsc::SyncSender<()>,
            work_entered_tx: std::sync::mpsc::SyncSender<()>,
            msg_calls: Arc<AtomicUsize>,
            work_calls: Arc<AtomicUsize>,
        }
        impl NetworkProtocolHandler for GateHandler {
            fn minimum_supported_version(&self) -> ProtocolVersion {
                ProtocolVersion(1)
            }
            fn initialize(&self, _io: &dyn NetworkContext) {}
            fn on_message(
                &self, _io: &dyn NetworkContext, _node: &NodeId, _data: &[u8],
            ) {
                let n = self.msg_calls.fetch_add(1, Ordering::AcqRel);
                if n == 0 {
                    let _ = self.msg_entered_tx.send(());
                    let (lock, cvar) = &*self.gate;
                    let mut open = lock.lock();
                    while !*open {
                        cvar.wait(&mut open);
                    }
                }
            }
            fn on_peer_connected(
                &self, _io: &dyn NetworkContext, _node: &NodeId,
                _peer_protocol_version: ProtocolVersion,
                _pos_public_key: Option<(ConsensusPublicKey, ConsensusVRFPublicKey)>,
            ) {
            }
            fn on_peer_disconnected(
                &self, _io: &dyn NetworkContext, _node: &NodeId,
            ) {
            }
            fn on_timeout(&self, _io: &dyn NetworkContext, _token: TimerToken) {}
            fn send_local_message(
                &self, _io: &dyn NetworkContext, _message: Vec<u8>,
            ) {
            }
            fn on_work_dispatch(
                &self, _io: &dyn NetworkContext, _work_type: HandlerWorkType,
            ) {
                let n = self.work_calls.fetch_add(1, Ordering::AcqRel);
                if n == 0 {
                    let _ = self.work_entered_tx.send(());
                    let (lock, cvar) = &*self.gate;
                    let mut open = lock.lock();
                    while !*open {
                        cvar.wait(&mut open);
                    }
                }
            }
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (shared, _swarm_rx) = make_test_shared(rt.handle().clone());
        let pool = Arc::new(DispatchPool::start(shared.clone()).unwrap());
        let _ = shared.dispatch.set(pool.clone());

        let proto = *b"stp";
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let (msg_entered_tx, msg_entered_rx) = std::sync::mpsc::sync_channel(1);
        let (work_entered_tx, work_entered_rx) =
            std::sync::mpsc::sync_channel(1);
        let msg_calls = Arc::new(AtomicUsize::new(0));
        let work_calls = Arc::new(AtomicUsize::new(0));
        let handler: Arc<dyn NetworkProtocolHandler + Sync> =
            Arc::new(GateHandler {
                gate: gate.clone(),
                msg_entered_tx,
                work_entered_tx,
                msg_calls: msg_calls.clone(),
                work_calls: work_calls.clone(),
            });
        let reg = Arc::new(HandlerRegistration::new(1));
        shared.handlers.write().insert(proto, handler);
        shared.handler_regs.write().insert(proto, reg.clone());

        let node_id = NodeId::from_low_u64_be(99);
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);
        let sid = SessionId::default();
        let (handle, ..) = ActiveSessionHandle::new(
            1,
            sid.clone(),
            node_id,
            addr,
            true,
            vec![ProtocolInfo {
                protocol: proto,
                version: ProtocolVersion(1),
            }],
            0,
        );
        shared.router.insert_if_live(handle);

        let shard = pool.shard_sender(&node_id).unwrap();
        for _ in 0..2 {
            shard
                .tx
                .try_send(SessionCallback::Message {
                    protocol: proto,
                    peer_id: 1,
                    session_id: sid.clone(),
                    node_id,
                    drop_seq: 0,
                    superseded: Arc::new(AtomicBool::new(false)),
                    data: Bytes::from_static(b"x"),
                    _byte_permit: None,
                })
                .unwrap();
            assert!(pool.send_general(GeneralCallback::Work {
                protocol: proto,
                work_type: 1,
                reg: Some(reg.clone()),
            }));
        }

        // Wait until both first callbacks are blocked inside the handler.
        msg_entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        work_entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        // Shutdown times out while workers are blocked; must set force_stop and
        // abort queued callbacks.
        pool.shutdown_with_timeout(Duration::from_millis(80));

        // Release the blocked workers and let them exit.
        {
            let (lock, cvar) = &*gate;
            *lock.lock() = true;
            cvar.notify_all();
        }
        std::thread::sleep(Duration::from_millis(80));

        assert_eq!(msg_calls.load(Ordering::Acquire), 1);
        assert_eq!(work_calls.load(Ordering::Acquire), 1);
    }

    #[test]
    fn general_queue_services_timeout_during_work_backlog_after_bounded_burst() {
        let q = GeneralQueue::new();
        let proto = *b"cfx";
        let (ack_tx, _ack_rx) = std::sync::mpsc::sync_channel(1);
        let reg = Arc::new(HandlerRegistration::new(1));
        let handler: Arc<dyn NetworkProtocolHandler + Sync> =
            Arc::new(PanicOnInitHandler);

        for i in 0..40 {
            assert!(q.push(GeneralCallback::Work {
                protocol: proto,
                work_type: i,
                reg: Some(reg.clone()),
            }));
        }
        assert!(q.push(GeneralCallback::Initialize {
            protocol: proto,
            handler,
            reg: reg.clone(),
            ack: ack_tx,
        }));
        assert!(q.push(GeneralCallback::Timeout {
            protocol: proto,
            token: 77,
            reg: Some(reg),
        }));

        let mut popped = Vec::new();
        for _ in 0..15 {
            let (cb, lease) = q.pop().unwrap();
            let kind = match cb {
                GeneralCallback::Initialize { .. } => "init",
                GeneralCallback::Timeout { .. } => "timeout",
                GeneralCallback::Work { .. } => "work",
            };
            popped.push(kind);
            drop(lease);
        }

        assert_eq!(popped[0], "init");
        let timeout_pos = popped
            .iter()
            .position(|k| *k == "timeout")
            .expect("timeout must be served during work backlog");
        assert_eq!(timeout_pos, 1 + WORK_BURST_BEFORE_TIMEOUT);
    }

    #[test]
    fn general_queue_coalesces_timeout_while_in_flight_until_lease_drops() {
        let q = GeneralQueue::new();
        let proto = *b"cfx";
        let reg = Arc::new(HandlerRegistration::new(7));

        assert!(q.push(GeneralCallback::Timeout {
            protocol: proto,
            token: 42,
            reg: Some(reg.clone()),
        }));
        let (cb, lease) = q.pop().expect("first timeout popped");
        assert!(matches!(cb, GeneralCallback::Timeout { token: 42, .. }));

        // Subsequent ticks while the callback lease is held must be coalesced.
        assert!(q.push(GeneralCallback::Timeout {
            protocol: proto,
            token: 42,
            reg: Some(reg.clone()),
        }));
        assert!(q.push(GeneralCallback::Timeout {
            protocol: proto,
            token: 42,
            reg: Some(reg.clone()),
        }));
        assert!(q.inner.0.lock().ready_order.is_empty());

        // After the lease drops, a new tick is accepted and popped.
        drop(lease);
        assert!(q.push(GeneralCallback::Timeout {
            protocol: proto,
            token: 42,
            reg: Some(reg),
        }));
        let (cb2, lease2) = q.pop().expect("timeout after lease drop");
        assert!(matches!(cb2, GeneralCallback::Timeout { token: 42, .. }));
        drop(lease2);
    }

    #[test]
    fn general_queue_drain_allows_follow_up_work_and_rejects_external_items() {
        let q = GeneralQueue::new();
        let proto = *b"drn";
        let reg = Arc::new(HandlerRegistration::new(1));

        assert!(q.push(GeneralCallback::Work {
            protocol: proto,
            work_type: 1,
            reg: Some(reg.clone()),
        }));
        let (cb, lease) = q.pop().expect("first work popped");
        assert!(matches!(cb, GeneralCallback::Work { work_type: 1, .. }));

        // Transition into draining while callback 1 is in flight.
        q.begin_drain();
        assert!(!q.is_closed_and_drained());

        // External Timeout must be rejected during drain.
        assert!(!q.push(GeneralCallback::Timeout {
            protocol: proto,
            token: 99,
            reg: Some(reg.clone()),
        }));

        // Follow-up Work from the in-flight callback must still be accepted.
        assert!(q.push(GeneralCallback::Work {
            protocol: proto,
            work_type: 2,
            reg: Some(reg),
        }));
        drop(lease);
        assert!(!q.is_closed_and_drained());

        let (cb2, lease2) = q.pop().expect("follow-up work must still run");
        assert!(matches!(cb2, GeneralCallback::Work { work_type: 2, .. }));
        drop(lease2);
        assert!(q.is_closed_and_drained());
        assert!(q.pop().is_none());
    }

    #[tokio::test]
    async fn force_stop_wakes_idle_shard_workers_with_cloned_handles() {
        let (tx, mut rx) = mpsc::channel(4);
        let closed = Arc::new(AtomicBool::new(false));
        let byte_budget = Arc::new(Semaphore::new(1024));
        let cloned_handle = ShardHandle {
            tx: tx.clone(),
            byte_budget: byte_budget.clone(),
            closed: closed.clone(),
        };
        let active_workers = Arc::new((Mutex::new(1), Condvar::new()));
        let finished = Arc::new(AtomicBool::new(false));
        let force_stop = Arc::new(AtomicBool::new(false));
        let gf = finished.clone();
        let ga = active_workers.clone();
        let fs = force_stop.clone();
        let worker = thread::Builder::new()
            .name("p2p-dispatch-wake-test".into())
            .spawn(move || {
                let _exit = WorkerExitGuard {
                    finished: gf,
                    active_workers: ga,
                };
                while let Some(cb) = rx.blocking_recv() {
                    if fs.load(Ordering::Acquire) {
                        break;
                    }
                    if matches!(cb, SessionCallback::Stop) {
                        break;
                    }
                }
            })
            .unwrap();

        let pool = DispatchPool {
            shard_senders: Mutex::new(Some(vec![ShardHandle {
                tx: tx.clone(),
                byte_budget: byte_budget.clone(),
                closed: closed.clone(),
            }])),
            shard_stop_senders: Mutex::new(vec![tx]),
            shard_byte_budgets: vec![byte_budget],
            shards_closed: closed,
            general_queue: GeneralQueue::new(),
            threads: Mutex::new(vec![(worker, finished)]),
            active_workers,
            force_stop,
        };

        // Keep `cloned_handle` alive across force_stop + shutdown; worker must
        // still wake immediately and exit.
        pool.force_stop_callbacks();
        assert!(cloned_handle.closed.load(Ordering::Acquire));
        pool.shutdown_with_timeout(Duration::from_secs(2));
        assert!(cloned_handle.reserve_owned().await.is_err());
    }

    #[tokio::test]
    async fn wait_shards_barrier_blocks_post_barrier_callbacks_from_cloned_handles() {
        let (tx, mut rx) = mpsc::channel(4);
        let closed = Arc::new(AtomicBool::new(false));
        let byte_budget = Arc::new(Semaphore::new(1024));
        let cloned_handle = ShardHandle {
            tx: tx.clone(),
            byte_budget: byte_budget.clone(),
            closed: closed.clone(),
        };
        let active_workers = Arc::new((Mutex::new(1), Condvar::new()));
        let finished = Arc::new(AtomicBool::new(false));
        let executed_post_barrier = Arc::new(AtomicBool::new(false));
        let exec_flag = executed_post_barrier.clone();
        let gf = finished.clone();
        let ga = active_workers.clone();
        let worker = thread::Builder::new()
            .name("p2p-dispatch-barrier-test".into())
            .spawn(move || {
                let _exit = WorkerExitGuard {
                    finished: gf,
                    active_workers: ga,
                };
                while let Some(cb) = rx.blocking_recv() {
                    match cb {
                        SessionCallback::Stop => break,
                        SessionCallback::Barrier(ack) => {
                            let _ = ack.send(());
                            break;
                        }
                        SessionCallback::Disconnected { .. } => {
                            exec_flag.store(true, Ordering::Release);
                        }
                        _ => {}
                    }
                }
            })
            .unwrap();

        let pool = DispatchPool {
            shard_senders: Mutex::new(Some(vec![ShardHandle {
                tx: tx.clone(),
                byte_budget: byte_budget.clone(),
                closed: closed.clone(),
            }])),
            shard_stop_senders: Mutex::new(vec![tx]),
            shard_byte_budgets: vec![byte_budget],
            shards_closed: closed,
            general_queue: GeneralQueue::new(),
            threads: Mutex::new(vec![(worker, finished)]),
            active_workers,
            force_stop: Arc::new(AtomicBool::new(false)),
        };

        assert!(pool.wait_shards_barrier(Duration::from_secs(2)).await);
        // Simulate a callback sent directly via raw cloned channel racing
        // behind the barrier.
        let post_cb = SessionCallback::Disconnected {
            peer_id: 1,
            session_id: SessionId::default(),
            node_id: NodeId::from_low_u64_be(99),
            drop_seq: 0,
            superseded: Arc::new(AtomicBool::new(false)),
            peer_protocols: vec![],
        };
        assert!(cloned_handle.send(post_cb).await.is_err());
        pool.shutdown_with_timeout(Duration::from_secs(2));
        assert!(!executed_post_barrier.load(Ordering::Acquire));
    }

    #[test]
    fn try_send_work_enforces_per_protocol_backlog_limit_and_readmits_after_drain()
    {
        let q = GeneralQueue::new();
        let p1 = *b"cfx";
        let p2 = *b"pos";
        assert!(q.try_push_work(
            GeneralCallback::Work {
                protocol: p1,
                work_type: 1,
                reg: None,
            },
            2,
        ));
        assert!(q.try_push_work(
            GeneralCallback::Work {
                protocol: p1,
                work_type: 1,
                reg: None,
            },
            2,
        ));
        assert!(!q.try_push_work(
            GeneralCallback::Work {
                protocol: p1,
                work_type: 1,
                reg: None,
            },
            2,
        ));
        assert_eq!(q.work_backlog(p1), 2);
        // Other protocols have independent limits.
        assert!(q.try_push_work(
            GeneralCallback::Work {
                protocol: p2,
                work_type: 1,
                reg: None,
            },
            2,
        ));
        let (_cb, lease) = q.pop().unwrap();
        drop(lease);
        assert_eq!(q.work_backlog(p1), 1);
        assert!(q.try_push_work(
            GeneralCallback::Work {
                protocol: p1,
                work_type: 2,
                reg: None,
            },
            2,
        ));
        assert_eq!(q.work_backlog(p1), 2);
    }

    #[test]
    fn work_run_compaction_preserves_exact_callback_count_and_timeout_ordering()
    {
        let mut q = ProtocolGeneralQueue::default();
        let p = *b"cfx";
        for _ in 0..3 {
            q.push_back(GeneralCallback::Work {
                protocol: p,
                work_type: 1,
                reg: None,
            });
        }
        assert_eq!(q.work.len(), 1);
        assert_eq!(q.work_pending, 3);
        q.push_back(GeneralCallback::Timeout {
            protocol: p,
            token: 99,
            reg: None,
        });
        q.push_back(GeneralCallback::Work {
            protocol: p,
            work_type: 1,
            reg: None,
        });
        // Timeout between runs prevents coalescing across the timeout boundary.
        assert_eq!(q.work.len(), 2);
        assert_eq!(q.work_pending, 4);

        let mut order = Vec::new();
        while let Some(cb) = q.pop_next() {
            match cb {
                GeneralCallback::Work { work_type, .. } => {
                    order.push(format!("w{}", work_type));
                }
                GeneralCallback::Timeout { token, .. } => {
                    order.push(format!("t{}", token));
                }
                GeneralCallback::Initialize { .. } => order.push("i".into()),
            }
        }
        assert_eq!(order, vec!["w1", "w1", "w1", "t99", "w1"]);
        assert_eq!(q.work_pending, 0);
        assert!(q.is_empty());
    }

    #[test]
    fn force_stop_skips_remaining_protocol_handlers_in_connected_and_disconnected()
    {
        use crate::{
            keylib::{Generator, Random},
            node_database::NodeDatabase,
            node_table::NodeEndpoint,
            runtime::session_router::SessionRouter,
            NetworkConfiguration, ProtocolInfo, ProtocolVersion,
        };
        use std::sync::OnceLock;

        struct GateHandler {
            first_entered: Arc<std::sync::atomic::AtomicBool>,
            second_ran: Arc<std::sync::atomic::AtomicBool>,
            force_stop: Arc<AtomicBool>,
            is_first: bool,
        }
        impl crate::NetworkProtocolHandler for GateHandler {
            fn minimum_supported_version(&self) -> ProtocolVersion {
                ProtocolVersion(1)
            }
            fn initialize(&self, _: &dyn crate::NetworkContext) {}
            fn on_message(
                &self, _: &dyn crate::NetworkContext, _: &NodeId, _: &[u8],
            ) {
            }
            fn on_peer_connected(
                &self, _: &dyn crate::NetworkContext, _: &NodeId,
                _: ProtocolVersion,
                _: Option<(ConsensusPublicKey, ConsensusVRFPublicKey)>,
            ) {
                if self.is_first {
                    self.first_entered.store(true, Ordering::SeqCst);
                    self.force_stop.store(true, Ordering::Release);
                } else {
                    self.second_ran.store(true, Ordering::SeqCst);
                }
            }
            fn on_peer_disconnected(
                &self, _: &dyn crate::NetworkContext, _: &NodeId,
            ) {
                if self.is_first {
                    self.first_entered.store(true, Ordering::SeqCst);
                    self.force_stop.store(true, Ordering::Release);
                } else {
                    self.second_ran.store(true, Ordering::SeqCst);
                }
            }
            fn on_timeout(
                &self, _: &dyn crate::NetworkContext, _: crate::TimerToken,
            ) {
            }
            fn send_local_message(
                &self, _: &dyn crate::NetworkContext, _: Vec<u8>,
            ) {
            }
            fn on_work_dispatch(
                &self, _: &dyn crate::NetworkContext,
                _: crate::HandlerWorkType,
            ) {
            }
        }

        let make_state = |force_stop: Arc<AtomicBool>| {
            let first_entered = Arc::new(AtomicBool::new(false));
            let second_ran = Arc::new(AtomicBool::new(false));
            let mut handlers: HashMap<
                ProtocolId,
                Arc<dyn NetworkProtocolHandler + Sync>,
            > = HashMap::new();
            handlers.insert(
                *b"p1\0",
                Arc::new(GateHandler {
                    first_entered: first_entered.clone(),
                    second_ran: second_ran.clone(),
                    force_stop: force_stop.clone(),
                    is_first: true,
                }),
            );
            handlers.insert(
                *b"p2\0",
                Arc::new(GateHandler {
                    first_entered: first_entered.clone(),
                    second_ran: second_ran.clone(),
                    force_stop,
                    is_first: false,
                }),
            );
            let keys = Random.generate().unwrap();
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let (swarm_tx, _swarm_rx) = mpsc::unbounded_channel();
            let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let (_nat_tx, nat_rx) = tokio::sync::watch::channel(true);
            let state = Arc::new(TokioSharedState {
                network_id: 1,
                keys,
                config: NetworkConfiguration::new(
                    1,
                    crate::DiscoveryConfiguration::default(),
                ),
                local_address: "127.0.0.1:0".parse().unwrap(),
                public_endpoint: Arc::new(parking_lot::RwLock::new(
                    NodeEndpoint {
                        address: "127.0.0.1:0".parse().unwrap(),
                        udp_port: 0,
                    },
                )),
                protocols: parking_lot::RwLock::new(Vec::new()),
                minimum_peer_protocol_version: parking_lot::RwLock::new(
                    Vec::new(),
                ),
                handlers: parking_lot::RwLock::new(handlers),
                handler_regs: parking_lot::RwLock::new(HashMap::new()),
                next_handler_reg_id: std::sync::atomic::AtomicU64::new(1),
                router: SessionRouter::new(),
                node_db: Arc::new(parking_lot::RwLock::new(NodeDatabase::new(
                    None, 0,
                ))),
                reserved_nodes: parking_lot::RwLock::new(
                    std::collections::HashSet::new(),
                ),
                nat_ready: nat_rx,
                swarm_tx,
                shutdown_rx,
                pos_public_key: None,
                dispatch: OnceLock::new(),
                rt_handle: rt.handle().clone(),
                delay: None,
                receive_byte_budget: Arc::new(tokio::sync::Semaphore::new(
                    crate::runtime::session_active::AGGREGATE_RECEIVE_BYTE_BUDGET,
                )),
            });
            (state, first_entered, second_ran, rt)
        };

        let protos = vec![
            ProtocolInfo {
                protocol: *b"p1\0",
                version: ProtocolVersion(1),
            },
            ProtocolInfo {
                protocol: *b"p2\0",
                version: ProtocolVersion(1),
            },
        ];
        // Connected
        let stop_c = Arc::new(AtomicBool::new(false));
        let (state_c, entered_c, second_c, _rt_c) = make_state(stop_c.clone());
        let (handle_c, _, _, _, _) = ActiveSessionHandle::new(
            1,
            SessionId::default(),
            NodeId::random(),
            "127.0.0.1:1".parse().unwrap(),
            true,
            protos.clone(),
            0,
        );
        handle_session_callback(
            &state_c,
            SessionCallback::Connected {
                node_id: handle_c.node_id,
                session_id: handle_c.session_id.clone(),
                handle: handle_c,
                peer_protocols: protos.clone(),
                pos_public_key: None,
                on_connected_done: None,
            },
            &stop_c,
        );
        assert!(entered_c.load(Ordering::SeqCst));
        assert!(!second_c.load(Ordering::SeqCst));

        // Disconnected
        let stop_d = Arc::new(AtomicBool::new(false));
        let (state_d, entered_d, second_d, _rt_d) = make_state(stop_d.clone());
        handle_session_callback(
            &state_d,
            SessionCallback::Disconnected {
                peer_id: 2,
                session_id: SessionId::default(),
                node_id: NodeId::random(),
                drop_seq: 0,
                superseded: Arc::new(AtomicBool::new(false)),
                peer_protocols: protos,
            },
            &stop_d,
        );
        assert!(entered_d.load(Ordering::SeqCst));
        assert!(!second_d.load(Ordering::SeqCst));
    }
}
