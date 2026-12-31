// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{
    node_database::{DropCheck, NodeDatabaseSaveBatch},
    node_table::NodeId,
    runtime::{
        discovery_service::{DiscoveryCommand, DiscoveryService},
        session_active::{
            run_active_session, send_metered_disconnect_and_shutdown,
        },
        session_manager::{
            AppliedPenalty, IngressAdmission, ReputationState,
            RuntimeSessionManager,
        },
        session_pending::{run_pending_inbound, run_pending_outbound, PendingReadyInfo},
        session_router::ActiveSessionHandle,
        TokioSharedState, SWARM_DISPATCH_DRAIN_TIMEOUT,
        SWARM_SESSION_DRAIN_TIMEOUT,
    },
    service::SessionDetails,
    DisconnectReason, SessionId, UpdateNodeOperation, NODE_TAG_ARCHIVE,
    NODE_TAG_NODE_TYPE,
};
use log::{debug, trace, warn};
use parking_lot::{Condvar, Mutex};
use std::{
    cmp::min,
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread::JoinHandle,
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{mpsc, watch},
    time::MissedTickBehavior,
};

const PROVISIONAL_ARCHIVE_CONFIRM_TIMEOUT: Duration = Duration::from_secs(15);
const ARCHIVE_RETRY_COOLDOWN: Duration = Duration::from_secs(300);

struct SaveQueueState {
    latest_snapshots: Option<NodeDatabaseSaveBatch>,
    pending_acks: Vec<std::sync::mpsc::SyncSender<()>>,
    closed: bool,
}

#[derive(Clone)]
pub(crate) struct SaveQueue {
    inner: Arc<(Mutex<SaveQueueState>, Condvar)>,
}

impl SaveQueue {
    pub(crate) fn spawn() -> std::io::Result<(Self, JoinHandle<()>)> {
        let queue = Self {
            inner: Arc::new((
                Mutex::new(SaveQueueState {
                    latest_snapshots: None,
                    pending_acks: Vec::new(),
                    closed: false,
                }),
                Condvar::new(),
            )),
        };
        let worker = queue.clone();
        let handle = std::thread::Builder::new()
            .name("p2p-node-db-save".into())
            .spawn(move || {
                while let Some((snapshots, acks)) = worker.take_next() {
                    if let Some(snapshots) = snapshots {
                        snapshots.write();
                    }
                    for tx in acks {
                        let _ = tx.send(());
                    }
                }
            })?;
        Ok((queue, handle))
    }

    #[cfg(test)]
    fn new_unstarted() -> Self {
        Self {
            inner: Arc::new((
                Mutex::new(SaveQueueState {
                    latest_snapshots: None,
                    pending_acks: Vec::new(),
                    closed: false,
                }),
                Condvar::new(),
            )),
        }
    }

    pub(crate) fn enqueue(
        &self, snapshots: NodeDatabaseSaveBatch,
        ack: Option<std::sync::mpsc::SyncSender<()>>,
    ) {
        let mut state = self.inner.0.lock();
        if !snapshots.is_empty() {
            state.latest_snapshots = Some(snapshots);
        }
        if let Some(tx) = ack {
            state.pending_acks.push(tx);
        }
        drop(state);
        self.inner.1.notify_one();
    }

    pub(crate) fn is_closed(&self) -> bool { self.inner.0.lock().closed }

    pub(crate) fn close(&self) {
        let mut state = self.inner.0.lock();
        state.closed = true;
        drop(state);
        self.inner.1.notify_all();
    }

    fn take_next(
        &self,
    ) -> Option<(
        Option<NodeDatabaseSaveBatch>,
        Vec<std::sync::mpsc::SyncSender<()>>,
    )> {
        let mut state = self.inner.0.lock();
        loop {
            if state.latest_snapshots.is_some() || !state.pending_acks.is_empty()
            {
                let snaps = state.latest_snapshots.take();
                let acks = std::mem::take(&mut state.pending_acks);
                return Some((snaps, acks));
            }
            if state.closed {
                return None;
            }
            self.inner.1.wait(&mut state);
        }
    }
}

pub enum SwarmCommand {
    Start,
    Disconnect {
        peer_id: Option<usize>,
        node_id: NodeId,
        drop_seq: Option<u64>,
        superseded: Option<Arc<AtomicBool>>,
        op: Option<UpdateNodeOperation>,
        reason: String,
        cancelled: Option<Arc<AtomicBool>>,
        ack: Option<std::sync::mpsc::SyncSender<bool>>,
    },
    DropPeer {
        node_id: NodeId,
        cancelled: Arc<AtomicBool>,
        ack: Option<std::sync::mpsc::SyncSender<()>>,
    },
    AddTag {
        node_id: NodeId,
        session_id: Option<SessionId>,
        key: String,
        value: String,
    },
    SaveNodeDb {
        ack: std::sync::mpsc::SyncSender<()>,
    },
    GetDetailedSessions {
        node_id: Option<NodeId>,
        reply: std::sync::mpsc::SyncSender<Vec<SessionDetails>>,
    },
    SessionConnectedCompleted {
        peer_id: usize,
    },
    Shutdown,
}

pub enum SwarmEvent {
    PendingReady(PendingReadyInfo),
    PendingFailed {
        conn_id: usize,
        remote_id: Option<NodeId>,
        originated: bool,
        op: Option<UpdateNodeOperation>,
    },
    SessionClosed {
        peer_id: usize,
        node_id: NodeId,
        op: Option<UpdateNodeOperation>,
        reason: String,
    },
}

pub struct Swarm {
    shared: Arc<TokioSharedState>,
    sessions: RuntimeSessionManager,
    tcp_listener: TcpListener,
    udp_socket: Option<UdpSocket>,
    cmd_rx: mpsc::UnboundedReceiver<SwarmCommand>,
    event_tx: mpsc::UnboundedSender<SwarmEvent>,
    event_rx: mpsc::UnboundedReceiver<SwarmEvent>,
    shutdown_rx: watch::Receiver<bool>,
    save_queue: SaveQueue,
    discovery_tx: Option<mpsc::UnboundedSender<DiscoveryCommand>>,
    last_session_done: HashMap<NodeId, (usize, watch::Receiver<bool>)>,
    last_admitted_superseded: HashMap<NodeId, std::sync::Weak<AtomicBool>>,
    reserved_cursor: usize,
    reserved_backoff: HashMap<NodeId, tokio::time::Instant>,
    archive_retry_backoff: HashMap<NodeId, tokio::time::Instant>,
    dispatch_drain_timeout: Duration,
    started: bool,
}

impl Swarm {
    pub(crate) fn new(
        shared: Arc<TokioSharedState>, tcp_listener: TcpListener,
        udp_socket: UdpSocket, cmd_rx: mpsc::UnboundedReceiver<SwarmCommand>,
        shutdown_rx: watch::Receiver<bool>, save_queue: SaveQueue,
    ) -> Self {
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let sessions = RuntimeSessionManager::new(
            *shared.keys.public(),
            shared.config.max_incoming_peers,
            shared.config.max_handshakes,
            &shared.config.session_ip_limit_config,
        );
        Self {
            shared,
            sessions,
            tcp_listener,
            udp_socket: Some(udp_socket),
            cmd_rx,
            event_tx,
            event_rx,
            shutdown_rx,
            save_queue,
            discovery_tx: None,
            last_session_done: HashMap::new(),
            last_admitted_superseded: HashMap::new(),
            reserved_cursor: 0,
            reserved_backoff: HashMap::new(),
            archive_retry_backoff: HashMap::new(),
            dispatch_drain_timeout: SWARM_DISPATCH_DRAIN_TIMEOUT,
            started: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn set_dispatch_drain_timeout(&mut self, timeout: Duration) {
        self.dispatch_drain_timeout = timeout;
    }

    fn drain_commands_before_shutdown(&mut self) {
        while let Ok(cmd) = self.cmd_rx.try_recv() {
            match cmd {
                SwarmCommand::Shutdown => break,
                other => self.handle_command(other),
            }
        }
    }

    fn drain_all_remaining_commands(&mut self) {
        while let Ok(cmd) = self.cmd_rx.try_recv() {
            match cmd {
                SwarmCommand::Start | SwarmCommand::Shutdown => {}
                other => self.handle_command(other),
            }
        }
    }

    fn finish_save_queue(&self) {
        let final_snapshots = self.shared.node_db.write().prepare_save();
        if !final_snapshots.is_empty() {
            self.save_queue.enqueue(final_snapshots, None);
        }
        self.save_queue.close();
    }

    async fn pump_commands_until<F: std::future::Future>(
        &mut self, fut: F,
    ) -> F::Output {
        tokio::pin!(fut);
        let mut cmd_rx_open = true;
        loop {
            tokio::select! {
                output = &mut fut => return output,
                cmd = self.cmd_rx.recv(), if cmd_rx_open => {
                    match cmd {
                        Some(SwarmCommand::Start | SwarmCommand::Shutdown) => {}
                        Some(other) => self.handle_command(other),
                        None => cmd_rx_open = false,
                    }
                }
            }
        }
    }

    async fn drain_dispatch_and_finish(&mut self) {
        // Drain shard callbacks BEFORE closing the general queue so any `Work`
        // notifications emitted by queued `on_message`/`on_peer_disconnected`
        // callbacks are still accepted and drained before persisting the final
        // node-table snapshot. Keep pumping SwarmCommands while waiting so
        // synchronous disconnect/drop commands emitted by draining callbacks do
        // not deadlock or miss the final snapshot.
        if let Some(dispatch) = self.shared.dispatch.get().cloned() {
            let timeout = self.dispatch_drain_timeout;
            let deadline = tokio::time::Instant::now() + timeout;
            let shards_drained = self
                .pump_commands_until(dispatch.wait_shards_barrier(timeout))
                .await;
            let general_drained = if shards_drained {
                let rem =
                    deadline.saturating_duration_since(tokio::time::Instant::now());
                self.pump_commands_until(dispatch.close_and_wait_general(rem))
                    .await
            } else {
                false
            };
            if !shards_drained || !general_drained {
                warn!(
                    "Dispatch drain timed out during shutdown (shards_drained={}, general_drained={}); forcing callback stop before final snapshot",
                    shards_drained, general_drained
                );
                dispatch.force_stop_callbacks();
            }
        }
        self.drain_all_remaining_commands();
        self.finish_save_queue();
    }

    pub async fn run(mut self) {
        // Phase 1: Wait for `Start` (or `Shutdown`) before accepting TCP or
        // starting discovery/housekeeping, matching legacy startup order.
        while !self.started {
            tokio::select! {
                biased;
                res = self.shutdown_rx.changed() => {
                    if res.is_err() || *self.shutdown_rx.borrow() {
                        self.drain_commands_before_shutdown();
                        self.drain_dispatch_and_finish().await;
                        return;
                    }
                }
                cmd = self.cmd_rx.recv() => {
                    match cmd {
                        Some(SwarmCommand::Start) => {
                            self.on_start();
                        }
                        Some(SwarmCommand::Shutdown) | None => {
                            self.drain_dispatch_and_finish().await;
                            return;
                        }
                        Some(other) => self.handle_command(other),
                    }
                }
            }
        }

        let hk_delay = self.shared.config.housekeeping_timeout;
        let mut housekeeping = tokio::time::interval_at(
            tokio::time::Instant::now() + hk_delay,
            hk_delay,
        );
        housekeeping.set_missed_tick_behavior(MissedTickBehavior::Delay);

        let nt_delay = self.shared.config.node_table_timeout;
        let mut node_table = tokio::time::interval_at(
            tokio::time::Instant::now() + nt_delay,
            nt_delay,
        );
        node_table.set_missed_tick_behavior(MissedTickBehavior::Delay);

        let mut fast_discovery = if self.shared.config.discovery_enabled {
            let fast_delay = self.shared.config.fast_discovery_refresh_timeout;
            let mut interval = tokio::time::interval_at(
                tokio::time::Instant::now() + fast_delay,
                fast_delay,
            );
            interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
            Some(interval)
        } else {
            None
        };

        let mut slow_discovery = if self.shared.config.discovery_enabled {
            let slow_delay = self.shared.config.discovery_refresh_timeout;
            let mut interval = tokio::time::interval_at(
                tokio::time::Instant::now() + slow_delay,
                slow_delay,
            );
            interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
            Some(interval)
        } else {
            None
        };

        let mut accept_backoff_until: Option<tokio::time::Instant> = None;
        let mut nat_ready = self.shared.nat_ready.clone();
        let mut waiting_for_nat = !*nat_ready.borrow();

        enum SwarmLoopEvent {
            Shutdown(bool),
            Command(Option<SwarmCommand>),
            Event(Option<SwarmEvent>),
            NatReady(bool),
            Housekeeping,
            NodeTableTick,
            FastDiscovery,
            SlowDiscovery,
            Accepted(std::io::Result<(tokio::net::TcpStream, SocketAddr)>),
            AcceptBackoffDone,
        }

        loop {
            if *self.shutdown_rx.borrow() {
                break;
            }
            if accept_backoff_until
                .is_some_and(|until| tokio::time::Instant::now() >= until)
            {
                accept_backoff_until = None;
            }
            let accept_enabled = accept_backoff_until.is_none();

            let loop_event = tokio::select! {
                biased;
                res = self.shutdown_rx.changed() => {
                    SwarmLoopEvent::Shutdown(
                        res.is_err() || *self.shutdown_rx.borrow(),
                    )
                }
                ev = async {
                    tokio::select! {
                        cmd = self.cmd_rx.recv() => SwarmLoopEvent::Command(cmd),
                        ev = self.event_rx.recv() => SwarmLoopEvent::Event(ev),
                        res = nat_ready.changed(), if waiting_for_nat => {
                            SwarmLoopEvent::NatReady(
                                res.is_err() || *nat_ready.borrow(),
                            )
                        }
                        _ = housekeeping.tick() => SwarmLoopEvent::Housekeeping,
                        _ = node_table.tick() => SwarmLoopEvent::NodeTableTick,
                        _ = async {
                            if let Some(ref mut interval) = fast_discovery {
                                interval.tick().await;
                            } else {
                                std::future::pending::<()>().await;
                            }
                        }, if fast_discovery.is_some() => {
                            SwarmLoopEvent::FastDiscovery
                        }
                        _ = async {
                            if let Some(ref mut interval) = slow_discovery {
                                interval.tick().await;
                            } else {
                                std::future::pending::<()>().await;
                            }
                        }, if slow_discovery.is_some() => {
                            SwarmLoopEvent::SlowDiscovery
                        }
                        accepted = self.tcp_listener.accept(), if accept_enabled => {
                            SwarmLoopEvent::Accepted(accepted)
                        }
                        _ = async {
                            if let Some(until) = accept_backoff_until {
                                tokio::time::sleep_until(until).await;
                            } else {
                                std::future::pending::<()>().await;
                            }
                        }, if !accept_enabled => {
                            SwarmLoopEvent::AcceptBackoffDone
                        }
                    }
                } => ev,
            };

            match loop_event {
                SwarmLoopEvent::Shutdown(stop) => {
                    if stop {
                        break;
                    }
                }
                SwarmLoopEvent::Command(cmd) => match cmd {
                    Some(SwarmCommand::Shutdown) | None => break,
                    Some(c) => self.handle_command(c),
                },
                SwarmLoopEvent::Event(ev) => match ev {
                    Some(e) => self.handle_event(e),
                    None => break,
                },
                SwarmLoopEvent::NatReady(done) => {
                    if done {
                        waiting_for_nat = false;
                        self.on_housekeeping();
                    }
                }
                SwarmLoopEvent::Housekeeping => {
                    self.on_housekeeping();
                }
                SwarmLoopEvent::NodeTableTick => {
                    let incoming_ids = self.sessions.live_incoming_node_ids();
                    let snapshots = {
                        let mut db = self.shared.node_db.write();
                        db.promote(
                            incoming_ids,
                            self.shared.config.connection_lifetime_for_promotion,
                        );
                        db.prepare_save()
                    };
                    if !snapshots.is_empty() {
                        self.save_queue.enqueue(snapshots, None);
                    }
                }
                SwarmLoopEvent::FastDiscovery => {
                    self.maybe_refresh_discovery(true);
                }
                SwarmLoopEvent::SlowDiscovery => {
                    self.maybe_refresh_discovery(false);
                }
                SwarmLoopEvent::Accepted(accepted) => match accepted {
                    Ok((stream, addr)) => self.on_accept(stream, addr),
                    Err(e) => {
                        debug!("Error accepting connection: {:?}", e);
                        accept_backoff_until = Some(
                            tokio::time::Instant::now()
                                + Duration::from_millis(100),
                        );
                    }
                },
                SwarmLoopEvent::AcceptBackoffDone => {
                    accept_backoff_until = None;
                }
            }
        }

        // Drain FIFO commands accepted prior to shutdown before expiring
        // sessions and taking the final node-table snapshot.
        self.drain_commands_before_shutdown();

        // Gracefully tear down pending and active sessions so protocol
        // handlers that received `on_peer_connected` also receive
        // `on_peer_disconnected` before runtime shutdown cancels tasks.
        self.begin_shutdown_teardown();
        let drain_deadline =
            tokio::time::Instant::now() + SWARM_SESSION_DRAIN_TIMEOUT;
        while self.sessions.active_count() > 0
            || self.sessions.pending_count() > 0
        {
            let sleep = tokio::time::sleep_until(drain_deadline);
            tokio::pin!(sleep);
            tokio::select! {
                ev = self.event_rx.recv() => {
                    match ev {
                        Some(
                            ev @ (SwarmEvent::SessionClosed { .. }
                            | SwarmEvent::PendingFailed { .. }),
                        ) => {
                            self.handle_event(ev);
                        }
                        Some(SwarmEvent::PendingReady(info)) => {
                            if let Some(rec) =
                                self.sessions.take_pending(info.conn_id)
                            {
                                self.sessions.release_rejected_pending(&rec);
                            }
                            spawn_metered_disconnect(
                                info.stream,
                                DisconnectReason::DisconnectRequested,
                                info.peer_header_version,
                            );
                        }
                        None => break,
                    }
                }
                cmd = self.cmd_rx.recv() => {
                    match cmd {
                        Some(SwarmCommand::Start | SwarmCommand::Shutdown) => {}
                        Some(other) => self.handle_command(other),
                        None => {}
                    }
                }
                _ = &mut sleep => break,
            }
        }

        self.drain_dispatch_and_finish().await;
    }

    fn begin_shutdown_teardown(&mut self) {
        self.sessions.cancel_all_pending();
        for handle in self.sessions.active_handles() {
            let is_current = self
                .sessions
                .get_active_by_node(&handle.node_id)
                .is_some_and(|(cur_pid, _)| cur_pid == handle.peer_id);
            handle.mark_expired();
            if is_current {
                self.shared.router.record_shutdown_peer(
                    handle.node_id,
                    handle.peer_id,
                    handle.drop_seq(),
                );
            }
            self.shared
                .router
                .remove_if_peer_id(&handle.node_id, handle.peer_id);
            handle.trigger_disconnect(DisconnectReason::DisconnectRequested);
        }
    }

    fn on_start(&mut self) {
        if self.started {
            return;
        }
        self.started = true;

        if self.shared.config.discovery_enabled {
            if let Some(udp_socket) = self.udp_socket.take() {
                let (disc_tx, disc_rx) = mpsc::unbounded_channel();
                let service = DiscoveryService::new(
                    &self.shared.keys,
                    self.shared.public_endpoint.clone(),
                    &self.shared.config,
                    self.shared.node_db.clone(),
                    udp_socket,
                );
                let round_timeout = self.shared.config.discovery_round_timeout;
                let shutdown_rx = self.shutdown_rx.clone();
                let _ = disc_tx.send(DiscoveryCommand::PingSeedNodes);
                self.discovery_tx = Some(disc_tx);
                tokio::spawn(service.run(round_timeout, disc_rx, shutdown_rx));
            }
        }
    }

    /// Matches Conflux's legacy two-tier discovery cadence:
    /// - Fast ticks (`FAST_DISCOVERY_REFRESH`) refresh classes that still need
    ///   outgoing peers (`!enough_*`).
    /// - Slow ticks (`DISCOVERY_REFRESH`) refresh classes that already have
    ///   enough peers (`enough_*`) to keep the node table warm.
    fn maybe_refresh_discovery(&self, fast: bool) {
        let Some(ref tx) = self.discovery_tx else {
            return;
        };
        let reserved_set = self.shared.reserved_nodes.read().clone();
        let egress = self.sessions.non_reserved_egress_count(&reserved_set);
        let archive_key: String = NODE_TAG_NODE_TYPE.into();
        let archive_val: String = NODE_TAG_ARCHIVE.into();
        let archive = self
            .sessions
            .count_egress_with_tag(&archive_key, &archive_val)
            + self.sessions.unconfirmed_or_provisional_archive_egress_count()
            + self.sessions.pending_archive_outbound_count();

        let enough_general = egress >= self.shared.config.max_outgoing_peers;
        let enough_archive =
            archive >= self.shared.config.max_outgoing_peers_archive;

        let (disc_general, disc_archive) = if fast {
            (!enough_general, !enough_archive)
        } else {
            (enough_general, enough_archive)
        };

        if disc_general || disc_archive {
            let _ = tx.send(DiscoveryCommand::UpdateRefreshFlags {
                general: disc_general,
                archive: disc_archive,
            });
        }
    }

    fn handle_command(&mut self, cmd: SwarmCommand) {
        match cmd {
            SwarmCommand::Start | SwarmCommand::Shutdown => {}
            SwarmCommand::SaveNodeDb { ack } => {
                let snapshots = self.shared.node_db.write().prepare_save();
                self.save_queue.enqueue(snapshots, Some(ack));
            }
            SwarmCommand::GetDetailedSessions { node_id, reply } => {
                let _ = reply.try_send(
                    self.sessions.detailed_sessions(node_id),
                );
            }
            SwarmCommand::SessionConnectedCompleted { peer_id } => {
                self.sessions
                    .on_connected_completed(peer_id, tokio::time::Instant::now());
            }
            SwarmCommand::Disconnect {
                peer_id,
                node_id,
                drop_seq,
                superseded,
                op,
                reason,
                cancelled,
                ack,
            } => {
                // Intentionally drop `ack` without sending when the caller
                // timed out and set `cancelled = true`, mirroring `DropPeer`.
                if cancelled
                    .as_ref()
                    .is_some_and(|c| c.swap(true, Ordering::AcqRel))
                {
                    return;
                }
                let replaced_by_newer = superseded
                    .as_ref()
                    .is_some_and(|f| f.load(Ordering::Acquire))
                    || peer_id.is_some_and(|pid| {
                        if let Some((cur_pid, _)) =
                            self.sessions.get_active_by_node(&node_id)
                        {
                            cur_pid != pid
                        } else {
                            self.shared
                                .router
                                .lookup_shutdown_peer(&node_id)
                                .is_some_and(|(shutdown_pid, _)| {
                                    shutdown_pid != pid
                                })
                        }
                    });
                let stale_after_drop = drop_seq.is_some_and(|seq| {
                    self.shared
                        .node_db
                        .read()
                        .check_dropped_since(&node_id, seq)
                        != DropCheck::NotDropped
                });
                let target = match peer_id {
                    Some(pid) => {
                        self.sessions.get_active_by_peer(pid).map(|h| (pid, h))
                    }
                    None => self.sessions.get_active_by_node(&node_id),
                };
                let disconnected = if let Some((pid, handle)) = target {
                    // Mark expired BEFORE removing from router so a queued
                    // `SessionCallback::Connected` cannot publish it via
                    // `insert_if_live`.
                    let newly_expired = handle.mark_expired();
                    self.shared.router.remove_if_peer_id(&node_id, pid);
                    // Only apply reputation/disconnect for an unscoped request
                    // if it actually expired a live handle; explicit peer_id
                    // requests still apply late callback penalties unless a
                    // replacement session for this node is already active or
                    // the node was manually dropped since this session started.
                    if newly_expired || peer_id.is_some() {
                        if !replaced_by_newer && !stale_after_drop {
                            if let Some(op) =
                                self.sessions.mark_reputation_applied(pid, op)
                            {
                                self.apply_reputation(&node_id, op);
                            }
                        }
                        handle.trigger_disconnect(DisconnectReason::Custom(
                            reason,
                        ));
                    }
                    newly_expired
                } else if peer_id.is_none()
                    && self.sessions.cancel_pending_outbound(&node_id)
                {
                    if let Some(op) = op {
                        self.apply_reputation(&node_id, op);
                    }
                    true
                } else {
                    if peer_id.is_some()
                        && !replaced_by_newer
                        && !stale_after_drop
                    {
                        if let Some(
                            op @ (UpdateNodeOperation::Remove
                            | UpdateNodeOperation::Demotion),
                        ) = op
                        {
                            // Even if SessionClosed raced ahead with op=None,
                            // preserve explicit blacklist/demote decisions for
                            // a known session unless replaced by a newer one
                            // or invalidated by a manual drop.
                            self.apply_reputation(&node_id, op);
                        }
                    }
                    false
                };
                if let Some(tx) = ack {
                    let _ = tx.try_send(disconnected);
                }
            }
            SwarmCommand::DropPeer {
                node_id,
                cancelled,
                ack,
            } => {
                // Intentionally drop `ack` without sending when the caller
                // timed out and set `cancelled = true`: sending `Ok(())` here
                // would falsely report a completed drop that was skipped.
                if cancelled.swap(true, Ordering::AcqRel) {
                    return;
                }
                self.sessions.cancel_pending_outbound(&node_id);
                if let Some((peer_id, handle)) =
                    self.sessions.get_active_by_node(&node_id)
                {
                    self.drop_session_without_penalty(
                        peer_id,
                        &handle,
                        "peer dropped in manual",
                    );
                }
                self.archive_retry_backoff.remove(&node_id);
                self.reserved_backoff.remove(&node_id);
                self.shared.node_db.write().remove_dropped(&node_id);
                if let Some(ref delay) = self.shared.delay {
                    delay.remove_latency(&node_id);
                }
                if let Some(ref disc_tx) = self.discovery_tx {
                    if let Err(mpsc::error::SendError(
                        DiscoveryCommand::InvalidateNode { ack: Some(tx), .. },
                    )) = disc_tx.send(DiscoveryCommand::InvalidateNode {
                        node_id,
                        ack,
                    }) {
                        let _ = tx.try_send(());
                    }
                } else if let Some(tx) = ack {
                    let _ = tx.try_send(());
                }
            }
            SwarmCommand::AddTag {
                node_id,
                session_id,
                key,
                value,
            } => {
                if let Some(expected_sid) = session_id {
                    if self.sessions.add_tag_if_session_matches(
                        &node_id,
                        &expected_sid,
                        key.clone(),
                        value.clone(),
                    ) {
                        self.shared.node_db.write().set_tag(node_id, &key, &value);
                        if key == NODE_TAG_NODE_TYPE {
                            self.sessions
                                .clear_unconfirmed_archive_by_node(&node_id);
                            if value == NODE_TAG_ARCHIVE {
                                self.archive_retry_backoff.remove(&node_id);
                            }
                            if let Some((pid, handle)) =
                                self.sessions.take_provisional_archive_by_node(&node_id)
                            {
                                self.resolve_provisional_archive(
                                    pid,
                                    handle,
                                    value == NODE_TAG_ARCHIVE,
                                );
                            }
                        }
                    }
                } else {
                    self.sessions.add_tag_by_node(&node_id, key, value);
                }
            }
        }
    }

    fn on_accept(&mut self, stream: tokio::net::TcpStream, addr: SocketAddr) {
        let accept_drop_seq = self.shared.node_db.read().current_drop_seq();
        let (conn_id, cancel_rx, progress) =
            match self.sessions.try_begin_inbound(addr, accept_drop_seq) {
                Ok(triple) => triple,
                Err(reason) => {
                    debug!(
                        "Rejected incoming connection from {:?}: {}",
                        addr, reason
                    );
                    return;
                }
            };
        let shared = self.shared.clone();
        let event_tx = self.event_tx.clone();
        tokio::spawn(run_pending_inbound(
            conn_id, stream, addr, shared, event_tx, cancel_rx, progress,
        ));
    }

    fn on_housekeeping(&mut self) {
        crate::runtime::session_router::publish_send_queue_size_metric();
        if self.shared.config.is_consortium {
            return;
        }
        if !*self.shared.nat_ready.borrow() {
            return;
        }
        if self
            .shared
            .minimum_peer_protocol_version
            .read()
            .is_empty()
        {
            return;
        }

        let reserved_set = self.shared.reserved_nodes.read().clone();
        let now = tokio::time::Instant::now();
        self.reserved_backoff.retain(|_, until| *until > now);
        self.archive_retry_backoff.retain(|_, until| *until > now);
        self.last_admitted_superseded
            .retain(|_, w| w.strong_count() > 0);
        if let Some(cutoff) = now.checked_sub(PROVISIONAL_ARCHIVE_CONFIRM_TIMEOUT)
        {
            for (pid, handle, was_provisional) in
                self.sessions.expired_unconfirmed_archive_egress(cutoff)
            {
                let is_reserved = reserved_set.contains(&handle.node_id);
                if !is_reserved {
                    self.archive_retry_backoff
                        .insert(handle.node_id, now + ARCHIVE_RETRY_COOLDOWN);
                }
                if was_provisional
                    && !is_reserved
                    && self
                        .sessions
                        .non_reserved_non_provisional_egress_count(&reserved_set)
                        + self
                            .sessions
                            .non_reserved_pending_ordinary_outbound_count(
                                &reserved_set,
                            )
                        > self.shared.config.max_outgoing_peers
                {
                    self.drop_session_without_penalty(
                        pid,
                        &handle,
                        "provisional archive status timeout",
                    );
                }
            }
        }

        let self_id = *self.shared.keys.public();
        let handshake_count = self.sessions.pending_count();
        let max_handshakes_per_round =
            (self.shared.config.max_handshakes / 2).max(1);
        let budget = min(
            max_handshakes_per_round,
            self.shared
                .config
                .max_handshakes
                .saturating_sub(handshake_count),
        );
        if budget == 0 {
            trace!(
                "Skipping housekeeping dial round: handshake slots full ({}/{})",
                handshake_count,
                self.shared.config.max_handshakes
            );
            return;
        }
        let sampled_archive_nodes = self.sample_archive_nodes(&self_id);
        let non_reserved_sampled_archive_count = sampled_archive_nodes
            .iter()
            .filter(|id| !reserved_set.contains(*id))
            .count();
        let egress_count = self.sessions.non_reserved_egress_count(&reserved_set);
        let pending_egress_count =
            self.sessions.non_reserved_pending_outbound_count(&reserved_set);
        let ingress_count = self.sessions.ingress_count();

        let egress_attempt_count = self
            .shared
            .config
            .max_outgoing_peers
            .saturating_sub(
                egress_count
                    + pending_egress_count
                    + non_reserved_sampled_archive_count,
            );
        let samples: Vec<NodeId> = if egress_attempt_count == 0 {
            Vec::new()
        } else {
            let db = self.shared.node_db.read();
            db.sample_trusted_nodes_excluding(
                egress_attempt_count as u32,
                &self.shared.config.ip_filter,
                |id| {
                    *id == self_id
                        || reserved_set.contains(id)
                        || sampled_archive_nodes.contains(id)
                        || self.sessions.contains_node(id)
                        || self.archive_retry_backoff.contains_key(id)
                        || self.reserved_backoff.contains_key(id)
                        || !db.get(id, true).is_some_and(|n| {
                            self.sessions.is_ip_allowed(&n.endpoint.address.ip())
                        })
                },
            )
            .into_iter()
            .map(|e| e.id)
            .collect()
        };

        let mut reserved_nodes: Vec<NodeId> =
            reserved_set.iter().copied().collect();
        reserved_nodes.sort();
        if !reserved_nodes.is_empty() {
            let rot = self.reserved_cursor % reserved_nodes.len();
            reserved_nodes.rotate_left(rot);
            self.reserved_cursor = self.reserved_cursor.wrapping_add(1);
        }

        let mut started = 0usize;
        let mut remaining_non_reserved = self
            .shared
            .config
            .max_outgoing_peers
            .saturating_sub(egress_count + pending_egress_count);
        let mut seen = HashSet::new();
        let archive_key: String = NODE_TAG_NODE_TYPE.into();
        let archive_val: String = NODE_TAG_ARCHIVE.into();

        for id in reserved_nodes {
            if started >= budget {
                break;
            }
            if id == self_id
                || !seen.insert(id)
                || self.sessions.contains_node(&id)
                || self.reserved_backoff.contains_key(&id)
            {
                continue;
            }
            let is_archive = sampled_archive_nodes.contains(&id);
            if self.connect_peer(&id, is_archive) {
                started += 1;
            }
        }
        for id in sampled_archive_nodes.iter().copied() {
            if started >= budget {
                break;
            }
            if id == self_id
                || !seen.insert(id)
                || self.sessions.contains_node(&id)
            {
                continue;
            }
            if remaining_non_reserved == 0 {
                // Only dial past `max_outgoing_peers` when distinct evictable
                // ordinary outgoing peers outnumber outstanding excess archive
                // candidates. Defer actual eviction until admission in
                // `on_pending_ready` so offline archive candidates never drop
                // healthy peers.
                let evictable_count = self
                    .sessions
                    .count_evictable_ordinary_egress(
                        &reserved_set,
                        &archive_key,
                        &archive_val,
                    );
                let outstanding_excess_archive = (self
                    .sessions
                    .provisional_archive_egress_count()
                    + self.sessions.pending_archive_outbound_count())
                .min(
                    (self.sessions.non_reserved_egress_count(&reserved_set)
                        + self
                            .sessions
                            .non_reserved_pending_outbound_count(&reserved_set))
                    .saturating_sub(self.shared.config.max_outgoing_peers),
                );
                if outstanding_excess_archive >= evictable_count {
                    break;
                }
                if self.connect_peer(&id, true) {
                    started += 1;
                }
            } else if self.connect_peer(&id, true) {
                started += 1;
                remaining_non_reserved -= 1;
            }
        }
        for id in samples {
            if started >= budget || remaining_non_reserved == 0 {
                break;
            }
            if id == self_id
                || !seen.insert(id)
                || self.sessions.contains_node(&id)
                || self.archive_retry_backoff.contains_key(&id)
                || self.reserved_backoff.contains_key(&id)
            {
                continue;
            }
            if self.connect_peer(&id, false) {
                started += 1;
                remaining_non_reserved -= 1;
            }
        }
        debug!(
            "Connecting peers: {} sessions, {} pending + {} started",
            egress_count + ingress_count,
            handshake_count,
            started
        );
    }

    fn sample_archive_nodes(&self, self_id: &NodeId) -> HashSet<NodeId> {
        if self.shared.config.max_outgoing_peers_archive == 0 {
            return HashSet::new();
        }
        let key: String = NODE_TAG_NODE_TYPE.into();
        let value: String = NODE_TAG_ARCHIVE.into();
        let archive_sessions =
            self.sessions.count_egress_with_tag(&key, &value)
                + self.sessions.unconfirmed_or_provisional_archive_egress_count()
                + self.sessions.pending_archive_outbound_count();
        if archive_sessions >= self.shared.config.max_outgoing_peers_archive {
            return HashSet::new();
        }
        let db = self.shared.node_db.read();
        db.sample_trusted_node_ids_with_tag_excluding(
            (self.shared.config.max_outgoing_peers_archive - archive_sessions)
                as u32,
            &self.shared.config.ip_filter,
            &key,
            &value,
            |id| {
                *id == *self_id
                    || self.sessions.contains_node(id)
                    || self.reserved_backoff.contains_key(id)
                    || self.archive_retry_backoff.contains_key(id)
                    || !db.get(id, true).is_some_and(|n| {
                        self.sessions.is_ip_allowed(&n.endpoint.address.ip())
                    })
            },
        )
    }

    fn connect_peer(&mut self, id: &NodeId, is_archive_dial: bool) -> bool {
        if self.sessions.contains_node(id) {
            return false;
        }
        let endpoint = match self.shared.node_db.read().get(id, true) {
            Some(node) => node.endpoint.clone(),
            None => return false,
        };
        if !endpoint.is_allowed(&self.shared.config.ip_filter) {
            trace!("Cannot dial node {:?} at {:?}: IP filtered", id, endpoint);
            return false;
        }
        let address = endpoint.address;
        if !self.sessions.is_ip_allowed(&address.ip()) {
            trace!("Cannot dial node {:?} at {:?}: IP limited", id, address);
            return false;
        }

        let (conn_id, cancel_rx, progress) = match self
            .sessions
            .try_begin_outbound(*id, address, is_archive_dial)
        {
            Ok(triple) => triple,
            Err(reason) => {
                debug!("Failed to begin outbound {:?}: {}", id, reason);
                return false;
            }
        };

        let shared = self.shared.clone();
        let event_tx = self.event_tx.clone();
        tokio::spawn(run_pending_outbound(
            conn_id, *id, address, shared, event_tx, cancel_rx, progress,
        ));
        true
    }

    fn handle_event(&mut self, event: SwarmEvent) {
        match event {
            SwarmEvent::PendingReady(info) => self.on_pending_ready(info),
            SwarmEvent::PendingFailed {
                conn_id,
                remote_id,
                originated,
                op,
                ..
            } => {
                if let Some(rec) = self.sessions.finish_pending_failed(conn_id) {
                    if rec.originated {
                        if let Some(id) = remote_id {
                            let now = tokio::time::Instant::now();
                            if self.shared.reserved_nodes.read().contains(&id) {
                                self.reserved_backoff
                                    .insert(id, now + Duration::from_secs(30));
                            } else if rec.is_archive_dial {
                                self.archive_retry_backoff
                                    .insert(id, now + ARCHIVE_RETRY_COOLDOWN);
                            }
                        }
                    }
                    if let (Some(id), Some(UpdateNodeOperation::Failure)) =
                        (remote_id, op)
                    {
                        if !self.sessions.has_live_active_node(&id) {
                            let mut db = self.shared.node_db.write();
                            if rec.originated
                                || db.check_dropped_since(
                                    &id,
                                    rec.accept_drop_seq,
                                ) == DropCheck::NotDropped
                            {
                                db.note_failure(
                                    &id, true,       /* by_connection */
                                    originated, /* trusted_only */
                                );
                            }
                        }
                    }
                }
            }
            SwarmEvent::SessionClosed {
                peer_id,
                node_id,
                op,
                reason,
                ..
            } => {
                if self
                    .last_session_done
                    .get(&node_id)
                    .is_some_and(|(latest_peer_id, _)| {
                        *latest_peer_id == peer_id
                    })
                {
                    self.last_session_done.remove(&node_id);
                }
                self.shared.router.remove_if_peer_id(&node_id, peer_id);
                self.shared
                    .node_db
                    .write()
                    .clear_stream_token(&node_id, peer_id);
                if let Some(rec) = self.sessions.on_session_closed(peer_id) {
                    debug!(
                        "Session closed: peer={}, node={:?}, reason={}, rep_state={:?}",
                        peer_id, node_id, reason, rec.reputation_state
                    );
                    let dropped_since_admit = self
                        .shared
                        .node_db
                        .read()
                        .check_dropped_since(&node_id, rec.drop_seq)
                        != DropCheck::NotDropped;
                    if !dropped_since_admit {
                        let penalized_close = match rec.reputation_state {
                            ReputationState::Pending => op.is_some(),
                            ReputationState::Settled(
                                AppliedPenalty::Failure
                                | AppliedPenalty::Demotion
                                | AppliedPenalty::Remove,
                            ) => true,
                            ReputationState::Settled(AppliedPenalty::None) => {
                                false
                            }
                        };
                        let is_reserved =
                            self.shared.reserved_nodes.read().contains(&node_id);
                        if (rec.is_provisional_archive()
                            || rec.unconfirmed_archive.is_some())
                            && penalized_close
                            && !is_reserved
                        {
                            self.archive_retry_backoff.insert(
                                node_id,
                                tokio::time::Instant::now()
                                    + ARCHIVE_RETRY_COOLDOWN,
                            );
                        }
                        if rec.reputation_state == ReputationState::Pending {
                            if let Some(op) = op {
                                self.apply_reputation(&node_id, op);
                            }
                        }
                    }
                }
            }
        }
    }

    fn on_pending_ready(&mut self, info: PendingReadyInfo) {
        let Some(mut rec) = self.sessions.take_pending(info.conn_id) else {
            // Cancelled or already cleaned up while PendingReady was in flight.
            spawn_metered_disconnect(
                info.stream,
                DisconnectReason::Custom("session cancelled".into()),
                info.peer_header_version,
            );
            return;
        };

        let remote_id = info.remote_id;
        self.reserved_backoff.remove(&remote_id);
        // Recheck blacklist right before admission/replacement in case the peer
        // was blacklisted while its handshake was in flight.
        if self.shared.node_db.write().evaluate_blacklisted(&remote_id) {
            self.sessions.release_rejected_pending(&rec);
            spawn_metered_disconnect(
                info.stream,
                DisconnectReason::Blacklisted,
                info.peer_header_version,
            );
            return;
        }
        if !info.originated {
            if self
                .shared
                .node_db
                .read()
                .check_dropped_since(&remote_id, rec.accept_drop_seq)
                != DropCheck::NotDropped
            {
                self.sessions.release_rejected_pending(&rec);
                spawn_metered_disconnect(
                    info.stream,
                    DisconnectReason::Custom("peer dropped".into()),
                    info.peer_header_version,
                );
                return;
            }
            match self.sessions.decide_ingress_admission(&remote_id) {
                IngressAdmission::Insert => {
                    if !self.sessions.try_claim_ip_slot(&mut rec) {
                        self.sessions.release_rejected_pending(&rec);
                        spawn_metered_disconnect(
                            info.stream,
                            DisconnectReason::Custom(
                                "IP policy limited".into(),
                            ),
                            info.peer_header_version,
                        );
                        return;
                    }
                }
                IngressAdmission::ReplaceActive {
                    old_peer_id,
                    old_handle,
                } => {
                    if !rec.holds_ip_slot
                        && !self.sessions.can_claim_ip_slot_with_release(
                            rec.remote_addr.ip(),
                            self.sessions.active_peer_ip(old_peer_id),
                        )
                    {
                        self.sessions.release_rejected_pending(&rec);
                        spawn_metered_disconnect(
                            info.stream,
                            DisconnectReason::Custom(
                                "IP policy limited".into(),
                            ),
                            info.peer_header_version,
                        );
                        return;
                    }
                    debug!(
                        "kill connection by token, deregister = true, reason = \"Remove old session from the same node\" (id={})",
                        old_peer_id
                    );
                    old_handle.mark_expired();
                    self.sessions.detach_replaced_active(old_peer_id);
                    self.shared.router.remove_if_peer_id(&remote_id, old_peer_id);
                    old_handle.trigger_disconnect(DisconnectReason::Custom(
                        "Remove old session from the same node".into(),
                    ));
                    if !self.sessions.try_claim_ip_slot(&mut rec) {
                        self.sessions.release_rejected_pending(&rec);
                        spawn_metered_disconnect(
                            info.stream,
                            DisconnectReason::Custom(
                                "IP policy limited".into(),
                            ),
                            info.peer_header_version,
                        );
                        return;
                    }
                }
                IngressAdmission::ReplacePendingOutbound { old_conn_id } => {
                    if !rec.holds_ip_slot
                        && !self.sessions.can_claim_ip_slot_with_release(
                            rec.remote_addr.ip(),
                            self.sessions.pending_outbound_ip(old_conn_id),
                        )
                    {
                        self.sessions.release_rejected_pending(&rec);
                        spawn_metered_disconnect(
                            info.stream,
                            DisconnectReason::Custom(
                                "IP policy limited".into(),
                            ),
                            info.peer_header_version,
                        );
                        return;
                    }
                    debug!(
                        "kill connection by token, deregister = true, reason = \"Remove old session from the same node\" (id={})",
                        old_conn_id
                    );
                    self.sessions.cancel_pending_outbound(&remote_id);
                    if !self.sessions.try_claim_ip_slot(&mut rec) {
                        self.sessions.release_rejected_pending(&rec);
                        spawn_metered_disconnect(
                            info.stream,
                            DisconnectReason::Custom(
                                "IP policy limited".into(),
                            ),
                            info.peer_header_version,
                        );
                        return;
                    }
                }
                IngressAdmission::DropNew => {
                    self.sessions.release_rejected_pending(&rec);
                    spawn_metered_disconnect(
                        info.stream,
                        DisconnectReason::Custom(
                            "simultaneous dial: drop new connection".into(),
                        ),
                        info.peer_header_version,
                    );
                    return;
                }
            }
        } else if let Some((old_peer_id, old_handle)) =
            self.sessions.get_active_by_node(&remote_id)
        {
            if old_handle.is_expired() {
                self.sessions.detach_replaced_active(old_peer_id);
                self.shared.router.remove_if_peer_id(&remote_id, old_peer_id);
            } else {
                // An ingress that won the simultaneous-dial tie-break beat us.
                self.sessions.release_rejected_pending(&rec);
                spawn_metered_disconnect(
                    info.stream,
                    DisconnectReason::Custom(
                        "simultaneous dial: drop outbound".into(),
                    ),
                    info.peer_header_version,
                );
                return;
            }
        }

        let peer_id = info.conn_id;
        let Some(shard) = self
            .shared
            .dispatch
            .get()
            .and_then(|d| d.shard_sender(&remote_id))
        else {
            warn!("Dispatch pool not initialized; dropping session {}", peer_id);
            self.sessions.release_rejected_pending(&rec);
            return;
        };

        let mut admit_provisional_archive = false;
        let is_reserved = self.shared.reserved_nodes.read().contains(&remote_id);
        let track_unconfirmed_archive = rec.originated && rec.is_archive_dial;
        if rec.originated && !is_reserved {
            let reserved_set = self.shared.reserved_nodes.read().clone();
            let admitted = if !rec.is_archive_dial {
                self.sessions
                    .non_reserved_non_provisional_egress_count(&reserved_set)
                    < self.shared.config.max_outgoing_peers
            } else {
                let occupied = self
                    .sessions
                    .non_reserved_egress_count(&reserved_set)
                    + self
                        .sessions
                        .non_reserved_pending_ordinary_outbound_count(
                            &reserved_set,
                        );
                if occupied < self.shared.config.max_outgoing_peers {
                    true
                } else if self.can_admit_provisional_archive() {
                    admit_provisional_archive = true;
                    true
                } else {
                    false
                }
            };
            if !admitted {
                self.sessions.release_rejected_pending(&rec);
                spawn_metered_disconnect(
                    info.stream,
                    DisconnectReason::Custom(
                        "max outgoing peers reached".into(),
                    ),
                    info.peer_header_version,
                );
                return;
            }
        }

        let session_id = SessionId::default();
        let session_drop_seq = self.shared.node_db.read().current_drop_seq();
        let (handle, high_rx, normal_rx, low_rx, disconnect_rx) =
            ActiveSessionHandle::new(
                peer_id,
                session_id,
                remote_id,
                info.remote_addr,
                info.originated,
                info.peer_protocols,
                info.peer_header_version,
            );
        handle.set_drop_seq(session_drop_seq);

        self.sessions.insert_active(handle.clone());
        if let Some(prev_weak) = self
            .last_admitted_superseded
            .insert(remote_id, Arc::downgrade(&handle.superseded_flag()))
        {
            if let Some(prev_flag) = prev_weak.upgrade() {
                prev_flag.store(true, Ordering::Release);
            }
        }
        if admit_provisional_archive {
            self.sessions.mark_provisional_archive(peer_id);
        }
        if track_unconfirmed_archive {
            self.sessions.mark_unconfirmed_archive_dial(peer_id);
        }

        {
            let mut db = self.shared.node_db.write();
            if info.originated {
                db.note_success(&remote_id, Some(peer_id), true);
            }
            db.insert_with_token(info.node_entry, peer_id);
        }

        debug!(
            "Session ready (Tokio): peer={}, node={:?}, originated={}, addr={:?}",
            peer_id, remote_id, info.originated, info.remote_addr
        );

        let (done_tx, done_rx) = watch::channel(false);
        let prev_done = self
            .last_session_done
            .insert(remote_id, (peer_id, done_rx))
            .map(|(_, rx)| rx);

        let shared = self.shared.clone();
        let event_tx = self.event_tx.clone();
        tokio::spawn(run_active_session(
            info.stream,
            info.read_buf,
            handle,
            high_rx,
            normal_rx,
            low_rx,
            disconnect_rx,
            shard,
            event_tx,
            shared,
            info.pos_public_key,
            prev_done,
            done_tx,
        ));
    }

    fn can_admit_provisional_archive(&self) -> bool {
        let archive_key: String = NODE_TAG_NODE_TYPE.into();
        let archive_val: String = NODE_TAG_ARCHIVE.into();
        let archive_count =
            self.sessions.count_egress_with_tag(&archive_key, &archive_val)
                + self
                    .sessions
                    .unconfirmed_or_provisional_archive_egress_count();
        if archive_count >= self.shared.config.max_outgoing_peers_archive {
            return false;
        }
        let reserved_set = self.shared.reserved_nodes.read().clone();
        self.sessions.provisional_archive_egress_count()
            < self.sessions.count_evictable_ordinary_egress(
                &reserved_set,
                &archive_key,
                &archive_val,
            )
    }

    fn resolve_provisional_archive(
        &mut self, pid: usize, handle: Arc<ActiveSessionHandle>,
        confirmed_archive: bool,
    ) {
        let max_out = self.shared.config.max_outgoing_peers;
        let reserved_set = self.shared.reserved_nodes.read().clone();
        if self
            .sessions
            .non_reserved_non_provisional_egress_count(&reserved_set)
            + self
                .sessions
                .non_reserved_pending_ordinary_outbound_count(&reserved_set)
            <= max_out
        {
            return;
        }
        if !confirmed_archive {
            self.drop_session_without_penalty(
                pid,
                &handle,
                "provisional archive peer is not archive",
            );
            return;
        }
        let archive_key: String = NODE_TAG_NODE_TYPE.into();
        let archive_val: String = NODE_TAG_ARCHIVE.into();
        let confirmed_count =
            self.sessions.count_egress_with_tag(&archive_key, &archive_val);
        if confirmed_count <= self.shared.config.max_outgoing_peers_archive
            && evict_ordinary_for_archive(
                &mut self.sessions,
                &self.shared.router,
                &reserved_set,
                max_out,
            )
        {
            return;
        }
        self.drop_session_without_penalty(
            pid,
            &handle,
            "archive quota satisfied",
        );
    }

    fn drop_session_without_penalty(
        &mut self, pid: usize, handle: &Arc<ActiveSessionHandle>, reason: &str,
    ) {
        let node_id = handle.node_id;
        handle.mark_expired();
        self.shared.router.remove_if_peer_id(&node_id, pid);
        let _ = self.sessions.mark_reputation_applied(pid, None);
        handle.trigger_disconnect(DisconnectReason::Custom(reason.into()));
    }

    fn apply_reputation(&self, node_id: &NodeId, op: UpdateNodeOperation) {
        match op {
            UpdateNodeOperation::Failure => {
                self.shared.node_db.write().note_failure(
                    node_id, true,  /* by_connection */
                    false, /* trusted_only */
                );
            }
            UpdateNodeOperation::Demotion => {
                let mut db = self.shared.node_db.write();
                db.demote(node_id);
                db.note_demoted(node_id, true /* by_connection */);
            }
            UpdateNodeOperation::Remove => {
                self.shared.node_db.write().set_blacklisted(node_id);
                if let Some(ref delay) = self.shared.delay {
                    delay.remove_latency(node_id);
                }
            }
        }
    }
}

fn spawn_metered_disconnect(
    stream: TcpStream, reason: DisconnectReason, peer_header_version: u8,
) {
    tokio::spawn(async move {
        send_metered_disconnect_and_shutdown(
            stream,
            &reason,
            peer_header_version,
        )
        .await;
    });
}

fn evict_ordinary_for_archive(
    sessions: &mut RuntimeSessionManager,
    router: &crate::runtime::session_router::SessionRouter,
    reserved_set: &HashSet<NodeId>, max_outgoing_peers: usize,
) -> bool {
    if sessions.non_reserved_non_provisional_egress_count(reserved_set)
        + sessions.non_reserved_pending_ordinary_outbound_count(reserved_set)
        <= max_outgoing_peers
    {
        return true;
    }
    let archive_key: String = NODE_TAG_NODE_TYPE.into();
    let archive_val: String = NODE_TAG_ARCHIVE.into();
    let Some((evict_pid, evict_handle)) = sessions
        .find_evictable_ordinary_egress(
            reserved_set,
            &archive_key,
            &archive_val,
        )
    else {
        return false;
    };
    let evict_node = evict_handle.node_id;
    evict_handle.mark_expired();
    router.remove_if_peer_id(&evict_node, evict_pid);
    let _ = sessions.mark_reputation_applied(evict_pid, None);
    evict_handle.trigger_disconnect(DisconnectReason::Custom(
        "replaced by archive peer".into(),
    ));
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node_database::NodeDatabase;

    #[test]
    fn evict_ordinary_for_archive_evicts_at_capacity_and_rejects_when_full_of_protected() {
        use crate::{
            ip::SessionIpLimitConfig,
            runtime::session_router::SessionRouter,
        };
        use std::net::{IpAddr, Ipv4Addr};

        let own = NodeId::from_low_u64_be(1);
        let ordinary_id = NodeId::from_low_u64_be(2);
        let reserved_id = NodeId::from_low_u64_be(3);
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);
        let mut sessions = RuntimeSessionManager::new(
            own,
            4,
            4,
            &SessionIpLimitConfig::default(),
        );
        let router = SessionRouter::new();
        let reserved: HashSet<NodeId> = [reserved_id].into_iter().collect();

        let (ord_handle, ..) = ActiveSessionHandle::new(
            10,
            SessionId::default(),
            ordinary_id,
            addr,
            true,
            vec![],
            0,
        );
        sessions.insert_active(ord_handle.clone());
        router.insert_if_live(ord_handle.clone());

        // At capacity (egress == max_outgoing_peers): does not evict ordinary peer.
        assert!(evict_ordinary_for_archive(&mut sessions, &router, &reserved, 1));
        assert!(!ord_handle.is_expired());

        // Over capacity (confirmed archive already inserted) with evictable
        // ordinary peer: evicts ordinary peer.
        assert!(evict_ordinary_for_archive(&mut sessions, &router, &reserved, 0));
        assert!(ord_handle.is_expired());
        assert!(router.get_by_id(&ordinary_id).is_none());

        // Reserved peers do not consume ordinary max_outgoing_peers quota, so
        // only having a reserved peer active does not trigger eviction.
        let (res_handle, ..) = ActiveSessionHandle::new(
            11,
            SessionId::default(),
            reserved_id,
            addr,
            true,
            vec![],
            0,
        );
        sessions.insert_active(res_handle.clone());
        router.insert_if_live(res_handle.clone());
        assert!(evict_ordinary_for_archive(&mut sessions, &router, &reserved, 0));
        assert!(!res_handle.is_expired());
        assert!(router.get_by_id(&reserved_id).is_some());

        // Over capacity with only protected peers (reserved + non-reserved
        // archive-tagged peer): rejects without evicting either.
        let arch_id = NodeId::from_low_u64_be(4);
        let (arch_handle, ..) = ActiveSessionHandle::new(
            12,
            SessionId::default(),
            arch_id,
            addr,
            true,
            vec![],
            0,
        );
        sessions.insert_active(arch_handle.clone());
        sessions.add_tag_by_node(
            &arch_id,
            NODE_TAG_NODE_TYPE.into(),
            NODE_TAG_ARCHIVE.into(),
        );
        router.insert_if_live(arch_handle.clone());
        assert!(!evict_ordinary_for_archive(&mut sessions, &router, &reserved, 0));
        assert!(!res_handle.is_expired());
        assert!(router.get_by_id(&reserved_id).is_some());
        assert!(!arch_handle.is_expired());
        assert!(router.get_by_id(&arch_id).is_some());
    }

    async fn make_test_swarm(
        max_outgoing_peers: usize, max_outgoing_peers_archive: usize,
    ) -> (
        Swarm,
        mpsc::UnboundedSender<SwarmCommand>,
        watch::Sender<bool>,
        Arc<TokioSharedState>,
    ) {
        let (nat_tx, nat_rx) = watch::channel(true);
        let res = make_test_swarm_with_nat(
            max_outgoing_peers,
            max_outgoing_peers_archive,
            nat_rx,
        )
        .await;
        drop(nat_tx);
        res
    }

    async fn make_test_swarm_with_nat(
        max_outgoing_peers: usize, max_outgoing_peers_archive: usize,
        nat_ready: watch::Receiver<bool>,
    ) -> (
        Swarm,
        mpsc::UnboundedSender<SwarmCommand>,
        watch::Sender<bool>,
        Arc<TokioSharedState>,
    ) {
        use crate::{
            DiscoveryConfiguration,
            keylib::{Generator, Random},
            node_table::NodeEndpoint,
            runtime::TokioSharedState,
            NetworkConfiguration,
        };
        use parking_lot::RwLock;

        let keys = Random.generate().unwrap();
        let mut cfg =
            NetworkConfiguration::new(1, DiscoveryConfiguration::default());
        cfg.discovery_enabled = false;
        cfg.config_path = None;
        cfg.nat_enabled = false;
        cfg.max_outgoing_peers = max_outgoing_peers;
        cfg.max_incoming_peers = 8;
        cfg.max_outgoing_peers_archive = max_outgoing_peers_archive;
        cfg.max_handshakes = 16;
        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let udp_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local_addr = tcp_listener.local_addr().unwrap();
        let (swarm_tx, cmd_rx) = mpsc::unbounded_channel();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (_nat_tx, _nat_rx_unused) = watch::channel(true);
        let shared = Arc::new(TokioSharedState {
            network_id: cfg.id,
            config: cfg.clone(),
            keys: keys.clone(),
            public_endpoint: Arc::new(RwLock::new(NodeEndpoint {
                address: local_addr,
                udp_port: udp_socket.local_addr().unwrap().port(),
            })),
            local_address: local_addr,
            pos_public_key: None,
            protocols: RwLock::new(Vec::new()),
            minimum_peer_protocol_version: RwLock::new(Vec::new()),
            handlers: RwLock::new(HashMap::new()),
            handler_regs: RwLock::new(HashMap::new()),
            next_handler_reg_id: std::sync::atomic::AtomicU64::new(1),
            router: crate::runtime::session_router::SessionRouter::new(),
            node_db: Arc::new(RwLock::new(NodeDatabase::new(None, 2))),
            reserved_nodes: RwLock::new(HashSet::new()),
            delay: None,
            dispatch: std::sync::OnceLock::new(),
            swarm_tx: swarm_tx.clone(),
            rt_handle: tokio::runtime::Handle::current(),
            shutdown_rx: shutdown_rx.clone(),
            nat_ready,
            receive_byte_budget: Arc::new(tokio::sync::Semaphore::new(crate::runtime::session_active::AGGREGATE_RECEIVE_BYTE_BUDGET)),
        });
        let swarm = Swarm::new(
            shared.clone(),
            tcp_listener,
            udp_socket,
            cmd_rx,
            shutdown_rx,
            SaveQueue::new_unstarted(),
        );
        (swarm, swarm_tx, shutdown_tx, shared)
    }

    #[tokio::test]
    async fn provisional_archive_full_does_not_evict_ordinary_peer() {
        use std::net::{IpAddr, Ipv4Addr};
        let (mut swarm, _, _, shared) = make_test_swarm(1, 1).await;
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);
        let ord_id = NodeId::from_low_u64_be(10);
        let cand_id = NodeId::from_low_u64_be(11);
        let cand_sid = SessionId::default();

        let (ord_h, ..) = ActiveSessionHandle::new(
            1,
            SessionId::default(),
            ord_id,
            addr,
            true,
            vec![],
            0,
        );
        let (cand_h, ..) = ActiveSessionHandle::new(
            2,
            cand_sid.clone(),
            cand_id,
            addr,
            true,
            vec![],
            0,
        );
        swarm.sessions.insert_active(ord_h.clone());
        shared.router.insert_if_live(ord_h.clone());
        swarm.sessions.insert_active(cand_h.clone());
        shared.router.insert_if_live(cand_h.clone());
        swarm
            .sessions
            .mark_provisional_archive(2);

        swarm.handle_command(SwarmCommand::AddTag {
            node_id: cand_id,
            session_id: Some(cand_sid),
            key: NODE_TAG_NODE_TYPE.into(),
            value: "full".into(),
        });

        assert!(!ord_h.is_expired(), "ordinary peer must stay alive");
        assert!(cand_h.is_expired(), "non-archive candidate must be dropped");
    }

    #[tokio::test]
    async fn provisional_archive_confirmed_evicts_ordinary_peer() {
        use std::net::{IpAddr, Ipv4Addr};
        let (mut swarm, _, _, shared) = make_test_swarm(1, 1).await;
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);
        let ord_id = NodeId::from_low_u64_be(20);
        let cand_id = NodeId::from_low_u64_be(21);
        let cand_sid = SessionId::default();

        let (ord_h, ..) = ActiveSessionHandle::new(
            1,
            SessionId::default(),
            ord_id,
            addr,
            true,
            vec![],
            0,
        );
        let (cand_h, ..) = ActiveSessionHandle::new(
            2,
            cand_sid.clone(),
            cand_id,
            addr,
            true,
            vec![],
            0,
        );
        swarm.sessions.insert_active(ord_h.clone());
        shared.router.insert_if_live(ord_h.clone());
        swarm.sessions.insert_active(cand_h.clone());
        shared.router.insert_if_live(cand_h.clone());
        swarm
            .sessions
            .mark_provisional_archive(2);

        swarm.handle_command(SwarmCommand::AddTag {
            node_id: cand_id,
            session_id: Some(cand_sid),
            key: NODE_TAG_NODE_TYPE.into(),
            value: NODE_TAG_ARCHIVE.into(),
        });

        assert!(ord_h.is_expired(), "ordinary peer must be evicted");
        assert!(!cand_h.is_expired(), "confirmed archive peer must stay alive");
    }

    #[tokio::test]
    async fn provisional_archive_confirm_ignores_other_provisional_candidates() {
        use std::net::{IpAddr, Ipv4Addr};
        let (mut swarm, _, _, shared) = make_test_swarm(2, 2).await;
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);
        let ord1_id = NodeId::from_low_u64_be(50);
        let ord2_id = NodeId::from_low_u64_be(51);
        let cand1_id = NodeId::from_low_u64_be(52);
        let cand2_id = NodeId::from_low_u64_be(53);
        let cand1_sid = SessionId::default();

        let (ord1_h, ..) = ActiveSessionHandle::new(
            1,
            SessionId::default(),
            ord1_id,
            addr,
            true,
            vec![],
            0,
        );
        let (ord2_h, ..) = ActiveSessionHandle::new(
            2,
            SessionId::default(),
            ord2_id,
            addr,
            true,
            vec![],
            0,
        );
        let (cand1_h, ..) = ActiveSessionHandle::new(
            3,
            cand1_sid.clone(),
            cand1_id,
            addr,
            true,
            vec![],
            0,
        );
        let (cand2_h, ..) = ActiveSessionHandle::new(
            4,
            SessionId::default(),
            cand2_id,
            addr,
            true,
            vec![],
            0,
        );
        let now = tokio::time::Instant::now();
        for h in [&ord1_h, &ord2_h, &cand1_h, &cand2_h] {
            swarm.sessions.insert_active(h.clone());
            shared.router.insert_if_live(h.clone());
        }
        swarm.sessions.mark_provisional_archive(3);
        swarm.sessions.mark_provisional_archive(4);
        swarm.sessions.on_connected_completed(3, now);
        swarm.sessions.on_connected_completed(4, now);

        // One ordinary peer leaves, freeing a slot before cand1 confirms.
        ord1_h.mark_expired();
        swarm.sessions.on_session_closed(1);

        swarm.handle_command(SwarmCommand::AddTag {
            node_id: cand1_id,
            session_id: Some(cand1_sid),
            key: NODE_TAG_NODE_TYPE.into(),
            value: NODE_TAG_ARCHIVE.into(),
        });

        assert!(
            !ord2_h.is_expired(),
            "remaining ordinary peer must not be evicted because cand2 is still provisional"
        );
        assert!(!cand1_h.is_expired());
        assert!(!cand2_h.is_expired());
    }

    #[tokio::test]
    async fn timed_out_provisional_archive_enters_cooldown_and_skips_immediate_redial()
    {
        use crate::node_table::{NodeEndpoint, NodeEntry};
        use std::net::{IpAddr, Ipv4Addr};

        let (mut swarm, _, _, shared) = make_test_swarm(1, 1).await;
        let self_id = *shared.keys.public();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);
        let ord_id = NodeId::from_low_u64_be(60);
        let cand_id = NodeId::from_low_u64_be(61);

        shared
            .minimum_peer_protocol_version
            .write()
            .push(crate::ProtocolInfo {
                protocol: *b"cfx",
                version: crate::ProtocolVersion(1),
            });
        {
            let mut db = shared.node_db.write();
            db.insert_trusted(NodeEntry {
                id: cand_id,
                endpoint: NodeEndpoint {
                    address: addr,
                    udp_port: addr.port(),
                },
            });
            db.set_tag(cand_id, NODE_TAG_NODE_TYPE, NODE_TAG_ARCHIVE);
            assert!(db.get(&cand_id, true).is_some());
        }

        let (ord_h, ..) = ActiveSessionHandle::new(
            1,
            SessionId::default(),
            ord_id,
            addr,
            true,
            vec![],
            0,
        );
        let (cand_h, ..) = ActiveSessionHandle::new(
            2,
            SessionId::default(),
            cand_id,
            addr,
            true,
            vec![],
            0,
        );
        swarm.sessions.insert_active(ord_h.clone());
        swarm.sessions.insert_active(cand_h.clone());
        let expired_at = tokio::time::Instant::now()
            - PROVISIONAL_ARCHIVE_CONFIRM_TIMEOUT
            - Duration::from_secs(1);
        swarm.sessions.mark_provisional_archive(2);
        swarm.sessions.on_connected_completed(2, expired_at);

        swarm.on_housekeeping();
        assert!(cand_h.is_expired());
        assert!(!ord_h.is_expired());

        swarm.sessions.on_session_closed(2);
        assert!(
            !swarm.sample_archive_nodes(&self_id).contains(&cand_id),
            "timed-out archive candidate must be skipped during cooldown"
        );
        swarm.on_housekeeping();
        assert_eq!(
            swarm.sessions.pending_outbound_count(),
            0,
            "housekeeping must not immediately redial candidate during cooldown"
        );

        // Once cooldown expires, housekeeping prunes it and redials/includes it again.
        swarm.archive_retry_backoff.insert(
            cand_id,
            tokio::time::Instant::now() - Duration::from_secs(1),
        );
        swarm.on_housekeeping();
        assert!(
            !swarm.archive_retry_backoff.contains_key(&cand_id),
            "expired cooldown entry must be pruned"
        );
        assert!(
            swarm.sessions.contains_node(&cand_id),
            "candidate must be redialed after cooldown expires"
        );
        assert!(swarm.sessions.cancel_pending_outbound(&cand_id));
        assert!(
            swarm.sample_archive_nodes(&self_id).contains(&cand_id),
            "candidate must become eligible again after cooldown expires"
        );
    }

    #[tokio::test]
    async fn shutdown_drains_queued_commands_in_fifo_order() {
        use crate::node_table::{NodeEndpoint, NodeEntry};
        use std::net::{IpAddr, Ipv4Addr};

        let (swarm, swarm_tx, shutdown_tx, shared) = make_test_swarm(1, 1).await;
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);
        let target_id = NodeId::from_low_u64_be(30);
        shared.node_db.write().insert_with_token(
            NodeEntry {
                id: target_id,
                endpoint: NodeEndpoint {
                    address: addr,
                    udp_port: addr.port(),
                },
            },
            1,
        );
        assert!(shared.node_db.read().get(&target_id, false).is_some());
        assert!(!shared.node_db.write().evaluate_blacklisted(&target_id));

        // Queue a Disconnect(Remove) BEFORE Shutdown + watch signal.
        swarm_tx
            .send(SwarmCommand::Disconnect {
                peer_id: Some(1),
                node_id: target_id,
                drop_seq: None,
                superseded: None,
                op: Some(UpdateNodeOperation::Remove),
                reason: "ban".into(),
                cancelled: None,
                ack: None,
            })
            .unwrap();
        swarm_tx.send(SwarmCommand::Shutdown).unwrap();
        shutdown_tx.send(true).unwrap();

        swarm.run().await;

        assert!(
            shared.node_db.read().get(&target_id, false).is_none(),
            "queued Remove must be applied before Swarm exits on shutdown"
        );
        assert!(
            shared.node_db.write().evaluate_blacklisted(&target_id),
            "queued Remove must blacklist target before Swarm exits on shutdown"
        );
    }

    #[tokio::test]
    async fn shutdown_waits_for_dispatch_barrier_and_applies_remove_after_shutdown_cmd() {
        use crate::{
            node_table::{NodeEndpoint, NodeEntry},
            runtime::dispatch::SessionCallback,
            NetworkContext, NetworkProtocolHandler, ProtocolVersion,
            TimerToken, HandlerWorkType,
        };
        use bytes::Bytes;
        use diem_types::validator_config::{
            ConsensusPublicKey, ConsensusVRFPublicKey,
        };
        use std::net::{IpAddr, Ipv4Addr};

        struct RemoveOnMessage {
            target: NodeId,
            started_tx: std::sync::mpsc::SyncSender<()>,
        }
        impl NetworkProtocolHandler for RemoveOnMessage {
            fn minimum_supported_version(&self) -> ProtocolVersion {
                ProtocolVersion(1)
            }
            fn initialize(&self, _io: &dyn NetworkContext) {}
            fn on_message(
                &self, io: &dyn NetworkContext, _node: &NodeId, _data: &[u8],
            ) {
                let _ = self.started_tx.send(());
                std::thread::sleep(Duration::from_millis(120));
                io.disconnect_peer(
                    &self.target,
                    Some(UpdateNodeOperation::Remove),
                    "late-ban",
                );
            }
            fn on_peer_connected(
                &self, _io: &dyn NetworkContext, _node: &NodeId,
                _peer_protocol_version: ProtocolVersion,
                _pos_public_key: Option<(
                    ConsensusPublicKey,
                    ConsensusVRFPublicKey,
                )>,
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
            }
        }

        let (mut swarm, swarm_tx, shutdown_tx, shared) =
            make_test_swarm(1, 1).await;
        let pool = Arc::new(
            crate::runtime::DispatchPool::start(shared.clone()).unwrap(),
        );
        let _ = shared.dispatch.set(pool.clone());

        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);
        let target_id = NodeId::from_low_u64_be(40);
        let sid = SessionId::default();
        let proto = *b"ban";
        let (started_tx, started_rx) = std::sync::mpsc::sync_channel(1);
        shared.handlers.write().insert(
            proto,
            Arc::new(RemoveOnMessage {
                target: target_id,
                started_tx,
            }),
        );
        shared.node_db.write().insert_with_token(
            NodeEntry {
                id: target_id,
                endpoint: NodeEndpoint {
                    address: addr,
                    udp_port: addr.port(),
                },
            },
            9,
        );
        assert!(shared.node_db.read().get(&target_id, false).is_some());
        assert!(!shared.node_db.write().evaluate_blacklisted(&target_id));

        let (handle, _, _, _, mut disconnect_rx) = ActiveSessionHandle::new(
            9,
            sid.clone(),
            target_id,
            addr,
            true,
            vec![crate::ProtocolInfo {
                protocol: proto,
                version: ProtocolVersion(1),
            }],
            0,
        );
        shared.router.insert_if_live(handle.clone());
        swarm.sessions.insert_active(handle);
        let event_tx = swarm.event_tx.clone();
        // Simulate the session task emitting SessionClosed immediately on
        // disconnect so Swarm exits the 1.2s session drain right away and
        // must rely on the dispatch barrier for the 120ms callback.
        tokio::spawn(async move {
            loop {
                if disconnect_rx.borrow().is_some() {
                    break;
                }
                if disconnect_rx.changed().await.is_err() {
                    return;
                }
            }
            let _ = event_tx.send(SwarmEvent::SessionClosed {
                peer_id: 9,
                node_id: target_id,
                op: None,
                reason: "shutdown".into(),
            });
        });

        // Start Swarm on a task and synchronize on Phase 2 command loop entry.
        let swarm_task = tokio::spawn(swarm.run());
        swarm_tx.send(SwarmCommand::Start).unwrap();
        let (sync_tx, sync_rx) = std::sync::mpsc::sync_channel(1);
        swarm_tx
            .send(SwarmCommand::GetDetailedSessions {
                node_id: None,
                reply: sync_tx,
            })
            .unwrap();
        tokio::task::spawn_blocking(move || sync_rx.recv())
            .await
            .unwrap()
            .unwrap();

        // Wait until the shard callback is actively executing, drop shard
        // sender so pool.shutdown() does not wait for the 5s join timeout,
        // then trigger Shutdown.
        let shard = pool.shard_sender(&target_id).unwrap();
        shard
            .tx
            .send(SessionCallback::Message {
                protocol: proto,
                peer_id: 9,
                session_id: sid,
                node_id: target_id,
                drop_seq: 0,
                superseded: Arc::new(AtomicBool::new(false)),
                data: Bytes::from_static(b"x"),
                _byte_permit: None,
            })
            .await
            .unwrap();
        drop(shard);
        tokio::task::spawn_blocking(move || {
            started_rx.recv_timeout(Duration::from_secs(2))
        })
        .await
        .unwrap()
        .unwrap();
        let shutdown_started = std::time::Instant::now();
        swarm_tx.send(SwarmCommand::Shutdown).unwrap();
        shutdown_tx.send(true).unwrap();

        swarm_task.await.unwrap();
        pool.shutdown();
        assert!(
            shutdown_started.elapsed() < Duration::from_secs(1),
            "shutdown should finish via SessionClosed + barrier without hitting drain/join timeouts (took {:?})",
            shutdown_started.elapsed()
        );

        assert!(
            shared.node_db.read().get(&target_id, false).is_none(),
            "late Disconnect(Remove) from dispatch shard must be applied before Swarm exits"
        );
        assert!(
            shared.node_db.write().evaluate_blacklisted(&target_id),
            "late Disconnect(Remove) from dispatch shard must blacklist target before Swarm exits"
        );
    }

    #[tokio::test]
    async fn failed_non_reserved_archive_dial_enters_cooldown() {
        use crate::node_table::{NodeEndpoint, NodeEntry};
        use std::net::{IpAddr, Ipv4Addr};

        let (mut swarm, _, _, shared) = make_test_swarm(1, 1).await;
        let self_id = *shared.keys.public();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);
        let cand_id = NodeId::from_low_u64_be(70);

        {
            let mut db = shared.node_db.write();
            db.insert_trusted(NodeEntry {
                id: cand_id,
                endpoint: NodeEndpoint {
                    address: addr,
                    udp_port: addr.port(),
                },
            });
            db.set_tag(cand_id, NODE_TAG_NODE_TYPE, NODE_TAG_ARCHIVE);
        }

        let (conn_id, _, _) = swarm
            .sessions
            .try_begin_outbound(cand_id, addr, true)
            .unwrap();
        swarm.handle_event(SwarmEvent::PendingFailed {
            conn_id,
            remote_id: Some(cand_id),
            originated: true,
            op: Some(UpdateNodeOperation::Failure),
        });

        assert!(swarm.archive_retry_backoff.contains_key(&cand_id));
        assert!(!swarm.sample_archive_nodes(&self_id).contains(&cand_id));
    }

    #[tokio::test]
    async fn excess_archive_dials_and_provisional_admission_bounded_by_evictable_peers()
    {
        use crate::node_table::{NodeEndpoint, NodeEntry};
        use std::net::{IpAddr, Ipv4Addr};

        // max_outgoing_peers = 1 so the single ordinary peer fills the
        // non-reserved quota while the reserved peer sits outside it.
        let (mut swarm, _, _, shared) = make_test_swarm(1, 2).await;
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);
        let ord_id = NodeId::from_low_u64_be(80);
        let res_id = NodeId::from_low_u64_be(81);
        let cand1_id = NodeId::from_low_u64_be(82);
        let cand2_id = NodeId::from_low_u64_be(83);

        shared
            .minimum_peer_protocol_version
            .write()
            .push(crate::ProtocolInfo {
                protocol: *b"cfx",
                version: crate::ProtocolVersion(1),
            });
        shared.reserved_nodes.write().insert(res_id);
        {
            let mut db = shared.node_db.write();
            for (cid, port) in [(cand1_id, 32331), (cand2_id, 32332)] {
                let caddr =
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 1, 0, (port - 32330) as u8)), port);
                db.insert_trusted(NodeEntry {
                    id: cid,
                    endpoint: NodeEndpoint {
                        address: caddr,
                        udp_port: port,
                    },
                });
                db.set_tag(cid, NODE_TAG_NODE_TYPE, NODE_TAG_ARCHIVE);
            }
        }

        let (ord_h, ..) = ActiveSessionHandle::new(
            1,
            SessionId::default(),
            ord_id,
            addr,
            true,
            vec![],
            0,
        );
        let (res_h, ..) = ActiveSessionHandle::new(
            2,
            SessionId::default(),
            res_id,
            addr,
            true,
            vec![],
            0,
        );
        swarm.sessions.insert_active(ord_h);
        swarm.sessions.insert_active(res_h);

        // Only 1 ordinary peer is evictable, so housekeeping may start at most
        // 1 excess archive dial even though 2 archive candidates are available.
        swarm.on_housekeeping();
        assert_eq!(swarm.sessions.pending_archive_outbound_count(), 1);
        assert!(swarm.sessions.cancel_pending_outbound(&cand1_id)
            || swarm.sessions.cancel_pending_outbound(&cand2_id));

        // With 1 provisional archive peer already active and only 1 evictable
        // ordinary peer, a second provisional admission is rejected.
        let (prov_h, ..) = ActiveSessionHandle::new(
            3,
            SessionId::default(),
            cand1_id,
            addr,
            true,
            vec![],
            0,
        );
        swarm.sessions.insert_active(prov_h);
        swarm
            .sessions
            .mark_provisional_archive(3);
        assert!(!swarm.can_admit_provisional_archive());
    }

    #[tokio::test]
    async fn unscoped_second_disconnect_during_teardown_returns_false_without_blacklisting()
    {
        use crate::node_table::{NodeEndpoint, NodeEntry};
        use std::net::{IpAddr, Ipv4Addr};

        let (mut swarm, _, _, shared) = make_test_swarm(1, 1).await;
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);
        let target_id = NodeId::from_low_u64_be(90);
        shared.node_db.write().insert_trusted(NodeEntry {
            id: target_id,
            endpoint: NodeEndpoint {
                address: addr,
                udp_port: addr.port(),
            },
        });
        let (handle, ..) = ActiveSessionHandle::new(
            55,
            SessionId::default(),
            target_id,
            addr,
            true,
            vec![],
            0,
        );
        shared.router.insert_if_live(handle.clone());
        swarm.sessions.insert_active(handle);

        let (ack1_tx, ack1_rx) = std::sync::mpsc::sync_channel(1);
        swarm.handle_command(SwarmCommand::Disconnect {
            peer_id: None,
            node_id: target_id,
            drop_seq: None,
            superseded: None,
            op: Some(UpdateNodeOperation::Failure),
            reason: "first".into(),
            cancelled: None,
            ack: Some(ack1_tx),
        });
        assert!(ack1_rx.recv().unwrap());

        // Second unscoped Remove during teardown must return false and not blacklist.
        let (ack2_tx, ack2_rx) = std::sync::mpsc::sync_channel(1);
        swarm.handle_command(SwarmCommand::Disconnect {
            peer_id: None,
            node_id: target_id,
            drop_seq: None,
            superseded: None,
            op: Some(UpdateNodeOperation::Remove),
            reason: "second-unscoped".into(),
            cancelled: None,
            ack: Some(ack2_tx),
        });
        assert!(!ack2_rx.recv().unwrap());
        assert!(!shared.node_db.write().evaluate_blacklisted(&target_id));

        // Explicit peer_id Remove still escalates reputation and blacklists.
        let (ack3_tx, ack3_rx) = std::sync::mpsc::sync_channel(1);
        swarm.handle_command(SwarmCommand::Disconnect {
            peer_id: Some(55),
            node_id: target_id,
            drop_seq: None,
            superseded: None,
            op: Some(UpdateNodeOperation::Remove),
            reason: "explicit-ban".into(),
            cancelled: None,
            ack: Some(ack3_tx),
        });
        assert!(!ack3_rx.recv().unwrap());
        assert!(shared.node_db.write().evaluate_blacklisted(&target_id));
    }

    #[test]
    fn save_queue_coalesces_snapshots_and_preserves_acks() {
        let queue = SaveQueue::new_unstarted();
        let mut db = NodeDatabase::new(None, 2);
        let dir = format!(
            "/tmp/cfx-save-queue-test-{}",
            std::process::id()
        );
        let _ = std::fs::remove_dir_all(&dir);
        let mut db_with_path = NodeDatabase::new(Some(dir.clone()), 2);
        db_with_path.set_save_on_drop(false);
        let s1 = db_with_path.prepare_save();
        let s2 = db_with_path.prepare_save();
        let empty = db.prepare_save();
        assert!(empty.is_empty());

        let (ack1_tx, ack1_rx) = std::sync::mpsc::sync_channel(1);
        let (ack2_tx, ack2_rx) = std::sync::mpsc::sync_channel(1);
        queue.enqueue(s1, None);
        queue.enqueue(s2, Some(ack1_tx));
        queue.enqueue(empty, Some(ack2_tx));
        queue.close();

        let (snaps, acks) = queue.take_next().unwrap();
        assert!(snaps.is_some());
        assert_eq!(acks.len(), 2);
        for tx in acks {
            let _ = tx.send(());
        }
        ack1_rx.recv().unwrap();
        ack2_rx.recv().unwrap();
        assert!(queue.take_next().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn shutdown_waits_for_general_worker_reputation_mutation_before_saving() {
        use crate::{
            node_table::{NodeEndpoint, NodeEntry},
            runtime::dispatch::GeneralCallback,
            HandlerWorkType, NetworkContext, NetworkProtocolHandler,
            ProtocolVersion, TimerToken,
        };
        use diem_types::validator_config::{
            ConsensusPublicKey, ConsensusVRFPublicKey,
        };
        use std::net::{IpAddr, Ipv4Addr};

        struct DelayedRemoveHandler {
            target_id: NodeId,
            started_tx: std::sync::mpsc::SyncSender<()>,
        }
        impl NetworkProtocolHandler for DelayedRemoveHandler {
            fn minimum_supported_version(&self) -> ProtocolVersion {
                ProtocolVersion(1)
            }
            fn initialize(&self, _io: &dyn NetworkContext) {}
            fn on_message(
                &self, _io: &dyn NetworkContext, _node: &NodeId, _data: &[u8],
            ) {
            }
            fn on_peer_connected(
                &self, _io: &dyn NetworkContext, _node: &NodeId,
                _peer_protocol_version: ProtocolVersion,
                _pos_public_key: Option<(
                    ConsensusPublicKey,
                    ConsensusVRFPublicKey,
                )>,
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
                &self, io: &dyn NetworkContext, _work_type: HandlerWorkType,
            ) {
                let _ = self.started_tx.send(());
                std::thread::sleep(Duration::from_millis(100));
                io.disconnect_peer(
                    &self.target_id,
                    Some(UpdateNodeOperation::Remove),
                    "late-general-worker-ban",
                );
            }
        }

        let (mut swarm, cmd_tx, shutdown_tx, shared) =
            make_test_swarm(1, 1).await;
        let dispatch = Arc::new(
            crate::runtime::DispatchPool::start(shared.clone()).unwrap(),
        );
        let _ = shared.dispatch.set(dispatch.clone());

        let target_id = NodeId::from_low_u64_be(91);
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);
        shared.node_db.write().insert_trusted(NodeEntry {
            id: target_id,
            endpoint: NodeEndpoint {
                address: addr,
                udp_port: addr.port(),
            },
        });
        let (handle, ..) = ActiveSessionHandle::new(
            91,
            SessionId::default(),
            target_id,
            addr,
            true,
            vec![],
            0,
        );
        shared.router.insert_if_live(handle.clone());
        swarm.sessions.insert_active(handle);
        let (started_tx, started_rx) = std::sync::mpsc::sync_channel(1);
        let proto = *b"tst";
        shared.handlers.write().insert(
            proto,
            Arc::new(DelayedRemoveHandler {
                target_id,
                started_tx,
            }),
        );

        let _ = cmd_tx.send(SwarmCommand::Start);
        // Synchronize on Swarm having processed Start so this test genuinely
        // exercises the Phase 2 post-Start shutdown path where router entries
        // are removed before general workers drain.
        let (sync_tx, sync_rx) = std::sync::mpsc::sync_channel(1);
        let _ = cmd_tx.send(SwarmCommand::GetDetailedSessions {
            node_id: None,
            reply: sync_tx,
        });
        let swarm_task = tokio::spawn(swarm.run());
        let _ = tokio::task::spawn_blocking(move || {
            sync_rx.recv_timeout(Duration::from_secs(2)).unwrap()
        })
        .await
        .unwrap();

        assert!(dispatch.send_general(GeneralCallback::Work {
            protocol: proto,
            work_type: 1,
            reg: None,
        }));
        started_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        // Trigger shutdown while the general worker is still sleeping before
        // issuing `disconnect_peer(..., Some(UpdateNodeOperation::Remove))`.
        let _ = shutdown_tx.send(true);
        let _ = cmd_tx.send(SwarmCommand::Shutdown);
        swarm_task.await.unwrap();

        assert!(shared.node_db.write().evaluate_blacklisted(&target_id));
        dispatch.shutdown();
    }

    #[tokio::test]
    async fn shutdown_drains_shard_work_into_general_worker_before_saving() {
        use crate::{
            node_table::{NodeEndpoint, NodeEntry},
            runtime::dispatch::SessionCallback,
            HandlerWorkType, NetworkContext, NetworkProtocolHandler,
            ProtocolVersion, TimerToken,
        };
        use bytes::Bytes;
        use diem_types::validator_config::{
            ConsensusPublicKey, ConsensusVRFPublicKey,
        };
        use std::net::{IpAddr, Ipv4Addr};

        struct ForwardToWorkHandler {
            target_id: NodeId,
            started_tx: std::sync::mpsc::SyncSender<()>,
        }
        impl NetworkProtocolHandler for ForwardToWorkHandler {
            fn minimum_supported_version(&self) -> ProtocolVersion {
                ProtocolVersion(1)
            }
            fn initialize(&self, _io: &dyn NetworkContext) {}
            fn on_message(
                &self, io: &dyn NetworkContext, _node: &NodeId, _data: &[u8],
            ) {
                let _ = self.started_tx.send(());
                std::thread::sleep(Duration::from_millis(100));
                io.dispatch_work(7);
            }
            fn on_peer_connected(
                &self, _io: &dyn NetworkContext, _node: &NodeId,
                _peer_protocol_version: ProtocolVersion,
                _pos_public_key: Option<(
                    ConsensusPublicKey,
                    ConsensusVRFPublicKey,
                )>,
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
                &self, io: &dyn NetworkContext, work_type: HandlerWorkType,
            ) {
                assert_eq!(work_type, 7);
                io.disconnect_peer(
                    &self.target_id,
                    Some(UpdateNodeOperation::Remove),
                    "shard-to-general-ban",
                );
            }
        }

        let (mut swarm, cmd_tx, shutdown_tx, shared) =
            make_test_swarm(1, 1).await;
        let dispatch = Arc::new(
            crate::runtime::DispatchPool::start(shared.clone()).unwrap(),
        );
        let _ = shared.dispatch.set(dispatch.clone());

        let target_id = NodeId::from_low_u64_be(92);
        let sid = SessionId::default();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);
        shared.node_db.write().insert_trusted(NodeEntry {
            id: target_id,
            endpoint: NodeEndpoint {
                address: addr,
                udp_port: addr.port(),
            },
        });
        let (handle, ..) = ActiveSessionHandle::new(
            92,
            sid.clone(),
            target_id,
            addr,
            true,
            vec![],
            0,
        );
        shared.router.insert_if_live(handle.clone());
        swarm.sessions.insert_active(handle);

        let (started_tx, started_rx) = std::sync::mpsc::sync_channel(1);
        let proto = *b"s2g";
        shared.handlers.write().insert(
            proto,
            Arc::new(ForwardToWorkHandler {
                target_id,
                started_tx,
            }),
        );

        let _ = cmd_tx.send(SwarmCommand::Start);
        let (sync_tx, sync_rx) = std::sync::mpsc::sync_channel(1);
        let _ = cmd_tx.send(SwarmCommand::GetDetailedSessions {
            node_id: None,
            reply: sync_tx,
        });
        let swarm_task = tokio::spawn(swarm.run());
        let _ = tokio::task::spawn_blocking(move || {
            sync_rx.recv_timeout(Duration::from_secs(2)).unwrap()
        })
        .await
        .unwrap();

        let shard = dispatch.shard_sender(&target_id).unwrap();
        shard
            .tx
            .send(SessionCallback::Message {
                protocol: proto,
                peer_id: 92,
                session_id: sid,
                node_id: target_id,
                drop_seq: 0,
                superseded: Arc::new(AtomicBool::new(false)),
                data: Bytes::from_static(b"hi"),
                _byte_permit: None,
            })
            .await
            .unwrap();
        drop(shard);
        started_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        let _ = shutdown_tx.send(true);
        let _ = cmd_tx.send(SwarmCommand::Shutdown);
        swarm_task.await.unwrap();

        assert!(shared.node_db.write().evaluate_blacklisted(&target_id));
        dispatch.shutdown();
    }

    #[tokio::test]
    async fn shutdown_waits_past_500ms_and_drains_chained_general_work() {
        use crate::{
            node_table::{NodeEndpoint, NodeEntry},
            runtime::dispatch::SessionCallback,
            HandlerWorkType, NetworkContext, NetworkProtocolHandler,
            ProtocolVersion, TimerToken,
        };
        use bytes::Bytes;
        use diem_types::validator_config::{
            ConsensusPublicKey, ConsensusVRFPublicKey,
        };
        use std::net::{IpAddr, Ipv4Addr};

        struct ChainedWorkHandler {
            target_id: NodeId,
            started_tx: std::sync::mpsc::SyncSender<()>,
        }
        impl NetworkProtocolHandler for ChainedWorkHandler {
            fn minimum_supported_version(&self) -> ProtocolVersion {
                ProtocolVersion(1)
            }
            fn initialize(&self, _io: &dyn NetworkContext) {}
            fn on_message(
                &self, io: &dyn NetworkContext, _node: &NodeId, _data: &[u8],
            ) {
                let _ = self.started_tx.send(());
                std::thread::sleep(Duration::from_millis(600));
                io.dispatch_work(1);
            }
            fn on_peer_connected(
                &self, _io: &dyn NetworkContext, _node: &NodeId,
                _peer_protocol_version: ProtocolVersion,
                _pos_public_key: Option<(
                    ConsensusPublicKey,
                    ConsensusVRFPublicKey,
                )>,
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
                &self, io: &dyn NetworkContext, work_type: HandlerWorkType,
            ) {
                if work_type == 1 {
                    std::thread::sleep(Duration::from_millis(60));
                    io.dispatch_work(2);
                } else {
                    assert_eq!(work_type, 2);
                    io.disconnect_peer(
                        &self.target_id,
                        Some(UpdateNodeOperation::Remove),
                        "chained-drain-ban",
                    );
                }
            }
        }

        let (mut swarm, cmd_tx, shutdown_tx, shared) =
            make_test_swarm(1, 1).await;
        let dispatch = Arc::new(
            crate::runtime::DispatchPool::start(shared.clone()).unwrap(),
        );
        let _ = shared.dispatch.set(dispatch.clone());

        let target_id = NodeId::from_low_u64_be(98);
        let sid = SessionId::default();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);
        shared.node_db.write().insert_trusted(NodeEntry {
            id: target_id,
            endpoint: NodeEndpoint {
                address: addr,
                udp_port: addr.port(),
            },
        });
        let (handle, ..) = ActiveSessionHandle::new(
            98,
            sid.clone(),
            target_id,
            addr,
            true,
            vec![],
            0,
        );
        shared.router.insert_if_live(handle.clone());
        swarm.sessions.insert_active(handle);

        let (started_tx, started_rx) = std::sync::mpsc::sync_channel(1);
        let proto = *b"chd";
        shared.handlers.write().insert(
            proto,
            Arc::new(ChainedWorkHandler {
                target_id,
                started_tx,
            }),
        );

        let _ = cmd_tx.send(SwarmCommand::Start);
        let (sync_tx, sync_rx) = std::sync::mpsc::sync_channel(1);
        let _ = cmd_tx.send(SwarmCommand::GetDetailedSessions {
            node_id: None,
            reply: sync_tx,
        });
        let swarm_task = tokio::spawn(swarm.run());
        let _ = tokio::task::spawn_blocking(move || {
            sync_rx.recv_timeout(Duration::from_secs(2)).unwrap()
        })
        .await
        .unwrap();

        let shard = dispatch.shard_sender(&target_id).unwrap();
        shard
            .tx
            .send(SessionCallback::Message {
                protocol: proto,
                peer_id: 98,
                session_id: sid,
                node_id: target_id,
                drop_seq: 0,
                superseded: Arc::new(AtomicBool::new(false)),
                data: Bytes::from_static(b"hi"),
                _byte_permit: None,
            })
            .await
            .unwrap();
        drop(shard);
        started_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        let _ = shutdown_tx.send(true);
        let _ = cmd_tx.send(SwarmCommand::Shutdown);
        swarm_task.await.unwrap();

        assert!(shared.node_db.write().evaluate_blacklisted(&target_id));
        dispatch.shutdown();
    }

    #[tokio::test]
    async fn shutdown_force_stops_queued_callbacks_after_drain_timeout() {
        use crate::{
            node_table::{NodeEndpoint, NodeEntry},
            runtime::dispatch::SessionCallback,
            HandlerWorkType, NetworkContext, NetworkProtocolHandler,
            ProtocolVersion, TimerToken,
        };
        use bytes::Bytes;
        use diem_types::validator_config::{
            ConsensusPublicKey, ConsensusVRFPublicKey,
        };
        use std::net::{IpAddr, Ipv4Addr};

        struct BlockingHandler {
            calls: Arc<std::sync::atomic::AtomicUsize>,
            entered_tx: std::sync::mpsc::SyncSender<()>,
            release_rx: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
        }
        impl NetworkProtocolHandler for BlockingHandler {
            fn minimum_supported_version(&self) -> ProtocolVersion {
                ProtocolVersion(1)
            }
            fn initialize(&self, _io: &dyn NetworkContext) {}
            fn on_message(
                &self, _io: &dyn NetworkContext, _node: &NodeId, _data: &[u8],
            ) {
                let n = self.calls.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    let _ = self.entered_tx.send(());
                    if let Some(rx) = self.release_rx.lock().take() {
                        let _ = rx.recv_timeout(Duration::from_secs(2));
                    }
                }
            }
            fn on_peer_connected(
                &self, _io: &dyn NetworkContext, _node: &NodeId,
                _peer_protocol_version: ProtocolVersion,
                _pos_public_key: Option<(
                    ConsensusPublicKey,
                    ConsensusVRFPublicKey,
                )>,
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
            }
        }

        let (mut swarm, cmd_tx, shutdown_tx, shared) =
            make_test_swarm(1, 1).await;
        swarm.set_dispatch_drain_timeout(Duration::from_millis(80));
        let dispatch = Arc::new(
            crate::runtime::DispatchPool::start(shared.clone()).unwrap(),
        );
        let _ = shared.dispatch.set(dispatch.clone());

        let target_id = NodeId::from_low_u64_be(99);
        let sid = SessionId::default();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);
        shared.node_db.write().insert_trusted(NodeEntry {
            id: target_id,
            endpoint: NodeEndpoint {
                address: addr,
                udp_port: addr.port(),
            },
        });
        let (handle, ..) = ActiveSessionHandle::new(
            99,
            sid.clone(),
            target_id,
            addr,
            true,
            vec![],
            0,
        );
        shared.router.insert_if_live(handle);

        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let proto = *b"blk";
        shared.handlers.write().insert(
            proto,
            Arc::new(BlockingHandler {
                calls: calls.clone(),
                entered_tx,
                release_rx: Mutex::new(Some(release_rx)),
            }),
        );

        let _ = cmd_tx.send(SwarmCommand::Start);
        let (sync_tx, sync_rx) = std::sync::mpsc::sync_channel(1);
        let _ = cmd_tx.send(SwarmCommand::GetDetailedSessions {
            node_id: None,
            reply: sync_tx,
        });
        let swarm_task = tokio::spawn(swarm.run());
        let _ = tokio::task::spawn_blocking(move || {
            sync_rx.recv_timeout(Duration::from_secs(2)).unwrap()
        })
        .await
        .unwrap();

        let shard = dispatch.shard_sender(&target_id).unwrap();
        for _ in 0..2 {
            shard
                .tx
                .send(SessionCallback::Message {
                    protocol: proto,
                    peer_id: 99,
                    session_id: sid.clone(),
                    node_id: target_id,
                    drop_seq: 0,
                    superseded: Arc::new(AtomicBool::new(false)),
                    data: Bytes::from_static(b"hi"),
                    _byte_permit: None,
                })
                .await
                .unwrap();
        }
        drop(shard);
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        let start = tokio::time::Instant::now();
        let _ = shutdown_tx.send(true);
        let _ = cmd_tx.send(SwarmCommand::Shutdown);
        swarm_task.await.unwrap();
        assert!(start.elapsed() < Duration::from_millis(800));

        // Release the blocked first callback; force_stop must prevent the second
        // queued callback from running.
        let _ = release_tx.send(());
        dispatch.shutdown();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn archive_retry_backoff_blocks_ordinary_redial_with_spare_capacity()
    {
        use crate::node_table::{NodeEndpoint, NodeEntry};
        use std::net::{IpAddr, Ipv4Addr};

        // Spare ordinary capacity (max_outgoing_peers = 2, 0 active peers).
        let (mut swarm, _, _, shared) = make_test_swarm(2, 1).await;
        shared
            .minimum_peer_protocol_version
            .write()
            .push(crate::ProtocolInfo {
                protocol: *b"cfx",
                version: crate::ProtocolVersion(1),
            });
        let cand_id = NodeId::from_low_u64_be(93);
        let cand_addr =
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1)), 32323);
        shared.node_db.write().insert_trusted(NodeEntry {
            id: cand_id,
            endpoint: NodeEndpoint {
                address: cand_addr,
                udp_port: cand_addr.port(),
            },
        });
        shared
            .node_db
            .write()
            .set_tag(cand_id, NODE_TAG_NODE_TYPE, NODE_TAG_ARCHIVE);
        swarm.archive_retry_backoff.insert(
            cand_id,
            tokio::time::Instant::now() + ARCHIVE_RETRY_COOLDOWN,
        );

        swarm.on_housekeeping();
        assert_eq!(swarm.sessions.pending_outbound_count(), 0);
        assert!(!swarm.sessions.contains_node(&cand_id));
    }

    #[tokio::test]
    async fn housekeeping_defers_initial_dial_until_nat_ready() {
        use crate::node_table::{NodeEndpoint, NodeEntry};
        use std::net::{IpAddr, Ipv4Addr};

        let (nat_tx, nat_rx) = watch::channel(false);
        let (mut swarm, _, _, shared) =
            make_test_swarm_with_nat(1, 0, nat_rx).await;

        shared
            .minimum_peer_protocol_version
            .write()
            .push(crate::ProtocolInfo {
                protocol: *b"cfx",
                version: crate::ProtocolVersion(1),
            });
        let cand_id = NodeId::from_low_u64_be(94);
        let cand_addr =
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 3, 0, 1)), 32323);
        shared.node_db.write().insert_trusted(NodeEntry {
            id: cand_id,
            endpoint: NodeEndpoint {
                address: cand_addr,
                udp_port: cand_addr.port(),
            },
        });

        swarm.on_housekeeping();
        assert_eq!(swarm.sessions.pending_outbound_count(), 0);

        nat_tx.send(true).unwrap();
        swarm.on_housekeeping();
        assert_eq!(swarm.sessions.pending_outbound_count(), 1);
    }

    #[tokio::test]
    async fn delayed_scoped_disconnect_does_not_penalize_replacement_session() {
        use crate::node_table::{NodeEndpoint, NodeEntry};
        use std::net::{IpAddr, Ipv4Addr};

        let (mut swarm, _, _, shared) = make_test_swarm(2, 0).await;
        let node_id = NodeId::from_low_u64_be(95);
        let addr =
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 4, 0, 1)), 32323);
        shared.node_db.write().insert_trusted(NodeEntry {
            id: node_id,
            endpoint: NodeEndpoint {
                address: addr,
                udp_port: addr.port(),
            },
        });

        let (old_handle, ..) = ActiveSessionHandle::new(
            1,
            SessionId::default(),
            node_id,
            addr,
            true,
            vec![],
            0,
        );
        let (new_handle, ..) = ActiveSessionHandle::new(
            2,
            SessionId::default(),
            node_id,
            addr,
            true,
            vec![],
            0,
        );
        swarm.sessions.insert_active(old_handle.clone());
        // Simulate a replacement session taking ownership of `node_id`.
        swarm.sessions.insert_active(new_handle.clone());

        // Delayed Remove for peer 1 (still present in active_by_peer) must not blacklist `node_id`.
        swarm.handle_command(SwarmCommand::Disconnect {
            peer_id: Some(1),
            node_id,
            drop_seq: None,
            superseded: None,
            op: Some(UpdateNodeOperation::Remove),
            reason: "stale remove".into(),
            cancelled: None,
            ack: None,
        });
        assert!(!shared.node_db.write().evaluate_blacklisted(&node_id));
        assert!(shared.node_db.read().get(&node_id, true).is_some());
        assert!(!new_handle.is_expired());

        // Also verify missing-record fallback after SessionClosed(peer 1).
        let _ = swarm.sessions.on_session_closed(1);
        swarm.handle_command(SwarmCommand::Disconnect {
            peer_id: Some(1),
            node_id,
            drop_seq: None,
            superseded: None,
            op: Some(UpdateNodeOperation::Remove),
            reason: "stale remove after close".into(),
            cancelled: None,
            ack: None,
        });
        assert!(!shared.node_db.write().evaluate_blacklisted(&node_id));
        assert!(shared.node_db.read().get(&node_id, true).is_some());
    }

    #[tokio::test]
    async fn cancelled_drop_peer_does_not_remove_subsequently_added_peer() {
        use crate::node_table::{NodeEndpoint, NodeEntry};
        use std::net::{IpAddr, Ipv4Addr};

        let (mut swarm, _, _, shared) = make_test_swarm(1, 0).await;
        let node_id = NodeId::from_low_u64_be(96);
        let addr =
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 5, 0, 1)), 32323);
        shared.node_db.write().insert_trusted(NodeEntry {
            id: node_id,
            endpoint: NodeEndpoint {
                address: addr,
                udp_port: addr.port(),
            },
        });

        let cancelled = Arc::new(AtomicBool::new(true));
        swarm.handle_command(SwarmCommand::DropPeer {
            node_id,
            cancelled,
            ack: None,
        });
        assert!(shared.node_db.read().get(&node_id, true).is_some());
    }

    #[tokio::test]
    async fn provisional_archive_transport_close_applies_cooldown() {
        use crate::node_table::{NodeEndpoint, NodeEntry};
        use std::net::{IpAddr, Ipv4Addr};

        let (mut swarm, _, _, shared) = make_test_swarm(1, 1).await;
        let node_id = NodeId::from_low_u64_be(97);
        let addr =
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 6, 0, 1)), 32323);
        shared.node_db.write().insert_trusted(NodeEntry {
            id: node_id,
            endpoint: NodeEndpoint {
                address: addr,
                udp_port: addr.port(),
            },
        });
        let (handle, ..) = ActiveSessionHandle::new(
            7,
            SessionId::default(),
            node_id,
            addr,
            true,
            vec![],
            0,
        );
        swarm.sessions.insert_active(handle);
        swarm
            .sessions
            .mark_provisional_archive(7);
        swarm
            .sessions
            .on_connected_completed(7, tokio::time::Instant::now());

        swarm.handle_event(SwarmEvent::SessionClosed {
            peer_id: 7,
            node_id,
            op: Some(UpdateNodeOperation::Failure),
            reason: "connection closed".into(),
        });
        assert!(swarm.archive_retry_backoff.contains_key(&node_id));
    }

    #[tokio::test]
    async fn session_close_clears_stream_token_so_pong_updates_changed_endpoint()
    {
        use crate::node_table::{NodeEndpoint, NodeEntry};
        use std::net::{IpAddr, Ipv4Addr};

        let (mut swarm, _, _, shared) = make_test_swarm(2, 0).await;
        let node_id = NodeId::from_low_u64_be(98);
        let old_ep = NodeEndpoint {
            address: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 7, 0, 1)), 32323),
            udp_port: 32323,
        };
        let new_ep = NodeEndpoint {
            address: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 7, 0, 1)), 32324),
            udp_port: 32324,
        };
        let entry = NodeEntry {
            id: node_id,
            endpoint: old_ep.clone(),
        };
        shared.node_db.write().insert_trusted(entry.clone());
        shared.node_db.write().insert_with_token(entry.clone(), 10);

        let (h1, ..) = ActiveSessionHandle::new(
            10,
            SessionId::default(),
            node_id,
            old_ep.address,
            true,
            vec![],
            0,
        );
        swarm.sessions.insert_active(h1);

        // Clean close (op: None) must clear stream_token when token matches.
        swarm.handle_event(SwarmEvent::SessionClosed {
            peer_id: 10,
            node_id,
            op: None,
            reason: "clean close".into(),
        });
        assert_eq!(
            shared.node_db.read().get(&node_id, true).unwrap().stream_token,
            None
        );

        // Late close for an old peer_id must NOT clear a replacement's token.
        shared.node_db.write().insert_with_token(entry, 11);
        swarm.handle_event(SwarmEvent::SessionClosed {
            peer_id: 10,
            node_id,
            op: None,
            reason: "stale close".into(),
        });
        assert_eq!(
            shared.node_db.read().get(&node_id, true).unwrap().stream_token,
            Some(11)
        );

        // Closing the active replacement clears it, allowing endpoint refresh.
        swarm.handle_event(SwarmEvent::SessionClosed {
            peer_id: 11,
            node_id,
            op: None,
            reason: "close replacement".into(),
        });
        assert_eq!(
            shared.node_db.read().get(&node_id, true).unwrap().stream_token,
            None
        );
        shared.node_db.write().insert_with_conditional_promotion(NodeEntry {
            id: node_id,
            endpoint: new_ep.clone(),
        });
        assert_eq!(
            shared.node_db.read().get(&node_id, true).unwrap().endpoint,
            new_ep
        );
    }

    #[tokio::test]
    async fn housekeeping_skips_peers_disallowed_by_ip_filter() {
        use crate::keylib::Generator;
        use crate::node_table::{NodeEndpoint, NodeEntry};
        use crate::IpFilter;
        use std::net::{IpAddr, Ipv4Addr};

        let (mut swarm, _, _, shared) = make_test_swarm(2, 1).await;
        shared
            .minimum_peer_protocol_version
            .write()
            .push(crate::ProtocolInfo {
                protocol: *b"cfx",
                version: crate::ProtocolVersion(1),
            });
        // Update shared config via a fresh Swarm sharing an IpFilter blocking 10.8.0.0/24.
        let mut cfg = shared.config.clone();
        cfg.ip_filter = IpFilter::parse("all -10.8.0.0/24").unwrap();
        let filtered_shared = Arc::new(TokioSharedState {
            network_id: shared.network_id,
            keys: crate::keylib::Random.generate().unwrap(),
            config: cfg,
            local_address: shared.local_address,
            public_endpoint: shared.public_endpoint.clone(),
            protocols: parking_lot::RwLock::new(
                shared.protocols.read().clone(),
            ),
            minimum_peer_protocol_version: parking_lot::RwLock::new(
                shared.minimum_peer_protocol_version.read().clone(),
            ),
            handlers: parking_lot::RwLock::new(HashMap::new()),
            handler_regs: parking_lot::RwLock::new(HashMap::new()),
            next_handler_reg_id: std::sync::atomic::AtomicU64::new(1),
            router: crate::runtime::session_router::SessionRouter::new(),
            node_db: shared.node_db.clone(),
            reserved_nodes: parking_lot::RwLock::new(HashSet::new()),
            pos_public_key: None,
            delay: None,
            swarm_tx: shared.swarm_tx.clone(),
            dispatch: std::sync::OnceLock::new(),
            rt_handle: tokio::runtime::Handle::current(),
            shutdown_rx: shared.shutdown_rx.clone(),
            nat_ready: shared.nat_ready.clone(),
            receive_byte_budget: Arc::new(tokio::sync::Semaphore::new(crate::runtime::session_active::AGGREGATE_RECEIVE_BYTE_BUDGET)),
        });
        swarm.shared = filtered_shared;

        let ord_id = NodeId::from_low_u64_be(99);
        let arch_id = NodeId::from_low_u64_be(100);
        {
            let mut db = swarm.shared.node_db.write();
            db.insert_trusted(NodeEntry {
                id: ord_id,
                endpoint: NodeEndpoint {
                    address: SocketAddr::new(
                        IpAddr::V4(Ipv4Addr::new(10, 8, 0, 1)),
                        32323,
                    ),
                    udp_port: 32323,
                },
            });
            db.insert_trusted(NodeEntry {
                id: arch_id,
                endpoint: NodeEndpoint {
                    address: SocketAddr::new(
                        IpAddr::V4(Ipv4Addr::new(10, 8, 0, 2)),
                        32323,
                    ),
                    udp_port: 32323,
                },
            });
            db.set_tag(arch_id, NODE_TAG_NODE_TYPE, NODE_TAG_ARCHIVE);
        }

        swarm.on_housekeeping();
        assert_eq!(swarm.sessions.pending_outbound_count(), 0);
        assert!(!swarm.sessions.contains_node(&ord_id));
        assert!(!swarm.sessions.contains_node(&arch_id));
    }

    #[tokio::test]
    async fn drop_peer_forwards_invalidate_to_discovery_before_ack() {
        use crate::node_table::{NodeEndpoint, NodeEntry};
        use std::net::{IpAddr, Ipv4Addr};

        let (mut swarm, _, _, shared) = make_test_swarm(1, 0).await;
        let (disc_tx, mut disc_rx) = mpsc::unbounded_channel();
        swarm.discovery_tx = Some(disc_tx);

        let node_id = NodeId::from_low_u64_be(101);
        let addr =
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 9, 0, 1)), 32323);
        shared.node_db.write().insert_trusted(NodeEntry {
            id: node_id,
            endpoint: NodeEndpoint {
                address: addr,
                udp_port: addr.port(),
            },
        });
        let before_gen = shared.node_db.read().drop_generation(&node_id);

        let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel(1);
        let cancelled = Arc::new(AtomicBool::new(false));
        swarm.handle_command(SwarmCommand::DropPeer {
            node_id,
            cancelled,
            ack: Some(ack_tx),
        });

        assert!(shared.node_db.read().get(&node_id, true).is_none());
        assert!(shared.node_db.read().drop_generation(&node_id) > before_gen);
        // Ack must NOT be sent until DiscoveryService handles InvalidateNode.
        assert!(ack_rx.try_recv().is_err());

        match disc_rx.try_recv().expect("InvalidateNode must be sent") {
            DiscoveryCommand::InvalidateNode {
                node_id: got_id,
                ack: Some(tx),
            } => {
                assert_eq!(got_id, node_id);
                tx.try_send(()).unwrap();
            }
            _ => panic!("expected DiscoveryCommand::InvalidateNode with ack"),
        }
        assert!(ack_rx.try_recv().is_ok());
    }

    #[tokio::test]
    async fn cancelled_drop_peer_skips_removal_and_closes_ack_channel() {
        use crate::node_table::{NodeEndpoint, NodeEntry};
        use std::net::{IpAddr, Ipv4Addr};

        let (mut swarm, _, _, shared) = make_test_swarm(1, 0).await;
        let node_id = NodeId::from_low_u64_be(110);
        let addr =
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)), 32323);
        shared.node_db.write().insert_trusted(NodeEntry {
            id: node_id,
            endpoint: NodeEndpoint {
                address: addr,
                udp_port: addr.port(),
            },
        });
        let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel(1);
        let cancelled = Arc::new(AtomicBool::new(true));
        swarm.handle_command(SwarmCommand::DropPeer {
            node_id,
            cancelled,
            ack: Some(ack_tx),
        });
        assert!(shared.node_db.read().get(&node_id, true).is_some());
        assert!(matches!(
            ack_rx.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Disconnected)
        ));
    }

    #[tokio::test]
    async fn housekeeping_reserved_dials_do_not_consume_ordinary_outgoing_quota() {
        use crate::node_table::{NodeEndpoint, NodeEntry};
        use std::net::{IpAddr, Ipv4Addr};

        let (mut swarm, _, _, shared) = make_test_swarm(1, 0).await;
        shared
            .minimum_peer_protocol_version
            .write()
            .push(crate::ProtocolInfo {
                protocol: *b"cfx",
                version: crate::ProtocolVersion(1),
            });
        let res_id = NodeId::from_low_u64_be(201);
        let ord_id = NodeId::from_low_u64_be(202);
        shared.reserved_nodes.write().insert(res_id);
        {
            let mut db = shared.node_db.write();
            db.insert_trusted(NodeEntry {
                id: res_id,
                endpoint: NodeEndpoint {
                    address: SocketAddr::new(
                        IpAddr::V4(Ipv4Addr::new(10, 11, 0, 1)),
                        32323,
                    ),
                    udp_port: 32323,
                },
            });
            db.insert_trusted(NodeEntry {
                id: ord_id,
                endpoint: NodeEndpoint {
                    address: SocketAddr::new(
                        IpAddr::V4(Ipv4Addr::new(10, 11, 0, 2)),
                        32323,
                    ),
                    udp_port: 32323,
                },
            });
        }

        swarm.on_housekeeping();
        assert!(swarm.sessions.contains_node(&res_id));
        assert!(
            swarm.sessions.contains_node(&ord_id),
            "reserved dial must not consume ordinary max_outgoing_peers quota"
        );
    }

    #[tokio::test]
    async fn drop_peer_rejects_in_flight_inbound_handshake_but_allows_new_inbound() {
        use crate::node_table::{NodeEndpoint, NodeEntry};
        use std::net::{IpAddr, Ipv4Addr};

        let (mut swarm, _, _, shared) = make_test_swarm(2, 0).await;
        let dispatch = Arc::new(
            crate::runtime::DispatchPool::start(shared.clone()).unwrap(),
        );
        let _ = shared.dispatch.set(dispatch.clone());
        let peer_id = NodeId::from_low_u64_be(301);
        let addr1 =
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 12, 0, 1)), 32323);
        let addr2 =
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 12, 0, 2)), 32323);

        // Accept inbound 1 BEFORE DropPeer.
        let accept_seq_1 = shared.node_db.read().current_drop_seq();
        let (conn_1, _, _) =
            swarm.sessions.try_begin_inbound(addr1, accept_seq_1).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let laddr = listener.local_addr().unwrap();
        let (c1, s1) = tokio::join!(
            tokio::net::TcpStream::connect(laddr),
            listener.accept()
        );
        let _c1 = c1.unwrap();
        let (stream_1, _) = s1.unwrap();

        // Execute DropPeer while inbound 1 is still handshaking.
        shared.node_db.write().insert_trusted(NodeEntry {
            id: peer_id,
            endpoint: NodeEndpoint {
                address: addr1,
                udp_port: addr1.port(),
            },
        });
        let (ack_tx, _ack_rx) = std::sync::mpsc::sync_channel(1);
        swarm.handle_command(SwarmCommand::DropPeer {
            node_id: peer_id,
            cancelled: Arc::new(AtomicBool::new(false)),
            ack: Some(ack_tx),
        });

        // Inbound 1 finishes handshake and must be rejected because it predates DropPeer.
        swarm.on_pending_ready(PendingReadyInfo {
            conn_id: conn_1,
            stream: stream_1,
            read_buf: bytes::BytesMut::new(),
            remote_id: peer_id,
            remote_addr: addr1,
            originated: false,
            peer_protocols: vec![],
            peer_header_version: 0,
            node_entry: NodeEntry {
                id: peer_id,
                endpoint: NodeEndpoint {
                    address: addr1,
                    udp_port: addr1.port(),
                },
            },
            pos_public_key: None,
        });
        assert!(!swarm.sessions.contains_node(&peer_id));
        assert!(shared.node_db.read().get(&peer_id, false).is_none());

        // A genuinely new inbound accepted AFTER DropPeer must be admitted.
        let accept_seq_2 = shared.node_db.read().current_drop_seq();
        let (conn_2, _, _) =
            swarm.sessions.try_begin_inbound(addr2, accept_seq_2).unwrap();
        let (c2, s2) = tokio::join!(
            tokio::net::TcpStream::connect(laddr),
            listener.accept()
        );
        let _c2 = c2.unwrap();
        let (stream_2, _) = s2.unwrap();
        swarm.on_pending_ready(PendingReadyInfo {
            conn_id: conn_2,
            stream: stream_2,
            read_buf: bytes::BytesMut::new(),
            remote_id: peer_id,
            remote_addr: addr2,
            originated: false,
            peer_protocols: vec![],
            peer_header_version: 0,
            node_entry: NodeEntry {
                id: peer_id,
                endpoint: NodeEndpoint {
                    address: addr2,
                    udp_port: addr2.port(),
                },
            },
            pos_public_key: None,
        });
        assert!(accept_seq_2 > accept_seq_1);
        assert!(
            swarm.sessions.contains_node(&peer_id),
            "new inbound accepted after DropPeer must be admitted"
        );
        assert_eq!(
            swarm.sessions.get_active_by_node(&peer_id).map(|(pid, _)| pid),
            Some(conn_2)
        );
        if let Some((_, handle)) = swarm.sessions.get_active_by_node(&peer_id) {
            handle.trigger_disconnect(DisconnectReason::DisconnectRequested);
        }
        dispatch.shutdown();
    }

    #[tokio::test]
    async fn cancelled_unscoped_disconnect_skips_disconnect_and_penalty() {
        use std::net::{IpAddr, Ipv4Addr};
        let (mut swarm, _, _, shared) = make_test_swarm(1, 0).await;
        let node_id = NodeId::from_low_u64_be(111);
        let addr =
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 2)), 32323);
        let (handle, ..) = ActiveSessionHandle::new(
            77,
            SessionId::default(),
            node_id,
            addr,
            true,
            vec![],
            0,
        );
        shared.router.insert_if_live(handle.clone());
        swarm.sessions.insert_active(handle.clone());
        let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel(1);
        let cancelled = Arc::new(AtomicBool::new(true));
        swarm.handle_command(SwarmCommand::Disconnect {
            peer_id: None,
            node_id,
            drop_seq: None,
            superseded: None,
            op: Some(UpdateNodeOperation::Remove),
            reason: "timed out caller".into(),
            cancelled: Some(cancelled),
            ack: Some(ack_tx),
        });
        assert!(!handle.is_expired());
        assert!(shared.router.get_by_id(&node_id).is_some());
        assert!(!shared.node_db.write().evaluate_blacklisted(&node_id));
        assert!(matches!(
            ack_rx.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Disconnected)
        ));
    }

    #[tokio::test]
    async fn housekeeping_returns_early_when_handshake_budget_is_zero() {
        use crate::node_table::{NodeEndpoint, NodeEntry};
        let (mut swarm, _, _, shared) = make_test_swarm(2, 1).await;
        shared
            .minimum_peer_protocol_version
            .write()
            .push(crate::ProtocolInfo {
                protocol: *b"cfx",
                version: crate::ProtocolVersion(1),
            });
        let reserved_id = NodeId::from_low_u64_be(501);
        shared.reserved_nodes.write().insert(reserved_id);
        shared.node_db.write().insert_trusted(NodeEntry {
            id: reserved_id,
            endpoint: NodeEndpoint {
                address: "198.51.100.11:43501".parse().unwrap(),
                udp_port: 43501,
            },
        });
        let max_hs = shared.config.max_handshakes;
        for i in 0..max_hs {
            let addr: SocketAddr = format!("10.20.0.{}:32323", (i % 250) + 1)
                .parse()
                .unwrap();
            let _ = swarm.sessions.try_begin_outbound(
                NodeId::from_low_u64_be(1000 + i as u64),
                addr,
                false,
            );
        }
        assert_eq!(swarm.sessions.pending_count(), max_hs);
        let cursor_before = swarm.reserved_cursor;
        swarm.on_housekeeping();
        assert_eq!(swarm.reserved_cursor, cursor_before);
        assert!(!swarm.sessions.contains_node(&reserved_id));
    }

    #[tokio::test]
    async fn reserved_archive_sample_does_not_consume_ordinary_outgoing_quota() {
        use crate::node_table::{NodeEndpoint, NodeEntry};
        let (mut swarm, _, _, shared) = make_test_swarm(1, 1).await;
        shared
            .minimum_peer_protocol_version
            .write()
            .push(crate::ProtocolInfo {
                protocol: *b"cfx",
                version: crate::ProtocolVersion(1),
            });
        let reserved_archive = NodeId::from_low_u64_be(601);
        let ordinary_peer = NodeId::from_low_u64_be(602);
        let key: String = NODE_TAG_NODE_TYPE.into();
        let val: String = NODE_TAG_ARCHIVE.into();
        shared.reserved_nodes.write().insert(reserved_archive);
        {
            let mut db = shared.node_db.write();
            db.insert_trusted(NodeEntry {
                id: reserved_archive,
                endpoint: NodeEndpoint {
                    address: "198.51.100.1:43601".parse().unwrap(),
                    udp_port: 43601,
                },
            });
            db.set_tag(reserved_archive, &key, &val);
            db.insert_trusted(NodeEntry {
                id: ordinary_peer,
                endpoint: NodeEndpoint {
                    address: "203.0.113.2:43602".parse().unwrap(),
                    udp_port: 43602,
                },
            });
        }
        swarm.on_housekeeping();
        assert!(swarm.sessions.contains_node(&reserved_archive));
        assert!(swarm.sessions.contains_node(&ordinary_peer));
    }

    #[tokio::test]
    async fn provisional_archive_settled_failure_triggers_retry_backoff() {
        let (mut swarm, _, _, shared) = make_test_swarm(1, 1).await;
        let node_id = NodeId::from_low_u64_be(701);
        let addr: SocketAddr = "127.0.0.1:43701".parse().unwrap();
        let (handle, ..) = ActiveSessionHandle::new(
            701,
            SessionId::default(),
            node_id,
            addr,
            true,
            vec![],
            0,
        );
        shared.router.insert_if_live(handle.clone());
        swarm.sessions.insert_active(handle);
        swarm
            .sessions
            .mark_provisional_archive(701);
        swarm
            .sessions
            .on_connected_completed(701, tokio::time::Instant::now());

        swarm.handle_command(SwarmCommand::Disconnect {
            peer_id: Some(701),
            node_id,
            drop_seq: None,
            superseded: None,
            op: Some(UpdateNodeOperation::Failure),
            reason: "protocol error".into(),
            cancelled: None,
            ack: None,
        });
        assert!(!swarm.archive_retry_backoff.contains_key(&node_id));

        swarm.handle_event(SwarmEvent::SessionClosed {
            peer_id: 701,
            node_id,
            op: None,
            reason: "protocol error".into(),
        });
        assert!(
            swarm.archive_retry_backoff.contains_key(&node_id),
            "settled Failure on Disconnect must back off provisional archive on SessionClosed(None)"
        );
    }

    #[tokio::test]
    async fn pending_ordinary_dial_reserves_slot_against_archive_in_both_orders() {
        use crate::node_table::{NodeEndpoint, NodeEntry};
        let key: String = NODE_TAG_NODE_TYPE.into();
        let val_arch: String = NODE_TAG_ARCHIVE.into();

        for archive_first in [true, false] {
            let (mut swarm, _, _, shared) = make_test_swarm(2, 1).await;
            let dispatch = Arc::new(
                crate::runtime::DispatchPool::start(shared.clone()).unwrap(),
            );
            let _ = shared.dispatch.set(dispatch.clone());
            let live_ord = NodeId::from_low_u64_be(801);
            let pend_ord = NodeId::from_low_u64_be(802);
            let pend_arch = NodeId::from_low_u64_be(803);
            let addr_live: SocketAddr = "198.51.100.1:32323".parse().unwrap();
            let addr_ord: SocketAddr = "198.51.100.2:32323".parse().unwrap();
            let addr_arch: SocketAddr = "198.51.100.3:32323".parse().unwrap();

            let (h_live, ..) = ActiveSessionHandle::new(
                10,
                SessionId::default(),
                live_ord,
                addr_live,
                true,
                vec![],
                0,
            );
            swarm.sessions.insert_active(h_live.clone());
            shared.router.insert_if_live(h_live.clone());

            let (c_ord, ..) =
                swarm.sessions.try_begin_outbound(pend_ord, addr_ord, false).unwrap();
            let (c_arch, ..) =
                swarm.sessions.try_begin_outbound(pend_arch, addr_arch, true).unwrap();

            let listener =
                tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let laddr = listener.local_addr().unwrap();
            let make_ready = |conn_id, remote_id, remote_addr, stream| PendingReadyInfo {
                conn_id,
                stream,
                read_buf: bytes::BytesMut::new(),
                remote_id,
                remote_addr,
                originated: true,
                peer_protocols: vec![],
                peer_header_version: 0,
                node_entry: NodeEntry {
                    id: remote_id,
                    endpoint: NodeEndpoint {
                        address: remote_addr,
                        udp_port: remote_addr.port(),
                    },
                },
                pos_public_key: None,
            };
            let (c1, s1) = tokio::join!(
                tokio::net::TcpStream::connect(laddr),
                listener.accept()
            );
            let _c1 = c1.unwrap();
            let (stream1, _) = s1.unwrap();
            let (c2, s2) = tokio::join!(
                tokio::net::TcpStream::connect(laddr),
                listener.accept()
            );
            let _c2 = c2.unwrap();
            let (stream2, _) = s2.unwrap();

            if archive_first {
                swarm.on_pending_ready(make_ready(c_arch, pend_arch, addr_arch, stream1));
                swarm.on_pending_ready(make_ready(c_ord, pend_ord, addr_ord, stream2));
            } else {
                swarm.on_pending_ready(make_ready(c_ord, pend_ord, addr_ord, stream1));
                swarm.on_pending_ready(make_ready(c_arch, pend_arch, addr_arch, stream2));
            }

            assert!(swarm.sessions.contains_node(&pend_ord));
            assert!(swarm.sessions.contains_node(&pend_arch));
            let (_, arch_handle) =
                swarm.sessions.get_active_by_node(&pend_arch).unwrap();
            let (_, ord_handle) =
                swarm.sessions.get_active_by_node(&pend_ord).unwrap();
            let arch_sid = arch_handle.session_id.clone();

            swarm.handle_command(SwarmCommand::AddTag {
                node_id: pend_arch,
                session_id: Some(arch_sid),
                key: key.clone(),
                value: "full".into(),
            });
            assert!(!h_live.is_expired());
            assert!(!ord_handle.is_expired());
            assert!(
                arch_handle.is_expired(),
                "archive_first={}: full archive candidate must be dropped without affecting ordinary dial",
                archive_first
            );
            let _ = val_arch.len();
            dispatch.shutdown();
        }

        // Also cover AddTag("full") and AddTag("archive") arriving BETWEEN
        // archive PendingReady and ordinary PendingReady.
        for arch_tag in ["full", NODE_TAG_ARCHIVE] {
            let (mut swarm, _, _, shared) = make_test_swarm(2, 1).await;
            let dispatch = Arc::new(
                crate::runtime::DispatchPool::start(shared.clone()).unwrap(),
            );
            let _ = shared.dispatch.set(dispatch.clone());
            let live_ord = NodeId::from_low_u64_be(811);
            let pend_ord = NodeId::from_low_u64_be(812);
            let pend_arch = NodeId::from_low_u64_be(813);
            let addr_live: SocketAddr = "198.51.100.11:32323".parse().unwrap();
            let addr_ord: SocketAddr = "198.51.100.12:32323".parse().unwrap();
            let addr_arch: SocketAddr = "198.51.100.13:32323".parse().unwrap();

            let (h_live, ..) = ActiveSessionHandle::new(
                11,
                SessionId::default(),
                live_ord,
                addr_live,
                true,
                vec![],
                0,
            );
            swarm.sessions.insert_active(h_live.clone());
            shared.router.insert_if_live(h_live.clone());

            let (c_ord, ..) =
                swarm.sessions.try_begin_outbound(pend_ord, addr_ord, false).unwrap();
            let (c_arch, ..) =
                swarm.sessions.try_begin_outbound(pend_arch, addr_arch, true).unwrap();

            let listener =
                tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let laddr = listener.local_addr().unwrap();
            let (c1, s1) = tokio::join!(
                tokio::net::TcpStream::connect(laddr),
                listener.accept()
            );
            let _c1 = c1.unwrap();
            let (stream1, _) = s1.unwrap();
            let (c2, s2) = tokio::join!(
                tokio::net::TcpStream::connect(laddr),
                listener.accept()
            );
            let _c2 = c2.unwrap();
            let (stream2, _) = s2.unwrap();

            let make_ready = |conn_id, remote_id, remote_addr, stream| PendingReadyInfo {
                conn_id,
                stream,
                read_buf: bytes::BytesMut::new(),
                remote_id,
                remote_addr,
                originated: true,
                peer_protocols: vec![],
                peer_header_version: 0,
                node_entry: NodeEntry {
                    id: remote_id,
                    endpoint: NodeEndpoint {
                        address: remote_addr,
                        udp_port: remote_addr.port(),
                    },
                },
                pos_public_key: None,
            };

            swarm.on_pending_ready(make_ready(c_arch, pend_arch, addr_arch, stream1));
            let (_, arch_handle) =
                swarm.sessions.get_active_by_node(&pend_arch).unwrap();
            swarm.handle_command(SwarmCommand::AddTag {
                node_id: pend_arch,
                session_id: Some(arch_handle.session_id.clone()),
                key: key.clone(),
                value: arch_tag.into(),
            });

            if arch_tag == "full" {
                assert!(arch_handle.is_expired());
                assert!(!h_live.is_expired());
            } else {
                assert!(!arch_handle.is_expired());
                assert!(h_live.is_expired());
            }

            // Now the pending ordinary dial MUST still be admitted.
            swarm.on_pending_ready(make_ready(c_ord, pend_ord, addr_ord, stream2));
            let (_, ord_handle) =
                swarm.sessions.get_active_by_node(&pend_ord).unwrap();
            assert!(!ord_handle.is_expired());
            dispatch.shutdown();
        }
    }

    #[tokio::test]
    async fn spare_capacity_archive_dial_backs_off_if_closed_before_status() {
        use crate::node_table::{NodeEndpoint, NodeEntry};
        let (mut swarm, _, _, shared) = make_test_swarm(2, 1).await;
        let dispatch = Arc::new(
            crate::runtime::DispatchPool::start(shared.clone()).unwrap(),
        );
        let _ = shared.dispatch.set(dispatch.clone());
        let arch_id = NodeId::from_low_u64_be(850);
        let addr: SocketAddr = "198.51.100.50:32323".parse().unwrap();
        let (conn_id, ..) =
            swarm.sessions.try_begin_outbound(arch_id, addr, true).unwrap();
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let laddr = listener.local_addr().unwrap();
        let (c, s) = tokio::join!(
            tokio::net::TcpStream::connect(laddr),
            listener.accept()
        );
        let _c = c.unwrap();
        let (stream, _) = s.unwrap();
        swarm.on_pending_ready(PendingReadyInfo {
            conn_id,
            stream,
            read_buf: bytes::BytesMut::new(),
            remote_id: arch_id,
            remote_addr: addr,
            originated: true,
            peer_protocols: vec![],
            peer_header_version: 0,
            node_entry: NodeEntry {
                id: arch_id,
                endpoint: NodeEndpoint {
                    address: addr,
                    udp_port: addr.port(),
                },
            },
            pos_public_key: None,
        });
        swarm.handle_event(SwarmEvent::SessionClosed {
            peer_id: conn_id,
            node_id: arch_id,
            op: Some(UpdateNodeOperation::Failure),
            reason: "closed before status".into(),
        });
        assert!(swarm.archive_retry_backoff.contains_key(&arch_id));
        dispatch.shutdown();
    }

    #[tokio::test]
    async fn stale_inbound_pending_failed_after_drop_does_not_penalize_readded_node()
    {
        use crate::node_table::{NodeEndpoint, NodeEntry};
        let (mut swarm, _, _, shared) = make_test_swarm(1, 0).await;
        let node_id = NodeId::from_low_u64_be(860);
        let addr: SocketAddr = "198.51.100.60:32323".parse().unwrap();
        let accept_seq = shared.node_db.read().current_drop_seq();
        let (conn_id, ..) =
            swarm.sessions.try_begin_inbound(addr, accept_seq).unwrap();

        // Operator drops and re-adds the node before the old inbound times out.
        shared.node_db.write().remove_dropped(&node_id);
        shared.node_db.write().insert_trusted(NodeEntry {
            id: node_id,
            endpoint: NodeEndpoint {
                address: addr,
                udp_port: addr.port(),
            },
        });
        swarm.handle_event(SwarmEvent::PendingFailed {
            conn_id,
            remote_id: Some(node_id),
            originated: false,
            op: Some(UpdateNodeOperation::Failure),
        });
        assert!(
            shared
                .node_db
                .read()
                .get(&node_id, true)
                .unwrap()
                .last_contact
                .is_none(),
            "stale inbound failure must not penalize re-added node"
        );
    }

    #[tokio::test]
    async fn begin_shutdown_teardown_records_only_current_peer_id() {
        let (mut swarm, _, _, shared) = make_test_swarm(2, 0).await;
        let node_id = NodeId::from_low_u64_be(870);
        let addr: SocketAddr = "198.51.100.70:32323".parse().unwrap();
        let (old_h, ..) = ActiveSessionHandle::new(
            1,
            SessionId::default(),
            node_id,
            addr,
            true,
            vec![],
            0,
        );
        let (new_h, ..) = ActiveSessionHandle::new(
            2,
            SessionId::default(),
            node_id,
            addr,
            true,
            vec![],
            0,
        );
        swarm.sessions.insert_active(old_h.clone());
        swarm.sessions.detach_replaced_active(1);
        swarm.sessions.insert_active(new_h.clone());
        shared.router.insert_if_live(new_h.clone());

        swarm.begin_shutdown_teardown();
        assert!(old_h.is_expired());
        assert!(new_h.is_expired());
        assert_eq!(shared.router.lookup_shutdown_peer(&node_id), Some((2, 0)));
    }

    #[tokio::test]
    async fn unconfirmed_free_slot_archive_dial_counts_toward_quota_and_is_not_evictable()
    {
        use crate::node_table::{NodeEndpoint, NodeEntry};
        let (mut swarm, _, _, shared) = make_test_swarm(2, 1).await;
        let dispatch = Arc::new(
            crate::runtime::DispatchPool::start(shared.clone()).unwrap(),
        );
        let _ = shared.dispatch.set(dispatch.clone());
        let arch_id = NodeId::from_low_u64_be(880);
        let other_arch_id = NodeId::from_low_u64_be(881);
        let addr1: SocketAddr = "198.51.100.80:32323".parse().unwrap();
        let addr2: SocketAddr = "198.51.100.81:32323".parse().unwrap();

        let (conn_id, ..) =
            swarm.sessions.try_begin_outbound(arch_id, addr1, true).unwrap();
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let laddr = listener.local_addr().unwrap();
        let (c, s) = tokio::join!(
            tokio::net::TcpStream::connect(laddr),
            listener.accept()
        );
        let _c = c.unwrap();
        let (stream, _) = s.unwrap();
        swarm.on_pending_ready(PendingReadyInfo {
            conn_id,
            stream,
            read_buf: bytes::BytesMut::new(),
            remote_id: arch_id,
            remote_addr: addr1,
            originated: true,
            peer_protocols: vec![],
            peer_header_version: 0,
            node_entry: NodeEntry {
                id: arch_id,
                endpoint: NodeEndpoint {
                    address: addr1,
                    udp_port: addr1.port(),
                },
            },
            pos_public_key: None,
        });

        assert_eq!(
            swarm.sessions.unconfirmed_or_provisional_archive_egress_count(),
            1
        );
        assert_eq!(swarm.sessions.provisional_archive_egress_count(), 0);
        let reserved = HashSet::new();
        let key: String = NODE_TAG_NODE_TYPE.into();
        let val: String = NODE_TAG_ARCHIVE.into();
        assert_eq!(
            swarm
                .sessions
                .count_evictable_ordinary_egress(&reserved, &key, &val),
            0
        );
        assert!(!swarm.can_admit_provisional_archive());

        // Second archive node must not be sampled while first unconfirmed dial
        // occupies the sole archive slot.
        {
            let mut db = shared.node_db.write();
            db.insert_trusted(NodeEntry {
                id: other_arch_id,
                endpoint: NodeEndpoint {
                    address: addr2,
                    udp_port: addr2.port(),
                },
            });
            db.set_tag(other_arch_id, &key, &val);
        }
        assert!(swarm.sample_archive_nodes(&NodeId::from_low_u64_be(999)).is_empty());
        dispatch.shutdown();
    }

    #[tokio::test]
    async fn manual_drop_of_unconfirmed_archive_dial_and_late_close_do_not_trigger_backoff()
    {
        use crate::node_table::{NodeEndpoint, NodeEntry};
        let (mut swarm, _, _, shared) = make_test_swarm(2, 1).await;
        let dispatch = Arc::new(
            crate::runtime::DispatchPool::start(shared.clone()).unwrap(),
        );
        let _ = shared.dispatch.set(dispatch.clone());
        let arch_id = NodeId::from_low_u64_be(890);
        let addr: SocketAddr = "198.51.100.90:32323".parse().unwrap();

        let (conn_id, ..) =
            swarm.sessions.try_begin_outbound(arch_id, addr, true).unwrap();
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let laddr = listener.local_addr().unwrap();
        let (c, s) = tokio::join!(
            tokio::net::TcpStream::connect(laddr),
            listener.accept()
        );
        let _c = c.unwrap();
        let (stream, _) = s.unwrap();
        swarm.on_pending_ready(PendingReadyInfo {
            conn_id,
            stream,
            read_buf: bytes::BytesMut::new(),
            remote_id: arch_id,
            remote_addr: addr,
            originated: true,
            peer_protocols: vec![],
            peer_header_version: 0,
            node_entry: NodeEntry {
                id: arch_id,
                endpoint: NodeEndpoint {
                    address: addr,
                    udp_port: addr.port(),
                },
            },
            pos_public_key: None,
        });

        let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel(1);
        swarm.handle_command(SwarmCommand::DropPeer {
            node_id: arch_id,
            cancelled: Arc::new(AtomicBool::new(false)),
            ack: Some(ack_tx),
        });
        ack_rx.recv().unwrap();
        assert!(!swarm.archive_retry_backoff.contains_key(&arch_id));

        // Late SessionClosed from the dropped session must not reinstate backoff.
        swarm.handle_event(SwarmEvent::SessionClosed {
            peer_id: conn_id,
            node_id: arch_id,
            op: Some(UpdateNodeOperation::Failure),
            reason: "dropped".into(),
        });
        assert!(!swarm.archive_retry_backoff.contains_key(&arch_id));
        dispatch.shutdown();
    }

    #[tokio::test]
    async fn stale_scoped_remove_or_demotion_after_drop_peer_is_rejected_while_eof_penalty_applies()
    {
        use crate::node_table::{NodeEndpoint, NodeEntry};
        let (mut swarm, _, _, shared) = make_test_swarm(2, 0).await;
        let node_id = NodeId::from_low_u64_be(895);
        let addr: SocketAddr = "198.51.100.95:32323".parse().unwrap();

        let seq_before_drop = shared.node_db.read().current_drop_seq();
        let (h1, ..) = ActiveSessionHandle::new(
            1,
            SessionId::default(),
            node_id,
            addr,
            true,
            vec![],
            0,
        );
        h1.set_drop_seq(seq_before_drop);
        shared.node_db.write().insert_trusted(NodeEntry {
            id: node_id,
            endpoint: NodeEndpoint {
                address: addr,
                udp_port: addr.port(),
            },
        });
        swarm.sessions.insert_active(h1.clone());
        shared.router.insert_if_live(h1);

        // Manual drop followed by re-add.
        let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel(1);
        swarm.handle_command(SwarmCommand::DropPeer {
            node_id,
            cancelled: Arc::new(AtomicBool::new(false)),
            ack: Some(ack_tx),
        });
        ack_rx.recv().unwrap();
        swarm.handle_event(SwarmEvent::SessionClosed {
            peer_id: 1,
            node_id,
            op: None,
            reason: "peer dropped in manual".into(),
        });
        shared.node_db.write().insert_trusted(NodeEntry {
            id: node_id,
            endpoint: NodeEndpoint {
                address: addr,
                udp_port: addr.port(),
            },
        });

        // Late scoped Remove from pre-drop session must be ignored.
        swarm.handle_command(SwarmCommand::Disconnect {
            peer_id: Some(1),
            node_id,
            drop_seq: Some(seq_before_drop),
            superseded: None,
            op: Some(UpdateNodeOperation::Remove),
            reason: "stale callback remove".into(),
            cancelled: None,
            ack: None,
        });
        assert!(!shared.node_db.write().evaluate_blacklisted(&node_id));
        assert!(shared.node_db.read().get(&node_id, true).is_some());

        // Ordinary EOF (no manual drop) still honors late scoped Remove.
        let seq_after_readd = shared.node_db.read().current_drop_seq();
        swarm.handle_command(SwarmCommand::Disconnect {
            peer_id: Some(2),
            node_id,
            drop_seq: Some(seq_after_readd),
            superseded: None,
            op: Some(UpdateNodeOperation::Remove),
            reason: "late eof remove".into(),
            cancelled: None,
            ack: None,
        });
        assert!(shared.node_db.write().evaluate_blacklisted(&node_id));
    }

    #[tokio::test]
    async fn free_slot_and_reserved_unconfirmed_archive_dials_expire_and_release_archive_quota_without_dropping()
    {
        let (mut swarm, _cmd_tx, _shutdown_tx, shared) =
            make_test_swarm(4, 2).await;
        shared
            .minimum_peer_protocol_version
            .write()
            .push(crate::ProtocolInfo {
                protocol: *b"cfx",
                version: crate::ProtocolVersion(1),
            });
        let free_id = NodeId::random();
        let res_id = NodeId::random();
        shared.reserved_nodes.write().insert(res_id);
        let addr: SocketAddr = "198.51.100.41:32323".parse().unwrap();

        let (free_h, ..) = ActiveSessionHandle::new(
            1,
            SessionId::default(),
            free_id,
            addr,
            true,
            vec![],
            0,
        );
        let (res_h, ..) = ActiveSessionHandle::new(
            2,
            SessionId::default(),
            res_id,
            addr,
            true,
            vec![],
            0,
        );
        let old_now = tokio::time::Instant::now()
            - PROVISIONAL_ARCHIVE_CONFIRM_TIMEOUT
            - Duration::from_secs(1);
        swarm.sessions.insert_active(free_h.clone());
        swarm.sessions.mark_unconfirmed_archive_dial(1);
        swarm.sessions.on_connected_completed(1, old_now);
        swarm.sessions.insert_active(res_h.clone());
        swarm.sessions.mark_unconfirmed_archive_dial(2);
        swarm.sessions.on_connected_completed(2, old_now);
        assert_eq!(swarm.sessions.unconfirmed_or_provisional_archive_egress_count(), 2);

        swarm.on_housekeeping();
        assert_eq!(swarm.sessions.unconfirmed_or_provisional_archive_egress_count(), 0);
        assert!(!free_h.is_expired());
        assert!(!res_h.is_expired());
        assert!(swarm.archive_retry_backoff.contains_key(&free_id));
        assert!(!swarm.archive_retry_backoff.contains_key(&res_id));
    }

    #[tokio::test]
    async fn provisional_archive_timeout_respects_pending_ordinary_outbound_slot()
    {
        let (mut swarm, _cmd_tx, _shutdown_tx, shared) =
            make_test_swarm(2, 1).await;
        shared
            .minimum_peer_protocol_version
            .write()
            .push(crate::ProtocolInfo {
                protocol: *b"cfx",
                version: crate::ProtocolVersion(1),
            });
        let ord_live = NodeId::random();
        let ord_pending = NodeId::random();
        let arch_prov = NodeId::random();
        let addr: SocketAddr = "198.51.100.42:32323".parse().unwrap();

        let (ord_h, ..) = ActiveSessionHandle::new(
            1,
            SessionId::default(),
            ord_live,
            addr,
            true,
            vec![],
            0,
        );
        swarm.sessions.insert_active(ord_h);
        // Reserve one slot via pending ordinary outbound dial.
        let _ = swarm.sessions.try_begin_outbound(ord_pending, addr, false);

        let (arch_h, ..) = ActiveSessionHandle::new(
            2,
            SessionId::default(),
            arch_prov,
            addr,
            true,
            vec![],
            0,
        );
        let old_now = tokio::time::Instant::now()
            - PROVISIONAL_ARCHIVE_CONFIRM_TIMEOUT
            - Duration::from_secs(1);
        swarm.sessions.insert_active(arch_h.clone());
        swarm.sessions.mark_provisional_archive(2);
        swarm.sessions.on_connected_completed(2, old_now);

        swarm.on_housekeeping();
        assert!(
            arch_h.is_expired(),
            "timed-out provisional archive must yield to pending ordinary dial slot"
        );
    }

    #[tokio::test]
    async fn shutdown_replacement_detection_rejects_stale_callback_after_replacement_session_closed()
    {
        let (mut swarm, _cmd_tx, _shutdown_tx, shared) =
            make_test_swarm(4, 1).await;
        let node_id = NodeId::random();
        let addr: SocketAddr = "198.51.100.43:32323".parse().unwrap();
        shared.node_db.write().insert_trusted(crate::node_table::NodeEntry {
            id: node_id,
            endpoint: crate::node_table::NodeEndpoint {
                address: addr,
                udp_port: addr.port(),
            },
        });
        // Simulate begin_shutdown_teardown having recorded peer_id=2 as the
        // latest live peer, and peer_id=2's SessionClosed already drained.
        shared.router.record_shutdown_peer(node_id, 2, 0);

        // Stale callback from superseded peer_id=1 must be ignored.
        swarm.handle_command(SwarmCommand::Disconnect {
            peer_id: Some(1),
            node_id,
            drop_seq: Some(0),
            superseded: None,
            op: Some(UpdateNodeOperation::Remove),
            reason: "stale callback during shutdown".into(),
            cancelled: None,
            ack: None,
        });
        assert!(!shared.node_db.write().evaluate_blacklisted(&node_id));

        // Callback from current shutdown peer_id=2 still applies.
        swarm.handle_command(SwarmCommand::Disconnect {
            peer_id: Some(2),
            node_id,
            drop_seq: Some(0),
            superseded: None,
            op: Some(UpdateNodeOperation::Remove),
            reason: "current shutdown peer penalty".into(),
            cancelled: None,
            ack: None,
        });
        assert!(shared.node_db.write().evaluate_blacklisted(&node_id));
    }

    #[tokio::test]
    async fn replacement_closed_before_stale_callback_blocks_late_penalty_while_unreplaced_eof_still_penalizes()
    {
        let (mut swarm, _cmd_tx, _shutdown_tx, shared) =
            make_test_swarm(4, 1).await;
        let node_id = NodeId::random();
        let addr: SocketAddr = "198.51.100.44:32323".parse().unwrap();
        shared.node_db.write().insert_trusted(crate::node_table::NodeEntry {
            id: node_id,
            endpoint: crate::node_table::NodeEndpoint {
                address: addr,
                udp_port: addr.port(),
            },
        });

        let (h_a, _, _, _, _) = ActiveSessionHandle::new(
            1, SessionId::default(), node_id, addr, true, Vec::new(), 0,
        );
        let (h_b, _, _, _, _) = ActiveSessionHandle::new(
            2, SessionId::default(), node_id, addr, true, Vec::new(), 0,
        );
        let sup_a = h_a.superseded_flag();
        let sup_b = h_b.superseded_flag();

        // Simulate admitting A then replacing it with B.
        swarm.sessions.insert_active(h_a);
        swarm
            .last_admitted_superseded
            .insert(node_id, Arc::downgrade(&sup_a));
        swarm.sessions.insert_active(h_b);
        if let Some(prev) = swarm
            .last_admitted_superseded
            .insert(node_id, Arc::downgrade(&sup_b))
        {
            if let Some(f) = prev.upgrade() {
                f.store(true, Ordering::Release);
            }
        }
        // Close B during normal operation before A's callback executes.
        swarm.handle_event(SwarmEvent::SessionClosed {
            peer_id: 2,
            node_id,
            op: None,
            reason: "eof".into(),
        });
        assert!(swarm.sessions.get_active_by_node(&node_id).is_none());

        // Late penalty from superseded A must be ignored.
        swarm.handle_command(SwarmCommand::Disconnect {
            peer_id: Some(1),
            node_id,
            drop_seq: Some(0),
            superseded: Some(sup_a),
            op: Some(UpdateNodeOperation::Remove),
            reason: "late callback from A".into(),
            cancelled: None,
            ack: None,
        });
        assert!(!shared.node_db.write().evaluate_blacklisted(&node_id));

        // Late penalty from unreplaced B after EOF still applies.
        swarm.handle_command(SwarmCommand::Disconnect {
            peer_id: Some(2),
            node_id,
            drop_seq: Some(0),
            superseded: Some(sup_b),
            op: Some(UpdateNodeOperation::Remove),
            reason: "late callback from B".into(),
            cancelled: None,
            ack: None,
        });
        assert!(shared.node_db.write().evaluate_blacklisted(&node_id));
    }

    #[tokio::test]
    async fn shutdown_drain_applies_pending_session_closed_transport_failure() {
        let (mut swarm, _cmd_tx, shutdown_tx, shared) =
            make_test_swarm(4, 1).await;
        let node_id = NodeId::random();
        let addr: SocketAddr = "198.51.100.45:32323".parse().unwrap();
        shared.node_db.write().insert_with_conditional_promotion(
            crate::node_table::NodeEntry {
                id: node_id,
                endpoint: crate::node_table::NodeEndpoint {
                    address: addr,
                    udp_port: addr.port(),
                },
            },
        );
        let (handle, _, _, _, _) = ActiveSessionHandle::new(
            7, SessionId::default(), node_id, addr, true, Vec::new(), 0,
        );
        swarm.sessions.insert_active(handle);
        swarm.started = true;
        swarm
            .event_tx
            .send(SwarmEvent::SessionClosed {
                peer_id: 7,
                node_id,
                op: Some(UpdateNodeOperation::Failure),
                reason: "io error before shutdown".into(),
            })
            .unwrap();
        let _ = shutdown_tx.send(true);
        swarm.run().await;
        assert!(matches!(
            shared.node_db.read().get(&node_id, true).unwrap().last_contact,
            Some(crate::node_table::NodeContact::Failure(_))
        ));
    }

    #[tokio::test]
    async fn swarm_run_does_not_starve_events_under_sustained_command_backlog() {
        let (mut swarm, cmd_tx, shutdown_tx, shared) =
            make_test_swarm(4, 1).await;
        let node_id = NodeId::random();
        let addr: SocketAddr = "198.51.100.46:32323".parse().unwrap();
        let (handle, _, _, _, _) = ActiveSessionHandle::new(
            9, SessionId::default(), node_id, addr, true, Vec::new(), 0,
        );
        swarm.sessions.insert_active(handle.clone());
        shared.router.insert_if_live(handle);
        assert!(shared.router.get_by_id(&node_id).is_some());
        swarm.started = true;
        swarm
            .event_tx
            .send(SwarmEvent::SessionClosed {
                peer_id: 9,
                node_id,
                op: None,
                reason: "eof".into(),
            })
            .unwrap();
        for _ in 0..64 {
            let (tx, _rx) = std::sync::mpsc::sync_channel(1);
            cmd_tx
                .send(SwarmCommand::GetDetailedSessions {
                    node_id: None,
                    reply: tx,
                })
                .unwrap();
        }
        let flood_tx = cmd_tx.clone();
        let stop_flood = Arc::new(AtomicBool::new(false));
        let stop_t = stop_flood.clone();
        let flood_task = tokio::spawn(async move {
            while !stop_t.load(Ordering::Relaxed) {
                let (tx, _rx) = std::sync::mpsc::sync_channel(1);
                if flood_tx
                    .send(SwarmCommand::GetDetailedSessions {
                        node_id: None,
                        reply: tx,
                    })
                    .is_err()
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        });
        let run_task = tokio::spawn(async move { swarm.run().await });
        tokio::time::timeout(Duration::from_secs(2), async {
            while shared.router.get_by_id(&node_id).is_some() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("SessionClosed event must be processed despite command backlog");
        stop_flood.store(true, Ordering::Relaxed);
        let _ = shutdown_tx.send(true);
        let _ = flood_task.await;
        let _ = run_task.await;
    }

    #[tokio::test]
    async fn shutdown_drain_applies_pending_failed_even_with_zero_active_sessions()
    {
        let (mut swarm, _cmd_tx, shutdown_tx, shared) =
            make_test_swarm(4, 1).await;
        let node_id = NodeId::random();
        let addr: SocketAddr = "198.51.100.51:32323".parse().unwrap();
        shared.node_db.write().insert_with_conditional_promotion(
            crate::node_table::NodeEntry {
                id: node_id,
                endpoint: crate::node_table::NodeEndpoint {
                    address: addr,
                    udp_port: addr.port(),
                },
            },
        );
        let (conn_id, _, _) =
            swarm.sessions.try_begin_outbound(node_id, addr, false).unwrap();
        assert_eq!(swarm.sessions.active_count(), 0);
        assert_eq!(swarm.sessions.pending_count(), 1);
        swarm.started = true;
        swarm
            .event_tx
            .send(SwarmEvent::PendingFailed {
                conn_id,
                remote_id: Some(node_id),
                originated: true,
                op: Some(UpdateNodeOperation::Failure),
            })
            .unwrap();
        let _ = shutdown_tx.send(true);
        swarm.run().await;
        assert!(matches!(
            shared.node_db.read().get(&node_id, true).unwrap().last_contact,
            Some(crate::node_table::NodeContact::Failure(_))
        ));
    }

    #[tokio::test]
    async fn replaced_archive_dial_transport_failure_does_not_apply_archive_cooldown()
    {
        let (mut swarm, _, _, _) = make_test_swarm(4, 1).await;
        let node_id = NodeId::random();
        let addr: SocketAddr = "198.51.100.52:32323".parse().unwrap();
        let (old_h, _, _, _, _) = ActiveSessionHandle::new(
            1, SessionId::default(), node_id, addr, true, Vec::new(), 0,
        );
        swarm.sessions.insert_active(old_h);
        swarm.sessions.mark_unconfirmed_archive_dial(1);
        swarm.sessions.detach_replaced_active(1);
        swarm.handle_event(SwarmEvent::SessionClosed {
            peer_id: 1,
            node_id,
            op: Some(UpdateNodeOperation::Failure),
            reason: "late io failure after replacement".into(),
        });
        assert!(!swarm.archive_retry_backoff.contains_key(&node_id));
    }

    #[tokio::test]
    async fn provisional_archive_confirmation_window_waits_for_connected_callback()
    {
        let (mut swarm, _, _, shared) = make_test_swarm(1, 1).await;
        shared
            .minimum_peer_protocol_version
            .write()
            .push(crate::ProtocolInfo {
                protocol: *b"cfx",
                version: crate::ProtocolVersion(1),
            });
        let ord_id = NodeId::random();
        let ord_addr: SocketAddr = "198.51.100.52:32323".parse().unwrap();
        let (ord_h, _, _, _, _) = ActiveSessionHandle::new(
            1, SessionId::default(), ord_id, ord_addr, true, Vec::new(), 0,
        );
        let node_id = NodeId::random();
        let addr: SocketAddr = "198.51.100.53:32323".parse().unwrap();
        let (h, _, _, _, _) = ActiveSessionHandle::new(
            42, SessionId::default(), node_id, addr, true, Vec::new(), 0,
        );
        swarm.sessions.insert_active(ord_h.clone());
        swarm.sessions.insert_active(h.clone());
        swarm.sessions.mark_provisional_archive(42);
        // Before SessionConnectedCompleted, even an aggressive cutoff must not expire it.
        swarm.on_housekeeping();
        assert!(swarm
            .sessions
            .expired_unconfirmed_archive_egress(
                tokio::time::Instant::now() + Duration::from_secs(3600)
            )
            .is_empty());
        assert!(!h.is_expired());
        assert!(!ord_h.is_expired());

        // Once Connected finishes, the confirmation clock starts.
        let past = tokio::time::Instant::now()
            - PROVISIONAL_ARCHIVE_CONFIRM_TIMEOUT
            - Duration::from_secs(1);
        swarm.sessions.on_connected_completed(42, past);
        swarm.on_housekeeping();
        assert!(h.is_expired());
        assert!(!ord_h.is_expired());
    }

    #[tokio::test]
    async fn ordinary_sampling_skips_ip_quota_saturated_peers_to_backfill_egress_slot()
    {
        let (mut swarm, _, _, shared) = make_test_swarm(1, 0).await;
        shared
            .minimum_peer_protocol_version
            .write()
            .push(crate::ProtocolInfo {
                protocol: *b"cfx",
                version: crate::ProtocolVersion(1),
            });
        let ip_cfg =
            crate::ip::SessionIpLimitConfig::try_from("1,8,4,2".to_string())
                .unwrap();
        swarm.sessions = RuntimeSessionManager::new(
            *shared.keys.public(),
            16,
            8,
            &ip_cfg,
        );
        let busy_ip = "198.51.100.60:32323".parse::<SocketAddr>().unwrap();
        let free_ip = "203.0.113.61:32323".parse::<SocketAddr>().unwrap();
        let free_candidate = NodeId::random();

        // Saturate per-IP quota for busy_ip via a pending inbound session
        // without consuming an egress or pending-outbound slot.
        let _inbound = swarm.sessions.try_begin_inbound(busy_ip, 0).unwrap();
        assert!(!swarm.sessions.is_ip_allowed(&busy_ip.ip()));
        assert!(swarm.sessions.is_ip_allowed(&free_ip.ip()));

        let busy_candidates: Vec<NodeId> = (0..16)
            .map(|_| NodeId::random())
            .collect();
        {
            let mut db = shared.node_db.write();
            *db = NodeDatabase::new(None, 0);
            for id in &busy_candidates {
                db.insert_trusted(crate::node_table::NodeEntry {
                    id: *id,
                    endpoint: crate::node_table::NodeEndpoint {
                        address: busy_ip,
                        udp_port: busy_ip.port(),
                    },
                });
            }
            db.insert_trusted(crate::node_table::NodeEntry {
                id: free_candidate,
                endpoint: crate::node_table::NodeEndpoint {
                    address: free_ip,
                    udp_port: free_ip.port(),
                },
            });
        }

        swarm.on_housekeeping();
        assert_eq!(
            swarm.sessions.pending_outbound_count(),
            1,
            "sampler must skip IP-quota-saturated candidates and dial eligible peer"
        );
        assert!(swarm.sessions.contains_node(&free_candidate));
        for id in &busy_candidates {
            assert!(!swarm.sessions.contains_node(id));
        }
    }
}
