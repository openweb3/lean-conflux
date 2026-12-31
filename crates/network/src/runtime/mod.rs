// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

pub mod delay;
pub mod discovery_service;
pub mod dispatch;
pub mod nat;
pub mod session_active;
pub mod session_manager;
pub mod session_pending;
pub mod session_router;
pub mod swarm;

use crate::{
    keylib::{sign, Generator, KeyPair, Random},
    node_database::NodeDatabase,
    node_table::{Node, NodeEndpoint, NodeEntry, NodeId},
    parse_msg_id_leb128_2_bytes_at_most,
    runtime::{
        delay::DelayScheduler,
        dispatch::{DispatchPool, GeneralCallback},
        nat::{
            resolve_initial_public_endpoint, spawn_nat_mapping,
            NatCleanupTracker, NAT_CLEANUP_SHUTDOWN_TIMEOUT,
        },
        session_router::{OutboundFrame, SessionRouter},
        swarm::{SaveQueue, Swarm, SwarmCommand},
    },
    service::{
        load_key, save_key, ProtocolVersion, SessionDetails, DEFAULT_PORT,
    },
    throttling::ThrottleGuard,
    wire::{
        frame::ConfluxFrameCodec,
        packet::{SessionPacket, PACKET_USER},
    },
    DisconnectReason, Error, HandlerWorkType, NetworkConfiguration,
    NetworkContext as NetworkContextTrait, NetworkProtocolHandler, PeerInfo,
    ProtocolId, ProtocolInfo, SessionId, TimerToken, UpdateNodeOperation,
};
use cfx_util_macros::bail;
use diem_types::validator_config::{ConsensusPublicKey, ConsensusVRFPublicKey};
use keccak_hash::keccak;
use log::{debug, info, trace, warn};
use parking_lot::RwLock;
use priority_send_queue::SendQueuePriority;
use std::{
    collections::{HashMap, HashSet},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    path::Path,
    str::FromStr,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, OnceLock,
    },
    time::Duration,
};
use tokio::{
    runtime::{Builder as RuntimeBuilder, Handle, Runtime},
    sync::{mpsc, watch},
    time::MissedTickBehavior,
};

pub struct HandlerRegistration {
    pub id: u64,
    active: AtomicBool,
}

impl HandlerRegistration {
    pub fn new(id: u64) -> Self {
        Self {
            id,
            active: AtomicBool::new(true),
        }
    }

    #[inline]
    pub fn is_active(&self) -> bool { self.active.load(Ordering::Acquire) }

    #[inline]
    pub fn cancel(&self) { self.active.store(false, Ordering::Release); }
}

pub struct TokioSharedState {
    pub network_id: u64,
    pub keys: KeyPair,
    pub config: NetworkConfiguration,
    pub local_address: SocketAddr,
    pub public_endpoint: Arc<RwLock<NodeEndpoint>>,
    pub protocols: RwLock<Vec<ProtocolInfo>>,
    pub minimum_peer_protocol_version: RwLock<Vec<ProtocolInfo>>,
    pub handlers:
        RwLock<HashMap<ProtocolId, Arc<dyn NetworkProtocolHandler + Sync>>>,
    pub handler_regs: RwLock<HashMap<ProtocolId, Arc<HandlerRegistration>>>,
    pub next_handler_reg_id: AtomicU64,
    pub router: SessionRouter,
    pub node_db: Arc<RwLock<NodeDatabase>>,
    pub reserved_nodes: RwLock<HashSet<NodeId>>,
    pub pos_public_key: Option<(ConsensusPublicKey, ConsensusVRFPublicKey)>,
    pub delay: Option<DelayScheduler>,
    pub swarm_tx: mpsc::UnboundedSender<SwarmCommand>,
    pub dispatch: OnceLock<Arc<DispatchPool>>,
    pub rt_handle: Handle,
    pub shutdown_rx: watch::Receiver<bool>,
    pub nat_ready: watch::Receiver<bool>,
    pub receive_byte_budget: Arc<tokio::sync::Semaphore>,
}

pub struct TokioNetworkService {
    runtime: Option<Runtime>,
    shared: Arc<TokioSharedState>,
    dispatch: Arc<DispatchPool>,
    shutdown_tx: watch::Sender<bool>,
    swarm_done_rx: parking_lot::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    save_queue: SaveQueue,
    save_thread: parking_lot::Mutex<Option<std::thread::JoinHandle<()>>>,
    nat_cleanup: NatCleanupTracker,
}

impl TokioNetworkService {
    pub fn new(
        config: &NetworkConfiguration,
        pos_pub_keys: (ConsensusPublicKey, ConsensusVRFPublicKey),
    ) -> Result<Self, Error> {
        if config.is_consortium {
            return Err(Error::Msg(
                "consortium mode is not supported".into(),
            ));
        }
        if config.housekeeping_timeout.is_zero() {
            return Err(Error::Msg(
                "housekeeping_timeout must be non-zero".into(),
            ));
        }
        if config.node_table_timeout.is_zero() {
            return Err(Error::Msg(
                "node_table_timeout must be non-zero".into(),
            ));
        }
        if config.discovery_enabled {
            if config.discovery_round_timeout.is_zero() {
                return Err(Error::Msg(
                    "discovery_round_timeout must be non-zero".into(),
                ));
            }
            if config.fast_discovery_refresh_timeout.is_zero() {
                return Err(Error::Msg(
                    "fast_discovery_refresh_timeout must be non-zero".into(),
                ));
            }
            if config.discovery_refresh_timeout.is_zero() {
                return Err(Error::Msg(
                    "discovery_refresh_timeout must be non-zero".into(),
                ));
            }
        }

        let mut listen_address = match config.listen_address {
            None => SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::new(0, 0, 0, 0),
                DEFAULT_PORT,
            )),
            Some(addr) => addr,
        };

        let keys = if let Some(ref secret) = config.use_secret {
            KeyPair::from_secret(secret.clone())?
        } else {
            config
                .config_path
                .clone()
                .and_then(|ref p| load_key(Path::new(p)))
                .map_or_else(
                    || {
                        let key = Random
                            .generate()
                            .expect("Error generating random key pair");
                        if let Some(ref path) = config.config_path {
                            save_key(Path::new(path), key.secret());
                        }
                        key
                    },
                    |s| {
                        KeyPair::from_secret(s)
                            .expect("Error creating node secret key")
                    },
                )
        };

        info!("Self pos public key (Tokio): {:?}", pos_pub_keys);
        info!("Self node id (Tokio): {:?}", *keys.public());

        // Bind std sockets first so errors propagate synchronously from
        // `initialize()`.
        let std_tcp = std::net::TcpListener::bind(listen_address)?;
        std_tcp.set_nonblocking(true)?;
        listen_address = SocketAddr::new(
            listen_address.ip(),
            std_tcp.local_addr()?.port(),
        );
        debug!("Tokio backend listening at {:?}", listen_address);

        let requested_udp_port =
            config.udp_port.unwrap_or_else(|| listen_address.port());
        let mut udp_addr = listen_address;
        udp_addr.set_port(requested_udp_port);
        let std_udp = std::net::UdpSocket::bind(udp_addr)?;
        std_udp.set_nonblocking(true)?;
        let udp_port = std_udp.local_addr()?.port();
        let local_endpoint = NodeEndpoint {
            address: listen_address,
            udp_port,
        };

        let initial_public =
            resolve_initial_public_endpoint(config, &local_endpoint);
        let public_endpoint = Arc::new(RwLock::new(initial_public));

        let worker_threads = std::thread::available_parallelism()
            .map(|n| n.get().clamp(2, 8))
            .unwrap_or(2);
        let mut runtime = RuntimeInitGuard::new(
            RuntimeBuilder::new_multi_thread()
                .worker_threads(worker_threads)
                .thread_name("p2p-io")
                .enable_all()
                .build()?,
        );
        let rt_handle = runtime.handle().clone();

        let (tcp_listener, udp_socket) = {
            let _enter = rt_handle.enter();
            let tcp = tokio::net::TcpListener::from_std(std_tcp)?;
            let udp = tokio::net::UdpSocket::from_std(std_udp)?;
            (tcp, udp)
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (swarm_tx, swarm_rx) = mpsc::unbounded_channel();

        let delay = if config.test_mode {
            Some(DelayScheduler::spawn(&rt_handle, shutdown_rx.clone()))
        } else {
            None
        };

        let node_db = Arc::new(RwLock::new(NodeDatabase::new(
            config.config_path.clone(),
            config.subnet_quota,
        )));

        let mut reserved_nodes = HashSet::new();
        for n in &config.boot_nodes {
            match Node::from_str(n) {
                Ok(node) => {
                    node_db.write().insert_trusted(NodeEntry {
                        id: node.id,
                        endpoint: node.endpoint,
                    });
                }
                Err(e) => debug!("Could not add boot node {}: {:?}", n, e),
            }
        }
        for n in &config.reserved_nodes {
            match Node::from_str(n) {
                Ok(node) => {
                    node_db.write().insert_trusted(NodeEntry {
                        id: node.id,
                        endpoint: node.endpoint,
                    });
                    reserved_nodes.insert(node.id);
                }
                Err(e) => debug!("Could not add reserved node {}: {:?}", n, e),
            }
        }

        let (nat_ready, nat_cleanup) = spawn_nat_mapping(
            &rt_handle,
            config,
            local_endpoint,
            public_endpoint.clone(),
            shutdown_rx.clone(),
        );
        runtime.set_nat_cleanup(nat_cleanup.clone());

        let shared = Arc::new(TokioSharedState {
            network_id: config.id,
            keys,
            config: config.clone(),
            local_address: listen_address,
            public_endpoint,
            protocols: RwLock::new(Vec::new()),
            minimum_peer_protocol_version: RwLock::new(Vec::new()),
            handlers: RwLock::new(HashMap::new()),
            handler_regs: RwLock::new(HashMap::new()),
            next_handler_reg_id: AtomicU64::new(1),
            router: SessionRouter::new(),
            node_db,
            reserved_nodes: RwLock::new(reserved_nodes),
            pos_public_key: Some(pos_pub_keys),
            delay,
            swarm_tx,
            dispatch: OnceLock::new(),
            rt_handle: rt_handle.clone(),
            shutdown_rx: shutdown_rx.clone(),
            nat_ready,
            receive_byte_budget: Arc::new(tokio::sync::Semaphore::new(
                session_active::AGGREGATE_RECEIVE_BYTE_BUDGET,
            )),
        });

        let dispatch = match DispatchPool::start(shared.clone()) {
            Ok(pool) => Arc::new(pool),
            Err(e) => {
                let _ = shutdown_tx.send(true);
                return Err(Error::Io(e));
            }
        };
        let _ = shared.dispatch.set(dispatch.clone());

        let (save_queue, save_thread) = match SaveQueue::spawn() {
            Ok(pair) => pair,
            Err(e) => {
                let _ = shutdown_tx.send(true);
                dispatch.shutdown();
                return Err(Error::Io(e));
            }
        };

        // Runtime-owned NodeDatabase disables synchronous drop saves so
        // dropping `Arc<TokioSharedState>` never blocks async threads or spawns
        // untracked detached threads; Swarm flushes via the dedicated save thread.
        shared.node_db.write().set_save_on_drop(false);
        let swarm = Swarm::new(
            shared.clone(),
            tcp_listener,
            udp_socket,
            swarm_rx,
            shutdown_rx,
            save_queue.clone(),
        );
        let (swarm_done_tx, swarm_done_rx) = std::sync::mpsc::sync_channel(0);
        rt_handle.spawn(async move {
            swarm.run().await;
            drop(swarm_done_tx);
        });

        Ok(Self {
            runtime: Some(runtime.into_inner()),
            shared,
            dispatch,
            shutdown_tx,
            swarm_done_rx: parking_lot::Mutex::new(Some(swarm_done_rx)),
            save_queue,
            save_thread: parking_lot::Mutex::new(Some(save_thread)),
            nat_cleanup,
        })
    }

    pub fn start(&self) {
        let _ = self.shared.swarm_tx.send(SwarmCommand::Start);
    }

    pub fn add_peer(&self, node: NodeEntry) -> Result<(), Error> {
        self.shared.node_db.write().insert_trusted(node);
        Ok(())
    }

    pub fn drop_peer(&self, node: NodeEntry) -> Result<(), Error> {
        let cancelled = Arc::new(AtomicBool::new(false));
        let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel(1);
        if self
            .shared
            .swarm_tx
            .send(SwarmCommand::DropPeer {
                node_id: node.id,
                cancelled: cancelled.clone(),
                ack: Some(ack_tx),
            })
            .is_err()
        {
            self.shared.node_db.write().remove(&node.id);
            return Err(Error::Expired);
        }
        match ack_rx.recv_timeout(Duration::from_secs(2)) {
            Ok(()) => Ok(()),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                Err(Error::Expired)
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                // `cancelled.swap(true)` returns `true` only when the swarm
                // already claimed this command and started executing the drop
                // (it intentionally leaves `ack` unsent when it sees `true`
                // and skips the command). Wait briefly for that in-flight drop.
                if !cancelled.swap(true, Ordering::AcqRel) {
                    return Err(Error::Msg(
                        "drop_peer timed out waiting for swarm".into(),
                    ));
                }
                match ack_rx.recv_timeout(Duration::from_secs(2)) {
                    Ok(()) => Ok(()),
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                        Err(Error::Expired)
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                        Err(Error::Msg(
                            "drop_peer timed out waiting for swarm".into(),
                        ))
                    }
                }
            }
        }
    }

    pub fn local_addr(&self) -> SocketAddr { self.shared.local_address }

    pub fn register_protocol(
        &self, handler: Arc<dyn NetworkProtocolHandler + Sync>,
        protocol: ProtocolId, version: ProtocolVersion,
    ) -> Result<(), Error> {
        // Atomically reserve the protocol registration before publishing the
        // handler so concurrent duplicate registrations return an error instead
        // of panicking or racing, while keeping `protocols` hidden from HELLO
        // until init succeeds.
        let reg_id = self
            .shared
            .next_handler_reg_id
            .fetch_add(1, Ordering::Relaxed);
        let reg = Arc::new(HandlerRegistration::new(reg_id));
        {
            let mut regs = self.shared.handler_regs.write();
            if regs.contains_key(&protocol) {
                return Err(Error::Msg(format!(
                    "protocol {:?} is already registered",
                    protocol
                )));
            }
            regs.insert(protocol, reg.clone());
            self.shared
                .handlers
                .write()
                .insert(protocol, handler.clone());
        }

        let rollback = || {
            reg.cancel();
            self.shared.handlers.write().remove(&protocol);
            self.shared.handler_regs.write().remove(&protocol);
        };

        let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel(1);
        if !self.dispatch.send_general(GeneralCallback::Initialize {
            protocol,
            handler: handler.clone(),
            reg: reg.clone(),
            ack: ack_tx,
        }) {
            rollback();
            return Err(Error::Expired);
        }
        let min_version = match ack_rx.recv_timeout(Duration::from_secs(30)) {
            Ok(Ok(v)) => v,
            Ok(Err(msg)) => {
                rollback();
                return Err(Error::Msg(format!(
                    "protocol register error: {}",
                    msg
                )));
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                rollback();
                return Err(Error::Msg(
                    "protocol register error: initialize worker exited".into(),
                ));
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                rollback();
                return Err(Error::Msg(
                    "protocol register error: initialize timed out".into(),
                ));
            }
        };

        {
            let mut protocols = self.shared.protocols.write();
            if protocols.iter().any(|existing| existing.protocol == protocol) {
                drop(protocols);
                rollback();
                return Err(Error::Msg(format!(
                    "protocol {:?} is already registered",
                    protocol
                )));
            }
            protocols.push(ProtocolInfo { protocol, version });
            self.shared
                .minimum_peer_protocol_version
                .write()
                .push(ProtocolInfo {
                    protocol,
                    version: min_version,
                });
        }
        info!("Protocol {:?} version {:?} registered (Tokio).", protocol, version);
        Ok(())
    }

    pub fn make_context(
        &self, handler: Arc<dyn NetworkProtocolHandler + Sync>,
        protocol: ProtocolId,
    ) -> TokioNetworkContext<'_> {
        TokioNetworkContext::new(
            &self.shared,
            handler,
            protocol,
            None,
            None,
            None,
            None,
        )
    }

    pub fn get_peer_info(&self) -> Vec<PeerInfo> {
        self.shared
            .router
            .all()
            .into_iter()
            .filter(|h| !h.is_expired())
            .map(|h| h.peer_info())
            .collect()
    }

    pub fn sign_challenge(&self, challenge: Vec<u8>) -> Result<Vec<u8>, Error> {
        let hash = keccak(challenge);
        let signature = match sign(self.shared.keys.secret(), &hash) {
            Ok(s) => s,
            Err(e) => {
                warn!("Error signing challenge");
                return Err(Error::from(e));
            }
        };
        Ok(signature[..].to_owned())
    }

    pub fn net_key_pair(&self) -> KeyPair { self.shared.keys.clone() }

    pub fn pos_public_key(&self) -> Option<ConsensusPublicKey> {
        self.shared.pos_public_key.as_ref().map(|k| k.0.clone())
    }

    pub fn add_latency(
        &self, id: NodeId, latency_ms: f64,
    ) -> Result<(), Error> {
        match self.shared.delay {
            Some(ref delay) => delay.set_latency(id, latency_ms),
            None => Err(
                "conflux not in test mode, and does not support add_latency"
                    .into(),
            ),
        }
    }

    pub fn get_node(&self, id: &NodeId) -> Option<(bool, Node)> {
        let node_db = self.shared.node_db.read();
        let (trusted, node) = node_db.get_with_trusty(id)?;
        Some((trusted, node.clone()))
    }

    pub fn get_detailed_sessions(
        &self, node_id: Option<NodeId>,
    ) -> Option<Vec<SessionDetails>> {
        let (reply_tx, reply_rx) = std::sync::mpsc::sync_channel(1);
        let details = if self
            .shared
            .swarm_tx
            .send(SwarmCommand::GetDetailedSessions {
                node_id,
                reply: reply_tx,
            })
            .is_ok()
        {
            match reply_rx.recv_timeout(Duration::from_secs(1)) {
                Ok(snapshot) => snapshot,
                Err(_) => self.router_session_details(node_id),
            }
        } else {
            self.router_session_details(node_id)
        };

        if node_id.is_some() && details.is_empty() {
            None
        } else {
            Some(details)
        }
    }

    fn router_session_details(
        &self, node_id: Option<NodeId>,
    ) -> Vec<SessionDetails> {
        match node_id {
            None => self
                .shared
                .router
                .all()
                .into_iter()
                .map(|h| h.details())
                .collect(),
            Some(id) => self
                .shared
                .router
                .get_by_id(&id)
                .map(|h| vec![h.details()])
                .unwrap_or_default(),
        }
    }

    pub fn disconnect_node(
        &self, id: &NodeId, op: Option<UpdateNodeOperation>,
    ) -> bool {
        let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel(1);
        if let Some(handle) = self.shared.router.remove_by_id(id) {
            if handle.mark_expired() {
                if self
                    .shared
                    .swarm_tx
                    .send(SwarmCommand::Disconnect {
                        peer_id: Some(handle.peer_id),
                        node_id: *id,
                        drop_seq: Some(handle.drop_seq()),
                        superseded: Some(handle.superseded_flag()),
                        op,
                        reason: "disconnect requested".into(),
                        cancelled: None,
                        ack: Some(ack_tx),
                    })
                    .is_ok()
                {
                    let _ = ack_rx.recv_timeout(Duration::from_secs(2));
                } else {
                    handle.trigger_disconnect(DisconnectReason::Custom(
                        "disconnect requested".into(),
                    ));
                }
                true
            } else {
                false
            }
        } else {
            let cancelled = Arc::new(AtomicBool::new(false));
            if self
                .shared
                .swarm_tx
                .send(SwarmCommand::Disconnect {
                    peer_id: None,
                    node_id: *id,
                    drop_seq: None,
                    superseded: None,
                    op,
                    reason: "disconnect requested".into(),
                    cancelled: Some(cancelled.clone()),
                    ack: Some(ack_tx),
                })
                .is_ok()
            {
                // Cover sessions admitted by Swarm whose `SessionCallback::Connected`
                // has not yet published the handle into `shared.router`.
                match ack_rx.recv_timeout(Duration::from_secs(2)) {
                    Ok(disconnected) => disconnected,
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                        false
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                        if !cancelled.swap(true, Ordering::AcqRel) {
                            return false;
                        }
                        ack_rx
                            .recv_timeout(Duration::from_secs(2))
                            .unwrap_or(false)
                    }
                }
            } else {
                false
            }
        }
    }

    pub fn save_node_db(&self) {
        let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel(0);
        if self
            .shared
            .swarm_tx
            .send(SwarmCommand::SaveNodeDb { ack: ack_tx })
            .is_ok()
        {
            if ack_rx.recv().is_ok() {
                return;
            }
        }
        self.shared.node_db.write().save();
    }
}

struct RuntimeInitGuard {
    rt: Option<Runtime>,
    nat_cleanup: Option<NatCleanupTracker>,
}

impl RuntimeInitGuard {
    fn new(rt: Runtime) -> Self {
        Self {
            rt: Some(rt),
            nat_cleanup: None,
        }
    }

    fn set_nat_cleanup(&mut self, tracker: NatCleanupTracker) {
        self.nat_cleanup = Some(tracker);
    }

    fn handle(&self) -> &tokio::runtime::Handle {
        self.rt.as_ref().expect("runtime present during init").handle()
    }

    fn into_inner(mut self) -> Runtime {
        self.nat_cleanup = None;
        self.rt.take().expect("runtime present during init")
    }
}

impl Drop for RuntimeInitGuard {
    fn drop(&mut self) {
        if let Some(rt) = self.rt.take() {
            if tokio::runtime::Handle::try_current().is_ok() {
                rt.shutdown_background();
            } else {
                rt.shutdown_timeout(Duration::from_secs(2));
                if let Some(tracker) = self.nat_cleanup.take() {
                    let _ = tracker.wait_timeout(NAT_CLEANUP_SHUTDOWN_TIMEOUT);
                }
            }
        }
    }
}

pub(crate) const SWARM_SESSION_DRAIN_TIMEOUT: Duration =
    Duration::from_millis(1200);
pub(crate) const SWARM_DISPATCH_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
// Shared shutdown budget covering Swarm session teardown + dispatch drain +
// final snapshot enqueue margin.
pub(crate) const SWARM_SHUTDOWN_WAIT_TIMEOUT: Duration =
    Duration::from_millis(6700);

struct ShutdownHandoff {
    rt: Runtime,
    swarm_done_rx: Option<std::sync::mpsc::Receiver<()>>,
    dispatch: Arc<DispatchPool>,
    save_queue: SaveQueue,
    save_thread: Option<std::thread::JoinHandle<()>>,
    shared: Arc<TokioSharedState>,
    nat_cleanup: NatCleanupTracker,
}

fn finish_saves(
    save_queue: SaveQueue, save_thread: Option<std::thread::JoinHandle<()>>,
    shared: Arc<TokioSharedState>,
) {
    if !save_queue.is_closed() {
        let final_snapshots = shared.node_db.write().prepare_save();
        if !final_snapshots.is_empty() {
            save_queue.enqueue(final_snapshots, None);
        }
        save_queue.close();
    }
    if let Some(handle) = save_thread {
        let _ = handle.join();
    }
}

fn shutdown_runtime_fallback(in_tokio: bool, handoff: ShutdownHandoff) {
    if in_tokio {
        handoff.rt.shutdown_background();
    } else {
        if let Some(rx) = handoff.swarm_done_rx {
            let _ = rx.recv_timeout(SWARM_SHUTDOWN_WAIT_TIMEOUT);
        }
        handoff.rt.shutdown_timeout(Duration::from_secs(2));
        let _ = handoff.nat_cleanup.wait_timeout(NAT_CLEANUP_SHUTDOWN_TIMEOUT);
    }
    handoff.dispatch.shutdown();
    finish_saves(handoff.save_queue, handoff.save_thread, handoff.shared);
}

fn handoff_runtime_or_fallback(
    in_tokio: bool, tx: std::sync::mpsc::SyncSender<ShutdownHandoff>,
    handoff: ShutdownHandoff,
) {
    if let Err(std::sync::mpsc::SendError(handoff)) = tx.send(handoff) {
        warn!(
            "p2p-rt-shutdown thread exited before receiving runtime; falling back to inline shutdown"
        );
        shutdown_runtime_fallback(in_tokio, handoff);
    }
}

impl Drop for TokioNetworkService {
    fn drop(&mut self) {
        let _ = self.shared.swarm_tx.send(SwarmCommand::Shutdown);
        let _ = self.shutdown_tx.send(true);
        let swarm_done_rx = self.swarm_done_rx.lock().take();
        let save_queue = self.save_queue.clone();
        let save_thread = self.save_thread.lock().take();
        let shared = self.shared.clone();
        let nat_cleanup = self.nat_cleanup.clone();

        if let Some(rt) = self.runtime.take() {
            let in_tokio = tokio::runtime::Handle::try_current().is_ok();
            let in_pool = self.dispatch.is_pool_thread();
            if in_tokio || in_pool {
                // Dropping a Tokio Runtime from inside another Tokio runtime
                // or from a DispatchPool worker thread panics / deadlocks.
                // Hand off shutdown to a dedicated OS thread, passing `rt` via
                // a channel so a spawn or send failure never drops `rt` on the
                // caller thread.
                let handoff = ShutdownHandoff {
                    rt,
                    swarm_done_rx,
                    dispatch: self.dispatch.clone(),
                    save_queue,
                    save_thread,
                    shared,
                    nat_cleanup,
                };
                let (handoff_tx, handoff_rx) =
                    std::sync::mpsc::sync_channel::<ShutdownHandoff>(1);
                match std::thread::Builder::new()
                    .name("p2p-rt-shutdown".into())
                    .spawn(move || {
                        let Ok(handoff) = handoff_rx.recv() else {
                            return;
                        };
                        if let Some(rx) = handoff.swarm_done_rx {
                            let _ = rx.recv_timeout(SWARM_SHUTDOWN_WAIT_TIMEOUT);
                        }
                        handoff.rt.shutdown_timeout(Duration::from_secs(2));
                        let _ = handoff
                            .nat_cleanup
                            .wait_timeout(NAT_CLEANUP_SHUTDOWN_TIMEOUT);
                        handoff.dispatch.shutdown();
                        finish_saves(
                            handoff.save_queue,
                            handoff.save_thread,
                            handoff.shared,
                        );
                    }) {
                    Ok(_) => {
                        handoff_runtime_or_fallback(
                            in_tokio, handoff_tx, handoff,
                        );
                        return;
                    }
                    Err(e) => {
                        warn!(
                            "Failed to spawn p2p-rt-shutdown thread ({:?}); falling back to inline shutdown",
                            e
                        );
                        shutdown_runtime_fallback(in_tokio, handoff);
                        return;
                    }
                }
            }
            if let Some(rx) = swarm_done_rx {
                let _ = rx.recv_timeout(SWARM_SHUTDOWN_WAIT_TIMEOUT);
            }
            rt.shutdown_timeout(Duration::from_secs(2));
            let _ = nat_cleanup.wait_timeout(NAT_CLEANUP_SHUTDOWN_TIMEOUT);
        } else if let Some(rx) = swarm_done_rx {
            let _ = rx.recv_timeout(SWARM_SHUTDOWN_WAIT_TIMEOUT);
            let _ = nat_cleanup.wait_timeout(NAT_CLEANUP_SHUTDOWN_TIMEOUT);
        }
        self.dispatch.shutdown();
        finish_saves(save_queue, save_thread, shared);
    }
}

pub struct TokioNetworkContext<'a> {
    shared: &'a Arc<TokioSharedState>,
    handler: Arc<dyn NetworkProtocolHandler + Sync>,
    protocol: ProtocolId,
    min_supported_version: ProtocolVersion,
    session_id: Option<&'a SessionId>,
    callback_node_id: Option<NodeId>,
    callback_peer_id: Option<usize>,
    callback_drop_seq: Option<u64>,
    callback_superseded: Option<Arc<AtomicBool>>,
    registration: Option<Arc<HandlerRegistration>>,
}

impl<'a> TokioNetworkContext<'a> {
    pub fn new(
        shared: &'a Arc<TokioSharedState>,
        handler: Arc<dyn NetworkProtocolHandler + Sync>, protocol: ProtocolId,
        session_id: Option<&'a SessionId>, callback_node_id: Option<NodeId>,
        callback_peer_id: Option<usize>, callback_drop_seq: Option<u64>,
    ) -> Self {
        Self::new_with_registration(
            shared,
            handler,
            protocol,
            session_id,
            callback_node_id,
            callback_peer_id,
            callback_drop_seq,
            None,
        )
    }

    pub fn new_with_superseded(
        shared: &'a Arc<TokioSharedState>,
        handler: Arc<dyn NetworkProtocolHandler + Sync>, protocol: ProtocolId,
        session_id: Option<&'a SessionId>, callback_node_id: Option<NodeId>,
        callback_peer_id: Option<usize>, callback_drop_seq: Option<u64>,
        callback_superseded: Option<Arc<AtomicBool>>,
    ) -> Self {
        let mut ctx = Self::new_with_registration(
            shared,
            handler,
            protocol,
            session_id,
            callback_node_id,
            callback_peer_id,
            callback_drop_seq,
            None,
        );
        ctx.callback_superseded = callback_superseded;
        ctx
    }

    pub fn new_with_registration(
        shared: &'a Arc<TokioSharedState>,
        handler: Arc<dyn NetworkProtocolHandler + Sync>, protocol: ProtocolId,
        session_id: Option<&'a SessionId>, callback_node_id: Option<NodeId>,
        callback_peer_id: Option<usize>, callback_drop_seq: Option<u64>,
        registration: Option<Arc<HandlerRegistration>>,
    ) -> Self {
        let min_supported_version = handler.minimum_supported_version();
        Self {
            shared,
            handler,
            protocol,
            min_supported_version,
            session_id,
            callback_node_id,
            callback_peer_id,
            callback_drop_seq,
            callback_superseded: None,
            registration,
        }
    }

    fn resolve_session_handle(
        &self, node_id: &NodeId,
    ) -> Option<Arc<crate::runtime::session_router::ActiveSessionHandle>> {
        let handle = self.shared.router.get_by_id(node_id)?;
        if let (Some(cb_node), Some(cb_sid)) =
            (self.callback_node_id, self.session_id)
        {
            if cb_node == *node_id
                && (handle.is_expired() || &handle.session_id != cb_sid)
            {
                return None;
            }
        }
        Some(handle)
    }

    pub fn protocol_handler(&self) -> &dyn NetworkProtocolHandler {
        &*self.handler
    }
}

impl<'a> NetworkContextTrait for TokioNetworkContext<'a> {
    fn get_protocol(&self) -> ProtocolId { self.protocol }

    fn session_id(&self) -> Option<&SessionId> { self.session_id }

    fn is_current_session(&self, node_id: &NodeId) -> bool {
        self.session_id
            .is_some_and(|id| self.shared.router.get_by_session(node_id, id).is_ok())
    }

    fn get_peer_connection_origin(&self, node_id: &NodeId) -> Option<bool> {
        self.resolve_session_handle(node_id).map(|h| h.originated)
    }

    fn send(
        &self, node_id: &NodeId, expected: Option<&SessionId>, msg: Vec<u8>,
        min_protocol_version: ProtocolVersion,
        version_valid_till: ProtocolVersion, priority: SendQueuePriority,
    ) -> Result<(), Error> {
        if version_valid_till < self.min_supported_version {
            bail!(Error::SendUnsupportedMessage {
                protocol: self.protocol,
                msg_id: parse_msg_id_leb128_2_bytes_at_most(&mut &*msg)
                    .expect("locally encoded message must contain a valid leb128 msg id"),
                peer_protocol_version: None,
                min_supported_version: Some(self.min_supported_version),
            });
        }

        if expected.is_none() && *node_id == *self.shared.keys.public() {
            if !self.handler.try_send_local_message(self, msg) {
                bail!(Error::Throttling(crate::ThrottlingReason::QueueFull));
            }
            return Ok(());
        }

        let handle = match expected {
            Some(id) => Some(self.shared.router.get_by_session(node_id, id)?),
            None if self.callback_node_id == Some(*node_id) => {
                match self.session_id {
                    Some(cb_sid) => Some(
                        self.shared.router.get_by_session(node_id, cb_sid)?,
                    ),
                    None => self.resolve_session_handle(node_id),
                }
            }
            None => self.resolve_session_handle(node_id),
        };

        trace!("Sending {} bytes to {} (Tokio)", msg.len(), node_id);
        if let Some(handle) = handle {
            handle.check_message_protocol_version(
                self.protocol,
                min_protocol_version,
                &msg,
            )?;
            let packet = SessionPacket::assemble(
                PACKET_USER,
                handle.peer_header_version,
                Some(self.protocol),
                msg,
            )?;
            if ConfluxFrameCodec::default().is_oversized(packet.len()) {
                return Err(Error::OversizedPacket);
            }
            let latency = self
                .shared
                .delay
                .as_ref()
                .and_then(|d| d.latency_for(&handle.node_id));

            match latency {
                Some(delay) => {
                    let slot = handle.try_reserve_slot(priority)?;
                    let is_high = matches!(priority, SendQueuePriority::High);
                    let guard =
                        ThrottleGuard::try_acquire(packet.len(), is_high)?;
                    let frame = OutboundFrame {
                        bytes: packet,
                        created_at: std::time::Instant::now(),
                        is_high_priority: is_high,
                        _guard: guard,
                        _queue_guard: None,
                    };
                    self.shared
                        .delay
                        .as_ref()
                        .unwrap()
                        .schedule(delay, slot, frame)?;
                }
                None => {
                    handle.try_send(packet, priority)?;
                }
            }
        }
        Ok(())
    }

    fn disconnect_peer(
        &self, node_id: &NodeId, op: Option<UpdateNodeOperation>, reason: &str,
    ) {
        let is_explicit_penalty = matches!(
            op,
            Some(UpdateNodeOperation::Remove | UpdateNodeOperation::Demotion)
        );
        let matches_callback =
            self.callback_node_id == Some(*node_id) && self.session_id.is_some();
        let removed = match (self.callback_node_id, self.session_id) {
            (Some(cb_node), Some(cb_sid)) if cb_node == *node_id => {
                self.shared.router.remove_if_matches(node_id, cb_sid)
            }
            _ => self.shared.router.remove_by_id(node_id),
        };
        if let Some(handle) = removed {
            if handle.mark_expired() || is_explicit_penalty {
                if self
                    .shared
                    .swarm_tx
                    .send(SwarmCommand::Disconnect {
                        peer_id: Some(handle.peer_id),
                        node_id: *node_id,
                        drop_seq: Some(handle.drop_seq()),
                        superseded: Some(handle.superseded_flag()),
                        op,
                        reason: reason.into(),
                        cancelled: None,
                        ack: None,
                    })
                    .is_err()
                {
                    handle.trigger_disconnect(DisconnectReason::Custom(
                        reason.into(),
                    ));
                }
            }
        } else if matches_callback && is_explicit_penalty {
            if let Some(cb_peer_id) = self.callback_peer_id {
                // Transport EOF may already have expired and removed the router
                // entry while earlier Message callbacks are still queued.
                // Forward explicit Remove/Demotion scoped to the originating
                // peer_id so replacement sessions are never touched.
                let _ = self.shared.swarm_tx.send(SwarmCommand::Disconnect {
                    peer_id: Some(cb_peer_id),
                    node_id: *node_id,
                    drop_seq: self.callback_drop_seq,
                    superseded: self.callback_superseded.clone(),
                    op,
                    reason: reason.into(),
                    cancelled: None,
                    ack: None,
                });
            }
        } else if is_explicit_penalty {
            if let Some((shutdown_peer_id, shutdown_drop_seq)) =
                self.shared.router.lookup_shutdown_peer(node_id)
            {
                let _ = self.shared.swarm_tx.send(SwarmCommand::Disconnect {
                    peer_id: Some(shutdown_peer_id),
                    node_id: *node_id,
                    drop_seq: Some(shutdown_drop_seq),
                    superseded: None,
                    op,
                    reason: reason.into(),
                    cancelled: None,
                    ack: None,
                });
            }
        }
    }

    fn disconnect_session(
        &self, node_id: &NodeId, session: &SessionId,
        op: Option<UpdateNodeOperation>, reason: &str,
    ) {
        let is_explicit_penalty = matches!(
            op,
            Some(UpdateNodeOperation::Remove | UpdateNodeOperation::Demotion)
        );
        let matches_callback = self.callback_node_id == Some(*node_id)
            && self.session_id == Some(session);
        if let Some(handle) =
            self.shared.router.remove_if_matches(node_id, session)
        {
            if handle.mark_expired() || is_explicit_penalty {
                if self
                    .shared
                    .swarm_tx
                    .send(SwarmCommand::Disconnect {
                        peer_id: Some(handle.peer_id),
                        node_id: *node_id,
                        drop_seq: Some(handle.drop_seq()),
                        superseded: Some(handle.superseded_flag()),
                        op,
                        reason: reason.into(),
                        cancelled: None,
                        ack: None,
                    })
                    .is_err()
                {
                    handle.trigger_disconnect(DisconnectReason::Custom(
                        reason.into(),
                    ));
                }
            }
        } else if matches_callback && is_explicit_penalty {
            if let Some(cb_peer_id) = self.callback_peer_id {
                let _ = self.shared.swarm_tx.send(SwarmCommand::Disconnect {
                    peer_id: Some(cb_peer_id),
                    node_id: *node_id,
                    drop_seq: self.callback_drop_seq,
                    superseded: self.callback_superseded.clone(),
                    op,
                    reason: reason.into(),
                    cancelled: None,
                    ack: None,
                });
            }
        }
    }

    fn register_timer(
        &self, token: TimerToken, delay: Duration,
    ) -> Result<(), Error> {
        let delay = if delay.is_zero() {
            warn!(
                "Timer {:?} registered for protocol {:?} with zero delay; clamping to 1ms",
                token, self.protocol
            );
            Duration::from_millis(1)
        } else {
            delay
        };
        let protocol = self.protocol;
        let dispatch = self.shared.dispatch.get().cloned();
        let mut shutdown_rx = self.shared.shutdown_rx.clone();
        let reg = self
            .registration
            .clone()
            .or_else(|| self.shared.handler_regs.read().get(&protocol).cloned());
        if reg.as_ref().is_some_and(|r| !r.is_active()) {
            return Ok(());
        }

        self.shared.rt_handle.spawn(async move {
            let Some(dispatch) = dispatch else {
                return;
            };
            let mut interval = tokio::time::interval_at(
                tokio::time::Instant::now() + delay,
                delay,
            );
            interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = interval.tick() => {
                        if reg.as_ref().is_some_and(|r| !r.is_active()) {
                            break;
                        }
                        if !dispatch.send_general(GeneralCallback::Timeout {
                            protocol,
                            token,
                            reg: reg.clone(),
                        }) {
                            break;
                        }
                    }
                }
            }
        });
        Ok(())
    }

    fn dispatch_work(&self, work_type: HandlerWorkType) {
        let reg = self.registration.clone().or_else(|| {
            self.shared.handler_regs.read().get(&self.protocol).cloned()
        });
        if reg.as_ref().is_some_and(|r| !r.is_active()) {
            return;
        }
        if let Some(dispatch) = self.shared.dispatch.get() {
            let _ = dispatch.send_general(GeneralCallback::Work {
                protocol: self.protocol,
                work_type,
                reg,
            });
        }
    }

    fn try_dispatch_work(&self, work_type: HandlerWorkType) -> bool {
        let reg = self.registration.clone().or_else(|| {
            self.shared.handler_regs.read().get(&self.protocol).cloned()
        });
        if reg.as_ref().is_some_and(|r| !r.is_active()) {
            return false;
        }
        match self.shared.dispatch.get() {
            Some(dispatch) => dispatch.try_send_work(GeneralCallback::Work {
                protocol: self.protocol,
                work_type,
                reg,
            }),
            None => false,
        }
    }

    fn work_backlog(&self) -> usize {
        self.shared
            .dispatch
            .get()
            .map_or(0, |d| d.work_backlog(self.protocol))
    }

    fn insert_peer_node_tag(&self, peer: NodeId, key: &str, value: &str) {
        match (self.callback_node_id, self.session_id) {
            (Some(cb_node), Some(cb_sid)) if cb_node == peer => {
                // Defer database + live index tag update to Swarm so a queued
                // callback from an old session cannot tag its replacement.
                let _ = self.shared.swarm_tx.send(SwarmCommand::AddTag {
                    node_id: peer,
                    session_id: Some(cb_sid.clone()),
                    key: key.to_string(),
                    value: value.to_string(),
                });
            }
            _ => {
                self.shared.node_db.write().set_tag(peer, key, value);
                let _ = self.shared.swarm_tx.send(SwarmCommand::AddTag {
                    node_id: peer,
                    session_id: None,
                    key: key.to_string(),
                    value: value.to_string(),
                });
            }
        }
    }

    fn is_peer_self(&self, node_id: &NodeId) -> bool {
        *node_id == *self.shared.keys.public()
    }

    fn self_node_id(&self) -> NodeId { *self.shared.keys.public() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{keylib::{Generator, Random}, NetworkContext};

    struct NoopHandler;
    impl NetworkProtocolHandler for NoopHandler {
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
        }
    }

    #[test]
    fn duplicate_register_protocol_returns_error_without_panicking() {
        use crate::DiscoveryConfiguration;
        use diem_crypto::{PrivateKey, Uniform};
        use diem_types::validator_config::{
            ConsensusPrivateKey, ConsensusVRFPrivateKey,
        };
        let keys = Random.generate().unwrap();
        let mut cfg =
            NetworkConfiguration::new(1, DiscoveryConfiguration::default());
        cfg.discovery_enabled = false;
        cfg.config_path = None;
        cfg.nat_enabled = false;
        cfg.udp_port = Some(0);
        cfg.listen_address = Some("127.0.0.1:0".parse().unwrap());
        cfg.public_address = None;
        cfg.use_secret = Some(keys.secret().clone());
        let mut rng =
            <rand_08::rngs::StdRng as rand_08::SeedableRng>::seed_from_u64(77);
        let bls = ConsensusPrivateKey::generate(&mut rng);
        let vrf = ConsensusVRFPrivateKey::generate(&mut rng);
        let svc =
            TokioNetworkService::new(&cfg, (bls.public_key(), vrf.public_key()))
                .unwrap();
        let h1 = Arc::new(NoopHandler);
        let h2 = Arc::new(NoopHandler);
        let proto = *b"dup";

        svc.register_protocol(h1, proto, ProtocolVersion(2)).unwrap();
        let err = svc
            .register_protocol(h2, proto, ProtocolVersion(1))
            .unwrap_err();
        assert!(matches!(err, Error::Msg(msg) if msg.contains("already registered")));
        assert_eq!(svc.shared.protocols.read().len(), 1);
        assert_eq!(svc.shared.protocols.read()[0].version, ProtocolVersion(2));
    }

    #[test]
    fn send_to_expired_callback_peer_returns_expired_error() {
        use crate::runtime::session_router::ActiveSessionHandle;
        use crate::DiscoveryConfiguration;
        use diem_crypto::{PrivateKey, Uniform};
        use diem_types::validator_config::{
            ConsensusPrivateKey, ConsensusVRFPrivateKey,
        };
        let keys = Random.generate().unwrap();
        let mut cfg =
            NetworkConfiguration::new(1, DiscoveryConfiguration::default());
        cfg.discovery_enabled = false;
        cfg.config_path = None;
        cfg.nat_enabled = false;
        cfg.udp_port = Some(0);
        cfg.listen_address = Some("127.0.0.1:0".parse().unwrap());
        cfg.public_address = None;
        cfg.use_secret = Some(keys.secret().clone());
        let mut rng =
            <rand_08::rngs::StdRng as rand_08::SeedableRng>::seed_from_u64(78);
        let bls = ConsensusPrivateKey::generate(&mut rng);
        let vrf = ConsensusVRFPrivateKey::generate(&mut rng);
        let svc =
            TokioNetworkService::new(&cfg, (bls.public_key(), vrf.public_key()))
                .unwrap();

        let cb_node = NodeId::from_low_u64_be(10);
        let other_node = NodeId::from_low_u64_be(11);
        let cb_sid = SessionId::default();
        let addr: SocketAddr = "127.0.0.1:32323".parse().unwrap();
        let (handle, ..) = ActiveSessionHandle::new(
            1,
            cb_sid.clone(),
            cb_node,
            addr,
            true,
            vec![ProtocolInfo {
                protocol: *b"cfx",
                version: ProtocolVersion(1),
            }],
            0,
        );
        handle.mark_expired();
        svc.shared.router.insert_if_live(handle);

        let handler: Arc<dyn NetworkProtocolHandler + Sync> =
            Arc::new(NoopHandler);
        let ctx = TokioNetworkContext::new(
            &svc.shared,
            handler,
            *b"cfx",
            Some(&cb_sid),
            Some(cb_node),
            Some(1),
            None,
        );
        let res = ctx.send(
            &cb_node,
            None,
            vec![0x01],
            ProtocolVersion(1),
            ProtocolVersion(1),
            SendQueuePriority::Normal,
        );
        assert!(matches!(res, Err(Error::Expired)));

        // Unrelated missing peer preserves Ok(()) behavior.
        let other_res = ctx.send(
            &other_node,
            None,
            vec![0x01],
            ProtocolVersion(1),
            ProtocolVersion(1),
            SendQueuePriority::Normal,
        );
        assert!(other_res.is_ok());
    }

    #[tokio::test]
    async fn failed_handoff_send_inside_tokio_shuts_down_without_panic() {
        use crate::DiscoveryConfiguration;
        use diem_crypto::{PrivateKey, Uniform};
        use diem_types::validator_config::{
            ConsensusPrivateKey, ConsensusVRFPrivateKey,
        };
        let keys = Random.generate().unwrap();
        let mut cfg =
            NetworkConfiguration::new(1, DiscoveryConfiguration::default());
        cfg.discovery_enabled = false;
        cfg.config_path = None;
        cfg.nat_enabled = false;
        cfg.udp_port = Some(0);
        cfg.listen_address = Some("127.0.0.1:0".parse().unwrap());
        cfg.public_address = None;
        cfg.use_secret = Some(keys.secret().clone());
        let mut rng =
            <rand_08::rngs::StdRng as rand_08::SeedableRng>::seed_from_u64(79);
        let bls = ConsensusPrivateKey::generate(&mut rng);
        let vrf = ConsensusVRFPrivateKey::generate(&mut rng);
        let mut svc =
            TokioNetworkService::new(&cfg, (bls.public_key(), vrf.public_key()))
                .unwrap();

        let _ = svc.shared.swarm_tx.send(SwarmCommand::Shutdown);
        let _ = svc.shutdown_tx.send(true);
        let rt = svc.runtime.take().expect("runtime present");
        let handoff = ShutdownHandoff {
            rt,
            swarm_done_rx: svc.swarm_done_rx.lock().take(),
            dispatch: svc.dispatch.clone(),
            save_queue: svc.save_queue.clone(),
            save_thread: svc.save_thread.lock().take(),
            shared: svc.shared.clone(),
            nat_cleanup: svc.nat_cleanup.clone(),
        };
        let (handoff_tx, handoff_rx) =
            std::sync::mpsc::sync_channel::<ShutdownHandoff>(1);
        drop(handoff_rx);
        handoff_runtime_or_fallback(true, handoff_tx, handoff);
        assert!(svc.save_queue.is_closed());
    }

    #[tokio::test]
    async fn runtime_init_guard_early_drop_inside_tokio_does_not_panic() {
        let rt = RuntimeBuilder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let guard = RuntimeInitGuard::new(rt);
        drop(guard);
    }

    #[test]
    fn register_protocol_rolls_back_when_minimum_supported_version_panics() {
        use crate::DiscoveryConfiguration;
        use diem_crypto::{PrivateKey, Uniform};
        use diem_types::validator_config::{
            ConsensusPrivateKey, ConsensusVRFPrivateKey,
        };

        struct PanicMinVerHandler {
            calls: std::sync::atomic::AtomicUsize,
        }
        impl NetworkProtocolHandler for PanicMinVerHandler {
            fn minimum_supported_version(&self) -> ProtocolVersion {
                if self.calls.fetch_add(1, Ordering::Relaxed) >= 1 {
                    panic!("bad min version");
                }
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
            fn on_message(
                &self, _io: &dyn NetworkContext, _node_id: &NodeId, _data: &[u8],
            ) {
            }
            fn on_timeout(
                &self, _io: &dyn NetworkContext, _token: TimerToken,
            ) {
            }
            fn on_work_dispatch(
                &self, _io: &dyn NetworkContext, _work_type: HandlerWorkType,
            ) {
            }
            fn send_local_message(
                &self, _io: &dyn NetworkContext, _message: Vec<u8>,
            ) {
            }
        }

        let keys = Random.generate().unwrap();
        let mut cfg =
            NetworkConfiguration::new(1, DiscoveryConfiguration::default());
        cfg.discovery_enabled = false;
        cfg.config_path = None;
        cfg.nat_enabled = false;
        cfg.udp_port = Some(0);
        cfg.listen_address = Some("127.0.0.1:0".parse().unwrap());
        cfg.public_address = None;
        cfg.use_secret = Some(keys.secret().clone());
        let mut rng =
            <rand_08::rngs::StdRng as rand_08::SeedableRng>::seed_from_u64(81);
        let bls = ConsensusPrivateKey::generate(&mut rng);
        let vrf = ConsensusVRFPrivateKey::generate(&mut rng);
        let svc =
            TokioNetworkService::new(&cfg, (bls.public_key(), vrf.public_key()))
                .unwrap();

        let proto = *b"pmv";
        let err = svc
            .register_protocol(
                Arc::new(PanicMinVerHandler {
                    calls: std::sync::atomic::AtomicUsize::new(0),
                }),
                proto,
                ProtocolVersion(1),
            )
            .expect_err("panicking minimum_supported_version must fail");
        assert!(err.to_string().contains("minimum_supported_version panicked"));
        assert!(!svc.shared.handlers.read().contains_key(&proto));
        assert!(!svc.shared.handler_regs.read().contains_key(&proto));
        assert!(svc
            .shared
            .protocols
            .read()
            .iter()
            .all(|p| p.protocol != proto));
        assert!(svc
            .shared
            .minimum_peer_protocol_version
            .read()
            .iter()
            .all(|p| p.protocol != proto));

        svc.register_protocol(Arc::new(NoopHandler), proto, ProtocolVersion(1))
            .expect("protocol must remain registerable after rollback");
    }

    #[test]
    fn register_protocol_min_version_panic_cancels_queued_work_under_lease() {
        use crate::DiscoveryConfiguration;
        use diem_crypto::{PrivateKey, Uniform};
        use diem_types::validator_config::{
            ConsensusPrivateKey, ConsensusVRFPrivateKey,
        };

        struct PanicAfterDispatchHandler {
            min_ver_calls: std::sync::atomic::AtomicUsize,
            work_calls: Arc<std::sync::atomic::AtomicUsize>,
        }
        impl NetworkProtocolHandler for PanicAfterDispatchHandler {
            fn minimum_supported_version(&self) -> ProtocolVersion {
                if self
                    .min_ver_calls
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                    == 1
                {
                    panic!("boom after initialize queued work");
                }
                ProtocolVersion(1)
            }
            fn initialize(&self, io: &dyn NetworkContext) {
                io.dispatch_work(42);
            }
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
            fn on_work_dispatch(
                &self, _io: &dyn NetworkContext, _work_type: HandlerWorkType,
            ) {
                self.work_calls
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            fn send_local_message(
                &self, _io: &dyn NetworkContext, _message: Vec<u8>,
            ) {
            }
        }

        let keys = Random.generate().unwrap();
        let mut cfg =
            NetworkConfiguration::new(1, DiscoveryConfiguration::default());
        cfg.discovery_enabled = false;
        cfg.config_path = None;
        cfg.nat_enabled = false;
        cfg.udp_port = Some(0);
        cfg.listen_address = Some("127.0.0.1:0".parse().unwrap());
        cfg.public_address = None;
        cfg.use_secret = Some(keys.secret().clone());
        let mut rng =
            <rand_08::rngs::StdRng as rand_08::SeedableRng>::seed_from_u64(82);
        let bls = ConsensusPrivateKey::generate(&mut rng);
        let vrf = ConsensusVRFPrivateKey::generate(&mut rng);
        let svc =
            TokioNetworkService::new(&cfg, (bls.public_key(), vrf.public_key()))
                .unwrap();

        let work_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let proto = *b"pdl";
        let err = svc
            .register_protocol(
                Arc::new(PanicAfterDispatchHandler {
                    min_ver_calls: std::sync::atomic::AtomicUsize::new(0),
                    work_calls: work_calls.clone(),
                }),
                proto,
                ProtocolVersion(1),
            )
            .expect_err("panicking minimum_supported_version must fail");
        assert!(err.to_string().contains("minimum_supported_version panicked"));
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(work_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(!svc.shared.handlers.read().contains_key(&proto));
        assert!(!svc.shared.handler_regs.read().contains_key(&proto));
    }

    #[test]
    fn self_send_returns_queue_full_when_try_send_local_message_rejects() {
        use crate::DiscoveryConfiguration;
        use diem_crypto::{PrivateKey, Uniform};
        use diem_types::validator_config::{
            ConsensusPrivateKey, ConsensusVRFPrivateKey,
        };

        struct RejectLocalHandler;
        impl NetworkProtocolHandler for RejectLocalHandler {
            fn minimum_supported_version(&self) -> ProtocolVersion {
                ProtocolVersion(1)
            }
            fn initialize(&self, _io: &dyn NetworkContext) {}
            fn on_message(
                &self, _io: &dyn NetworkContext, _peer: &NodeId, _data: &[u8],
            ) {
            }
            fn on_peer_connected(
                &self, _io: &dyn NetworkContext, _peer: &NodeId,
                _ver: ProtocolVersion,
                _pos: Option<(ConsensusPublicKey, ConsensusVRFPublicKey)>,
            ) {
            }
            fn on_peer_disconnected(
                &self, _io: &dyn NetworkContext, _peer: &NodeId,
            ) {
            }
            fn on_timeout(&self, _io: &dyn NetworkContext, _token: TimerToken) {}
            fn on_work_dispatch(
                &self, _io: &dyn NetworkContext, _work_type: HandlerWorkType,
            ) {
            }
            fn send_local_message(
                &self, _io: &dyn NetworkContext, _message: Vec<u8>,
            ) {
            }
            fn try_send_local_message(
                &self, _io: &dyn NetworkContext, _message: Vec<u8>,
            ) -> bool {
                false
            }
        }

        let keys = Random.generate().unwrap();
        let mut cfg =
            NetworkConfiguration::new(1, DiscoveryConfiguration::default());
        cfg.discovery_enabled = false;
        cfg.config_path = None;
        cfg.nat_enabled = false;
        cfg.udp_port = Some(0);
        cfg.listen_address = Some("127.0.0.1:0".parse().unwrap());
        cfg.public_address = None;
        cfg.use_secret = Some(keys.secret().clone());
        let mut rng =
            <rand_08::rngs::StdRng as rand_08::SeedableRng>::seed_from_u64(83);
        let bls = ConsensusPrivateKey::generate(&mut rng);
        let vrf = ConsensusVRFPrivateKey::generate(&mut rng);
        let svc =
            TokioNetworkService::new(&cfg, (bls.public_key(), vrf.public_key()))
                .unwrap();

        let self_id = *svc.shared.keys.public();
        let ctx = TokioNetworkContext::new(
            &svc.shared,
            Arc::new(RejectLocalHandler),
            *b"lcl",
            None,
            None,
            None,
            None,
        );
        let err = ctx
            .send(&self_id, None, vec![1, 2, 3], ProtocolVersion(1), ProtocolVersion(1), SendQueuePriority::Normal)
            .expect_err("rejected local self-send must return error");
        assert!(matches!(
            err,
            Error::Throttling(crate::ThrottlingReason::QueueFull)
        ));
    }
}
