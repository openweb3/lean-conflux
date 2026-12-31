// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{
    node_database::{DropCheck, NodeDatabase},
    node_table::{NodeContact, NodeEndpoint, NodeEntry, NodeId},
    wire::discovery::{
        chunk_neighbors, decode_discovery_packet, encode_discovery_packet,
        DiscoveryPacket, DISCOVER_PROTOCOL_VERSION, MAX_DATAGRAM_SIZE,
        MAX_NEIGHBORS_CHUNKS, UDP_PROTOCOL_DISCOVERY,
    },
    DiscoveryConfiguration, Error, IpFilter, NetworkConfiguration,
    ThrottlingReason, NODE_TAG_ARCHIVE, NODE_TAG_NODE_TYPE,
};
use cfx_types::H256;
use cfxkey::{KeyPair, Secret};
use log::{debug, trace, warn};
use parking_lot::RwLock;
use std::{
    collections::{hash_map::Entry, HashMap, HashSet, VecDeque},
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use throttling::time_window_bucket::TimeWindowBucket;
use tokio::{
    net::UdpSocket,
    sync::{mpsc, watch},
    time::MissedTickBehavior,
};

const DISCOVERY_MAX_STEPS: u16 = 4;
const MAX_PENDING_PINGS: usize = 1024;
const MAX_BLOCKED_RETRIES_PER_ROUND: u16 = 8;
const MAX_CLOCK_SKEW_SECS: u64 = 60;

fn has_active_or_newer_endpoint(
    existing: &crate::node_table::Node, observed_at: SystemTime,
) -> bool {
    existing.stream_token.is_some()
        || existing
            .last_endpoint_update
            .is_some_and(|t| t >= observed_at)
        || existing.last_connected.is_some_and(|c| {
            !matches!(c, NodeContact::Failure(_)) && c.time() >= observed_at
        })
}

fn has_active_or_newer_success(
    existing: &crate::node_table::Node, sent_system_time: SystemTime,
) -> bool {
    existing.stream_token.is_some()
        || existing.last_connected.is_some_and(|c| {
            !matches!(c, NodeContact::Failure(_))
                && c.time() >= sent_system_time
        })
        || matches!(
            existing.last_contact,
            Some(NodeContact::Success(t)) if t >= sent_system_time
        )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProbeSource {
    Direct,
    Indirect,
}

struct QueuedPing {
    node: NodeEntry,
    observed_at: SystemTime,
    source: ProbeSource,
}

#[derive(Default)]
struct PendingPingQueue {
    queue: VecDeque<QueuedPing>,
    ids: HashSet<NodeId>,
}

impl PendingPingQueue {
    fn contains(&self, id: &NodeId) -> bool { self.ids.contains(id) }

    fn is_empty(&self) -> bool { self.queue.is_empty() }

    #[cfg(test)]
    fn push(&mut self, node: NodeEntry, observed_at: SystemTime) -> bool {
        self.push_with_source(node, observed_at, ProbeSource::Direct)
    }

    fn push_with_source(
        &mut self, node: NodeEntry, observed_at: SystemTime,
        source: ProbeSource,
    ) -> bool {
        if self.queue.len() >= MAX_PENDING_PINGS || !self.ids.insert(node.id) {
            return false;
        }
        self.queue.push_back(QueuedPing {
            node,
            observed_at,
            source,
        });
        true
    }

    fn pop(&mut self) -> Option<QueuedPing> {
        let item = self.queue.pop_front()?;
        self.ids.remove(&item.node.id);
        Some(item)
    }

    fn remove(&mut self, id: &NodeId) {
        if self.ids.remove(id) {
            self.queue.retain(|q| q.node.id != *id);
        }
    }

    fn replace_if_present(
        &mut self, node: NodeEntry, observed_at: SystemTime,
        source: ProbeSource,
    ) -> bool {
        if !self.ids.contains(&node.id) {
            return false;
        }
        if let Some(existing) =
            self.queue.iter_mut().find(|q| q.node.id == node.id)
        {
            existing.node = node;
            existing.observed_at = observed_at;
            existing.source = source;
            return true;
        }
        false
    }
}

fn advance_discovery_round(
    round: u16, tried_count: usize, has_in_flight: bool,
    blocked_by_in_flight: bool, blocked_retries: &mut u16,
) -> Option<u16> {
    if blocked_by_in_flight
        && has_in_flight
        && *blocked_retries < MAX_BLOCKED_RETRIES_PER_ROUND
    {
        *blocked_retries += 1;
        return Some(round);
    }
    if (tried_count == 0 && !has_in_flight) || round + 1 >= DISCOVERY_MAX_STEPS
    {
        None
    } else {
        Some(round + 1)
    }
}

fn merge_refresh_flags(
    round_active: bool, cur_general: &mut bool, cur_archive: &mut bool,
    general: bool, archive: bool,
) -> bool {
    if round_active {
        // OR-merge while a round is active so a slow tick cannot clear a class
        // requested by a fast tick (or vice versa).
        *cur_general |= general;
        *cur_archive |= archive;
        false
    } else {
        *cur_general = general;
        *cur_archive = archive;
        true
    }
}

pub enum DiscoveryCommand {
    PingSeedNodes,
    UpdateRefreshFlags { general: bool, archive: bool },
    InvalidateNode {
        node_id: NodeId,
        ack: Option<std::sync::mpsc::SyncSender<()>>,
    },
}

struct PingRequest {
    sent_at: Instant,
    sent_system_time: SystemTime,
    observed_at: SystemTime,
    source: ProbeSource,
    ping_drop_seq: u64,
    node: NodeEntry,
    echo_hash: H256,
    confirm_liveness: bool,
}

fn canonical_socket_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(std::net::IpAddr::V4(v4), v6.port()),
            None => SocketAddr::V6(v6),
        },
        SocketAddr::V4(v4) => SocketAddr::V4(v4),
    }
}

struct FindNodeRequest {
    sent_at: Instant,
    sent_system_time: SystemTime,
    endpoint: SocketAddr,
    num_chunks: usize,
    received_chunks: HashSet<usize>,
}

impl FindNodeRequest {
    fn new(endpoint: SocketAddr) -> Self {
        Self {
            sent_at: Instant::now(),
            sent_system_time: SystemTime::now(),
            endpoint,
            num_chunks: 0,
            received_chunks: HashSet::new(),
        }
    }

    fn record_chunk(
        &mut self, from: SocketAddr, neighbors_len: usize, num_chunks: usize,
        chunk_index: usize,
    ) -> Result<bool, Error> {
        if canonical_socket_addr(from) != canonical_socket_addr(self.endpoint)
            || neighbors_len == 0
            || num_chunks == 0
            || num_chunks > MAX_NEIGHBORS_CHUNKS
            || chunk_index >= num_chunks
        {
            return Err(Error::BadProtocol);
        }

        if self.num_chunks == 0 {
            self.num_chunks = num_chunks;
        } else if self.num_chunks != num_chunks {
            return Err(Error::BadProtocol);
        }

        Ok(self.received_chunks.insert(chunk_index))
    }

    fn is_completed(&self) -> bool {
        self.num_chunks > 0 && self.num_chunks == self.received_chunks.len()
    }

    fn should_penalize_timeout(&self) -> bool {
        // Legacy wire compatibility emits no Neighbours packet for either
        // general or tagged queries when there are zero matching nodes, so a
        // 0-chunk timeout is inconclusive and confirmed via Ping instead.
        !self.is_completed() && self.num_chunks > 0
    }
}

pub struct DiscoveryService {
    id: NodeId,
    secret: Secret,
    public_endpoint: Arc<RwLock<NodeEndpoint>>,
    discovery_initiated: bool,
    discovery_round: Option<u16>,
    general_discovery_nodes: HashSet<NodeId>,
    archive_discovery_nodes: HashSet<NodeId>,
    archive_first: bool,
    in_flight_pings: HashMap<NodeId, PingRequest>,
    in_flight_find_nodes: HashMap<NodeId, FindNodeRequest>,
    confirm_liveness_pings: PendingPingQueue,
    adding_nodes: PendingPingQueue,
    pending_direct_probes: HashMap<NodeId, QueuedPing>,
    blocked_retries: u16,
    ip_filter: IpFilter,
    disc_general: bool,
    disc_archive: bool,
    pre_auth_ip_throttling: TimeWindowBucket<IpAddr>,
    pre_auth_global_throttling: TimeWindowBucket<()>,
    ping_throttling: TimeWindowBucket<IpAddr>,
    find_nodes_throttling: TimeWindowBucket<IpAddr>,
    config: DiscoveryConfiguration,
    node_db: Arc<RwLock<NodeDatabase>>,
    udp_socket: UdpSocket,
}

impl DiscoveryService {
    pub fn new(
        keys: &KeyPair, public_endpoint: Arc<RwLock<NodeEndpoint>>,
        net_config: &NetworkConfiguration,
        node_db: Arc<RwLock<NodeDatabase>>, udp_socket: UdpSocket,
    ) -> Self {
        let mut cfg = net_config.discovery_config.clone();
        if let Err(e) = cfg.validate() {
            warn!(
                "Clamping invalid discovery configuration: {:?}",
                e
            );
            cfg.expire_time = cfg.effective_expire_time();
        }
        let pre_auth_interval = if cfg.throttling_interval.is_zero() {
            std::time::Duration::from_secs(1)
        } else {
            cfg.throttling_interval
        };
        let pre_auth_ip_limit = cfg
            .throttling_limit_ping
            .saturating_add(cfg.throttling_limit_find_nodes)
            .saturating_add(MAX_NEIGHBORS_CHUNKS * 4)
            .max(64);
        let pre_auth_global_limit = pre_auth_ip_limit.saturating_mul(16).max(512);
        Self {
            id: *keys.public(),
            secret: keys.secret().clone(),
            public_endpoint,
            discovery_initiated: false,
            discovery_round: None,
            general_discovery_nodes: HashSet::new(),
            archive_discovery_nodes: HashSet::new(),
            archive_first: false,
            in_flight_pings: HashMap::new(),
            in_flight_find_nodes: HashMap::new(),
            confirm_liveness_pings: PendingPingQueue::default(),
            adding_nodes: PendingPingQueue::default(),
            pending_direct_probes: HashMap::new(),
            blocked_retries: 0,
            ip_filter: net_config.ip_filter.clone(),
            disc_general: true,
            disc_archive: false,
            pre_auth_ip_throttling: TimeWindowBucket::new(
                pre_auth_interval,
                pre_auth_ip_limit,
            ),
            pre_auth_global_throttling: TimeWindowBucket::new(
                pre_auth_interval,
                pre_auth_global_limit,
            ),
            ping_throttling: TimeWindowBucket::new(
                cfg.throttling_interval,
                cfg.throttling_limit_ping,
            ),
            find_nodes_throttling: TimeWindowBucket::new(
                cfg.throttling_interval,
                cfg.throttling_limit_find_nodes,
            ),
            config: cfg,
            node_db,
            udp_socket,
        }
    }

    pub async fn run(
        mut self, round_timeout: std::time::Duration,
        mut cmd_rx: mpsc::UnboundedReceiver<DiscoveryCommand>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let mut buf = [0u8; MAX_DATAGRAM_SIZE + 1];
        let round_timeout = round_timeout.max(std::time::Duration::from_millis(1));
        let mut round_interval = tokio::time::interval_at(
            tokio::time::Instant::now() + round_timeout,
            round_timeout,
        );
        round_interval.set_missed_tick_behavior(MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                biased;
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(DiscoveryCommand::PingSeedNodes) => {
                            self.ping_seed_nodes().await;
                        }
                        Some(DiscoveryCommand::UpdateRefreshFlags { general, archive }) => {
                            let should_start = merge_refresh_flags(
                                self.discovery_round.is_some(),
                                &mut self.disc_general,
                                &mut self.disc_archive,
                                general,
                                archive,
                            );
                            if should_start {
                                self.start_round();
                            }
                        }
                        Some(DiscoveryCommand::InvalidateNode { node_id, ack }) => {
                            self.invalidate_node(&node_id);
                            if let Some(tx) = ack {
                                let _ = tx.try_send(());
                            }
                        }
                        None => break,
                    }
                }
                _ = round_interval.tick() => {
                    self.round().await;
                }
                recv = self.udp_socket.recv_from(&mut buf) => {
                    match recv {
                        Ok((len, from)) => {
                            if let Err(e) = self.on_datagram(&buf[..len], from).await {
                                debug!("Error processing UDP packet from {:?}: {:?}", from, e);
                            }
                        }
                        Err(e) => {
                            debug!("Error reading UDP socket: {:?}", e);
                        }
                    }
                }
            }
        }
    }

    fn is_allowed(&self, entry: &NodeEntry) -> bool {
        entry.endpoint.is_allowed(&self.ip_filter) && entry.id != self.id
    }

    fn check_timestamp(&self, timestamp: u64) -> Result<(), Error> {
        let secs_since_epoch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if timestamp < secs_since_epoch {
            debug!("Expired discovery packet");
            return Err(Error::Expired);
        }
        let max_timestamp = secs_since_epoch
            .saturating_add(crate::MAX_DISCOVERY_EXPIRE_TIME.as_secs())
            .saturating_add(MAX_CLOCK_SKEW_SECS);
        if timestamp > max_timestamp {
            debug!(
                "Discovery packet expiry {} exceeds allowed window {}",
                timestamp, max_timestamp
            );
            return Err(Error::Expired);
        }
        Ok(())
    }

    fn invalidate_node(&mut self, node_id: &NodeId) {
        self.in_flight_pings.remove(node_id);
        self.in_flight_find_nodes.remove(node_id);
        self.confirm_liveness_pings.remove(node_id);
        self.adding_nodes.remove(node_id);
        self.pending_direct_probes.remove(node_id);
        self.general_discovery_nodes.remove(node_id);
        self.archive_discovery_nodes.remove(node_id);
    }

    async fn send_packet(
        &self, packet: &DiscoveryPacket, address: SocketAddr,
    ) -> Result<H256, Error> {
        let (raw, hash) = encode_discovery_packet(packet, &self.secret)?;
        if let Err(e) = self.udp_socket.send_to(&raw, address).await {
            debug!("UDP send error: {:?}, address: {:?}", e, address);
            return Err(Error::Io(e));
        }
        Ok(hash)
    }

    async fn on_datagram(
        &mut self, datagram: &[u8], from: SocketAddr,
    ) -> Result<(), Error> {
        if datagram.len() < 1 + 32 + 65 + 5
            || datagram[0] != UDP_PROTOCOL_DISCOVERY
        {
            return Err(Error::BadProtocol);
        }
        if !self.pre_auth_ip_throttling.try_acquire(from.ip())
            || !self.pre_auth_global_throttling.try_acquire(())
        {
            return Err(Error::Throttling(ThrottlingReason::PacketThrottled(
                "DISCOVERY_PRE_AUTH",
            )));
        }
        let Some(decoded) = decode_discovery_packet(datagram)? else {
            return Ok(());
        };
        let sender_id = decoded.sender_id;
        let hash = decoded.packet_hash;

        match decoded.packet {
            DiscoveryPacket::Ping {
                version,
                from: ping_from,
                to: ping_to,
                expire_timestamp,
            } => {
                if version != DISCOVER_PROTOCOL_VERSION {
                    debug!("Unsupported discovery protocol version: {}", version);
                    return Err(Error::BadProtocol);
                }
                trace!("Got Ping from {:?}", from);
                if !self.ping_throttling.try_acquire(from.ip()) {
                    return Err(Error::Throttling(
                        ThrottlingReason::PacketThrottled("PING"),
                    ));
                }
                self.check_timestamp(expire_timestamp)?;

                let pong_to = NodeEndpoint {
                    address: from,
                    udp_port: ping_from.udp_port,
                };
                // Keep sending `ping_to` to match legacy node compatibility.
                let pong = DiscoveryPacket::Pong {
                    to: ping_to,
                    echo_hash: hash,
                    expire_timestamp: self.config.expire_timestamp(),
                };
                self.send_packet(&pong, from).await?;

                let entry = NodeEntry {
                    id: sender_id,
                    endpoint: pong_to,
                };
                if entry.endpoint.is_valid() && self.is_allowed(&entry) {
                    let observed_at = SystemTime::now();
                    let (needs_endpoint_probe, confirmed_stored_endpoint) = {
                        let mut db = self.node_db.write();
                        match db.get(&sender_id, false) {
                            Some(n) => {
                                let same_udp = canonical_socket_addr(
                                    n.endpoint.udp_address(),
                                ) == canonical_socket_addr(from);
                                let tcp_port_changed = n.stream_token.is_none()
                                    && ping_from.address.port() != 0
                                    && n.endpoint.address.port()
                                        != ping_from.address.port();
                                if same_udp && !tcp_port_changed {
                                    let confirmed = if n.stream_token.is_none()
                                        && ping_from.address.port() != 0
                                    {
                                        Some(n.endpoint.clone())
                                    } else {
                                        None
                                    };
                                    db.note_success(
                                        &sender_id, None, false, /* trusted_only */
                                    );
                                    if confirmed.is_some() {
                                        db.touch_endpoint_update(
                                            &sender_id,
                                            observed_at,
                                        );
                                    }
                                    (false, confirmed)
                                } else {
                                    (true, None)
                                }
                            }
                            None => (false, None),
                        }
                    };
                    if let Some(stored_ep) = confirmed_stored_endpoint {
                        self.pending_direct_probes.remove(&sender_id);
                        self.adding_nodes.remove(&sender_id);
                        let cleared_in_flight = self
                            .in_flight_pings
                            .get(&sender_id)
                            .is_some_and(|p| {
                                !p.confirm_liveness
                                    && p.node.endpoint != stored_ep
                            });
                        if cleared_in_flight {
                            self.in_flight_pings.remove(&sender_id);
                            self.drain_pending_pings().await;
                        }
                    }
                    if needs_endpoint_probe {
                        let probe_entry = NodeEntry {
                            id: sender_id,
                            endpoint: NodeEndpoint {
                                address: SocketAddr::new(
                                    from.ip(),
                                    ping_from.address.port(),
                                ),
                                udp_port: from.port(),
                            },
                        };
                        if probe_entry.endpoint.is_valid()
                            && self.is_allowed(&probe_entry)
                        {
                            self.try_ping_direct(probe_entry).await;
                        }
                    }
                }
            }
            DiscoveryPacket::Pong {
                echo_hash,
                expire_timestamp,
                ..
            } => {
                trace!("Got Pong from {:?} ; node_id={:#x}", from, sender_id);
                self.check_timestamp(expire_timestamp)?;

                let expected_node = match self.in_flight_pings.entry(sender_id) {
                    Entry::Occupied(entry) => {
                        let matched = if entry.get().echo_hash == echo_hash
                            && canonical_socket_addr(from)
                                == canonical_socket_addr(
                                    entry.get().node.endpoint.udp_address(),
                                ) {
                            Some((
                                entry.get().node.clone(),
                                entry.get().confirm_liveness,
                                entry.get().observed_at,
                                entry.get().source,
                                entry.get().ping_drop_seq,
                            ))
                        } else {
                            None
                        };
                        if matched.is_some() {
                            entry.remove();
                        }
                        matched
                    }
                    Entry::Vacant(_) => None,
                };

                if let Some((
                    node,
                    confirm_liveness,
                    observed_at,
                    source,
                    ping_drop_seq,
                )) = expected_node
                {
                    let superseded_by_pending_direct = self
                        .pending_direct_probes
                        .get(&sender_id)
                        .is_some_and(|pending| {
                            pending.node.endpoint != node.endpoint
                                && (pending.observed_at >= observed_at
                                    || source == ProbeSource::Indirect)
                        });
                    {
                        let mut db = self.node_db.write();
                        if db.check_dropped_since(&sender_id, ping_drop_seq)
                            == DropCheck::NotDropped
                        {
                            if confirm_liveness {
                                if db.get(&sender_id, true).is_some_and(|n| {
                                    canonical_socket_addr(
                                        n.endpoint.udp_address(),
                                    ) == canonical_socket_addr(
                                        node.endpoint.udp_address(),
                                    )
                                }) {
                                    db.note_success(
                                        &sender_id, None, true, /* trusted_only */
                                    );
                                }
                            } else {
                                let existing_trusted =
                                    db.get(&sender_id, true).cloned();
                                if let Some(existing) = existing_trusted {
                                    let same_udp = canonical_socket_addr(
                                        existing.endpoint.udp_address(),
                                    ) == canonical_socket_addr(
                                        node.endpoint.udp_address(),
                                    );
                                    let stale_indirect_same_udp = same_udp
                                        && existing.endpoint != node.endpoint
                                        && source == ProbeSource::Indirect;
                                    if has_active_or_newer_endpoint(
                                        &existing,
                                        observed_at,
                                    ) || superseded_by_pending_direct
                                        || stale_indirect_same_udp
                                    {
                                        if same_udp {
                                            // UDP Pong confirms liveness without
                                            // proving the old TCP endpoint is
                                            // newer than HELLO or a pending
                                            // direct announcement.
                                            db.note_success(
                                                &sender_id, None, true, /* trusted_only */
                                            );
                                        }
                                    } else if same_udp
                                        && existing.endpoint == node.endpoint
                                    {
                                        db.note_success(
                                            &sender_id, None, true, /* trusted_only */
                                        );
                                    } else {
                                        db.insert_with_conditional_promotion_at(
                                            node,
                                            observed_at,
                                        );
                                    }
                                } else if let Some(existing) =
                                    db.get(&sender_id, false).cloned()
                                {
                                    let same_udp = canonical_socket_addr(
                                        existing.endpoint.udp_address(),
                                    ) == canonical_socket_addr(
                                        node.endpoint.udp_address(),
                                    );
                                    let stale_indirect_same_udp = same_udp
                                        && existing.endpoint != node.endpoint
                                        && source == ProbeSource::Indirect;
                                    if has_active_or_newer_endpoint(
                                        &existing,
                                        observed_at,
                                    ) || superseded_by_pending_direct
                                        || stale_indirect_same_udp
                                    {
                                        if same_udp {
                                            let mut entry = node;
                                            entry.endpoint = existing.endpoint;
                                            db.insert_with_conditional_promotion_at(
                                                entry,
                                                observed_at,
                                            );
                                        }
                                        // Else discard stale Pong so an old UDP
                                        // endpoint cannot promote a newer
                                        // unconfirmed endpoint.
                                    } else {
                                        db.insert_with_conditional_promotion_at(
                                            node,
                                            observed_at,
                                        );
                                    }
                                } else if !superseded_by_pending_direct {
                                    db.insert_with_conditional_promotion_at(
                                        node,
                                        observed_at,
                                    );
                                }
                            }
                        }
                    }
                    if let Some(follow_up) =
                        self.pending_direct_probes.remove(&sender_id)
                    {
                        self.try_ping_observed(
                            follow_up.node,
                            follow_up.observed_at,
                            follow_up.source,
                        )
                        .await;
                    }
                    self.drain_pending_pings().await;
                }
            }
            DiscoveryPacket::FindNode {
                tag_key,
                tag_value,
                expire_timestamp,
            } => {
                trace!("Got FindNode from {:?}", from);
                if !self.find_nodes_throttling.try_acquire(from.ip()) {
                    return Err(Error::Throttling(
                        ThrottlingReason::PacketThrottled("FIND_NODES"),
                    ));
                }
                self.check_timestamp(expire_timestamp)?;

                let mut neighbors = {
                    let db = self.node_db.read();
                    match tag_key {
                        None => db.sample_trusted_nodes_excluding(
                            self.config.discover_node_count,
                            &self.ip_filter,
                            |_| false,
                        ),
                        Some(ref key) => {
                            let Some(ref value) = tag_value else {
                                return Err(Error::BadProtocol);
                            };
                            let ids = db.sample_trusted_node_ids_with_tag_excluding(
                                self.config.discover_node_count,
                                &self.ip_filter,
                                key,
                                value,
                                |_| false,
                            );
                            db.get_nodes(ids, true)
                        }
                    }
                };
                neighbors.retain(|n| n.endpoint.is_allowed(&self.ip_filter));

                let chunks = chunk_neighbors(neighbors);
                for chunk in &chunks {
                    let _ = self.send_packet(chunk, from).await;
                }
            }
            DiscoveryPacket::Neighbours {
                neighbors,
                num_chunks,
                chunk_index,
            } => {
                let mut entry = match self.in_flight_find_nodes.entry(sender_id)
                {
                    Entry::Occupied(e) => e,
                    Entry::Vacant(_) => return Ok(()),
                };

                let inserted = entry.get_mut().record_chunk(
                    from,
                    neighbors.len(),
                    num_chunks,
                    chunk_index,
                )?;
                if !inserted {
                    return Ok(());
                }
                let completed_find = entry.get().is_completed();
                if completed_find {
                    entry.remove();
                }

                if completed_find {
                    if let Some(follow_up) =
                        self.pending_direct_probes.remove(&sender_id)
                    {
                        self.try_ping_observed(
                            follow_up.node,
                            follow_up.observed_at,
                            follow_up.source,
                        )
                        .await;
                    }
                }

                let observed_at = SystemTime::now();
                for node in neighbors {
                    if !node.endpoint.is_valid()
                        || node.id == self.id
                        || !self.is_allowed(&node)
                    {
                        continue;
                    }
                    self.try_ping_observed(
                        node,
                        observed_at,
                        ProbeSource::Indirect,
                    )
                    .await;
                }
            }
        }
        Ok(())
    }

    async fn ping_seed_nodes(&mut self) {
        let observed_at = SystemTime::now();
        let nodes = self.node_db.read().sample_trusted_nodes(
            self.config.discover_node_count,
            &self.ip_filter,
        );
        for node in nodes {
            self.try_ping_observed(node, observed_at, ProbeSource::Indirect)
                .await;
        }
    }

    #[cfg(test)]
    async fn try_ping(&mut self, node: NodeEntry) {
        self.try_ping_observed(node, SystemTime::now(), ProbeSource::Direct)
            .await;
    }

    async fn try_ping_direct(&mut self, node: NodeEntry) {
        if self.config.max_nodes_ping == 0 || !self.is_allowed(&node) {
            return;
        }
        let observed_at = SystemTime::now();
        if let Some(in_flight) = self.in_flight_pings.get_mut(&node.id) {
            if in_flight.node.endpoint == node.endpoint {
                in_flight.source = ProbeSource::Direct;
                in_flight.observed_at = in_flight.observed_at.max(observed_at);
                self.pending_direct_probes.remove(&node.id);
            } else if self.pending_direct_probes.contains_key(&node.id)
                || self.pending_direct_probes.len() < MAX_PENDING_PINGS
            {
                self.pending_direct_probes.insert(
                    node.id,
                    QueuedPing {
                        node,
                        observed_at,
                        source: ProbeSource::Direct,
                    },
                );
            }
            return;
        }
        if self.in_flight_find_nodes.contains_key(&node.id)
            || self.confirm_liveness_pings.contains(&node.id)
        {
            if self.pending_direct_probes.contains_key(&node.id)
                || self.pending_direct_probes.len() < MAX_PENDING_PINGS
            {
                self.pending_direct_probes.insert(
                    node.id,
                    QueuedPing {
                        node,
                        observed_at,
                        source: ProbeSource::Direct,
                    },
                );
            }
            return;
        }
        if self.adding_nodes.replace_if_present(
            node.clone(),
            observed_at,
            ProbeSource::Direct,
        ) {
            self.drain_pending_pings().await;
            return;
        }
        self.try_ping_observed(node, observed_at, ProbeSource::Direct).await;
    }

    async fn try_ping_observed(
        &mut self, node: NodeEntry, observed_at: SystemTime,
        source: ProbeSource,
    ) {
        if self.config.max_nodes_ping == 0
            || !self.is_allowed(&node)
            || self.in_flight_pings.contains_key(&node.id)
            || self.in_flight_find_nodes.contains_key(&node.id)
            || self.confirm_liveness_pings.contains(&node.id)
            || self.adding_nodes.contains(&node.id)
        {
            return;
        }

        self.drain_pending_pings().await;
        if self.in_flight_pings.len() < self.config.max_nodes_ping {
            self.send_ping(node, false, observed_at, source).await;
        } else {
            self.adding_nodes.push_with_source(node, observed_at, source);
        }
    }

    async fn try_confirm_liveness_ping(&mut self, node: NodeEntry) -> bool {
        if self.config.max_nodes_ping == 0
            || !self.is_allowed(&node)
            || self.in_flight_pings.contains_key(&node.id)
            || self.in_flight_find_nodes.contains_key(&node.id)
            || self.confirm_liveness_pings.contains(&node.id)
        {
            return false;
        }

        let observed_at = SystemTime::now();
        if self.in_flight_pings.len() < self.config.max_nodes_ping {
            self.send_ping(node, true, observed_at, ProbeSource::Indirect).await
        } else {
            self.confirm_liveness_pings.push_with_source(
                node,
                observed_at,
                ProbeSource::Indirect,
            )
        }
    }

    async fn send_ping(
        &mut self, node: NodeEntry, confirm_liveness: bool,
        observed_at: SystemTime, source: ProbeSource,
    ) -> bool {
        let ping_drop_seq = self.node_db.read().current_drop_seq();
        let from_ep = self.public_endpoint.read().clone();
        let ping = DiscoveryPacket::Ping {
            version: DISCOVER_PROTOCOL_VERSION,
            from: from_ep,
            to: node.endpoint.clone(),
            expire_timestamp: self.config.expire_timestamp(),
        };
        match self.send_packet(&ping, node.endpoint.udp_address()).await {
            Ok(hash) => {
                self.in_flight_pings.insert(
                    node.id,
                    PingRequest {
                        sent_at: Instant::now(),
                        sent_system_time: SystemTime::now(),
                        observed_at,
                        source,
                        ping_drop_seq,
                        node,
                        echo_hash: hash,
                        confirm_liveness,
                    },
                );
                true
            }
            Err(e) => {
                warn!("Error sending Ping packet: {:?}", e);
                false
            }
        }
    }

    fn start_round(&mut self) {
        self.discovery_round = Some(0);
        self.general_discovery_nodes.clear();
        self.archive_discovery_nodes.clear();
        self.blocked_retries = 0;
        self.archive_first = !self.archive_first;
    }

    fn stop_round(&mut self) {
        self.discovery_round = None;
        self.general_discovery_nodes.clear();
        self.archive_discovery_nodes.clear();
        self.blocked_retries = 0;
        self.disc_general = false;
        self.disc_archive = false;
    }

    async fn drain_pending_pings(&mut self) {
        let mut follow_ups: Vec<QueuedPing> = Vec::new();
        while self.in_flight_pings.len() < self.config.max_nodes_ping {
            if let Some(confirm) = self.confirm_liveness_pings.pop() {
                let id = confirm.node.id;
                let started = if self.is_allowed(&confirm.node)
                    && !self.in_flight_pings.contains_key(&id)
                    && !self.in_flight_find_nodes.contains_key(&id)
                {
                    self.send_ping(
                        confirm.node,
                        true,
                        confirm.observed_at,
                        confirm.source,
                    )
                    .await
                } else {
                    false
                };
                if !started
                    && !self.in_flight_pings.contains_key(&id)
                    && !self.in_flight_find_nodes.contains_key(&id)
                {
                    if let Some(follow_up) =
                        self.pending_direct_probes.remove(&id)
                    {
                        follow_ups.push(follow_up);
                    }
                }
                continue;
            }
            match self.adding_nodes.pop() {
                Some(next) => {
                    let id = next.node.id;
                    let started = if self.is_allowed(&next.node)
                        && !self.in_flight_pings.contains_key(&id)
                        && !self.in_flight_find_nodes.contains_key(&id)
                        && !self.confirm_liveness_pings.contains(&id)
                    {
                        self.send_ping(
                            next.node,
                            false,
                            next.observed_at,
                            next.source,
                        )
                        .await
                    } else {
                        false
                    };
                    if !started
                        && !self.in_flight_pings.contains_key(&id)
                        && !self.in_flight_find_nodes.contains_key(&id)
                    {
                        if let Some(follow_up) =
                            self.pending_direct_probes.remove(&id)
                        {
                            follow_ups.push(follow_up);
                        }
                    }
                }
                None => break,
            }
        }
        for follow_up in follow_ups {
            if self.in_flight_pings.len() < self.config.max_nodes_ping
                && !self.in_flight_pings.contains_key(&follow_up.node.id)
                && !self.in_flight_find_nodes.contains_key(&follow_up.node.id)
                && !self.confirm_liveness_pings.contains(&follow_up.node.id)
                && !self.adding_nodes.contains(&follow_up.node.id)
            {
                let _ = self
                    .send_ping(
                        follow_up.node,
                        false,
                        follow_up.observed_at,
                        follow_up.source,
                    )
                    .await;
            } else if !self.adding_nodes.replace_if_present(
                follow_up.node.clone(),
                follow_up.observed_at,
                follow_up.source,
            ) {
                self.adding_nodes.push_with_source(
                    follow_up.node,
                    follow_up.observed_at,
                    follow_up.source,
                );
            }
        }
    }

    async fn round(&mut self) {
        let now = Instant::now();
        let mut expired: Vec<(NodeId, SocketAddr, SystemTime)> = Vec::new();
        let mut follow_up_ids: Vec<NodeId> = Vec::new();
        let ping_timeout = self.config.ping_timeout;
        self.in_flight_pings.retain(|node_id, req| {
            if now.duration_since(req.sent_at) > ping_timeout {
                expired.push((
                    *node_id,
                    req.node.endpoint.udp_address(),
                    req.sent_system_time,
                ));
                follow_up_ids.push(*node_id);
                false
            } else {
                true
            }
        });
        let mut confirm_liveness_ids = Vec::new();
        let find_timeout = self.config.find_node_timeout;
        self.in_flight_find_nodes.retain(|node_id, req| {
            if now.duration_since(req.sent_at) > find_timeout {
                if req.should_penalize_timeout() {
                    expired.push((*node_id, req.endpoint, req.sent_system_time));
                    follow_up_ids.push(*node_id);
                } else if !req.is_completed() {
                    if self.pending_direct_probes.contains_key(node_id) {
                        follow_up_ids.push(*node_id);
                    } else {
                        confirm_liveness_ids.push(*node_id);
                    }
                } else {
                    follow_up_ids.push(*node_id);
                }
                false
            } else {
                true
            }
        });
        if !expired.is_empty() {
            let mut db = self.node_db.write();
            for (id, queried_addr, sent_system_time) in expired {
                // Only penalize if the queried endpoint still matches the
                // current trusted entry and no active connection or newer
                // positive contact superseded the timed-out probe.
                if db.get(&id, true).is_some_and(|n| {
                    canonical_socket_addr(n.endpoint.udp_address())
                        == canonical_socket_addr(queried_addr)
                        && !has_active_or_newer_success(n, sent_system_time)
                }) {
                    db.note_failure(
                        &id, false, /* by_connection */ true, /* trusted_only */
                    );
                }
            }
        }
        for id in confirm_liveness_ids {
            let entry = self.node_db.read().get(&id, true).map(|n| NodeEntry {
                id: n.id,
                endpoint: n.endpoint.clone(),
            });
            match entry {
                Some(entry) => {
                    if !self.try_confirm_liveness_ping(entry).await {
                        follow_up_ids.push(id);
                    }
                }
                None => follow_up_ids.push(id),
            }
        }
        for id in follow_up_ids {
            if let Some(follow_up) = self.pending_direct_probes.remove(&id) {
                self.try_ping_observed(
                    follow_up.node,
                    follow_up.observed_at,
                    follow_up.source,
                )
                .await;
            }
        }

        self.drain_pending_pings().await;

        if self.discovery_round.is_some() {
            self.discover().await;
        } else if self.in_flight_pings.is_empty() && !self.discovery_initiated {
            self.discovery_initiated = true;
            self.start_round();
        }
    }

    async fn discover(&mut self) {
        let Some(round) = self.discovery_round else {
            return;
        };
        if round == DISCOVERY_MAX_STEPS {
            self.stop_round();
            return;
        }

        let mut tried_count = 0usize;
        let mut blocked_by_in_flight = false;
        if self.archive_first {
            if self.disc_archive {
                let (sent, blocked) = self.discover_archive().await;
                tried_count += sent;
                blocked_by_in_flight |= blocked;
            }
            if self.disc_general {
                let (sent, blocked) = self.discover_general().await;
                tried_count += sent;
                blocked_by_in_flight |= blocked;
            }
        } else {
            if self.disc_general {
                let (sent, blocked) = self.discover_general().await;
                tried_count += sent;
                blocked_by_in_flight |= blocked;
            }
            if self.disc_archive {
                let (sent, blocked) = self.discover_archive().await;
                tried_count += sent;
                blocked_by_in_flight |= blocked;
            }
        }

        if blocked_by_in_flight {
            self.archive_first = !self.archive_first;
        }

        let has_in_flight = !self.in_flight_find_nodes.is_empty()
            || !self.in_flight_pings.is_empty()
            || !self.confirm_liveness_pings.is_empty()
            || !self.adding_nodes.is_empty();
        match advance_discovery_round(
            round,
            tried_count,
            has_in_flight,
            blocked_by_in_flight,
            &mut self.blocked_retries,
        ) {
            Some(next) => self.discovery_round = Some(next),
            None => self.stop_round(),
        }
    }

    fn has_pending_or_in_flight_ping(&self, id: &NodeId) -> bool {
        self.in_flight_pings.contains_key(id)
            || self.confirm_liveness_pings.contains(id)
            || self.adding_nodes.contains(id)
    }

    async fn discover_general(&mut self) -> (usize, bool) {
        let mut skipped_in_flight = false;
        let sampled: Vec<NodeEntry> = self
            .node_db
            .read()
            .sample_trusted_nodes_excluding(
                self.config.discover_node_count,
                &self.ip_filter,
                |id| {
                    if self.general_discovery_nodes.contains(id) {
                        return true;
                    }
                    if self.in_flight_find_nodes.contains_key(id)
                        || self.has_pending_or_in_flight_ping(id)
                    {
                        skipped_in_flight = true;
                        return true;
                    }
                    false
                },
            );
        let sent = self.send_find_nodes(sampled, None, None).await;
        (sent, sent == 0 && skipped_in_flight)
    }

    async fn discover_archive(&mut self) -> (usize, bool) {
        let key: String = NODE_TAG_NODE_TYPE.into();
        let value: String = NODE_TAG_ARCHIVE.into();
        let mut skipped_in_flight = false;
        let sampled_nodes = {
            let db = self.node_db.read();
            let tagged = db.sample_trusted_node_ids_with_tag_excluding(
                self.config.discover_node_count / 2,
                &self.ip_filter,
                &key,
                &value,
                |id| {
                    if self.archive_discovery_nodes.contains(id) {
                        return true;
                    }
                    if self.in_flight_find_nodes.contains_key(id)
                        || self.has_pending_or_in_flight_ping(id)
                    {
                        skipped_in_flight = true;
                        return true;
                    }
                    false
                },
            );
            let rem = self
                .config
                .discover_node_count
                .saturating_sub(tagged.len() as u32);
            let random = db.sample_trusted_nodes_excluding(
                rem,
                &self.ip_filter,
                |id| {
                    if self.archive_discovery_nodes.contains(id)
                        || tagged.contains(id)
                    {
                        return true;
                    }
                    if self.in_flight_find_nodes.contains_key(id)
                        || self.has_pending_or_in_flight_ping(id)
                    {
                        skipped_in_flight = true;
                        return true;
                    }
                    false
                },
            );
            let mut nodes = db.get_nodes(tagged, true);
            nodes.extend(random);
            nodes
        };
        let sent = self
            .send_find_nodes(sampled_nodes, Some(key), Some(value))
            .await;
        (sent, sent == 0 && skipped_in_flight)
    }

    async fn send_find_nodes(
        &mut self, nodes: Vec<NodeEntry>, tag_key: Option<String>,
        tag_value: Option<String>,
    ) -> usize {
        let is_tagged = tag_key.is_some();
        let mut sent = 0;
        for node in nodes {
            if !self.is_allowed(&node)
                || self.in_flight_find_nodes.contains_key(&node.id)
                || self.has_pending_or_in_flight_ping(&node.id)
            {
                continue;
            }
            let msg = DiscoveryPacket::FindNode {
                tag_key: tag_key.clone(),
                tag_value: tag_value.clone(),
                expire_timestamp: self.config.expire_timestamp(),
            };
            match self.send_packet(&msg, node.endpoint.udp_address()).await {
                Ok(_) => {
                    self.in_flight_find_nodes.insert(
                        node.id,
                        FindNodeRequest::new(node.endpoint.udp_address()),
                    );
                    if is_tagged {
                        self.archive_discovery_nodes.insert(node.id);
                    } else {
                        self.general_discovery_nodes.insert(node.id);
                    }
                    sent += 1;
                }
                Err(e) => {
                    warn!(
                        "Error sending discovery FindNode to {:?}: {:?}",
                        node.endpoint, e
                    );
                }
            }
        }
        sent
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn merge_refresh_flags_preserves_active_classes() {
        let mut gen = false;
        let mut arch = false;

        // Idle: sets flags directly and requests starting a round.
        assert!(merge_refresh_flags(false, &mut gen, &mut arch, false, true));
        assert!(!gen && arch);

        // Active: OR-merges so slow tick cannot clear active archive flag.
        assert!(!merge_refresh_flags(true, &mut gen, &mut arch, true, false));
        assert!(gen && arch);

        // Idle again: replaces stale flags.
        assert!(merge_refresh_flags(false, &mut gen, &mut arch, true, false));
        assert!(gen && !arch);
    }

    #[test]
    fn find_node_request_validates_endpoint_and_chunk_bounds() {
        let expected: SocketAddr = "127.0.0.1:32323".parse().unwrap();
        let other: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let mut req = FindNodeRequest::new(expected);

        // Sender endpoint must match the queried endpoint.
        assert!(matches!(
            req.record_chunk(other, 1, 1, 0),
            Err(Error::BadProtocol)
        ));
        // Invalid chunk metadata must be rejected.
        assert!(matches!(
            req.record_chunk(expected, 1, 0, 0),
            Err(Error::BadProtocol)
        ));
        assert!(matches!(
            req.record_chunk(expected, 1, MAX_NEIGHBORS_CHUNKS + 1, 0),
            Err(Error::BadProtocol)
        ));
        assert!(matches!(
            req.record_chunk(expected, 1, 2, 2),
            Err(Error::BadProtocol)
        ));
        assert!(matches!(
            req.record_chunk(expected, 0, 2, 0),
            Err(Error::BadProtocol)
        ));

        // Valid multi-chunk completion and duplicate handling.
        assert!(req.record_chunk(expected, 2, 2, 0).unwrap());
        assert!(!req.is_completed());
        assert!(!req.record_chunk(expected, 2, 2, 0).unwrap());
        assert!(matches!(
            req.record_chunk(expected, 2, 3, 1),
            Err(Error::BadProtocol)
        ));
        assert!(req.record_chunk(expected, 1, 2, 1).unwrap());
        assert!(req.is_completed());
    }

    #[test]
    fn pending_ping_queue_deduplicates_and_caps() {
        let ep = NodeEndpoint {
            address: "127.0.0.1:32323".parse().unwrap(),
            udp_port: 32323,
        };
        let mut q = PendingPingQueue::default();
        for i in 0..MAX_PENDING_PINGS {
            let entry = NodeEntry {
                id: NodeId::from_low_u64_be(i as u64 + 1),
                endpoint: ep.clone(),
            };
            assert!(q.push(entry, SystemTime::now()));
        }
        // Duplicate ID is rejected in O(1).
        let dup = NodeEntry {
            id: NodeId::from_low_u64_be(1),
            endpoint: ep.clone(),
        };
        assert!(q.contains(&dup.id));
        assert!(!q.push(dup.clone(), SystemTime::now()));
        // Exceeding MAX_PENDING_PINGS is rejected.
        let overflow = NodeEntry {
            id: NodeId::from_low_u64_be(MAX_PENDING_PINGS as u64 + 99),
            endpoint: ep,
        };
        assert!(!q.push(overflow, SystemTime::now()));
        // Pop removes from set so the ID can be queued again.
        let first = q.pop().unwrap();
        assert_eq!(first.node.id, dup.id);
        assert!(!q.contains(&dup.id));
        assert!(q.push(dup, SystemTime::now()));
    }

    #[test]
    fn discovery_round_ends_immediately_on_last_step() {
        let mut retries = 0;
        assert_eq!(
            advance_discovery_round(0, 1, false, false, &mut retries),
            Some(1)
        );
        assert_eq!(
            advance_discovery_round(0, 0, true, false, &mut retries),
            Some(1)
        );
        assert_eq!(
            advance_discovery_round(
                DISCOVERY_MAX_STEPS - 2,
                1,
                false,
                false,
                &mut retries,
            ),
            Some(DISCOVERY_MAX_STEPS - 1)
        );
        assert_eq!(
            advance_discovery_round(
                DISCOVERY_MAX_STEPS - 1,
                1,
                true,
                false,
                &mut retries,
            ),
            None
        );
        assert_eq!(
            advance_discovery_round(0, 0, false, false, &mut retries),
            None
        );
    }

    #[test]
    fn discovery_round_holds_step_when_class_blocked_by_in_flight() {
        let mut retries = 0;
        for expected in 1..=MAX_BLOCKED_RETRIES_PER_ROUND {
            assert_eq!(
                advance_discovery_round(1, 2, true, true, &mut retries),
                Some(1)
            );
            assert_eq!(retries, expected);
        }
        // Once retry cap is reached, round advances normally.
        assert_eq!(
            advance_discovery_round(1, 2, true, true, &mut retries),
            Some(2)
        );
    }

    #[test]
    fn find_node_timeout_without_chunks_is_inconclusive_for_all_queries() {
        let expected: SocketAddr = "127.0.0.1:32323".parse().unwrap();
        let req = FindNodeRequest::new(expected);
        assert!(!req.should_penalize_timeout());

        let mut partial = FindNodeRequest::new(expected);
        assert!(partial.record_chunk(expected, 1, 2, 0).unwrap());
        assert!(partial.should_penalize_timeout());
    }

    #[tokio::test]
    async fn discover_defers_find_node_while_ping_active_or_queued() {
        use crate::keylib::{Generator, Random};
        use crate::NetworkConfiguration;

        let keys = Random.generate().unwrap();
        let peer_id = NodeId::from_low_u64_be(77);
        let peer_entry = NodeEntry {
            id: peer_id,
            endpoint: NodeEndpoint {
                address: "127.0.0.1:32323".parse().unwrap(),
                udp_port: 32323,
            },
        };
        let mut net_cfg =
            NetworkConfiguration::new(1, DiscoveryConfiguration::default());
        net_cfg.discovery_enabled = true;
        net_cfg.discovery_config.expire_time = Duration::from_secs(60);
        net_cfg.discovery_config.discover_node_count = 4;
        let db = Arc::new(RwLock::new(NodeDatabase::new(None, 2)));
        db.write().insert_trusted(peer_entry.clone());
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ep = Arc::new(RwLock::new(NodeEndpoint {
            address: udp.local_addr().unwrap(),
            udp_port: udp.local_addr().unwrap().port(),
        }));
        let mut svc = DiscoveryService::new(&keys, ep, &net_cfg, db, udp);

        // Queued confirmation ping blocks both general and archive lookups.
        svc.confirm_liveness_pings
            .push(peer_entry.clone(), SystemTime::now());
        assert_eq!(svc.discover_general().await, (0, true));
        assert_eq!(svc.discover_archive().await, (0, true));
        assert!(svc.in_flight_find_nodes.is_empty());

        // Move to in_flight_pings: still blocks both classes.
        svc.confirm_liveness_pings.pop();
        let now_sys = SystemTime::now();
        svc.in_flight_pings.insert(
            peer_id,
            PingRequest {
                sent_at: Instant::now(),
                sent_system_time: now_sys,
                observed_at: now_sys,
                ping_drop_seq: 0,
                node: peer_entry,
                echo_hash: H256::zero(),
                source: ProbeSource::Direct,
                confirm_liveness: false,
            },
        );
        assert_eq!(svc.discover_general().await, (0, true));
        assert_eq!(svc.discover_archive().await, (0, true));
        assert!(svc.in_flight_find_nodes.is_empty());
    }

    #[test]
    fn record_chunk_accepts_ipv4_mapped_ipv6_sender_with_matching_port() {
        let expected: SocketAddr = "127.0.0.1:32323".parse().unwrap();
        let mapped_match: SocketAddr = "[::ffff:127.0.0.1]:32323".parse().unwrap();
        let mapped_wrong_port: SocketAddr =
            "[::ffff:127.0.0.1]:32324".parse().unwrap();

        let mut req = FindNodeRequest::new(expected);
        assert!(req.record_chunk(mapped_match, 1, 2, 0).unwrap());
        assert!(req.record_chunk(mapped_wrong_port, 1, 2, 1).is_err());
    }

    #[tokio::test]
    async fn confirm_liveness_pong_does_not_rollback_newer_tcp_endpoint() {
        use crate::keylib::{Generator, Random};
        use crate::wire::discovery::encode_discovery_packet;
        use crate::NetworkConfiguration;

        let local_keys = Random.generate().unwrap();
        let peer_keys = Random.generate().unwrap();
        let peer_id = *peer_keys.public();
        let old_ep = NodeEndpoint {
            address: "127.0.0.1:32323".parse().unwrap(),
            udp_port: 32323,
        };
        let new_ep = NodeEndpoint {
            address: "127.0.0.1:33333".parse().unwrap(),
            udp_port: 32323,
        };
        let mut net_cfg =
            NetworkConfiguration::new(1, DiscoveryConfiguration::default());
        net_cfg.discovery_enabled = true;
        net_cfg.discovery_config.expire_time = Duration::from_secs(60);
        let db = Arc::new(RwLock::new(NodeDatabase::new(None, 2)));
        db.write().insert_trusted(NodeEntry {
            id: peer_id,
            endpoint: old_ep.clone(),
        });
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local_ep = Arc::new(RwLock::new(NodeEndpoint {
            address: udp.local_addr().unwrap(),
            udp_port: udp.local_addr().unwrap().port(),
        }));
        let mut svc =
            DiscoveryService::new(&local_keys, local_ep.clone(), &net_cfg, db.clone(), udp);

        let echo_hash = H256::from_low_u64_be(42);
        let sent_system_time = SystemTime::now();
        svc.in_flight_pings.insert(
            peer_id,
            PingRequest {
                sent_at: Instant::now(),
                sent_system_time,
                observed_at: sent_system_time,
                ping_drop_seq: 0,
                node: NodeEntry {
                    id: peer_id,
                    endpoint: old_ep.clone(),
                },
                echo_hash,
                source: ProbeSource::Direct,
                confirm_liveness: true,
            },
        );

        // Session updates peer's TCP endpoint while UDP port stays the same.
        db.write().insert_with_token(
            NodeEntry {
                id: peer_id,
                endpoint: new_ep.clone(),
            },
            7,
        );

        let pong = DiscoveryPacket::Pong {
            to: local_ep.read().clone(),
            echo_hash,
            expire_timestamp: svc.config.expire_timestamp(),
        };
        let (raw, _hash) =
            encode_discovery_packet(&pong, peer_keys.secret()).unwrap();
        svc.on_datagram(&raw, old_ep.udp_address()).await.unwrap();

        let stored = db.read().get(&peer_id, true).unwrap().clone();
        assert_eq!(stored.endpoint.address, new_ep.address);
        assert_eq!(stored.endpoint.udp_port, new_ep.udp_port);
        assert!(stored.last_contact.is_some());

        // Ordinary Pong (confirm_liveness: false) must also preserve the newer
        // trusted TCP endpoint.
        let echo_hash_2 = H256::from_low_u64_be(43);
        svc.in_flight_pings.insert(
            peer_id,
            PingRequest {
                sent_at: Instant::now(),
                sent_system_time,
                observed_at: sent_system_time,
                ping_drop_seq: 0,
                node: NodeEntry {
                    id: peer_id,
                    endpoint: old_ep.clone(),
                },
                echo_hash: echo_hash_2,
                source: ProbeSource::Direct,
                confirm_liveness: false,
            },
        );
        let pong_2 = DiscoveryPacket::Pong {
            to: local_ep.read().clone(),
            echo_hash: echo_hash_2,
            expire_timestamp: svc.config.expire_timestamp(),
        };
        let (raw_2, _) =
            encode_discovery_packet(&pong_2, peer_keys.secret()).unwrap();
        svc.on_datagram(&raw_2, old_ep.udp_address()).await.unwrap();
        let stored_2 = db.read().get(&peer_id, true).unwrap().clone();
        assert_eq!(stored_2.endpoint.address, new_ep.address);
        assert_eq!(stored_2.endpoint.udp_port, new_ep.udp_port);

        // Ordinary Pong for an untrusted peer whose TCP endpoint was updated
        // while the ping was in flight must promote without rolling back.
        let peer2_keys = Random.generate().unwrap();
        let peer2_id = *peer2_keys.public();
        let p2_old = NodeEndpoint {
            address: "127.0.0.1:34323".parse().unwrap(),
            udp_port: 34323,
        };
        let p2_new = NodeEndpoint {
            address: "127.0.0.1:35333".parse().unwrap(),
            udp_port: 34323,
        };
        {
            let mut w = db.write();
            w.insert_with_token(
                NodeEntry {
                    id: peer2_id,
                    endpoint: p2_new.clone(),
                },
                8,
            );
            w.set_tag(peer2_id, NODE_TAG_NODE_TYPE, NODE_TAG_ARCHIVE);
        }
        let echo_hash_3 = H256::from_low_u64_be(44);
        svc.in_flight_pings.insert(
            peer2_id,
            PingRequest {
                sent_at: Instant::now(),
                sent_system_time,
                observed_at: sent_system_time,
                ping_drop_seq: 0,
                node: NodeEntry {
                    id: peer2_id,
                    endpoint: p2_old.clone(),
                },
                echo_hash: echo_hash_3,
                source: ProbeSource::Direct,
                confirm_liveness: false,
            },
        );
        let pong_3 = DiscoveryPacket::Pong {
            to: local_ep.read().clone(),
            echo_hash: echo_hash_3,
            expire_timestamp: svc.config.expire_timestamp(),
        };
        let (raw_3, _) =
            encode_discovery_packet(&pong_3, peer2_keys.secret()).unwrap();
        svc.on_datagram(&raw_3, p2_old.udp_address()).await.unwrap();
        let stored_p2 = db.read().get(&peer2_id, true).unwrap().clone();
        assert_eq!(stored_p2.endpoint.address, p2_new.address);
        assert_eq!(stored_p2.endpoint.udp_port, p2_new.udp_port);
        assert_eq!(
            stored_p2.tags.get(NODE_TAG_NODE_TYPE).map(String::as_str),
            Some(NODE_TAG_ARCHIVE)
        );
        assert!(db
            .read()
            .sample_trusted_node_ids_with_tag(
                4,
                &NODE_TAG_NODE_TYPE.to_string(),
                &NODE_TAG_ARCHIVE.to_string(),
            )
            .contains(&peer2_id));
    }

    #[tokio::test]
    async fn check_timestamp_rejects_past_and_far_future() {
        use crate::keylib::{Generator, Random};
        use crate::NetworkConfiguration;
        use std::time::Duration;

        let local_keys = Random.generate().unwrap();
        let mut disc_cfg = DiscoveryConfiguration::default();
        disc_cfg.expire_time = Duration::from_secs(20);
        let net_cfg = NetworkConfiguration::new(1, disc_cfg);
        let db = Arc::new(RwLock::new(NodeDatabase::new(None, 2)));
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local_ep = Arc::new(RwLock::new(NodeEndpoint {
            address: udp.local_addr().unwrap(),
            udp_port: udp.local_addr().unwrap().port(),
        }));
        let svc = DiscoveryService::new(&local_keys, local_ep, &net_cfg, db, udp);

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(matches!(svc.check_timestamp(now.saturating_sub(10)), Err(Error::Expired)));
        assert!(svc.check_timestamp(now.saturating_add(10)).is_ok());
        assert!(matches!(svc.check_timestamp(now.saturating_add(3600)), Err(Error::Expired)));
        assert!(matches!(svc.check_timestamp(u64::MAX), Err(Error::Expired)));
    }

    #[tokio::test]
    async fn find_node_filters_untagged_and_tagged_results_by_ip_filter() {
        use crate::keylib::{Generator, Random};
        use crate::NetworkConfiguration;

        let local_keys = Random.generate().unwrap();
        let mut net_cfg =
            NetworkConfiguration::new(1, DiscoveryConfiguration::default());
        net_cfg.discovery_config.discover_node_count = 1;
        net_cfg.discovery_config.expire_time = Duration::from_secs(60);
        let db = Arc::new(RwLock::new(NodeDatabase::new(None, 2)));
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local_ep = Arc::new(RwLock::new(NodeEndpoint {
            address: udp.local_addr().unwrap(),
            udp_port: udp.local_addr().unwrap().port(),
        }));
        let mut svc =
            DiscoveryService::new(&local_keys, local_ep, &net_cfg, db.clone(), udp);
        svc.ip_filter = IpFilter::parse("none 203.0.113.0/24").unwrap();

        let allowed_id = NodeId::from_low_u64_be(1);
        let blocked_id = NodeId::from_low_u64_be(2);
        {
            let mut w = db.write();
            w.insert_trusted(NodeEntry {
                id: allowed_id,
                endpoint: NodeEndpoint {
                    address: "203.0.113.10:32323".parse().unwrap(),
                    udp_port: 32323,
                },
            });
            w.set_tag(allowed_id, NODE_TAG_NODE_TYPE, NODE_TAG_ARCHIVE);
            w.insert_trusted(NodeEntry {
                id: blocked_id,
                endpoint: NodeEndpoint {
                    address: "198.51.100.10:32323".parse().unwrap(),
                    udp_port: 32323,
                },
            });
            w.set_tag(blocked_id, NODE_TAG_NODE_TYPE, NODE_TAG_ARCHIVE);
        }

        let peer_keys = Random.generate().unwrap();
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let receiver_addr = receiver.local_addr().unwrap();

        for (tag_key, tag_value) in [
            (None, None),
            (
                Some(NODE_TAG_NODE_TYPE.to_string()),
                Some(NODE_TAG_ARCHIVE.to_string()),
            ),
        ] {
            // Reset per-IP FIND_NODES throttling between the two sub-cases.
            svc.find_nodes_throttling =
                TimeWindowBucket::new(std::time::Duration::from_secs(60), 10);
            let req = DiscoveryPacket::FindNode {
                tag_key,
                tag_value,
                expire_timestamp: svc.config.expire_timestamp(),
            };
            let (raw, _) = encode_discovery_packet(&req, peer_keys.secret()).unwrap();
            svc.on_datagram(&raw, receiver_addr).await.unwrap();

            let mut buf = [0u8; MAX_DATAGRAM_SIZE + 1];
            let (len, _) =
                tokio::time::timeout(std::time::Duration::from_secs(1), receiver.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
            let decoded = decode_discovery_packet(&buf[..len]).unwrap().unwrap();
            match decoded.packet {
                DiscoveryPacket::Neighbours { neighbors, .. } => {
                    assert_eq!(neighbors.len(), 1);
                    assert_eq!(neighbors[0].id, allowed_id);
                }
                _ => panic!("expected Neighbours packet"),
            }
        }
    }

    #[tokio::test]
    async fn ordinary_pong_updates_stale_disconnected_tcp_port_and_discards_untrusted_different_udp_pong()
    {
        use crate::keylib::{Generator, Random};
        use crate::NetworkConfiguration;

        let local_keys = Random.generate().unwrap();
        let mut net_cfg =
            NetworkConfiguration::new(1, DiscoveryConfiguration::default());
        net_cfg.discovery_config.expire_time = Duration::from_secs(60);
        let db = Arc::new(RwLock::new(NodeDatabase::new(None, 2)));
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local_ep = Arc::new(RwLock::new(NodeEndpoint {
            address: udp.local_addr().unwrap(),
            udp_port: udp.local_addr().unwrap().port(),
        }));
        let mut svc =
            DiscoveryService::new(&local_keys, local_ep.clone(), &net_cfg, db.clone(), udp);

        // Case 1: disconnected trusted node with stale TCP port and same UDP port.
        let peer1_keys = Random.generate().unwrap();
        let peer1_id = *peer1_keys.public();
        let p1_old = NodeEndpoint {
            address: "198.51.100.20:32323".parse().unwrap(),
            udp_port: 32323,
        };
        let p1_new = NodeEndpoint {
            address: "198.51.100.20:32324".parse().unwrap(),
            udp_port: 32323,
        };
        let sent_system_time = SystemTime::now();
        db.write().insert_trusted(NodeEntry {
            id: peer1_id,
            endpoint: p1_old.clone(),
        });
        let echo_hash_1 = H256::from_low_u64_be(51);
        svc.in_flight_pings.insert(
            peer1_id,
            PingRequest {
                sent_at: Instant::now(),
                sent_system_time,
                observed_at: sent_system_time,
                ping_drop_seq: 0,
                node: NodeEntry {
                    id: peer1_id,
                    endpoint: p1_new.clone(),
                },
                echo_hash: echo_hash_1,
                source: ProbeSource::Direct,
                confirm_liveness: false,
            },
        );
        let pong_1 = DiscoveryPacket::Pong {
            to: local_ep.read().clone(),
            echo_hash: echo_hash_1,
            expire_timestamp: svc.config.expire_timestamp(),
        };
        let (raw_1, _) = encode_discovery_packet(&pong_1, peer1_keys.secret()).unwrap();
        svc.on_datagram(&raw_1, p1_new.udp_address()).await.unwrap();
        assert_eq!(
            db.read().get(&peer1_id, true).unwrap().endpoint,
            p1_new
        );

        // Case 2: active untrusted node on new UDP endpoint must NOT be promoted
        // by a stale Pong from its old UDP endpoint.
        let peer2_keys = Random.generate().unwrap();
        let peer2_id = *peer2_keys.public();
        let p2_old = NodeEndpoint {
            address: "198.51.100.21:32323".parse().unwrap(),
            udp_port: 32323,
        };
        let p2_new = NodeEndpoint {
            address: "198.51.100.21:32324".parse().unwrap(),
            udp_port: 32324,
        };
        db.write().insert_with_token(
            NodeEntry {
                id: peer2_id,
                endpoint: p2_new.clone(),
            },
            9,
        );
        let echo_hash_2 = H256::from_low_u64_be(52);
        svc.in_flight_pings.insert(
            peer2_id,
            PingRequest {
                sent_at: Instant::now(),
                sent_system_time,
                observed_at: sent_system_time,
                ping_drop_seq: 0,
                node: NodeEntry {
                    id: peer2_id,
                    endpoint: p2_old.clone(),
                },
                echo_hash: echo_hash_2,
                source: ProbeSource::Direct,
                confirm_liveness: false,
            },
        );
        let pong_2 = DiscoveryPacket::Pong {
            to: local_ep.read().clone(),
            echo_hash: echo_hash_2,
            expire_timestamp: svc.config.expire_timestamp(),
        };
        let (raw_2, _) = encode_discovery_packet(&pong_2, peer2_keys.secret()).unwrap();
        svc.on_datagram(&raw_2, p2_old.udp_address()).await.unwrap();
        assert!(db.read().get(&peer2_id, true).is_none());
        assert_eq!(
            db.read().get(&peer2_id, false).unwrap().endpoint,
            p2_new
        );
    }

    #[tokio::test]
    async fn drop_peer_invalidates_discovery_probes_and_discards_stale_pong() {
        use crate::keylib::{Generator, Random};
        use crate::NetworkConfiguration;

        let local_keys = Random.generate().unwrap();
        let peer_keys = Random.generate().unwrap();
        let peer_id = *peer_keys.public();
        let peer_ep = NodeEndpoint {
            address: "198.51.100.30:32323".parse().unwrap(),
            udp_port: 32323,
        };
        let peer_entry = NodeEntry {
            id: peer_id,
            endpoint: peer_ep.clone(),
        };
        let mut net_cfg =
            NetworkConfiguration::new(1, DiscoveryConfiguration::default());
        net_cfg.discovery_config.expire_time = Duration::from_secs(60);
        let db = Arc::new(RwLock::new(NodeDatabase::new(None, 2)));
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local_ep = Arc::new(RwLock::new(NodeEndpoint {
            address: udp.local_addr().unwrap(),
            udp_port: udp.local_addr().unwrap().port(),
        }));
        let mut svc =
            DiscoveryService::new(&local_keys, local_ep.clone(), &net_cfg, db.clone(), udp);

        let initial_seq = db.read().current_drop_seq();
        let echo_hash = H256::from_low_u64_be(99);
        svc.in_flight_pings.insert(
            peer_id,
            PingRequest {
                sent_at: Instant::now(),
                sent_system_time: SystemTime::now(),
                observed_at: SystemTime::now(),
                ping_drop_seq: initial_seq,
                node: peer_entry.clone(),
                echo_hash,
                source: ProbeSource::Direct,
                confirm_liveness: false,
            },
        );
        svc.confirm_liveness_pings
            .push(peer_entry.clone(), SystemTime::now());
        svc.adding_nodes.push(peer_entry.clone(), SystemTime::now());
        svc.general_discovery_nodes.insert(peer_id);
        svc.archive_discovery_nodes.insert(peer_id);
        svc.in_flight_find_nodes
            .insert(peer_id, FindNodeRequest::new(peer_ep.udp_address()));

        // Invalidation clears all queued and in-flight discovery state.
        svc.invalidate_node(&peer_id);
        assert!(svc.in_flight_pings.is_empty());
        assert!(svc.in_flight_find_nodes.is_empty());
        assert!(!svc.confirm_liveness_pings.contains(&peer_id));
        assert!(!svc.adding_nodes.contains(&peer_id));
        assert!(!svc.general_discovery_nodes.contains(&peer_id));
        assert!(!svc.archive_discovery_nodes.contains(&peer_id));

        // Even if a pre-drop Ping remained in flight, advancing drop_seq must
        // prevent its Pong from re-inserting the dropped peer.
        svc.in_flight_pings.insert(
            peer_id,
            PingRequest {
                sent_at: Instant::now(),
                sent_system_time: SystemTime::now(),
                observed_at: SystemTime::now(),
                ping_drop_seq: initial_seq,
                node: peer_entry,
                echo_hash,
                source: ProbeSource::Direct,
                confirm_liveness: false,
            },
        );
        db.write().remove_dropped(&peer_id);
        let pong = DiscoveryPacket::Pong {
            to: local_ep.read().clone(),
            echo_hash,
            expire_timestamp: svc.config.expire_timestamp(),
        };
        let (raw, _) = encode_discovery_packet(&pong, peer_keys.secret()).unwrap();
        svc.on_datagram(&raw, peer_ep.udp_address()).await.unwrap();
        assert!(db.read().get(&peer_id, true).is_none());
        assert!(db.read().get(&peer_id, false).is_none());
    }

    #[tokio::test]
    async fn expired_ping_and_find_node_skip_failure_after_newer_success() {
        use cfxkey::{Generator, Random};
        use std::time::Duration;
        let local_keys = Random.generate().unwrap();
        let peer_keys = Random.generate().unwrap();
        let peer_id = *peer_keys.public();
        let peer_ep = NodeEndpoint {
            address: "10.77.0.1:32323".parse().unwrap(),
            udp_port: 32323,
        };
        let peer_entry = NodeEntry {
            id: peer_id,
            endpoint: peer_ep.clone(),
        };
        let db = Arc::new(RwLock::new(NodeDatabase::new(None, 0)));
        db.write().insert_trusted(peer_entry.clone());

        let mut net_cfg =
            NetworkConfiguration::new(1, DiscoveryConfiguration::default());
        net_cfg.discovery_config.ping_timeout = Duration::from_millis(10);
        net_cfg.discovery_config.find_node_timeout = Duration::from_millis(10);
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local_ep = Arc::new(RwLock::new(NodeEndpoint {
            address: udp.local_addr().unwrap(),
            udp_port: udp.local_addr().unwrap().port(),
        }));
        let mut svc =
            DiscoveryService::new(&local_keys, local_ep, &net_cfg, db.clone(), udp);

        let sent_sys = SystemTime::now() - Duration::from_secs(5);
        let sent_inst = Instant::now() - Duration::from_secs(1);

        // Case 1: Active TCP stream_token after Ping was sent.
        db.write().insert_with_token(peer_entry.clone(), 1);
        svc.in_flight_pings.insert(
            peer_id,
            PingRequest {
                sent_at: sent_inst,
                sent_system_time: sent_sys,
                observed_at: sent_sys,
                ping_drop_seq: db.read().current_drop_seq(),
                node: peer_entry.clone(),
                echo_hash: H256::from_low_u64_be(1),
                source: ProbeSource::Direct,
                confirm_liveness: false,
            },
        );
        svc.round().await;
        assert!(matches!(
            db.read().get(&peer_id, true).unwrap().last_contact,
            Some(NodeContact::Success(_))
        ));

        // Case 2: Stream closed, but last_connected/last_contact is newer than
        // the timed-out FindNode.
        db.write().clear_stream_token(&peer_id, 1);
        svc.in_flight_find_nodes.insert(
            peer_id,
            FindNodeRequest {
                sent_at: sent_inst,
                sent_system_time: sent_sys,
                endpoint: peer_ep.udp_address(),
                num_chunks: 2,
                received_chunks: HashSet::from([0]),
            },
        );
        svc.round().await;
        assert!(matches!(
            db.read().get(&peer_id, true).unwrap().last_contact,
            Some(NodeContact::Success(_))
        ));
    }

    #[tokio::test]
    async fn discovery_finds_remaining_unqueried_general_and_archive_peers() {
        use cfxkey::{Generator, Random};
        let local_keys = Random.generate().unwrap();
        let db = Arc::new(RwLock::new(NodeDatabase::new(None, 0)));
        let mut all_ids = Vec::new();
        for i in 0..20u16 {
            let id = NodeId::from_low_u64_be(500 + i as u64);
            let addr: SocketAddr = format!("127.0.0.1:{}", 41000 + i)
                .parse()
                .unwrap();
            db.write().insert_trusted(NodeEntry {
                id,
                endpoint: NodeEndpoint {
                    address: addr,
                    udp_port: addr.port(),
                },
            });
            db.write().set_tag(id, NODE_TAG_NODE_TYPE, NODE_TAG_ARCHIVE);
            all_ids.push(id);
        }
        let remaining = all_ids.pop().unwrap();

        let mut net_cfg =
            NetworkConfiguration::new(1, DiscoveryConfiguration::default());
        net_cfg.discovery_config.discover_node_count = 1;
        net_cfg.discovery_config.expire_time = Duration::from_secs(60);
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local_ep = Arc::new(RwLock::new(NodeEndpoint {
            address: udp.local_addr().unwrap(),
            udp_port: udp.local_addr().unwrap().port(),
        }));
        let mut svc =
            DiscoveryService::new(&local_keys, local_ep, &net_cfg, db, udp);

        for id in &all_ids {
            svc.general_discovery_nodes.insert(*id);
            svc.archive_discovery_nodes.insert(*id);
        }

        let (gen_sent, _) = svc.discover_general().await;
        assert_eq!(gen_sent, 1);
        assert!(svc.in_flight_find_nodes.contains_key(&remaining));

        svc.in_flight_find_nodes.clear();
        let (arch_sent, _) = svc.discover_archive().await;
        assert_eq!(arch_sent, 1);
        assert!(svc.in_flight_find_nodes.contains_key(&remaining));
    }

    #[tokio::test]
    async fn pong_for_never_dropped_peer_accepted_after_4096_unrelated_drops() {
        use cfxkey::{Generator, Random};
        let local_keys = Random.generate().unwrap();
        let peer_keys = Random.generate().unwrap();
        let peer_id = *peer_keys.public();
        let peer_ep = NodeEndpoint {
            address: "10.99.0.1:32323".parse().unwrap(),
            udp_port: 32323,
        };
        let peer_entry = NodeEntry {
            id: peer_id,
            endpoint: peer_ep.clone(),
        };
        let db = Arc::new(RwLock::new(NodeDatabase::new(None, 0)));
        for i in 0..4100u64 {
            db.write().remove_dropped(&NodeId::from_low_u64_be(10_000 + i));
        }

        let mut net_cfg =
            NetworkConfiguration::new(1, DiscoveryConfiguration::default());
        net_cfg.discovery_config.expire_time = Duration::from_secs(60);
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local_ep = Arc::new(RwLock::new(NodeEndpoint {
            address: udp.local_addr().unwrap(),
            udp_port: udp.local_addr().unwrap().port(),
        }));
        let mut svc =
            DiscoveryService::new(&local_keys, local_ep.clone(), &net_cfg, db.clone(), udp);

        let echo_hash = H256::from_low_u64_be(77);
        let ping_drop_seq = db.read().current_drop_seq();
        svc.in_flight_pings.insert(
            peer_id,
            PingRequest {
                sent_at: Instant::now(),
                sent_system_time: SystemTime::now(),
                observed_at: SystemTime::now(),
                ping_drop_seq,
                node: peer_entry,
                echo_hash,
                source: ProbeSource::Direct,
                confirm_liveness: false,
            },
        );
        // Drop yet another unrelated peer while the Ping is in flight.
        db.write().remove_dropped(&NodeId::from_low_u64_be(99_999));

        let pong = DiscoveryPacket::Pong {
            to: local_ep.read().clone(),
            echo_hash,
            expire_timestamp: svc.config.expire_timestamp(),
        };
        let (raw, _) = encode_discovery_packet(&pong, peer_keys.secret()).unwrap();
        svc.on_datagram(&raw, peer_ep.udp_address()).await.unwrap();
        assert!(db.read().get(&peer_id, true).is_some());
    }

    #[tokio::test]
    async fn pre_auth_throttling_drops_invalid_signature_flood_before_recovery() {
        use cfxkey::{Generator, Random};
        use keccak_hash::keccak;

        let local_keys = Random.generate().unwrap();
        let mut net_cfg =
            NetworkConfiguration::new(1, DiscoveryConfiguration::default());
        net_cfg.discovery_config.throttling_interval =
            std::time::Duration::from_secs(60);
        net_cfg.discovery_config.throttling_limit_ping = 2;
        net_cfg.discovery_config.throttling_limit_find_nodes = 2;
        let db = Arc::new(RwLock::new(NodeDatabase::new(None, 0)));
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local_ep = Arc::new(RwLock::new(NodeEndpoint {
            address: udp.local_addr().unwrap(),
            udp_port: udp.local_addr().unwrap().port(),
        }));
        let mut svc =
            DiscoveryService::new(&local_keys, local_ep, &net_cfg, db, udp);

        // Build a datagram with a valid packet hash but garbage signature.
        let mut bad = vec![UDP_PROTOCOL_DISCOVERY];
        bad.resize(1 + 32 + 65, 0xaa);
        bad.extend_from_slice(&[0x01, 0xc0, 0x00, 0x00, 0x00]);
        let h = keccak(&bad[(1 + 32)..]);
        bad[1..=32].copy_from_slice(h.as_bytes());

        let from: SocketAddr = "10.77.0.1:32323".parse().unwrap();
        let mut throttled = false;
        for _ in 0..200 {
            match svc.on_datagram(&bad, from).await {
                Err(Error::Throttling(ThrottlingReason::PacketThrottled(
                    "DISCOVERY_PRE_AUTH",
                ))) => {
                    throttled = true;
                    break;
                }
                Err(_) => {}
                Ok(()) => {}
            }
        }
        assert!(throttled, "invalid-signature flood must hit pre-auth throttle");
    }

    #[tokio::test]
    async fn ping_from_different_udp_endpoint_does_not_refresh_old_endpoint_reputation() {
        use cfxkey::{Generator, Random};

        let local_keys = Random.generate().unwrap();
        let peer_keys = Random.generate().unwrap();
        let peer_id = *peer_keys.public();
        let old_ep = NodeEndpoint {
            address: "10.88.1.1:32323".parse().unwrap(),
            udp_port: 32323,
        };
        let new_addr: SocketAddr = "127.0.0.1:45555".parse().unwrap();
        let db = Arc::new(RwLock::new(NodeDatabase::new(None, 0)));
        {
            let mut w = db.write();
            w.insert_trusted(NodeEntry {
                id: peer_id,
                endpoint: old_ep.clone(),
            });
            w.note_failure(&peer_id, false, true);
        }
        let before_contact = db.read().get(&peer_id, true).unwrap().last_contact;
        assert!(matches!(before_contact, Some(NodeContact::Failure(_))));

        let mut net_cfg =
            NetworkConfiguration::new(1, DiscoveryConfiguration::default());
        net_cfg.discovery_config.max_nodes_ping = 4;
        net_cfg.discovery_config.expire_time =
            std::time::Duration::from_secs(60);
        net_cfg.discovery_config.throttling_interval =
            std::time::Duration::from_secs(1);
        net_cfg.discovery_config.throttling_limit_ping = 10;
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local_ep = Arc::new(RwLock::new(NodeEndpoint {
            address: udp.local_addr().unwrap(),
            udp_port: udp.local_addr().unwrap().port(),
        }));
        let mut svc =
            DiscoveryService::new(&local_keys, local_ep.clone(), &net_cfg, db.clone(), udp);

        let ping = DiscoveryPacket::Ping {
            version: DISCOVER_PROTOCOL_VERSION,
            from: NodeEndpoint {
                address: new_addr,
                udp_port: new_addr.port(),
            },
            to: local_ep.read().clone(),
            expire_timestamp: svc.config.expire_timestamp(),
        };
        let (raw, _) = encode_discovery_packet(&ping, peer_keys.secret()).unwrap();
        svc.on_datagram(&raw, new_addr).await.unwrap();

        let after_contact = db.read().get(&peer_id, true).unwrap().last_contact;
        assert!(
            matches!(after_contact, Some(NodeContact::Failure(_))),
            "Ping from moved UDP endpoint must not mark old endpoint healthy"
        );
        assert!(
            svc.in_flight_pings.contains_key(&peer_id),
            "Ping from moved UDP endpoint should trigger a separate probe"
        );
    }

    #[tokio::test]
    async fn zero_max_nodes_ping_does_not_queue_seeds_or_starve_find_node() {
        use cfxkey::{Generator, Random};

        let local_keys = Random.generate().unwrap();
        let net_cfg =
            NetworkConfiguration::new(1, DiscoveryConfiguration::default());
        assert_eq!(net_cfg.discovery_config.max_nodes_ping, 0);
        let db = Arc::new(RwLock::new(NodeDatabase::new(None, 0)));
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local_ep = Arc::new(RwLock::new(NodeEndpoint {
            address: udp.local_addr().unwrap(),
            udp_port: udp.local_addr().unwrap().port(),
        }));
        let mut svc =
            DiscoveryService::new(&local_keys, local_ep, &net_cfg, db, udp);
        let seed = NodeEntry {
            id: NodeId::from_low_u64_be(999),
            endpoint: NodeEndpoint {
                address: "203.0.113.99:32323".parse().unwrap(),
                udp_port: 32323,
            },
        };
        svc.try_ping(seed.clone()).await;
        svc.try_confirm_liveness_ping(seed).await;
        assert!(svc.adding_nodes.is_empty());
        assert!(svc.confirm_liveness_pings.is_empty());
        assert!(svc.in_flight_pings.is_empty());
    }

    #[tokio::test]
    async fn pong_from_wrong_udp_socket_does_not_consume_pending_ping() {
        use cfxkey::{Generator, Random};

        let local_keys = Random.generate().unwrap();
        let peer_keys = Random.generate().unwrap();
        let peer_id = *peer_keys.public();
        let expected_ep = NodeEndpoint {
            address: "127.0.0.1:41001".parse().unwrap(),
            udp_port: 41001,
        };
        let wrong_addr: SocketAddr = "127.0.0.1:49999".parse().unwrap();
        let db = Arc::new(RwLock::new(NodeDatabase::new(None, 0)));
        let mut net_cfg =
            NetworkConfiguration::new(1, DiscoveryConfiguration::default());
        net_cfg.discovery_config.max_nodes_ping = 4;
        net_cfg.discovery_config.expire_time =
            std::time::Duration::from_secs(60);
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local_ep = Arc::new(RwLock::new(NodeEndpoint {
            address: udp.local_addr().unwrap(),
            udp_port: udp.local_addr().unwrap().port(),
        }));
        let mut svc =
            DiscoveryService::new(&local_keys, local_ep.clone(), &net_cfg, db.clone(), udp);
        let echo_hash = H256::from_low_u64_be(321);
        let now_sys = SystemTime::now();
        svc.in_flight_pings.insert(
            peer_id,
            PingRequest {
                sent_at: Instant::now(),
                sent_system_time: now_sys,
                observed_at: now_sys,
                ping_drop_seq: 0,
                node: NodeEntry {
                    id: peer_id,
                    endpoint: expected_ep.clone(),
                },
                echo_hash,
                source: ProbeSource::Direct,
                confirm_liveness: false,
            },
        );
        let pong = DiscoveryPacket::Pong {
            to: local_ep.read().clone(),
            echo_hash,
            expire_timestamp: svc.config.expire_timestamp(),
        };
        let (raw, _) = encode_discovery_packet(&pong, peer_keys.secret()).unwrap();

        // Wrong source socket must be ignored without consuming the pending ping.
        svc.on_datagram(&raw, wrong_addr).await.unwrap();
        assert!(svc.in_flight_pings.contains_key(&peer_id));
        assert!(db.read().get(&peer_id, true).is_none());

        // Matching source socket consumes the pending ping and inserts the peer.
        svc.on_datagram(&raw, expected_ep.udp_address()).await.unwrap();
        assert!(!svc.in_flight_pings.contains_key(&peer_id));
        assert!(db.read().get(&peer_id, true).is_some());
    }

    #[tokio::test]
    async fn queued_candidate_preserves_observed_at_and_does_not_rollback_tcp_port() {
        use cfxkey::{Generator, Random};
        use std::time::Duration;

        let local_keys = Random.generate().unwrap();
        let peer_keys = Random.generate().unwrap();
        let peer_id = *peer_keys.public();
        let stale_ep = NodeEndpoint {
            address: "127.0.0.1:42001".parse().unwrap(),
            udp_port: 42001,
        };
        let newer_ep = NodeEndpoint {
            address: "127.0.0.1:42999".parse().unwrap(),
            udp_port: 42001,
        };
        let db = Arc::new(RwLock::new(NodeDatabase::new(None, 0)));
        let mut net_cfg =
            NetworkConfiguration::new(1, DiscoveryConfiguration::default());
        net_cfg.discovery_config.max_nodes_ping = 1;
        net_cfg.discovery_config.expire_time = Duration::from_secs(60);
        net_cfg.discovery_config.ping_timeout = Duration::from_secs(60);
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local_ep = Arc::new(RwLock::new(NodeEndpoint {
            address: udp.local_addr().unwrap(),
            udp_port: udp.local_addr().unwrap().port(),
        }));
        let mut svc =
            DiscoveryService::new(&local_keys, local_ep.clone(), &net_cfg, db.clone(), udp);

        let t0 = SystemTime::now() - Duration::from_secs(10);
        svc.adding_nodes.push(
            NodeEntry {
                id: peer_id,
                endpoint: stale_ep.clone(),
            },
            t0,
        );

        // Newer HELLO updates TCP port and disconnects before the queued ping is sent.
        db.write().insert_with_token(
            NodeEntry {
                id: peer_id,
                endpoint: newer_ep.clone(),
            },
            1,
        );
        db.write().clear_stream_token(&peer_id, 1);

        // Drain the queued candidate so send_ping runs at T2 > T1.
        svc.round().await;
        let req = svc
            .in_flight_pings
            .get(&peer_id)
            .expect("queued candidate should have been pinged");
        assert_eq!(req.observed_at, t0);
        let echo_hash = req.echo_hash;

        let pong = DiscoveryPacket::Pong {
            to: local_ep.read().clone(),
            echo_hash,
            expire_timestamp: svc.config.expire_timestamp(),
        };
        let (raw, _) = encode_discovery_packet(&pong, peer_keys.secret()).unwrap();
        svc.on_datagram(&raw, stale_ep.udp_address()).await.unwrap();

        assert_eq!(
            db.read().get(&peer_id, true).unwrap().endpoint.address,
            newer_ep.address,
            "Pong for queued candidate must not roll back newer TCP port"
        );
    }

    #[tokio::test]
    async fn ping_seed_nodes_captures_single_observed_at_before_sampling() {
        use cfxkey::{Generator, Random};
        use std::time::Duration;

        let local_keys = Random.generate().unwrap();
        let peer1_id = *Random.generate().unwrap().public();
        let peer2_id = *Random.generate().unwrap().public();
        let db = Arc::new(RwLock::new(NodeDatabase::new(None, 0)));
        {
            let mut w = db.write();
            w.insert_trusted(NodeEntry {
                id: peer1_id,
                endpoint: NodeEndpoint {
                    address: "127.0.0.1:43001".parse().unwrap(),
                    udp_port: 43001,
                },
            });
            w.insert_trusted(NodeEntry {
                id: peer2_id,
                endpoint: NodeEndpoint {
                    address: "127.0.0.1:43002".parse().unwrap(),
                    udp_port: 43002,
                },
            });
        }
        let mut net_cfg =
            NetworkConfiguration::new(1, DiscoveryConfiguration::default());
        net_cfg.discovery_config.max_nodes_ping = 4;
        net_cfg.discovery_config.discover_node_count = 512;
        net_cfg.discovery_config.expire_time = Duration::from_secs(60);
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local_ep = Arc::new(RwLock::new(NodeEndpoint {
            address: udp.local_addr().unwrap(),
            udp_port: udp.local_addr().unwrap().port(),
        }));
        let mut svc =
            DiscoveryService::new(&local_keys, local_ep, &net_cfg, db, udp);

        let before = SystemTime::now();
        svc.ping_seed_nodes().await;
        let after = SystemTime::now();
        let obs1 = svc.in_flight_pings.get(&peer1_id).unwrap().observed_at;
        let obs2 = svc.in_flight_pings.get(&peer2_id).unwrap().observed_at;
        assert!(before <= obs1 && obs1 <= after);
        assert_eq!(obs1, obs2);
    }

    #[tokio::test]
    async fn matched_pong_immediately_drains_confirmations_then_fifo_candidates_ahead_of_new_arrivals()
    {
        use cfxkey::{Generator, Random};

        let local_keys = Random.generate().unwrap();
        let active_keys = Random.generate().unwrap();
        let active_id = *active_keys.public();
        let confirm_id = *Random.generate().unwrap().public();
        let fifo_id = *Random.generate().unwrap().public();
        let newcomer_id = *Random.generate().unwrap().public();
        let peer_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer_sock.local_addr().unwrap();

        let db = Arc::new(RwLock::new(NodeDatabase::new(None, 0)));
        let mut net_cfg =
            NetworkConfiguration::new(1, DiscoveryConfiguration::default());
        net_cfg.discovery_config.max_nodes_ping = 1;
        net_cfg.discovery_config.expire_time = Duration::from_secs(60);
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local_ep = Arc::new(RwLock::new(NodeEndpoint {
            address: udp.local_addr().unwrap(),
            udp_port: udp.local_addr().unwrap().port(),
        }));
        let mut svc =
            DiscoveryService::new(&local_keys, local_ep, &net_cfg, db, udp);

        let mk_entry = |id, port| NodeEntry {
            id,
            endpoint: NodeEndpoint {
                address: format!("127.0.0.1:{}", port).parse().unwrap(),
                udp_port: port,
            },
        };
        let active_entry = NodeEntry {
            id: active_id,
            endpoint: NodeEndpoint {
                address: peer_addr,
                udp_port: peer_addr.port(),
            },
        };
        let confirm_entry = mk_entry(confirm_id, 43101);
        let fifo_entry = mk_entry(fifo_id, 43102);
        let newcomer_entry = mk_entry(newcomer_id, 43103);

        let echo_hash = H256::from_low_u64_be(99);
        svc.in_flight_pings.insert(
            active_id,
            PingRequest {
                sent_at: Instant::now(),
                sent_system_time: SystemTime::now(),
                observed_at: SystemTime::now(),
                ping_drop_seq: 0,
                node: active_entry,
                echo_hash,
                source: ProbeSource::Direct,
                confirm_liveness: false,
            },
        );
        svc.confirm_liveness_pings
            .push(confirm_entry.clone(), SystemTime::now());
        svc.adding_nodes.push(fifo_entry.clone(), SystemTime::now());

        let pong = DiscoveryPacket::Pong {
            to: NodeEndpoint {
                address: "127.0.0.1:43100".parse().unwrap(),
                udp_port: 43100,
            },
            echo_hash,
            expire_timestamp: net_cfg.discovery_config.expire_timestamp(),
        };
        let (raw, _) =
            encode_discovery_packet(&pong, active_keys.secret()).unwrap();
        svc.on_datagram(&raw, peer_addr).await.unwrap();

        // Matched Pong must immediately drain confirmation ahead of FIFO and
        // any newcomer arrival.
        assert!(svc.in_flight_pings.contains_key(&confirm_id));
        assert!(!svc.in_flight_pings.contains_key(&fifo_id));

        // Even if capacity is freed externally, try_ping(newcomer) must drain
        // FIFO ahead of newcomer.
        svc.in_flight_pings.remove(&confirm_id);
        svc.try_ping(newcomer_entry).await;
        assert!(svc.in_flight_pings.contains_key(&fifo_id));
        assert!(!svc.in_flight_pings.contains_key(&newcomer_id));
        assert!(svc.adding_nodes.contains(&newcomer_id));
    }

    #[tokio::test]
    async fn ping_with_changed_tcp_port_on_same_udp_probes_and_refreshes_disconnected_peer()
    {
        use cfxkey::{Generator, Random};

        let local_keys = Random.generate().unwrap();
        let peer_keys = Random.generate().unwrap();
        let peer_id = *peer_keys.public();
        let peer_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer_sock.local_addr().unwrap();

        let db = Arc::new(RwLock::new(NodeDatabase::new(None, 0)));
        let old_ep = NodeEndpoint {
            address: SocketAddr::new(peer_addr.ip(), 30001),
            udp_port: peer_addr.port(),
        };
        db.write().insert_trusted(NodeEntry {
            id: peer_id,
            endpoint: old_ep.clone(),
        });

        let mut net_cfg =
            NetworkConfiguration::new(1, DiscoveryConfiguration::default());
        net_cfg.discovery_config.max_nodes_ping = 4;
        net_cfg.discovery_config.expire_time = Duration::from_secs(60);
        net_cfg.discovery_config.throttling_limit_ping = 10;
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local_addr = udp.local_addr().unwrap();
        let local_ep = Arc::new(RwLock::new(NodeEndpoint {
            address: local_addr,
            udp_port: local_addr.port(),
        }));
        let mut svc = DiscoveryService::new(
            &local_keys,
            local_ep.clone(),
            &net_cfg,
            db.clone(),
            udp,
        );

        let new_tcp_port = 30002u16;
        let ping = DiscoveryPacket::Ping {
            version: DISCOVER_PROTOCOL_VERSION,
            from: NodeEndpoint {
                address: SocketAddr::new(peer_addr.ip(), new_tcp_port),
                udp_port: peer_addr.port(),
            },
            to: local_ep.read().clone(),
            expire_timestamp: net_cfg.discovery_config.expire_timestamp(),
        };
        let (raw, _) =
            encode_discovery_packet(&ping, peer_keys.secret()).unwrap();

        // Connected peer (stream_token present) keeps its active TCP endpoint.
        db.write().insert_with_token(
            NodeEntry {
                id: peer_id,
                endpoint: old_ep.clone(),
            },
            7,
        );
        svc.on_datagram(&raw, peer_addr).await.unwrap();
        assert!(!svc.in_flight_pings.contains_key(&peer_id));

        // Disconnected peer with changed TCP port on the same UDP socket is
        // probed so Pong can refresh the stored TCP port.
        db.write().clear_stream_token(&peer_id, 7);
        svc.on_datagram(&raw, peer_addr).await.unwrap();
        let probe = svc
            .in_flight_pings
            .get(&peer_id)
            .expect("disconnected peer with changed TCP port must be probed");
        assert_eq!(probe.node.endpoint.address.port(), new_tcp_port);
        let echo_hash = probe.echo_hash;

        let pong = DiscoveryPacket::Pong {
            to: local_ep.read().clone(),
            echo_hash,
            expire_timestamp: net_cfg.discovery_config.expire_timestamp(),
        };
        let (pong_raw, _) =
            encode_discovery_packet(&pong, peer_keys.secret()).unwrap();
        svc.on_datagram(&pong_raw, peer_addr).await.unwrap();
        assert_eq!(
            db.read().get(&peer_id, true).unwrap().endpoint.address.port(),
            new_tcp_port
        );
    }

    #[tokio::test]
    async fn check_timestamp_accepts_peer_ttl_within_protocol_max_and_validates_sender_config()
    {
        use cfxkey::{Generator, Random};

        let local_keys = Random.generate().unwrap();
        let mut disc_cfg = DiscoveryConfiguration::default();
        disc_cfg.expire_time = Duration::from_secs(20);
        let net_cfg = NetworkConfiguration::new(1, disc_cfg);
        let db = Arc::new(RwLock::new(NodeDatabase::new(None, 2)));
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local_ep = Arc::new(RwLock::new(NodeEndpoint {
            address: udp.local_addr().unwrap(),
            udp_port: udp.local_addr().unwrap().port(),
        }));
        let svc = DiscoveryService::new(&local_keys, local_ep, &net_cfg, db, udp);

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        // A 20s receiver accepts a fresh 120s packet from a peer within protocol max.
        assert!(svc.check_timestamp(now.saturating_add(120)).is_ok());
        assert!(matches!(
            svc.check_timestamp(
                now.saturating_add(
                    crate::MAX_DISCOVERY_EXPIRE_TIME.as_secs()
                        + MAX_CLOCK_SKEW_SECS
                        + 5
                )
            ),
            Err(Error::Expired)
        ));

        let mut bad_cfg = DiscoveryConfiguration::default();
        bad_cfg.expire_time =
            crate::MAX_DISCOVERY_EXPIRE_TIME + Duration::from_secs(1);
        assert!(bad_cfg.validate().is_err());
        assert_eq!(
            bad_cfg.effective_expire_time(),
            crate::MAX_DISCOVERY_EXPIRE_TIME
        );
    }

    #[tokio::test]
    async fn direct_ping_with_changed_tcp_port_replaces_queued_and_follows_up_in_flight_ping()
    {
        use cfxkey::{Generator, Random};

        let local_keys = Random.generate().unwrap();
        let peer_keys = Random.generate().unwrap();
        let peer_id = *peer_keys.public();
        let peer_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer_sock.local_addr().unwrap();

        let db = Arc::new(RwLock::new(NodeDatabase::new(None, 0)));
        let mut net_cfg =
            NetworkConfiguration::new(1, DiscoveryConfiguration::default());
        net_cfg.discovery_config.max_nodes_ping = 1;
        net_cfg.discovery_config.expire_time = Duration::from_secs(60);
        net_cfg.discovery_config.throttling_limit_ping = 10;
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local_addr = udp.local_addr().unwrap();
        let local_ep = Arc::new(RwLock::new(NodeEndpoint {
            address: local_addr,
            udp_port: local_addr.port(),
        }));
        let mut svc = DiscoveryService::new(
            &local_keys,
            local_ep,
            &net_cfg,
            db.clone(),
            udp,
        );

        let old_ep = NodeEndpoint {
            address: SocketAddr::new(peer_addr.ip(), 31001),
            udp_port: peer_addr.port(),
        };
        let new_ep = NodeEndpoint {
            address: SocketAddr::new(peer_addr.ip(), 31002),
            udp_port: peer_addr.port(),
        };
        // Case 1: queued entry gets replaced in place with the latest direct endpoint.
        svc.adding_nodes.push(
            NodeEntry {
                id: peer_id,
                endpoint: old_ep.clone(),
            },
            SystemTime::now(),
        );
        // Occupy the single in-flight slot so drain doesn't pop yet.
        let other_id = *Random.generate().unwrap().public();
        svc.in_flight_pings.insert(
            other_id,
            PingRequest {
                sent_at: Instant::now(),
                sent_system_time: SystemTime::now(),
                observed_at: SystemTime::now(),
                ping_drop_seq: 0,
                node: NodeEntry {
                    id: other_id,
                    endpoint: NodeEndpoint {
                        address: "198.51.100.99:32323".parse().unwrap(),
                        udp_port: 32323,
                    },
                },
                echo_hash: H256::zero(),
                source: ProbeSource::Direct,
                confirm_liveness: false,
            },
        );
        svc.try_ping_direct(NodeEntry {
            id: peer_id,
            endpoint: new_ep.clone(),
        })
        .await;
        assert_eq!(svc.adding_nodes.queue[0].node.endpoint, new_ep);

        // Case 2: in-flight ping gets a follow-up direct probe when Pong arrives.
        svc.adding_nodes.remove(&peer_id);
        svc.in_flight_pings.remove(&other_id);
        let echo_hash = H256::from_low_u64_be(99);
        svc.in_flight_pings.insert(
            peer_id,
            PingRequest {
                sent_at: Instant::now(),
                sent_system_time: SystemTime::now(),
                observed_at: SystemTime::now(),
                ping_drop_seq: 0,
                node: NodeEntry {
                    id: peer_id,
                    endpoint: old_ep,
                },
                echo_hash,
                source: ProbeSource::Direct,
                confirm_liveness: false,
            },
        );
        svc.try_ping_direct(NodeEntry {
            id: peer_id,
            endpoint: new_ep.clone(),
        })
        .await;
        assert!(svc.pending_direct_probes.contains_key(&peer_id));

        let pong = DiscoveryPacket::Pong {
            to: NodeEndpoint {
                address: local_addr,
                udp_port: local_addr.port(),
            },
            echo_hash,
            expire_timestamp: net_cfg.discovery_config.expire_timestamp(),
        };
        let (pong_raw, _) =
            encode_discovery_packet(&pong, peer_keys.secret()).unwrap();
        svc.on_datagram(&pong_raw, peer_addr).await.unwrap();
        assert!(!svc.pending_direct_probes.contains_key(&peer_id));
        assert_eq!(
            svc.in_flight_pings.get(&peer_id).unwrap().node.endpoint,
            new_ep
        );
    }

    #[tokio::test]
    async fn failed_session_close_preserves_newer_hello_endpoint_against_stale_pong_without_blocking_timeout_penalty()
    {
        use cfxkey::{Generator, Random};

        let local_keys = Random.generate().unwrap();
        let peer_keys = Random.generate().unwrap();
        let peer_id = *peer_keys.public();
        let peer_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer_sock.local_addr().unwrap();

        let observed_before_hello =
            SystemTime::now() - Duration::from_secs(10);
        let old_ep = NodeEndpoint {
            address: SocketAddr::new(peer_addr.ip(), 32001),
            udp_port: peer_addr.port(),
        };
        let hello_ep = NodeEndpoint {
            address: SocketAddr::new(peer_addr.ip(), 32002),
            udp_port: peer_addr.port(),
        };

        let db = Arc::new(RwLock::new(NodeDatabase::new(None, 0)));
        db.write().insert_trusted(NodeEntry {
            id: peer_id,
            endpoint: old_ep.clone(),
        });
        db.write().insert_with_token(
            NodeEntry {
                id: peer_id,
                endpoint: hello_ep.clone(),
            },
            1,
        );
        // Simulate failed session close: clear stream token and record Failure.
        db.write().clear_stream_token(&peer_id, 1);
        db.write().note_failure(&peer_id, true, false);

        let mut net_cfg =
            NetworkConfiguration::new(1, DiscoveryConfiguration::default());
        net_cfg.discovery_config.max_nodes_ping = 4;
        net_cfg.discovery_config.expire_time = Duration::from_secs(60);
        net_cfg.discovery_config.ping_timeout = Duration::from_millis(50);
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local_addr = udp.local_addr().unwrap();
        let local_ep = Arc::new(RwLock::new(NodeEndpoint {
            address: local_addr,
            udp_port: local_addr.port(),
        }));
        let mut svc = DiscoveryService::new(
            &local_keys,
            local_ep,
            &net_cfg,
            db.clone(),
            udp,
        );

        let echo_hash = H256::from_low_u64_be(123);
        svc.in_flight_pings.insert(
            peer_id,
            PingRequest {
                sent_at: Instant::now(),
                sent_system_time: observed_before_hello,
                observed_at: observed_before_hello,
                ping_drop_seq: 0,
                node: NodeEntry {
                    id: peer_id,
                    endpoint: old_ep,
                },
                echo_hash,
                source: ProbeSource::Direct,
                confirm_liveness: false,
            },
        );
        let pong = DiscoveryPacket::Pong {
            to: NodeEndpoint {
                address: local_addr,
                udp_port: local_addr.port(),
            },
            echo_hash,
            expire_timestamp: net_cfg.discovery_config.expire_timestamp(),
        };
        let (pong_raw, _) =
            encode_discovery_packet(&pong, peer_keys.secret()).unwrap();
        svc.on_datagram(&pong_raw, peer_addr).await.unwrap();
        assert_eq!(db.read().get(&peer_id, true).unwrap().endpoint, hello_ep);

        // Timed-out probe still applies failure penalty even with last_endpoint_update.
        let before_fail_time = SystemTime::now();
        svc.in_flight_pings.insert(
            peer_id,
            PingRequest {
                sent_at: Instant::now() - Duration::from_secs(1),
                sent_system_time: before_fail_time + Duration::from_secs(1),
                observed_at: before_fail_time + Duration::from_secs(1),
                ping_drop_seq: 0,
                node: NodeEntry {
                    id: peer_id,
                    endpoint: hello_ep,
                },
                echo_hash: H256::from_low_u64_be(124),
                source: ProbeSource::Direct,
                confirm_liveness: false,
            },
        );
        svc.round().await;
        assert!(matches!(
            db.read().get(&peer_id, true).unwrap().last_contact,
            Some(NodeContact::Failure(_))
        ));
    }

    #[tokio::test]
    async fn older_neighbour_probe_pong_does_not_block_newer_direct_probe_endpoint()
    {
        use cfxkey::{Generator, Random};
        let local_keys = Random.generate().unwrap();
        let peer_keys = Random.generate().unwrap();
        let peer_id = *peer_keys.public();
        let _peer_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = _peer_sock.local_addr().unwrap();
        let ep_a = NodeEndpoint {
            address: SocketAddr::new(peer_addr.ip(), 33001),
            udp_port: peer_addr.port(),
        };
        let ep_b = NodeEndpoint {
            address: SocketAddr::new(peer_addr.ip(), 33002),
            udp_port: peer_addr.port(),
        };
        let ep_c = NodeEndpoint {
            address: SocketAddr::new(peer_addr.ip(), 33003),
            udp_port: peer_addr.port(),
        };

        let db = Arc::new(RwLock::new(NodeDatabase::new(None, 0)));
        db.write().insert_with_conditional_promotion_at(
            NodeEntry {
                id: peer_id,
                endpoint: ep_a,
            },
            SystemTime::now() - Duration::from_secs(120),
        );

        let mut net_cfg =
            NetworkConfiguration::new(1, DiscoveryConfiguration::default());
        net_cfg.discovery_config.max_nodes_ping = 4;
        net_cfg.discovery_config.expire_time = Duration::from_secs(60);
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local_addr = udp.local_addr().unwrap();
        let local_ep = Arc::new(RwLock::new(NodeEndpoint {
            address: local_addr,
            udp_port: local_addr.port(),
        }));
        let mut svc = DiscoveryService::new(
            &local_keys,
            local_ep,
            &net_cfg,
            db.clone(),
            udp,
        );

        let t_b = SystemTime::now() - Duration::from_secs(10);
        let echo_b = H256::from_low_u64_be(201);
        svc.in_flight_pings.insert(
            peer_id,
            PingRequest {
                sent_at: Instant::now(),
                sent_system_time: t_b,
                observed_at: t_b,
                source: ProbeSource::Indirect,
                ping_drop_seq: 0,
                node: NodeEntry {
                    id: peer_id,
                    endpoint: ep_b,
                },
                echo_hash: echo_b,
                confirm_liveness: false,
            },
        );
        // Peer announces C directly while indirect probe for B is in flight.
        svc.try_ping_direct(NodeEntry {
            id: peer_id,
            endpoint: ep_c.clone(),
        })
        .await;
        assert!(svc.pending_direct_probes.contains_key(&peer_id));

        // B's Pong arrives; it must NOT commit B or block the follow-up for C.
        let pong_b = DiscoveryPacket::Pong {
            to: NodeEndpoint {
                address: local_addr,
                udp_port: local_addr.port(),
            },
            echo_hash: echo_b,
            expire_timestamp: net_cfg.discovery_config.expire_timestamp(),
        };
        let (raw_b, _) =
            encode_discovery_packet(&pong_b, peer_keys.secret()).unwrap();
        svc.on_datagram(&raw_b, peer_addr).await.unwrap();

        let follow_up = svc.in_flight_pings.get(&peer_id).unwrap();
        assert_eq!(follow_up.node.endpoint, ep_c);
        let echo_c = follow_up.echo_hash;

        let pong_c = DiscoveryPacket::Pong {
            to: NodeEndpoint {
                address: local_addr,
                udp_port: local_addr.port(),
            },
            echo_hash: echo_c,
            expire_timestamp: net_cfg.discovery_config.expire_timestamp(),
        };
        let (raw_c, _) =
            encode_discovery_packet(&pong_c, peer_keys.secret()).unwrap();
        svc.on_datagram(&raw_c, peer_addr).await.unwrap();
        assert_eq!(db.read().get(&peer_id, true).unwrap().endpoint, ep_c);
    }

    #[tokio::test]
    async fn neighbour_cached_tcp_port_does_not_overwrite_newer_hello_tcp_port_on_same_udp()
    {
        use cfxkey::{Generator, Random};
        let local_keys = Random.generate().unwrap();
        let peer_keys = Random.generate().unwrap();
        let peer_id = *peer_keys.public();
        let peer_addr: SocketAddr = "198.51.100.72:32323".parse().unwrap();
        let hello_ep = NodeEndpoint {
            address: SocketAddr::new(peer_addr.ip(), 34002),
            udp_port: peer_addr.port(),
        };
        let old_neighbour_ep = NodeEndpoint {
            address: SocketAddr::new(peer_addr.ip(), 34001),
            udp_port: peer_addr.port(),
        };

        let db = Arc::new(RwLock::new(NodeDatabase::new(None, 0)));
        db.write().insert_with_token(
            NodeEntry {
                id: peer_id,
                endpoint: hello_ep.clone(),
            },
            1,
        );
        // Disconnect so stream_token is None while last_endpoint_update remains.
        db.write().clear_stream_token(&peer_id, 1);

        let mut net_cfg =
            NetworkConfiguration::new(1, DiscoveryConfiguration::default());
        net_cfg.discovery_config.max_nodes_ping = 4;
        net_cfg.discovery_config.expire_time = Duration::from_secs(60);
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local_addr = udp.local_addr().unwrap();
        let local_ep = Arc::new(RwLock::new(NodeEndpoint {
            address: local_addr,
            udp_port: local_addr.port(),
        }));
        let mut svc = DiscoveryService::new(
            &local_keys,
            local_ep,
            &net_cfg,
            db.clone(),
            udp,
        );

        let echo_hash = H256::from_low_u64_be(301);
        svc.in_flight_pings.insert(
            peer_id,
            PingRequest {
                sent_at: Instant::now(),
                sent_system_time: SystemTime::now(),
                observed_at: SystemTime::now() + Duration::from_secs(1),
                source: ProbeSource::Indirect,
                ping_drop_seq: 0,
                node: NodeEntry {
                    id: peer_id,
                    endpoint: old_neighbour_ep,
                },
                echo_hash,
                confirm_liveness: false,
            },
        );
        let pong = DiscoveryPacket::Pong {
            to: NodeEndpoint {
                address: local_addr,
                udp_port: local_addr.port(),
            },
            echo_hash,
            expire_timestamp: net_cfg.discovery_config.expire_timestamp(),
        };
        let (raw, _) =
            encode_discovery_packet(&pong, peer_keys.secret()).unwrap();
        svc.on_datagram(&raw, peer_addr).await.unwrap();
        assert_eq!(db.read().get(&peer_id, false).unwrap().endpoint, hello_ep);
    }

    #[tokio::test]
    async fn zero_chunk_find_node_timeout_runs_pending_direct_probe_even_when_demoted()
    {
        use cfxkey::{Generator, Random};
        let local_keys = Random.generate().unwrap();
        let peer_keys = Random.generate().unwrap();
        let peer_id = *peer_keys.public();
        let _peer_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = _peer_sock.local_addr().unwrap();
        let ep_new = NodeEndpoint {
            address: SocketAddr::new(peer_addr.ip(), 35002),
            udp_port: peer_addr.port(),
        };

        let db = Arc::new(RwLock::new(NodeDatabase::new(None, 0)));
        // Peer is not in trusted table (e.g. demoted before FindNode timed out).
        let mut net_cfg =
            NetworkConfiguration::new(1, DiscoveryConfiguration::default());
        net_cfg.discovery_config.max_nodes_ping = 4;
        net_cfg.discovery_config.find_node_timeout = Duration::from_millis(50);
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local_addr = udp.local_addr().unwrap();
        let local_ep = Arc::new(RwLock::new(NodeEndpoint {
            address: local_addr,
            udp_port: local_addr.port(),
        }));
        let mut svc = DiscoveryService::new(
            &local_keys,
            local_ep,
            &net_cfg,
            db,
            udp,
        );

        let mut req = FindNodeRequest::new(peer_addr);
        req.sent_at = Instant::now() - Duration::from_secs(1);
        svc.in_flight_find_nodes.insert(peer_id, req);
        svc.try_ping_direct(NodeEntry {
            id: peer_id,
            endpoint: ep_new.clone(),
        })
        .await;
        assert!(svc.pending_direct_probes.contains_key(&peer_id));

        svc.round().await;
        assert!(!svc.pending_direct_probes.contains_key(&peer_id));
        assert_eq!(
            svc.in_flight_pings.get(&peer_id).unwrap().node.endpoint,
            ep_new
        );
    }

    #[tokio::test]
    async fn direct_announcement_matching_in_flight_indirect_probe_upgrades_to_direct_and_commits()
    {
        use cfxkey::{Generator, Random};
        let local_keys = Random.generate().unwrap();
        let peer_keys = Random.generate().unwrap();
        let peer_id = *peer_keys.public();
        let _peer_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = _peer_sock.local_addr().unwrap();
        let ep_a = NodeEndpoint {
            address: SocketAddr::new(peer_addr.ip(), 36001),
            udp_port: peer_addr.port(),
        };
        let ep_b = NodeEndpoint {
            address: SocketAddr::new(peer_addr.ip(), 36002),
            udp_port: peer_addr.port(),
        };

        let db = Arc::new(RwLock::new(NodeDatabase::new(None, 0)));
        db.write().insert_with_conditional_promotion_at(
            NodeEntry {
                id: peer_id,
                endpoint: ep_a,
            },
            SystemTime::now() - Duration::from_secs(120),
        );

        let mut net_cfg =
            NetworkConfiguration::new(1, DiscoveryConfiguration::default());
        net_cfg.discovery_config.max_nodes_ping = 4;
        net_cfg.discovery_config.expire_time = Duration::from_secs(60);
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local_addr = udp.local_addr().unwrap();
        let local_ep = Arc::new(RwLock::new(NodeEndpoint {
            address: local_addr,
            udp_port: local_addr.port(),
        }));
        let mut svc = DiscoveryService::new(
            &local_keys,
            local_ep,
            &net_cfg,
            db.clone(),
            udp,
        );

        let echo_b = H256::from_low_u64_be(301);
        svc.in_flight_pings.insert(
            peer_id,
            PingRequest {
                sent_at: Instant::now(),
                sent_system_time: SystemTime::now() - Duration::from_secs(10),
                observed_at: SystemTime::now() - Duration::from_secs(10),
                source: ProbeSource::Indirect,
                ping_drop_seq: 0,
                node: NodeEntry {
                    id: peer_id,
                    endpoint: ep_b.clone(),
                },
                echo_hash: echo_b,
                confirm_liveness: false,
            },
        );
        // Peer directly announces the same endpoint B while indirect probe is in flight.
        svc.try_ping_direct(NodeEntry {
            id: peer_id,
            endpoint: ep_b.clone(),
        })
        .await;
        assert_eq!(
            svc.in_flight_pings.get(&peer_id).unwrap().source,
            ProbeSource::Direct
        );

        let pong = DiscoveryPacket::Pong {
            to: NodeEndpoint {
                address: local_addr,
                udp_port: local_addr.port(),
            },
            echo_hash: echo_b,
            expire_timestamp: net_cfg.discovery_config.expire_timestamp(),
        };
        let (raw, _) =
            encode_discovery_packet(&pong, peer_keys.secret()).unwrap();
        svc.on_datagram(&raw, peer_addr).await.unwrap();
        assert_eq!(db.read().get(&peer_id, true).unwrap().endpoint, ep_b);
    }

    #[tokio::test]
    async fn direct_reannouncement_of_stored_tcp_port_supersedes_in_flight_port_change_probe()
    {
        use cfxkey::{Generator, Random};
        let local_keys = Random.generate().unwrap();
        let peer_keys = Random.generate().unwrap();
        let peer_id = *peer_keys.public();
        let _peer_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = _peer_sock.local_addr().unwrap();
        let ep_a = NodeEndpoint {
            address: SocketAddr::new(peer_addr.ip(), 37001),
            udp_port: peer_addr.port(),
        };
        let ep_b = NodeEndpoint {
            address: SocketAddr::new(peer_addr.ip(), 37002),
            udp_port: peer_addr.port(),
        };

        let db = Arc::new(RwLock::new(NodeDatabase::new(None, 0)));
        db.write().insert_with_conditional_promotion_at(
            NodeEntry {
                id: peer_id,
                endpoint: ep_a.clone(),
            },
            SystemTime::now() - Duration::from_secs(120),
        );

        let mut net_cfg =
            NetworkConfiguration::new(1, DiscoveryConfiguration::default());
        net_cfg.discovery_config.max_nodes_ping = 4;
        net_cfg.discovery_config.expire_time = Duration::from_secs(60);
        net_cfg.discovery_config.throttling_limit_ping = 10;
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local_addr = udp.local_addr().unwrap();
        let local_ep = Arc::new(RwLock::new(NodeEndpoint {
            address: local_addr,
            udp_port: local_addr.port(),
        }));
        let mut svc = DiscoveryService::new(
            &local_keys,
            local_ep,
            &net_cfg,
            db.clone(),
            udp,
        );

        let echo_b = H256::from_low_u64_be(401);
        svc.in_flight_pings.insert(
            peer_id,
            PingRequest {
                sent_at: Instant::now(),
                sent_system_time: SystemTime::now() - Duration::from_secs(1),
                observed_at: SystemTime::now() - Duration::from_secs(1),
                source: ProbeSource::Direct,
                ping_drop_seq: 0,
                node: NodeEntry {
                    id: peer_id,
                    endpoint: ep_b,
                },
                echo_hash: echo_b,
                confirm_liveness: false,
            },
        );
        // Peer reannounces stored port A directly.
        let ping_a = DiscoveryPacket::Ping {
            version: 1,
            from: ep_a.clone(),
            to: NodeEndpoint {
                address: local_addr,
                udp_port: local_addr.port(),
            },
            expire_timestamp: net_cfg.discovery_config.expire_timestamp(),
        };
        let (ping_raw, _) =
            encode_discovery_packet(&ping_a, peer_keys.secret()).unwrap();
        svc.on_datagram(&ping_raw, peer_addr).await.unwrap();
        assert!(!svc.in_flight_pings.contains_key(&peer_id));

        // Delayed Pong for B must not overwrite A.
        let pong_b = DiscoveryPacket::Pong {
            to: NodeEndpoint {
                address: local_addr,
                udp_port: local_addr.port(),
            },
            echo_hash: echo_b,
            expire_timestamp: net_cfg.discovery_config.expire_timestamp(),
        };
        let (pong_raw, _) =
            encode_discovery_packet(&pong_b, peer_keys.secret()).unwrap();
        svc.on_datagram(&pong_raw, peer_addr).await.unwrap();
        assert_eq!(db.read().get(&peer_id, true).unwrap().endpoint, ep_a);
    }
}
