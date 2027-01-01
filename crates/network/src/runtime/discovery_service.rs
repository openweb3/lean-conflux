// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{
    node_database::NodeDatabase,
    node_table::{NodeEndpoint, NodeEntry, NodeId},
    wire::discovery::{
        chunk_neighbors, decode_discovery_packet, encode_discovery_packet,
        DiscoveryPacket, DISCOVER_PROTOCOL_VERSION, MAX_DATAGRAM_SIZE,
        MAX_NEIGHBORS_CHUNKS,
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

#[derive(Default)]
struct PendingPingQueue {
    queue: VecDeque<NodeEntry>,
    ids: HashSet<NodeId>,
}

impl PendingPingQueue {
    fn contains(&self, id: &NodeId) -> bool { self.ids.contains(id) }

    fn push(&mut self, node: NodeEntry) -> bool {
        if self.queue.len() >= MAX_PENDING_PINGS || !self.ids.insert(node.id) {
            return false;
        }
        self.queue.push_back(node);
        true
    }

    fn pop(&mut self) -> Option<NodeEntry> {
        let node = self.queue.pop_front()?;
        self.ids.remove(&node.id);
        Some(node)
    }
}

fn advance_discovery_round(
    round: u16, tried_count: usize, blocked_by_in_flight: bool,
) -> Option<u16> {
    if tried_count > 0 {
        if round + 1 >= DISCOVERY_MAX_STEPS {
            None
        } else {
            Some(round + 1)
        }
    } else if blocked_by_in_flight {
        Some(round)
    } else {
        None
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
}

struct PingRequest {
    sent_at: Instant,
    node: NodeEntry,
    echo_hash: H256,
}

struct FindNodeRequest {
    sent_at: Instant,
    endpoint: SocketAddr,
    is_tagged: bool,
    num_chunks: usize,
    received_chunks: HashSet<usize>,
}

impl FindNodeRequest {
    fn new(endpoint: SocketAddr, is_tagged: bool) -> Self {
        Self {
            sent_at: Instant::now(),
            endpoint,
            is_tagged,
            num_chunks: 0,
            received_chunks: HashSet::new(),
        }
    }

    fn record_chunk(
        &mut self, from: SocketAddr, neighbors_len: usize, num_chunks: usize,
        chunk_index: usize,
    ) -> Result<bool, Error> {
        if from != self.endpoint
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
}

const MAX_FUTURE_TIMESTAMP_DRIFT_SECS: u64 = 300;

pub struct DiscoveryService {
    id: NodeId,
    secret: Secret,
    public_endpoint: Arc<RwLock<NodeEndpoint>>,
    discovery_initiated: bool,
    discovery_round: Option<u16>,
    discovery_general_nodes: HashSet<NodeId>,
    discovery_archive_nodes: HashSet<NodeId>,
    in_flight_pings: HashMap<NodeId, PingRequest>,
    in_flight_find_nodes: HashMap<NodeId, FindNodeRequest>,
    adding_nodes: PendingPingQueue,
    ip_filter: IpFilter,
    disc_general: bool,
    disc_archive: bool,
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
        let cfg = net_config.discovery_config.clone();
        Self {
            id: *keys.public(),
            secret: keys.secret().clone(),
            public_endpoint,
            discovery_initiated: false,
            discovery_round: None,
            discovery_general_nodes: HashSet::new(),
            discovery_archive_nodes: HashSet::new(),
            in_flight_pings: HashMap::new(),
            in_flight_find_nodes: HashMap::new(),
            adding_nodes: PendingPingQueue::default(),
            ip_filter: net_config.ip_filter.clone(),
            disc_general: true,
            disc_archive: false,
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
        let mut buf = [0u8; MAX_DATAGRAM_SIZE];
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
                            let nodes = self.node_db.read().sample_trusted_nodes(
                                self.config.discover_node_count,
                                &self.ip_filter,
                            );
                            for node in nodes {
                                self.try_ping(node).await;
                            }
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
        let max_allowed = secs_since_epoch
            .saturating_add(self.config.expire_time.as_secs())
            .saturating_add(MAX_FUTURE_TIMESTAMP_DRIFT_SECS);
        if timestamp < secs_since_epoch || timestamp > max_allowed {
            debug!("Expired or out-of-window discovery packet");
            return Err(Error::Expired);
        }
        Ok(())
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
        let Some(decoded) = decode_discovery_packet(datagram)? else {
            return Ok(());
        };
        let sender_id = decoded.sender_id;
        let hash = decoded.packet_hash;

        match decoded.packet {
            DiscoveryPacket::Ping {
                from: ping_from,
                to: ping_to,
                expire_timestamp,
                ..
            } => {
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
                let _ = self.send_packet(&pong, from).await;

                let entry = NodeEntry {
                    id: sender_id,
                    endpoint: pong_to,
                };
                if entry.endpoint.is_valid() && self.is_allowed(&entry) {
                    self.node_db.write().note_success(
                        &sender_id, None, false, /* trusted_only */
                    );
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
                        let matched = if entry.get().echo_hash == echo_hash {
                            Some(entry.get().node.clone())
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

                if let Some(node) = expected_node {
                    self.node_db.write().insert_with_conditional_promotion(node);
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

                let neighbors = {
                    let db = self.node_db.read();
                    match tag_key {
                        None => db.sample_trusted_nodes(
                            self.config.discover_node_count,
                            &self.ip_filter,
                        ),
                        Some(ref key) => {
                            let Some(ref value) = tag_value else {
                                return Err(Error::BadProtocol);
                            };
                            let ids = db.sample_trusted_node_ids_with_tag(
                                self.config.discover_node_count,
                                key,
                                value,
                            );
                            db.get_nodes(ids, true)
                        }
                    }
                };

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
                if entry.get().is_completed() {
                    entry.remove();
                }

                for node in neighbors {
                    if !node.endpoint.is_valid()
                        || node.id == self.id
                        || !self.is_allowed(&node)
                    {
                        continue;
                    }
                    self.try_ping(node).await;
                }
            }
        }
        Ok(())
    }

    async fn try_ping(&mut self, node: NodeEntry) {
        if !self.is_allowed(&node)
            || self.in_flight_pings.contains_key(&node.id)
            || self.in_flight_find_nodes.contains_key(&node.id)
            || self.adding_nodes.contains(&node.id)
        {
            return;
        }

        if self.in_flight_pings.len() < self.config.max_nodes_ping {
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
                            node,
                            echo_hash: hash,
                        },
                    );
                }
                Err(e) => {
                    warn!("Error sending Ping packet: {:?}", e);
                }
            }
        } else {
            self.adding_nodes.push(node);
        }
    }

    fn start_round(&mut self) {
        self.discovery_round = Some(0);
        self.discovery_general_nodes.clear();
        self.discovery_archive_nodes.clear();
    }

    fn stop_round(&mut self) {
        self.discovery_round = None;
        self.discovery_general_nodes.clear();
        self.discovery_archive_nodes.clear();
        self.disc_general = false;
        self.disc_archive = false;
    }

    async fn round(&mut self) {
        let now = Instant::now();
        let mut expired_ids = Vec::new();
        let ping_timeout = self.config.ping_timeout;
        self.in_flight_pings.retain(|node_id, req| {
            if now.duration_since(req.sent_at) > ping_timeout {
                expired_ids.push(*node_id);
                false
            } else {
                true
            }
        });
        let find_timeout = self.config.find_node_timeout;
        self.in_flight_find_nodes.retain(|node_id, req| {
            if now.duration_since(req.sent_at) > find_timeout {
                // Legacy Conflux peers send zero Neighbours chunks for an
                // empty tagged lookup and reject empty chunks on the wire, so
                // do not penalize a peer whose tagged lookup returned nothing.
                if !req.is_completed() && !(req.is_tagged && req.num_chunks == 0)
                {
                    expired_ids.push(*node_id);
                }
                false
            } else {
                true
            }
        });
        for id in expired_ids {
            self.node_db.write().note_failure(
                &id, false, /* by_connection */ true, /* trusted_only */
            );
        }

        while self.in_flight_pings.len() < self.config.max_nodes_ping {
            match self.adding_nodes.pop() {
                Some(next) => self.try_ping(next).await,
                None => break,
            }
        }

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
        if self.disc_general {
            let sampled: Vec<NodeEntry> = self
                .node_db
                .read()
                .sample_trusted_nodes(
                    self.config.discover_node_count,
                    &self.ip_filter,
                )
                .into_iter()
                .filter(|n| {
                    if self.discovery_general_nodes.contains(&n.id) {
                        return false;
                    }
                    if self.in_flight_find_nodes.contains_key(&n.id) {
                        blocked_by_in_flight = true;
                        return false;
                    }
                    true
                })
                .collect();
            tried_count += self.send_find_nodes(sampled, None, None).await;
        }

        if self.disc_archive {
            let key: String = NODE_TAG_NODE_TYPE.into();
            let value: String = NODE_TAG_ARCHIVE.into();
            let sampled_nodes = {
                let db = self.node_db.read();
                let tagged = db.sample_trusted_node_ids_with_tag(
                    self.config.discover_node_count / 2,
                    &key,
                    &value,
                );
                let rem =
                    self.config.discover_node_count - tagged.len() as u32;
                let random =
                    db.sample_trusted_node_ids(rem, &self.ip_filter);
                let ids: HashSet<NodeId> = tagged
                    .into_iter()
                    .chain(random)
                    .filter(|id| {
                        if self.discovery_archive_nodes.contains(id) {
                            return false;
                        }
                        if self.in_flight_find_nodes.contains_key(id) {
                            blocked_by_in_flight = true;
                            return false;
                        }
                        true
                    })
                    .collect();
                db.get_nodes(ids, true)
            };
            tried_count += self
                .send_find_nodes(sampled_nodes, Some(key), Some(value))
                .await;
        }

        match advance_discovery_round(round, tried_count, blocked_by_in_flight)
        {
            Some(next) => self.discovery_round = Some(next),
            None => self.stop_round(),
        }
    }

    async fn send_find_nodes(
        &mut self, nodes: Vec<NodeEntry>, tag_key: Option<String>,
        tag_value: Option<String>,
    ) -> usize {
        let mut sent = 0;
        for node in nodes {
            if !self.is_allowed(&node)
                || self.in_flight_find_nodes.contains_key(&node.id)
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
                        FindNodeRequest::new(
                            node.endpoint.udp_address(),
                            tag_key.is_some(),
                        ),
                    );
                    if tag_key.is_some() {
                        self.discovery_archive_nodes.insert(node.id);
                    } else {
                        self.discovery_general_nodes.insert(node.id);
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
        let mut r#gen = false;
        let mut arch = false;

        // Idle: sets flags directly and requests starting a round.
        assert!(merge_refresh_flags(false, &mut r#gen, &mut arch, false, true));
        assert!(!r#gen && arch);

        // Active: OR-merges so slow tick cannot clear active archive flag.
        assert!(!merge_refresh_flags(true, &mut r#gen, &mut arch, true, false));
        assert!(r#gen && arch);

        // Idle again: replaces stale flags.
        assert!(merge_refresh_flags(false, &mut r#gen, &mut arch, true, false));
        assert!(r#gen && !arch);
    }

    #[test]
    fn find_node_request_validates_endpoint_and_chunk_bounds() {
        let expected: SocketAddr = "127.0.0.1:32323".parse().unwrap();
        let other: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let mut req = FindNodeRequest::new(expected, false);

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
            assert!(q.push(entry));
        }
        // Duplicate ID is rejected in O(1).
        let dup = NodeEntry {
            id: NodeId::from_low_u64_be(1),
            endpoint: ep.clone(),
        };
        assert!(q.contains(&dup.id));
        assert!(!q.push(dup.clone()));
        // Exceeding MAX_PENDING_PINGS is rejected.
        let overflow = NodeEntry {
            id: NodeId::from_low_u64_be(MAX_PENDING_PINGS as u64 + 99),
            endpoint: ep,
        };
        assert!(!q.push(overflow));
        // Pop removes from set so the ID can be queued again.
        let first = q.pop().unwrap();
        assert_eq!(first.id, dup.id);
        assert!(!q.contains(&dup.id));
        assert!(q.push(dup));
    }

    #[test]
    fn discovery_round_ends_immediately_on_last_step() {
        assert_eq!(advance_discovery_round(0, 1, false), Some(1));
        assert_eq!(
            advance_discovery_round(DISCOVERY_MAX_STEPS - 2, 1, false),
            Some(DISCOVERY_MAX_STEPS - 1)
        );
        assert_eq!(
            advance_discovery_round(DISCOVERY_MAX_STEPS - 1, 1, false),
            None
        );
        assert_eq!(advance_discovery_round(0, 0, true), Some(0));
        assert_eq!(advance_discovery_round(0, 0, false), None);
    }

    #[tokio::test]
    async fn check_timestamp_rejects_past_and_far_future() {
        use crate::keylib::{Generator, Random};

        let keys = Random.generate().unwrap();
        let mut cfg = NetworkConfiguration::new_with_port(
            1,
            0,
            DiscoveryConfiguration::default(),
        );
        cfg.discovery_config.expire_time = Duration::from_secs(60);
        let pub_ep = Arc::new(RwLock::new(NodeEndpoint {
            address: "127.0.0.1:32323".parse().unwrap(),
            udp_port: 32323,
        }));
        let db = Arc::new(RwLock::new(NodeDatabase::new(None, 2)));
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let svc = DiscoveryService::new(&keys, pub_ep, &cfg, db, sock);

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(svc.check_timestamp(now + 10).is_ok());
        assert!(svc.check_timestamp(now.saturating_sub(1)).is_err());
        assert!(
            svc.check_timestamp(now + 60 + MAX_FUTURE_TIMESTAMP_DRIFT_SECS + 5)
                .is_err()
        );
    }

    #[tokio::test]
    async fn combined_refresh_tracks_general_and_archive_visited_separately() {
        use crate::keylib::{Generator, Random};

        let keys = Random.generate().unwrap();
        let mut cfg = NetworkConfiguration::new_with_port(
            1,
            0,
            DiscoveryConfiguration::default(),
        );
        cfg.discovery_config.discover_node_count = 128;
        let pub_ep = Arc::new(RwLock::new(NodeEndpoint {
            address: "127.0.0.1:32323".parse().unwrap(),
            udp_port: 32323,
        }));
        let db = Arc::new(RwLock::new(NodeDatabase::new(None, 0)));
        let seed_id = NodeId::from_low_u64_be(9);
        let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sink_addr = sink.local_addr().unwrap();
        db.write().insert_trusted(NodeEntry {
            id: seed_id,
            endpoint: NodeEndpoint {
                address: sink_addr,
                udp_port: sink_addr.port(),
            },
        });
        assert!(db.read().get(&seed_id, true).is_some());
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut svc = DiscoveryService::new(&keys, pub_ep, &cfg, db, sock);
        svc.disc_general = true;
        svc.disc_archive = true;
        svc.start_round();

        svc.discover().await;
        assert!(svc.discovery_general_nodes.contains(&seed_id));
        assert!(!svc.discovery_archive_nodes.contains(&seed_id));

        // While the general FindNode is still in flight, the round must stay
        // pending so the archive query is not discarded on the next tick.
        svc.discover().await;
        assert!(svc.discovery_round.is_some());
        assert!(svc.disc_archive);
        assert!(!svc.discovery_archive_nodes.contains(&seed_id));

        // Once the general FindNode completes, the same seed must still be
        // eligible for the archive tagged query in the same round.
        svc.in_flight_find_nodes.clear();
        svc.discover().await;
        assert!(svc.discovery_archive_nodes.contains(&seed_id));
    }
}
