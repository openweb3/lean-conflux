// Copyright 2019 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{
    ip::{NodeIpLimit, NodeTagIndex, SubnetType, ValidateInsertResult},
    node_table::{Node, NodeContact, NodeEntry, NodeId, NodeTable},
    IpFilter,
};
use crate::StreamToken;
use log::warn;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    net::IpAddr,
    sync::Arc,
    time::{Duration, SystemTime},
};

const MAX_DROPPED_PEER_GENERATIONS: usize = 4096;
const EVICTED_FILTER_WORDS: usize = 2048;
const EVICTED_FILTER_BITS_MASK: usize = (EVICTED_FILTER_WORDS * 64) - 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropCheck {
    NotDropped,
    Dropped,
    Indeterminate,
}

struct EvictedDropFilter(Box<[u64; EVICTED_FILTER_WORDS]>);

impl EvictedDropFilter {
    fn new() -> Self { Self(Box::new([0u64; EVICTED_FILTER_WORDS])) }

    fn hash_pair(id: &NodeId) -> (u64, u64) {
        let mut h: u64 = 0xcbf29ce484222325;
        for &b in id.as_bytes() {
            h ^= b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        let mix = |mut z: u64| {
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
            z ^ (z >> 31)
        };
        (mix(h), mix(h ^ 0x9e3779b97f4a7c15))
    }

    fn probe_positions(id: &NodeId) -> [usize; 4] {
        let (h1, h2) = Self::hash_pair(id);
        [
            (h1 as usize) & EVICTED_FILTER_BITS_MASK,
            ((h1 >> 17) as usize) & EVICTED_FILTER_BITS_MASK,
            (h2 as usize) & EVICTED_FILTER_BITS_MASK,
            ((h2 >> 17) as usize) & EVICTED_FILTER_BITS_MASK,
        ]
    }

    fn insert(&mut self, id: &NodeId) {
        for pos in Self::probe_positions(id) {
            self.0[pos / 64] |= 1u64 << (pos % 64);
        }
    }

    fn might_contain(&self, id: &NodeId) -> bool {
        Self::probe_positions(id)
            .into_iter()
            .all(|pos| (self.0[pos / 64] & (1u64 << (pos % 64))) != 0)
    }
}

const TRUSTED_NODES_FILE: &str = "trusted_nodes.json";
const UNTRUSTED_NODES_FILE: &str = "untrusted_nodes.json";
const BLACKLISTED_NODES_FILE: &str = "blacklisted_nodes.json";

/// Node database maintains all P2P nodes in trusted and untrusted node tables,
/// and supports to limit the number of nodes for the same IP address.
///
/// # Insert a node
///
/// There are 3 scenarios to insert a node into database:
/// 1. Receive the "hello" handshaking message from ingress TCP connection, and
///    add the node with `StreamToken` as untrusted if not exists in database.
///    Otherwise, overwrite the existing node in trusted or untrusted table,
///    including endpoint, last contact and connection information.
/// 2. Receive the "pong" message from UDP discovery, and add the node as
///    trusted if not exists, or promote it to trusted if it is untrusted.
///    Otherwise, just update the last contact information in trusted table.
/// 3. RPC explicitly add a trusted node. If the node is an existing untrusted
///    one, promote it to trusted.
///
/// # Update node information
///
/// ## note_success
/// When actively connect to a sampled trusted node, updates the node last
/// contact time. On the other hand, when received "ping" message from "UDP"
/// message, update the node last contact time.
///
/// ## note_failure
/// Mark the node's last contact to failure for any error, e.g.
/// - UDP request timeout.
/// - Failed to create TCP connection/session.
/// - Failed to communicate due to invalid protocol message.
///
/// # Promote/Demote
///
/// ## Promote
/// Periodically promote untrusted nodes from ingress TCP connection with
/// configured timespan.
///
/// ## Demote
/// Demote a node to untrusted when failed to handle protocol messages.
///
/// # Subnet limitation
///
/// Attacker could easily simulate a large amount of malicious nodes of
/// different node IDs with same IP address or IPs from same subnet. To
/// avoid such kind of attack, user could limits the number of nodes for
/// one IP address and subnet. By default, only 1 node allowed for a
/// single IP address and 32 nodes for a subnet C (ip/24), and will evict
/// an existing old node in following 2 scenarios:
///
/// ## Scenario 1: add or update node with existing IP address
/// For example, "node_1" with "IP_1" already in database, and to add a new node
/// "node_2" with the same address "IP_1". "node_1" will be evicted, and then
/// add "node_2" with "IP_1".
///
/// ## Scenario 2: add or update node with new IP address
/// If the subnet quota of the IP address is not enough, some node in the
/// same subnet may be evicted. If evict one, then add or update the node
/// with new IP address. Otherwise, do not add or update the node.
///
/// ## Eviction rule
/// If the subnet quota is not enough, the rule to select evictee is as
/// following: 1. Select untrusted node prior to trusted node.
/// 2. Select node that has been contacted long time ago.
/// 3. Randomly select one without "fresher" bias.
pub struct NodeDatabase {
    // Trusted nodes to establish outgoing connections.
    // A trusted node comes in 2 ways:
    // 1. Incoming TCP connection for a long time.
    // 2. Received trusted neighbors from UDP discovery.
    trusted_nodes: NodeTable,

    // Add or updated by incoming TCP connection or PING discovery message.
    untrusted_nodes: NodeTable,

    // Blacklisted nodes are refused to connect or update via UDP discovery.
    // Generally, node is blacklisted due to protocol mismatch in runtime.
    blacklisted_nodes: NodeTable,
    // Maximum duration to blacklist a node since last contact.
    blacklisted_lifetime: Duration,

    // IP address/subnet index for trusted and untrusted nodes.
    ip_limit: NodeIpLimit,

    // Only used for sampling trusted nodes with desired tag.
    // It is updated in following cases:
    // 1. add tag indices when initialize the trusted node table
    // 2. add tag indices when promote a node
    // 3. remove tag indices when demote a node
    // 4. remove tag indices when delete a trusted node
    trusted_node_tag_index: NodeTagIndex,

    // Monotonic drop generations prevent in-flight discovery Pongs/handshakes
    // initiated before `DropPeer` from re-inserting the removed peer.
    // Evicted IDs rotate through two bounded Bloom windows so historical churn
    // does not cause unbounded false-positive growth.
    drop_seq: u64,
    dropped_peers: HashMap<NodeId, u64>,
    dropped_peers_order: VecDeque<(NodeId, u64)>,
    dropped_evicted_epoch: u64,
    current_evicted_filter: EvictedDropFilter,
    current_evicted_count: usize,
    prev_evicted_filter: EvictedDropFilter,
    prev_evicted_window_end: u64,
    oldest_evicted_window_start: u64,
    promotion_gen: u64,
    persisted_promotion_acks: Arc<parking_lot::Mutex<Vec<(NodeId, u64)>>>,
    unpersisted_promotions: HashMap<NodeId, (u64, Node)>,
}

impl NodeDatabase {
    pub fn new(path: Option<String>, subnet_quota: usize) -> Self {
        let trusted_nodes = NodeTable::new(path.clone(), TRUSTED_NODES_FILE);
        let mut untrusted_nodes =
            NodeTable::new(path.clone(), UNTRUSTED_NODES_FILE);

        // Reconcile duplicates left by a partial save after promotion (e.g.
        // trusted table persisted while untrusted table write failed) so
        // `init` never trips on `AlreadyExists` with subnet quotas enabled.
        for id in trusted_nodes.all() {
            if untrusted_nodes.remove_with_id(&id).is_some() {
                warn!(
                    "Reconciling duplicate node {:?} in trusted and untrusted tables; keeping trusted entry",
                    id
                );
            }
        }

        let ip_limit = NodeIpLimit::new(subnet_quota);
        let mut db = NodeDatabase {
            trusted_nodes,
            untrusted_nodes,
            blacklisted_nodes: NodeTable::new(path, BLACKLISTED_NODES_FILE),
            blacklisted_lifetime: Duration::from_secs(7 * 24 * 3600),
            ip_limit,
            trusted_node_tag_index: NodeTagIndex::default(),
            drop_seq: 0,
            dropped_peers: HashMap::new(),
            dropped_peers_order: VecDeque::new(),
            dropped_evicted_epoch: 0,
            current_evicted_filter: EvictedDropFilter::new(),
            current_evicted_count: 0,
            prev_evicted_filter: EvictedDropFilter::new(),
            prev_evicted_window_end: 0,
            oldest_evicted_window_start: 0,
            promotion_gen: 0,
            persisted_promotion_acks: Arc::new(parking_lot::Mutex::new(Vec::new())),
            unpersisted_promotions: HashMap::new(),
        };

        let blacklisted_ids = db.blacklisted_nodes.all();
        for id in blacklisted_ids {
            if db.evaluate_blacklisted(&id) {
                if db.trusted_nodes.remove_with_id(&id).is_some() {
                    warn!(
                        "Reconciling blacklisted node {:?} still present in trusted table; removing stale trusted entry",
                        id
                    );
                }
                if db.untrusted_nodes.remove_with_id(&id).is_some() {
                    warn!(
                        "Reconciling blacklisted node {:?} still present in untrusted table; removing stale untrusted entry",
                        id
                    );
                }
            }
        }

        db.init(false /* trusted */);
        db.init(true /* trusted */);
        db.trusted_node_tag_index =
            NodeTagIndex::new_with_node_table(&db.trusted_nodes);

        db
    }

    /// Add a new untrusted node if not exists. Otherwise, update the existing
    /// node with specified `entry` and `stream_token`.
    pub fn insert_with_token(
        &mut self, entry: NodeEntry, stream_token: StreamToken,
    ) {
        if self.evaluate_blacklisted(&entry.id) {
            return;
        }

        let mut node = Node::new(entry.id, entry.endpoint);
        let now = SystemTime::now();
        node.last_contact = Some(NodeContact::success());
        node.last_connected = Some(NodeContact::success());
        node.last_endpoint_update = Some(now);
        node.stream_token = Some(stream_token);
        if let Some(existing_tags) = self
            .trusted_nodes
            .get(&entry.id)
            .or_else(|| self.untrusted_nodes.get(&entry.id))
            .map(|n| n.tags.clone())
        {
            node.tags = existing_tags;
        }

        let ip = node.endpoint.address.ip();

        if self.trusted_nodes.contains(&node.id) {
            let old_trusted = self.trusted_nodes.get(&node.id).cloned();
            if self.insert_ip_limit(node.id, ip, true /* trusted */) {
                if let Some(old) = old_trusted {
                    self.trusted_node_tag_index.remove_node(&old);
                }
                self.trusted_node_tag_index.add_node(&node);
                self.trusted_nodes
                    .add_node(node, false /* preserve_last_contact */);
            }
        } else if self.insert_ip_limit(node.id, ip, false /* trusted */) {
            self.untrusted_nodes
                .add_node(node, false /* preserve_last_contact */);
        }
    }

    fn insert_ip_limit(
        &mut self, id: NodeId, ip: IpAddr, trusted: bool,
    ) -> bool {
        let promoting = trusted && self.untrusted_nodes.contains(&id);
        let evictee = match self.ip_limit.validate_insertion(&id, &ip, self) {
            ValidateInsertResult::AlreadyExists if promoting => {
                return self.ip_limit.promote(&id);
            }
            ValidateInsertResult::AlreadyExists => return true,
            ValidateInsertResult::QuotaNotEnough => return false,
            ValidateInsertResult::QuotaEnough => None,
            ValidateInsertResult::OccupyIp(other)
            | ValidateInsertResult::Evict(other) => {
                // A same-subnet IP update at full quota can reuse the node's
                // own slot. Keep its record and any pending promotion for the
                // caller to reinsert.
                if other != id {
                    self.remove(&other);
                }
                Some(other)
            }
        };

        self.ip_limit.insert(id, ip, trusted, evictee)
    }

    /// Add a new trusted node if not exists. Otherwise, update the existing
    /// node with the specified `entry`, and promote the node to trusted if it
    /// is untrusted.
    #[cfg(test)]
    pub fn insert_with_conditional_promotion(&mut self, entry: NodeEntry) {
        self.insert_with_conditional_promotion_at(entry, SystemTime::now());
    }

    pub fn insert_with_conditional_promotion_at(
        &mut self, entry: NodeEntry, observed_at: SystemTime,
    ) {
        if self.evaluate_blacklisted(&entry.id) {
            return;
        }

        let mut node = Node::new(entry.id, entry.endpoint);
        node.last_contact = Some(NodeContact::success());

        let ip = node.endpoint.address.ip();

        if self.untrusted_nodes.contains(&node.id) {
            if let Some(NodeContact::Demoted(_)) =
                self.untrusted_nodes.get(&node.id).unwrap().last_contact
            {
                return;
            }

            if let Some(old_node) = self.promote_with_untrusted(&node.id, ip) {
                node.last_connected = old_node.last_connected;
                node.last_endpoint_update = if old_node.endpoint == node.endpoint {
                    old_node.last_endpoint_update
                } else {
                    Some(observed_at)
                };
                node.stream_token = old_node.stream_token;
                node.tags = old_node.tags;
                self.trusted_node_tag_index.add_node(&node);
                self.trusted_nodes
                    .add_node(node, false /* preserve_last_contact */);
            }
        } else {
            let old_trusted = self.trusted_nodes.get(&node.id).cloned();
            if self.insert_ip_limit(node.id, ip, true /* trusted */) {
                if let Some(old) = old_trusted {
                    self.trusted_node_tag_index.remove_node(&old);
                    // Preserve runtime metadata and tags in case inserting the
                    // new IP into a full subnet self-evicted the existing node
                    // record inside `insert_ip_limit`.
                    node.last_connected = old.last_connected;
                    node.last_endpoint_update = if old.endpoint == node.endpoint {
                        old.last_endpoint_update
                    } else {
                        Some(observed_at)
                    };
                    node.stream_token = old.stream_token;
                    node.tags = old.tags;
                } else {
                    node.last_endpoint_update = Some(observed_at);
                }
                self.trusted_node_tag_index.add_node(&node);
                self.trusted_nodes
                    .add_node(node, false /* preserve_last_contact */);
            }
        }
    }

    fn promote_with_untrusted(
        &mut self, id: &NodeId, new_ip: IpAddr,
    ) -> Option<Node> {
        if !self.insert_ip_limit(*id, new_ip, true /* trusted */) {
            return None;
        }
        let removed = self.untrusted_nodes.remove_with_id(id)?;
        if !self.unpersisted_promotions.contains_key(id)
            && self.unpersisted_promotions.len() >= crate::node_table::MAX_NODES
        {
            if let Some(oldest_id) = self
                .unpersisted_promotions
                .iter()
                .min_by_key(|(_, (gen, _))| *gen)
                .map(|(k, _)| *k)
            {
                self.unpersisted_promotions.remove(&oldest_id);
            }
        }
        self.promotion_gen = self.promotion_gen.wrapping_add(1);
        self.unpersisted_promotions
            .insert(*id, (self.promotion_gen, removed.clone()));
        Some(removed)
    }

    /// Add a new trusted node if not exists, or promote the existing untrusted
    /// node.
    pub fn insert_trusted(&mut self, entry: NodeEntry) {
        if self.evaluate_blacklisted(&entry.id) {
            return;
        }

        if self.trusted_nodes.contains(&entry.id) {
            return;
        }

        let mut node = Node::new(entry.id, entry.endpoint);
        let ip = node.endpoint.address.ip();

        if self.untrusted_nodes.contains(&node.id) {
            if let Some(old_node) = self.promote_with_untrusted(&node.id, ip) {
                node.last_contact = old_node.last_contact;
                node.last_connected = old_node.last_connected;
                node.last_endpoint_update = if old_node.endpoint == node.endpoint {
                    old_node.last_endpoint_update
                } else {
                    Some(SystemTime::now())
                };
                node.stream_token = old_node.stream_token;
                node.tags = old_node.tags;
                self.trusted_node_tag_index.add_node(&node);
                self.trusted_nodes
                    .add_node(node, false /* preserve_last_contact */);
            }
        } else if self.insert_ip_limit(node.id, ip, true /* trusted */) {
            self.trusted_nodes
                .add_node(node, false /* preserve_last_contact */);
        }
    }

    pub fn clear_stream_token(
        &mut self, id: &NodeId, expected_token: StreamToken,
    ) {
        if let Some(node) = self.trusted_nodes.get_mut(id) {
            if node.stream_token == Some(expected_token) {
                node.stream_token = None;
            }
        }
        if let Some(node) = self.untrusted_nodes.get_mut(id) {
            if node.stream_token == Some(expected_token) {
                node.stream_token = None;
            }
        }
    }

    #[cfg(test)]
    pub fn drop_generation(&self, id: &NodeId) -> u64 {
        self.dropped_peers
            .get(id)
            .copied()
            .unwrap_or(self.dropped_evicted_epoch)
    }

    pub fn current_drop_seq(&self) -> u64 { self.drop_seq }

    pub fn check_dropped_since(
        &self, id: &NodeId, since_drop_seq: u64,
    ) -> DropCheck {
        if let Some(&gen) = self.dropped_peers.get(id) {
            return if gen > since_drop_seq {
                DropCheck::Dropped
            } else {
                DropCheck::NotDropped
            };
        }
        if self.dropped_evicted_epoch <= since_drop_seq {
            return DropCheck::NotDropped;
        }
        if since_drop_seq >= self.prev_evicted_window_end {
            return if self.current_evicted_filter.might_contain(id) {
                DropCheck::Indeterminate
            } else {
                DropCheck::NotDropped
            };
        }
        if since_drop_seq >= self.oldest_evicted_window_start {
            return if self.current_evicted_filter.might_contain(id)
                || self.prev_evicted_filter.might_contain(id)
            {
                DropCheck::Indeterminate
            } else {
                DropCheck::NotDropped
            };
        }
        DropCheck::Indeterminate
    }

    pub fn remove_dropped(&mut self, id: &NodeId) {
        self.remove(id);
        self.drop_seq = self.drop_seq.wrapping_add(1);
        let gen = self.drop_seq;
        self.dropped_peers.insert(*id, gen);
        self.dropped_peers_order.push_back((*id, gen));
        while self.dropped_peers_order.len() > MAX_DROPPED_PEER_GENERATIONS {
            if let Some((old_id, old_gen)) = self.dropped_peers_order.pop_front()
            {
                if self.dropped_peers.get(&old_id) == Some(&old_gen) {
                    self.dropped_peers.remove(&old_id);
                    if self.current_evicted_count >= MAX_DROPPED_PEER_GENERATIONS
                    {
                        self.oldest_evicted_window_start =
                            self.prev_evicted_window_end;
                        self.prev_evicted_window_end =
                            self.dropped_evicted_epoch;
                        self.prev_evicted_filter = std::mem::replace(
                            &mut self.current_evicted_filter,
                            EvictedDropFilter::new(),
                        );
                        self.current_evicted_count = 0;
                    }
                    self.current_evicted_filter.insert(&old_id);
                    self.current_evicted_count += 1;
                }
                if old_gen > self.dropped_evicted_epoch {
                    self.dropped_evicted_epoch = old_gen;
                }
            }
        }
    }

    /// Mark as failure for the specified node.
    pub fn note_failure(
        &mut self, id: &NodeId, by_connection: bool, trusted_only: bool,
    ) {
        self.trusted_nodes.note_unsuccess_contact(
            id,
            by_connection,
            Some(NodeContact::failure()),
        );

        if !trusted_only {
            self.untrusted_nodes.note_unsuccess_contact(
                id,
                by_connection,
                Some(NodeContact::failure()),
            );
        }
    }

    /// Mark as demoted for the specified node.
    pub fn note_demoted(&mut self, id: &NodeId, by_connection: bool) {
        assert!(!self.trusted_nodes.contains(id));
        self.untrusted_nodes.note_unsuccess_contact(
            id,
            by_connection,
            Some(NodeContact::demoted()),
        );
    }

    /// Mark as success for the specified node.
    pub fn note_success(
        &mut self, id: &NodeId, token: Option<StreamToken>, trusted_only: bool,
    ) {
        self.trusted_nodes.note_success(id, token.is_some(), token);

        if !trusted_only {
            self.untrusted_nodes
                .note_success(id, token.is_some(), token);
        }
    }

    pub fn touch_endpoint_update(&mut self, id: &NodeId, observed_at: SystemTime) {
        if self.trusted_nodes.contains(id) {
            self.trusted_nodes.touch_endpoint_update(id, observed_at);
        } else if self.untrusted_nodes.contains(id) {
            self.untrusted_nodes.touch_endpoint_update(id, observed_at);
        }
    }

    /// Get node from trusted and/or untrusted node table for the specified id.
    pub fn get(&self, id: &NodeId, trusted_only: bool) -> Option<&Node> {
        self.trusted_nodes.get(id).or_else(|| {
            if trusted_only {
                None
            } else {
                self.untrusted_nodes.get(id)
            }
        })
    }

    /// Get node from trusted/untrusted node tables for the specified id.
    pub fn get_with_trusty(&self, id: &NodeId) -> Option<(bool, &Node)> {
        if let Some(node) = self.trusted_nodes.get(id) {
            Some((true, node))
        } else if let Some(node) = self.untrusted_nodes.get(id) {
            Some((false, node))
        } else {
            None
        }
    }

    pub fn sample_trusted_nodes(
        &self, count: u32, filter: &IpFilter,
    ) -> Vec<NodeEntry> {
        if !self.ip_limit.is_enabled() {
            return self.trusted_nodes.sample_nodes(count, filter);
        }

        let mut entries = Vec::new();

        for id in self.ip_limit.sample_trusted(count) {
            if let Some(node) = self.get(&id, true /* trusted_only */) {
                entries.push(NodeEntry {
                    id,
                    endpoint: node.endpoint.clone(),
                });
            }
        }

        entries
    }

    #[cfg(test)]
    pub fn sample_trusted_node_ids_with_tag(
        &self, count: u32, key: &String, value: &String,
    ) -> HashSet<NodeId> {
        // todo always enable ip_limit and remove the legacy sampling methods in
        // node table
        self.trusted_node_tag_index
            .sample(count, key, value)
            .unwrap_or_default()
    }

    pub fn sample_trusted_nodes_excluding(
        &self, count: u32, filter: &IpFilter,
        mut exclude: impl FnMut(&NodeId) -> bool,
    ) -> Vec<NodeEntry> {
        let target = count as usize;
        if target == 0 {
            return Vec::new();
        }
        let mut selected = Vec::new();
        let mut seen = HashSet::new();
        for _ in 0..4 {
            for entry in self.sample_trusted_nodes(count, filter) {
                if selected.len() >= target {
                    return selected;
                }
                if !entry.endpoint.is_allowed(filter)
                    || seen.contains(&entry.id)
                    || exclude(&entry.id)
                {
                    continue;
                }
                seen.insert(entry.id);
                selected.push(entry);
                if selected.len() >= target {
                    return selected;
                }
            }
        }
        if selected.len() < target {
            let remaining = target - selected.len();
            let extra = self.trusted_nodes.collect_nodes_excluding(
                remaining,
                filter,
                &mut |id| seen.contains(id) || exclude(id),
            );
            selected.extend(extra);
        }
        selected
    }

    pub fn sample_trusted_node_ids_with_tag_excluding(
        &self, count: u32, filter: &IpFilter, key: &String, value: &String,
        mut exclude: impl FnMut(&NodeId) -> bool,
    ) -> HashSet<NodeId> {
        let target = count as usize;
        if target == 0 {
            return HashSet::new();
        }
        let mut selected = HashSet::new();
        for _ in 0..4 {
            let Some(ids) =
                self.trusted_node_tag_index.sample(count, key, value)
            else {
                return HashSet::new();
            };
            for id in ids {
                if selected.len() >= target {
                    return selected;
                }
                if selected.contains(&id)
                    || !self
                        .get(&id, true)
                        .is_some_and(|n| n.endpoint.is_allowed(filter))
                    || exclude(&id)
                {
                    continue;
                }
                selected.insert(id);
                if selected.len() >= target {
                    return selected;
                }
            }
        }
        if selected.len() < target {
            let remaining = target - selected.len();
            let ids = self.trusted_node_tag_index.collect_matching(
                remaining,
                key,
                value,
                |id| {
                    !selected.contains(id)
                        && self
                            .get(id, true)
                            .is_some_and(|n| n.endpoint.is_allowed(filter))
                        && !exclude(id)
                },
            );
            selected.extend(ids);
        }
        selected
    }

    pub fn get_nodes(
        &self, ids: HashSet<NodeId>, trusted_only: bool,
    ) -> Vec<NodeEntry> {
        ids.iter()
            .filter_map(|id| self.get(id, trusted_only))
            .map(|n| NodeEntry {
                id: n.id,
                endpoint: n.endpoint.clone(),
            })
            .collect()
    }

    /// Control whether dropping the underlying node tables writes synchronously
    /// to disk. Runtime-owned databases disable this and flush via the tracked
    /// blocking save worker during shutdown.
    pub fn set_save_on_drop(&mut self, enabled: bool) {
        self.trusted_nodes.set_save_on_drop(enabled);
        self.untrusted_nodes.set_save_on_drop(enabled);
        self.blacklisted_nodes.set_save_on_drop(enabled);
    }

    /// Persist trust and untrusted node tables and clear all useless nodes.
    pub fn save(&mut self) { self.prepare_save().write(); }

    /// Snapshot all node tables in memory and clear useless entries so disk
    /// I/O can run on a blocking worker without holding the database lock.
    pub fn prepare_save(&mut self) -> NodeDatabaseSaveBatch {
        let acks: Vec<(NodeId, u64)> =
            self.persisted_promotion_acks.lock().drain(..).collect();
        for (id, acked_gen) in acks {
            if self
                .unpersisted_promotions
                .get(&id)
                .is_some_and(|(gen, _)| *gen <= acked_gen)
            {
                self.unpersisted_promotions.remove(&id);
            }
        }

        let trusted = self.trusted_nodes.snapshot_for_save();
        self.trusted_nodes.clear_useless();

        // Build the untrusted snapshot only ONCE under the DB write lock;
        // preserved promotion extras are merged on the blocking persistence
        // worker inside `NodeDatabaseSaveBatch::write`.
        let untrusted = self.untrusted_nodes.snapshot_for_save();
        self.untrusted_nodes.clear_useless();

        let mut trusted_included_promotions = Vec::new();
        let mut trusted_excluded_promotions = Vec::new();
        if !self.unpersisted_promotions.is_empty() {
            let trusted_ids: HashSet<NodeId> = trusted
                .as_ref()
                .map(|s| s.node_ids().iter().copied().collect())
                .unwrap_or_default();
            let mut pending: Vec<(NodeId, u64, Node)> = self
                .unpersisted_promotions
                .iter()
                .map(|(id, (gen, node))| (*id, *gen, node.clone()))
                .collect();
            pending.sort_by(|a, b| b.1.cmp(&a.1));
            for (id, gen, node) in pending {
                if trusted_ids.contains(&id) {
                    trusted_included_promotions.push((id, gen, node));
                } else {
                    trusted_excluded_promotions.push(node);
                }
            }
        }

        let blacklisted = self.blacklisted_nodes.snapshot_for_save();
        NodeDatabaseSaveBatch {
            trusted,
            untrusted,
            blacklisted,
            trusted_included_promotions,
            trusted_excluded_promotions,
            persisted_promotion_acks: self.persisted_promotion_acks.clone(),
        }
    }

    /// Promote untrusted nodes to trusted with the given duration.
    pub fn promote(&mut self, node_ids: Vec<NodeId>, due: Duration) {
        for id in node_ids.iter() {
            if self.trusted_nodes.contains(id) {
                continue;
            }

            let Some(node) = self.untrusted_nodes.get(id) else {
                continue;
            };
            if !node
                .last_connected
                .is_some_and(|lc| lc.success_for_duration(due))
            {
                continue;
            }

            let ip = node.endpoint.address.ip();
            if let Some(mut node) = self.promote_with_untrusted(id, ip) {
                node.last_contact = node.last_connected;
                self.trusted_node_tag_index.add_node(&node);
                self.trusted_nodes
                    .add_node(node, false /* preserve_last_contact */);
            }
        }
    }

    /// Demote the specified node to untrusted if it is trusted.
    pub fn demote(&mut self, node_id: &NodeId) {
        self.unpersisted_promotions.remove(node_id);
        if let Some(removed_trusted_node) =
            self.trusted_nodes.remove_with_id(node_id)
        {
            self.ip_limit.demote(node_id);
            self.trusted_node_tag_index
                .remove_node(&removed_trusted_node);
            self.untrusted_nodes.add_node(
                removed_trusted_node,
                false, /* preserve_last_contact */
            );
        }
    }

    /// Remove node from database for the specified id
    pub fn remove(&mut self, id: &NodeId) -> Option<Node> {
        self.unpersisted_promotions.remove(id);
        if let Some(node) = self.trusted_nodes.remove_with_id(id) {
            self.trusted_node_tag_index.remove_node(&node);
            self.ip_limit.remove(id);
            Some(node)
        } else if let Some(node) = self.untrusted_nodes.remove_with_id(id) {
            self.ip_limit.remove(id);
            Some(node)
        } else {
            self.blacklisted_nodes.remove_with_id(id)
        }
    }

    fn init(&mut self, trusted: bool) {
        let nodes = if trusted {
            self.trusted_nodes.all()
        } else {
            self.untrusted_nodes.all()
        };

        for id in nodes {
            let ip = if trusted {
                self.trusted_nodes
                    .get(&id)
                    .expect("node not found in trusted table")
                    .endpoint
                    .address
                    .ip()
            } else {
                self.untrusted_nodes
                    .get(&id)
                    .expect("node not found in untrusted table")
                    .endpoint
                    .address
                    .ip()
            };

            let mut allowed = true;
            let mut evictee = None;

            match self.ip_limit.validate_insertion(&id, &ip, self) {
                ValidateInsertResult::AlreadyExists => {
                    warn!(
                        "Duplicate node id {:?} encountered during init (trusted={}); removing duplicate entry",
                        id, trusted
                    );
                    if trusted {
                        self.trusted_nodes.remove_with_id(&id);
                    } else {
                        self.untrusted_nodes.remove_with_id(&id);
                    }
                    continue;
                }
                ValidateInsertResult::QuotaNotEnough => allowed = false,
                ValidateInsertResult::QuotaEnough => {}
                ValidateInsertResult::OccupyIp(id) => evictee = Some(id),
                ValidateInsertResult::Evict(id) => evictee = Some(id),
            }

            if allowed {
                if let Some(evictee_id) = evictee {
                    self.trusted_nodes.remove_with_id(&evictee_id);
                    self.untrusted_nodes.remove_with_id(&evictee_id);
                }

                assert!(self.ip_limit.insert(id, ip, trusted, evictee));
            } else if trusted {
                self.trusted_nodes.remove_with_id(&id);
            } else {
                self.untrusted_nodes.remove_with_id(&id);
            }
        }
    }

    pub fn set_tag(&mut self, id: NodeId, key: &str, value: &str) {
        let (trusted, node) =
            if let Some(node) = self.trusted_nodes.get_mut(&id) {
                (true, node)
            } else if let Some(node) = self.untrusted_nodes.get_mut(&id) {
                (false, node)
            } else {
                return;
            };

        // add or update tag for node
        let removed = node.tags.insert(key.into(), value.into());

        // do not update tag index for untrusted node
        if !trusted {
            return;
        }

        let ip = node.endpoint.address.ip();
        let subnet = SubnetType::C.subnet(&ip);

        // remove the old tag index
        if let Some(removed) = removed {
            self.trusted_node_tag_index.remove(
                &id,
                subnet,
                &key.into(),
                &removed,
            );
        }

        // add new tag index
        self.trusted_node_tag_index.insert(
            id,
            subnet,
            key.into(),
            value.into(),
        );
    }

    /// Set the specified node to blacklisted.
    pub fn set_blacklisted(&mut self, id: &NodeId) {
        // update the last failure time
        self.note_failure(
            id, true,  /* by_connection */
            false, /* trusted_only */
        );

        // move to blacklisted node table
        if let Some(node) = self.remove(id) {
            self.blacklisted_nodes
                .add_node(node, false /* preserve_last_contact */);
        }
    }

    /// Check if the specified node is blacklisted.
    /// If blacklisted for a long time, it will be removed from blacklisted node
    /// table.
    pub fn evaluate_blacklisted(&mut self, id: &NodeId) -> bool {
        let node = match self.blacklisted_nodes.get_mut(id) {
            Some(node) => node,
            None => return false,
        };

        let last_contact = match node.last_contact {
            Some(contact) => contact.time(),
            None => {
                // By default, the last_contact should not be empty.
                // If changed to None (e.g. manually), just treat
                // the node as non-blacklisted.
                self.blacklisted_nodes.remove_with_id(id);
                return false;
            }
        };

        if let Ok(elapsed) = last_contact.elapsed() {
            if elapsed > self.blacklisted_lifetime {
                self.blacklisted_nodes.remove_with_id(id);
                return false;
            }
        }

        true
    }
}

#[cfg(test)]
mod tests {
    use super::{BLACKLISTED_NODES_FILE, NodeDatabase, TRUSTED_NODES_FILE};
    use crate::node_table::{
        Node, NodeContact, NodeEndpoint, NodeEntry, NodeId, NodeTable,
    };
    use std::{
        str::FromStr,
        time::{Duration, UNIX_EPOCH},
    };

    fn new_entry(addr: &str) -> NodeEntry {
        NodeEntry {
            id: NodeId::random(),
            endpoint: NodeEndpoint::from_str(addr).unwrap(),
        }
    }

    #[test]
    fn test_insert_with_token_added() {
        let mut db = NodeDatabase::new(None, 2);

        // add a new node
        let entry = new_entry("127.0.0.1:999");
        db.insert_with_token(entry.clone(), 5);

        // should be untrusted with stream token 5
        assert_eq!(db.get(&entry.id, true /* trusted_only */), None);
        assert_eq!(
            db.get(&entry.id, false /* trusted_only */)
                .unwrap()
                .stream_token,
            Some(5)
        );
    }

    #[test]
    fn test_insert_with_token_updated_trusted() {
        let mut db = NodeDatabase::new(None, 2);

        // add trusted node, whose token is None
        let entry = new_entry("127.0.0.1:999");
        db.insert_trusted(entry.clone());
        assert_eq!(
            db.get(&entry.id, true /* trusted_only */)
                .unwrap()
                .stream_token,
            None
        );

        // update node with token 3
        db.insert_with_token(entry.clone(), 3);
        assert_eq!(
            db.get(&entry.id, true /* trusted_only */)
                .unwrap()
                .stream_token,
            Some(3)
        );
    }

    #[test]
    fn test_insert_with_token_updated_untrusted() {
        let mut db = NodeDatabase::new(None, 2);

        let entry = new_entry("127.0.0.1:999");
        db.insert_with_token(entry.clone(), 5);

        // update node with new token
        db.insert_with_token(entry.clone(), 8);
        assert_eq!(db.get(&entry.id, true /* trusted_only */), None);
        assert_eq!(
            db.get(&entry.id, false /* trusted_only */)
                .unwrap()
                .stream_token,
            Some(8)
        );
    }

    #[test]
    fn test_insert_with_token_updated_new_ip() {
        let mut db = NodeDatabase::new(None, 2);

        let entry1 = new_entry("127.0.0.1:999");
        db.insert_with_token(entry1.clone(), 5);

        // update node with new ip and token
        let mut entry2 = new_entry("127.0.0.2:999");
        entry2.id = entry1.id;
        db.insert_with_token(entry2.clone(), 8);
        let node = db.get(&entry1.id, false /* trusted_only */).unwrap();
        assert_eq!(node.endpoint, entry2.endpoint);
        assert_eq!(node.stream_token, Some(8));
    }

    #[test]
    fn test_insert_with_token_updated_ip_exists() {
        let mut db = NodeDatabase::new(None, 2);

        // add node1
        let entry1 = new_entry("127.0.0.1:999");
        db.insert_with_token(entry1.clone(), 3);

        // add node2
        let entry2 = new_entry("127.0.0.2:999");
        db.insert_with_token(entry2.clone(), 4);

        // update node2's IP address to ip1, node1 will be removed
        let mut entry = new_entry("127.0.0.1:999");
        entry.id = entry2.id.clone();
        db.insert_with_token(entry.clone(), 5);

        // node1 removed
        assert_eq!(db.get(&entry1.id, false /* trusted_only */), None);

        // node2 updated
        let node = db.get(&entry.id, false /* trusted_only */).unwrap();
        assert_eq!(node.endpoint, entry.endpoint);
        assert_eq!(node.stream_token, Some(5));
    }

    #[test]
    fn test_promote_with_new_ip_in_full_subnet() {
        let mut db = NodeDatabase::new(None, 1);
        let mut entry = new_entry("127.0.0.1:999");
        db.insert_with_token(entry.clone(), 5);

        entry.endpoint = NodeEndpoint::from_str("127.0.0.2:999").unwrap();
        db.insert_with_conditional_promotion(entry.clone());

        let node = db.get(&entry.id, true).unwrap();
        assert_eq!(node.endpoint, entry.endpoint);
        assert_eq!(node.stream_token, Some(5));
        assert!(!db.untrusted_nodes.contains(&entry.id));
        assert!(db.ip_limit.sample_trusted(1).contains(&entry.id));
    }

    #[test]
    fn test_rejected_promotion_keeps_original_entry() {
        let mut db = NodeDatabase::new(None, 1);
        let entry = new_entry("127.0.0.1:999");
        let other = new_entry("127.0.1.1:999");
        db.insert_with_token(entry.clone(), 5);
        db.insert_with_token(other.clone(), 6);
        let subnet = db.ip_limit.subnet(&entry.id).unwrap();

        // The only slot in the destination subnet has a live connection.
        db.insert_trusted(NodeEntry {
            id: entry.id,
            endpoint: NodeEndpoint::from_str("127.0.1.2:999").unwrap(),
        });

        assert!(!db.trusted_nodes.contains(&entry.id));
        let node = db.untrusted_nodes.get(&entry.id).unwrap();
        assert_eq!(node.endpoint, entry.endpoint);
        assert_eq!(node.stream_token, Some(5));
        assert_eq!(db.ip_limit.subnet(&entry.id), Some(subnet));
        assert!(db.untrusted_nodes.contains(&other.id));
    }

    #[test]
    fn test_timed_promotion_restores_trusted_sampling() {
        let mut db = NodeDatabase::new(None, 1);
        let entry = new_entry("127.0.0.1:999");
        let id = entry.id;
        let key = String::from("role");
        let value = String::from("full");
        db.insert_trusted(entry);
        db.set_tag(id, &key, &value);
        db.demote(&id);
        db.note_demoted(&id, true);
        assert!(db
            .sample_trusted_node_ids_with_tag(1, &key, &value)
            .is_empty());

        db.note_success(&id, Some(7), false);
        db.untrusted_nodes.get_mut(&id).unwrap().last_connected =
            Some(NodeContact::Success(UNIX_EPOCH));
        db.promote(vec![id], Duration::from_secs(1));

        assert_eq!(db.get(&id, true).unwrap().stream_token, Some(7));
        assert!(!db.untrusted_nodes.contains(&id));
        assert!(db.ip_limit.sample_trusted(1).contains(&id));
        assert!(db
            .sample_trusted_node_ids_with_tag(1, &key, &value)
            .contains(&id));

        let updated = String::from("archive");
        db.set_tag(id, &key, &updated);
        assert!(db
            .sample_trusted_node_ids_with_tag(1, &key, &value)
            .is_empty());
        assert!(db
            .sample_trusted_node_ids_with_tag(1, &key, &updated)
            .contains(&id));
    }

    #[test]
    fn test_promotion_without_subnet_limit() {
        let mut db = NodeDatabase::new(None, 0);
        let entry = new_entry("127.0.0.1:999");
        let id = entry.id;
        db.insert_with_token(entry.clone(), 5);
        db.insert_trusted(entry);
        db.set_tag(id, "role", "full");

        let node = db.get(&id, true).unwrap();
        assert_eq!(node.stream_token, Some(5));
        assert_eq!(node.tags["role"], "full");
        assert_eq!(db.ip_limit.subnet(&id), None);
        db.demote(&id);
        assert!(db.untrusted_nodes.contains(&id));
    }

    #[test]
    fn test_demote() {
        let mut db = NodeDatabase::new(None, 2);

        // add a trusted node
        let entry = new_entry("127.0.0.1:999");
        db.insert_trusted(entry.clone());
        assert_eq!(db.get(&entry.id, true /* trusted_only */).is_some(), true);

        // demote the trusted node to untrusted
        db.demote(&entry.id);
        assert_eq!(db.get(&entry.id, true /* trusted_only */), None);
        assert!(db.get(&entry.id, false /* trusted_only */).is_some());
    }

    #[test]
    fn test_remove() {
        let mut db = NodeDatabase::new(None, 2);

        // add trusted node
        let entry1 = new_entry("127.0.0.1:999");
        db.insert_trusted(entry1.clone());
        assert_eq!(db.get(&entry1.id, true /* trusted_only */).is_some(), true);

        // add untrusted node
        let entry2 = new_entry("127.0.0.2:999");
        db.insert_with_token(entry2.clone(), 9);
        assert_eq!(
            db.get(&entry2.id, false /* trusted_only */).is_some(),
            true
        );

        // delete nodes
        assert_eq!(db.remove(&NodeId::random()), None);
        assert_eq!(db.remove(&entry1.id).unwrap().endpoint, entry1.endpoint);
        assert_eq!(db.remove(&entry2.id).unwrap().endpoint, entry2.endpoint);

        assert_eq!(db.get(&entry1.id, true /* trusted_only */), None);
        assert_eq!(db.get(&entry2.id, false /* trusted_only */), None);
    }

    #[test]
    fn test_blacklisted() {
        let mut db = NodeDatabase::new(None, 2);

        let n = new_entry("127.0.0.1:999");
        db.insert_trusted(n.clone());
        assert_eq!(db.get(&n.id, true /* trusted_only */).unwrap().id, n.id);
        assert_eq!(db.evaluate_blacklisted(&n.id), false);

        // set to blacklisted
        db.set_blacklisted(&n.id);
        assert_eq!(db.evaluate_blacklisted(&n.id), true);
        assert_eq!(db.get(&n.id, false), None);
    }

    #[test]
    fn test_blacklisted_lifetime() {
        let mut db = NodeDatabase::new(None, 2);

        let n = new_entry("127.0.0.1:999");
        db.insert_trusted(n.clone());
        db.set_blacklisted(&n.id);

        db.blacklisted_lifetime = Duration::from_millis(1);
        std::thread::sleep(Duration::from_millis(2));

        assert_eq!(db.evaluate_blacklisted(&n.id), false);
        assert_eq!(db.get(&n.id, false), None);
    }

    #[test]
    fn insert_with_token_preserves_tags_and_updates_tag_index_on_change() {
        let mut db = NodeDatabase::new(None, 2);
        let entry = new_entry("127.0.0.1:32323");
        let id = entry.id;
        let key: String = "node_type".into();
        let archive: String = "archive".into();
        let full: String = "full".into();

        db.insert_trusted(entry.clone());
        db.set_tag(id, &key, &archive);
        assert_eq!(
            db.sample_trusted_node_ids_with_tag(4, &key, &archive),
            [id].into_iter().collect()
        );

        // Refreshing the connection record must preserve existing tags so a
        // later tag change removes the stale archive index entry.
        db.insert_with_token(entry, 42);
        db.set_tag(id, &key, &full);
        assert!(db
            .sample_trusted_node_ids_with_tag(4, &key, &archive)
            .is_empty());
        assert_eq!(
            db.sample_trusted_node_ids_with_tag(4, &key, &full),
            [id].into_iter().collect()
        );

        // Same-subnet IP change with quota=1 evicts the peer itself; tags must
        // be reindexed for the replacement record.
        let mut db_q1 = NodeDatabase::new(None, 1);
        let entry_a = new_entry("10.0.1.1:32323");
        let id_q1 = entry_a.id;
        let entry_a_same_subnet = NodeEntry {
            id: id_q1,
            endpoint: NodeEndpoint {
                address: "10.0.1.2:32323".parse().unwrap(),
                udp_port: 32323,
            },
        };
        db_q1.insert_trusted(entry_a);
        db_q1.set_tag(id_q1, &key, &archive);
        db_q1.insert_with_token(entry_a_same_subnet, 7);
        assert_eq!(
            db_q1.sample_trusted_node_ids_with_tag(4, &key, &archive),
            [id_q1].into_iter().collect()
        );
        db_q1.set_tag(id_q1, &key, &full);
        assert!(db_q1
            .sample_trusted_node_ids_with_tag(4, &key, &archive)
            .is_empty());
        assert_eq!(
            db_q1.sample_trusted_node_ids_with_tag(4, &key, &full),
            [id_q1].into_iter().collect()
        );

        // Cross-subnet IP change must remove the old subnet bucket entry so a
        // later set_tag leaves no stale archive index entry.
        let mut db_cross = NodeDatabase::new(None, 2);
        let entry_b = new_entry("10.0.1.1:32323");
        let id_cross = entry_b.id;
        let entry_b_new_subnet = NodeEntry {
            id: id_cross,
            endpoint: NodeEndpoint {
                address: "10.0.2.1:32323".parse().unwrap(),
                udp_port: 32323,
            },
        };
        db_cross.insert_trusted(entry_b);
        db_cross.set_tag(id_cross, &key, &archive);
        db_cross.insert_with_token(entry_b_new_subnet, 8);
        assert_eq!(
            db_cross.sample_trusted_node_ids_with_tag(4, &key, &archive),
            [id_cross].into_iter().collect()
        );
        db_cross.set_tag(id_cross, &key, &full);
        assert!(db_cross
            .sample_trusted_node_ids_with_tag(4, &key, &archive)
            .is_empty());
        assert_eq!(
            db_cross.sample_trusted_node_ids_with_tag(4, &key, &full),
            [id_cross].into_iter().collect()
        );
    }

    #[test]
    fn test_set_tag_updates_index_with_zero_subnet_quota() {
        let mut db = NodeDatabase::new(None, 0);
        let entry = new_entry("10.0.3.1:32323");
        let id = entry.id;
        let key = crate::NODE_TAG_NODE_TYPE.to_string();
        let archive = crate::NODE_TAG_ARCHIVE.to_string();
        let full = "full".to_string();

        db.insert_trusted(entry);
        db.set_tag(id, &key, &archive);
        assert_eq!(
            db.sample_trusted_node_ids_with_tag(4, &key, &archive),
            [id].into_iter().collect()
        );

        db.set_tag(id, &key, &full);
        assert!(db
            .sample_trusted_node_ids_with_tag(4, &key, &archive)
            .is_empty());
        assert_eq!(
            db.sample_trusted_node_ids_with_tag(4, &key, &full),
            [id].into_iter().collect()
        );
    }

    #[test]
    fn insert_trusted_promotion_preserves_tags_and_indexes() {
        let mut db = NodeDatabase::new(None, 2);
        let entry = new_entry("10.0.4.1:32323");
        let id = entry.id;
        let key = crate::NODE_TAG_NODE_TYPE.to_string();
        let archive = crate::NODE_TAG_ARCHIVE.to_string();

        db.insert_with_token(entry.clone(), 12);
        db.set_tag(id, &key, &archive);
        assert!(db
            .sample_trusted_node_ids_with_tag(4, &key, &archive)
            .is_empty());

        db.insert_trusted(entry);
        let promoted = db.get(&id, true).expect("must be promoted to trusted");
        assert_eq!(promoted.tags.get(&key), Some(&archive));
        assert_eq!(
            db.sample_trusted_node_ids_with_tag(4, &key, &archive),
            [id].into_iter().collect()
        );
    }

    #[test]
    fn conditional_promotion_self_eviction_preserves_tags_and_conn_metadata() {
        let mut db = NodeDatabase::new(None, 1);
        let entry1 = new_entry("10.0.5.1:32323");
        let id = entry1.id;
        let key = crate::NODE_TAG_NODE_TYPE.to_string();
        let archive = crate::NODE_TAG_ARCHIVE.to_string();

        db.insert_trusted(entry1);
        db.set_tag(id, &key, &archive);
        let entry2_same_ip = NodeEntry {
            id,
            endpoint: new_entry("10.0.5.1:32323").endpoint,
        };
        db.insert_with_token(entry2_same_ip, 77);
        let before = db.get(&id, true).unwrap().clone();
        assert_eq!(before.stream_token, Some(77));
        assert!(before.last_connected.is_some());

        // Move the same trusted peer to another IP in the full quota-1 subnet.
        let moved = NodeEntry {
            id,
            endpoint: new_entry("10.0.5.2:32323").endpoint,
        };
        db.insert_with_conditional_promotion(moved.clone());

        let after = db.get(&id, true).expect("peer must remain trusted");
        assert_eq!(after.endpoint, moved.endpoint);
        assert_eq!(after.tags.get(&key), Some(&archive));
        assert_eq!(after.stream_token, Some(77));
        assert_eq!(
            after.last_connected.map(|c| c.time()),
            before.last_connected.map(|c| c.time())
        );
        assert_eq!(
            db.sample_trusted_node_ids_with_tag(4, &key, &archive),
            [id].into_iter().collect()
        );
    }

    #[test]
    fn check_dropped_since_avoids_false_positives_after_eviction() {
        let mut db = NodeDatabase::new(None, 0);
        let live_id = NodeId::from_low_u64_be(900_001);

        for i in 0..(super::MAX_DROPPED_PEER_GENERATIONS + 10) {
            db.remove_dropped(&NodeId::from_low_u64_be(i as u64 + 1));
        }
        let seq = db.current_drop_seq();

        // A never-dropped peer must report NotDropped even when
        // `since_drop_seq < dropped_evicted_epoch`.
        assert_eq!(db.check_dropped_since(&live_id, 0), super::DropCheck::NotDropped);

        // Dropping another unrelated peer after the map is full must not mark
        // `live_id` as dropped since `seq`.
        db.remove_dropped(&NodeId::from_low_u64_be(800_001));
        assert_eq!(db.check_dropped_since(&live_id, seq), super::DropCheck::NotDropped);

        // Once `live_id` itself is dropped, it must report Dropped immediately
        // and Indeterminate after its entry is evicted into the Bloom filter.
        db.remove_dropped(&live_id);
        assert_eq!(db.check_dropped_since(&live_id, seq), super::DropCheck::Dropped);
        for i in 0..(super::MAX_DROPPED_PEER_GENERATIONS + 10) {
            db.remove_dropped(&NodeId::from_low_u64_be(1_000_000 + i as u64));
        }
        assert_eq!(
            db.check_dropped_since(&live_id, seq),
            super::DropCheck::Indeterminate
        );
    }

    #[test]
    fn sample_trusted_excluding_fills_full_target() {
        let mut db = NodeDatabase::new(None, 0);
        let key = crate::NODE_TAG_NODE_TYPE.to_string();
        let archive = crate::NODE_TAG_ARCHIVE.to_string();
        let mut all_ids = Vec::new();
        for i in 0..20u32 {
            let entry = new_entry(&format!("10.10.0.{}:32323", i + 1));
            let id = entry.id;
            db.insert_trusted(entry);
            db.set_tag(id, &key, &archive);
            all_ids.push(id);
        }
        let excluded: std::collections::HashSet<NodeId> =
            all_ids.iter().take(17).copied().collect();
        let expected: std::collections::HashSet<NodeId> =
            all_ids.iter().skip(17).copied().collect();

        let filter = crate::IpFilter::default();
        let sampled = db.sample_trusted_nodes_excluding(3, &filter, |id| {
            excluded.contains(id)
        });
        let sampled_ids: std::collections::HashSet<NodeId> =
            sampled.into_iter().map(|e| e.id).collect();
        assert_eq!(sampled_ids, expected);

        let sampled_tagged = db.sample_trusted_node_ids_with_tag_excluding(
            3,
            &filter,
            &key,
            &archive,
            |id| excluded.contains(id),
        );
        assert_eq!(sampled_tagged, expected);

        // Disallowed tagged peers must not consume target slots.
        let disallowed = new_entry("192.168.1.50:32323");
        let disallowed_id = disallowed.id;
        db.insert_trusted(disallowed);
        db.set_tag(disallowed_id, &key, &archive);
        let only_10 = crate::IpFilter::parse("all -192.168.0.0/16").unwrap();
        let filtered_tagged = db.sample_trusted_node_ids_with_tag_excluding(
            3,
            &only_10,
            &key,
            &archive,
            |id| excluded.contains(id),
        );
        assert_eq!(filtered_tagged, expected);
        assert!(!filtered_tagged.contains(&disallowed_id));
    }

    #[test]
    fn restart_reconciles_duplicate_peer_after_partial_promotion_save() {
        let dir = std::path::PathBuf::from(format!(
            "/tmp/cfx-node-db-reconcile-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dir_str = dir.to_string_lossy().to_string();

        let entry = new_entry("10.20.0.1:32323");
        let id = entry.id;
        let key = crate::NODE_TAG_NODE_TYPE.to_string();
        let archive = crate::NODE_TAG_ARCHIVE.to_string();
        {
            let mut db = NodeDatabase::new(Some(dir_str.clone()), 1);
            db.set_save_on_drop(false);
            db.insert_with_token(entry.clone(), 1);
            db.set_tag(id, &key, &archive);
            db.save();
        }
        // Snapshot the untrusted file before promotion, promote, save, and
        // restore the stale untrusted file to simulate trusted succeeding while
        // untrusted write failed.
        let untrusted_path = dir.join(super::UNTRUSTED_NODES_FILE);
        let stale_untrusted = std::fs::read(&untrusted_path).unwrap();
        {
            let mut db = NodeDatabase::new(Some(dir_str.clone()), 1);
            db.set_save_on_drop(false);
            db.insert_trusted(entry);
            db.save();
        }
        std::fs::write(&untrusted_path, stale_untrusted).unwrap();

        let mut reopened = NodeDatabase::new(Some(dir_str), 1);
        reopened.set_save_on_drop(false);
        assert!(reopened.get(&id, true).is_some());
        assert_eq!(
            reopened.sample_trusted_node_ids_with_tag(4, &key, &archive),
            [id].into_iter().collect()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn check_dropped_since_rotates_filter_and_bounds_false_positives() {
        let mut db = NodeDatabase::new(None, 0);
        let historical_id = NodeId::from_low_u64_be(500_000);
        db.remove_dropped(&historical_id);
        for i in 0..(super::MAX_DROPPED_PEER_GENERATIONS * 4) {
            db.remove_dropped(&NodeId::from_low_u64_be(10_000 + i as u64));
        }
        let seq = db.current_drop_seq();

        // Fill a fresh eviction window strictly after `seq`.
        let newly_dropped = NodeId::from_low_u64_be(999_001);
        db.remove_dropped(&newly_dropped);
        assert_eq!(
            db.check_dropped_since(&newly_dropped, seq),
            super::DropCheck::Dropped
        );
        for i in 0..(super::MAX_DROPPED_PEER_GENERATIONS + 10) {
            db.remove_dropped(&NodeId::from_low_u64_be(2_000_000 + i as u64));
        }
        assert_eq!(
            db.check_dropped_since(&newly_dropped, seq),
            super::DropCheck::Indeterminate
        );
        // Once the current window rotates past the old historical drop, the
        // old ID no longer pollutes `check_dropped_since` for `seq`.
        assert_eq!(
            db.check_dropped_since(&historical_id, seq),
            super::DropCheck::NotDropped
        );
        // Queries older than the two retained windows remain conservative.
        assert_eq!(
            db.check_dropped_since(&historical_id, 0),
            super::DropCheck::Indeterminate
        );
    }

    #[test]
    fn sample_trusted_node_ids_with_tag_excluding_returns_empty_for_absent_tag() {
        let mut db = NodeDatabase::new(None, 0);
        db.insert_trusted(NodeEntry {
            id: NodeId::from_low_u64_be(1),
            endpoint: NodeEndpoint {
                address: "203.0.113.1:32323".parse().unwrap(),
                udp_port: 32323,
            },
        });
        let filter = crate::IpFilter::default();
        let key = "node_type".to_string();
        let val = "archive".to_string();
        assert!(db
            .sample_trusted_node_ids_with_tag_excluding(
                4,
                &filter,
                &key,
                &val,
                |_| false
            )
            .is_empty());
    }

    #[test]
    fn sample_trusted_node_ids_with_tag_excluding_finds_rare_tag_via_index() {
        let mut db = NodeDatabase::new(None, 0);
        for i in 1..=50u64 {
            db.insert_trusted(NodeEntry {
                id: NodeId::from_low_u64_be(i),
                endpoint: NodeEndpoint {
                    address: format!("203.0.113.{}:32323", i)
                        .parse()
                        .unwrap(),
                    udp_port: 32323,
                },
            });
        }
        let rare_id = NodeId::from_low_u64_be(999);
        let key = "node_type".to_string();
        let val = "archive".to_string();
        db.insert_trusted(NodeEntry {
            id: rare_id,
            endpoint: NodeEndpoint {
                address: "198.51.100.1:32323".parse().unwrap(),
                udp_port: 32323,
            },
        });
        db.set_tag(rare_id, &key, &val);

        let filter = crate::IpFilter::default();
        let found = db.sample_trusted_node_ids_with_tag_excluding(
            4,
            &filter,
            &key,
            &val,
            |_| false,
        );
        assert_eq!(found, [rare_id].into_iter().collect());
    }

    #[test]
    fn save_skips_untrusted_when_trusted_write_fails_preserving_promoted_peer() {
        let dir = std::path::PathBuf::from(format!(
            "/tmp/cfx-node-db-save-order-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let dir_str = dir.to_string_lossy().to_string();
        let id = NodeId::from_low_u64_be(4242);
        let entry = NodeEntry {
            id,
            endpoint: NodeEndpoint {
                address: "198.51.100.42:32323".parse().unwrap(),
                udp_port: 32323,
            },
        };
        {
            let mut db = NodeDatabase::new(Some(dir_str.clone()), 1);
            db.set_save_on_drop(false);
            db.insert_with_token(entry.clone(), 1);
            db.save();
        }
        // Replace trusted file with a directory so writing trusted fails.
        let trusted_path = dir.join(super::TRUSTED_NODES_FILE);
        let _ = std::fs::remove_file(&trusted_path);
        std::fs::create_dir_all(&trusted_path).unwrap();

        {
            let mut db = NodeDatabase::new(Some(dir_str.clone()), 1);
            db.set_save_on_drop(false);
            db.insert_trusted(entry);
            db.save();
        }

        // Remove blocking dir and reopen: promoted peer must still exist in untrusted.
        let _ = std::fs::remove_dir_all(&trusted_path);
        let mut reopened = NodeDatabase::new(Some(dir_str), 1);
        reopened.set_save_on_drop(false);
        assert!(
            reopened.get(&id, false).is_some(),
            "promoted peer must remain in untrusted file when trusted save fails"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn new_reconciles_active_blacklisted_entries_out_of_trusted_and_tag_index_and_respects_expiry()
    {
        let dir = std::env::temp_dir().join(format!(
            "cfx_nodedb_bl_reconcile_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.to_string_lossy().to_string();

        let active_entry = new_entry("198.51.100.11:32323");
        let expired_entry = new_entry("198.51.100.12:32323");
        let tag_key = crate::NODE_TAG_NODE_TYPE.to_string();
        let tag_val = crate::NODE_TAG_ARCHIVE.to_string();

        let mut trusted = NodeTable::new(Some(path.clone()), TRUSTED_NODES_FILE);
        for e in [&active_entry, &expired_entry] {
            let mut node = Node::new(e.id, e.endpoint.clone());
            node.tags.insert(tag_key.clone(), tag_val.clone());
            trusted.add_node(node, false);
        }
        assert!(trusted.snapshot_for_save().unwrap().write());

        let mut blacklisted =
            NodeTable::new(Some(path.clone()), BLACKLISTED_NODES_FILE);
        let mut active_bl =
            Node::new(active_entry.id, active_entry.endpoint.clone());
        active_bl.last_contact = Some(NodeContact::success());
        blacklisted.add_node(active_bl, false);

        let mut expired_bl =
            Node::new(expired_entry.id, expired_entry.endpoint.clone());
        expired_bl.last_contact = Some(NodeContact::Failure(
            std::time::SystemTime::now() - Duration::from_secs(8 * 24 * 3600),
        ));
        blacklisted.add_node(expired_bl, false);
        assert!(blacklisted.snapshot_for_save().unwrap().write());

        let db = NodeDatabase::new(Some(path), 2);
        assert!(db.get(&active_entry.id, true).is_none());
        assert!(db.get(&active_entry.id, false).is_none());
        assert!(db.get(&expired_entry.id, true).is_some());
        let tagged = db.sample_trusted_node_ids_with_tag(10, &tag_key, &tag_val);
        assert!(!tagged.contains(&active_entry.id));
        assert!(tagged.contains(&expired_entry.id));

        drop((db, blacklisted, trusted));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn insert_with_conditional_promotion_updates_last_endpoint_update_without_self_eviction()
    {
        use std::time::SystemTime;
        let mut db = NodeDatabase::new(None, 0);
        let id = NodeId::from_low_u64_be(99);
        let ep1 = NodeEndpoint {
            address: "198.51.100.10:32323".parse().unwrap(),
            udp_port: 32323,
        };
        let ep2 = NodeEndpoint {
            address: "198.51.100.10:32324".parse().unwrap(),
            udp_port: 32323,
        };
        let t1 = SystemTime::now() - Duration::from_secs(60);
        let t2 = SystemTime::now();

        db.insert_with_conditional_promotion_at(
            NodeEntry { id, endpoint: ep1 },
            t1,
        );
        assert_eq!(
            db.get(&id, true).unwrap().last_endpoint_update,
            Some(t1)
        );
        // Update endpoint without subnet self-eviction.
        db.insert_with_conditional_promotion_at(
            NodeEntry {
                id,
                endpoint: ep2.clone(),
            },
            t2,
        );
        let updated = db.get(&id, true).unwrap();
        assert_eq!(updated.endpoint, ep2);
        assert_eq!(updated.last_endpoint_update, Some(t2));
    }

    #[test]
    fn save_batch_persists_untrusted_updates_and_preserves_unpersisted_promotions_when_trusted_write_fails()
    {
        use super::UNTRUSTED_NODES_FILE;
        use std::time::SystemTime;
        let dir = std::env::temp_dir().join(format!(
            "cfx-nodedb-partial-save-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        // Make `trusted_nodes.json` a directory so publishing it fails.
        std::fs::create_dir_all(dir.join(TRUSTED_NODES_FILE)).unwrap();
        let path = dir.to_string_lossy().to_string();

        let mut db = NodeDatabase::new(Some(path.clone()), 0);
        let untrusted_id = NodeId::from_low_u64_be(1);
        let untrusted_ep = NodeEndpoint {
            address: "198.51.100.20:32323".parse().unwrap(),
            udp_port: 32323,
        };
        db.insert_with_token(
            NodeEntry {
                id: untrusted_id,
                endpoint: untrusted_ep.clone(),
            },
            1,
        );
        // Case 1: no pending promotions -> untrusted update still persists.
        db.prepare_save().write();
        let reloaded_u = NodeTable::new(Some(path.clone()), UNTRUSTED_NODES_FILE);
        assert!(reloaded_u.get(&untrusted_id).is_some());
        drop(reloaded_u);

        // Case 2: pending promotion + unrelated untrusted peer -> both are
        // preserved in untrusted_nodes.json when trusted_nodes.json fails.
        let promoted_id = NodeId::from_low_u64_be(2);
        let promoted_ep = NodeEndpoint {
            address: "198.51.100.21:32323".parse().unwrap(),
            udp_port: 32323,
        };
        db.insert_with_token(
            NodeEntry {
                id: promoted_id,
                endpoint: promoted_ep.clone(),
            },
            2,
        );
        db.insert_with_conditional_promotion(NodeEntry {
            id: promoted_id,
            endpoint: promoted_ep,
        });
        let extra_untrusted_id = NodeId::from_low_u64_be(3);
        db.insert_with_token(
            NodeEntry {
                id: extra_untrusted_id,
                endpoint: NodeEndpoint {
                    address: "198.51.100.22:32323".parse().unwrap(),
                    udp_port: 32323,
                },
            },
            3,
        );
        db.prepare_save().write();
        let reloaded_u2 = NodeTable::new(Some(path), UNTRUSTED_NODES_FILE);
        assert!(reloaded_u2.get(&promoted_id).is_some());
        assert!(reloaded_u2.get(&extra_untrusted_id).is_some());

        drop((reloaded_u2, db));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn same_subnet_self_replacement_preserves_pending_promotion_on_failed_trusted_write()
    {
        use super::UNTRUSTED_NODES_FILE;
        use std::time::SystemTime;
        let dir = std::env::temp_dir().join(format!(
            "cfx-nodedb-self-evict-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::create_dir_all(dir.join(TRUSTED_NODES_FILE)).unwrap();
        let path = dir.to_string_lossy().to_string();

        let mut db = NodeDatabase::new(Some(path.clone()), 1);
        let id = NodeId::from_low_u64_be(10);
        let ep1 = NodeEndpoint {
            address: "198.51.100.10:32323".parse().unwrap(),
            udp_port: 32323,
        };
        let ep2 = NodeEndpoint {
            address: "198.51.100.11:32323".parse().unwrap(),
            udp_port: 32323,
        };
        db.insert_with_token(NodeEntry { id, endpoint: ep1.clone() }, 1);
        db.insert_with_conditional_promotion(NodeEntry { id, endpoint: ep1 });
        // Same-subnet IP change at full quota (subnet_quota = 1) must NOT drop
        // the pending promotion record.
        db.insert_with_conditional_promotion(NodeEntry { id, endpoint: ep2 });
        assert!(db.unpersisted_promotions.contains_key(&id));
        db.prepare_save().write();
        let reloaded_u = NodeTable::new(Some(path), UNTRUSTED_NODES_FILE);
        assert!(reloaded_u.get(&id).is_some());
        drop((reloaded_u, db));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn trusted_write_only_acknowledges_promotions_present_in_trusted_snapshot_and_preserves_truncated_ones()
    {
        use super::UNTRUSTED_NODES_FILE;
        use crate::node_table::MAX_NODES;
        use std::time::{Duration, SystemTime};
        let dir = std::env::temp_dir().join(format!(
            "cfx-nodedb-trunc-promo-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.to_string_lossy().to_string();

        let mut db = NodeDatabase::new(Some(path.clone()), 0);
        let old_id = NodeId::from_low_u64_be(999_999);
        let old_ep = NodeEndpoint {
            address: "198.51.100.9:32323".parse().unwrap(),
            udp_port: 32323,
        };
        db.insert_with_token(NodeEntry { id: old_id, endpoint: old_ep }, 1);
        // Promote `old_id` with a very old last_contact (failure/demoted? no,
        // promote via `promote` with old success time so it ranks below
        // MAX_NODES newer trusted successes).
        let old_time = SystemTime::now() - Duration::from_secs(3600);
        db.untrusted_nodes
            .get_mut(&old_id)
            .unwrap()
            .last_connected = Some(NodeContact::Success(old_time));
        db.promote(vec![old_id], Duration::from_secs(0));
        assert!(db.unpersisted_promotions.contains_key(&old_id));

        for i in 0..MAX_NODES {
            let ip_b2 = ((i / 250) % 250) as u8;
            let ip_b3 = (i % 250) as u8;
            let nid = NodeId::from_low_u64_be(1 + i as u64);
            let mut node = Node::new(
                nid,
                NodeEndpoint {
                    address: format!("203.{}.{}.1:32323", ip_b2, ip_b3)
                        .parse()
                        .unwrap(),
                    udp_port: 32323,
                },
            );
            node.last_contact = Some(NodeContact::success());
            db.trusted_nodes.add_node(node, false);
        }

        let batch = db.prepare_save();
        assert!(batch
            .trusted_excluded_promotions
            .iter()
            .any(|n| n.id == old_id));
        batch.write();
        let reloaded_u = NodeTable::new(Some(path), UNTRUSTED_NODES_FILE);
        assert!(
            reloaded_u.get(&old_id).is_some(),
            "promotion truncated from trusted snapshot must stay in untrusted_nodes.json"
        );
        // And next prepare_save must NOT ack `old_id` because it was excluded.
        let _ = db.prepare_save();
        assert!(db.unpersisted_promotions.contains_key(&old_id));
        drop((reloaded_u, db));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn merge_preserved_nodes_bounded_enforces_max_nodes_cap() {
        use crate::node_table::MAX_NODES;
        use std::time::SystemTime;
        let dir = std::env::temp_dir().join(format!(
            "cfx-nodetable-bounded-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.to_string_lossy().to_string();
        let mut table = NodeTable::new(Some(path), super::UNTRUSTED_NODES_FILE);
        for i in 0..MAX_NODES {
            let mut n = Node::new(
                NodeId::from_low_u64_be(1 + i as u64),
                NodeEndpoint {
                    address: "198.51.100.1:32323".parse().unwrap(),
                    udp_port: 32323,
                },
            );
            n.last_contact = Some(NodeContact::success());
            table.add_node(n, false);
        }
        let mut snap = table.snapshot_for_save().unwrap();
        let preserved: Vec<Node> = (0..10)
            .map(|i| {
                Node::new(
                    NodeId::from_low_u64_be(100_000 + i),
                    NodeEndpoint {
                        address: "198.51.100.2:32323".parse().unwrap(),
                        udp_port: 32323,
                    },
                )
            })
            .collect();
        snap.merge_preserved_nodes_bounded(preserved);
        assert_eq!(snap.node_ids().len(), MAX_NODES);
        assert!(snap.node_ids().contains(&NodeId::from_low_u64_be(100_000)));
        assert!(snap.node_ids().contains(&NodeId::from_low_u64_be(100_009)));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Ordered snapshot batch for `NodeDatabase`. Writing trusted before untrusted
/// and preserving unpersisted (or truncated) promotions in untrusted on the
/// blocking worker prevents losing promoted peers while bounding snapshots to
/// `MAX_NODES` and building each table snapshot only once under the DB lock.
pub struct NodeDatabaseSaveBatch {
    trusted: Option<crate::node_table::NodeTableSaveSnapshot>,
    untrusted: Option<crate::node_table::NodeTableSaveSnapshot>,
    blacklisted: Option<crate::node_table::NodeTableSaveSnapshot>,
    trusted_included_promotions: Vec<(NodeId, u64, Node)>,
    trusted_excluded_promotions: Vec<Node>,
    persisted_promotion_acks: Arc<parking_lot::Mutex<Vec<(NodeId, u64)>>>,
}

impl NodeDatabaseSaveBatch {
    pub fn is_empty(&self) -> bool {
        self.trusted.is_none()
            && self.untrusted.is_none()
            && self.blacklisted.is_none()
    }

    pub fn write(self) {
        let trusted_ok = match self.trusted {
            Some(s) => s.write(),
            None => true,
        };
        if trusted_ok {
            if !self.trusted_included_promotions.is_empty() {
                let mut acks = self.persisted_promotion_acks.lock();
                for (id, gen, _) in self.trusted_included_promotions {
                    acks.push((id, gen));
                }
            }
            if let Some(mut u) = self.untrusted {
                if !self.trusted_excluded_promotions.is_empty() {
                    u.merge_preserved_nodes_bounded(
                        self.trusted_excluded_promotions,
                    );
                }
                let _ = u.write();
            }
        } else if let Some(mut u) = self.untrusted {
            let mut preserved = self.trusted_excluded_promotions;
            preserved.extend(
                self.trusted_included_promotions
                    .into_iter()
                    .map(|(_, _, n)| n),
            );
            if !preserved.is_empty() {
                u.merge_preserved_nodes_bounded(preserved);
            }
            let _ = u.write();
        }
        if let Some(s) = self.blacklisted {
            let _ = s.write();
        }
    }
}
