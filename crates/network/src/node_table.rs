// Copyright 2019 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{ip_utils::*, AllowIP, Error, IpFilter};
use cfx_types::H512;
use cfx_util_macros::bail;
use enum_map::{Enum, EnumMap};
use crate::StreamToken;
use lazy_static::lazy_static;
use log::{debug, warn};
use parking_lot::Mutex;
use rand::{self, prelude::SliceRandom, Rng};
use rlp::{Decodable, DecoderError, Encodable, Rlp, RlpStream};
use serde::Deserialize;
use serde_derive::Serialize;
use serde_json;
use std::{
    collections::{HashMap, HashSet},
    fmt::{self, Display, Formatter},
    fs,
    hash::{Hash, Hasher},
    io::{BufWriter, Seek, SeekFrom, Write},
    net::{
        Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6,
        ToSocketAddrs,
    },
    path::{Path, PathBuf},
    slice,
    str::FromStr,
    sync::atomic::{AtomicU64, Ordering},
    time::{self, Duration, SystemTime},
};
use strum::IntoEnumIterator;
use strum_macros::EnumIter;

/// Node public key
pub type NodeId = H512;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
/// Node address info
pub struct NodeEndpoint {
    /// IP(V4 or V6) address
    pub address: SocketAddr,
    /// Connection port.
    pub udp_port: u16,
}

impl NodeEndpoint {
    pub fn udp_address(&self) -> SocketAddr {
        match self.address {
            SocketAddr::V4(a) => {
                SocketAddr::V4(SocketAddrV4::new(*a.ip(), self.udp_port))
            }
            SocketAddr::V6(a) => SocketAddr::V6(SocketAddrV6::new(
                *a.ip(),
                self.udp_port,
                a.flowinfo(),
                a.scope_id(),
            )),
        }
    }

    pub fn is_allowed(&self, filter: &IpFilter) -> bool {
        (self.is_allowed_by_predefined(&filter.predefined)
            || filter
                .custom_allow
                .iter()
                .any(|ipnet| self.address.ip().is_within(ipnet)))
            && !filter
                .custom_block
                .iter()
                .any(|ipnet| self.address.ip().is_within(ipnet))
    }

    pub fn is_allowed_by_predefined(&self, filter: &AllowIP) -> bool {
        match filter {
            AllowIP::All => true,
            AllowIP::Private => self.address.ip().is_usable_private(),
            AllowIP::Public => self.address.ip().is_usable_public(),
            AllowIP::None => false,
        }
    }

    pub fn from_rlp(rlp: &Rlp) -> Result<Self, DecoderError> {
        let tcp_port = rlp.val_at::<u16>(2)?;
        let udp_port = rlp.val_at::<u16>(1)?;
        let addr_bytes = rlp.at(0)?.data()?;
        let address = match addr_bytes.len() {
            4 => Ok(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::new(
                    addr_bytes[0],
                    addr_bytes[1],
                    addr_bytes[2],
                    addr_bytes[3],
                ),
                tcp_port,
            ))),
            16 => {
                let mut o: [u16; 8] = [0; 8];
                for i in 0..8 {
                    o[i] = ((addr_bytes[2 * i + 1] as u16) << 8)
                        | (addr_bytes[2 * i] as u16);
                }
                Ok(SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::new(
                        o[0], o[1], o[2], o[3], o[4], o[5], o[6], o[7],
                    ),
                    tcp_port,
                    0,
                    0,
                )))
            }
            _ => Err(DecoderError::RlpInconsistentLengthAndData),
        }?;
        Ok(NodeEndpoint { address, udp_port })
    }

    pub fn to_rlp(&self, rlp: &mut RlpStream) {
        match self.address {
            SocketAddr::V4(a) => {
                rlp.append(&(&a.ip().octets()[..]));
            }
            SocketAddr::V6(a) => unsafe {
                let segments = a.ip().segments();
                let o: *const u8 = segments.as_ptr() as *const u8;
                rlp.append(&slice::from_raw_parts(o, 16));
            },
        };
        rlp.append(&self.udp_port);
        rlp.append(&self.address.port());
    }

    pub fn to_rlp_list(&self, rlp: &mut RlpStream) {
        rlp.begin_list(3);
        self.to_rlp(rlp);
    }

    /// Validates that the port is not 0 and address IP is specified
    pub fn is_valid(&self) -> bool {
        self.udp_port != 0
            && self.address.port() != 0
            && match self.address {
                SocketAddr::V4(a) => !a.ip().is_unspecified(),
                SocketAddr::V6(a) => !a.ip().is_unspecified(),
            }
    }
}

impl FromStr for NodeEndpoint {
    type Err = Error;

    /// Create endpoint from string. Performs name resolution if given a host
    /// name.
    fn from_str(s: &str) -> Result<NodeEndpoint, Error> {
        let address = s.to_socket_addrs().map(|mut i| i.next());
        match address {
            Ok(Some(a)) => Ok(NodeEndpoint {
                address: a,
                udp_port: a.port(),
            }),
            Ok(None) => bail!(Error::AddressResolve(None)),
            Err(_) => Err(Error::AddressParse), /* always an io::Error
                                                 * of InvalidInput
                                                 * kind */
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeEntry {
    pub id: NodeId,
    pub endpoint: NodeEndpoint,
}

impl Encodable for NodeEntry {
    fn rlp_append(&self, s: &mut RlpStream) {
        s.begin_list(4);
        self.endpoint.to_rlp(s);
        s.append(&self.id);
    }
}

impl Decodable for NodeEntry {
    fn decode(rlp: &Rlp) -> Result<Self, DecoderError> {
        Ok(NodeEntry {
            id: rlp.val_at(3)?,
            endpoint: NodeEndpoint::from_rlp(rlp)?,
        })
    }
}

#[derive(Debug, PartialEq, Eq, Copy, Clone)]
pub enum PeerType {
    _Required,
    Optional,
}

/// A type for representing an interaction (contact) with a node at a given time
/// that was either a success or a failure.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum NodeContact {
    Success(SystemTime),
    Failure(SystemTime),
    Demoted(SystemTime),
}

impl NodeContact {
    pub fn success() -> NodeContact { NodeContact::Success(SystemTime::now()) }

    pub fn failure() -> NodeContact { NodeContact::Failure(SystemTime::now()) }

    pub fn demoted() -> NodeContact { NodeContact::Demoted(SystemTime::now()) }

    pub fn is_demoted(&self) -> bool { matches!(self, NodeContact::Demoted(_)) }

    pub fn time(&self) -> SystemTime {
        match *self {
            NodeContact::Success(t)
            | NodeContact::Failure(t)
            | NodeContact::Demoted(t) => t,
        }
    }

    pub fn success_for_duration(&self, due: Duration) -> bool {
        if let NodeContact::Success(t) = *self {
            if let Ok(d) = t.elapsed() {
                return d > due;
            }
        }
        false
    }

    /// Filters and old contact, returning `None` if it happened longer than a
    /// week ago.
    #[allow(dead_code)]
    fn recent(&self) -> Option<&NodeContact> {
        let t = self.time();
        if let Ok(d) = t.elapsed() {
            if d < Duration::from_secs(60 * 60 * 24 * 7) {
                return Some(self);
            }
        }

        None
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Node {
    pub id: NodeId,
    pub endpoint: NodeEndpoint,

    // Updated by both udp ping/pong message in discovery protocol
    // and tcp connection event.
    // This metric can be used in prioritizing selection of peers
    // to establish outgoing connections.
    // It can also be used in considering demoting a
    // trusted peer to untrusted.
    pub last_contact: Option<NodeContact>,
    // Updated by tcp connection event.
    // This metric is used to consider when to promote untrusted
    // peers to trusted. This is a runtime information which
    // does not need to be made persistent.
    pub last_connected: Option<NodeContact>,
    // Timestamp of the latest HELLO/connection endpoint update, tracked
    // independently of connection failure outcomes.
    #[serde(skip)]
    pub last_endpoint_update: Option<SystemTime>,
    pub stream_token: Option<StreamToken>,
    // Generally, it is used by protocol handler layer to attach
    // some tags to node, so as to:
    // 1. Sampling nodes with special tags, e.g.
    //     - archive nodes first
    //     - good credit nodes first
    //     - good network nodes first
    // 2. Refuse incoming connection from node with special tags.
    pub tags: HashMap<String, String>,
}

impl Node {
    pub fn new(id: NodeId, endpoint: NodeEndpoint) -> Node {
        Node {
            id,
            endpoint,
            last_contact: None,
            last_connected: None,
            last_endpoint_update: None,
            stream_token: None,
            tags: Default::default(),
        }
    }
}

impl Display for Node {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        if self.endpoint.udp_port != self.endpoint.address.port() {
            write!(
                f,
                "cfxnode://{:x}@{}+{}",
                self.id, self.endpoint.address, self.endpoint.udp_port
            )?;
        } else {
            write!(f, "cfxnode://{:x}@{}", self.id, self.endpoint.address)?;
        }
        Ok(())
    }
}

impl FromStr for Node {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (id, endpoint) =
            if let Some(id_and_address_str) = s.strip_prefix("cfxnode://") {
                // A node url with format "cfxnode://ID@IP:PORT"
                let delimiter_index =
                    id_and_address_str.find("@").ok_or(Error::AddressParse)?;
                (
                    id_and_address_str[..delimiter_index]
                        .parse()
                        .map_err(|_| Error::InvalidNodeId)?,
                    NodeEndpoint::from_str(
                        &id_and_address_str[delimiter_index + 1..],
                    )?,
                )
            } else {
                // A simple address without node id.
                (NodeId::default(), NodeEndpoint::from_str(s)?)
            };

        Ok(Node {
            id,
            endpoint,
            last_contact: None,
            last_connected: None,
            last_endpoint_update: None,
            stream_token: None,
            tags: Default::default(),
        })
    }
}

impl PartialEq for Node {
    fn eq(&self, other: &Self) -> bool { self.id == other.id }
}

impl Eq for Node {}

impl Hash for Node {
    fn hash<H>(&self, state: &mut H)
    where H: Hasher {
        self.id.hash(state)
    }
}

pub(crate) const MAX_NODES: usize = 4096;

#[derive(
    Debug, Clone, Copy, Ord, PartialOrd, Eq, PartialEq, Enum, EnumIter, Default,
)]
enum NodeReputation {
    Success = 0,
    #[default]
    Unknown = 1,
    Failure = 2,
    Demoted = 3,
}

const NODE_REPUTATION_LEVEL_COUNT: usize = 3;

#[derive(Default, Clone, Copy)]
struct NodeReputationIndex(NodeReputation, usize);

/// Node table backed by disk file.
pub struct NodeTable {
    /// A vector list of nodes for each reputation level
    node_reputation_table: EnumMap<NodeReputation, Vec<Node>>,
    /// Map node id to the reputation level and the index in the above table
    node_index: HashMap<NodeId, NodeReputationIndex>,
    useless_nodes: HashSet<NodeId>,
    path: Option<PathBuf>,
    save_on_drop: bool,
}

impl NodeTable {
    pub fn new(dir: Option<String>, filename: &str) -> NodeTable {
        let path = dir.map(|dir| {
            let mut buf = PathBuf::from(dir);
            buf.push(filename);
            buf
        });

        let mut node_table = NodeTable {
            node_reputation_table: EnumMap::default(),
            node_index: HashMap::new(),
            path,
            useless_nodes: HashSet::new(),
            save_on_drop: true,
        };

        node_table.load_from_file();
        node_table
    }

    pub fn set_save_on_drop(&mut self, enabled: bool) {
        self.save_on_drop = enabled;
    }

    fn node_reputation(contact: &Option<NodeContact>) -> NodeReputation {
        if let Some(contact) = contact {
            match contact {
                NodeContact::Success(_) => NodeReputation::Success,
                NodeContact::Failure(_) => NodeReputation::Failure,
                NodeContact::Demoted(_) => NodeReputation::Demoted,
                //_ => panic!("Unknown contact information!"),
            }
        } else {
            NodeReputation::Unknown
        }
    }

    fn load_from_file(&mut self) {
        let path = match self.path {
            Some(ref path) => path.clone(),
            None => return,
        };

        // Prefer a valid `.recovery` file even if the primary parses: the
        // in-place fallback persists and dir-syncs `.recovery` immediately
        // before overwriting the primary and unlinks it once the write finishes,
        // so a surviving `.recovery` indicates an interrupted in-place write
        // (or identical content if interrupted right before unlink).
        let table = match load_from_recovery_candidates(&path) {
            Some(recovered) => Some(recovered),
            None => match try_load_table_file(&path) {
                Ok(table) => Some(table),
                Err(primary_err) => {
                    if primary_err.kind() != std::io::ErrorKind::NotFound {
                        warn!(
                            "Error reading node table file {:?}: {:?}",
                            path, primary_err
                        );
                    } else {
                        debug!("node table file not found: {:?}", primary_err);
                    }
                    None
                }
            },
        };

        if let Some(table) = table {
            for n in table.nodes {
                let node = n.into_node();
                if let Some(node) = node {
                    if !self.node_index.contains_key(&node.id) {
                        let node_rep =
                            Self::node_reputation(&node.last_contact);
                        self.add_to_reputation_level(node_rep, node);
                    } else {
                        warn!("There exist multiple entries for same node id: {:?}", node.id);
                    }
                }
            }
        }
    }

    pub(crate) fn collect_nodes_excluding(
        &self, count: usize, filter: &IpFilter,
        exclude: &mut impl FnMut(&NodeId) -> bool,
    ) -> Vec<NodeEntry> {
        if count == 0 {
            return Vec::new();
        }
        let buckets = [
            &self.node_reputation_table[NodeReputation::Success],
            &self.node_reputation_table[NodeReputation::Unknown],
            &self.node_reputation_table[NodeReputation::Failure],
        ];
        let total: usize = buckets.iter().map(|b| b.len()).sum();
        if total == 0 {
            return Vec::new();
        }
        let start = rand::rng().random_range(0..total);
        let mut selected = Vec::new();
        for step in 0..total {
            if selected.len() >= count {
                break;
            }
            let mut idx = (start + step) % total;
            let node = buckets
                .iter()
                .find_map(|b| {
                    if idx < b.len() {
                        Some(&b[idx])
                    } else {
                        idx -= b.len();
                        None
                    }
                })
                .expect("index within total");
            if !node.endpoint.is_allowed(filter) || exclude(&node.id) {
                continue;
            }
            selected.push(NodeEntry {
                id: node.id,
                endpoint: node.endpoint.clone(),
            });
        }
        selected
    }

    pub fn sample_nodes(
        &self, count: u32, _filter: &IpFilter,
    ) -> Vec<NodeEntry> {
        let mut nodes: Vec<NodeEntry> = Vec::new();
        for _i in 0..count {
            let mut rng = rand::rng();
            let node_rep_idx = rng.random_range(0..NODE_REPUTATION_LEVEL_COUNT);
            let node_rep = NodeReputation::iter().nth(node_rep_idx).unwrap();
            let node_rep_vec = &self.node_reputation_table[node_rep];
            if !node_rep_vec.is_empty() {
                let idx = rng.random_range(0..node_rep_vec.len());
                let n = &node_rep_vec[idx];
                nodes.push(NodeEntry {
                    id: n.id,
                    endpoint: n.endpoint.clone(),
                });
            }
        }
        let mut unique_nodes: Vec<NodeEntry> = Vec::new();
        let mut nodes_set: HashSet<NodeId> = HashSet::new();
        for n in nodes {
            if !nodes_set.contains(&n.id) {
                nodes_set.insert(n.id);
                unique_nodes.push(n);
            }
        }
        unique_nodes
    }

    /// Return a random sample set of nodes inside the table
    pub fn sample_node_ids(
        &self, count: u32, _filter: &IpFilter,
    ) -> HashSet<NodeId> {
        let mut node_id_set: HashSet<NodeId> = HashSet::new();
        let mut rng = rand::rng();
        for _i in 0..count {
            let node_rep_idx = rng.random_range(0..NODE_REPUTATION_LEVEL_COUNT);
            let node_rep = NodeReputation::iter().nth(node_rep_idx).unwrap();
            let node_rep_vec = &self.node_reputation_table[node_rep];
            if !node_rep_vec.is_empty() {
                let idx = rng.random_range(0..node_rep_vec.len());
                let n = &node_rep_vec[idx];
                if !node_id_set.contains(&n.id) {
                    node_id_set.insert(n.id);
                }
            }
        }

        node_id_set
    }

    // If node exists, update last contact, insert otherwise.
    // Endpoint will be updated if node exists.
    pub fn update_last_contact(&mut self, node: Node) {
        let mut _index = NodeReputationIndex::default();
        let mut exist = false;
        if let Some(index) = self.node_index.get_mut(&node.id) {
            _index = *index;
            exist = true;
        }

        let target_node_rep = Self::node_reputation(&node.last_contact);

        if !exist {
            self.add_to_reputation_level(target_node_rep, node);
            return;
        }

        // check whether the node position will change
        if target_node_rep == _index.0 {
            let old_node = &mut self.node_reputation_table[_index.0][_index.1];
            old_node.last_contact = node.last_contact;
            old_node.endpoint = node.endpoint;
        } else {
            let mut removed_node =
                self.remove_from_reputation_level(&_index).unwrap();
            removed_node.last_contact = node.last_contact;
            removed_node.endpoint = node.endpoint;
            self.add_to_reputation_level(target_node_rep, removed_node);
        }
    }

    // This function does not preserve runtime connection information
    pub fn add_node(&mut self, mut node: Node, preserve_last_contact: bool) {
        debug!("NodeTable {:?} add_node {:?}", self.path, node);
        let mut _index = NodeReputationIndex::default();
        let mut exist = false;
        if let Some(index) = self.node_index.get_mut(&node.id) {
            _index = *index;
            exist = true;
        }

        if !exist {
            let target_node_rep = Self::node_reputation(&node.last_contact);
            self.add_to_reputation_level(target_node_rep, node);
            return;
        }

        if preserve_last_contact {
            let node_vec = &mut self.node_reputation_table[_index.0];
            node.last_contact = node_vec[_index.1].last_contact;
            node_vec[_index.1] = node;
        } else {
            let target_node_rep = Self::node_reputation(&node.last_contact);
            // check whether the node position will change
            if target_node_rep == _index.0 {
                self.node_reputation_table[_index.0][_index.1] = node;
            } else {
                self.remove_from_reputation_level(&_index);
                self.add_to_reputation_level(target_node_rep, node);
            }
        }
    }

    fn is_reputation_level_demoted(&self, index: &NodeReputationIndex) -> bool {
        index.0 == NodeReputation::Demoted
    }

    fn remove_from_reputation_level(
        &mut self, index: &NodeReputationIndex,
    ) -> Option<Node> {
        let node_rep_vec = &mut self.node_reputation_table[index.0];

        if node_rep_vec.is_empty() || index.1 >= node_rep_vec.len() {
            return None;
        }

        if node_rep_vec.len() - 1 == index.1 {
            // to remove the last item
            let node_id = node_rep_vec[node_rep_vec.len() - 1].id;
            self.node_index.remove(&node_id);
            return node_rep_vec.pop();
        }

        let tail_node = node_rep_vec.pop();
        if let Some(tail_node) = tail_node {
            let removed_node = node_rep_vec[index.1].clone();
            self.node_index.remove(&removed_node.id);
            if let Some(node_idx) = self.node_index.get_mut(&tail_node.id) {
                node_rep_vec[index.1] = tail_node;
                *node_idx = *index;
                Some(removed_node)
            } else {
                panic!("Should not happen!");
            }
        } else {
            panic!("Should not happen!");
        }
    }

    fn add_to_reputation_level(
        &mut self, node_rep: NodeReputation, node: Node,
    ) {
        let node_idx = self.node_reputation_table[node_rep].len();
        let node_table_idx = NodeReputationIndex(node_rep, node_idx);
        self.node_index.insert(node.id, node_table_idx);
        self.node_reputation_table[node_rep].push(node);
    }

    /// Returns a list of ordered nodes according to their most recent contact
    /// and filtering useless nodes. The algorithm for creating the sorted nodes
    /// is:
    /// - Contacts that aren't recent (older than 1 week) are discarded
    /// - (1) Nodes with a successful contact are ordered (most recent success
    ///   first)
    /// - (2) Nodes with unknown contact (older than 1 week or new nodes) are
    ///   randomly shuffled
    /// - (3) Nodes with a failed contact are ordered (oldest failure first)
    /// - The final result is the concatenation of (1), (2) and (3)
    fn ordered_entries(&self) -> Vec<&Node> {
        let mut success = Vec::new();
        let mut failures = Vec::new();
        let mut unknown = Vec::new();

        for n in self.node_reputation_table[NodeReputation::Success].iter() {
            if !self.useless_nodes.contains(&n.id) {
                success.push(n);
            }
        }

        for n in self.node_reputation_table[NodeReputation::Failure].iter() {
            if !self.useless_nodes.contains(&n.id) {
                failures.push(n);
            }
        }

        for n in self.node_reputation_table[NodeReputation::Unknown].iter() {
            if !self.useless_nodes.contains(&n.id) {
                unknown.push(n);
            }
        }

        success.sort_by(|a, b| {
            let a = a.last_contact.expect(
                "vector only contains values with defined last_contact; qed",
            );
            let b = b.last_contact.expect(
                "vector only contains values with defined last_contact; qed",
            );
            // inverse ordering, most recent successes come first
            b.time().cmp(&a.time())
        });

        failures.sort_by(|a, b| {
            let a = a.last_contact.expect(
                "vector only contains values with defined last_contact; qed",
            );
            let b = b.last_contact.expect(
                "vector only contains values with defined last_contact; qed",
            );
            // normal ordering, most distant failures come first
            a.time().cmp(&b.time())
        });

        unknown.shuffle(&mut rand::rng());

        success.append(&mut unknown);
        success.append(&mut failures);
        success
    }

    /// Returns node ids sorted by failure percentage, for nodes with the same
    /// failure percentage the absolute number of failures is considered.
    pub fn nodes(&self, filter: &IpFilter) -> Vec<NodeId> {
        self.ordered_entries()
            .iter()
            .filter(|n| n.endpoint.is_allowed(filter))
            .map(|n| n.id)
            .collect()
    }

    pub fn entries_with_filter(&self, filter: &IpFilter) -> Vec<NodeEntry> {
        self.ordered_entries()
            .iter()
            .filter(|n| n.endpoint.is_allowed(filter))
            .map(|n| NodeEntry {
                endpoint: n.endpoint.clone(),
                id: n.id,
            })
            .collect()
    }

    /// Ordered list of all entries by failure percentage, for nodes with the
    /// same failure percentage the absolute number of failures is
    /// considered.
    pub fn entries(&self) -> Vec<NodeEntry> {
        self.ordered_entries()
            .iter()
            .map(|n| NodeEntry {
                endpoint: n.endpoint.clone(),
                id: n.id,
            })
            .collect()
    }

    /// Get particular node
    pub fn get_mut(&mut self, id: &NodeId) -> Option<&mut Node> {
        let index = self.node_index.get(id);
        if let Some(index) = index {
            Some(&mut self.node_reputation_table[index.0][index.1])
        } else {
            None
        }
    }

    /// Get particular node
    pub fn get(&self, id: &NodeId) -> Option<&Node> {
        let index = self.node_index.get(id);
        if let Some(index) = index {
            Some(&self.node_reputation_table[index.0][index.1])
        } else {
            None
        }
    }

    /// Check if a node exists in the table.
    pub fn contains(&self, id: &NodeId) -> bool {
        self.node_index.contains_key(id)
    }

    pub fn remove_with_id(&mut self, id: &NodeId) -> Option<Node> {
        let mut _index;
        if let Some(index) = self.node_index.get(id) {
            _index = *index;
        } else {
            return None;
        }

        self.remove_from_reputation_level(&_index)
    }

    /// Set last contact as failure or demoted for a node
    pub fn note_unsuccess_contact(
        &mut self, id: &NodeId, by_connection: bool,
        last_contact: Option<NodeContact>,
    ) {
        let mut _index;
        if let Some(index) = self.node_index.get(id) {
            _index = *index;
        } else {
            return;
        }

        let target_node_rep = Self::node_reputation(&last_contact);
        if target_node_rep == _index.0 {
            let node = &mut self.node_reputation_table[_index.0][_index.1];
            node.last_contact = last_contact;
            if by_connection {
                node.last_connected = last_contact;
            }
        } else if self.is_reputation_level_demoted(&_index) {
            // Only update node.last_connected
            if by_connection {
                let node = &mut self.node_reputation_table[_index.0][_index.1];
                node.last_connected = last_contact;
            }
        } else if let Some(mut node) =
            self.remove_from_reputation_level(&_index)
        {
            node.last_contact = last_contact;
            if by_connection {
                node.last_connected = last_contact;
            }
            self.add_to_reputation_level(target_node_rep, node);
        } else {
            panic!("Should not happen!");
        }
    }

    /// Set last contact as success for a node
    pub fn note_success(
        &mut self, id: &NodeId, by_connection: bool, token: Option<StreamToken>,
    ) {
        let mut _index;
        if let Some(index) = self.node_index.get(id) {
            _index = *index;
        } else {
            return;
        }

        let target_node_rep = NodeReputation::Success;
        if target_node_rep == _index.0 {
            let node = &mut self.node_reputation_table[_index.0][_index.1];
            node.last_contact = Some(NodeContact::success());
            if by_connection {
                node.last_connected = Some(NodeContact::success());
                if token.is_some() {
                    node.stream_token = token;
                }
            }
        } else if self.is_reputation_level_demoted(&_index) {
            // Only update node.last_connected
            if by_connection {
                let node = &mut self.node_reputation_table[_index.0][_index.1];
                node.last_connected = Some(NodeContact::success());
                if token.is_some() {
                    node.stream_token = token;
                }
            }
        } else if let Some(mut node) =
            self.remove_from_reputation_level(&_index)
        {
            node.last_contact = Some(NodeContact::success());
            if by_connection {
                node.last_connected = Some(NodeContact::success());
                if token.is_some() {
                    node.stream_token = token;
                }
            }
            self.add_to_reputation_level(target_node_rep, node);
        } else {
            panic!("Should not happen!");
        }
    }

    pub fn touch_endpoint_update(&mut self, id: &NodeId, observed_at: SystemTime) {
        if let Some(&index) = self.node_index.get(id) {
            let node = &mut self.node_reputation_table[index.0][index.1];
            node.last_endpoint_update = Some(
                node.last_endpoint_update
                    .map_or(observed_at, |prev| prev.max(observed_at)),
            );
        }
    }

    /// Mark as useless, no further attempts to connect until next call to
    /// `clear_useless`.
    pub fn mark_as_useless(&mut self, id: &NodeId) {
        self.useless_nodes.insert(*id);
    }

    /// Attempt to connect to useless nodes again.
    pub fn clear_useless(&mut self) { self.useless_nodes.clear(); }

    /// Save the (un)trusted_nodes.json file.
    pub fn save(&self) {
        if let Some(snapshot) = self.snapshot_for_save() {
            snapshot.write();
        }
    }

    /// Snapshot the table in memory for asynchronous serialization/persistence.
    pub fn snapshot_for_save(&self) -> Option<NodeTableSaveSnapshot> {
        let path = self.path.clone()?;
        let selected_ids: Vec<NodeId> = self
            .nodes(&IpFilter::default())
            .into_iter()
            .take(MAX_NODES)
            .collect();
        let nodes: Vec<json::Node> = selected_ids
            .iter()
            .map(|id| {
                let index = &self.node_index[id];
                (&self.node_reputation_table[index.0][index.1]).into()
            })
            .collect();
        Some(NodeTableSaveSnapshot {
            path,
            generation: SNAPSHOT_GEN.fetch_add(1, Ordering::AcqRel),
            node_ids: selected_ids,
            table: json::NodeTable { nodes },
        })
    }

    pub fn all(&self) -> Vec<NodeId> {
        self.node_index.keys().copied().collect()
    }
}

pub struct NodeTableSaveSnapshot {
    path: PathBuf,
    generation: u64,
    node_ids: Vec<NodeId>,
    table: json::NodeTable,
}

impl NodeTableSaveSnapshot {
    pub(crate) fn node_ids(&self) -> &[NodeId] { &self.node_ids }

    /// Merge preserved nodes (e.g. unpersisted promotions) into this snapshot
    /// on the blocking persistence worker while strictly respecting `MAX_NODES`.
    pub(crate) fn merge_preserved_nodes_bounded(
        &mut self, preserved: Vec<Node>,
    ) {
        let mut seen: HashSet<NodeId> =
            self.node_ids.iter().copied().collect();
        let mut to_add: Vec<Node> = Vec::new();
        for node in preserved {
            if to_add.len() >= MAX_NODES {
                break;
            }
            if seen.insert(node.id) {
                to_add.push(node);
            }
        }
        if to_add.is_empty() {
            return;
        }
        let keep_base = MAX_NODES.saturating_sub(to_add.len());
        self.table.nodes.truncate(keep_base);
        self.node_ids.truncate(keep_base);
        for node in to_add {
            self.node_ids.push(node.id);
            self.table.nodes.push((&node).into());
        }
    }
}

static SNAPSHOT_GEN: AtomicU64 = AtomicU64::new(1);
static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
struct PathSaveState {
    visible_gen: u64,
    durable_gen: u64,
}

fn apply_save_write_outcome(
    state: &mut PathSaveState, generation: u64,
    outcome: Result<bool, (bool, bool)>,
) -> bool {
    match outcome {
        Ok(dir_synced) => {
            state.visible_gen = generation;
            if dir_synced {
                state.durable_gen = generation;
            }
            dir_synced
        }
        Err((published, durable)) => {
            if published {
                state.visible_gen = generation;
            }
            if durable {
                state.durable_gen = generation;
            }
            durable
        }
    }
}

lazy_static! {
    /// Per-destination locks holding the latest visible and durable snapshot
    /// generations so unrelated node databases persist concurrently while
    /// same-path writers stay serialized and cannot overwrite a newer snapshot
    /// with an older one or report un-synced writes as durable.
    static ref PATH_SAVE_LOCKS: Mutex<HashMap<PathBuf, std::sync::Arc<Mutex<PathSaveState>>>> =
        Mutex::new(HashMap::new());
}

fn lock_for_path(path: &Path) -> std::sync::Arc<Mutex<PathSaveState>> {
    PATH_SAVE_LOCKS
        .lock()
        .entry(path.to_path_buf())
        .or_insert_with(|| std::sync::Arc::new(Mutex::new(PathSaveState::default())))
        .clone()
}

fn resolve_save_target(path: &Path) -> std::io::Result<PathBuf> {
    const MAX_SYMLINK_HOPS: usize = 40;
    let mut current = path.to_path_buf();
    for _ in 0..MAX_SYMLINK_HOPS {
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let link_target = fs::read_link(&current)?;
                current = if link_target.is_absolute() {
                    link_target
                } else if let Some(parent) = current.parent() {
                    parent.join(link_target)
                } else {
                    link_target
                };
            }
            Ok(_) => return Ok(current),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(current);
            }
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        format!("too many symlink levels resolving {:?}", path),
    ))
}

fn normalize_lock_key(target: &Path) -> PathBuf {
    if let (Some(parent), Some(name)) = (target.parent(), target.file_name()) {
        let dir = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        if let Ok(canon_dir) = fs::canonicalize(dir) {
            return canon_dir.join(name);
        }
    }
    target.to_path_buf()
}

fn recovery_path_for(target: &Path) -> Option<PathBuf> {
    let file_name = target.file_name()?;
    Some(target.with_file_name(format!("{}.recovery", file_name.to_string_lossy())))
}

fn sync_parent_dir(target: &Path) -> Option<std::io::Error> {
    #[cfg(unix)]
    {
        let dir = target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::File::open(dir).and_then(|d| d.sync_all()).err()
    }
    #[cfg(not(unix))]
    {
        let _ = target;
        None
    }
}

fn try_load_table_file(path: &Path) -> std::io::Result<json::NodeTable> {
    let file = fs::File::open(path)?;
    serde_json::from_reader(file)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

fn load_from_recovery_candidates(path: &Path) -> Option<json::NodeTable> {
    let rec = match resolve_save_target(path) {
        Ok(resolved) => recovery_path_for(&resolved),
        Err(_) => recovery_path_for(path),
    }?;
    if let Ok(table) = try_load_table_file(&rec) {
        warn!(
            "Recovered node table {:?} from recovery snapshot {:?}",
            path, rec
        );
        return Some(table);
    }
    None
}

fn write_snapshot_in_place(
    file: &mut fs::File, serialized: &[u8],
) -> std::io::Result<()> {
    file.seek(SeekFrom::Start(0))?;
    file.write_all(serialized)?;
    file.set_len(serialized.len() as u64)?;
    file.sync_all()?;
    Ok(())
}

fn remove_recovery_file(recovery_path: &Path, target: &Path) {
    match fs::remove_file(recovery_path) {
        Ok(()) => {
            if let Some(err) = sync_parent_dir(target) {
                warn!(
                    "Failed to sync parent directory after removing recovery snapshot {:?}: {:?}",
                    recovery_path, err
                );
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            warn!(
                "Failed to remove recovery snapshot {:?}: {:?}",
                recovery_path, e
            );
        }
    }
}

#[derive(Debug)]
struct SnapshotWriteError {
    err: std::io::Error,
    published_recovery: bool,
    durable_recovery: bool,
}

impl From<std::io::Error> for SnapshotWriteError {
    fn from(err: std::io::Error) -> Self {
        Self {
            err,
            published_recovery: false,
            durable_recovery: false,
        }
    }
}

/// If a stale `.recovery` file already exists beside `target`, atomically
/// replace it with the synced new snapshot bytes before renaming `tmp_path`
/// over `target`. Otherwise, a crash between renaming `target` and unlinking
/// the stale `.recovery` (or an unlink failure) would let the next startup
/// load the older `.recovery` snapshot and roll back newer state.
fn sync_stale_recovery_before_rename(
    target: &Path, tmp_path: &Path, serialized: &[u8],
) -> Result<bool, SnapshotWriteError> {
    let Some(recovery_path) = recovery_path_for(target) else {
        return Ok(false);
    };
    match fs::symlink_metadata(&recovery_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(false);
        }
        Err(e) => return Err(e.into()),
        Ok(_) => {}
    }

    let mut recovery_tmp_os = tmp_path.as_os_str().to_os_string();
    recovery_tmp_os.push(".rec");
    let recovery_tmp_path = PathBuf::from(recovery_tmp_os);

    #[cfg(unix)]
    let rec_file = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&recovery_tmp_path)?
    };
    #[cfg(not(unix))]
    let rec_file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&recovery_tmp_path)?;

    let write_res = (|| -> std::io::Result<()> {
        let mut writer = BufWriter::new(&rec_file);
        writer.write_all(serialized)?;
        writer.flush()?;
        drop(writer);
        rec_file.sync_all()?;
        drop(rec_file);
        fs::rename(&recovery_tmp_path, &recovery_path)?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&recovery_tmp_path);
        return Err(err.into());
    }
    if let Some(err) = sync_parent_dir(target) {
        return Err(SnapshotWriteError {
            err,
            published_recovery: true,
            durable_recovery: false,
        });
    }
    Ok(true)
}

fn write_snapshot_in_place_with_recovery(
    existing_file: &mut fs::File, target: &Path, synced_tmp: &Path,
    serialized: &[u8], created_tmp: &mut bool,
) -> Result<(), SnapshotWriteError> {
    let recovery_path = recovery_path_for(target).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Invalid node table path without file name: {:?}", target),
        )
    })?;
    fs::rename(synced_tmp, &recovery_path)?;
    *created_tmp = false;
    if let Some(err) = sync_parent_dir(target) {
        return Err(SnapshotWriteError {
            err,
            published_recovery: true,
            durable_recovery: false,
        });
    }

    // If updating the live file fails, leave `recovery_path` on disk so the
    // next startup can recover the latest synced snapshot.
    write_snapshot_in_place(existing_file, serialized).map_err(|err| {
        SnapshotWriteError {
            err,
            published_recovery: true,
            durable_recovery: true,
        }
    })?;
    remove_recovery_file(&recovery_path, target);
    Ok(())
}

fn write_snapshot_with_tmp(
    target: &Path, tmp_path: &Path, table: &json::NodeTable,
) -> Result<Option<std::io::Error>, SnapshotWriteError> {
    #[cfg(unix)]
    let mut existing_target = match fs::OpenOptions::new().write(true).open(target)
    {
        Ok(f) => {
            let meta = f.metadata()?;
            if !meta.is_file() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "node table target is not a regular file: {:?}",
                        target
                    ),
                )
                .into());
            }
            Some((f, meta))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };

    let mut created_tmp = false;
    let res = (|| -> Result<Option<std::io::Error>, SnapshotWriteError> {
        #[cfg(unix)]
        let file = {
            use std::os::unix::fs::OpenOptionsExt;
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(tmp_path)?
        };
        #[cfg(not(unix))]
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(tmp_path)?;
        created_tmp = true;
        #[cfg(unix)]
        let mut fallback_in_place_after_sync = false;
        #[cfg(unix)]
        if let Some((_, ref meta)) = existing_target {
            use std::os::unix::{fs::MetadataExt, io::AsRawFd};
            let target_uid = meta.uid();
            let target_gid = meta.gid();
            let tmp_meta = file.metadata()?;
            let tmp_uid = tmp_meta.uid();
            let tmp_gid = tmp_meta.gid();
            if target_uid != tmp_uid || target_gid != tmp_gid {
                let uid = if target_uid != tmp_uid {
                    target_uid as libc::uid_t
                } else {
                    u32::MAX as libc::uid_t
                };
                let gid = if target_gid != tmp_gid {
                    target_gid as libc::gid_t
                } else {
                    u32::MAX as libc::gid_t
                };
                let rc = unsafe { libc::fchown(file.as_raw_fd(), uid, gid) };
                if rc != 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::PermissionDenied {
                        // Target is writable (e.g. group-writable file owned by
                        // another user such as root:conflux 0660); keep the
                        // synced temp file as a recovery snapshot and update
                        // the target in place under the path lock.
                        fallback_in_place_after_sync = true;
                    } else {
                        return Err(err.into());
                    }
                }
            }
            if !fallback_in_place_after_sync {
                file.set_permissions(meta.permissions())?;
            }
        }
        let serialized = serde_json::to_vec_pretty(table)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        let mut writer = BufWriter::new(&file);
        writer.write_all(&serialized)?;
        writer.flush()?;
        drop(writer);
        file.sync_all()?;
        drop(file);
        #[cfg(unix)]
        if fallback_in_place_after_sync {
            if let Some((ref mut existing_file, _)) = existing_target {
                write_snapshot_in_place_with_recovery(
                    existing_file,
                    target,
                    tmp_path,
                    &serialized,
                    &mut created_tmp,
                )?;
                return Ok(None);
            }
        }
        let published_recovery =
            sync_stale_recovery_before_rename(target, tmp_path, &serialized)?;
        if let Err(err) = fs::rename(tmp_path, target) {
            #[cfg(unix)]
            if is_rename_ebusy_error(&err) {
                if let Some((ref mut existing_file, _)) = existing_target {
                    // Single-file bind mounts on Linux return EBUSY on rename;
                    // preserve the synced temp file as a recovery snapshot
                    // while updating the validated target file in place.
                    write_snapshot_in_place_with_recovery(
                        existing_file,
                        target,
                        tmp_path,
                        &serialized,
                        &mut created_tmp,
                    )
                    .map_err(|mut e| {
                        e.published_recovery |= published_recovery;
                        e.durable_recovery |= published_recovery;
                        e
                    })?;
                    return Ok(None);
                }
            }
            return Err(SnapshotWriteError {
                err,
                published_recovery,
                durable_recovery: published_recovery,
            });
        }
        created_tmp = false;
        #[cfg(unix)]
        drop(existing_target);
        let dir_sync_err = sync_parent_dir(target);
        if dir_sync_err.is_none() {
            if let Some(recovery_path) = recovery_path_for(target) {
                remove_recovery_file(&recovery_path, target);
            }
        }
        Ok(dir_sync_err)
    })();
    if res.is_err() && created_tmp {
        let _ = fs::remove_file(tmp_path);
    }
    res
}

#[cfg(unix)]
fn is_rename_ebusy_error(err: &std::io::Error) -> bool {
    err.raw_os_error() == Some(libc::EBUSY)
}

const MAX_TMP_RETRIES: usize = 64;

fn write_snapshot_with_retry(
    target: &Path, table: &json::NodeTable, next_seq: &mut impl FnMut() -> u64,
) -> Result<Option<std::io::Error>, SnapshotWriteError> {
    let Some(file_name) = target.file_name() else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Invalid node table path without file name: {:?}", target),
        )
        .into());
    };
    let pid = std::process::id();
    for attempt in 0..MAX_TMP_RETRIES {
        let seq = next_seq();
        let tmp_name =
            format!("{}.tmp.{}.{}", file_name.to_string_lossy(), pid, seq);
        let tmp_path = target.with_file_name(tmp_name);

        match write_snapshot_with_tmp(target, &tmp_path, table) {
            Ok(dir_sync_err) => return Ok(dir_sync_err),
            Err(e)
                if !e.published_recovery
                    && e.err.kind() == std::io::ErrorKind::AlreadyExists
                    && attempt + 1 < MAX_TMP_RETRIES =>
            {
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    unreachable!("MAX_TMP_RETRIES is non-zero")
}

impl NodeTableSaveSnapshot {
    /// Persist the snapshot to disk. Returns `true` when the snapshot (or a
    /// newer generation) is durably published (including via `.recovery`), and
    /// `false` if publication failed before replacing on-disk state.
    pub fn write(self) -> bool {
        let target = match resolve_save_target(&self.path) {
            Ok(t) => t,
            Err(e) => {
                warn!(
                    "Error resolving node table path {:?}: {:?}",
                    self.path, e
                );
                return false;
            }
        };
        if let Some(dir) = target.parent() {
            if !dir.as_os_str().is_empty() {
                if let Err(e) = fs::create_dir_all(dir) {
                    warn!("Error creating node table directory: {:?}", e);
                    return false;
                }
            }
        }
        if target.file_name().is_none() {
            warn!("Invalid node table path without file name: {:?}", target);
            return false;
        }

        let lock_key = normalize_lock_key(&target);
        let path_lock = lock_for_path(&lock_key);
        let mut state = path_lock.lock();
        if self.generation <= state.visible_gen {
            return state.durable_gen >= self.generation;
        }

        match write_snapshot_with_retry(&target, &self.table, &mut || {
            TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed)
        }) {
            Ok(dir_sync_err) => {
                // Rename succeeded, so the replacement is already visible;
                // advance `visible_gen` even if parent-directory sync failed,
                // but only mark `durable_gen` (and return `true`) once synced.
                let dir_synced = dir_sync_err.is_none();
                if let Some(e) = dir_sync_err {
                    warn!(
                        "Error syncing node table parent directory for {:?}: {:?}",
                        target, e
                    );
                }
                apply_save_write_outcome(
                    &mut state,
                    self.generation,
                    Ok(dir_synced),
                )
            }
            Err(write_err) => {
                warn!(
                    "Error writing node table file {:?}: {:?}",
                    target, write_err.err
                );
                apply_save_write_outcome(
                    &mut state,
                    self.generation,
                    Err((
                        write_err.published_recovery,
                        write_err.durable_recovery,
                    )),
                )
            }
        }
    }
}

impl Drop for NodeTable {
    fn drop(&mut self) {
        if self.save_on_drop {
            self.save();
        }
    }
}

/// Check if node url is valid
pub fn validate_node_url(url: &str) -> Option<Error> {
    Node::from_str(url).err()
}

mod json {
    use super::*;

    #[derive(Serialize, Deserialize)]
    pub struct NodeTable {
        pub nodes: Vec<Node>,
    }

    #[derive(Serialize, Deserialize)]
    pub enum NodeContact {
        #[serde(rename = "success")]
        Success(u64),
        #[serde(rename = "failure")]
        Failure(u64),
        #[serde(rename = "demoted")]
        Demoted(u64),
    }

    impl NodeContact {
        pub fn into_node_contact(self) -> super::NodeContact {
            match self {
                NodeContact::Success(s) => super::NodeContact::Success(
                    time::UNIX_EPOCH + Duration::from_secs(s),
                ),
                NodeContact::Failure(s) => super::NodeContact::Failure(
                    time::UNIX_EPOCH + Duration::from_secs(s),
                ),
                NodeContact::Demoted(s) => super::NodeContact::Demoted(
                    time::UNIX_EPOCH + Duration::from_secs(s),
                ),
            }
        }
    }

    #[derive(Serialize, Deserialize)]
    pub struct Node {
        pub url: String,
        pub last_contact: Option<NodeContact>,
        pub tags: HashMap<String, String>,
    }

    impl Node {
        pub fn into_node(self) -> Option<super::Node> {
            match super::Node::from_str(&self.url) {
                Ok(mut node) => {
                    node.last_contact =
                        self.last_contact.map(NodeContact::into_node_contact);
                    node.tags = self.tags;
                    Some(node)
                }
                _ => None,
            }
        }
    }

    impl<'a> From<&'a super::Node> for Node {
        fn from(node: &'a super::Node) -> Self {
            let last_contact = node.last_contact.and_then(|c| match c {
                super::NodeContact::Success(t) => t
                    .duration_since(time::UNIX_EPOCH)
                    .ok()
                    .map(|d| NodeContact::Success(d.as_secs())),
                super::NodeContact::Failure(t) => t
                    .duration_since(time::UNIX_EPOCH)
                    .ok()
                    .map(|d| NodeContact::Failure(d.as_secs())),
                super::NodeContact::Demoted(t) => t
                    .duration_since(time::UNIX_EPOCH)
                    .ok()
                    .map(|d| NodeContact::Demoted(d.as_secs())),
            });

            Node {
                url: format!("{}", node),
                last_contact,
                tags: node.tags.clone(),
            }
        }
    }
}

#[cfg(all(test, unix))]
mod unix_perm_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn node_table_save_creates_private_and_preserves_existing_permissions() {
        let dir = std::path::PathBuf::from(format!(
            "/tmp/cfx-node-table-perm-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("nodes.json");
        let table = NodeTable::new(
            Some(dir.to_string_lossy().to_string()),
            "nodes.json",
        );

        // First write creates a restrictive 0600 file.
        table.snapshot_for_save().unwrap().write();
        let mode1 = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode1, 0o600);

        // Subsequent write preserves an existing custom permission mode.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        table.snapshot_for_save().unwrap().write();
        let mode2 = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode2, 0o640);

        drop(table);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn older_snapshot_does_not_overwrite_newer_snapshot() {
        let dir = std::path::PathBuf::from(format!(
            "/tmp/cfx-node-table-gen-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("nodes.json");
        let mut table = NodeTable::new(
            Some(dir.to_string_lossy().to_string()),
            "nodes.json",
        );
        table.set_save_on_drop(false);

        let snap_old = table.snapshot_for_save().unwrap();
        table.add_node(
            Node::new(
                NodeId::from_low_u64_be(99),
                NodeEndpoint {
                    address: "127.0.0.1:32323".parse().unwrap(),
                    udp_port: 32323,
                },
            ),
            false,
        );
        let snap_new = table.snapshot_for_save().unwrap();

        snap_new.write();
        let after_new = fs::read_to_string(&path).unwrap();
        assert!(after_new.contains("0000000000000000000000000000000000000000000000000000000000000063"));

        snap_old.write();
        let after_old = fs::read_to_string(&path).unwrap();
        assert_eq!(after_old, after_new);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn node_table_save_follows_symlink_target() {
        let dir = std::path::PathBuf::from(format!(
            "/tmp/cfx-node-table-symlink-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let real_path = dir.join("real_nodes.json");
        let link_path = dir.join("nodes.json");
        fs::write(&real_path, r#"{"nodes":[]}"#).unwrap();
        std::os::unix::fs::symlink(&real_path, &link_path).unwrap();

        let mut table = NodeTable::new(
            Some(dir.to_string_lossy().to_string()),
            "nodes.json",
        );
        table.set_save_on_drop(false);
        table.add_node(
            Node::new(
                NodeId::from_low_u64_be(7),
                NodeEndpoint {
                    address: "127.0.0.1:32324".parse().unwrap(),
                    udp_port: 32324,
                },
            ),
            false,
        );
        table.snapshot_for_save().unwrap().write();

        assert!(fs::symlink_metadata(&link_path).unwrap().file_type().is_symlink());
        let content = fs::read_to_string(&real_path).unwrap();
        assert!(content.contains("127.0.0.1:32324"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_snapshot_does_not_delete_preexisting_tmp_file_on_collision() {
        let dir = std::path::PathBuf::from(format!(
            "/tmp/cfx-node-table-tmp-collision-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("nodes.json");
        let tmp = dir.join("nodes.json.tmp.existing");
        fs::write(&tmp, "keep-me").unwrap();

        let err = write_snapshot_with_tmp(
            &target,
            &tmp,
            &json::NodeTable { nodes: Vec::new() },
        )
        .unwrap_err();
        assert_eq!(err.err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read_to_string(&tmp).unwrap(), "keep-me");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn snapshot_write_retries_past_preexisting_tmp_filename() {
        let dir = std::path::PathBuf::from(format!(
            "/tmp/cfx-node-table-tmp-retry-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("nodes.json");

        // Pre-create temp filenames 0..4 for a deterministic local sequence.
        for offset in 0..4u64 {
            let stale = dir.join(format!(
                "nodes.json.tmp.{}.{}",
                std::process::id(),
                offset
            ));
            fs::write(&stale, "stale-tmp").unwrap();
        }

        let mut table = NodeTable::new(
            Some(dir.to_string_lossy().to_string()),
            "nodes.json",
        );
        table.set_save_on_drop(false);
        table.add_node(
            Node::new(
                NodeId::from_low_u64_be(55),
                NodeEndpoint {
                    address: "127.0.0.1:32325".parse().unwrap(),
                    udp_port: 32325,
                },
            ),
            false,
        );
        let snap = table.snapshot_for_save().unwrap();
        let mut seq = 0u64;
        let res = write_snapshot_with_retry(&target, &snap.table, &mut || {
            let s = seq;
            seq += 1;
            s
        });
        assert!(res.is_ok());
        assert_eq!(seq, 5, "must collide 4 times and succeed on attempt 5");

        // Save succeeded via retry, and stale temp files were left untouched.
        assert!(fs::read_to_string(&target)
            .unwrap()
            .contains("127.0.0.1:32325"));
        for offset in 0..4u64 {
            let stale = dir.join(format!(
                "nodes.json.tmp.{}.{}",
                std::process::id(),
                offset
            ));
            assert_eq!(fs::read_to_string(&stale).unwrap(), "stale-tmp");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn node_table_save_preserves_existing_group_when_supported() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = std::path::PathBuf::from(format!(
            "/tmp/cfx-node-table-gid-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("nodes.json");
        fs::write(&target, r#"{"nodes":[]}"#).unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o640))
            .unwrap();

        // If the current process belongs to a supplementary group distinct from
        // its default gid, assign the file to it and verify save preserves it.
        let orig_meta = fs::metadata(&target).unwrap();
        let expected_uid = orig_meta.uid();
        let default_gid = orig_meta.gid();
        let mut groups = vec![0 as libc::gid_t; 64];
        let ngroups = unsafe {
            libc::getgroups(groups.len() as libc::c_int, groups.as_mut_ptr())
        };
        let mut expected_gid = default_gid;
        if ngroups > 0 {
            for &g in &groups[..ngroups as usize] {
                if g != default_gid {
                    let c_path = std::ffi::CString::new(
                        target.to_string_lossy().as_bytes(),
                    )
                    .unwrap();
                    let rc = unsafe {
                        libc::chown(c_path.as_ptr(), u32::MAX as libc::uid_t, g)
                    };
                    if rc == 0 {
                        expected_gid = g;
                        break;
                    }
                }
            }
        }

        let mut table = NodeTable::new(
            Some(dir.to_string_lossy().to_string()),
            "nodes.json",
        );
        table.set_save_on_drop(false);
        table.add_node(
            Node::new(
                NodeId::from_low_u64_be(56),
                NodeEndpoint {
                    address: "127.0.0.1:32326".parse().unwrap(),
                    udp_port: 32326,
                },
            ),
            false,
        );
        table.snapshot_for_save().unwrap().write();

        assert!(
            fs::read_to_string(&target)
                .unwrap()
                .contains("127.0.0.1:32326"),
            "save must replace target file with new node entry"
        );
        let meta = fs::metadata(&target).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o640);
        assert_eq!(meta.uid(), expected_uid);
        assert_eq!(meta.gid(), expected_gid);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn node_table_save_does_not_replace_readonly_file() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let dir = std::path::PathBuf::from(format!(
            "/tmp/cfx-node-table-readonly-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("nodes.json");
        let tmp = dir.join("nodes.json.tmp.ro");
        fs::write(&target, r#"{"nodes":[]}"#).unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o444))
            .unwrap();

        let mut table = NodeTable::new(
            Some(dir.to_string_lossy().to_string()),
            "nodes.json",
        );
        table.set_save_on_drop(false);
        table.add_node(
            Node::new(
                NodeId::from_low_u64_be(57),
                NodeEndpoint {
                    address: "127.0.0.1:32327".parse().unwrap(),
                    udp_port: 32327,
                },
            ),
            false,
        );
        let snap = table.snapshot_for_save().unwrap();
        let err = write_snapshot_with_tmp(&target, &tmp, &snap.table)
            .unwrap_err();
        assert_eq!(err.err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(!tmp.exists());

        snap.write();
        assert_eq!(fs::read_to_string(&target).unwrap(), r#"{"nodes":[]}"#);
        assert_eq!(fs::metadata(&target).unwrap().mode() & 0o777, 0o444);

        let _ = fs::set_permissions(&target, fs::Permissions::from_mode(0o644));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_snapshot_in_place_replaces_and_truncates_longer_file() {
        let dir = std::path::PathBuf::from(format!(
            "/tmp/cfx-node-table-inplace-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("nodes.json");
        let padded = format!("{{\"nodes\":[]}}\n{}", " ".repeat(512));
        fs::write(&target, &padded).unwrap();

        let mut table = NodeTable::new(
            Some(dir.to_string_lossy().to_string()),
            "nodes.json",
        );
        table.set_save_on_drop(false);
        table.add_node(
            Node::new(
                NodeId::from_low_u64_be(58),
                NodeEndpoint {
                    address: "127.0.0.1:32328".parse().unwrap(),
                    udp_port: 32328,
                },
            ),
            false,
        );
        let snap = table.snapshot_for_save().unwrap();
        let expected = serde_json::to_vec_pretty(&snap.table).unwrap();

        let mut file = fs::OpenOptions::new().write(true).open(&target).unwrap();
        write_snapshot_in_place(&mut file, &expected).unwrap();
        drop(file);

        let actual = fs::read(&target).unwrap();
        assert_eq!(actual, expected);
        assert!(actual.len() < padded.len());
        let _: json::NodeTable = serde_json::from_slice(&actual).unwrap();

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn node_table_save_refuses_unbacked_inplace_when_parent_dir_readonly() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        struct DirGuard(std::path::PathBuf);
        impl Drop for DirGuard {
            fn drop(&mut self) {
                let _ = fs::set_permissions(
                    &self.0,
                    fs::Permissions::from_mode(0o755),
                );
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let dir = std::path::PathBuf::from(format!(
            "/tmp/cfx-node-table-rodir-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let _guard = DirGuard(dir.clone());
        let target = dir.join("nodes.json");
        fs::write(&target, r#"{"nodes":[]}"#).unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644))
            .unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();

        let mut table = NodeTable::new(
            Some(dir.to_string_lossy().to_string()),
            "nodes.json",
        );
        table.set_save_on_drop(false);
        table.add_node(
            Node::new(
                NodeId::from_low_u64_be(59),
                NodeEndpoint {
                    address: "127.0.0.1:32329".parse().unwrap(),
                    udp_port: 32329,
                },
            ),
            false,
        );
        let snap = table.snapshot_for_save().unwrap();
        snap.write();

        // Without permission to create a recovery copy, the existing file must
        // stay untouched rather than risking a torn in-place overwrite.
        let saved = fs::read_to_string(&target).unwrap();
        assert_eq!(saved, r#"{"nodes":[]}"#);
        let _: json::NodeTable = serde_json::from_str(&saved).unwrap();
    }

    #[test]
    fn write_snapshot_in_place_with_recovery_recovers_corrupted_target() {
        let dir = std::path::PathBuf::from(format!(
            "/tmp/cfx-node-table-recovery-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("nodes.json");
        let tmp = dir.join("nodes.json.tmp.rec");
        let recovery = recovery_path_for(&target).unwrap();
        fs::write(&target, r#"{"nodes":[]}"#).unwrap();

        let mut table = NodeTable::new(
            Some(dir.to_string_lossy().to_string()),
            "nodes.json",
        );
        table.set_save_on_drop(false);
        let node_id = NodeId::from_low_u64_be(60);
        table.add_node(
            Node::new(
                node_id,
                NodeEndpoint {
                    address: "127.0.0.1:32330".parse().unwrap(),
                    udp_port: 32330,
                },
            ),
            false,
        );
        let snap = table.snapshot_for_save().unwrap();
        let serialized = serde_json::to_vec_pretty(&snap.table).unwrap();
        fs::write(&tmp, &serialized).unwrap();
        let mut created_tmp = true;
        let mut existing =
            fs::OpenOptions::new().write(true).open(&target).unwrap();
        write_snapshot_in_place_with_recovery(
            &mut existing,
            &target,
            &tmp,
            &serialized,
            &mut created_tmp,
        )
        .unwrap();
        drop(existing);
        assert!(!created_tmp);
        assert!(!tmp.exists());
        assert!(!recovery.exists());
        assert!(fs::read_to_string(&target)
            .unwrap()
            .contains("127.0.0.1:32330"));

        // Simulate a crash leaving a truncated target and intact recovery file.
        fs::write(&target, "{truncated").unwrap();
        fs::write(&recovery, &serialized).unwrap();
        let mut recovered = NodeTable::new(
            Some(dir.to_string_lossy().to_string()),
            "nodes.json",
        );
        recovered.set_save_on_drop(false);
        assert!(recovered.get(&node_id).is_some());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_prefers_pending_recovery_over_valid_mixed_primary() {
        let dir = std::path::PathBuf::from(format!(
            "/tmp/cfx-node-table-mixed-recovery-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("nodes.json");
        let recovery = recovery_path_for(&target).unwrap();

        let old_id = NodeId::from_low_u64_be(61);
        let new_id = NodeId::from_low_u64_be(62);
        let old_node = Node::new(
            old_id,
            NodeEndpoint {
                address: "127.0.0.1:32331".parse().unwrap(),
                udp_port: 32331,
            },
        );
        let new_node = Node::new(
            new_id,
            NodeEndpoint {
                address: "127.0.0.1:32332".parse().unwrap(),
                udp_port: 32332,
            },
        );

        let mixed_table = json::NodeTable {
            nodes: vec![
                json::Node::from(&old_node),
                json::Node::from(&new_node),
            ],
        };
        let authoritative_table = json::NodeTable {
            nodes: vec![json::Node::from(&new_node)],
        };
        fs::write(&target, serde_json::to_vec_pretty(&mixed_table).unwrap())
            .unwrap();
        fs::write(
            &recovery,
            serde_json::to_vec_pretty(&authoritative_table).unwrap(),
        )
        .unwrap();

        let mut loaded = NodeTable::new(
            Some(dir.to_string_lossy().to_string()),
            "nodes.json",
        );
        loaded.set_save_on_drop(false);
        assert!(
            loaded.get(&old_id).is_none(),
            "stale peer from mixed primary must not survive when .recovery exists"
        );
        assert!(loaded.get(&new_id).is_some());

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_load_ignores_stale_recovery_beside_symlink() {
        let dir = std::path::PathBuf::from(format!(
            "/tmp/cfx-node-table-symlink-recovery-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let real = dir.join("real.json");
        let link = dir.join("nodes.json");
        let stale_rec = dir.join("nodes.json.recovery");

        let old_id = NodeId::from_low_u64_be(71);
        let new_id = NodeId::from_low_u64_be(72);
        let old_node = Node::new(
            old_id,
            NodeEndpoint {
                address: "127.0.0.1:32341".parse().unwrap(),
                udp_port: 32341,
            },
        );
        let new_node = Node::new(
            new_id,
            NodeEndpoint {
                address: "127.0.0.1:32342".parse().unwrap(),
                udp_port: 32342,
            },
        );
        fs::write(
            &real,
            serde_json::to_vec_pretty(&json::NodeTable {
                nodes: vec![json::Node::from(&new_node)],
            })
            .unwrap(),
        )
        .unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        fs::write(
            &stale_rec,
            serde_json::to_vec_pretty(&json::NodeTable {
                nodes: vec![json::Node::from(&old_node)],
            })
            .unwrap(),
        )
        .unwrap();

        let mut loaded = NodeTable::new(
            Some(dir.to_string_lossy().to_string()),
            "nodes.json",
        );
        loaded.set_save_on_drop(false);
        assert!(loaded.get(&new_id).is_some());
        assert!(
            loaded.get(&old_id).is_none(),
            "stale recovery beside symlink must not override resolved target"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_snapshot_in_place_marks_published_recovery_on_failure() {
        let dir = std::path::PathBuf::from(format!(
            "/tmp/cfx-node-table-pub-recovery-err-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("nodes.json");
        let tmp = dir.join("nodes.json.tmp.fail");
        let recovery = recovery_path_for(&target).unwrap();
        fs::write(&target, r#"{"nodes":[]}"#).unwrap();
        let serialized = br#"{"nodes":[]}"#;
        fs::write(&tmp, serialized).unwrap();
        let mut created_tmp = true;
        // Open read-only so in-place write fails after `.recovery` rename.
        let mut readonly_existing = fs::File::open(&target).unwrap();
        let err = write_snapshot_in_place_with_recovery(
            &mut readonly_existing,
            &target,
            &tmp,
            serialized,
            &mut created_tmp,
        )
        .expect_err("read-only target must fail in-place write");
        assert!(!created_tmp);
        assert!(err.published_recovery);
        assert!(err.durable_recovery);
        assert!(recovery.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_durability_is_tracked_separately_from_visible_generation() {
        let mut state = PathSaveState::default();
        // Failed dir sync after rename advances visible_gen but not durable_gen.
        assert!(!apply_save_write_outcome(&mut state, 5, Ok(false)));
        assert_eq!(state.visible_gen, 5);
        assert_eq!(state.durable_gen, 0);
        // Skipped older generation checks durable_gen.
        assert!(state.durable_gen < 4);

        // Recovery written without dir sync advances visible_gen only.
        assert!(!apply_save_write_outcome(&mut state, 6, Err((true, false))));
        assert_eq!(state.visible_gen, 6);
        assert_eq!(state.durable_gen, 0);

        // Durable recovery advances both and returns true.
        assert!(apply_save_write_outcome(&mut state, 7, Err((true, true))));
        assert_eq!(state.visible_gen, 7);
        assert_eq!(state.durable_gen, 7);
        assert!(state.durable_gen >= 6);
    }

    #[cfg(unix)]
    #[test]
    fn is_rename_ebusy_error_matches_ebusy_only() {
        assert!(is_rename_ebusy_error(&std::io::Error::from_raw_os_error(
            libc::EBUSY
        )));
        assert!(!is_rename_ebusy_error(&std::io::Error::from_raw_os_error(
            libc::EPERM
        )));
        assert!(!is_rename_ebusy_error(&std::io::Error::new(
            std::io::ErrorKind::Other,
            "not ebusy"
        )));
    }

    #[test]
    fn stale_recovery_is_updated_before_rename_and_never_rolls_back() {
        let dir = std::path::PathBuf::from(format!(
            "/tmp/cfx-node-table-stale-rec-rollback-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("nodes.json");
        let recovery = recovery_path_for(&target).unwrap();

        let id_a = NodeId::from_low_u64_be(91);
        let id_b = NodeId::from_low_u64_be(92);
        let node_a = Node::new(
            id_a,
            NodeEndpoint {
                address: "127.0.0.1:32391".parse().unwrap(),
                udp_port: 32391,
            },
        );
        let node_b = Node::new(
            id_b,
            NodeEndpoint {
                address: "127.0.0.1:32392".parse().unwrap(),
                udp_port: 32392,
            },
        );
        let json_a = serde_json::to_vec_pretty(&json::NodeTable {
            nodes: vec![json::Node::from(&node_a)],
        })
        .unwrap();
        let table_b = json::NodeTable {
            nodes: vec![json::Node::from(&node_b)],
        };
        let json_b = serde_json::to_vec_pretty(&table_b).unwrap();

        // Case 1: syncing stale `.recovery` A before rename overwrites it with B
        // so even if `.recovery` survives (e.g. unlink fails), startup loads B.
        fs::write(&target, &json_a).unwrap();
        fs::write(&recovery, &json_a).unwrap();
        let tmp_b = dir.join("nodes.json.tmp.b");
        assert!(sync_stale_recovery_before_rename(&target, &tmp_b, &json_b).unwrap());
        let mut loaded = NodeTable::new(
            Some(dir.to_string_lossy().to_string()),
            "nodes.json",
        );
        loaded.set_save_on_drop(false);
        assert!(loaded.get(&id_b).is_some());
        assert!(loaded.get(&id_a).is_none());

        // Case 2: normal save with stale `.recovery` A publishes B and removes `.recovery`.
        fs::write(&target, &json_a).unwrap();
        fs::write(&recovery, &json_a).unwrap();
        let snap = NodeTableSaveSnapshot {
            path: target.clone(),
            generation: SNAPSHOT_GEN.fetch_add(1, Ordering::AcqRel),
            node_ids: vec![id_b],
            table: table_b,
        };
        assert!(snap.write());
        assert!(!recovery.exists());
        let mut loaded2 = NodeTable::new(
            Some(dir.to_string_lossy().to_string()),
            "nodes.json",
        );
        loaded2.set_save_on_drop(false);
        assert!(loaded2.get(&id_b).is_some());
        assert!(loaded2.get(&id_a).is_none());

        let _ = fs::remove_dir_all(&dir);
    }
}
