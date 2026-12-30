// Copyright 2019 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use std::{
    fmt::Formatter,
    fs,
    io::{Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    str::FromStr,
    sync::{atomic::Ordering as AtomicOrdering, Arc},
    time::Duration,
};

use cfx_addr::Network;
use diem_crypto::ValidCryptoMaterialStringExt;
use diem_types::validator_config::{
    ConsensusPrivateKey, ConsensusPublicKey, ConsensusVRFPrivateKey,
    ConsensusVRFPublicKey,
};
use log::{debug, warn};
use malloc_size_of::{MallocSizeOf, MallocSizeOfOps};
use parity_path::restrict_permissions_owner;
use priority_send_queue::SendQueuePriority;
use rlp::{Decodable, DecoderError, Encodable, Rlp, RlpStream};
use serde::{Deserialize, Serialize};

use crate::{
    keylib::{KeyPair, Secret},
    node_table::{Node, NodeEntry, NodeId},
    runtime::{TokioNetworkContext, TokioNetworkService},
    wire::handshake::BYPASS_CRYPTOGRAPHY,
    Error, HandlerWorkType, NetworkConfiguration,
    NetworkContext as NetworkContextTrait, NetworkProtocolHandler, PeerInfo,
    ProtocolId, SessionId, StreamToken, TimerToken, UpdateNodeOperation,
};

pub(crate) const DEFAULT_PORT: u16 = 32323;

pub const DEFAULT_HOUSEKEEPING_TIMEOUT: Duration = Duration::from_secs(2);
// for discovery refresh timer
pub const DEFAULT_DISCOVERY_REFRESH_TIMEOUT: Duration =
    Duration::from_secs(120);
// for fast discovery refresh timer
pub const DEFAULT_FAST_DISCOVERY_REFRESH_TIMEOUT: Duration =
    Duration::from_secs(10);
// for discovery round timer
pub const DEFAULT_DISCOVERY_ROUND_TIMEOUT: Duration =
    Duration::from_millis(500);
// The ticker interval for persisting the node table.
pub const DEFAULT_NODE_TABLE_TIMEOUT: Duration = Duration::from_secs(300);
// The lifetime threshold of the connection for promoting a peer from untrusted
// to trusted.
pub const DEFAULT_CONNECTION_LIFETIME_FOR_PROMOTION: Duration =
    Duration::from_secs(3 * 24 * 3600);

#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    Eq,
    PartialOrd,
    PartialEq,
    Serialize,
    Deserialize,
)]
pub struct ProtocolVersion(pub u8);

impl MallocSizeOf for ProtocolVersion {
    fn size_of(&self, _ops: &mut MallocSizeOfOps) -> usize { 0 }
}

impl std::fmt::Display for ProtocolVersion {
    fn fmt(&self, f: &mut Formatter) -> Result<(), std::fmt::Error> {
        write!(f, "{}", self.0)
    }
}

impl std::ops::Deref for ProtocolVersion {
    type Target = u8;

    fn deref(&self) -> &Self::Target { &self.0 }
}

impl Encodable for ProtocolVersion {
    fn rlp_append(&self, s: &mut RlpStream) { s.append_internal(&self.0); }
}

impl Decodable for ProtocolVersion {
    fn decode(rlp: &Rlp) -> Result<Self, DecoderError> {
        Ok(Self(rlp.as_val()?))
    }
}

/// Connection write status.
#[derive(Debug, PartialEq, Eq)]
pub enum WriteStatus {
    /// Some data is still pending for current packet.
    Ongoing,
    /// All data sent.
    Complete,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionDetails {
    pub token: StreamToken,
    pub recv_buf: usize,
    pub sending_buf: usize,
    pub priority_queue_normal: usize,
    pub priority_queue_high: usize,
    pub interest: String,
    pub registered: bool,
}

/// User friendly session information that used for Debug RPC.
#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct SessionDetails {
    pub originated: bool,
    pub node_id: Option<NodeId>,
    pub address: SocketAddr,
    pub connection: ConnectionDetails,
    pub status: String,
    pub last_read: String,
    pub last_write: String,
    pub last_write_status: String,
}

/// NetworkService implements the P2P communication between different nodes. It
/// manages connections between peers, including accepting new peers or dropping
/// existing peers, backed by the Tokio actor/swarm runtime.
pub struct NetworkService {
    tokio: Option<TokioNetworkService>,
    config: NetworkConfiguration,
}

impl NetworkService {
    pub fn new(config: NetworkConfiguration) -> NetworkService {
        NetworkService {
            tokio: None,
            config,
        }
    }

    pub fn is_consortium(&self) -> bool { self.config.is_consortium }

    pub fn get_network_type(&self) -> &Network {
        self.config.get_network_type()
    }

    pub fn network_id(&self) -> u64 { self.config.id }

    pub fn is_test_mode(&self) -> bool { self.config.test_mode }

    /// Create and start the Tokio P2P runtime inside the NetworkService.
    pub fn initialize(
        &mut self, pos_pub_keys: (ConsensusPublicKey, ConsensusVRFPublicKey),
    ) -> Result<(), Error> {
        if self.config.test_mode {
            BYPASS_CRYPTOGRAPHY.store(true, AtomicOrdering::Relaxed);
        }

        if self.tokio.is_none() {
            let service = TokioNetworkService::new(&self.config, pos_pub_keys)?;
            self.tokio = Some(service);
        }
        Ok(())
    }

    pub fn start(&self) {
        self.tokio.as_ref().expect("Already set").start();
    }

    /// Add a P2P peer to the client as a trusted node.
    pub fn add_peer(&self, node: NodeEntry) -> Result<(), Error> {
        match self.tokio {
            Some(ref tokio) => tokio.add_peer(node),
            None => Err("Network service not started yet!".into()),
        }
    }

    /// Drop a P2P peer from the client.
    pub fn drop_peer(&self, node: NodeEntry) -> Result<(), Error> {
        match self.tokio {
            Some(ref tokio) => tokio.drop_peer(node),
            None => Err("Network service not started yet!".into()),
        }
    }

    /// Get the local address of the client.
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.tokio.as_ref().map(|tokio| tokio.local_addr())
    }

    /// Register a new protocol handler.
    pub fn register_protocol(
        &self, handler: Arc<dyn NetworkProtocolHandler + Sync>,
        protocol: ProtocolId, version: ProtocolVersion,
    ) -> Result<(), Error> {
        match self.tokio {
            Some(ref tokio) => {
                tokio.register_protocol(handler, protocol, version)
            }
            None => Err("Network service not started yet!".into()),
        }
    }

    /// Executes action in the network context.
    pub fn with_context<F, R>(
        &self, handler: Arc<dyn NetworkProtocolHandler + Sync>,
        protocol: ProtocolId, action: F,
    ) -> Result<R, String>
    where
        F: FnOnce(&NetworkContext) -> R,
    {
        match self.tokio {
            Some(ref tokio) => {
                let ctx = NetworkContext(tokio.make_context(handler, protocol));
                Ok(action(&ctx))
            }
            None => Err("Network service not started yet!".to_owned()),
        }
    }

    /// Return the current connected peers.
    pub fn get_peer_info(&self) -> Option<Vec<PeerInfo>> {
        self.tokio.as_ref().map(|tokio| tokio.get_peer_info())
    }

    /// Sign a challenge to provide self NodeId.
    pub fn sign_challenge(&self, challenge: Vec<u8>) -> Result<Vec<u8>, Error> {
        match self.tokio {
            Some(ref tokio) => tokio.sign_challenge(challenge),
            None => Err("Network service not started yet!".into()),
        }
    }

    pub fn net_key_pair(&self) -> Result<KeyPair, Error> {
        match self.tokio {
            Some(ref tokio) => Ok(tokio.net_key_pair()),
            None => Err("Network service not started yet!".into()),
        }
    }

    pub fn pos_public_key(&self) -> Option<ConsensusPublicKey> {
        self.tokio.as_ref().and_then(|tokio| tokio.pos_public_key())
    }

    pub fn add_latency(
        &self, id: NodeId, latency_ms: f64,
    ) -> Result<(), Error> {
        match self.tokio {
            Some(ref tokio) => tokio.add_latency(id, latency_ms),
            None => Err("Network service not started yet!".into()),
        }
    }

    pub fn get_node(&self, id: &NodeId) -> Option<(bool, Node)> {
        self.tokio.as_ref()?.get_node(id)
    }

    pub fn get_detailed_sessions(
        &self, node_id: Option<NodeId>,
    ) -> Option<Vec<SessionDetails>> {
        self.tokio.as_ref()?.get_detailed_sessions(node_id)
    }

    pub fn disconnect_node(
        &self, id: &NodeId, op: Option<UpdateNodeOperation>,
    ) -> bool {
        match self.tokio {
            Some(ref tokio) => tokio.disconnect_node(id, op),
            None => false,
        }
    }

    pub fn save_node_db(&self) {
        if let Some(ref tokio) = self.tokio {
            tokio.save_node_db();
        }
    }
}

/// Wrapper around the Tokio P2P network context.
pub struct NetworkContext<'a>(pub(crate) TokioNetworkContext<'a>);

impl<'a> NetworkContext<'a> {
    pub fn protocol_handler(&self) -> &dyn NetworkProtocolHandler {
        self.0.protocol_handler()
    }
}

impl<'a> NetworkContextTrait for NetworkContext<'a> {
    fn get_protocol(&self) -> ProtocolId { self.0.get_protocol() }

    fn session_id(&self) -> Option<&SessionId> { self.0.session_id() }

    fn is_current_session(&self, node_id: &NodeId) -> bool {
        self.0.is_current_session(node_id)
    }

    fn get_peer_connection_origin(&self, node_id: &NodeId) -> Option<bool> {
        self.0.get_peer_connection_origin(node_id)
    }

    fn send(
        &self, node_id: &NodeId, session: Option<&SessionId>, msg: Vec<u8>,
        min_protocol_version: ProtocolVersion,
        version_valid_till: ProtocolVersion, priority: SendQueuePriority,
    ) -> Result<(), Error> {
        self.0.send(
            node_id,
            session,
            msg,
            min_protocol_version,
            version_valid_till,
            priority,
        )
    }

    fn disconnect_peer(
        &self, node_id: &NodeId, op: Option<UpdateNodeOperation>, reason: &str,
    ) {
        self.0.disconnect_peer(node_id, op, reason)
    }

    fn disconnect_session(
        &self, node_id: &NodeId, session: &SessionId,
        op: Option<UpdateNodeOperation>, reason: &str,
    ) {
        self.0.disconnect_session(node_id, session, op, reason)
    }

    fn register_timer(
        &self, token: TimerToken, delay: Duration,
    ) -> Result<(), Error> {
        self.0.register_timer(token, delay)
    }

    fn dispatch_work(&self, work_type: HandlerWorkType) {
        self.0.dispatch_work(work_type)
    }

    fn insert_peer_node_tag(&self, peer: NodeId, key: &str, value: &str) {
        self.0.insert_peer_node_tag(peer, key, value)
    }

    fn is_peer_self(&self, node_id: &NodeId) -> bool {
        self.0.is_peer_self(node_id)
    }

    fn self_node_id(&self) -> NodeId { self.0.self_node_id() }
}

pub(crate) fn save_key(path: &Path, key: &Secret) {
    let mut path_buf = PathBuf::from(path);
    if let Err(e) = fs::create_dir_all(path_buf.as_path()) {
        warn!("Error creating key directory: {:?}", e);
        return;
    };
    path_buf.push("key");
    let path = path_buf.as_path();
    let mut file = match fs::File::create(path) {
        Ok(file) => file,
        Err(e) => {
            warn!("Error creating key file: {:?}", e);
            return;
        }
    };
    if let Err(e) = restrict_permissions_owner(path, true, false) {
        warn!("Failed to modify permissions of the file ({})", e);
    }
    if let Err(e) = file.write(&key.to_hex().into_bytes()) {
        warn!("Error writing key file: {:?}", e);
    }
}

pub(crate) fn load_key(path: &Path) -> Option<Secret> {
    let mut path_buf = PathBuf::from(path);
    path_buf.push("key");
    let mut file = match fs::File::open(path_buf.as_path()) {
        Ok(file) => file,
        Err(e) => {
            debug!("failed to open key file: {:?}", e);
            return None;
        }
    };
    let mut buf = String::new();
    match file.read_to_string(&mut buf) {
        Ok(_) => {}
        Err(e) => {
            warn!("Error reading key file: {:?}", e);
            return None;
        }
    }
    match Secret::from_str(&buf) {
        Ok(key) => Some(key),
        Err(e) => {
            warn!("Error parsing key file: {:?}", e);
            None
        }
    }
}

pub fn load_pos_private_key(
    path: &Path,
) -> Option<(ConsensusPrivateKey, Option<ConsensusVRFPrivateKey>)> {
    let mut path_buf = PathBuf::from(path);
    path_buf.push("pos_key");
    let mut file = match fs::File::open(path_buf.as_path()) {
        Ok(file) => file,
        Err(e) => {
            debug!("failed to open key file: {:?}", e);
            return None;
        }
    };
    let mut buf = String::new();
    match file.read_to_string(&mut buf) {
        Ok(_) => {}
        Err(e) => {
            warn!("Error reading key file: {:?}", e);
            return None;
        }
    }
    let key_str: Vec<_> = buf.split(",").collect();
    let private_key = match ConsensusPrivateKey::from_encoded_string(key_str[0])
    {
        Ok(key) => Some(key),
        Err(e) => {
            warn!("Error parsing key file: {:?}", e);
            None
        }
    }?;
    if key_str.len() <= 1 {
        return Some((private_key, None));
    }
    let vrf_private_key =
        match ConsensusVRFPrivateKey::from_encoded_string(key_str[1]) {
            Ok(key) => Some(key),
            Err(e) => {
                warn!("Error parsing key file: {:?}", e);
                None
            }
        }?;
    Some((private_key, Some(vrf_private_key)))
}
