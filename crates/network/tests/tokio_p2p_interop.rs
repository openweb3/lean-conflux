// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use cfxkey::{Generator, KeyPair, Random};
use diem_crypto::{PrivateKey, Uniform, ValidCryptoMaterial};
use diem_types::validator_config::{
    ConsensusPrivateKey, ConsensusPublicKey, ConsensusVRFPrivateKey,
    ConsensusVRFPublicKey,
};
use network::{
    node_table::{NodeEndpoint, NodeEntry, NodeId},
    service::ProtocolVersion,
    wire::{
        discovery::{decode_discovery_packet, DiscoveryPacket},
        frame::ConfluxFrameCodec,
        handshake::{HandshakeMachine, HandshakeRole, HandshakeStep},
        hello::HelloMessage,
        packet::{
            SessionPacket, PACKET_DISCONNECT, PACKET_HEADER_VERSION,
            PACKET_HELLO, PACKET_USER,
        },
    },
    DisconnectReason, DiscoveryConfiguration, HandlerWorkType,
    NetworkConfiguration, NetworkContext, NetworkProtocolHandler,
    NetworkService, ProtocolId, ProtocolInfo, SessionId, TimerToken,
    UpdateNodeOperation, NODE_TAG_ARCHIVE, NODE_TAG_NODE_TYPE,
};
use parking_lot::Mutex;
use priority_send_queue::SendQueuePriority;
use std::{
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

const PROTO_CFX: ProtocolId = *b"cfx";
const PROTO_HSB: ProtocolId = *b"hsb";

#[derive(Clone)]
struct ConnectedEvent {
    node_id: NodeId,
    session_id: SessionId,
    version: ProtocolVersion,
    pos_public_key: Option<(ConsensusPublicKey, ConsensusVRFPublicKey)>,
}

#[derive(Clone)]
struct ReceivedMessage {
    node_id: NodeId,
    data: Vec<u8>,
    received_at: Instant,
}

#[derive(Default)]
struct RecorderState {
    connected: Vec<ConnectedEvent>,
    disconnected: Vec<NodeId>,
    messages: Vec<ReceivedMessage>,
    timeouts: Vec<TimerToken>,
    work: Vec<HandlerWorkType>,
}

struct RecordingHandler {
    min_version: ProtocolVersion,
    state: Mutex<RecorderState>,
    init_count: AtomicUsize,
}

impl RecordingHandler {
    fn new(min_version: ProtocolVersion) -> Arc<Self> {
        Arc::new(Self {
            min_version,
            state: Mutex::new(RecorderState::default()),
            init_count: AtomicUsize::new(0),
        })
    }

    fn connected_events(&self) -> Vec<ConnectedEvent> {
        self.state.lock().connected.clone()
    }

    fn disconnected_nodes(&self) -> Vec<NodeId> {
        self.state.lock().disconnected.clone()
    }

    fn messages(&self) -> Vec<ReceivedMessage> {
        self.state.lock().messages.clone()
    }

    fn timeout_count(&self) -> usize { self.state.lock().timeouts.len() }

    fn work_events(&self) -> Vec<HandlerWorkType> {
        self.state.lock().work.clone()
    }
}

impl NetworkProtocolHandler for RecordingHandler {
    fn minimum_supported_version(&self) -> ProtocolVersion {
        self.min_version
    }

    fn initialize(&self, _io: &dyn NetworkContext) {
        self.init_count.fetch_add(1, Ordering::Relaxed);
    }

    fn on_message(
        &self, _io: &dyn NetworkContext, node_id: &NodeId, data: &[u8],
    ) {
        self.state.lock().messages.push(ReceivedMessage {
            node_id: *node_id,
            data: data.to_vec(),
            received_at: Instant::now(),
        });
    }

    fn on_peer_connected(
        &self, io: &dyn NetworkContext, node_id: &NodeId,
        peer_protocol_version: ProtocolVersion,
        pos_public_key: Option<(ConsensusPublicKey, ConsensusVRFPublicKey)>,
    ) {
        let session_id = io.session_id().cloned().expect("session_id must be set");
        assert!(io.is_current_session(node_id));
        self.state.lock().connected.push(ConnectedEvent {
            node_id: *node_id,
            session_id,
            version: peer_protocol_version,
            pos_public_key,
        });
    }

    fn on_peer_disconnected(&self, _io: &dyn NetworkContext, node_id: &NodeId) {
        self.state.lock().disconnected.push(*node_id);
    }

    fn on_timeout(&self, _io: &dyn NetworkContext, timer: TimerToken) {
        self.state.lock().timeouts.push(timer);
    }

    fn send_local_message(&self, _io: &dyn NetworkContext, _message: Vec<u8>) {}

    fn on_work_dispatch(
        &self, _io: &dyn NetworkContext, work_type: HandlerWorkType,
    ) {
        self.state.lock().work.push(work_type);
    }
}

fn free_tcp_udp_port() -> u16 {
    for _ in 0..32 {
        let tcp = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = tcp.local_addr().unwrap().port();
        if let Ok(_udp) = UdpSocket::bind(("127.0.0.1", port)) {
            return port;
        }
    }
    panic!("could not reserve a free TCP+UDP port");
}

fn pos_keys(seed: u64) -> (ConsensusPublicKey, ConsensusVRFPublicKey) {
    let mut rng = <rand_08::rngs::StdRng as rand_08::SeedableRng>::seed_from_u64(seed);
    let bls = ConsensusPrivateKey::generate(&mut rng);
    let vrf = ConsensusVRFPrivateKey::generate(&mut rng);
    (bls.public_key(), vrf.public_key())
}

fn make_config(
    keys: &KeyPair, port: u16, discovery: bool, test_mode: bool,
) -> NetworkConfiguration {
    let disc_cfg = DiscoveryConfiguration {
        discover_node_count: 16,
        expire_time: Duration::from_secs(20),
        find_node_timeout: Duration::from_secs(2),
        max_nodes_ping: 16,
        ping_timeout: Duration::from_secs(2),
        throttling_interval: Duration::from_secs(1),
        throttling_limit_ping: 64,
        throttling_limit_find_nodes: 64,
    };
    let mut cfg = NetworkConfiguration::new(1029, disc_cfg);
    cfg.config_path = None;
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    cfg.listen_address = Some(addr);
    cfg.public_address = Some(addr);
    cfg.udp_port = Some(port);
    cfg.nat_enabled = false;
    cfg.discovery_enabled = discovery;
    cfg.use_secret = Some(keys.secret().clone());
    cfg.max_outgoing_peers = 8;
    cfg.max_outgoing_peers_archive = 4;
    cfg.max_incoming_peers = 8;
    cfg.max_handshakes = 8;
    cfg.housekeeping_timeout = Duration::from_millis(50);
    cfg.discovery_round_timeout = Duration::from_millis(100);
    cfg.fast_discovery_refresh_timeout = Duration::from_millis(150);
    cfg.discovery_refresh_timeout = Duration::from_millis(500);
    cfg.node_table_timeout = Duration::from_secs(60);
    cfg.test_mode = test_mode;
    cfg
}

fn entry(id: NodeId, addr: SocketAddr) -> NodeEntry {
    NodeEntry {
        id,
        endpoint: NodeEndpoint {
            address: addr,
            udp_port: addr.port(),
        },
    }
}

fn wait_until<F: Fn() -> bool>(timeout: Duration, desc: &str, pred: F) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("timed out waiting for: {desc}");
}

fn tagged_msg(tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = payload.to_vec();
    out.push(tag & 0x7f); // 1-byte LEB128 msg_id
    out
}

fn start_node(
    keys: KeyPair, pos_seed: u64, discovery: bool, test_mode: bool,
) -> (
    NetworkService,
    Arc<RecordingHandler>,
    Arc<RecordingHandler>,
    (ConsensusPublicKey, ConsensusVRFPublicKey),
    SocketAddr,
) {
    let port = free_tcp_udp_port();
    let cfg = make_config(&keys, port, discovery, test_mode);
    let pk = pos_keys(pos_seed);
    let mut svc = NetworkService::new(cfg);
    svc.initialize(pk.clone()).unwrap();
    let cfx = RecordingHandler::new(ProtocolVersion(1));
    let hsb = RecordingHandler::new(ProtocolVersion(1));
    svc.register_protocol(cfx.clone(), PROTO_CFX, ProtocolVersion(2))
        .unwrap();
    svc.register_protocol(hsb.clone(), PROTO_HSB, ProtocolVersion(1))
        .unwrap();
    let addr = svc.local_addr().unwrap();
    (svc, cfx, hsb, pk, addr)
}

fn write_raw_frame(
    stream: &mut TcpStream, codec: &ConfluxFrameCodec, payload: Vec<u8>,
) {
    let encoded = codec.encode_vec(payload).unwrap();
    stream.write_all(&encoded).unwrap();
}

fn read_raw_frame(
    stream: &mut TcpStream, read_buf: &mut bytes::BytesMut,
    codec: &ConfluxFrameCodec,
) -> bytes::BytesMut {
    let mut tmp = [0u8; 4096];
    loop {
        if let Some(frame) = codec.decode(read_buf).unwrap() {
            return frame;
        }
        let n = stream.read(&mut tmp).unwrap();
        assert!(n > 0, "unexpected EOF while reading raw wire frame");
        read_buf.extend_from_slice(&tmp[..n]);
    }
}

fn raw_handshake(
    stream: &mut TcpStream, read_buf: &mut bytes::BytesMut,
    codec: &ConfluxFrameCodec, role: HandshakeRole, keys: &KeyPair,
) -> NodeId {
    let (mut machine, initial) =
        HandshakeMachine::try_new(role, *keys.public(), keys.secret().clone(), false)
            .unwrap();
    if let Some(frame) = initial {
        write_raw_frame(stream, codec, frame);
    }
    loop {
        let frame = read_raw_frame(stream, read_buf, codec);
        match machine.on_frame(&frame).unwrap() {
            HandshakeStep::SendAndContinue(reply) => {
                write_raw_frame(stream, codec, reply);
            }
            HandshakeStep::SendAndComplete { frame, remote_id } => {
                write_raw_frame(stream, codec, frame);
                return remote_id;
            }
            HandshakeStep::Complete { remote_id } => return remote_id,
        }
    }
}

#[test]
fn tokio_to_tokio_handshake_hello_and_multi_protocol() {
    let ka = Random.generate().unwrap();
    let kb = Random.generate().unwrap();
    let id_a = *ka.public();
    let id_b = *kb.public();

    let (svc_a, cfx_a, hsb_a, pk_a, _addr_a) = start_node(ka, 1, false, false);
    let (svc_b, cfx_b, hsb_b, pk_b, addr_b) = start_node(kb, 2, false, false);

    svc_a.add_peer(entry(id_b, addr_b)).unwrap();
    svc_b.start();
    svc_a.start();

    wait_until(Duration::from_secs(5), "both nodes connected on cfx & hsb", || {
        cfx_a.connected_events().len() == 1
            && cfx_b.connected_events().len() == 1
            && hsb_a.connected_events().len() == 1
            && hsb_b.connected_events().len() == 1
    });

    // Verify protocol versions and PoS keys propagated via HELLO.
    let ev_a = &cfx_a.connected_events()[0];
    let ev_b = &cfx_b.connected_events()[0];
    assert_eq!(ev_a.node_id, id_b);
    assert_eq!(ev_a.version, ProtocolVersion(2));
    assert_eq!(
        ev_a.pos_public_key.as_ref().unwrap().0.to_bytes(),
        pk_b.0.to_bytes()
    );
    assert_eq!(ev_b.node_id, id_a);
    assert_eq!(
        ev_b.pos_public_key.as_ref().unwrap().1.to_bytes(),
        pk_a.1.to_bytes()
    );

    // Verify get_peer_info and get_detailed_sessions.
    assert_eq!(svc_a.get_peer_info().unwrap().len(), 1);
    assert_eq!(svc_a.get_detailed_sessions(Some(id_b)).unwrap().len(), 1);

    // Send bidirectional messages on both protocols with SessionId fencing.
    let m1 = tagged_msg(1, b"hello-cfx-from-a");
    let m2 = tagged_msg(2, b"hello-hsb-from-b");
    svc_a
        .with_context(cfx_a.clone(), PROTO_CFX, |ctx| {
            ctx.send(
                &id_b,
                Some(&ev_a.session_id),
                m1.clone(),
                ProtocolVersion(1),
                ProtocolVersion(2),
                SendQueuePriority::Normal,
            )
            .unwrap();
            // Stale SessionId must fail with Expired.
            let stale = SessionId::default();
            assert!(ctx
                .send(
                    &id_b,
                    Some(&stale),
                    m1.clone(),
                    ProtocolVersion(1),
                    ProtocolVersion(2),
                    SendQueuePriority::Normal,
                )
                .is_err());
        })
        .unwrap();

    svc_b
        .with_context(hsb_b.clone(), PROTO_HSB, |ctx| {
            ctx.send(
                &id_a,
                Some(&hsb_b.connected_events()[0].session_id),
                m2.clone(),
                ProtocolVersion(1),
                ProtocolVersion(1),
                SendQueuePriority::High,
            )
            .unwrap();
        })
        .unwrap();

    wait_until(Duration::from_secs(5), "messages delivered", || {
        cfx_b.messages().len() == 1 && hsb_a.messages().len() == 1
    });
    assert_eq!(cfx_b.messages()[0].node_id, id_a);
    assert_eq!(cfx_b.messages()[0].data, m1);
    assert_eq!(hsb_a.messages()[0].node_id, id_b);
    assert_eq!(hsb_a.messages()[0].data, m2);
}

#[test]
fn raw_wire_client_dials_node() {
    let k_client = Random.generate().unwrap();
    let k_node = Random.generate().unwrap();
    let id_client = *k_client.public();
    let id_node = *k_node.public();
    let pk_client = pos_keys(10);

    let (svc_node, cfx_node, _hsb_n, pk_node, addr_node) =
        start_node(k_node, 11, false, false);
    svc_node.start();

    let mut stream = TcpStream::connect(addr_node).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    stream.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    let codec = ConfluxFrameCodec::default();
    let mut read_buf = bytes::BytesMut::new();

    // 1. Raw 3-way ECIES handshake over exact legacy frame layout.
    let remote_id = raw_handshake(
        &mut stream,
        &mut read_buf,
        &codec,
        HandshakeRole::Outbound { remote_id: id_node },
        &k_client,
    );
    assert_eq!(remote_id, id_node);

    // 2. Exchange Conflux RLP HELLO packets (4 items with PoS keys).
    let hello = HelloMessage {
        network_id: 1029,
        protocols: vec![
            ProtocolInfo {
                protocol: PROTO_CFX,
                version: ProtocolVersion(2),
            },
            ProtocolInfo {
                protocol: PROTO_HSB,
                version: ProtocolVersion(1),
            },
        ],
        public_endpoint: NodeEndpoint {
            address: stream.local_addr().unwrap(),
            udp_port: stream.local_addr().unwrap().port(),
        },
        pos_public_key: Some(pk_client.clone()),
    };
    write_raw_frame(
        &mut stream,
        &codec,
        SessionPacket::assemble(PACKET_HELLO, PACKET_HEADER_VERSION, None, hello.encode()),
    );

    let hello_frame = read_raw_frame(&mut stream, &mut read_buf, &codec);
    let hello_pkt = SessionPacket::parse(hello_frame.freeze()).unwrap();
    assert_eq!(hello_pkt.id, PACKET_HELLO);
    let remote_hello = HelloMessage::decode(&hello_pkt.data, 1029).unwrap();
    assert_eq!(
        remote_hello.pos_public_key.as_ref().unwrap().0.to_bytes(),
        pk_node.0.to_bytes()
    );

    wait_until(Duration::from_secs(5), "node accepted raw client", || {
        cfx_node.connected_events().len() == 1
    });
    assert_eq!(
        cfx_node.connected_events()[0]
            .pos_public_key
            .as_ref()
            .unwrap()
            .0
            .to_bytes(),
        pk_client.0.to_bytes()
    );

    // 3. Bidirectional user packets with trailer-based SessionPacket framing.
    let msg_c2n = tagged_msg(3, b"from-raw-wire-client");
    let msg_n2c = tagged_msg(4, b"from-tokio-node");
    write_raw_frame(
        &mut stream,
        &codec,
        SessionPacket::assemble(
            PACKET_USER,
            PACKET_HEADER_VERSION,
            Some(PROTO_CFX),
            msg_c2n.clone(),
        ),
    );
    svc_node
        .with_context(cfx_node.clone(), PROTO_CFX, |ctx| {
            ctx.send(
                &id_client,
                None,
                msg_n2c.clone(),
                ProtocolVersion(1),
                ProtocolVersion(2),
                SendQueuePriority::High,
            )
            .unwrap();
        })
        .unwrap();

    wait_until(Duration::from_secs(5), "node received raw wire message", || {
        cfx_node.messages().len() == 1
    });
    assert_eq!(cfx_node.messages()[0].data, msg_c2n);

    let rx_frame = read_raw_frame(&mut stream, &mut read_buf, &codec);
    let rx_pkt = SessionPacket::parse(rx_frame.freeze()).unwrap();
    assert_eq!(rx_pkt.id, PACKET_USER);
    assert_eq!(rx_pkt.protocol, Some(PROTO_CFX));
    assert_eq!(&rx_pkt.data[..], &msg_n2c[..]);

    // 4. Clean disconnect packet exchange.
    assert!(svc_node.disconnect_node(&id_client, None));
    let disc_frame = read_raw_frame(&mut stream, &mut read_buf, &codec);
    let disc_pkt = SessionPacket::parse(disc_frame.freeze()).unwrap();
    assert_eq!(disc_pkt.id, PACKET_DISCONNECT);
    assert!(matches!(
        SessionPacket::decode_disconnect(&disc_pkt.data).unwrap(),
        DisconnectReason::DisconnectRequested | DisconnectReason::Custom(_)
    ));
    wait_until(Duration::from_secs(5), "node reported disconnect", || {
        cfx_node.disconnected_nodes().len() == 1
    });
}

#[test]
fn node_dials_raw_wire_listener() {
    let k_node = Random.generate().unwrap();
    let k_server = Random.generate().unwrap();
    let id_node = *k_node.public();
    let id_server = *k_server.public();
    let pk_server = pos_keys(21);

    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr_server = listener.local_addr().unwrap();

    let (svc_node, cfx_node, _hsb_n, pk_node, _addr_n) =
        start_node(k_node, 20, false, false);
    svc_node.add_peer(entry(id_server, addr_server)).unwrap();

    let server_thread = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        stream.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        let codec = ConfluxFrameCodec::default();
        let mut read_buf = bytes::BytesMut::new();

        let remote_id = raw_handshake(
            &mut stream,
            &mut read_buf,
            &codec,
            HandshakeRole::Inbound,
            &k_server,
        );
        assert_eq!(remote_id, id_node);

        let hello_frame = read_raw_frame(&mut stream, &mut read_buf, &codec);
        let hello_pkt = SessionPacket::parse(hello_frame.freeze()).unwrap();
        assert_eq!(hello_pkt.id, PACKET_HELLO);
        let remote_hello = HelloMessage::decode(&hello_pkt.data, 1029).unwrap();
        assert_eq!(
            remote_hello.pos_public_key.as_ref().unwrap().0.to_bytes(),
            pk_node.0.to_bytes()
        );

        let hello = HelloMessage {
            network_id: 1029,
            protocols: vec![
                ProtocolInfo {
                    protocol: PROTO_CFX,
                    version: ProtocolVersion(2),
                },
                ProtocolInfo {
                    protocol: PROTO_HSB,
                    version: ProtocolVersion(1),
                },
            ],
            public_endpoint: NodeEndpoint {
                address: addr_server,
                udp_port: addr_server.port(),
            },
            pos_public_key: Some(pk_server),
        };
        write_raw_frame(
            &mut stream,
            &codec,
            SessionPacket::assemble(PACKET_HELLO, PACKET_HEADER_VERSION, None, hello.encode()),
        );

        let rx_frame = read_raw_frame(&mut stream, &mut read_buf, &codec);
        let rx_pkt = SessionPacket::parse(rx_frame.freeze()).unwrap();
        assert_eq!(rx_pkt.id, PACKET_USER);
        assert_eq!(rx_pkt.protocol, Some(PROTO_CFX));
        let msg_n2s = tagged_msg(5, b"tokio-outbound");
        assert_eq!(&rx_pkt.data[..], &msg_n2s[..]);

        let msg_s2n = tagged_msg(6, b"raw-inbound-reply");
        write_raw_frame(
            &mut stream,
            &codec,
            SessionPacket::assemble(
                PACKET_USER,
                PACKET_HEADER_VERSION,
                Some(PROTO_CFX),
                msg_s2n,
            ),
        );

        let disc_frame = read_raw_frame(&mut stream, &mut read_buf, &codec);
        let disc_pkt = SessionPacket::parse(disc_frame.freeze()).unwrap();
        assert_eq!(disc_pkt.id, PACKET_DISCONNECT);
    });

    svc_node.start();

    wait_until(Duration::from_secs(5), "node connected to raw listener", || {
        cfx_node.connected_events().len() == 1
    });

    let msg_n2s = tagged_msg(5, b"tokio-outbound");
    svc_node
        .with_context(cfx_node.clone(), PROTO_CFX, |ctx| {
            ctx.send(
                &id_server,
                None,
                msg_n2s,
                ProtocolVersion(1),
                ProtocolVersion(2),
                SendQueuePriority::Normal,
            )
            .unwrap();
        })
        .unwrap();

    wait_until(Duration::from_secs(5), "node received reply from raw listener", || {
        cfx_node.messages().len() == 1
    });
    assert_eq!(cfx_node.messages()[0].data, tagged_msg(6, b"raw-inbound-reply"));

    assert!(svc_node.disconnect_node(&id_server, None));
    server_thread.join().unwrap();
    wait_until(Duration::from_secs(5), "node reported disconnect", || {
        cfx_node.disconnected_nodes().len() == 1
    });
}

#[test]
fn tokio_simultaneous_dial_converges() {
    let ka = Random.generate().unwrap();
    let kb = Random.generate().unwrap();
    let id_a = *ka.public();
    let id_b = *kb.public();

    let (svc_a, cfx_a, _hsb_a, _pk_a, addr_a) = start_node(ka, 30, false, false);
    let (svc_b, cfx_b, _hsb_b, _pk_b, addr_b) = start_node(kb, 31, false, false);

    svc_a.add_peer(entry(id_b, addr_b)).unwrap();
    svc_b.add_peer(entry(id_a, addr_a)).unwrap();

    svc_a.start();
    svc_b.start();

    wait_until(Duration::from_secs(5), "both converge on 1 session", || {
        svc_a.get_peer_info().unwrap().len() == 1
            && svc_b.get_peer_info().unwrap().len() == 1
    });

    // Give any losing tie-break session a moment to settle.
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(svc_a.get_peer_info().unwrap().len(), 1);
    assert_eq!(svc_b.get_peer_info().unwrap().len(), 1);

    // Bidirectional messaging must succeed over the surviving session.
    let m_ab = tagged_msg(7, b"simdial-a2b");
    let m_ba = tagged_msg(8, b"simdial-b2a");
    svc_a
        .with_context(cfx_a.clone(), PROTO_CFX, |ctx| {
            ctx.send(
                &id_b,
                None,
                m_ab.clone(),
                ProtocolVersion(1),
                ProtocolVersion(2),
                SendQueuePriority::Normal,
            )
            .unwrap();
        })
        .unwrap();
    svc_b
        .with_context(cfx_b.clone(), PROTO_CFX, |ctx| {
            ctx.send(
                &id_a,
                None,
                m_ba.clone(),
                ProtocolVersion(1),
                ProtocolVersion(2),
                SendQueuePriority::Normal,
            )
            .unwrap();
        })
        .unwrap();

    wait_until(Duration::from_secs(5), "simdial messages delivered", || {
        cfx_b.messages().iter().any(|m| m.data == m_ab)
            && cfx_a.messages().iter().any(|m| m.data == m_ba)
    });
}

#[test]
fn tokio_simultaneous_dial_converges_with_production_ip_limits() {
    let ka = Random.generate().unwrap();
    let kb = Random.generate().unwrap();
    let id_a = *ka.public();
    let id_b = *kb.public();

    let ip_limits =
        network::SessionIpLimitConfig::try_from("1,8,4,2".to_string()).unwrap();

    let port_a = free_tcp_udp_port();
    let mut cfg_a = make_config(&ka, port_a, false, false);
    cfg_a.session_ip_limit_config = ip_limits.clone();
    let mut svc_a = NetworkService::new(cfg_a);
    svc_a.initialize(pos_keys(32)).unwrap();
    let cfx_a = RecordingHandler::new(ProtocolVersion(1));
    svc_a
        .register_protocol(cfx_a.clone(), PROTO_CFX, ProtocolVersion(2))
        .unwrap();
    let addr_a = svc_a.local_addr().unwrap();

    let port_b = free_tcp_udp_port();
    let mut cfg_b = make_config(&kb, port_b, false, false);
    cfg_b.session_ip_limit_config = ip_limits;
    let mut svc_b = NetworkService::new(cfg_b);
    svc_b.initialize(pos_keys(33)).unwrap();
    let cfx_b = RecordingHandler::new(ProtocolVersion(1));
    svc_b
        .register_protocol(cfx_b.clone(), PROTO_CFX, ProtocolVersion(2))
        .unwrap();
    let addr_b = svc_b.local_addr().unwrap();

    svc_a.add_peer(entry(id_b, addr_b)).unwrap();
    svc_b.add_peer(entry(id_a, addr_a)).unwrap();

    svc_a.start();
    svc_b.start();

    wait_until(
        Duration::from_secs(5),
        "both converge on 1 session under 1,8,4,2 IP limit",
        || {
            svc_a.get_peer_info().unwrap().len() == 1
                && svc_b.get_peer_info().unwrap().len() == 1
        },
    );

    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(svc_a.get_peer_info().unwrap().len(), 1);
    assert_eq!(svc_b.get_peer_info().unwrap().len(), 1);

    let m_ab = tagged_msg(7, b"simdial-ip1-a2b");
    let m_ba = tagged_msg(8, b"simdial-ip1-b2a");
    svc_a
        .with_context(cfx_a.clone(), PROTO_CFX, |ctx| {
            ctx.send(
                &id_b,
                None,
                m_ab.clone(),
                ProtocolVersion(1),
                ProtocolVersion(2),
                SendQueuePriority::Normal,
            )
            .unwrap();
        })
        .unwrap();
    svc_b
        .with_context(cfx_b.clone(), PROTO_CFX, |ctx| {
            ctx.send(
                &id_a,
                None,
                m_ba.clone(),
                ProtocolVersion(1),
                ProtocolVersion(2),
                SendQueuePriority::Normal,
            )
            .unwrap();
        })
        .unwrap();

    wait_until(
        Duration::from_secs(5),
        "simdial messages delivered under 1,8,4,2 IP limit",
        || {
            cfx_b.messages().iter().any(|m| m.data == m_ab)
                && cfx_a.messages().iter().any(|m| m.data == m_ba)
        },
    );
}

#[test]
fn tokio_udp_discovery_archive_interop() {
    // Note: Conflux's NodeDatabase enforces a single-IP quota of 1 per IP
    // address, so on loopback (127.0.0.1) TCP connections from a second peer
    // would evict the seeded peer from `node_db`. Disable TCP peering on the
    // seed/archive nodes so this test exercises UDP discovery cleanly.
    let k_seed = Random.generate().unwrap();
    let k_seeker = Random.generate().unwrap();
    let k_archive = Random.generate().unwrap();
    let id_seed = *k_seed.public();
    let id_archive = *k_archive.public();

    let port_seed = free_tcp_udp_port();
    let mut cfg_seed = make_config(&k_seed, port_seed, true, false);
    cfg_seed.max_incoming_peers = 0;
    cfg_seed.max_outgoing_peers = 0;
    cfg_seed.max_outgoing_peers_archive = 0;
    let mut svc_seed = NetworkService::new(cfg_seed);
    svc_seed.initialize(pos_keys(40)).unwrap();
    let cfx_s = RecordingHandler::new(ProtocolVersion(1));
    svc_seed
        .register_protocol(cfx_s.clone(), PROTO_CFX, ProtocolVersion(2))
        .unwrap();
    let addr_seed = svc_seed.local_addr().unwrap();

    let port_seeker = free_tcp_udp_port();
    let mut cfg_seeker = make_config(&k_seeker, port_seeker, true, false);
    cfg_seeker.max_incoming_peers = 0;
    cfg_seeker.max_outgoing_peers = 0;
    cfg_seeker.max_outgoing_peers_archive = 1;
    let mut svc_seeker = NetworkService::new(cfg_seeker);
    svc_seeker.initialize(pos_keys(41)).unwrap();
    let cfx_k = RecordingHandler::new(ProtocolVersion(1));
    svc_seeker
        .register_protocol(cfx_k.clone(), PROTO_CFX, ProtocolVersion(2))
        .unwrap();

    let port_archive = free_tcp_udp_port();
    let mut cfg_archive = make_config(&k_archive, port_archive, true, false);
    cfg_archive.max_incoming_peers = 0;
    cfg_archive.max_outgoing_peers = 0;
    cfg_archive.max_outgoing_peers_archive = 0;
    let mut svc_archive = NetworkService::new(cfg_archive);
    svc_archive.initialize(pos_keys(42)).unwrap();
    let cfx_a = RecordingHandler::new(ProtocolVersion(1));
    svc_archive
        .register_protocol(cfx_a.clone(), PROTO_CFX, ProtocolVersion(2))
        .unwrap();
    let addr_archive = svc_archive.local_addr().unwrap();

    // Seed node knows the archive node and tags it as archive.
    svc_seed.add_peer(entry(id_archive, addr_archive)).unwrap();
    svc_seed
        .with_context(cfx_s.clone(), PROTO_CFX, |ctx| {
            ctx.insert_peer_node_tag(
                id_archive,
                NODE_TAG_NODE_TYPE,
                NODE_TAG_ARCHIVE,
            );
        })
        .unwrap();

    // Seeker only knows the seed node (127.0.0.1 single-IP quota allows 1 entry).
    svc_seeker.add_peer(entry(id_seed, addr_seed)).unwrap();

    svc_archive.start();
    svc_seed.start();
    svc_seeker.start();

    // Seeker discovers the archive node via UDP PING/PONG + archive-tagged
    // FIND_NODE/NEIGHBOURS.
    wait_until(
        Duration::from_secs(8),
        "seeker discovers archive node via UDP discovery",
        || svc_seeker.get_node(&id_archive).is_some(),
    );

    // Also attach a raw UDP observer on a separate service to verify PING wire
    // packet decoding without evicting `id_seed` from `svc_seeker`.
    let raw_udp = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    raw_udp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let k_pinger = Random.generate().unwrap();
    let port_pinger = free_tcp_udp_port();
    let mut cfg_pinger = make_config(&k_pinger, port_pinger, true, false);
    cfg_pinger.max_incoming_peers = 0;
    cfg_pinger.max_outgoing_peers = 0;
    cfg_pinger.max_outgoing_peers_archive = 0;
    let mut svc_pinger = NetworkService::new(cfg_pinger);
    svc_pinger.initialize(pos_keys(43)).unwrap();
    let raw_id = *Random.generate().unwrap().public();
    svc_pinger
        .add_peer(entry(raw_id, raw_udp.local_addr().unwrap()))
        .unwrap();
    svc_pinger.start();

    let mut udp_buf = [0u8; 1280];
    let (n, _) = raw_udp.recv_from(&mut udp_buf).unwrap();
    let decoded = decode_discovery_packet(&udp_buf[..n]).unwrap().unwrap();
    assert!(matches!(decoded.packet, DiscoveryPacket::Ping { .. }));
}

#[test]
fn tokio_latency_priority_and_timers() {
    let ka = Random.generate().unwrap();
    let kb = Random.generate().unwrap();
    let id_b = *kb.public();

    let (svc_a, cfx_a, _hsb_a, _pk_a, _addr_a) = start_node(ka, 50, false, true);
    let (svc_b, cfx_b, _hsb_b, _pk_b, addr_b) = start_node(kb, 51, false, true);

    svc_a.add_peer(entry(id_b, addr_b)).unwrap();
    svc_b.start();
    svc_a.start();

    wait_until(Duration::from_secs(5), "latency test nodes connected", || {
        cfx_a.connected_events().len() == 1
            && cfx_b.connected_events().len() == 1
    });

    // Test repeating timer & dispatch_work.
    svc_a
        .with_context(cfx_a.clone(), PROTO_CFX, |ctx| {
            ctx.register_timer(99, Duration::from_millis(50)).unwrap();
            ctx.dispatch_work(7);
        })
        .unwrap();

    wait_until(Duration::from_secs(3), "repeating timer and work fired", || {
        cfx_a.timeout_count() >= 2 && cfx_a.work_events() == vec![7]
    });

    // Test add_latency delays delivery.
    svc_a.add_latency(id_b, 200.0).unwrap();
    let sent_at = Instant::now();
    let delayed = tagged_msg(9, b"delayed-msg");
    svc_a
        .with_context(cfx_a.clone(), PROTO_CFX, |ctx| {
            ctx.send(
                &id_b,
                None,
                delayed.clone(),
                ProtocolVersion(1),
                ProtocolVersion(2),
                SendQueuePriority::Normal,
            )
            .unwrap();
        })
        .unwrap();

    wait_until(Duration::from_secs(5), "delayed message arrived", || {
        cfx_b.messages().len() == 1
    });
    let elapsed = cfx_b.messages()[0].received_at.duration_since(sent_at);
    assert!(
        elapsed >= Duration::from_millis(180),
        "expected delay >= 180ms, got {:?}",
        elapsed
    );

    // Test High priority delivery succeeds alongside Normal frames.
    svc_a.add_latency(id_b, 0.0).unwrap();
    svc_a
        .with_context(cfx_a.clone(), PROTO_CFX, |ctx| {
            for i in 0..5u8 {
                ctx.send(
                    &id_b,
                    None,
                    tagged_msg(i, b"normal"),
                    ProtocolVersion(1),
                    ProtocolVersion(2),
                    SendQueuePriority::Normal,
                )
                .unwrap();
            }
            ctx.send(
                &id_b,
                None,
                tagged_msg(99, b"high"),
                ProtocolVersion(1),
                ProtocolVersion(2),
                SendQueuePriority::High,
            )
            .unwrap();
        })
        .unwrap();
    wait_until(Duration::from_secs(5), "high+normal batch arrived", || {
        cfx_b.messages().len() == 7
    });
}

#[test]
fn tokio_disconnect_reputation_and_drop_peer() {
    let ka = Random.generate().unwrap();
    let kb = Random.generate().unwrap();
    let id_a = *ka.public();
    let id_b = *kb.public();

    let (svc_a, cfx_a, _hsb_a, _pk_a, _addr_a) = start_node(ka, 60, false, false);
    let (svc_b, cfx_b, _hsb_b, _pk_b, addr_b) = start_node(kb, 61, false, false);

    svc_a.add_peer(entry(id_b, addr_b)).unwrap();
    svc_b.start();
    svc_a.start();

    wait_until(Duration::from_secs(5), "nodes connected", || {
        cfx_a.connected_events().len() == 1
            && cfx_b.connected_events().len() == 1
    });

    let cur_sid = cfx_a.connected_events()[0].session_id.clone();
    let stale_sid = SessionId::default();

    // Disconnecting with a stale SessionId must NOT affect the active session.
    svc_a
        .with_context(cfx_a.clone(), PROTO_CFX, |ctx| {
            ctx.disconnect_session(&id_b, &stale_sid, None, "stale");
        })
        .unwrap();
    assert_eq!(svc_a.get_peer_info().unwrap().len(), 1);

    // Disconnecting with the current SessionId + Remove blacklists the peer.
    svc_a
        .with_context(cfx_a.clone(), PROTO_CFX, |ctx| {
            ctx.disconnect_session(
                &id_b,
                &cur_sid,
                Some(UpdateNodeOperation::Remove),
                "blacklist",
            );
        })
        .unwrap();

    wait_until(Duration::from_secs(5), "disconnected once on both sides", || {
        cfx_a.disconnected_nodes() == vec![id_b]
            && cfx_b.disconnected_nodes() == vec![id_a]
    });
    assert!(svc_a.get_peer_info().unwrap().is_empty());

    // Blacklisted peer should remain absent from active peers after housekeeping ticks.
    std::thread::sleep(Duration::from_millis(250));
    assert!(svc_a.get_peer_info().unwrap().is_empty());

    // Test drop_peer API on a fresh pair.
    let kc = Random.generate().unwrap();
    let kd = Random.generate().unwrap();
    let id_d = *kd.public();
    let (svc_c, cfx_c, _hsb_c, _pk_c, _addr_c) = start_node(kc, 62, false, false);
    let (svc_d, cfx_d, _hsb_d, _pk_d, addr_d) = start_node(kd, 63, false, false);

    let d_entry = entry(id_d, addr_d);
    svc_c.add_peer(d_entry.clone()).unwrap();
    svc_d.start();
    svc_c.start();

    wait_until(Duration::from_secs(5), "c & d connected", || {
        cfx_c.connected_events().len() == 1
            && cfx_d.connected_events().len() == 1
    });

    svc_c.drop_peer(d_entry).unwrap();
    wait_until(Duration::from_secs(5), "c & d disconnected on drop_peer", || {
        cfx_c.disconnected_nodes().len() == 1
            && cfx_d.disconnected_nodes().len() == 1
    });
    assert_eq!(cfx_c.disconnected_nodes(), vec![id_d]);

    // Verify `disconnect_node` reports whether a live session was actually disconnected.
    let unknown_id = *Random.generate().unwrap().public();
    assert!(
        !svc_c.disconnect_node(&unknown_id, None),
        "disconnect_node must return false for unknown peer"
    );
    let ke = Random.generate().unwrap();
    let kf = Random.generate().unwrap();
    let id_f = *kf.public();
    let (svc_e, cfx_e, _hsb_e, _pk_e, _addr_e) = start_node(ke, 64, false, false);
    let (svc_f, cfx_f, _hsb_f, _pk_f, addr_f) = start_node(kf, 65, false, false);
    svc_e.add_peer(entry(id_f, addr_f)).unwrap();
    svc_f.start();
    svc_e.start();
    wait_until(Duration::from_secs(5), "e & f connected", || {
        cfx_e.connected_events().len() == 1
            && cfx_f.connected_events().len() == 1
    });
    assert!(
        svc_e.disconnect_node(&id_f, Some(UpdateNodeOperation::Remove)),
        "disconnect_node must return true for connected peer"
    );
    assert!(
        !svc_e.disconnect_node(&id_f, None),
        "disconnect_node must return false for already-disconnected peer"
    );
}

#[test]
fn tokio_oversized_packet_rejected_without_disconnect() {
    let ka = Random.generate().unwrap();
    let kb = Random.generate().unwrap();
    let id_b = *kb.public();

    let (svc_a, cfx_a, _hsb_a, _pk_a, _addr_a) = start_node(ka, 70, false, true);
    let (svc_b, cfx_b, _hsb_b, _pk_b, addr_b) = start_node(kb, 71, false, true);

    svc_a.add_peer(entry(id_b, addr_b)).unwrap();
    svc_b.start();
    svc_a.start();

    wait_until(Duration::from_secs(5), "nodes connected", || {
        cfx_a.connected_events().len() == 1
            && cfx_b.connected_events().len() == 1
    });

    // MAX_DATA_LEN payload becomes > MAX_DATA_LEN once the SessionPacket header
    // is prepended by `SessionPacket::assemble`.
    let oversized = vec![0xabu8; network::wire::frame::MAX_DATA_LEN];

    // Immediate path (no latency configured).
    svc_a
        .with_context(cfx_a.clone(), PROTO_CFX, |ctx| {
            let err = ctx
                .send(
                    &id_b,
                    None,
                    oversized.clone(),
                    ProtocolVersion(1),
                    ProtocolVersion(2),
                    SendQueuePriority::Normal,
                )
                .unwrap_err();
            assert!(
                matches!(err, network::Error::OversizedPacket),
                "expected OversizedPacket on immediate send, got {err:?}"
            );
        })
        .unwrap();

    // Delayed path (test-mode latency configured).
    svc_a.add_latency(id_b, 50.0).unwrap();
    svc_a
        .with_context(cfx_a.clone(), PROTO_CFX, |ctx| {
            let err = ctx
                .send(
                    &id_b,
                    None,
                    oversized.clone(),
                    ProtocolVersion(1),
                    ProtocolVersion(2),
                    SendQueuePriority::Normal,
                )
                .unwrap_err();
            assert!(
                matches!(err, network::Error::OversizedPacket),
                "expected OversizedPacket on delayed send, got {err:?}"
            );
        })
        .unwrap();

    // Reset latency and confirm the session is still alive and usable.
    svc_a.add_latency(id_b, 0.0).unwrap();
    let valid_msg = tagged_msg(42, b"still-alive");
    svc_a
        .with_context(cfx_a.clone(), PROTO_CFX, |ctx| {
            ctx.send(
                &id_b,
                None,
                valid_msg.clone(),
                ProtocolVersion(1),
                ProtocolVersion(2),
                SendQueuePriority::Normal,
            )
            .unwrap();
        })
        .unwrap();

    wait_until(Duration::from_secs(5), "valid message received", || {
        cfx_b.messages().len() == 1
    });
    assert_eq!(cfx_b.messages()[0].data, valid_msg);
    assert!(cfx_a.disconnected_nodes().is_empty());
    assert!(cfx_b.disconnected_nodes().is_empty());
}

#[derive(Default)]
struct OrderedLifecycleState {
    events: Vec<(&'static str, SessionId)>,
    messages: Vec<Vec<u8>>,
}

struct OrderedLifecycleHandler {
    state: Mutex<OrderedLifecycleState>,
}

impl OrderedLifecycleHandler {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(OrderedLifecycleState::default()),
        })
    }

    fn events(&self) -> Vec<(&'static str, SessionId)> {
        self.state.lock().events.clone()
    }

    fn messages(&self) -> Vec<Vec<u8>> {
        self.state.lock().messages.clone()
    }
}

impl NetworkProtocolHandler for OrderedLifecycleHandler {
    fn minimum_supported_version(&self) -> ProtocolVersion {
        ProtocolVersion(1)
    }

    fn initialize(&self, _io: &dyn NetworkContext) {}

    fn on_message(
        &self, _io: &dyn NetworkContext, _node_id: &NodeId, data: &[u8],
    ) {
        self.state.lock().messages.push(data.to_vec());
    }

    fn on_peer_connected(
        &self, io: &dyn NetworkContext, node_id: &NodeId,
        _peer_protocol_version: ProtocolVersion,
        _pos_public_key: Option<(ConsensusPublicKey, ConsensusVRFPublicKey)>,
    ) {
        let sid = io.session_id().cloned().expect("session_id must be set");
        assert!(io.is_current_session(node_id));
        self.state.lock().events.push(("connected", sid));
    }

    fn on_peer_disconnected(&self, io: &dyn NetworkContext, _node_id: &NodeId) {
        // Widen the race window so any missing serialization between old
        // disconnect and replacement connect would reliably invert ordering.
        std::thread::sleep(Duration::from_millis(40));
        let sid = io.session_id().cloned().expect("session_id must be set");
        self.state.lock().events.push(("disconnected", sid));
    }

    fn on_timeout(&self, _io: &dyn NetworkContext, _timer: TimerToken) {}

    fn send_local_message(&self, _io: &dyn NetworkContext, _message: Vec<u8>) {}

    fn on_work_dispatch(
        &self, _io: &dyn NetworkContext, _work_type: HandlerWorkType,
    ) {
    }
}

fn connect_raw_inbound(
    addr_node: SocketAddr, id_node: NodeId, k_client: &KeyPair,
    pk_client: &(ConsensusPublicKey, ConsensusVRFPublicKey),
) -> TcpStream {
    let mut stream = TcpStream::connect(addr_node).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    stream.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    let codec = ConfluxFrameCodec::default();
    let mut read_buf = bytes::BytesMut::new();

    let remote_id = raw_handshake(
        &mut stream,
        &mut read_buf,
        &codec,
        HandshakeRole::Outbound { remote_id: id_node },
        k_client,
    );
    assert_eq!(remote_id, id_node);

    let hello = HelloMessage {
        network_id: 1029,
        protocols: vec![ProtocolInfo {
            protocol: PROTO_CFX,
            version: ProtocolVersion(2),
        }],
        public_endpoint: NodeEndpoint {
            address: stream.local_addr().unwrap(),
            udp_port: stream.local_addr().unwrap().port(),
        },
        pos_public_key: Some(pk_client.clone()),
    };
    write_raw_frame(
        &mut stream,
        &codec,
        SessionPacket::assemble(
            PACKET_HELLO,
            PACKET_HEADER_VERSION,
            None,
            hello.encode(),
        ),
    );

    let hello_frame = read_raw_frame(&mut stream, &mut read_buf, &codec);
    let hello_pkt = SessionPacket::parse(hello_frame.freeze()).unwrap();
    assert_eq!(hello_pkt.id, PACKET_HELLO);
    stream
}

#[test]
fn tokio_session_replacement_preserves_disconnect_before_connect_order() {
    let k_node = Random.generate().unwrap();
    let id_node = *k_node.public();
    let k_client = Random.generate().unwrap();
    let pk_client = pos_keys(81);

    let port = free_tcp_udp_port();
    let cfg = make_config(&k_node, port, false, false);
    let mut svc = NetworkService::new(cfg);
    svc.initialize(pos_keys(80)).unwrap();
    let handler = OrderedLifecycleHandler::new();
    svc.register_protocol(handler.clone(), PROTO_CFX, ProtocolVersion(2))
        .unwrap();
    let addr_node = svc.local_addr().unwrap();
    svc.start();

    let mut held_streams = Vec::new();
    held_streams.push(connect_raw_inbound(
        addr_node, id_node, &k_client, &pk_client,
    ));
    wait_until(Duration::from_secs(5), "initial session connected", || {
        handler.events().len() == 1
    });

    // Replace the active session 3 times while keeping old TCP streams open,
    // forcing `IngressAdmission::ReplaceActive` on the node.
    for round in 1..=3usize {
        held_streams.push(connect_raw_inbound(
            addr_node, id_node, &k_client, &pk_client,
        ));
        let expected_len = 1 + round * 2;
        wait_until(
            Duration::from_secs(5),
            "replacement disconnect+connect observed",
            || handler.events().len() == expected_len,
        );
    }

    let events = handler.events();
    assert_eq!(events.len(), 7);
    assert_eq!(events[0].0, "connected");
    let mut seen_sids = vec![events[0].1.clone()];
    for pair in events[1..].chunks_exact(2) {
        assert_eq!(pair[0].0, "disconnected", "events={events:?}");
        assert_eq!(
            pair[0].1,
            *seen_sids.last().unwrap(),
            "disconnect must match the previously connected session: events={events:?}"
        );
        assert_eq!(pair[1].0, "connected", "events={events:?}");
        assert!(
            !seen_sids.contains(&pair[1].1),
            "replacement must have a fresh SessionId"
        );
        seen_sids.push(pair[1].1.clone());
    }

    // Verify the final surviving connection can still deliver messages.
    let codec = ConfluxFrameCodec::default();
    let payload = tagged_msg(7, b"after-replacements");
    write_raw_frame(
        held_streams.last_mut().unwrap(),
        &codec,
        SessionPacket::assemble(
            PACKET_USER,
            PACKET_HEADER_VERSION,
            Some(PROTO_CFX),
            payload.clone(),
        ),
    );
    wait_until(Duration::from_secs(5), "final message received", || {
        handler.messages().len() == 1
    });
    assert_eq!(handler.messages()[0], payload);
}

#[test]
fn ephemeral_udp_port_zero_and_graceful_disconnect_on_drop() {
    let k_node = Random.generate().unwrap();
    let k_peer = Random.generate().unwrap();
    let id_node = *k_node.public();
    let pk_peer = pos_keys(91);

    let mut cfg = make_config(&k_node, 0, false, false);
    cfg.udp_port = Some(0);
    cfg.public_address = None;

    let mut svc = NetworkService::new(cfg);
    svc.initialize(pos_keys(90)).unwrap();
    let handler = OrderedLifecycleHandler::new();
    svc.register_protocol(handler.clone(), PROTO_CFX, ProtocolVersion(2))
        .unwrap();
    let addr_node = svc.local_addr().unwrap();
    svc.start();

    // Verify connecting peer succeeds and advertised HELLO UDP port is non-zero.
    let mut stream = TcpStream::connect(addr_node).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    stream.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    let codec = ConfluxFrameCodec::default();
    let mut read_buf = bytes::BytesMut::new();
    let remote_id = raw_handshake(
        &mut stream,
        &mut read_buf,
        &codec,
        HandshakeRole::Outbound { remote_id: id_node },
        &k_peer,
    );
    assert_eq!(remote_id, id_node);
    let hello = HelloMessage {
        network_id: 1029,
        protocols: vec![ProtocolInfo {
            protocol: PROTO_CFX,
            version: ProtocolVersion(2),
        }],
        public_endpoint: NodeEndpoint {
            address: stream.local_addr().unwrap(),
            udp_port: stream.local_addr().unwrap().port(),
        },
        pos_public_key: Some(pk_peer),
    };
    write_raw_frame(
        &mut stream,
        &codec,
        SessionPacket::assemble(
            PACKET_HELLO,
            PACKET_HEADER_VERSION,
            None,
            hello.encode(),
        ),
    );
    let hello_frame = read_raw_frame(&mut stream, &mut read_buf, &codec);
    let hello_pkt = SessionPacket::parse(hello_frame.freeze()).unwrap();
    assert_eq!(hello_pkt.id, PACKET_HELLO);
    let remote_hello = HelloMessage::decode(&hello_pkt.data, 1029).unwrap();
    assert_ne!(
        remote_hello.public_endpoint.udp_port, 0,
        "HELLO must advertise bound ephemeral UDP port instead of 0"
    );

    wait_until(Duration::from_secs(5), "ephemeral udp peer connected", || {
        handler.events().len() == 1
    });
    assert_eq!(handler.events()[0].0, "connected");

    // Dropping the live NetworkService must trigger graceful teardown and
    // deliver `on_peer_disconnected` to the handler that saw `connected`.
    drop(svc);
    let events = handler.events();
    assert_eq!(
        events.len(),
        2,
        "expected connected + disconnected on drop, got {events:?}"
    );
    assert_eq!(events[1].0, "disconnected");
    assert_eq!(events[1].1, events[0].1);
}
