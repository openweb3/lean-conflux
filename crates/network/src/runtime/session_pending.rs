// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{
    node_table::{NodeEndpoint, NodeEntry, NodeId},
    runtime::{
        nat::NAT_MAPPING_TIMEOUT, session_manager::PendingProgress,
        session_router::MeteredStream, swarm::SwarmEvent, TokioSharedState,
    },
    wire::{
        frame::{
            read_frame_with_progress, write_frame, write_frame_with_progress,
            ConfluxFrameCodec, DATA_LEN_BYTES,
        },
        handshake::{
            run_handshake, run_handshake_inbound_with_test_mode,
            HandshakeRole, AUTH_PACKET_SIZE, HANDSHAKE_TIMEOUT,
        },
        hello::{HelloMessage, HelloValidationError},
        packet::{SessionPacket, PACKET_HEADER_VERSION, PACKET_HELLO, PACKET_DISCONNECT},
    },
    DisconnectReason, Error, ProtocolInfo, UpdateNodeOperation,
};
use bytes::BytesMut;
use diem_types::validator_config::{ConsensusPublicKey, ConsensusVRFPublicKey};
use log::{debug, trace, warn};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    net::TcpStream,
    sync::{mpsc, watch},
};

pub const HELLO_TIMEOUT: Duration = Duration::from_secs(15);
/// Upper bound on a framed HELLO/pre-session DISCONNECT payload (covers up to
/// `MAX_PEER_PROTOCOLS_IN_HELLO`, endpoint, optional PoS keys, and extensions).
pub const MAX_HELLO_FRAME_SIZE: usize = 16 * 1024;

pub struct PendingReadyInfo {
    pub conn_id: usize,
    pub stream: TcpStream,
    pub read_buf: BytesMut,
    pub remote_id: NodeId,
    pub remote_addr: SocketAddr,
    pub originated: bool,
    pub peer_protocols: Vec<ProtocolInfo>,
    pub peer_header_version: u8,
    pub node_entry: NodeEntry,
    pub pos_public_key: Option<(ConsensusPublicKey, ConsensusVRFPublicKey)>,
}

pub async fn run_pending_outbound(
    conn_id: usize, remote_id: NodeId, remote_addr: SocketAddr,
    shared: Arc<TokioSharedState>, swarm_tx: mpsc::UnboundedSender<SwarmEvent>,
    mut cancel_rx: watch::Receiver<bool>, progress: Arc<PendingProgress>,
) {
    let result = tokio::select! {
        biased;
        _ = wait_cancelled(&mut cancel_rx) => {
            let _ = swarm_tx.send(SwarmEvent::PendingFailed {
                conn_id,
                remote_id: Some(remote_id),
                originated: true,
                op: None,
            });
            return;
        }
        res = pending_outbound_inner(conn_id, remote_id, remote_addr, &shared, &progress) => res,
    };

    match result {
        Ok(info) => {
            let _ = swarm_tx.send(SwarmEvent::PendingReady(info));
        }
        Err((err, op)) => {
            debug!(
                "Outbound pending session failed: addr={:?}, id={:?}, err={:?}",
                remote_addr, remote_id, err
            );
            let _ = swarm_tx.send(SwarmEvent::PendingFailed {
                conn_id,
                remote_id: Some(remote_id),
                originated: true,
                op,
            });
        }
    }
}

pub async fn run_pending_inbound(
    conn_id: usize, stream: TcpStream, remote_addr: SocketAddr,
    shared: Arc<TokioSharedState>, swarm_tx: mpsc::UnboundedSender<SwarmEvent>,
    mut cancel_rx: watch::Receiver<bool>, progress: Arc<PendingProgress>,
) {
    let mut observed_id: Option<NodeId> = None;
    let result = tokio::select! {
        biased;
        _ = wait_cancelled(&mut cancel_rx) => {
            let _ = swarm_tx.send(SwarmEvent::PendingFailed {
                conn_id,
                remote_id: observed_id.or_else(|| progress.remote_id()),
                originated: false,
                op: None,
            });
            return;
        }
        res = pending_inbound_inner(conn_id, stream, remote_addr, &shared, &mut observed_id, &progress) => res,
    };

    match result {
        Ok(info) => {
            let _ = swarm_tx.send(SwarmEvent::PendingReady(info));
        }
        Err((err, op)) => {
            let remote_id = observed_id.or_else(|| progress.remote_id());
            debug!(
                "Inbound pending session failed: addr={:?}, id={:?}, err={:?}",
                remote_addr, remote_id, err
            );
            let _ = swarm_tx.send(SwarmEvent::PendingFailed {
                conn_id,
                remote_id,
                originated: false,
                op,
            });
        }
    }
}

async fn wait_cancelled(cancel_rx: &mut watch::Receiver<bool>) {
    while !*cancel_rx.borrow() {
        if cancel_rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

struct ProgressStream<'a, S> {
    inner: S,
    progress: &'a PendingProgress,
}

impl<'a, S> ProgressStream<'a, S> {
    fn new(inner: S, progress: &'a PendingProgress) -> Self {
        Self { inner, progress }
    }

    fn into_inner(self) -> S { self.inner }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead
    for ProgressStream<'_, S>
{
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>, buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let poll = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = &poll {
            if buf.filled().len() > before {
                self.progress.record_read();
            }
        }
        poll
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite
    for ProgressStream<'_, S>
{
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>, buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let poll = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = &poll {
            if *n > 0 {
                self.progress.record_write();
            }
        }
        poll
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>, bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let poll =
            std::pin::Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        if let std::task::Poll::Ready(Ok(n)) = &poll {
            if *n > 0 {
                self.progress.record_write();
            }
        }
        poll
    }

    fn is_write_vectored(&self) -> bool { self.inner.is_write_vectored() }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn pending_outbound_inner(
    conn_id: usize, remote_id: NodeId, remote_addr: SocketAddr,
    shared: &TokioSharedState, progress: &PendingProgress,
) -> Result<PendingReadyInfo, (Error, Option<UpdateNodeOperation>)> {
    let stream =
        match tokio::time::timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(remote_addr))
            .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                return Err((Error::Io(e), Some(UpdateNodeOperation::Failure)));
            }
            Err(_) => {
                return Err((
                    Error::Msg("connect timeout".into()),
                    Some(UpdateNodeOperation::Failure),
                ));
            }
        };
    let _ = stream.set_nodelay(true);
    let mut stream = ProgressStream::new(MeteredStream::new(stream), progress);

    let handshake_codec = ConfluxFrameCodec::new(
        DATA_LEN_BYTES,
        Some(DATA_LEN_BYTES + AUTH_PACKET_SIZE),
    );
    let mut read_buf = BytesMut::new();
    // Outbound connections default to ECIES AUTH so `test_mode` nodes remain
    // compatible with normal inbound peers (both normal and `test_mode`
    // inbound nodes accept ECIES AUTH).
    let handshaked_id = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        run_handshake(
            &mut stream,
            &mut read_buf,
            &handshake_codec,
            HandshakeRole::Outbound { remote_id },
            *shared.keys.public(),
            shared.keys.secret(),
        ),
    )
    .await
    .map_err(|_| (Error::Msg("handshake timeout".into()), Some(UpdateNodeOperation::Failure)))?
    .map_err(|e| (e, Some(UpdateNodeOperation::Failure)))?;

    let stream = stream.into_inner();
    let hello_codec = ConfluxFrameCodec::new(
        DATA_LEN_BYTES,
        Some(DATA_LEN_BYTES + MAX_HELLO_FRAME_SIZE),
    );
    complete_hello_exchange(
        conn_id,
        stream,
        read_buf,
        hello_codec,
        handshaked_id,
        remote_addr,
        true,
        shared,
        progress,
    )
    .await
}

async fn pending_inbound_inner(
    conn_id: usize, stream: TcpStream, remote_addr: SocketAddr,
    shared: &TokioSharedState, observed_id: &mut Option<NodeId>,
    progress: &PendingProgress,
) -> Result<PendingReadyInfo, (Error, Option<UpdateNodeOperation>)> {
    let _ = stream.set_nodelay(true);
    let handshake_codec = ConfluxFrameCodec::new(
        DATA_LEN_BYTES,
        Some(DATA_LEN_BYTES + AUTH_PACKET_SIZE),
    );
    let mut read_buf = BytesMut::new();
    let (allow_test_bypass, local_socket_addr) = match stream.local_addr() {
        Ok(addr) => (shared.config.test_mode, addr),
        Err(_) => (false, shared.local_address),
    };
    let mut stream = ProgressStream::new(MeteredStream::new(stream), progress);

    let remote_id = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        run_handshake_inbound_with_test_mode(
            &mut stream,
            &mut read_buf,
            &handshake_codec,
            *shared.keys.public(),
            shared.keys.secret(),
            allow_test_bypass,
            local_socket_addr,
            remote_addr,
        ),
    )
    .await
    .map_err(|_| (Error::Msg("handshake timeout".into()), Some(UpdateNodeOperation::Failure)))?
    .map_err(|e| (e, Some(UpdateNodeOperation::Failure)))?;

    let mut stream = stream.into_inner();
    *observed_id = Some(remote_id);
    progress.set_remote_id(remote_id);

    let hello_codec = ConfluxFrameCodec::new(
        DATA_LEN_BYTES,
        Some(DATA_LEN_BYTES + MAX_HELLO_FRAME_SIZE),
    );
    if shared.node_db.write().evaluate_blacklisted(&remote_id) {
        let disc = SessionPacket::encode_disconnect(
            &DisconnectReason::Blacklisted,
            PACKET_HEADER_VERSION,
        );
        let _ = write_frame(&mut stream, &hello_codec, disc).await;
        return Err((Error::Disconnect(DisconnectReason::Blacklisted), None));
    }

    complete_hello_exchange(
        conn_id,
        stream,
        read_buf,
        hello_codec,
        remote_id,
        remote_addr,
        false,
        shared,
        progress,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn complete_hello_exchange(
    conn_id: usize, mut stream: MeteredStream<TcpStream>,
    mut read_buf: BytesMut, codec: ConfluxFrameCodec, remote_id: NodeId,
    remote_addr: SocketAddr, originated: bool, shared: &TokioSharedState,
    progress: &PendingProgress,
) -> Result<PendingReadyInfo, (Error, Option<UpdateNodeOperation>)> {
    let mut nat_ready = shared.nat_ready.clone();
    if !*nat_ready.borrow() {
        let mut shutdown_rx = shared.shutdown_rx.clone();
        let nat_res = tokio::time::timeout(NAT_MAPPING_TIMEOUT, async {
            loop {
                if *nat_ready.borrow() || *shutdown_rx.borrow() {
                    break;
                }
                tokio::select! {
                    biased;
                    res = shutdown_rx.changed() => {
                        if res.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    res = nat_ready.changed() => {
                        if res.is_err() || *nat_ready.borrow() {
                            break;
                        }
                    }
                }
            }
        })
        .await;
        if nat_res.is_err() {
            warn!(
                "NAT discovery did not finish within {:?} before HELLO to {:?}; advertising fallback endpoint",
                NAT_MAPPING_TIMEOUT, remote_addr
            );
        }
    }
    let hello_deadline = tokio::time::Instant::now() + HELLO_TIMEOUT;
    let public_endpoint: NodeEndpoint = shared.public_endpoint.read().clone();
    let (advertised_protocols, min_versions) = {
        let protocols = shared.protocols.read();
        let min_versions = shared.minimum_peer_protocol_version.read();
        (protocols.clone(), min_versions.clone())
    };
    let hello = HelloMessage {
        network_id: shared.network_id,
        protocols: advertised_protocols,
        public_endpoint,
        pos_public_key: shared.pos_public_key.clone(),
    };
    let hello_frame = SessionPacket::assemble(
        PACKET_HELLO,
        PACKET_HEADER_VERSION,
        None,
        hello.encode(),
    )
    .map_err(|e| (e, Some(UpdateNodeOperation::Failure)))?;
    tokio::time::timeout_at(
        hello_deadline,
        write_frame_with_progress(&mut stream, &codec, hello_frame, |_| {
            progress.record_write();
        }),
    )
    .await
    .map_err(|_| (Error::Msg("hello timeout".into()), Some(UpdateNodeOperation::Failure)))?
    .map_err(|e| (e, Some(UpdateNodeOperation::Failure)))?;

    let raw_frame = tokio::time::timeout_at(
        hello_deadline,
        read_frame_with_progress(&mut stream, &mut read_buf, &codec, |_| {
            progress.record_read();
        }),
    )
    .await
    .map_err(|_| (Error::Msg("hello timeout".into()), Some(UpdateNodeOperation::Failure)))?
    .map_err(|e| (e, Some(UpdateNodeOperation::Failure)))?
    .ok_or_else(|| (Error::Msg("connection closed before hello".into()), Some(UpdateNodeOperation::Failure)))?;

    let packet = SessionPacket::parse(raw_frame.freeze())
        .map_err(|e| (e, Some(UpdateNodeOperation::Failure)))?;

    match packet.id {
        PACKET_HELLO => {
            trace!(
                "Received HELLO from {:?} ({:?}), originated={}",
                remote_id,
                remote_addr,
                originated
            );
            let peer_hello =
                match HelloMessage::decode(&packet.data, shared.network_id) {
                    Ok(h) => h,
                    Err(HelloValidationError::Disconnect(reason)) => {
                        send_disconnect_best_effort(&mut stream, &codec, &reason)
                            .await;
                        return Err((
                            Error::Disconnect(reason),
                            Some(UpdateNodeOperation::Failure),
                        ));
                    }
                    Err(HelloValidationError::Protocol(e)) => {
                        return Err((e, Some(UpdateNodeOperation::Failure)));
                    }
                };

            let peer_protocols = match peer_hello.intersect_protocols(&min_versions) {
                Ok(caps) => caps,
                Err(reason) => {
                    send_disconnect_best_effort(&mut stream, &codec, &reason)
                        .await;
                    return Err((
                        Error::Disconnect(reason),
                        Some(UpdateNodeOperation::Failure),
                    ));
                }
            };

            let node_entry = match peer_hello.validate_endpoint(
                remote_addr.ip(),
                remote_id,
                shared.keys.public(),
                &shared.config.ip_filter,
            ) {
                Ok(entry) => entry,
                Err(reason) => {
                    send_disconnect_best_effort(&mut stream, &codec, &reason)
                        .await;
                    return Err((
                        Error::Disconnect(reason),
                        Some(UpdateNodeOperation::Failure),
                    ));
                }
            };

            Ok(PendingReadyInfo {
                conn_id,
                stream: stream.into_inner(),
                read_buf,
                remote_id,
                remote_addr,
                originated,
                peer_protocols,
                peer_header_version: packet.header_version,
                node_entry,
                pos_public_key: peer_hello.pos_public_key,
            })
        }
        PACKET_DISCONNECT => {
            let reason = SessionPacket::decode_disconnect(&packet.data)
                .unwrap_or(DisconnectReason::Unknown);
            debug!(
                "Received DISCONNECT before HELLO from {:?}: {}",
                remote_id, reason
            );
            Err((
                Error::Disconnect(reason),
                Some(UpdateNodeOperation::Failure),
            ))
        }
        _ => Err((Error::BadProtocol, Some(UpdateNodeOperation::Failure))),
    }
}

pub async fn send_disconnect_best_effort<S>(
    stream: &mut S, codec: &ConfluxFrameCodec, reason: &DisconnectReason,
) where S: tokio::io::AsyncWrite + Unpin {
    let disc =
        SessionPacket::encode_disconnect(reason, PACKET_HEADER_VERSION);
    let _ = tokio::time::timeout(
        Duration::from_millis(500),
        write_frame(stream, codec, disc),
    )
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_codec_rejects_oversized_frame_at_header() {
        let hello_codec = ConfluxFrameCodec::new(
            DATA_LEN_BYTES,
            Some(DATA_LEN_BYTES + MAX_HELLO_FRAME_SIZE),
        );
        assert_eq!(hello_codec.max_data_len(), MAX_HELLO_FRAME_SIZE);
        let mut hdr = ((MAX_HELLO_FRAME_SIZE + 1) as u32).to_le_bytes();
        assert!(matches!(
            hello_codec.peek_frame_len(&hdr[..DATA_LEN_BYTES]),
            Err(Error::OversizedPacket)
        ));
        hdr = (MAX_HELLO_FRAME_SIZE as u32).to_le_bytes();
        assert_eq!(
            hello_codec.peek_frame_len(&hdr[..DATA_LEN_BYTES]).unwrap(),
            Some(MAX_HELLO_FRAME_SIZE)
        );
    }

    #[tokio::test]
    async fn inbound_pending_publishes_remote_id_before_hello() {
        use crate::{
            node_database::NodeDatabase,
            node_table::NodeEndpoint,
            runtime::{
                nat::resolve_initial_public_endpoint,
                session_manager::PendingProgress,
                session_router::SessionRouter,
                TokioSharedState,
            },
            DiscoveryConfiguration, NetworkConfiguration,
        };
        use cfxkey::{Generator, Random};
        use std::collections::{HashMap, HashSet};
        use std::sync::atomic::AtomicU64;
        use tokio::sync::{mpsc, watch};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_keys = Random.generate().unwrap();
        let client_id = *client_keys.public();
        let server_keys = Random.generate().unwrap();
        let server_id = *server_keys.public();

        let cfg = NetworkConfiguration::new_with_port(
            1,
            addr.port(),
            DiscoveryConfiguration::default(),
        );
        let local_ep = NodeEndpoint {
            address: addr,
            udp_port: addr.port(),
        };
        let pub_ep = resolve_initial_public_endpoint(&cfg, &local_ep);
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let (swarm_tx, _swarm_rx) = mpsc::unbounded_channel();
        let (_nat_tx, nat_ready) = watch::channel(true);
        let shared = Arc::new(TokioSharedState {
            network_id: 1,
            keys: server_keys,
            config: cfg,
            local_address: addr,
            public_endpoint: Arc::new(parking_lot::RwLock::new(pub_ep)),
            protocols: parking_lot::RwLock::new(vec![]),
            minimum_peer_protocol_version: parking_lot::RwLock::new(vec![]),
            handlers: parking_lot::RwLock::new(HashMap::new()),
            handler_regs: parking_lot::RwLock::new(HashMap::new()),
            next_handler_reg_id: AtomicU64::new(1),
            router: SessionRouter::new(),
            node_db: Arc::new(parking_lot::RwLock::new(
                NodeDatabase::new(None, 0),
            )),
            reserved_nodes: parking_lot::RwLock::new(HashSet::new()),
            pos_public_key: None,
            delay: None,
            swarm_tx,
            dispatch: std::sync::OnceLock::new(),
            rt_handle: tokio::runtime::Handle::current(),
            shutdown_rx,
            nat_ready,
            receive_byte_budget: Arc::new(tokio::sync::Semaphore::new(crate::runtime::session_active::AGGREGATE_RECEIVE_BYTE_BUDGET)),
        });

        let client_task = tokio::spawn(async move {
            let mut client = TcpStream::connect(addr).await.unwrap();
            let mut read_buf = BytesMut::new();
            let codec = ConfluxFrameCodec::new(
                DATA_LEN_BYTES,
                Some(DATA_LEN_BYTES + AUTH_PACKET_SIZE),
            );
            let _ = run_handshake(
                &mut client,
                &mut read_buf,
                &codec,
                HandshakeRole::Outbound {
                    remote_id: server_id,
                },
                *client_keys.public(),
                client_keys.secret(),
            )
            .await
            .unwrap();
            // Hold the socket open without sending HELLO.
            tokio::time::sleep(Duration::from_millis(500)).await;
        });

        let (server_stream, peer_addr) = listener.accept().await.unwrap();
        let progress = Arc::new(PendingProgress::default());
        let progress_task = progress.clone();
        let _task = tokio::spawn(async move {
            let mut observed_id = None;
            let _ = pending_inbound_inner(
                1,
                server_stream,
                peer_addr,
                &shared,
                &mut observed_id,
                &progress_task,
            )
            .await;
        });

        tokio::time::timeout(Duration::from_secs(1), async {
            while progress.remote_id().is_none() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("inbound pending must publish authenticated NodeId before HELLO");
        assert_eq!(progress.remote_id(), Some(client_id));
        client_task.abort();
    }

    #[tokio::test]
    async fn pending_inbound_cancellation_falls_back_to_progress_remote_id() {
        use crate::{
            node_database::NodeDatabase,
            runtime::{
                nat::resolve_initial_public_endpoint,
                session_router::SessionRouter,
            },
            NetworkConfiguration,
        };
        use cfxkey::{Generator, Random};
        use std::{
            collections::{HashMap, HashSet},
            sync::atomic::AtomicU64,
        };

        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_fut = TcpStream::connect(addr);
        let accept_fut = listener.accept();
        let (c_res, a_res) = tokio::join!(client_fut, accept_fut);
        let _client = c_res.unwrap();
        let (server_stream, peer_addr) = a_res.unwrap();

        let cfg = NetworkConfiguration::new_with_port(
            1,
            0,
            crate::DiscoveryConfiguration::default(),
        );
        let local_ep = NodeEndpoint {
            address: addr,
            udp_port: 32323,
        };
        let pub_ep = resolve_initial_public_endpoint(&cfg, &local_ep);
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let (swarm_tx, _swarm_rx) = mpsc::unbounded_channel();
        let (_nat_tx, nat_ready) = watch::channel(true);
        let shared = Arc::new(TokioSharedState {
            network_id: 1,
            keys: Random.generate().unwrap(),
            config: cfg,
            local_address: addr,
            public_endpoint: Arc::new(parking_lot::RwLock::new(pub_ep)),
            protocols: parking_lot::RwLock::new(vec![]),
            minimum_peer_protocol_version: parking_lot::RwLock::new(vec![]),
            handlers: parking_lot::RwLock::new(HashMap::new()),
            handler_regs: parking_lot::RwLock::new(HashMap::new()),
            next_handler_reg_id: AtomicU64::new(1),
            router: SessionRouter::new(),
            node_db: Arc::new(parking_lot::RwLock::new(
                NodeDatabase::new(None, 0),
            )),
            reserved_nodes: parking_lot::RwLock::new(HashSet::new()),
            pos_public_key: None,
            delay: None,
            swarm_tx,
            dispatch: std::sync::OnceLock::new(),
            rt_handle: tokio::runtime::Handle::current(),
            shutdown_rx,
            nat_ready,
            receive_byte_budget: Arc::new(tokio::sync::Semaphore::new(crate::runtime::session_active::AGGREGATE_RECEIVE_BYTE_BUDGET)),
        });
        let (event_tx, mut event_rx) = mpsc::unbounded_channel();
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let progress = Arc::new(PendingProgress::default());
        let expected_id = NodeId::from_low_u64_be(4242);
        progress.set_remote_id(expected_id);
        let _ = cancel_tx.send(true);

        run_pending_inbound(
            77,
            server_stream,
            peer_addr,
            shared,
            event_tx,
            cancel_rx,
            progress,
        )
        .await;

        match event_rx.recv().await.unwrap() {
            SwarmEvent::PendingFailed {
                conn_id,
                remote_id,
                originated,
                op,
            } => {
                assert_eq!(conn_id, 77);
                assert_eq!(remote_id, Some(expected_id));
                assert!(!originated);
                assert!(op.is_none());
            }
            _ => panic!("expected PendingFailed"),
        }
    }

    #[tokio::test]
    async fn progress_stream_records_reads_and_writes_independently() {
        use std::sync::atomic::Ordering;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (client, mut server) = tokio::io::duplex(64);
        let progress = PendingProgress::default();
        let mut wrapped = ProgressStream::new(client, &progress);

        assert_eq!(progress.last_read_ms.load(Ordering::Relaxed), 0);
        assert_eq!(progress.last_write_ms.load(Ordering::Relaxed), 0);

        tokio::time::sleep(Duration::from_millis(5)).await;
        wrapped.write_all(b"auth").await.unwrap();
        let write_ms = progress.last_write_ms.load(Ordering::Relaxed);
        assert!(write_ms > 0);
        assert_eq!(progress.last_read_ms.load(Ordering::Relaxed), 0);

        tokio::time::sleep(Duration::from_millis(5)).await;
        server.write_all(b"ack").await.unwrap();
        let mut buf = [0u8; 3];
        wrapped.read_exact(&mut buf).await.unwrap();
        let read_ms = progress.last_read_ms.load(Ordering::Relaxed);
        assert!(read_ms > write_ms);
        assert_eq!(progress.last_write_ms.load(Ordering::Relaxed), write_ms);
    }
}
