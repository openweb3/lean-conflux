// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{
    node_table::NodeId,
    parse_msg_id_leb128_2_bytes_at_most,
    service::{ConnectionDetails, ProtocolVersion, SessionDetails, WriteStatus},
    throttling::ThrottleGuard,
    wire::frame::ConfluxFrameCodec,
    DisconnectReason, Error, PeerInfo, ProtocolId, ProtocolInfo, SessionId,
    ThrottlingReason,
};
use cfx_util_macros::bail;
use lazy_static::lazy_static;
use metrics::{
    register_meter_with_group, Gauge, GaugeUsize, Histogram, Meter, Sample,
};
use parking_lot::RwLock;
use priority_send_queue::SendQueuePriority;
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, watch};

pub(crate) struct MeteredStream<S> {
    inner: S,
    read_meter: Arc<dyn Meter>,
    write_meter: Arc<dyn Meter>,
}

impl<S> MeteredStream<S> {
    pub(crate) fn new(inner: S) -> Self {
        Self {
            inner,
            read_meter: READ_METER.clone(),
            write_meter: WRITE_METER.clone(),
        }
    }

    #[cfg(test)]
    fn with_meters(
        inner: S, read_meter: Arc<dyn Meter>, write_meter: Arc<dyn Meter>,
    ) -> Self {
        Self {
            inner,
            read_meter,
            write_meter,
        }
    }

    pub(crate) fn into_inner(self) -> S { self.inner }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead
    for MeteredStream<S>
{
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let poll = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = &poll {
            let delta = buf.filled().len().saturating_sub(before);
            if delta > 0 {
                self.read_meter.mark(delta);
            }
        }
        poll
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite
    for MeteredStream<S>
{
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>, buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let poll = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = &poll {
            if *n > 0 {
                self.write_meter.mark(*n);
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
                self.write_meter.mark(*n);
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

pub const HIGH_QUEUE_CAPACITY: usize = 4096;
pub const NORMAL_QUEUE_CAPACITY: usize = 8192;
pub const LOW_QUEUE_CAPACITY: usize = 8192;

lazy_static! {
    pub(crate) static ref READ_METER: Arc<dyn Meter> =
        register_meter_with_group("network_system_data", "read");
    pub(crate) static ref WRITE_METER: Arc<dyn Meter> =
        register_meter_with_group("network_system_data", "write");
    pub(crate) static ref SEND_METER: Arc<dyn Meter> =
        register_meter_with_group("network_system_data", "send");
    pub(crate) static ref SEND_LOW_PRIORITY_METER: Arc<dyn Meter> =
        register_meter_with_group("network_system_data", "send_low");
    pub(crate) static ref SEND_NORMAL_PRIORITY_METER: Arc<dyn Meter> =
        register_meter_with_group("network_system_data", "send_normal");
    pub(crate) static ref SEND_HIGH_PRIORITY_METER: Arc<dyn Meter> =
        register_meter_with_group("network_system_data", "send_high");
    pub(crate) static ref HIGH_PACKET_SEND_TO_WRITE_ELAPSED_TIME: Arc<dyn Histogram> =
        Sample::ExpDecay(0.015).register_with_group(
            "network_system_data",
            "high_packet_wait_time",
            1024
        );
    pub(crate) static ref LOW_PACKET_SEND_TO_WRITE_ELAPSED_TIME: Arc<dyn Histogram> =
        Sample::ExpDecay(0.015).register_with_group(
            "network_system_data",
            "low_packet_wait_time",
            1024
        );
    pub(crate) static ref NETWORK_SEND_QUEUE_SIZE: Arc<dyn Gauge<usize>> =
        GaugeUsize::register_with_group(
            "network_system_data",
            "send_queue_size"
        );
}

static TOTAL_SEND_QUEUE_LEN: AtomicUsize = AtomicUsize::new(0);

/// Publish the aggregate send queue depth to the metrics gauge.
/// Called periodically from the single-owner Swarm housekeeping loop so
/// outbound writers never contend on a global mutex for telemetry.
pub(crate) fn publish_send_queue_size_metric() {
    NETWORK_SEND_QUEUE_SIZE
        .update(TOTAL_SEND_QUEUE_LEN.load(Ordering::Relaxed));
}

pub(crate) struct QueueLenGuard {
    handle: std::sync::Weak<ActiveSessionHandle>,
    priority: SendQueuePriority,
}

impl QueueLenGuard {
    fn new(handle: &Arc<ActiveSessionHandle>, priority: SendQueuePriority) -> Self {
        handle.queue_counter(priority).fetch_add(1, Ordering::Relaxed);
        TOTAL_SEND_QUEUE_LEN.fetch_add(1, Ordering::Relaxed);
        Self {
            handle: Arc::downgrade(handle),
            priority,
        }
    }
}

impl Drop for QueueLenGuard {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.upgrade() {
            handle
                .queue_counter(self.priority)
                .fetch_sub(1, Ordering::Relaxed);
        }
        TOTAL_SEND_QUEUE_LEN.fetch_sub(1, Ordering::Relaxed);
    }
}

pub struct OutboundFrame {
    pub bytes: Vec<u8>,
    pub created_at: Instant,
    pub is_high_priority: bool,
    pub(crate) _guard: ThrottleGuard,
    pub(crate) _queue_guard: Option<QueueLenGuard>,
}

pub struct SessionStats {
    pub high_queue_len: AtomicUsize,
    pub normal_queue_len: AtomicUsize,
    pub low_queue_len: AtomicUsize,
    pub recv_buf_bytes: AtomicUsize,
    pub sending_buf_bytes: AtomicUsize,
    pub last_read_ms: AtomicU64,
    pub last_write_ms: AtomicU64,
}

impl Default for SessionStats {
    fn default() -> Self {
        Self {
            high_queue_len: AtomicUsize::new(0),
            normal_queue_len: AtomicUsize::new(0),
            low_queue_len: AtomicUsize::new(0),
            recv_buf_bytes: AtomicUsize::new(0),
            sending_buf_bytes: AtomicUsize::new(0),
            last_read_ms: AtomicU64::new(0),
            last_write_ms: AtomicU64::new(0),
        }
    }
}

pub struct ReservedOutboundSlot {
    handle: Arc<ActiveSessionHandle>,
    permit: mpsc::OwnedPermit<OutboundFrame>,
    priority: SendQueuePriority,
}

impl ReservedOutboundSlot {
    #[inline]
    pub fn is_expired(&self) -> bool { self.handle.is_expired() }

    pub fn send(self, mut frame: OutboundFrame) -> Result<(), Error> {
        if self.handle.is_expired()
            || self.handle.queue_sender(self.priority).is_closed()
        {
            return Err(Error::Expired);
        }
        if ConfluxFrameCodec::default().is_oversized(frame.bytes.len()) {
            return Err(Error::OversizedPacket);
        }
        let len = frame.bytes.len();
        frame._queue_guard =
            Some(QueueLenGuard::new(&self.handle, self.priority));
        self.permit.send(frame);
        self.handle.record_enqueued(len, self.priority);
        Ok(())
    }
}

pub struct ActiveSessionHandle {
    pub peer_id: usize,
    pub session_id: SessionId,
    pub node_id: NodeId,
    pub remote_addr: SocketAddr,
    pub originated: bool,
    pub peer_protocols: Vec<ProtocolInfo>,
    pub peer_header_version: u8,
    pub connected_at: Instant,
    high_tx: mpsc::Sender<OutboundFrame>,
    normal_tx: mpsc::Sender<OutboundFrame>,
    low_tx: mpsc::Sender<OutboundFrame>,
    disconnect_tx: watch::Sender<Option<DisconnectReason>>,
    expired: AtomicBool,
    superseded: Arc<AtomicBool>,
    drop_seq: AtomicU64,
    pub stats: SessionStats,
}

impl ActiveSessionHandle {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        peer_id: usize, session_id: SessionId, node_id: NodeId,
        remote_addr: SocketAddr, originated: bool,
        peer_protocols: Vec<ProtocolInfo>, peer_header_version: u8,
    ) -> (
        Arc<Self>,
        mpsc::Receiver<OutboundFrame>,
        mpsc::Receiver<OutboundFrame>,
        mpsc::Receiver<OutboundFrame>,
        watch::Receiver<Option<DisconnectReason>>,
    ) {
        let (high_tx, high_rx) = mpsc::channel(HIGH_QUEUE_CAPACITY);
        let (normal_tx, normal_rx) = mpsc::channel(NORMAL_QUEUE_CAPACITY);
        let (low_tx, low_rx) = mpsc::channel(LOW_QUEUE_CAPACITY);
        let (disconnect_tx, disconnect_rx) = watch::channel(None);

        let handle = Arc::new(Self {
            peer_id,
            session_id,
            node_id,
            remote_addr,
            originated,
            peer_protocols,
            peer_header_version,
            connected_at: Instant::now(),
            high_tx,
            normal_tx,
            low_tx,
            disconnect_tx,
            expired: AtomicBool::new(false),
            superseded: Arc::new(AtomicBool::new(false)),
            drop_seq: AtomicU64::new(0),
            stats: SessionStats::default(),
        });

        (handle, high_rx, normal_rx, low_rx, disconnect_rx)
    }

    #[inline]
    pub fn is_expired(&self) -> bool { self.expired.load(Ordering::Acquire) }

    /// Marks the session expired. Returns `true` only for the first caller.
    #[inline]
    pub fn mark_expired(&self) -> bool {
        !self.expired.swap(true, Ordering::AcqRel)
    }

    #[inline]
    pub fn superseded_flag(&self) -> Arc<AtomicBool> {
        self.superseded.clone()
    }

    #[inline]
    pub fn set_drop_seq(&self, seq: u64) {
        self.drop_seq.store(seq, Ordering::Release);
    }

    #[inline]
    pub fn drop_seq(&self) -> u64 { self.drop_seq.load(Ordering::Acquire) }

    pub fn trigger_disconnect(&self, reason: DisconnectReason) {
        let _ = self.disconnect_tx.send_if_modified(|slot| {
            if slot.is_none() {
                *slot = Some(reason);
                true
            } else {
                false
            }
        });
    }

    pub fn check_message_protocol_version(
        &self, protocol: ProtocolId, min_protocol_version: ProtocolVersion,
        mut msg: &[u8],
    ) -> Result<(), Error> {
        for peer_protocol in &self.peer_protocols {
            if protocol == peer_protocol.protocol {
                if min_protocol_version <= peer_protocol.version {
                    return Ok(());
                } else {
                    bail!(Error::SendUnsupportedMessage {
                        protocol,
                        msg_id: parse_msg_id_leb128_2_bytes_at_most(&mut msg)
                            .map_err(|_| {
                                Error::Msg(
                                    "msg_id parse failed when checking protocol version"
                                        .into(),
                                )
                            })?,
                        peer_protocol_version: Some(peer_protocol.version),
                        min_supported_version: None,
                    });
                }
            }
        }
        bail!(Error::SendUnsupportedMessage {
            protocol,
            msg_id: parse_msg_id_leb128_2_bytes_at_most(&mut msg).map_err(
                |_| {
                    Error::Msg(
                        "msg_id parse failed when checking protocol version"
                            .into(),
                    )
                },
            )?,
            peer_protocol_version: None,
            min_supported_version: None,
        });
    }

    fn queue_sender(
        &self, priority: SendQueuePriority,
    ) -> &mpsc::Sender<OutboundFrame> {
        match priority {
            SendQueuePriority::High => &self.high_tx,
            SendQueuePriority::Normal => &self.normal_tx,
            SendQueuePriority::Low => &self.low_tx,
        }
    }

    fn queue_counter(&self, priority: SendQueuePriority) -> &AtomicUsize {
        match priority {
            SendQueuePriority::High => &self.stats.high_queue_len,
            SendQueuePriority::Normal => &self.stats.normal_queue_len,
            SendQueuePriority::Low => &self.stats.low_queue_len,
        }
    }

    #[cfg(test)]
    pub fn total_queue_len(&self) -> usize {
        self.stats.high_queue_len.load(Ordering::Relaxed)
            + self.stats.normal_queue_len.load(Ordering::Relaxed)
            + self.stats.low_queue_len.load(Ordering::Relaxed)
    }

    fn record_enqueued(&self, len: usize, priority: SendQueuePriority) {
        SEND_METER.mark(len);
        match priority {
            SendQueuePriority::High => {
                SEND_HIGH_PRIORITY_METER.mark(len);
            }
            SendQueuePriority::Normal => {
                SEND_NORMAL_PRIORITY_METER.mark(len);
            }
            SendQueuePriority::Low => {
                SEND_LOW_PRIORITY_METER.mark(len);
            }
        }
    }

    pub fn try_reserve_slot(
        self: &Arc<Self>, priority: SendQueuePriority,
    ) -> Result<ReservedOutboundSlot, Error> {
        if self.is_expired() {
            return Err(Error::Expired);
        }
        let permit = self
            .queue_sender(priority)
            .clone()
            .try_reserve_owned()
            .map_err(|err| match err {
                mpsc::error::TrySendError::Full(_) => {
                    Error::Throttling(ThrottlingReason::QueueFull)
                }
                mpsc::error::TrySendError::Closed(_) => Error::Expired,
            })?;
        Ok(ReservedOutboundSlot {
            handle: self.clone(),
            permit,
            priority,
        })
    }

    pub fn try_send_frame(
        self: &Arc<Self>, mut frame: OutboundFrame, priority: SendQueuePriority,
    ) -> Result<(), Error> {
        if self.is_expired() {
            return Err(Error::Expired);
        }
        if ConfluxFrameCodec::default().is_oversized(frame.bytes.len()) {
            return Err(Error::OversizedPacket);
        }

        let tx = self.queue_sender(priority);
        let permit = tx.try_reserve().map_err(|err| match err {
            mpsc::error::TrySendError::Full(()) => {
                Error::Throttling(ThrottlingReason::QueueFull)
            }
            mpsc::error::TrySendError::Closed(()) => Error::Expired,
        })?;

        let len = frame.bytes.len();
        frame._queue_guard = Some(QueueLenGuard::new(self, priority));
        permit.send(frame);
        self.record_enqueued(len, priority);
        Ok(())
    }

    pub fn try_send(
        self: &Arc<Self>, packet_bytes: Vec<u8>, priority: SendQueuePriority,
    ) -> Result<(), Error> {
        if ConfluxFrameCodec::default().is_oversized(packet_bytes.len()) {
            return Err(Error::OversizedPacket);
        }
        let is_high = matches!(priority, SendQueuePriority::High);
        let guard = ThrottleGuard::try_acquire(packet_bytes.len(), is_high)?;
        let frame = OutboundFrame {
            bytes: packet_bytes,
            created_at: Instant::now(),
            is_high_priority: is_high,
            _guard: guard,
            _queue_guard: None,
        };
        self.try_send_frame(frame, priority)
    }

    pub fn set_recv_buf_bytes(&self, buf_len: usize) {
        self.stats.recv_buf_bytes.store(buf_len, Ordering::Relaxed);
    }

    pub fn record_read(&self, buf_len: usize) {
        self.stats.recv_buf_bytes.store(buf_len, Ordering::Relaxed);
        self.stats.last_read_ms.store(
            self.connected_at.elapsed().as_millis() as u64,
            Ordering::Relaxed,
        );
    }

    pub fn set_sending_buf_bytes(&self, remaining_bytes: usize) {
        self.stats
            .sending_buf_bytes
            .store(remaining_bytes, Ordering::Relaxed);
    }

    pub fn record_write(&self, remaining_bytes: usize) {
        self.stats
            .sending_buf_bytes
            .store(remaining_bytes, Ordering::Relaxed);
        self.stats.last_write_ms.store(
            self.connected_at.elapsed().as_millis() as u64,
            Ordering::Relaxed,
        );
    }

    pub fn peer_info(&self) -> PeerInfo {
        PeerInfo {
            id: self.peer_id,
            addr: self.remote_addr,
            nodeid: self.node_id,
            protocols: self.peer_protocols.clone(),
        }
    }

    pub fn details(&self) -> SessionDetails {
        let elapsed = self.connected_at.elapsed();
        let last_read =
            Duration::from_millis(self.stats.last_read_ms.load(Ordering::Relaxed));
        let last_write = Duration::from_millis(
            self.stats.last_write_ms.load(Ordering::Relaxed),
        );
        let status = if self.is_expired() {
            "expired".to_string()
        } else {
            format!("communicating ({:?})", elapsed)
        };
        let sending_buf = self.stats.sending_buf_bytes.load(Ordering::Relaxed);
        let last_write_status = if sending_buf > 0 {
            WriteStatus::Ongoing
        } else {
            WriteStatus::Complete
        };
        SessionDetails {
            originated: self.originated,
            node_id: Some(self.node_id),
            address: self.remote_addr,
            connection: ConnectionDetails {
                token: self.peer_id,
                recv_buf: self.stats.recv_buf_bytes.load(Ordering::Relaxed),
                sending_buf,
                priority_queue_normal: self
                    .stats
                    .normal_queue_len
                    .load(Ordering::Relaxed)
                    + self.stats.low_queue_len.load(Ordering::Relaxed),
                priority_queue_high: self
                    .stats
                    .high_queue_len
                    .load(Ordering::Relaxed),
                interest: "Tokio".to_string(),
                registered: !self.is_expired(),
            },
            status,
            last_read: format!("{:?}", elapsed.saturating_sub(last_read)),
            last_write: format!("{:?}", elapsed.saturating_sub(last_write)),
            last_write_status: format!("{:?}", last_write_status),
        }
    }
}

#[derive(Default)]
pub struct SessionRouter {
    sessions: RwLock<HashMap<NodeId, Arc<ActiveSessionHandle>>>,
    shutdown_peers: RwLock<HashMap<NodeId, (usize, u64)>>,
}

impl SessionRouter {
    pub fn new() -> Self { Self::default() }

    pub fn get_by_id(&self, node_id: &NodeId) -> Option<Arc<ActiveSessionHandle>> {
        self.sessions.read().get(node_id).cloned()
    }

    pub fn get_by_session(
        &self, node_id: &NodeId, expected: &SessionId,
    ) -> Result<Arc<ActiveSessionHandle>, Error> {
        self.get_by_id(node_id)
            .filter(|h| !h.is_expired() && &h.session_id == expected)
            .ok_or(Error::Expired)
    }

    pub fn insert_if_live(&self, handle: Arc<ActiveSessionHandle>) {
        let mut sessions = self.sessions.write();
        if !handle.is_expired() {
            sessions.insert(handle.node_id, handle);
        }
    }

    pub fn remove_if_matches(
        &self, node_id: &NodeId, expected: &SessionId,
    ) -> Option<Arc<ActiveSessionHandle>> {
        let mut sessions = self.sessions.write();
        if sessions
            .get(node_id)
            .is_some_and(|h| &h.session_id == expected)
        {
            sessions.remove(node_id)
        } else {
            None
        }
    }

    pub fn remove_if_peer_id(
        &self, node_id: &NodeId, peer_id: usize,
    ) -> Option<Arc<ActiveSessionHandle>> {
        let mut sessions = self.sessions.write();
        if sessions.get(node_id).is_some_and(|h| h.peer_id == peer_id) {
            sessions.remove(node_id)
        } else {
            None
        }
    }

    pub fn remove_by_id(
        &self, node_id: &NodeId,
    ) -> Option<Arc<ActiveSessionHandle>> {
        self.sessions.write().remove(node_id)
    }

    pub fn all(&self) -> Vec<Arc<ActiveSessionHandle>> {
        self.sessions.read().values().cloned().collect()
    }

    pub fn record_shutdown_peer(
        &self, node_id: NodeId, peer_id: usize, drop_seq: u64,
    ) {
        self.shutdown_peers
            .write()
            .insert(node_id, (peer_id, drop_seq));
    }

    pub fn lookup_shutdown_peer(
        &self, node_id: &NodeId,
    ) -> Option<(usize, u64)> {
        self.shutdown_peers.read().get(node_id).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::frame::MAX_DATA_LEN;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn try_send_rejects_oversized_packet_before_enqueue() {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);
        let (handle, _high_rx, _normal_rx, _low_rx, _disc_rx) =
            ActiveSessionHandle::new(
                1,
                SessionId::default(),
                NodeId::default(),
                addr,
                true,
                vec![],
                0,
            );

        let err = handle
            .try_send(vec![0u8; MAX_DATA_LEN + 1], SendQueuePriority::Normal)
            .unwrap_err();
        assert!(matches!(err, Error::OversizedPacket));
        assert_eq!(handle.total_queue_len(), 0);
        assert!(!handle.is_expired());
    }

    #[test]
    fn unnegotiated_protocol_rejected_and_low_normal_isolated() {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);
        let (handle, _high_rx, mut normal_rx, mut low_rx, _disc_rx) =
            ActiveSessionHandle::new(
                2,
                SessionId::default(),
                NodeId::default(),
                addr,
                true,
                vec![ProtocolInfo {
                    protocol: *b"cfx",
                    version: ProtocolVersion(2),
                }],
                0,
            );

        let err = handle
            .check_message_protocol_version(*b"hsb", ProtocolVersion(1), &[1u8])
            .unwrap_err();
        assert!(matches!(
            err,
            Error::SendUnsupportedMessage {
                peer_protocol_version: None,
                ..
            }
        ));

        handle
            .try_send(vec![1u8; 4], SendQueuePriority::Low)
            .unwrap();
        handle
            .try_send(vec![2u8; 4], SendQueuePriority::Normal)
            .unwrap();
        assert_eq!(handle.stats.low_queue_len.load(Ordering::Relaxed), 1);
        assert_eq!(handle.stats.normal_queue_len.load(Ordering::Relaxed), 1);
        assert_eq!(low_rx.try_recv().unwrap().bytes, vec![1u8; 4]);
        assert_eq!(normal_rx.try_recv().unwrap().bytes, vec![2u8; 4]);
    }

    #[test]
    fn reserved_slot_closed_receiver_and_details_write_status() {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);
        let (handle, _high_rx, normal_rx, _low_rx, _disc_rx) =
            ActiveSessionHandle::new(
                3,
                SessionId::default(),
                NodeId::default(),
                addr,
                true,
                vec![],
                0,
            );

        assert_eq!(handle.details().last_write_status, "Complete");
        handle.record_write(128);
        assert_eq!(handle.details().last_write_status, "Ongoing");
        handle.record_write(0);
        assert_eq!(handle.details().last_write_status, "Complete");

        let slot = handle.try_reserve_slot(SendQueuePriority::Normal).unwrap();
        drop(normal_rx);
        let guard = ThrottleGuard::try_acquire(4, false).unwrap();
        let frame = OutboundFrame {
            bytes: vec![0u8; 4],
            created_at: Instant::now(),
            is_high_priority: false,
            _guard: guard,
            _queue_guard: None,
        };
        assert!(matches!(slot.send(frame), Err(Error::Expired)));
        assert_eq!(handle.total_queue_len(), 0);
    }

    #[test]
    fn queue_len_guard_tracks_dropped_receiver_without_underflow() {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);
        let (handle, _high_rx, normal_rx, _low_rx, _disc_rx) =
            ActiveSessionHandle::new(
                4,
                SessionId::default(),
                NodeId::default(),
                addr,
                true,
                vec![],
                0,
            );

        handle
            .try_send(vec![1u8; 8], SendQueuePriority::Normal)
            .unwrap();
        assert_eq!(handle.total_queue_len(), 1);
        drop(normal_rx);
        assert_eq!(handle.total_queue_len(), 0);
        assert!(matches!(
            handle.try_send(vec![2u8; 8], SendQueuePriority::Normal),
            Err(Error::Expired)
        ));
        assert_eq!(handle.total_queue_len(), 0);
    }

    #[test]
    fn set_sending_buf_bytes_does_not_bump_last_write_ms() {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);
        let (handle, ..) = ActiveSessionHandle::new(
            5,
            SessionId::default(),
            NodeId::default(),
            addr,
            true,
            vec![],
            0,
        );
        let before = handle.stats.last_write_ms.load(Ordering::Relaxed);
        std::thread::sleep(std::time::Duration::from_millis(5));
        handle.set_sending_buf_bytes(128);
        assert_eq!(handle.stats.sending_buf_bytes.load(Ordering::Relaxed), 128);
        assert_eq!(handle.stats.last_write_ms.load(Ordering::Relaxed), before);

        handle.record_write(64);
        assert_eq!(handle.stats.sending_buf_bytes.load(Ordering::Relaxed), 64);
        assert!(handle.stats.last_write_ms.load(Ordering::Relaxed) > before);
    }

    #[tokio::test]
    async fn metered_stream_counts_raw_socket_read_and_write_bytes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        struct TestMeter(AtomicUsize);
        impl Meter for TestMeter {
            fn count(&self) -> usize { self.0.load(Ordering::Acquire) }
            fn mark(&self, n: usize) {
                self.0.fetch_add(n, Ordering::AcqRel);
            }
        }

        let rm = Arc::new(TestMeter(AtomicUsize::new(0)));
        let wm = Arc::new(TestMeter(AtomicUsize::new(0)));
        let (a, b) = tokio::io::duplex(64);
        let mut writer = MeteredStream::with_meters(a, rm.clone(), wm.clone());
        let mut reader = MeteredStream::with_meters(b, rm.clone(), wm.clone());

        let payload = vec![0xABu8; 37];
        writer.write_all(&payload).await.unwrap();
        let mut buf = [0u8; 16];
        let n = reader.read(&mut buf).await.unwrap();
        assert_eq!(n, 16);
        assert_eq!(wm.count(), 37);
        assert_eq!(rm.count(), 16);
    }
}
