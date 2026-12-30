// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{
    runtime::{
        dispatch::SessionCallback,
        session_router::{
            ActiveSessionHandle, OutboundFrame,
            HIGH_PACKET_SEND_TO_WRITE_ELAPSED_TIME,
            LOW_PACKET_SEND_TO_WRITE_ELAPSED_TIME, NETWORK_SEND_QUEUE_SIZE,
            READ_METER, WRITE_METER,
        },
        swarm::SwarmEvent,
        TokioSharedState,
    },
    wire::{
        frame::{read_frame, write_frame, ConfluxFrameCodec},
        packet::{
            SessionPacket, PACKET_DISCONNECT, PACKET_HELLO, PACKET_USER,
        },
    },
    DisconnectReason, UpdateNodeOperation,
};
use bytes::BytesMut;
use diem_types::validator_config::{ConsensusPublicKey, ConsensusVRFPublicKey};
use log::{debug, trace, warn};
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    io::AsyncWriteExt,
    net::TcpStream,
    sync::{mpsc, watch},
};

const WRITER_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(1);
const WRITE_FRAME_TIMEOUT: Duration = Duration::from_secs(30);

#[allow(clippy::too_many_arguments)]
pub async fn run_active_session(
    mut stream: TcpStream, mut read_buf: BytesMut,
    handle: Arc<ActiveSessionHandle>,
    mut high_rx: mpsc::Receiver<OutboundFrame>,
    mut normal_rx: mpsc::Receiver<OutboundFrame>,
    mut low_rx: mpsc::Receiver<OutboundFrame>,
    disconnect_rx: watch::Receiver<Option<DisconnectReason>>,
    shard_tx: mpsc::Sender<SessionCallback>,
    swarm_tx: mpsc::UnboundedSender<SwarmEvent>,
    shared: Arc<TokioSharedState>,
    pos_public_key: Option<(ConsensusPublicKey, ConsensusVRFPublicKey)>,
    prev_done: Option<watch::Receiver<bool>>,
    done_tx: watch::Sender<bool>,
) {
    struct SessionDoneGuard(watch::Sender<bool>);
    impl Drop for SessionDoneGuard {
        fn drop(&mut self) { let _ = self.0.send(true); }
    }
    let done_guard = SessionDoneGuard(done_tx);

    let peer_id = handle.peer_id;
    let session_id = handle.session_id.clone();
    let node_id = handle.node_id;
    let peer_protocols = handle.peer_protocols.clone();
    let peer_header_version = handle.peer_header_version;

    // 0. Wait for any previous session for the same NodeId to finish enqueueing
    //    its Disconnected callback on the shared NodeId FIFO shard before we
    //    enqueue Connected.
    if let Some(mut prev_rx) = prev_done {
        while !*prev_rx.borrow() {
            if prev_rx.changed().await.is_err() {
                break;
            }
        }
    }

    let cancelled_reason = disconnect_rx.borrow().clone();
    if let Some(reason) = cancelled_reason {
        handle.mark_expired();
        let codec = ConfluxFrameCodec::default();
        let disc =
            SessionPacket::encode_disconnect(&reason, peer_header_version);
        let _ = tokio::time::timeout(
            Duration::from_millis(500),
            write_frame(&mut stream, &codec, disc),
        )
        .await;
        let _ = stream.shutdown().await;
        drop(done_guard);
        let _ = swarm_tx.send(SwarmEvent::SessionClosed {
            peer_id,
            node_id,
            op: None,
            reason: reason.to_string(),
        });
        return;
    }

    // 1. Emit Connected strictly before entering the reader loop so
    //    `on_peer_connected` always precedes `on_message`. Interrupt if
    //    disconnected while waiting for a full dispatch shard.
    let mut reader_stop_rx = disconnect_rx.clone();
    let connect_cb = SessionCallback::Connected {
        session_id: session_id.clone(),
        node_id,
        peer_protocols: peer_protocols.clone(),
        pos_public_key,
    };
    let cancelled_during_connect = tokio::select! {
        biased;
        res = wait_disconnect(&mut reader_stop_rx) => Some(res),
        sent = shard_tx.send(connect_cb) => {
            if sent.is_err() {
                drop(done_guard);
                let _ = swarm_tx.send(SwarmEvent::SessionClosed {
                    peer_id,
                    node_id,
                    op: None,
                    reason: "dispatch closed".to_string(),
                });
                return;
            }
            None
        }
    };
    if let Some(maybe_reason) = cancelled_during_connect {
        handle.mark_expired();
        let reason = maybe_reason
            .unwrap_or_else(|| DisconnectReason::Custom("disconnect requested".into()));
        let codec = ConfluxFrameCodec::default();
        let disc =
            SessionPacket::encode_disconnect(&reason, peer_header_version);
        let _ = tokio::time::timeout(
            Duration::from_millis(500),
            write_frame(&mut stream, &codec, disc),
        )
        .await;
        let _ = stream.shutdown().await;
        drop(done_guard);
        let _ = swarm_tx.send(SwarmEvent::SessionClosed {
            peer_id,
            node_id,
            op: None,
            reason: reason.to_string(),
        });
        return;
    }

    let (mut reader, mut writer) = stream.into_split();
    let codec = ConfluxFrameCodec::default();
    let mut writer_stop_rx = disconnect_rx;
    let writer_handle = handle.clone();
    let writer_failed = Arc::new(AtomicBool::new(false));
    let writer_failed_tx = writer_failed.clone();

    // 2. Writer task: `write_frame` always runs outside `select!` so frames
    //    are never truncated mid-write, and polls High > Normal > Low.
    let writer_task = tokio::spawn(async move {
        let mut disconnect_reason: Option<DisconnectReason> = None;
        loop {
            enum WriteAction {
                Disconnect(DisconnectReason),
                High(OutboundFrame),
                Normal(OutboundFrame),
                Low(OutboundFrame),
                Stop,
            }

            let action = tokio::select! {
                biased;
                res = wait_disconnect(&mut writer_stop_rx) => {
                    match res {
                        Some(reason) => WriteAction::Disconnect(reason),
                        None => WriteAction::Stop,
                    }
                }
                frame = high_rx.recv() => {
                    match frame {
                        Some(f) => WriteAction::High(f),
                        None => WriteAction::Stop,
                    }
                }
                frame = normal_rx.recv() => {
                    match frame {
                        Some(f) => WriteAction::Normal(f),
                        None => WriteAction::Stop,
                    }
                }
                frame = low_rx.recv() => {
                    match frame {
                        Some(f) => WriteAction::Low(f),
                        None => WriteAction::Stop,
                    }
                }
            };

            let (frame, counter, label) = match action {
                WriteAction::Disconnect(reason) => {
                    disconnect_reason = Some(reason);
                    break;
                }
                WriteAction::Stop => break,
                WriteAction::High(f) => {
                    (f, &writer_handle.stats.high_queue_len, "high")
                }
                WriteAction::Normal(f) => {
                    (f, &writer_handle.stats.normal_queue_len, "normal")
                }
                WriteAction::Low(f) => {
                    (f, &writer_handle.stats.low_queue_len, "low")
                }
            };

            counter.fetch_sub(1, Ordering::Relaxed);
            NETWORK_SEND_QUEUE_SIZE.update(writer_handle.total_queue_len());
            let OutboundFrame {
                bytes,
                created_at,
                is_high_priority,
                _guard,
            } = frame;
            let len = bytes.len();
            writer_handle.record_write(len);
            let res = tokio::time::timeout(
                WRITE_FRAME_TIMEOUT,
                write_frame(&mut writer, &codec, bytes),
            )
            .await;
            if is_high_priority {
                HIGH_PACKET_SEND_TO_WRITE_ELAPSED_TIME.update_since(created_at);
            } else {
                LOW_PACKET_SEND_TO_WRITE_ELAPSED_TIME.update_since(created_at);
            }
            drop(_guard); // release ThrottleGuard
            let write_ok = matches!(res, Ok(Ok(())));
            if write_ok {
                WRITE_METER.mark(len);
            }
            writer_handle.record_write(0);
            if !write_ok {
                trace!(
                    "Session write error ({}): peer={}, err={:?}",
                    label,
                    peer_id,
                    res
                );
                writer_failed_tx.store(true, Ordering::Release);
                let reason = if res.is_err() {
                    "write timeout"
                } else {
                    "write error"
                };
                writer_handle
                    .trigger_disconnect(DisconnectReason::Custom(reason.into()));
                break;
            }
        }

        if let Some(reason) = disconnect_reason {
            let disc =
                SessionPacket::encode_disconnect(&reason, peer_header_version);
            let _ = tokio::time::timeout(
                Duration::from_millis(500),
                write_frame(&mut writer, &codec, disc),
            )
            .await;
        }
        let _ = writer.shutdown().await;
        // Dropping `high_rx`, `normal_rx`, and `low_rx` releases all remaining
        // ThrottleGuards immediately.
    });

    // 3. Reader loop.
    let (close_op, close_reason): (Option<UpdateNodeOperation>, String) = loop {
        let maybe_frame = tokio::select! {
            biased;
            res = wait_disconnect(&mut reader_stop_rx) => {
                let reason = res
                    .map(|r| r.to_string())
                    .unwrap_or_else(|| "disconnect requested".to_string());
                let op = if writer_failed.load(Ordering::Acquire) {
                    Some(UpdateNodeOperation::Failure)
                } else {
                    None
                };
                break (op, reason);
            }
            frame_res = read_frame(&mut reader, &mut read_buf, &codec) => frame_res,
        };

        handle.record_read(read_buf.len());

        let frame = match maybe_frame {
            Ok(Some(f)) => {
                READ_METER.mark(f.len());
                f
            }
            Ok(None) => {
                break (
                    Some(UpdateNodeOperation::Failure),
                    "connection closed".to_string(),
                );
            }
            Err(e) => {
                debug!(
                    "Failed to read session frame: peer={}, node={:?}, err={:?}",
                    peer_id, node_id, e
                );
                break (
                    Some(UpdateNodeOperation::Failure),
                    "session readable error".to_string(),
                );
            }
        };

        let packet = match SessionPacket::parse(frame.freeze()) {
            Ok(p) => p,
            Err(e) => {
                debug!(
                    "Failed to parse session packet: peer={}, node={:?}, err={:?}",
                    peer_id, node_id, e
                );
                break (
                    Some(UpdateNodeOperation::Failure),
                    "session readable error".to_string(),
                );
            }
        };

        match packet.id {
            PACKET_USER => {
                let Some(protocol) = packet.protocol else {
                    break (
                        Some(UpdateNodeOperation::Failure),
                        "session readable error".to_string(),
                    );
                };
                let negotiated =
                    peer_protocols.iter().any(|p| p.protocol == protocol);
                if negotiated && shared.handlers.read().contains_key(&protocol) {
                    let msg = SessionCallback::Message {
                        protocol,
                        session_id: session_id.clone(),
                        node_id,
                        data: packet.data.to_vec(),
                    };
                    let send_ok = tokio::select! {
                        biased;
                        res = wait_disconnect(&mut reader_stop_rx) => {
                            let reason = res
                                .map(|r| r.to_string())
                                .unwrap_or_else(|| "disconnect requested".to_string());
                            let op = if writer_failed.load(Ordering::Acquire) {
                                Some(UpdateNodeOperation::Failure)
                            } else {
                                None
                            };
                            break (op, reason);
                        }
                        sent = shard_tx.send(msg) => sent.is_ok(),
                    };
                    if !send_ok {
                        break (None, "dispatch closed".to_string());
                    }
                } else if !negotiated {
                    debug!(
                        "Ignoring message for unnegotiated protocol {:?} from peer={}",
                        protocol, peer_id
                    );
                } else {
                    warn!("No handler found for protocol: {:?}", protocol);
                }
            }
            PACKET_HELLO => {
                debug!("Duplicate HELLO on ready session: peer={}", peer_id);
                break (
                    Some(UpdateNodeOperation::Failure),
                    "duplicate hello".to_string(),
                );
            }
            PACKET_DISCONNECT => {
                let reason = SessionPacket::decode_disconnect(&packet.data)
                    .unwrap_or(DisconnectReason::Unknown);
                debug!(
                    "Read packet DISCONNECT: peer={}, reason={}",
                    peer_id, reason
                );
                break (
                    Some(UpdateNodeOperation::Failure),
                    format!("peer disconnect: {}", reason),
                );
            }
            other => {
                debug!("Unknown session packet id={} on peer={}", other, peer_id);
                break (
                    Some(UpdateNodeOperation::Failure),
                    "unknown packet".to_string(),
                );
            }
        }
    };

    // 4. Mark expired and wake writer task.
    handle.mark_expired();
    handle.trigger_disconnect(DisconnectReason::Custom(close_reason.clone()));

    let mut writer_task = writer_task;
    if tokio::time::timeout(WRITER_SHUTDOWN_TIMEOUT, &mut writer_task)
        .await
        .is_err()
    {
        writer_task.abort();
    }

    // 5. Emit Disconnected strictly after the last Message on this NodeId's
    //    shard, and before releasing `done_guard` / notifying Swarm, so any
    //    subsequent session for the same NodeId always enqueues Connected
    //    after Disconnected.
    let _ = shard_tx
        .send(SessionCallback::Disconnected {
            session_id,
            node_id,
            peer_protocols,
        })
        .await;

    // Signal any queued replacement session immediately now that Disconnected
    // is enqueued ahead of it in the same FIFO shard.
    drop(done_guard);

    // 6. Notify Swarm to release router/ip_limit/tag/reputation state.
    let _ = swarm_tx.send(SwarmEvent::SessionClosed {
        peer_id,
        node_id,
        op: close_op,
        reason: close_reason,
    });
}

async fn wait_disconnect(
    rx: &mut watch::Receiver<Option<DisconnectReason>>,
) -> Option<DisconnectReason> {
    loop {
        if let Some(reason) = rx.borrow().clone() {
            return Some(reason);
        }
        if rx.changed().await.is_err() {
            return None;
        }
    }
}
