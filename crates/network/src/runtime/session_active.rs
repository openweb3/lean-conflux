// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{
    runtime::{
        dispatch::{
            SessionCallback, ShardHandle, DISPATCH_SHARD_BYTE_BUDGET,
        },
        session_router::{
            ActiveSessionHandle, MeteredStream, OutboundFrame,
            HIGH_PACKET_SEND_TO_WRITE_ELAPSED_TIME,
            LOW_PACKET_SEND_TO_WRITE_ELAPSED_TIME,
        },
        swarm::SwarmEvent,
        TokioSharedState,
    },
    wire::{
        frame::{
            detach_if_large_slab, read_frame_header_with_progress,
            write_frame, write_frame_with_progress, ConfluxFrameCodec,
            DATA_LEN_BYTES,
        },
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
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::{mpsc, watch, OwnedSemaphorePermit},
};

pub const AGGREGATE_RECEIVE_BYTE_BUDGET: usize = 64 * 1024 * 1024;

pub(crate) async fn send_metered_disconnect_and_shutdown(
    stream: TcpStream, reason: &DisconnectReason, peer_header_version: u8,
) {
    let codec = ConfluxFrameCodec::default();
    let disc = SessionPacket::encode_disconnect(reason, peer_header_version);
    let mut metered = MeteredStream::new(stream);
    let _ = tokio::time::timeout(
        Duration::from_millis(500),
        write_frame(&mut metered, &codec, disc),
    )
    .await;
    let _ = metered.into_inner().shutdown().await;
}

const WRITER_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(1);
const WRITE_FRAME_TIMEOUT: Duration = Duration::from_secs(30);
const READ_FRAME_HEADER_TIMEOUT: Duration = Duration::from_secs(60);
const FIRST_FRAME_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECTED_CALLBACK_TIMEOUT: Duration = Duration::from_secs(60);
const READ_FRAME_BODY_TIMEOUT: Duration = Duration::from_secs(60);
const DISPATCH_CONGESTION_TIMEOUT: Duration = Duration::from_secs(60);
// Protocols whose peers are expected to transmit an initial status frame
// immediately after HELLO. Quiet consensus-only sessions (e.g. `hsb`) are
// excluded so idle peers are not disconnected.
const PROTOCOLS_REQUIRING_FIRST_FRAME: [crate::ProtocolId; 2] =
    [*b"cfx", *b"clp"];

fn session_requires_first_frame(
    peer_protocols: &[crate::ProtocolInfo],
) -> bool {
    peer_protocols
        .iter()
        .any(|p| PROTOCOLS_REQUIRING_FIRST_FRAME.contains(&p.protocol))
}
const HIGH_BURST_LIMIT: usize = 8;
const NORMAL_BURST_LIMIT: usize = 8;

#[allow(clippy::too_many_arguments)]
pub async fn run_active_session(
    stream: TcpStream, read_buf: BytesMut, handle: Arc<ActiveSessionHandle>,
    high_rx: mpsc::Receiver<OutboundFrame>,
    normal_rx: mpsc::Receiver<OutboundFrame>,
    low_rx: mpsc::Receiver<OutboundFrame>,
    disconnect_rx: watch::Receiver<Option<DisconnectReason>>,
    shard: ShardHandle, swarm_tx: mpsc::UnboundedSender<SwarmEvent>,
    shared: Arc<TokioSharedState>,
    pos_public_key: Option<(ConsensusPublicKey, ConsensusVRFPublicKey)>,
    prev_done: Option<watch::Receiver<bool>>, done_tx: watch::Sender<bool>,
) {
    run_active_session_with_timeouts(
        stream,
        read_buf,
        handle,
        high_rx,
        normal_rx,
        low_rx,
        disconnect_rx,
        shard,
        swarm_tx,
        shared,
        pos_public_key,
        prev_done,
        done_tx,
        FIRST_FRAME_TIMEOUT,
        CONNECTED_CALLBACK_TIMEOUT,
        DISPATCH_CONGESTION_TIMEOUT,
    )
    .await;
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn run_active_session_with_first_frame_timeout(
    stream: TcpStream, read_buf: BytesMut, handle: Arc<ActiveSessionHandle>,
    high_rx: mpsc::Receiver<OutboundFrame>,
    normal_rx: mpsc::Receiver<OutboundFrame>,
    low_rx: mpsc::Receiver<OutboundFrame>,
    disconnect_rx: watch::Receiver<Option<DisconnectReason>>,
    shard: ShardHandle, swarm_tx: mpsc::UnboundedSender<SwarmEvent>,
    shared: Arc<TokioSharedState>,
    pos_public_key: Option<(ConsensusPublicKey, ConsensusVRFPublicKey)>,
    prev_done: Option<watch::Receiver<bool>>, done_tx: watch::Sender<bool>,
    first_frame_timeout: Duration,
) {
    run_active_session_with_timeouts(
        stream,
        read_buf,
        handle,
        high_rx,
        normal_rx,
        low_rx,
        disconnect_rx,
        shard,
        swarm_tx,
        shared,
        pos_public_key,
        prev_done,
        done_tx,
        first_frame_timeout,
        CONNECTED_CALLBACK_TIMEOUT,
        DISPATCH_CONGESTION_TIMEOUT,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn run_active_session_with_timeouts(
    mut stream: TcpStream, mut read_buf: BytesMut,
    handle: Arc<ActiveSessionHandle>,
    mut high_rx: mpsc::Receiver<OutboundFrame>,
    mut normal_rx: mpsc::Receiver<OutboundFrame>,
    mut low_rx: mpsc::Receiver<OutboundFrame>,
    disconnect_rx: watch::Receiver<Option<DisconnectReason>>,
    shard: ShardHandle,
    swarm_tx: mpsc::UnboundedSender<SwarmEvent>,
    shared: Arc<TokioSharedState>,
    pos_public_key: Option<(ConsensusPublicKey, ConsensusVRFPublicKey)>,
    prev_done: Option<watch::Receiver<bool>>,
    done_tx: watch::Sender<bool>,
    first_frame_timeout: Duration,
    connected_callback_timeout: Duration,
    dispatch_congestion_timeout: Duration,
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

    let mut reader_stop_rx = disconnect_rx.clone();

    // 0. Wait for any previous session for the same NodeId to finish enqueueing
    //    its Disconnected callback on the shared NodeId FIFO shard before we
    //    enqueue Connected.
    if let Some(mut prev_rx) = prev_done {
        let cancelled_while_waiting = tokio::select! {
            biased;
            res = wait_disconnect(&mut reader_stop_rx) => Some(res),
            _ = wait_done(&mut prev_rx) => None,
        };
        if let Some(maybe_reason) = cancelled_while_waiting {
            handle.mark_expired();
            let reason = maybe_reason.unwrap_or_else(|| {
                DisconnectReason::Custom("disconnect requested".into())
            });
            send_metered_disconnect_and_shutdown(
                stream,
                &reason,
                peer_header_version,
            )
            .await;
            // Preserve the transitive A -> B -> C ordering chain so any
            // replacement waiting on B's done_guard still waits until A
            // finishes enqueueing Disconnected.
            wait_done(&mut prev_rx).await;
            drop(done_guard);
            let _ = swarm_tx.send(SwarmEvent::SessionClosed {
                peer_id,
                node_id,
                op: None,
                reason: reason.to_string(),
            });
            return;
        }
    }

    let cancelled_reason = disconnect_rx.borrow().clone();
    if let Some(reason) = cancelled_reason {
        handle.mark_expired();
        send_metered_disconnect_and_shutdown(
            stream,
            &reason,
            peer_header_version,
        )
        .await;
        drop(done_guard);
        let _ = swarm_tx.send(SwarmEvent::SessionClosed {
            peer_id,
            node_id,
            op: None,
            reason: reason.to_string(),
        });
        return;
    }

    // 1. Reserve a guaranteed slot for `Disconnected` BEFORE publishing
    //    `Connected` so teardown can never block on a full dispatch shard,
    //    holding up Swarm slot release or replacement sessions.
    let connected_deadline_initial =
        tokio::time::Instant::now() + connected_callback_timeout;
    let disconnect_permit = tokio::select! {
        biased;
        res = wait_disconnect(&mut reader_stop_rx) => {
            handle.mark_expired();
            let reason = res.unwrap_or_else(|| {
                DisconnectReason::Custom("disconnect requested".into())
            });
            send_metered_disconnect_and_shutdown(
                stream,
                &reason,
                peer_header_version,
            )
            .await;
            drop(done_guard);
            let _ = swarm_tx.send(SwarmEvent::SessionClosed {
                peer_id,
                node_id,
                op: None,
                reason: reason.to_string(),
            });
            return;
        }
        _ = tokio::time::sleep_until(connected_deadline_initial) => {
            handle.mark_expired();
            let _ = stream.shutdown().await;
            drop(done_guard);
            let _ = swarm_tx.send(SwarmEvent::SessionClosed {
                peer_id,
                node_id,
                op: None,
                reason: "connected callback timeout".to_string(),
            });
            return;
        }
        res = shard.reserve_owned() => {
            match res {
                Ok(permit) => permit,
                Err(_) => {
                    drop(done_guard);
                    let _ = swarm_tx.send(SwarmEvent::SessionClosed {
                        peer_id,
                        node_id,
                        op: None,
                        reason: "dispatch closed".to_string(),
                    });
                    return;
                }
            }
        }
    };

    // Emit Connected strictly before entering the reader loop so
    // `on_peer_connected` always precedes `on_message`. Interrupt if
    // disconnected while waiting for a full dispatch shard.
    let (connected_done_tx, mut connected_done_rx) =
        tokio::sync::oneshot::channel();
    let connect_cb = SessionCallback::Connected {
        handle: handle.clone(),
        session_id: session_id.clone(),
        node_id,
        peer_protocols: peer_protocols.clone(),
        pos_public_key,
        on_connected_done: Some(connected_done_tx),
    };
    let cancelled_during_connect = tokio::select! {
        biased;
        res = wait_disconnect(&mut reader_stop_rx) => Some(res),
        _ = tokio::time::sleep_until(connected_deadline_initial) => {
            drop(disconnect_permit);
            handle.mark_expired();
            let _ = stream.shutdown().await;
            drop(done_guard);
            let _ = swarm_tx.send(SwarmEvent::SessionClosed {
                peer_id,
                node_id,
                op: None,
                reason: "connected callback timeout".to_string(),
            });
            return;
        }
        sent = shard.send(connect_cb) => {
            if sent.is_err() {
                drop(disconnect_permit);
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
        drop(disconnect_permit);
        handle.mark_expired();
        let reason = maybe_reason
            .unwrap_or_else(|| DisconnectReason::Custom("disconnect requested".into()));
        send_metered_disconnect_and_shutdown(
            stream,
            &reason,
            peer_header_version,
        )
        .await;
        drop(done_guard);
        let _ = swarm_tx.send(SwarmEvent::SessionClosed {
            peer_id,
            node_id,
            op: None,
            reason: reason.to_string(),
        });
        return;
    }

    let (reader, writer) = stream.into_split();
    let mut reader =
        tokio::io::BufReader::with_capacity(8 * 1024, MeteredStream::new(reader));
    let mut writer = MeteredStream::new(writer);
    let codec = ConfluxFrameCodec::default();
    let mut writer_stop_rx = disconnect_rx;
    let writer_handle = handle.clone();
    let writer_failed = Arc::new(AtomicBool::new(false));
    let writer_failed_tx = writer_failed.clone();

    // 2. Writer task: `write_frame` always runs outside `select!` so frames
    //    are never truncated mid-write. Prefers High > Normal > Low with
    //    bounded burst limits so lower queues cannot be starved.
    let writer_task = tokio::spawn(async move {
        let mut disconnect_reason: Option<DisconnectReason> = None;
        let mut high_streak = 0usize;
        let mut normal_since_low = 0usize;
        loop {
            let action = poll_next_write(
                &mut writer_stop_rx,
                &mut high_rx,
                &mut normal_rx,
                &mut low_rx,
                &mut high_streak,
                &mut normal_since_low,
            )
            .await;

            let (frame, label) = match action {
                WriteAction::Disconnect(reason) => {
                    disconnect_reason = Some(reason);
                    break;
                }
                WriteAction::Stop => break,
                WriteAction::High(f) => (f, "high"),
                WriteAction::Normal(f) => (f, "normal"),
                WriteAction::Low(f) => (f, "low"),
            };

            let OutboundFrame {
                bytes,
                created_at,
                is_high_priority,
                _guard,
                _queue_guard,
            } = frame;
            // Dropping `_queue_guard` immediately decrements the queue counter
            // and updates `NETWORK_SEND_QUEUE_SIZE`.
            drop(_queue_guard);
            let len = bytes.len();
            let encoded_len = len + DATA_LEN_BYTES;
            writer_handle.set_sending_buf_bytes(encoded_len);
            let res = tokio::time::timeout(
                WRITE_FRAME_TIMEOUT,
                write_frame_with_progress(
                    &mut writer,
                    &codec,
                    bytes,
                    |remaining| writer_handle.record_write(remaining),
                ),
            )
            .await;
            if is_high_priority {
                HIGH_PACKET_SEND_TO_WRITE_ELAPSED_TIME.update_since(created_at);
            } else {
                LOW_PACKET_SEND_TO_WRITE_ELAPSED_TIME.update_since(created_at);
            }
            drop(_guard); // release ThrottleGuard
            let write_ok = matches!(res, Ok(Ok(())));
            writer_handle.set_sending_buf_bytes(0);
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
        // ThrottleGuards and QueueLenGuards immediately.
        drop(high_rx);
        drop(normal_rx);
        drop(low_rx);
    });

    // 3. Reader loop.
    let mut read_buf_slab_cap: usize = read_buf.capacity();
    let requires_first_frame =
        session_requires_first_frame(&handle.peer_protocols);
    let mut connected_completed = false;
    let mut connected_deadline: Option<tokio::time::Instant> =
        Some(connected_deadline_initial);
    let mut first_frame_deadline: Option<tokio::time::Instant> = None;
    let mut partial_header_deadline: Option<tokio::time::Instant> = None;
    let mut dispatched_required_first_frame = false;

    let liveness_timeout_close = |is_first_frame: bool| {
        if is_first_frame {
            (
                Some(UpdateNodeOperation::Failure),
                "first frame timeout".to_string(),
            )
        } else {
            (None, "connected callback timeout".to_string())
        }
    };

    let (close_op, close_reason): (Option<UpdateNodeOperation>, String) = 'read_loop: loop {
        if read_buf.is_empty() && read_buf_slab_cap > 64 * 1024 {
            read_buf = BytesMut::new();
            read_buf_slab_cap = 0;
        }
        if !connected_completed {
            match connected_done_rx.try_recv() {
                Ok(())
                | Err(tokio::sync::oneshot::error::TryRecvError::Closed) => {
                    connected_completed = true;
                    connected_deadline = None;
                    if requires_first_frame && !dispatched_required_first_frame {
                        first_frame_deadline = Some(
                            tokio::time::Instant::now() + first_frame_timeout,
                        );
                    }
                }
                Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {}
            }
        }
        let active_liveness = if !connected_completed {
            connected_deadline.map(|d| (d, false))
        } else if requires_first_frame && !dispatched_required_first_frame {
            first_frame_deadline.map(|d| (d, true))
        } else {
            None
        };
        if let Some((deadline, is_ff)) = active_liveness {
            if tokio::time::Instant::now() >= deadline {
                debug!(
                    "Timed out awaiting {} on session: peer={}, node={:?}",
                    if is_ff {
                        "first required frame"
                    } else {
                        "on_peer_connected callback"
                    },
                    peer_id,
                    node_id
                );
                break liveness_timeout_close(is_ff);
            }
        }
        let idle_deadline = active_liveness.map(|(d, _)| d);
        let idle_is_first_frame = active_liveness.is_some_and(|(_, ff)| ff);
        let declared_len = tokio::select! {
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
            _ = &mut connected_done_rx, if !connected_completed => {
                connected_completed = true;
                connected_deadline = None;
                if requires_first_frame && !dispatched_required_first_frame {
                    first_frame_deadline = Some(
                        tokio::time::Instant::now() + first_frame_timeout,
                    );
                }
                continue;
            }
            hdr_res = read_next_frame_header(
                &mut reader,
                &mut read_buf,
                &codec,
                idle_deadline,
                READ_FRAME_HEADER_TIMEOUT,
                &mut partial_header_deadline,
                |buf_len| handle.record_read(buf_len),
            ) => match hdr_res {
                Ok(result) => Ok(result),
                Err(HeaderReadError::FirstFrameTimeout) => {
                    let close = liveness_timeout_close(idle_is_first_frame);
                    debug!(
                        "Timed out reading session frame header ({}): peer={}, node={:?}",
                        close.1, peer_id, node_id
                    );
                    break close;
                }
                Err(HeaderReadError::HeaderTimeout) => {
                    debug!(
                        "Timed out reading session frame header (read frame header timeout): peer={}, node={:?}",
                        peer_id, node_id
                    );
                    break (
                        Some(UpdateNodeOperation::Failure),
                        "read frame header timeout".to_string(),
                    );
                }
                Err(HeaderReadError::Io(e)) => Err(e),
            },
        };

        let body_len = match declared_len {
            Ok(Some(len)) => len,
            Ok(None) => {
                break (
                    Some(UpdateNodeOperation::Failure),
                    "connection closed".to_string(),
                );
            }
            Err(e) => {
                debug!(
                    "Failed to read session frame header: peer={}, node={:?}, err={:?}",
                    peer_id, node_id, e
                );
                break (
                    Some(UpdateNodeOperation::Failure),
                    "session readable error".to_string(),
                );
            }
        };

        // Atomically reserve the full frame's share of the aggregate receive
        // budget BEFORE reading body bytes so multiple concurrent large frames
        // cannot hold partial chunks and deadlock the shared semaphore.
        let recv_charge = body_len.min(AGGREGATE_RECEIVE_BYTE_BUDGET) as u32;
        let recv_permit: Option<OwnedSemaphorePermit> = if recv_charge > 0 {
            let recv_budget_deadline =
                tokio::time::Instant::now() + dispatch_congestion_timeout;
            let acquire_recv = shared
                .receive_byte_budget
                .clone()
                .acquire_many_owned(recv_charge);
            tokio::pin!(acquire_recv);
            loop {
                if !connected_completed {
                    match connected_done_rx.try_recv() {
                        Ok(())
                        | Err(tokio::sync::oneshot::error::TryRecvError::Closed) => {
                            connected_completed = true;
                            connected_deadline = None;
                            if requires_first_frame
                                && !dispatched_required_first_frame
                            {
                                first_frame_deadline = Some(
                                    tokio::time::Instant::now()
                                        + first_frame_timeout,
                                );
                            }
                        }
                        Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {}
                    }
                }
                let active_liveness = if !connected_completed {
                    connected_deadline.map(|d| (d, false))
                } else if requires_first_frame
                    && !dispatched_required_first_frame
                {
                    first_frame_deadline.map(|d| (d, true))
                } else {
                    None
                };
                let (wait_deadline, connected_timeout) = match active_liveness {
                    Some((ld, is_ff)) if ld <= recv_budget_deadline => {
                        (ld, !is_ff)
                    }
                    _ => (recv_budget_deadline, false),
                };
                tokio::select! {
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
                        break 'read_loop (op, reason);
                    }
                    _ = &mut connected_done_rx, if !connected_completed => {
                        connected_completed = true;
                        connected_deadline = None;
                        if requires_first_frame && !dispatched_required_first_frame {
                            first_frame_deadline = Some(
                                tokio::time::Instant::now() + first_frame_timeout,
                            );
                        }
                    }
                    _ = tokio::time::sleep_until(wait_deadline) => {
                        let timeout_close = if connected_timeout {
                            liveness_timeout_close(false)
                        } else {
                            (
                                None,
                                "receive budget congestion timeout".to_string(),
                            )
                        };
                        debug!(
                            "Timed out waiting for receive byte budget ({}): peer={}, node={:?}, body_len={}",
                            timeout_close.1, peer_id, node_id, body_len
                        );
                        break 'read_loop timeout_close;
                    }
                    p = &mut acquire_recv => {
                        match p {
                            Ok(p) => break Some(p),
                            Err(_) => break 'read_loop (
                                None,
                                "receive budget closed".to_string(),
                            ),
                        }
                    }
                }
            }
        } else {
            None
        };

        let body_deadline = tokio::time::Instant::now() + READ_FRAME_BODY_TIMEOUT;
        let frame = loop {
            if !connected_completed {
                match connected_done_rx.try_recv() {
                    Ok(())
                    | Err(tokio::sync::oneshot::error::TryRecvError::Closed) => {
                        connected_completed = true;
                        connected_deadline = None;
                        if requires_first_frame && !dispatched_required_first_frame {
                            first_frame_deadline = Some(
                                tokio::time::Instant::now() + first_frame_timeout,
                            );
                        }
                    }
                    Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {}
                }
            }
            let active_liveness = if !connected_completed {
                connected_deadline.map(|d| (d, false))
            } else if requires_first_frame && !dispatched_required_first_frame {
                first_frame_deadline.map(|d| (d, true))
            } else {
                None
            };
            let (effective_body_deadline, body_timeout_kind) =
                match active_liveness {
                    Some((ld, is_ff)) if ld <= body_deadline => (ld, Some(is_ff)),
                    _ => (body_deadline, None),
                };

            if let Some(f) = match codec.decode(&mut read_buf) {
                Ok(opt) => opt,
                Err(e) => {
                    debug!(
                        "Failed to decode session frame: peer={}, node={:?}, err={:?}",
                        peer_id, node_id, e
                    );
                    break 'read_loop (
                        Some(UpdateNodeOperation::Failure),
                        "session readable error".to_string(),
                    );
                }
            } {
                read_buf_slab_cap =
                    read_buf_slab_cap.max(read_buf.capacity()).max(f.len());
                handle.set_recv_buf_bytes(read_buf.len());
                break f;
            }

            let missing = (codec.data_len_bytes() + body_len)
                .saturating_sub(read_buf.len())
                .max(1) as u64;
            let mut limited_reader = (&mut reader).take(missing);
            let read_res = tokio::select! {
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
                    break 'read_loop (op, reason);
                }
                _ = &mut connected_done_rx, if !connected_completed => {
                    connected_completed = true;
                    connected_deadline = None;
                    if requires_first_frame && !dispatched_required_first_frame {
                        first_frame_deadline = Some(
                            tokio::time::Instant::now() + first_frame_timeout,
                        );
                    }
                    continue;
                }
                _ = tokio::time::sleep_until(effective_body_deadline) => {
                    let close = match body_timeout_kind {
                        Some(is_ff) => liveness_timeout_close(is_ff),
                        None => (
                            Some(UpdateNodeOperation::Failure),
                            "read frame timeout".to_string(),
                        ),
                    };
                    debug!(
                        "Timed out reading session frame body ({}): peer={}, node={:?}, body_len={}",
                        close.1, peer_id, node_id, body_len
                    );
                    break 'read_loop close;
                }
                res = limited_reader.read_buf(&mut read_buf) => res,
            };

            match read_res {
                Ok(n) if n > 0 => {
                    handle.record_read(read_buf.len());
                }
                Ok(_) => {
                    break 'read_loop (
                        Some(UpdateNodeOperation::Failure),
                        "connection closed".to_string(),
                    );
                }
                Err(e) => {
                    debug!(
                        "Failed to read session frame: peer={}, node={:?}, err={:?}",
                        peer_id, node_id, e
                    );
                    break 'read_loop (
                        Some(UpdateNodeOperation::Failure),
                        "session readable error".to_string(),
                    );
                }
            }
        };

        if !connected_completed {
            match connected_done_rx.try_recv() {
                Ok(())
                | Err(tokio::sync::oneshot::error::TryRecvError::Closed) => {
                    connected_completed = true;
                    connected_deadline = None;
                    if requires_first_frame && !dispatched_required_first_frame {
                        first_frame_deadline = Some(
                            tokio::time::Instant::now() + first_frame_timeout,
                        );
                    }
                }
                Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {}
            }
        }
        let active_liveness = if !connected_completed {
            connected_deadline.map(|d| (d, false))
        } else if requires_first_frame && !dispatched_required_first_frame {
            first_frame_deadline.map(|d| (d, true))
        } else {
            None
        };
        if let Some((deadline, is_ff)) = active_liveness {
            if tokio::time::Instant::now() >= deadline {
                let close = liveness_timeout_close(is_ff);
                debug!(
                    "Session frame completed past {} deadline: peer={}, node={:?}",
                    close.1, peer_id, node_id
                );
                break close;
            }
        }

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
                    let data =
                        detach_if_large_slab(packet.data, read_buf_slab_cap);
                    let dispatch_cost =
                        data.len().clamp(1, DISPATCH_SHARD_BYTE_BUDGET) as u32;
                    let dispatch_deadline =
                        tokio::time::Instant::now() + dispatch_congestion_timeout;
                    let acquire_fut = shard
                        .byte_budget
                        .clone()
                        .acquire_many_owned(dispatch_cost);
                    tokio::pin!(acquire_fut);
                    let byte_permit = loop {
                        if !connected_completed {
                            match connected_done_rx.try_recv() {
                                Ok(())
                                | Err(tokio::sync::oneshot::error::TryRecvError::Closed) => {
                                    connected_completed = true;
                                    connected_deadline = None;
                                    if requires_first_frame && !dispatched_required_first_frame {
                                        first_frame_deadline = Some(
                                            tokio::time::Instant::now()
                                                + first_frame_timeout,
                                        );
                                    }
                                }
                                Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {}
                            }
                        }
                        let active_liveness = if !connected_completed {
                            connected_deadline.map(|d| (d, false))
                        } else if requires_first_frame && !dispatched_required_first_frame {
                            first_frame_deadline.map(|d| (d, true))
                        } else {
                            None
                        };
                        let (wait_deadline, connected_timeout) =
                            match active_liveness {
                                Some((ld, is_ff)) if ld <= dispatch_deadline => {
                                    (ld, !is_ff)
                                }
                                _ => (dispatch_deadline, false),
                            };
                        tokio::select! {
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
                                break 'read_loop (op, reason);
                            }
                            _ = &mut connected_done_rx, if !connected_completed => {
                                connected_completed = true;
                                connected_deadline = None;
                                if requires_first_frame && !dispatched_required_first_frame {
                                    first_frame_deadline = Some(
                                        tokio::time::Instant::now() + first_frame_timeout,
                                    );
                                }
                            }
                            _ = tokio::time::sleep_until(wait_deadline) => {
                                let timeout_close = if connected_timeout {
                                    liveness_timeout_close(false)
                                } else {
                                    (None, "dispatch congestion timeout".to_string())
                                };
                                debug!(
                                    "Timed out waiting for dispatch byte budget ({}): peer={}, node={:?}",
                                    timeout_close.1, peer_id, node_id
                                );
                                break 'read_loop timeout_close;
                            }
                            permit = &mut acquire_fut => {
                                match permit {
                                    Ok(p) => break p,
                                    Err(_) => break 'read_loop (None, "dispatch closed".to_string()),
                                }
                            }
                        }
                    };
                    let msg = SessionCallback::Message {
                        protocol,
                        peer_id,
                        session_id: session_id.clone(),
                        node_id,
                        drop_seq: handle.drop_seq(),
                        superseded: handle.superseded_flag(),
                        data,
                        _byte_permit: Some(byte_permit),
                    };
                    let send_fut = shard.send(msg);
                    tokio::pin!(send_fut);
                    let send_ok = loop {
                        if !connected_completed {
                            match connected_done_rx.try_recv() {
                                Ok(())
                                | Err(tokio::sync::oneshot::error::TryRecvError::Closed) => {
                                    connected_completed = true;
                                    connected_deadline = None;
                                    if requires_first_frame && !dispatched_required_first_frame {
                                        first_frame_deadline = Some(
                                            tokio::time::Instant::now()
                                                + first_frame_timeout,
                                        );
                                    }
                                }
                                Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {}
                            }
                        }
                        let active_liveness = if !connected_completed {
                            connected_deadline.map(|d| (d, false))
                        } else if requires_first_frame && !dispatched_required_first_frame {
                            first_frame_deadline.map(|d| (d, true))
                        } else {
                            None
                        };
                        let (wait_deadline, connected_timeout) =
                            match active_liveness {
                                Some((ld, is_ff)) if ld <= dispatch_deadline => {
                                    (ld, !is_ff)
                                }
                                _ => (dispatch_deadline, false),
                            };
                        tokio::select! {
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
                                break 'read_loop (op, reason);
                            }
                            _ = &mut connected_done_rx, if !connected_completed => {
                                connected_completed = true;
                                connected_deadline = None;
                                if requires_first_frame && !dispatched_required_first_frame {
                                    first_frame_deadline = Some(
                                        tokio::time::Instant::now() + first_frame_timeout,
                                    );
                                }
                            }
                            _ = tokio::time::sleep_until(wait_deadline) => {
                                let timeout_close = if connected_timeout {
                                    liveness_timeout_close(false)
                                } else {
                                    (None, "dispatch congestion timeout".to_string())
                                };
                                debug!(
                                    "Timed out waiting for dispatch shard send ({}): peer={}, node={:?}",
                                    timeout_close.1, peer_id, node_id
                                );
                                break 'read_loop timeout_close;
                            }
                            sent = &mut send_fut => break sent.is_ok(),
                        }
                    };
                    if !send_ok {
                        break (None, "dispatch closed".to_string());
                    }
                    drop(recv_permit);
                    if !dispatched_required_first_frame
                        && PROTOCOLS_REQUIRING_FIRST_FRAME.contains(&protocol)
                    {
                        dispatched_required_first_frame = true;
                        first_frame_deadline = None;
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
        let _ = writer_task.await;
    }

    // 5. Emit Disconnected strictly after the last Message on this NodeId's
    //    shard using the pre-reserved permit (non-blocking even if the shard
    //    is full), and before releasing `done_guard` / notifying Swarm, so any
    //    subsequent session for the same NodeId always enqueues Connected
    //    after Disconnected.
    disconnect_permit.send(SessionCallback::Disconnected {
        peer_id,
        session_id,
        node_id,
        drop_seq: handle.drop_seq(),
        superseded: handle.superseded_flag(),
        peer_protocols,
    });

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

enum WriteAction {
    Disconnect(DisconnectReason),
    High(OutboundFrame),
    Normal(OutboundFrame),
    Low(OutboundFrame),
    Stop,
}

/// Select the next frame to write while preventing starvation of both
/// `normal_rx` and `low_rx`. `normal_since_low` is intentionally NOT reset on
/// `High` frames so alternating `High`/`Normal` bursts always yield to `Low`.
async fn poll_next_write(
    writer_stop_rx: &mut watch::Receiver<Option<DisconnectReason>>,
    high_rx: &mut mpsc::Receiver<OutboundFrame>,
    normal_rx: &mut mpsc::Receiver<OutboundFrame>,
    low_rx: &mut mpsc::Receiver<OutboundFrame>,
    high_streak: &mut usize,
    normal_since_low: &mut usize,
) -> WriteAction {
    if let Some(reason) = writer_stop_rx.borrow().clone() {
        return WriteAction::Disconnect(reason);
    }

    if *high_streak >= HIGH_BURST_LIMIT {
        if *normal_since_low >= NORMAL_BURST_LIMIT {
            if let Ok(f) = low_rx.try_recv() {
                *high_streak = 0;
                *normal_since_low = 0;
                return WriteAction::Low(f);
            }
            if let Ok(f) = normal_rx.try_recv() {
                *high_streak = 0;
                *normal_since_low += 1;
                return WriteAction::Normal(f);
            }
        } else {
            if let Ok(f) = normal_rx.try_recv() {
                *high_streak = 0;
                *normal_since_low += 1;
                return WriteAction::Normal(f);
            }
            if let Ok(f) = low_rx.try_recv() {
                *high_streak = 0;
                *normal_since_low = 0;
                return WriteAction::Low(f);
            }
        }
        *high_streak = 0;
    } else if *normal_since_low >= NORMAL_BURST_LIMIT {
        if let Ok(f) = low_rx.try_recv() {
            *high_streak = 0;
            *normal_since_low = 0;
            return WriteAction::Low(f);
        }
        *normal_since_low = 0;
    }

    tokio::select! {
        biased;
        res = wait_disconnect(writer_stop_rx) => match res {
            Some(reason) => WriteAction::Disconnect(reason),
            None => WriteAction::Stop,
        },
        frame = high_rx.recv() => match frame {
            Some(f) => {
                *high_streak += 1;
                WriteAction::High(f)
            }
            None => WriteAction::Stop,
        },
        frame = normal_rx.recv() => match frame {
            Some(f) => {
                *high_streak = 0;
                *normal_since_low += 1;
                WriteAction::Normal(f)
            }
            None => WriteAction::Stop,
        },
        frame = low_rx.recv() => match frame {
            Some(f) => {
                *high_streak = 0;
                *normal_since_low = 0;
                WriteAction::Low(f)
            }
            None => WriteAction::Stop,
        },
    }
}

async fn wait_done(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            break;
        }
    }
}

/// Read the next frame header length in two phases:
/// 1. When `read_buf` is empty, wait for the first byte with optional
///    `idle_timeout` (used to bound the post-HELLO wait for the first frame;
///    `None` afterwards so quiet established connections are governed by
///    protocol heartbeat/idle policy rather than the partial-header timeout).
/// 2. Once at least 1 header byte is buffered (and fewer than
///    `codec.data_len_bytes()`), apply `header_timeout` to the remaining bytes.
async fn read_next_frame_header<R, F>(
    reader: &mut R, read_buf: &mut BytesMut, codec: &ConfluxFrameCodec,
    idle_deadline: Option<tokio::time::Instant>, header_timeout: Duration,
    partial_header_deadline: &mut Option<tokio::time::Instant>,
    mut on_read: F,
) -> Result<Option<usize>, HeaderReadError>
where
    R: tokio::io::AsyncRead + Unpin,
    F: FnMut(usize),
{
    if read_buf.is_empty() {
        *partial_header_deadline = None;
        let mut limited = reader.take(codec.data_len_bytes() as u64);
        let n = match idle_deadline {
            Some(deadline) => tokio::time::timeout_at(
                deadline,
                limited.read_buf(read_buf),
            )
            .await
            .map_err(|_| HeaderReadError::FirstFrameTimeout)?
            .map_err(|e| HeaderReadError::Io(crate::Error::Io(e)))?,
            None => limited
                .read_buf(read_buf)
                .await
                .map_err(|e| HeaderReadError::Io(crate::Error::Io(e)))?,
        };
        if n == 0 {
            return Ok(None);
        }
        on_read(read_buf.len());
        if read_buf.len() < codec.data_len_bytes() {
            *partial_header_deadline =
                Some(tokio::time::Instant::now() + header_timeout);
        }
    }
    if read_buf.len() >= codec.data_len_bytes() {
        *partial_header_deadline = None;
        return codec.peek_frame_len(read_buf).map_err(HeaderReadError::Io);
    }
    let header_deadline = *partial_header_deadline
        .get_or_insert_with(|| tokio::time::Instant::now() + header_timeout);
    let (effective_deadline, is_first_frame) = match idle_deadline {
        Some(ffd) if ffd <= header_deadline => (ffd, true),
        _ => (header_deadline, false),
    };
    let result = tokio::time::timeout_at(
        effective_deadline,
        read_frame_header_with_progress(reader, read_buf, codec, on_read),
    )
    .await
    .map_err(|_| {
        if is_first_frame {
            HeaderReadError::FirstFrameTimeout
        } else {
            HeaderReadError::HeaderTimeout
        }
    })?
    .map_err(HeaderReadError::Io)?;
    *partial_header_deadline = None;
    Ok(result)
}

enum HeaderReadError {
    FirstFrameTimeout,
    HeaderTimeout,
    Io(crate::Error),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        keylib::{Generator, Random},
        node_table::{NodeEndpoint, NodeId},
        runtime::nat::resolve_initial_public_endpoint,
        NetworkConfiguration, ProtocolInfo, ProtocolVersion, SessionId,
    };
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    struct NoopHandler;
    impl crate::NetworkProtocolHandler for NoopHandler {
        fn minimum_supported_version(&self) -> ProtocolVersion {
            ProtocolVersion(1)
        }
        fn initialize(&self, _io: &dyn crate::NetworkContext) {}
        fn on_message(
            &self, _io: &dyn crate::NetworkContext, _node_id: &NodeId,
            _data: &[u8],
        ) {
        }
        fn on_peer_connected(
            &self, _io: &dyn crate::NetworkContext, _node_id: &NodeId,
            _peer_protocol_version: ProtocolVersion,
            _pos_public_key: Option<(ConsensusPublicKey, ConsensusVRFPublicKey)>,
        ) {
        }
        fn on_peer_disconnected(
            &self, _io: &dyn crate::NetworkContext, _node_id: &NodeId,
        ) {
        }
        fn on_timeout(
            &self, _io: &dyn crate::NetworkContext, _timer: crate::TimerToken,
        ) {
        }
        fn send_local_message(
            &self, _io: &dyn crate::NetworkContext, _message: Vec<u8>,
        ) {
        }
        fn on_work_dispatch(
            &self, _io: &dyn crate::NetworkContext,
            _work_type: crate::HandlerWorkType,
        ) {
        }
    }

    #[tokio::test]
    async fn full_dispatch_shard_does_not_block_teardown_or_reorder_disconnected() {
        let cfg = NetworkConfiguration::new_with_port(
            1,
            0,
            crate::DiscoveryConfiguration::default(),
        );
        let keys = Random.generate().unwrap();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);
        let local_ep = NodeEndpoint {
            address: addr,
            udp_port: 32323,
        };
        let pub_ep = resolve_initial_public_endpoint(&cfg, &local_ep);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (swarm_tx, _swarm_rx) = mpsc::unbounded_channel();
        let (_nat_tx, nat_ready) = watch::channel(true);
        let shared = Arc::new(TokioSharedState {
            network_id: 1,
            keys,
            config: cfg,
            local_address: addr,
            public_endpoint: Arc::new(parking_lot::RwLock::new(pub_ep)),
            protocols: parking_lot::RwLock::new(vec![]),
            minimum_peer_protocol_version: parking_lot::RwLock::new(vec![]),
            handlers: parking_lot::RwLock::new(std::collections::HashMap::new()),
            handler_regs: parking_lot::RwLock::new(std::collections::HashMap::new()),
            next_handler_reg_id: std::sync::atomic::AtomicU64::new(1),
            router: crate::runtime::session_router::SessionRouter::new(),
            node_db: Arc::new(parking_lot::RwLock::new(
                crate::node_database::NodeDatabase::new(None, 1),
            )),
            reserved_nodes: parking_lot::RwLock::new(
                std::collections::HashSet::new(),
            ),
            pos_public_key: None,
            delay: None,
            swarm_tx,
            dispatch: std::sync::OnceLock::new(),
            rt_handle: tokio::runtime::Handle::current(),
            shutdown_rx,
            nat_ready,
            receive_byte_budget: Arc::new(tokio::sync::Semaphore::new(crate::runtime::session_active::AGGREGATE_RECEIVE_BYTE_BUDGET)),
        });

        // Capacity 2: 1 slot reserved for Disconnected, 1 slot for Connected.
        let (shard_tx, mut shard_rx) = mpsc::channel(2);
        let shard = ShardHandle {
            tx: shard_tx,
            byte_budget: Arc::new(tokio::sync::Semaphore::new(
                DISPATCH_SHARD_BYTE_BUDGET,
            )),
            closed: Arc::new(AtomicBool::new(false)),
        };
        let (event_tx, mut event_rx) = mpsc::unbounded_channel();
        let (done_tx, done_rx) = watch::channel(false);
        let (handle, high_rx, normal_rx, low_rx, disc_rx) =
            ActiveSessionHandle::new(
                7,
                SessionId::default(),
                NodeId::from_low_u64_be(9),
                addr,
                true,
                vec![ProtocolInfo {
                    protocol: *b"cfx",
                    version: ProtocolVersion(1),
                }],
                0,
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let listen_addr = listener.local_addr().unwrap();
        let client_fut = TcpStream::connect(listen_addr);
        let server_fut = listener.accept();
        let (client_res, server_res) = tokio::join!(client_fut, server_fut);
        let _client = client_res.unwrap();
        let (server, _) = server_res.unwrap();

        let task = tokio::spawn(run_active_session(
            server,
            BytesMut::new(),
            handle.clone(),
            high_rx,
            normal_rx,
            low_rx,
            disc_rx,
            shard,
            event_tx,
            shared,
            None,
            None,
            done_tx,
        ));

        // Give run_active_session a moment to reserve the permit and enqueue Connected.
        tokio::time::sleep(Duration::from_millis(50)).await;
        // Shard is now full (1 Connected queued + 1 Disconnected permit held).
        assert_eq!(shard_rx.len(), 1);

        handle.trigger_disconnect(DisconnectReason::Custom("test".into()));

        // Teardown must complete promptly without draining shard_rx.
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("teardown must not block on full shard")
            .unwrap();
        assert!(*done_rx.borrow());
        assert!(matches!(
            event_rx.try_recv().unwrap(),
            SwarmEvent::SessionClosed { peer_id: 7, .. }
        ));

        assert!(matches!(
            shard_rx.try_recv().unwrap(),
            SessionCallback::Connected { .. }
        ));
        assert!(matches!(
            shard_rx.try_recv().unwrap(),
            SessionCallback::Disconnected { .. }
        ));
        drop(shutdown_tx);
    }

    #[tokio::test]
    async fn writer_schedule_does_not_starve_low_under_high_and_normal_bursts() {
        use crate::throttling::ThrottleGuard;
        use std::time::Instant;

        let (high_tx, mut high_rx) = mpsc::channel(256);
        let (normal_tx, mut normal_rx) = mpsc::channel(256);
        let (low_tx, mut low_rx) = mpsc::channel(256);
        let (_disc_tx, mut disc_rx) = watch::channel(None);

        let make_frame = |tag: u8| OutboundFrame {
            bytes: vec![tag],
            created_at: Instant::now(),
            is_high_priority: tag == 0,
            _guard: ThrottleGuard::try_acquire(1, tag == 0).unwrap(),
            _queue_guard: None,
        };

        for _ in 0..200 {
            high_tx.try_send(make_frame(0)).unwrap();
            normal_tx.try_send(make_frame(1)).unwrap();
            low_tx.try_send(make_frame(2)).unwrap();
        }

        let mut high_streak = 0usize;
        let mut normal_since_low = 0usize;
        let mut high_seen = 0usize;
        let mut normal_seen = 0usize;
        let mut low_seen = 0usize;

        for _ in 0..200 {
            match poll_next_write(
                &mut disc_rx,
                &mut high_rx,
                &mut normal_rx,
                &mut low_rx,
                &mut high_streak,
                &mut normal_since_low,
            )
            .await
            {
                WriteAction::High(_) => high_seen += 1,
                WriteAction::Normal(_) => normal_seen += 1,
                WriteAction::Low(_) => low_seen += 1,
                other => panic!("unexpected write action: {:?}", matches!(other, WriteAction::Stop)),
            }
        }

        assert!(high_seen > normal_seen, "high={high_seen} normal={normal_seen}");
        assert!(normal_seen > 0, "normal starved");
        assert!(low_seen > 0, "low starved: high={high_seen} normal={normal_seen}");
    }

    #[tokio::test]
    async fn cancelling_waiter_preserves_prev_done_ordering_chain() {
        let cfg = NetworkConfiguration::new_with_port(
            1,
            0,
            crate::DiscoveryConfiguration::default(),
        );
        let keys = Random.generate().unwrap();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);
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
            keys,
            config: cfg,
            local_address: addr,
            public_endpoint: Arc::new(parking_lot::RwLock::new(pub_ep)),
            protocols: parking_lot::RwLock::new(vec![]),
            minimum_peer_protocol_version: parking_lot::RwLock::new(vec![]),
            handlers: parking_lot::RwLock::new(std::collections::HashMap::new()),
            handler_regs: parking_lot::RwLock::new(std::collections::HashMap::new()),
            next_handler_reg_id: std::sync::atomic::AtomicU64::new(1),
            router: crate::runtime::session_router::SessionRouter::new(),
            node_db: Arc::new(parking_lot::RwLock::new(
                crate::node_database::NodeDatabase::new(None, 1),
            )),
            reserved_nodes: parking_lot::RwLock::new(
                std::collections::HashSet::new(),
            ),
            pos_public_key: None,
            delay: None,
            swarm_tx,
            dispatch: std::sync::OnceLock::new(),
            rt_handle: tokio::runtime::Handle::current(),
            shutdown_rx,
            nat_ready,
            receive_byte_budget: Arc::new(tokio::sync::Semaphore::new(crate::runtime::session_active::AGGREGATE_RECEIVE_BYTE_BUDGET)),
        });

        let (a_done_tx, a_done_rx) = watch::channel(false);
        let (b_done_tx, b_done_rx) = watch::channel(false);
        let (shard_tx, _shard_rx) = mpsc::channel(4);
        let shard = ShardHandle {
            tx: shard_tx,
            byte_budget: Arc::new(tokio::sync::Semaphore::new(
                DISPATCH_SHARD_BYTE_BUDGET,
            )),
            closed: Arc::new(AtomicBool::new(false)),
        };
        let (event_tx, mut event_rx) = mpsc::unbounded_channel();
        let (handle, high_rx, normal_rx, low_rx, disc_rx) =
            ActiveSessionHandle::new(
                11,
                SessionId::default(),
                NodeId::from_low_u64_be(42),
                addr,
                true,
                vec![],
                0,
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let listen_addr = listener.local_addr().unwrap();
        let (client_res, server_res) =
            tokio::join!(TcpStream::connect(listen_addr), listener.accept());
        let _client = client_res.unwrap();
        let (server, _) = server_res.unwrap();

        let task = tokio::spawn(run_active_session(
            server,
            BytesMut::new(),
            handle.clone(),
            high_rx,
            normal_rx,
            low_rx,
            disc_rx,
            shard,
            event_tx,
            shared,
            None,
            Some(a_done_rx),
            b_done_tx,
        ));

        handle.trigger_disconnect(DisconnectReason::Custom("replaced".into()));
        tokio::time::sleep(Duration::from_millis(50)).await;
        // B must NOT signal done or SessionClosed while A is still unfinished.
        assert!(!*b_done_rx.borrow());
        assert!(event_rx.try_recv().is_err());

        // Once A finishes, B completes promptly.
        let _ = a_done_tx.send(true);
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("B must finish after A")
            .unwrap();
        assert!(*b_done_rx.borrow());
        assert!(matches!(
            event_rx.try_recv().unwrap(),
            SwarmEvent::SessionClosed { peer_id: 11, .. }
        ));
    }

    #[tokio::test]
    async fn idle_connection_survives_past_header_timeout_but_partial_header_times_out()
    {
        let codec = ConfluxFrameCodec::default();
        let (mut writer, mut reader) = tokio::io::duplex(64);
        let mut read_buf = BytesMut::new();
        let short_timeout = Duration::from_millis(80);

        // Phase 1: idle stream with 0 bytes must remain pending past header timeout.
        let mut partial_deadline = None;
        let mut read_fut = Box::pin(read_next_frame_header(
            &mut reader,
            &mut read_buf,
            &codec,
            None,
            short_timeout,
            &mut partial_deadline,
            |_| {},
        ));
        tokio::select! {
            _ = &mut read_fut => panic!("idle stream must not complete or time out before first byte"),
            _ = tokio::time::sleep(short_timeout * 2) => {}
        }
        // Writing a full 3-byte header completes the pending read cleanly.
        writer.write_all(&[10, 0, 0]).await.unwrap();
        assert_eq!(read_fut.await.ok().flatten(), Some(10));

        // Phase 2: once 1 header byte arrives, partial header times out.
        read_buf.clear();
        writer.write_all(&[10]).await.unwrap();
        let err = read_next_frame_header(
            &mut reader,
            &mut read_buf,
            &codec,
            None,
            short_timeout,
            &mut partial_deadline,
            |_| {},
        )
        .await;
        assert!(matches!(err, Err(HeaderReadError::HeaderTimeout)));
    }

    #[tokio::test]
    async fn first_frame_idle_timeout_triggers_on_silent_stream() {
        let codec = ConfluxFrameCodec::default();
        let (_writer, mut reader) = tokio::io::duplex(64);
        let mut read_buf = BytesMut::new();
        let mut partial_deadline = None;
        let err = read_next_frame_header(
            &mut reader,
            &mut read_buf,
            &codec,
            Some(tokio::time::Instant::now() + Duration::from_millis(80)),
            Duration::from_secs(5),
            &mut partial_deadline,
            |_| {},
        )
        .await;
        assert!(matches!(err, Err(HeaderReadError::FirstFrameTimeout)));
    }

    #[test]
    fn session_requires_first_frame_filters_quiet_protocols() {
        let info = |p: crate::ProtocolId| ProtocolInfo {
            protocol: p,
            version: ProtocolVersion(1),
        };
        assert!(session_requires_first_frame(&[info(*b"clp")]));
        assert!(session_requires_first_frame(&[info(*b"cfx"), info(*b"hsb")]));
        assert!(!session_requires_first_frame(&[info(*b"hsb")]));
        assert!(!session_requires_first_frame(&[]));
    }

    #[tokio::test]
    async fn first_frame_timeout_waits_for_on_connected_and_ignores_unnegotiated_frames()
    {
        let cfg = NetworkConfiguration::new_with_port(
            1,
            0,
            crate::DiscoveryConfiguration::default(),
        );
        let keys = Random.generate().unwrap();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);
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
            keys,
            config: cfg,
            local_address: addr,
            public_endpoint: Arc::new(parking_lot::RwLock::new(pub_ep)),
            protocols: parking_lot::RwLock::new(vec![]),
            minimum_peer_protocol_version: parking_lot::RwLock::new(vec![]),
            handlers: parking_lot::RwLock::new(std::collections::HashMap::new()),
            handler_regs: parking_lot::RwLock::new(std::collections::HashMap::new()),
            next_handler_reg_id: std::sync::atomic::AtomicU64::new(1),
            router: crate::runtime::session_router::SessionRouter::new(),
            node_db: Arc::new(parking_lot::RwLock::new(
                crate::node_database::NodeDatabase::new(None, 1),
            )),
            reserved_nodes: parking_lot::RwLock::new(
                std::collections::HashSet::new(),
            ),
            pos_public_key: None,
            delay: None,
            swarm_tx,
            dispatch: std::sync::OnceLock::new(),
            rt_handle: tokio::runtime::Handle::current(),
            shutdown_rx,
            nat_ready,
            receive_byte_budget: Arc::new(tokio::sync::Semaphore::new(crate::runtime::session_active::AGGREGATE_RECEIVE_BYTE_BUDGET)),
        });

        let (shard_tx, mut shard_rx) = mpsc::channel(4);
        let shard = ShardHandle {
            tx: shard_tx,
            byte_budget: Arc::new(tokio::sync::Semaphore::new(
                DISPATCH_SHARD_BYTE_BUDGET,
            )),
            closed: Arc::new(AtomicBool::new(false)),
        };
        let (event_tx, mut event_rx) = mpsc::unbounded_channel();
        let (_done_tx, done_rx) = watch::channel(false);
        let (b_done_tx, _b_done_rx) = watch::channel(false);
        let (handle, high_rx, normal_rx, low_rx, disc_rx) =
            ActiveSessionHandle::new(
                21,
                SessionId::default(),
                NodeId::from_low_u64_be(55),
                addr,
                true,
                vec![ProtocolInfo {
                    protocol: *b"cfx",
                    version: ProtocolVersion(1),
                }],
                0,
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let listen_addr = listener.local_addr().unwrap();
        let (client_res, server_res) =
            tokio::join!(TcpStream::connect(listen_addr), listener.accept());
        let mut client = client_res.unwrap();
        let (server, _) = server_res.unwrap();

        let timeout = Duration::from_millis(200);
        let task = tokio::spawn(run_active_session_with_first_frame_timeout(
            server,
            BytesMut::new(),
            handle,
            high_rx,
            normal_rx,
            low_rx,
            disc_rx,
            shard,
            event_tx,
            shared,
            None,
            Some(done_rx),
            b_done_tx,
            timeout,
        ));
        drop(_done_tx);

        // Hold on_connected_done open past the first-frame timeout.
        let connected_done_tx = match tokio::time::timeout(
            Duration::from_secs(1),
            shard_rx.recv(),
        )
        .await
        .unwrap()
        .unwrap()
        {
            SessionCallback::Connected {
                on_connected_done, ..
            } => on_connected_done.unwrap(),
            _ => panic!("expected Connected"),
        };

        tokio::time::sleep(timeout + Duration::from_millis(80)).await;
        assert!(
            event_rx.try_recv().is_err(),
            "first frame timeout must not fire before on_peer_connected completes"
        );

        // Complete on_peer_connected; now the absolute deadline begins.
        let _ = connected_done_tx.send(());
        let start = tokio::time::Instant::now();

        // Send an unnegotiated frame late in the window so a restarted timer
        // would push expiration clearly beyond the assertion bound.
        tokio::time::sleep(Duration::from_millis(130)).await;
        let codec = ConfluxFrameCodec::default();
        let ignored =
            SessionPacket::assemble(PACKET_USER, 0, Some(*b"zzz"), vec![1, 2, 3])
                .unwrap();
        write_frame(&mut client, &codec, ignored).await.unwrap();

        let closed = tokio::time::timeout(Duration::from_secs(1), event_rx.recv())
            .await
            .expect("session must still time out on first frame deadline")
            .unwrap();
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_millis(280),
            "ignored frame must not reset first frame deadline: elapsed={elapsed:?}"
        );
        match closed {
            SwarmEvent::SessionClosed { reason, .. } => {
                assert_eq!(reason, "first frame timeout");
            }
            _ => panic!("expected SessionClosed"),
        }
        task.await.unwrap();
    }

    #[tokio::test]
    async fn first_frame_timeout_bounds_fragmented_header_and_body_and_polls_connected_during_body()
    {
        let cfg = NetworkConfiguration::new_with_port(
            1,
            0,
            crate::DiscoveryConfiguration::default(),
        );
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);
        let local_ep = NodeEndpoint {
            address: addr,
            udp_port: 32323,
        };
        let pub_ep = resolve_initial_public_endpoint(&cfg, &local_ep);
        let make_shared = || {
            let (_shutdown_tx, shutdown_rx) = watch::channel(false);
            let (swarm_tx, _swarm_rx) = mpsc::unbounded_channel();
            let (_nat_tx, nat_ready) = watch::channel(true);
            Arc::new(TokioSharedState {
                network_id: 1,
                keys: Random.generate().unwrap(),
                config: cfg.clone(),
                local_address: addr,
                public_endpoint: Arc::new(parking_lot::RwLock::new(pub_ep.clone())),
                protocols: parking_lot::RwLock::new(vec![]),
                minimum_peer_protocol_version: parking_lot::RwLock::new(vec![]),
                handlers: parking_lot::RwLock::new(std::collections::HashMap::new()),
                handler_regs: parking_lot::RwLock::new(std::collections::HashMap::new()),
                next_handler_reg_id: std::sync::atomic::AtomicU64::new(1),
                router: crate::runtime::session_router::SessionRouter::new(),
                node_db: Arc::new(parking_lot::RwLock::new(
                    crate::node_database::NodeDatabase::new(None, 1),
                )),
                reserved_nodes: parking_lot::RwLock::new(
                    std::collections::HashSet::new(),
                ),
                pos_public_key: None,
                delay: None,
                swarm_tx,
                dispatch: std::sync::OnceLock::new(),
                rt_handle: tokio::runtime::Handle::current(),
                shutdown_rx,
                nat_ready,
                receive_byte_budget: Arc::new(tokio::sync::Semaphore::new(crate::runtime::session_active::AGGREGATE_RECEIVE_BYTE_BUDGET)),
            })
        };
        let make_shard = || {
            let (shard_tx, shard_rx) = mpsc::channel(4);
            (
                ShardHandle {
                    tx: shard_tx,
                    byte_budget: Arc::new(tokio::sync::Semaphore::new(
                        DISPATCH_SHARD_BYTE_BUDGET,
                    )),
                    closed: Arc::new(AtomicBool::new(false)),
                },
                shard_rx,
            )
        };

        let timeout = Duration::from_millis(120);

        // Case 1: fragmented body where on_peer_connected completes mid-body.
        {
            let shared = make_shared();
            let (shard, mut shard_rx) = make_shard();
            let (event_tx, mut event_rx) = mpsc::unbounded_channel();
            let (b_done_tx, _b_done_rx) = watch::channel(false);
            let (handle, high_rx, normal_rx, low_rx, disc_rx) =
                ActiveSessionHandle::new(
                    31,
                    SessionId::default(),
                    NodeId::from_low_u64_be(61),
                    addr,
                    true,
                    vec![ProtocolInfo {
                        protocol: *b"cfx",
                        version: ProtocolVersion(1),
                    }],
                    0,
                );
            let listener =
                tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let listen_addr = listener.local_addr().unwrap();
            let (c, s) =
                tokio::join!(TcpStream::connect(listen_addr), listener.accept());
            let mut client = c.unwrap();
            let (server, _) = s.unwrap();
            let task = tokio::spawn(run_active_session_with_first_frame_timeout(
                server,
                BytesMut::new(),
                handle,
                high_rx,
                normal_rx,
                low_rx,
                disc_rx,
                shard,
                event_tx,
                shared,
                None,
                None,
                b_done_tx,
                timeout,
            ));

            let connected_done_tx = match shard_rx.recv().await.unwrap() {
                SessionCallback::Connected {
                    on_connected_done, ..
                } => on_connected_done.unwrap(),
                _ => panic!("expected Connected"),
            };

            // Send full 3-byte header + only 1 byte of a 10-byte body.
            client.write_all(&[10, 0, 0, 0xaa]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(30)).await;
            // Now complete on_peer_connected mid-body.
            let _ = connected_done_tx.send(());

            let closed =
                tokio::time::timeout(Duration::from_secs(1), event_rx.recv())
                    .await
                    .expect("fragmented body must time out on first frame deadline")
                    .unwrap();
            match closed {
                SwarmEvent::SessionClosed { reason, .. } => {
                    assert_eq!(reason, "first frame timeout");
                }
                _ => panic!("expected SessionClosed"),
            }
            task.await.unwrap();
        }

        // Case 2: fragmented partial header (1 byte held past first_frame_timeout).
        {
            let shared = make_shared();
            let (shard, mut shard_rx) = make_shard();
            let (event_tx, mut event_rx) = mpsc::unbounded_channel();
            let (b_done_tx, _b_done_rx) = watch::channel(false);
            let (handle, high_rx, normal_rx, low_rx, disc_rx) =
                ActiveSessionHandle::new(
                    32,
                    SessionId::default(),
                    NodeId::from_low_u64_be(62),
                    addr,
                    true,
                    vec![ProtocolInfo {
                        protocol: *b"cfx",
                        version: ProtocolVersion(1),
                    }],
                    0,
                );
            let listener =
                tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let listen_addr = listener.local_addr().unwrap();
            let (c, s) =
                tokio::join!(TcpStream::connect(listen_addr), listener.accept());
            let mut client = c.unwrap();
            let (server, _) = s.unwrap();
            let task = tokio::spawn(run_active_session_with_first_frame_timeout(
                server,
                BytesMut::new(),
                handle,
                high_rx,
                normal_rx,
                low_rx,
                disc_rx,
                shard,
                event_tx,
                shared,
                None,
                None,
                b_done_tx,
                timeout,
            ));

            let connected_done_tx = match shard_rx.recv().await.unwrap() {
                SessionCallback::Connected {
                    on_connected_done, ..
                } => on_connected_done.unwrap(),
                _ => panic!("expected Connected"),
            };
            let _ = connected_done_tx.send(());
            client.write_all(&[10]).await.unwrap();

            let closed =
                tokio::time::timeout(Duration::from_secs(1), event_rx.recv())
                    .await
                    .expect("partial header must time out on first frame deadline")
                    .unwrap();
            match closed {
                SwarmEvent::SessionClosed { reason, .. } => {
                    assert_eq!(reason, "first frame timeout");
                }
                _ => panic!("expected SessionClosed"),
            }
            task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn first_frame_timeout_fires_while_waiting_for_dispatch_byte_budget() {
        let cfg = NetworkConfiguration::new_with_port(
            1,
            0,
            crate::DiscoveryConfiguration::default(),
        );
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);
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
            handlers: parking_lot::RwLock::new(std::collections::HashMap::new()),
            handler_regs: parking_lot::RwLock::new(std::collections::HashMap::new()),
            next_handler_reg_id: std::sync::atomic::AtomicU64::new(1),
            router: crate::runtime::session_router::SessionRouter::new(),
            node_db: Arc::new(parking_lot::RwLock::new(
                crate::node_database::NodeDatabase::new(None, 1),
            )),
            reserved_nodes: parking_lot::RwLock::new(
                std::collections::HashSet::new(),
            ),
            pos_public_key: None,
            delay: None,
            swarm_tx,
            dispatch: std::sync::OnceLock::new(),
            rt_handle: tokio::runtime::Handle::current(),
            shutdown_rx,
            nat_ready,
            receive_byte_budget: Arc::new(tokio::sync::Semaphore::new(crate::runtime::session_active::AGGREGATE_RECEIVE_BYTE_BUDGET)),
        });
        shared.handlers.write().insert(*b"hsb", Arc::new(NoopHandler));
        let (shard_tx, mut shard_rx) = mpsc::channel(8);
        let byte_budget = Arc::new(tokio::sync::Semaphore::new(1024));
        let held_permit = byte_budget
            .clone()
            .acquire_many_owned(1024)
            .await
            .unwrap();
        let shard = ShardHandle {
            tx: shard_tx,
            byte_budget,
            closed: Arc::new(AtomicBool::new(false)),
        };
        let (event_tx, mut event_rx) = mpsc::unbounded_channel();
        let (handle, high_rx, normal_rx, low_rx, disc_rx) =
            ActiveSessionHandle::new(
                1,
                SessionId::default(),
                NodeId::from_low_u64_be(55),
                addr,
                false,
                vec![
                    ProtocolInfo {
                        protocol: *b"hsb",
                        version: ProtocolVersion(1),
                    },
                    ProtocolInfo {
                        protocol: *b"cfx",
                        version: ProtocolVersion(1),
                    },
                ],
                0,
            );
        let (done_tx, _done_rx) = watch::channel(false);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let laddr = listener.local_addr().unwrap();
        let (c, s) = tokio::join!(TcpStream::connect(laddr), listener.accept());
        let mut client = c.unwrap();
        let (server, _) = s.unwrap();
        let timeout = Duration::from_millis(180);
        let task = tokio::spawn(run_active_session_with_first_frame_timeout(
            server,
            BytesMut::new(),
            handle,
            high_rx,
            normal_rx,
            low_rx,
            disc_rx,
            shard,
            event_tx,
            shared,
            None,
            None,
            done_tx,
            timeout,
        ));

        let connected_done_tx = match shard_rx.recv().await.unwrap() {
            SessionCallback::Connected {
                on_connected_done, ..
            } => on_connected_done.unwrap(),
            _ => panic!("expected Connected"),
        };
        let _ = connected_done_tx.send(());
        // Send an `hsb` frame followed by a queued `cfx` frame so the reader
        // blocks on shard.byte_budget while the required `cfx` first-frame
        // deadline is ticking.
        let codec = ConfluxFrameCodec::default();
        let hsb_frame =
            SessionPacket::assemble(PACKET_USER, 0, Some(*b"hsb"), vec![1; 16])
                .unwrap();
        let cfx_frame =
            SessionPacket::assemble(PACKET_USER, 0, Some(*b"cfx"), vec![9; 16])
                .unwrap();
        write_frame(&mut client, &codec, hsb_frame).await.unwrap();
        write_frame(&mut client, &codec, cfx_frame).await.unwrap();

        let closed =
            tokio::time::timeout(Duration::from_secs(1), event_rx.recv())
                .await
                .expect("dispatch byte-budget wait must honor first frame timeout")
                .unwrap();
        match closed {
            SwarmEvent::SessionClosed { op, reason, .. } => {
                assert!(
                    op.is_none(),
                    "local dispatch backpressure on mixed hsb/cfx session must not penalize peer"
                );
                assert_eq!(reason, "dispatch congestion timeout");
            }
            _ => panic!("expected SessionClosed"),
        }
        task.await.unwrap();
        drop(held_permit);
    }

    #[tokio::test]
    async fn first_frame_timeout_fires_while_waiting_for_shard_send() {
        let cfg = NetworkConfiguration::new_with_port(
            1,
            0,
            crate::DiscoveryConfiguration::default(),
        );
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);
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
            handlers: parking_lot::RwLock::new(std::collections::HashMap::new()),
            handler_regs: parking_lot::RwLock::new(std::collections::HashMap::new()),
            next_handler_reg_id: std::sync::atomic::AtomicU64::new(1),
            router: crate::runtime::session_router::SessionRouter::new(),
            node_db: Arc::new(parking_lot::RwLock::new(
                crate::node_database::NodeDatabase::new(None, 1),
            )),
            reserved_nodes: parking_lot::RwLock::new(
                std::collections::HashSet::new(),
            ),
            pos_public_key: None,
            delay: None,
            swarm_tx,
            dispatch: std::sync::OnceLock::new(),
            rt_handle: tokio::runtime::Handle::current(),
            shutdown_rx,
            nat_ready,
            receive_byte_budget: Arc::new(tokio::sync::Semaphore::new(crate::runtime::session_active::AGGREGATE_RECEIVE_BYTE_BUDGET)),
        });
        shared.handlers.write().insert(*b"hsb", Arc::new(NoopHandler));
        // Capacity 2: 1 reserved for Disconnected, 1 filled before hsb send.
        let (shard_tx, mut shard_rx) = mpsc::channel(2);
        let shard = ShardHandle {
            tx: shard_tx.clone(),
            byte_budget: Arc::new(tokio::sync::Semaphore::new(1024)),
            closed: Arc::new(AtomicBool::new(false)),
        };
        let (event_tx, mut event_rx) = mpsc::unbounded_channel();
        let (handle, high_rx, normal_rx, low_rx, disc_rx) =
            ActiveSessionHandle::new(
                2,
                SessionId::default(),
                NodeId::from_low_u64_be(56),
                addr,
                false,
                vec![
                    ProtocolInfo {
                        protocol: *b"hsb",
                        version: ProtocolVersion(1),
                    },
                    ProtocolInfo {
                        protocol: *b"cfx",
                        version: ProtocolVersion(1),
                    },
                ],
                0,
            );
        let (done_tx, _done_rx) = watch::channel(false);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let laddr = listener.local_addr().unwrap();
        let (c, s) = tokio::join!(TcpStream::connect(laddr), listener.accept());
        let mut client = c.unwrap();
        let (server, _) = s.unwrap();
        let task = tokio::spawn(run_active_session_with_first_frame_timeout(
            server,
            BytesMut::new(),
            handle,
            high_rx,
            normal_rx,
            low_rx,
            disc_rx,
            shard,
            event_tx,
            shared,
            None,
            None,
            done_tx,
            Duration::from_millis(180),
        ));

        let connected_done_tx = match shard_rx.recv().await.unwrap() {
            SessionCallback::Connected {
                on_connected_done, ..
            } => on_connected_done.unwrap(),
            _ => panic!("expected Connected"),
        };
        // Fill the remaining non-reserved slot so shard.send(msg) blocks.
        let (b_tx, _b_rx) = tokio::sync::oneshot::channel();
        shard_tx.try_send(SessionCallback::Barrier(b_tx)).unwrap();
        let _ = connected_done_tx.send(());

        let codec = ConfluxFrameCodec::default();
        let hsb_frame =
            SessionPacket::assemble(PACKET_USER, 0, Some(*b"hsb"), vec![2; 16])
                .unwrap();
        let cfx_frame =
            SessionPacket::assemble(PACKET_USER, 0, Some(*b"cfx"), vec![8; 16])
                .unwrap();
        write_frame(&mut client, &codec, hsb_frame).await.unwrap();
        write_frame(&mut client, &codec, cfx_frame).await.unwrap();

        let closed =
            tokio::time::timeout(Duration::from_secs(1), event_rx.recv())
                .await
                .expect("shard.send wait must honor first frame timeout")
                .unwrap();
        match closed {
            SwarmEvent::SessionClosed { op, reason, .. } => {
                assert!(
                    op.is_none(),
                    "local dispatch backpressure on mixed hsb/cfx session must not penalize peer"
                );
                assert_eq!(reason, "dispatch congestion timeout");
            }
            _ => panic!("expected SessionClosed"),
        }
        task.await.unwrap();
    }

    #[tokio::test]
    async fn connected_callback_timeout_closes_stalled_session() {
        let cfg = NetworkConfiguration::new_with_port(
            1,
            0,
            crate::DiscoveryConfiguration::default(),
        );
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);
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
            handlers: parking_lot::RwLock::new(std::collections::HashMap::new()),
            handler_regs: parking_lot::RwLock::new(std::collections::HashMap::new()),
            next_handler_reg_id: std::sync::atomic::AtomicU64::new(1),
            router: crate::runtime::session_router::SessionRouter::new(),
            node_db: Arc::new(parking_lot::RwLock::new(
                crate::node_database::NodeDatabase::new(None, 1),
            )),
            reserved_nodes: parking_lot::RwLock::new(
                std::collections::HashSet::new(),
            ),
            pos_public_key: None,
            delay: None,
            swarm_tx,
            dispatch: std::sync::OnceLock::new(),
            rt_handle: tokio::runtime::Handle::current(),
            shutdown_rx,
            nat_ready,
            receive_byte_budget: Arc::new(tokio::sync::Semaphore::new(crate::runtime::session_active::AGGREGATE_RECEIVE_BYTE_BUDGET)),
        });
        let (shard_tx, mut shard_rx) = mpsc::channel(4);
        let shard = ShardHandle {
            tx: shard_tx,
            byte_budget: Arc::new(tokio::sync::Semaphore::new(1024)),
            closed: Arc::new(AtomicBool::new(false)),
        };
        let (event_tx, mut event_rx) = mpsc::unbounded_channel();
        let (handle, high_rx, normal_rx, low_rx, disc_rx) =
            ActiveSessionHandle::new(
                3,
                SessionId::default(),
                NodeId::from_low_u64_be(57),
                addr,
                false,
                vec![ProtocolInfo {
                    protocol: *b"cfx",
                    version: ProtocolVersion(1),
                }],
                0,
            );
        let (done_tx, _done_rx) = watch::channel(false);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let laddr = listener.local_addr().unwrap();
        let (c, s) = tokio::join!(TcpStream::connect(laddr), listener.accept());
        let _client = c.unwrap();
        let (server, _) = s.unwrap();
        let task = tokio::spawn(run_active_session_with_timeouts(
            server,
            BytesMut::new(),
            handle,
            high_rx,
            normal_rx,
            low_rx,
            disc_rx,
            shard,
            event_tx,
            shared,
            None,
            None,
            done_tx,
            Duration::from_secs(5),
            Duration::from_millis(120),
            DISPATCH_CONGESTION_TIMEOUT,
        ));

        // Hold `connected_done_tx` open without acknowledging Connected.
        let _held_connected_done = match shard_rx.recv().await.unwrap() {
            SessionCallback::Connected {
                on_connected_done, ..
            } => on_connected_done.unwrap(),
            _ => panic!("expected Connected"),
        };

        let closed =
            tokio::time::timeout(Duration::from_secs(1), event_rx.recv())
                .await
                .expect("stalled Connected callback must time out")
                .unwrap();
        match closed {
            SwarmEvent::SessionClosed { reason, .. } => {
                assert_eq!(reason, "connected callback timeout");
            }
            _ => panic!("expected SessionClosed"),
        }
        task.await.unwrap();
    }

    #[tokio::test]
    async fn slow_body_read_does_not_starve_other_session_on_same_shard() {
        let cfg = NetworkConfiguration::new_with_port(
            1,
            0,
            crate::DiscoveryConfiguration::default(),
        );
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);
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
            handlers: parking_lot::RwLock::new(std::collections::HashMap::new()),
            handler_regs: parking_lot::RwLock::new(std::collections::HashMap::new()),
            next_handler_reg_id: std::sync::atomic::AtomicU64::new(1),
            router: crate::runtime::session_router::SessionRouter::new(),
            node_db: Arc::new(parking_lot::RwLock::new(
                crate::node_database::NodeDatabase::new(None, 1),
            )),
            reserved_nodes: parking_lot::RwLock::new(
                std::collections::HashSet::new(),
            ),
            pos_public_key: None,
            delay: None,
            swarm_tx,
            dispatch: std::sync::OnceLock::new(),
            rt_handle: tokio::runtime::Handle::current(),
            shutdown_rx,
            nat_ready,
            receive_byte_budget: Arc::new(tokio::sync::Semaphore::new(crate::runtime::session_active::AGGREGATE_RECEIVE_BYTE_BUDGET)),
        });
        shared.handlers.write().insert(*b"cfx", Arc::new(NoopHandler));
        let (shard_tx, mut shard_rx) = mpsc::channel(8);
        let shared_shard = ShardHandle {
            tx: shard_tx,
            byte_budget: Arc::new(tokio::sync::Semaphore::new(
                DISPATCH_SHARD_BYTE_BUDGET,
            )),
            closed: Arc::new(AtomicBool::new(false)),
        };

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let laddr = listener.local_addr().unwrap();
        let (c1, s1) = tokio::join!(TcpStream::connect(laddr), listener.accept());
        let (c2, s2) = tokio::join!(TcpStream::connect(laddr), listener.accept());
        let mut slow_client = c1.unwrap();
        let mut fast_client = c2.unwrap();
        let (slow_server, _) = s1.unwrap();
        let (fast_server, _) = s2.unwrap();

        let (ev_tx1, _ev_rx1) = mpsc::unbounded_channel();
        let (ev_tx2, _ev_rx2) = mpsc::unbounded_channel();
        let (d1, _dr1) = watch::channel(false);
        let (d2, _dr2) = watch::channel(false);
        let (h1, hi1, n1, l1, disc1) = ActiveSessionHandle::new(
            11,
            SessionId::default(),
            NodeId::from_low_u64_be(71),
            addr,
            false,
            vec![ProtocolInfo {
                protocol: *b"cfx",
                version: ProtocolVersion(1),
            }],
            0,
        );
        let (h2, hi2, n2, l2, disc2) = ActiveSessionHandle::new(
            12,
            SessionId::default(),
            NodeId::from_low_u64_be(72),
            addr,
            false,
            vec![ProtocolInfo {
                protocol: *b"cfx",
                version: ProtocolVersion(1),
            }],
            0,
        );
        let slow_handle = h1.clone();
        let fast_handle = h2.clone();
        let t1 = tokio::spawn(run_active_session(
            slow_server,
            BytesMut::new(),
            h1,
            hi1,
            n1,
            l1,
            disc1,
            shared_shard.clone(),
            ev_tx1,
            shared.clone(),
            None,
            None,
            d1,
        ));
        let t2 = tokio::spawn(run_active_session(
            fast_server,
            BytesMut::new(),
            h2,
            hi2,
            n2,
            l2,
            disc2,
            shared_shard,
            ev_tx2,
            shared,
            None,
            None,
            d2,
        ));

        for _ in 0..2 {
            if let SessionCallback::Connected {
                on_connected_done, ..
            } = shard_rx.recv().await.unwrap()
            {
                let _ = on_connected_done.unwrap().send(());
            }
        }

        // Slow session declares a large 1 MB frame and drip-feeds only 1 byte.
        let mut hdr = [0u8; DATA_LEN_BYTES];
        hdr.copy_from_slice(&(1_000_000u32).to_le_bytes()[..DATA_LEN_BYTES]);
        slow_client.write_all(&hdr).await.unwrap();
        slow_client.write_all(&[0xaa]).await.unwrap();

        // Fast session on the same shard must still deliver its frame promptly.
        let codec = ConfluxFrameCodec::default();
        let fast_frame =
            SessionPacket::assemble(PACKET_USER, 0, Some(*b"cfx"), vec![7; 32])
                .unwrap();
        write_frame(&mut fast_client, &codec, fast_frame)
            .await
            .unwrap();

        let msg = tokio::time::timeout(Duration::from_secs(1), shard_rx.recv())
            .await
            .expect("fast session must not be starved by slow body read")
            .unwrap();
        assert!(matches!(msg, SessionCallback::Message { peer_id: 12, .. }));

        slow_handle.trigger_disconnect(DisconnectReason::DisconnectRequested);
        fast_handle.trigger_disconnect(DisconnectReason::DisconnectRequested);
        let _ = tokio::join!(t1, t2);
    }

    async fn make_session_test_shared(
        addr: SocketAddr,
    ) -> Arc<TokioSharedState> {
        let cfg = NetworkConfiguration::new_with_port(
            1,
            0,
            crate::DiscoveryConfiguration::default(),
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
            keys: Random.generate().unwrap(),
            config: cfg,
            local_address: addr,
            public_endpoint: Arc::new(parking_lot::RwLock::new(pub_ep)),
            protocols: parking_lot::RwLock::new(vec![]),
            minimum_peer_protocol_version: parking_lot::RwLock::new(vec![]),
            handlers: parking_lot::RwLock::new(std::collections::HashMap::new()),
            handler_regs: parking_lot::RwLock::new(
                std::collections::HashMap::new(),
            ),
            next_handler_reg_id: std::sync::atomic::AtomicU64::new(1),
            router: crate::runtime::session_router::SessionRouter::new(),
            node_db: Arc::new(parking_lot::RwLock::new(
                crate::node_database::NodeDatabase::new(None, 1),
            )),
            reserved_nodes: parking_lot::RwLock::new(
                std::collections::HashSet::new(),
            ),
            pos_public_key: None,
            delay: None,
            swarm_tx,
            dispatch: std::sync::OnceLock::new(),
            rt_handle: tokio::runtime::Handle::current(),
            shutdown_rx,
            nat_ready,
            receive_byte_budget: Arc::new(tokio::sync::Semaphore::new(crate::runtime::session_active::AGGREGATE_RECEIVE_BYTE_BUDGET)),
        });
        shared.handlers.write().insert(*b"cfx", Arc::new(NoopHandler));
        shared
    }

    #[tokio::test]
    async fn connected_callback_timeout_fires_while_waiting_for_shard_reserve_or_send()
    {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);
        let shared = make_session_test_shared(addr).await;
        // Capacity 1 filled so shard.reserve_owned() blocks.
        let (shard_tx, _shard_rx) = mpsc::channel(1);
        let (b_tx, _b_rx) = tokio::sync::oneshot::channel();
        shard_tx.try_send(SessionCallback::Barrier(b_tx)).unwrap();
        let shard = ShardHandle {
            tx: shard_tx,
            byte_budget: Arc::new(tokio::sync::Semaphore::new(1024)),
            closed: Arc::new(AtomicBool::new(false)),
        };
        let (event_tx, mut event_rx) = mpsc::unbounded_channel();
        let (handle, high_rx, normal_rx, low_rx, disc_rx) =
            ActiveSessionHandle::new(
                91,
                SessionId::default(),
                NodeId::from_low_u64_be(91),
                addr,
                false,
                vec![ProtocolInfo {
                    protocol: *b"cfx",
                    version: ProtocolVersion(1),
                }],
                0,
            );
        let (done_tx, _done_rx) = watch::channel(false);
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let laddr = listener.local_addr().unwrap();
        let (c, s) = tokio::join!(TcpStream::connect(laddr), listener.accept());
        let _client = c.unwrap();
        let (server, _) = s.unwrap();
        let task = tokio::spawn(run_active_session_with_timeouts(
            server,
            BytesMut::new(),
            handle,
            high_rx,
            normal_rx,
            low_rx,
            disc_rx,
            shard,
            event_tx,
            shared,
            None,
            None,
            done_tx,
            Duration::from_secs(5),
            Duration::from_millis(120),
            DISPATCH_CONGESTION_TIMEOUT,
        ));
        let closed =
            tokio::time::timeout(Duration::from_secs(1), event_rx.recv())
                .await
                .expect("reserve_owned wait must honor connected callback timeout")
                .unwrap();
        match closed {
            SwarmEvent::SessionClosed { op, reason, .. } => {
                assert!(op.is_none());
                assert_eq!(reason, "connected callback timeout");
            }
            _ => panic!("expected SessionClosed"),
        }
        task.await.unwrap();
    }

    #[tokio::test]
    async fn connected_callback_timeout_fires_even_after_required_frame_enqueued()
    {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);
        let shared = make_session_test_shared(addr).await;
        let (shard_tx, mut shard_rx) = mpsc::channel(8);
        let shard = ShardHandle {
            tx: shard_tx,
            byte_budget: Arc::new(tokio::sync::Semaphore::new(
                DISPATCH_SHARD_BYTE_BUDGET,
            )),
            closed: Arc::new(AtomicBool::new(false)),
        };
        let (event_tx, mut event_rx) = mpsc::unbounded_channel();
        let (handle, high_rx, normal_rx, low_rx, disc_rx) =
            ActiveSessionHandle::new(
                92,
                SessionId::default(),
                NodeId::from_low_u64_be(92),
                addr,
                false,
                vec![ProtocolInfo {
                    protocol: *b"cfx",
                    version: ProtocolVersion(1),
                }],
                0,
            );
        let (done_tx, _done_rx) = watch::channel(false);
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let laddr = listener.local_addr().unwrap();
        let (c, s) = tokio::join!(TcpStream::connect(laddr), listener.accept());
        let mut client = c.unwrap();
        let (server, _) = s.unwrap();
        let task = tokio::spawn(run_active_session_with_timeouts(
            server,
            BytesMut::new(),
            handle,
            high_rx,
            normal_rx,
            low_rx,
            disc_rx,
            shard,
            event_tx,
            shared,
            None,
            None,
            done_tx,
            Duration::from_secs(5),
            Duration::from_millis(160),
            DISPATCH_CONGESTION_TIMEOUT,
        ));
        // Hold `connected_done_tx` open (simulating stalled on_peer_connected).
        let _held_connected_done = match shard_rx.recv().await.unwrap() {
            SessionCallback::Connected {
                on_connected_done, ..
            } => on_connected_done.unwrap(),
            _ => panic!("expected Connected"),
        };
        // Enqueue a valid required `cfx` frame behind the stalled Connected callback.
        let codec = ConfluxFrameCodec::default();
        let cfx_frame =
            SessionPacket::assemble(PACKET_USER, 0, Some(*b"cfx"), vec![9; 16])
                .unwrap();
        write_frame(&mut client, &codec, cfx_frame).await.unwrap();
        let msg = tokio::time::timeout(Duration::from_secs(1), shard_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(msg, SessionCallback::Message { .. }));

        let closed =
            tokio::time::timeout(Duration::from_secs(1), event_rx.recv())
                .await
                .expect("connected callback timeout must stay active after frame enqueue")
                .unwrap();
        match closed {
            SwarmEvent::SessionClosed { op, reason, .. } => {
                assert!(op.is_none());
                assert_eq!(reason, "connected callback timeout");
            }
            _ => panic!("expected SessionClosed"),
        }
        task.await.unwrap();
    }

    #[tokio::test]
    async fn required_frame_dispatch_congestion_timeout_does_not_penalize_peer() {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);
        let shared = make_session_test_shared(addr).await;
        let (shard_tx, mut shard_rx) = mpsc::channel(8);
        let byte_budget = Arc::new(tokio::sync::Semaphore::new(1024));
        let held_permit = byte_budget
            .clone()
            .acquire_many_owned(1024)
            .await
            .unwrap();
        let shard = ShardHandle {
            tx: shard_tx,
            byte_budget,
            closed: Arc::new(AtomicBool::new(false)),
        };
        let (event_tx, mut event_rx) = mpsc::unbounded_channel();
        let (handle, high_rx, normal_rx, low_rx, disc_rx) =
            ActiveSessionHandle::new(
                93,
                SessionId::default(),
                NodeId::from_low_u64_be(93),
                addr,
                false,
                vec![ProtocolInfo {
                    protocol: *b"cfx",
                    version: ProtocolVersion(1),
                }],
                0,
            );
        let (done_tx, _done_rx) = watch::channel(false);
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let laddr = listener.local_addr().unwrap();
        let (c, s) = tokio::join!(TcpStream::connect(laddr), listener.accept());
        let mut client = c.unwrap();
        let (server, _) = s.unwrap();
        let task = tokio::spawn(run_active_session_with_first_frame_timeout(
            server,
            BytesMut::new(),
            handle,
            high_rx,
            normal_rx,
            low_rx,
            disc_rx,
            shard,
            event_tx,
            shared,
            None,
            None,
            done_tx,
            Duration::from_millis(160),
        ));
        let connected_done_tx = match shard_rx.recv().await.unwrap() {
            SessionCallback::Connected {
                on_connected_done, ..
            } => on_connected_done.unwrap(),
            _ => panic!("expected Connected"),
        };
        let _ = connected_done_tx.send(());
        let codec = ConfluxFrameCodec::default();
        let cfx_frame =
            SessionPacket::assemble(PACKET_USER, 0, Some(*b"cfx"), vec![3; 16])
                .unwrap();
        write_frame(&mut client, &codec, cfx_frame).await.unwrap();

        let closed =
            tokio::time::timeout(Duration::from_secs(1), event_rx.recv())
                .await
                .expect("dispatch congestion timeout must close session")
                .unwrap();
        match closed {
            SwarmEvent::SessionClosed { op, reason, .. } => {
                assert!(
                    op.is_none(),
                    "local dispatch congestion must not penalize peer"
                );
                assert_eq!(reason, "dispatch congestion timeout");
            }
            _ => panic!("expected SessionClosed"),
        }
        task.await.unwrap();
        drop(held_permit);
    }

    #[tokio::test]
    async fn buf_reader_coalesces_back_to_back_frames_into_single_poll_read() {
        use std::pin::Pin;
        use std::task::{Context, Poll};

        struct CountingReader {
            data: Vec<u8>,
            pos: usize,
            reads: Arc<std::sync::atomic::AtomicUsize>,
        }
        impl tokio::io::AsyncRead for CountingReader {
            fn poll_read(
                mut self: Pin<&mut Self>, _cx: &mut Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                self.reads.fetch_add(1, Ordering::SeqCst);
                let rem = &self.data[self.pos..];
                let n = rem.len().min(buf.remaining());
                buf.put_slice(&rem[..n]);
                self.pos += n;
                Poll::Ready(Ok(()))
            }
        }

        let codec = ConfluxFrameCodec::default();
        let mut wire_buf = BytesMut::new();
        for i in 0..4u8 {
            let payload = vec![i; 8];
            codec.encode_slice(&payload, &mut wire_buf).unwrap();
        }
        let wire = wire_buf.to_vec();
        let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut reader = tokio::io::BufReader::with_capacity(
            8 * 1024,
            CountingReader {
                data: wire,
                pos: 0,
                reads: reads.clone(),
            },
        );
        let mut read_buf = BytesMut::new();
        let mut partial_deadline = None;
        for i in 0..4u8 {
            let len = read_next_frame_header(
                &mut reader,
                &mut read_buf,
                &codec,
                None,
                Duration::from_secs(5),
                &mut partial_deadline,
                |_| {},
            )
            .await
            .ok()
            .flatten()
            .unwrap();
            assert_eq!(len, 8);
            let frame =
                crate::wire::frame::read_frame_with_progress(&mut reader, &mut read_buf, &codec, |_| {})
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(&frame[..], &vec![i; 8][..]);
        }
        assert_eq!(reads.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn partial_header_deadline_is_not_reset_on_retry() {
        let codec = ConfluxFrameCodec::default();
        let (mut writer, mut reader) = tokio::io::duplex(64);
        let mut read_buf = BytesMut::new();
        let mut partial_deadline = None;
        let header_timeout = Duration::from_millis(200);

        writer.write_all(&[10]).await.unwrap();
        let start = tokio::time::Instant::now();
        {
            let mut fut = Box::pin(read_next_frame_header(
                &mut reader,
                &mut read_buf,
                &codec,
                None,
                header_timeout,
                &mut partial_deadline,
                |_| {},
            ));
            tokio::select! {
                _ = &mut fut => panic!("must not complete after 1 byte"),
                _ = tokio::time::sleep(Duration::from_millis(120)) => {}
            }
            // Drop `fut` to simulate `connected_done_rx` cancelling the select arm.
        }
        assert!(partial_deadline.is_some());
        let err = read_next_frame_header(
            &mut reader,
            &mut read_buf,
            &codec,
            None,
            header_timeout,
            &mut partial_deadline,
            |_| {},
        )
        .await;
        let elapsed = start.elapsed();
        assert!(matches!(err, Err(HeaderReadError::HeaderTimeout)));
        assert!(
            elapsed < Duration::from_millis(320),
            "partial header deadline must not reset on retry (elapsed={:?})",
            elapsed
        );
    }

    #[tokio::test]
    async fn established_quiet_session_times_out_on_dispatch_byte_budget_and_shard_send()
    {
        for block_byte_budget in [true, false] {
            let cfg = NetworkConfiguration::new_with_port(
                1,
                0,
                crate::DiscoveryConfiguration::default(),
            );
            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323);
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
                handlers: parking_lot::RwLock::new(std::collections::HashMap::new()),
                handler_regs: parking_lot::RwLock::new(
                    std::collections::HashMap::new(),
                ),
                next_handler_reg_id: std::sync::atomic::AtomicU64::new(1),
                router: crate::runtime::session_router::SessionRouter::new(),
                node_db: Arc::new(parking_lot::RwLock::new(
                    crate::node_database::NodeDatabase::new(None, 1),
                )),
                reserved_nodes: parking_lot::RwLock::new(
                    std::collections::HashSet::new(),
                ),
                pos_public_key: None,
                delay: None,
                swarm_tx,
                dispatch: std::sync::OnceLock::new(),
                rt_handle: tokio::runtime::Handle::current(),
                shutdown_rx,
                nat_ready,
                receive_byte_budget: Arc::new(tokio::sync::Semaphore::new(crate::runtime::session_active::AGGREGATE_RECEIVE_BYTE_BUDGET)),
            });
            shared
                .handlers
                .write()
                .insert(*b"hsb", Arc::new(NoopHandler));
            let (shard_tx, mut shard_rx) = mpsc::channel(2);
            let byte_budget = Arc::new(tokio::sync::Semaphore::new(1024));
            let _held_permit = if block_byte_budget {
                Some(
                    byte_budget
                        .clone()
                        .acquire_many_owned(1024)
                        .await
                        .unwrap(),
                )
            } else {
                None
            };
            let shard = ShardHandle {
                tx: shard_tx.clone(),
                byte_budget,
                closed: Arc::new(AtomicBool::new(false)),
            };
            let (event_tx, mut event_rx) = mpsc::unbounded_channel();
            let (handle, high_rx, normal_rx, low_rx, disc_rx) =
                ActiveSessionHandle::new(
                    if block_byte_budget { 91 } else { 92 },
                    SessionId::default(),
                    NodeId::from_low_u64_be(91),
                    addr,
                    false,
                    vec![ProtocolInfo {
                        protocol: *b"hsb",
                        version: ProtocolVersion(1),
                    }],
                    0,
                );
            let (done_tx, _done_rx) = watch::channel(false);
            let listener =
                tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let laddr = listener.local_addr().unwrap();
            let (c, s) =
                tokio::join!(TcpStream::connect(laddr), listener.accept());
            let mut client = c.unwrap();
            let (server, _) = s.unwrap();
            let task = tokio::spawn(run_active_session_with_timeouts(
                server,
                BytesMut::new(),
                handle,
                high_rx,
                normal_rx,
                low_rx,
                disc_rx,
                shard,
                event_tx,
                shared,
                None,
                None,
                done_tx,
                Duration::from_secs(5),
                Duration::from_secs(5),
                Duration::from_millis(160),
            ));
            let connected_done_tx = match shard_rx.recv().await.unwrap() {
                SessionCallback::Connected {
                    on_connected_done, ..
                } => on_connected_done.unwrap(),
                _ => panic!("expected Connected"),
            };
            if !block_byte_budget {
                let (b_tx, _b_rx) = tokio::sync::oneshot::channel();
                shard_tx.try_send(SessionCallback::Barrier(b_tx)).unwrap();
            }
            let _ = connected_done_tx.send(());

            let codec = ConfluxFrameCodec::default();
            let hsb_frame =
                SessionPacket::assemble(PACKET_USER, 0, Some(*b"hsb"), vec![5; 16])
                    .unwrap();
            write_frame(&mut client, &codec, hsb_frame).await.unwrap();

            let closed =
                tokio::time::timeout(Duration::from_secs(1), event_rx.recv())
                    .await
                    .expect("established session must time out on stalled dispatch")
                    .unwrap();
            match closed {
                SwarmEvent::SessionClosed { op, reason, .. } => {
                    assert!(
                        op.is_none(),
                        "block_byte_budget={}: dispatch congestion must not penalize peer",
                        block_byte_budget
                    );
                    assert_eq!(reason, "dispatch congestion timeout");
                }
                _ => panic!("expected SessionClosed"),
            }
            task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn aggregate_receive_budget_bounds_buffered_payloads_and_releases_on_cancel()
    {
        use crate::{
            keylib::{Generator, Random},
            node_database::NodeDatabase,
            node_table::{NodeEndpoint, NodeId},
            runtime::{
                dispatch::{DispatchPool, SessionCallback},
                session_router::{ActiveSessionHandle, SessionRouter},
                TokioSharedState,
            },
            NetworkConfiguration, ProtocolInfo, ProtocolVersion, SessionId,
        };
        use std::{
            collections::{HashMap, HashSet},
            sync::OnceLock,
        };
        use tokio::net::{TcpListener, TcpStream};

        let keys = Random.generate().unwrap();
        let (swarm_tx, _swarm_rx) = mpsc::unbounded_channel();
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let (_nat_tx, nat_rx) = watch::channel(true);
        let shared = Arc::new(TokioSharedState {
            network_id: 1,
            keys,
            config: NetworkConfiguration::new(
                1,
                crate::DiscoveryConfiguration::default(),
            ),
            local_address: "127.0.0.1:0".parse().unwrap(),
            public_endpoint: Arc::new(parking_lot::RwLock::new(NodeEndpoint {
                address: "127.0.0.1:0".parse().unwrap(),
                udp_port: 0,
            })),
            protocols: parking_lot::RwLock::new(Vec::new()),
            minimum_peer_protocol_version: parking_lot::RwLock::new(Vec::new()),
            handlers: parking_lot::RwLock::new({
                struct Dummy;
                impl crate::NetworkProtocolHandler for Dummy {
                    fn minimum_supported_version(&self) -> ProtocolVersion {
                        ProtocolVersion(1)
                    }
                    fn initialize(&self, _: &dyn crate::NetworkContext) {}
                    fn on_message(
                        &self, _: &dyn crate::NetworkContext, _: &NodeId,
                        _: &[u8],
                    ) {
                    }
                    fn on_peer_connected(
                        &self, _: &dyn crate::NetworkContext, _: &NodeId,
                        _: ProtocolVersion,
                        _: Option<(ConsensusPublicKey, ConsensusVRFPublicKey)>,
                    ) {
                    }
                    fn on_peer_disconnected(
                        &self, _: &dyn crate::NetworkContext, _: &NodeId,
                    ) {
                    }
                    fn on_timeout(
                        &self, _: &dyn crate::NetworkContext,
                        _: crate::TimerToken,
                    ) {
                    }
                    fn send_local_message(
                        &self, _: &dyn crate::NetworkContext, _: Vec<u8>,
                    ) {
                    }
                    fn on_work_dispatch(
                        &self, _: &dyn crate::NetworkContext,
                        _: crate::HandlerWorkType,
                    ) {
                    }
                }
                let mut m: HashMap<
                    crate::ProtocolId,
                    Arc<dyn crate::NetworkProtocolHandler + Sync>,
                > = HashMap::new();
                m.insert(*b"hsb", Arc::new(Dummy));
                m
            }),
            handler_regs: parking_lot::RwLock::new(HashMap::new()),
            next_handler_reg_id: std::sync::atomic::AtomicU64::new(1),
            router: SessionRouter::new(),
            node_db: Arc::new(parking_lot::RwLock::new(NodeDatabase::new(
                None, 0,
            ))),
            reserved_nodes: parking_lot::RwLock::new(HashSet::new()),
            pos_public_key: None,
            delay: None,
            swarm_tx,
            dispatch: OnceLock::new(),
            rt_handle: tokio::runtime::Handle::current(),
            shutdown_rx,
            nat_ready: nat_rx,
            receive_byte_budget: Arc::new(tokio::sync::Semaphore::new(256)),
        });
        let _ = std::mem::size_of::<DispatchPool>();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (server, peer_addr) = listener.accept().await.unwrap();

        let (shard_tx, mut shard_rx) = mpsc::channel(4);
        // Exhaust dispatch byte budget so session 1 holds its payload + recv permit.
        let shard_budget = Arc::new(tokio::sync::Semaphore::new(0));
        let shard = ShardHandle {
            tx: shard_tx,
            byte_budget: shard_budget,
            closed: Arc::new(AtomicBool::new(false)),
        };
        let node_id = NodeId::random();
        let (handle, high_rx, normal_rx, low_rx, disconnect_rx) =
            ActiveSessionHandle::new(
                701,
                SessionId::default(),
                node_id,
                peer_addr,
                false,
                vec![ProtocolInfo {
                    protocol: *b"hsb",
                    version: ProtocolVersion(1),
                }],
                0,
            );
        let (event_tx, _event_rx) = mpsc::unbounded_channel();
        let (done_tx, _done_rx) = watch::channel(false);
        let task = tokio::spawn(run_active_session_with_timeouts(
            server,
            BytesMut::new(),
            handle.clone(),
            high_rx,
            normal_rx,
            low_rx,
            disconnect_rx,
            shard,
            event_tx,
            shared.clone(),
            None,
            None,
            done_tx,
            Duration::from_secs(5),
            Duration::from_secs(5),
            Duration::from_secs(5),
        ));
        if let SessionCallback::Connected {
            on_connected_done: Some(tx),
            ..
        } = shard_rx.recv().await.unwrap()
        {
            let _ = tx.send(());
        }
        let codec = ConfluxFrameCodec::default();
        let frame =
            SessionPacket::assemble(PACKET_USER, 0, Some(*b"hsb"), vec![1; 180])
                .unwrap();
        write_frame(&mut client, &codec, frame).await.unwrap();

        tokio::time::timeout(Duration::from_secs(1), async {
            while shared.receive_byte_budget.available_permits() == 256 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("receive_byte_budget must be charged while stalled on shard budget");
        assert!(shared.receive_byte_budget.available_permits() < 100);

        handle.trigger_disconnect(DisconnectReason::DisconnectRequested);
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(shared.receive_byte_budget.available_permits(), 256);
    }

    #[tokio::test]
    async fn concurrent_large_frames_do_not_deadlock_aggregate_receive_budget() {
        use crate::{
            keylib::{Generator, Random},
            node_database::NodeDatabase,
            node_table::{NodeEndpoint, NodeId},
            runtime::{
                dispatch::SessionCallback,
                session_router::{ActiveSessionHandle, SessionRouter},
                TokioSharedState,
            },
            NetworkConfiguration, ProtocolInfo, ProtocolVersion, SessionId,
        };
        use std::{
            collections::{HashMap, HashSet},
            sync::OnceLock,
        };
        use tokio::net::{TcpListener, TcpStream};

        struct Dummy;
        impl crate::NetworkProtocolHandler for Dummy {
            fn minimum_supported_version(&self) -> ProtocolVersion {
                ProtocolVersion(1)
            }
            fn initialize(&self, _: &dyn crate::NetworkContext) {}
            fn on_message(
                &self, _: &dyn crate::NetworkContext, _: &NodeId, _: &[u8],
            ) {
            }
            fn on_peer_connected(
                &self, _: &dyn crate::NetworkContext, _: &NodeId,
                _: ProtocolVersion,
                _: Option<(ConsensusPublicKey, ConsensusVRFPublicKey)>,
            ) {
            }
            fn on_peer_disconnected(
                &self, _: &dyn crate::NetworkContext, _: &NodeId,
            ) {
            }
            fn on_timeout(
                &self, _: &dyn crate::NetworkContext, _: crate::TimerToken,
            ) {
            }
            fn send_local_message(
                &self, _: &dyn crate::NetworkContext, _: Vec<u8>,
            ) {
            }
            fn on_work_dispatch(
                &self, _: &dyn crate::NetworkContext, _: crate::HandlerWorkType,
            ) {
            }
        }

        const BUDGET: usize = 40 * 1024;
        const PAYLOAD_LEN: usize = 10 * 1024;
        const SESSIONS: usize = 5;

        let keys = Random.generate().unwrap();
        let (swarm_tx, _swarm_rx) = mpsc::unbounded_channel();
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let (_nat_tx, nat_rx) = watch::channel(true);
        let mut handlers: HashMap<
            crate::ProtocolId,
            Arc<dyn crate::NetworkProtocolHandler + Sync>,
        > = HashMap::new();
        handlers.insert(*b"hsb", Arc::new(Dummy));
        let shared = Arc::new(TokioSharedState {
            network_id: 1,
            keys,
            config: NetworkConfiguration::new(
                1,
                crate::DiscoveryConfiguration::default(),
            ),
            local_address: "127.0.0.1:0".parse().unwrap(),
            public_endpoint: Arc::new(parking_lot::RwLock::new(NodeEndpoint {
                address: "127.0.0.1:0".parse().unwrap(),
                udp_port: 0,
            })),
            protocols: parking_lot::RwLock::new(Vec::new()),
            minimum_peer_protocol_version: parking_lot::RwLock::new(Vec::new()),
            handlers: parking_lot::RwLock::new(handlers),
            handler_regs: parking_lot::RwLock::new(HashMap::new()),
            next_handler_reg_id: std::sync::atomic::AtomicU64::new(1),
            router: SessionRouter::new(),
            node_db: Arc::new(parking_lot::RwLock::new(NodeDatabase::new(
                None, 0,
            ))),
            reserved_nodes: parking_lot::RwLock::new(HashSet::new()),
            nat_ready: nat_rx,
            swarm_tx,
            shutdown_rx,
            pos_public_key: None,
            dispatch: OnceLock::new(),
            rt_handle: tokio::runtime::Handle::current(),
            delay: None,
            receive_byte_budget: Arc::new(tokio::sync::Semaphore::new(BUDGET)),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut tasks = Vec::new();
        let mut shard_rxs = Vec::new();
        let mut handles = Vec::new();

        for i in 0..SESSIONS {
            let (mut client, (server, peer_addr)) = tokio::join!(
                async { TcpStream::connect(addr).await.unwrap() },
                async { listener.accept().await.unwrap() }
            );
            let (shard_tx, shard_rx) = mpsc::channel(4);
            let shard = ShardHandle {
                tx: shard_tx,
                byte_budget: Arc::new(tokio::sync::Semaphore::new(64 * 1024)),
                closed: Arc::new(AtomicBool::new(false)),
            };
            let (handle, high_rx, normal_rx, low_rx, disconnect_rx) =
                ActiveSessionHandle::new(
                    800 + i,
                    SessionId::default(),
                    NodeId::random(),
                    peer_addr,
                    false,
                    vec![ProtocolInfo {
                        protocol: *b"hsb",
                        version: ProtocolVersion(1),
                    }],
                    0,
                );
            let (event_tx, _event_rx) = mpsc::unbounded_channel();
            let (done_tx, _done_rx) = watch::channel(false);
            let task = tokio::spawn(run_active_session_with_timeouts(
                server,
                BytesMut::new(),
                handle.clone(),
                high_rx,
                normal_rx,
                low_rx,
                disconnect_rx,
                shard,
                event_tx,
                shared.clone(),
                None,
                None,
                done_tx,
                Duration::from_secs(5),
                Duration::from_secs(5),
                Duration::from_secs(5),
            ));
            let frame = SessionPacket::assemble(
                PACKET_USER,
                0,
                Some(*b"hsb"),
                vec![i as u8; PAYLOAD_LEN],
            )
            .unwrap();
            let codec = ConfluxFrameCodec::default();
            tokio::spawn(async move {
                write_frame(&mut client, &codec, frame).await.unwrap();
                let _hold = client;
                tokio::time::sleep(Duration::from_secs(2)).await;
            });
            tasks.push(task);
            shard_rxs.push(shard_rx);
            handles.push(handle);
        }

        let mut received = 0usize;
        for mut rx in shard_rxs {
            tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    match rx.recv().await.unwrap() {
                        SessionCallback::Connected {
                            on_connected_done: Some(tx),
                            ..
                        } => {
                            let _ = tx.send(());
                        }
                        SessionCallback::Message { .. } => {
                            received += 1;
                            break;
                        }
                        _ => {}
                    }
                }
            })
            .await
            .expect("all concurrent frames must complete without receive-budget deadlock");
        }
        assert_eq!(received, SESSIONS);
        for h in handles {
            h.trigger_disconnect(DisconnectReason::DisconnectRequested);
        }
        for t in tasks {
            let _ = tokio::time::timeout(Duration::from_secs(1), t).await;
        }
        assert_eq!(shared.receive_byte_budget.available_permits(), BUDGET);
    }

    #[tokio::test]
    async fn receive_budget_congestion_timeout_does_not_penalize_peer() {
        use crate::{
            keylib::{Generator, Random},
            node_database::NodeDatabase,
            node_table::{NodeEndpoint, NodeId},
            runtime::{
                dispatch::SessionCallback,
                session_router::{ActiveSessionHandle, SessionRouter},
                TokioSharedState,
            },
            NetworkConfiguration, ProtocolInfo, ProtocolVersion, SessionId,
        };
        use std::{
            collections::{HashMap, HashSet},
            sync::OnceLock,
        };
        use tokio::net::{TcpListener, TcpStream};

        struct Dummy;
        impl crate::NetworkProtocolHandler for Dummy {
            fn minimum_supported_version(&self) -> ProtocolVersion {
                ProtocolVersion(1)
            }
            fn initialize(&self, _: &dyn crate::NetworkContext) {}
            fn on_message(
                &self, _: &dyn crate::NetworkContext, _: &NodeId, _: &[u8],
            ) {
            }
            fn on_peer_connected(
                &self, _: &dyn crate::NetworkContext, _: &NodeId,
                _: ProtocolVersion,
                _: Option<(ConsensusPublicKey, ConsensusVRFPublicKey)>,
            ) {
            }
            fn on_peer_disconnected(
                &self, _: &dyn crate::NetworkContext, _: &NodeId,
            ) {
            }
            fn on_timeout(
                &self, _: &dyn crate::NetworkContext, _: crate::TimerToken,
            ) {
            }
            fn send_local_message(
                &self, _: &dyn crate::NetworkContext, _: Vec<u8>,
            ) {
            }
            fn on_work_dispatch(
                &self, _: &dyn crate::NetworkContext, _: crate::HandlerWorkType,
            ) {
            }
        }

        let keys = Random.generate().unwrap();
        let (swarm_tx, _swarm_rx) = mpsc::unbounded_channel();
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let (_nat_tx, nat_rx) = watch::channel(true);
        let recv_budget = Arc::new(tokio::sync::Semaphore::new(64));
        let _held = recv_budget.clone().acquire_many_owned(64).await.unwrap();
        let mut handlers: HashMap<
            crate::ProtocolId,
            Arc<dyn crate::NetworkProtocolHandler + Sync>,
        > = HashMap::new();
        handlers.insert(*b"cfx", Arc::new(Dummy));
        let shared = Arc::new(TokioSharedState {
            network_id: 1,
            keys,
            config: NetworkConfiguration::new(
                1,
                crate::DiscoveryConfiguration::default(),
            ),
            local_address: "127.0.0.1:0".parse().unwrap(),
            public_endpoint: Arc::new(parking_lot::RwLock::new(NodeEndpoint {
                address: "127.0.0.1:0".parse().unwrap(),
                udp_port: 0,
            })),
            protocols: parking_lot::RwLock::new(Vec::new()),
            minimum_peer_protocol_version: parking_lot::RwLock::new(Vec::new()),
            handlers: parking_lot::RwLock::new(handlers),
            handler_regs: parking_lot::RwLock::new(HashMap::new()),
            next_handler_reg_id: std::sync::atomic::AtomicU64::new(1),
            router: SessionRouter::new(),
            node_db: Arc::new(parking_lot::RwLock::new(NodeDatabase::new(
                None, 0,
            ))),
            reserved_nodes: parking_lot::RwLock::new(HashSet::new()),
            nat_ready: nat_rx,
            swarm_tx,
            shutdown_rx,
            pos_public_key: None,
            dispatch: OnceLock::new(),
            rt_handle: tokio::runtime::Handle::current(),
            delay: None,
            receive_byte_budget: recv_budget,
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (mut client, (server, peer_addr)) = tokio::join!(
            async { TcpStream::connect(addr).await.unwrap() },
            async { listener.accept().await.unwrap() }
        );
        let (shard_tx, mut shard_rx) = mpsc::channel(4);
        let shard = ShardHandle {
            tx: shard_tx,
            byte_budget: Arc::new(tokio::sync::Semaphore::new(64 * 1024)),
            closed: Arc::new(AtomicBool::new(false)),
        };
        let (handle, high_rx, normal_rx, low_rx, disconnect_rx) =
            ActiveSessionHandle::new(
                850,
                SessionId::default(),
                NodeId::random(),
                peer_addr,
                false,
                vec![ProtocolInfo {
                    protocol: *b"cfx",
                    version: ProtocolVersion(1),
                }],
                0,
            );
        let (event_tx, mut event_rx) = mpsc::unbounded_channel();
        let (done_tx, _done_rx) = watch::channel(false);
        let task = tokio::spawn(run_active_session_with_timeouts(
            server,
            BytesMut::new(),
            handle,
            high_rx,
            normal_rx,
            low_rx,
            disconnect_rx,
            shard,
            event_tx,
            shared,
            None,
            None,
            done_tx,
            Duration::from_secs(5),
            Duration::from_secs(5),
            Duration::from_millis(80),
        ));
        if let SessionCallback::Connected {
            on_connected_done: Some(tx),
            ..
        } = shard_rx.recv().await.unwrap()
        {
            let _ = tx.send(());
        }
        let codec = ConfluxFrameCodec::default();
        let frame =
            SessionPacket::assemble(PACKET_USER, 0, Some(*b"cfx"), vec![7; 32])
                .unwrap();
        write_frame(&mut client, &codec, frame).await.unwrap();

        let closed = tokio::time::timeout(Duration::from_secs(2), event_rx.recv())
            .await
            .unwrap()
            .unwrap();
        match closed {
            SwarmEvent::SessionClosed { op, reason, .. } => {
                assert!(
                    op.is_none(),
                    "receive-budget congestion must not penalize peer (op={op:?}, reason={reason})"
                );
                assert!(reason.contains("receive budget congestion"));
            }
            _ => panic!("unexpected swarm event (expected SessionClosed)"),
        }
        let _ = task.await;
    }
}
