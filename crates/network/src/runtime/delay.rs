// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{
    node_table::NodeId,
    runtime::session_router::{OutboundFrame, ReservedOutboundSlot},
    Error,
};
use parking_lot::RwLock;
use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashMap},
    sync::Arc,
    time::Duration,
};
use tokio::{
    runtime::Handle,
    sync::{mpsc, watch, OwnedSemaphorePermit, Semaphore},
    time::{Instant, MissedTickBehavior},
};

const EXPIRED_CLEANUP_INTERVAL: Duration = Duration::from_millis(250);
const MAX_PENDING_DELAYED_ENTRIES: usize = 8192;
pub const MAX_LATENCY_MS: f64 = 60_000.0;

pub(crate) fn validate_latency_ms(latency_ms: f64) -> Result<Duration, Error> {
    if !latency_ms.is_finite() || latency_ms < 0.0 || latency_ms > MAX_LATENCY_MS
    {
        return Err(Error::Msg(format!(
            "invalid latency_ms {}: expected finite value in 0..={}",
            latency_ms, MAX_LATENCY_MS
        )));
    }
    Ok(Duration::from_millis(latency_ms.round() as u64))
}

struct DelayedEntry {
    due: Instant,
    seq: u64,
    slot: ReservedOutboundSlot,
    frame: OutboundFrame,
    _permit: OwnedSemaphorePermit,
}

impl PartialEq for DelayedEntry {
    fn eq(&self, other: &Self) -> bool {
        self.due == other.due && self.seq == other.seq
    }
}

impl Eq for DelayedEntry {}

impl PartialOrd for DelayedEntry {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for DelayedEntry {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.due.cmp(&other.due).then_with(|| self.seq.cmp(&other.seq))
    }
}

pub struct DelayScheduler {
    latencies: RwLock<HashMap<NodeId, Duration>>,
    last_due_by_peer: parking_lot::Mutex<HashMap<usize, Instant>>,
    tx: mpsc::UnboundedSender<DelayedEntry>,
    pending_permits: Arc<Semaphore>,
    next_seq: std::sync::atomic::AtomicU64,
}

impl DelayScheduler {
    pub fn spawn(
        rt: &Handle, mut shutdown_rx: watch::Receiver<bool>,
    ) -> Self {
        let (tx, mut rx) = mpsc::unbounded_channel::<DelayedEntry>();
        rt.spawn(async move {
            let mut heap: BinaryHeap<Reverse<DelayedEntry>> = BinaryHeap::new();
            let mut cleanup = tokio::time::interval_at(
                Instant::now() + EXPIRED_CLEANUP_INTERVAL,
                EXPIRED_CLEANUP_INTERVAL,
            );
            cleanup.set_missed_tick_behavior(MissedTickBehavior::Delay);

            loop {
                // Always flush due entries before selecting so a busy sender
                // cannot starve ready deadlines or hold ThrottleGuards.
                let now = Instant::now();
                while let Some(peek) = heap.peek() {
                    if peek.0.due <= now {
                        let entry = heap.pop().unwrap().0;
                        if !entry.slot.is_expired() {
                            let _ = entry.slot.send(entry.frame);
                        }
                    } else {
                        break;
                    }
                }

                let next_due = heap.peek().map(|entry| entry.0.due);
                tokio::select! {
                    biased;
                    res = shutdown_rx.changed() => {
                        if res.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = async {
                        if let Some(due) = next_due {
                            tokio::time::sleep_until(due).await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    }, if next_due.is_some() => {
                        // Next loop iteration drains all due entries.
                    }
                    _ = cleanup.tick(), if !heap.is_empty() => {
                        heap.retain(|entry| !entry.0.slot.is_expired());
                    }
                    maybe_entry = rx.recv() => {
                        match maybe_entry {
                            Some(entry) => {
                                if !entry.slot.is_expired() {
                                    heap.push(Reverse(entry));
                                }
                            }
                            None => break,
                        }
                    }
                }
            }
            // Dropping `heap` releases all remaining permits & ThrottleGuards.
        });

        Self {
            latencies: RwLock::new(HashMap::new()),
            last_due_by_peer: parking_lot::Mutex::new(HashMap::new()),
            tx,
            pending_permits: Arc::new(Semaphore::new(
                MAX_PENDING_DELAYED_ENTRIES,
            )),
            next_seq: std::sync::atomic::AtomicU64::new(0),
        }
    }

    pub fn set_latency(
        &self, node_id: NodeId, latency_ms: f64,
    ) -> Result<(), Error> {
        let duration = validate_latency_ms(latency_ms)?;
        self.latencies.write().insert(node_id, duration);
        Ok(())
    }

    pub fn latency_for(&self, node_id: &NodeId) -> Option<Duration> {
        self.latencies.read().get(node_id).copied()
    }

    pub fn schedule(
        &self, delay: Duration, slot: ReservedOutboundSlot,
        frame: OutboundFrame,
    ) -> Result<(), Error> {
        let permit = self
            .pending_permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Throttling(crate::ThrottlingReason::QueueFull))?;
        let seq = self
            .next_seq
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let now = Instant::now();
        let raw_due = now + delay;
        let peer_id = slot.peer_id();
        let due = {
            let mut map = self.last_due_by_peer.lock();
            if map.len() > 256 {
                map.retain(|_, &mut t| t > now);
            }
            let due = map
                .get(&peer_id)
                .copied()
                .map_or(raw_due, |prev| raw_due.max(prev));
            map.insert(peer_id, due);
            due
        };
        let entry = DelayedEntry {
            due,
            seq,
            slot,
            frame,
            _permit: permit,
        };
        self.tx.send(entry).map_err(|_| Error::Expired)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_latency_bounds() {
        assert_eq!(validate_latency_ms(0.0).unwrap(), Duration::from_millis(0));
        assert_eq!(
            validate_latency_ms(250.6).unwrap(),
            Duration::from_millis(251)
        );
        assert_eq!(
            validate_latency_ms(MAX_LATENCY_MS).unwrap(),
            Duration::from_millis(60_000)
        );

        for invalid in [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            -1.0,
            MAX_LATENCY_MS + 0.1,
        ] {
            assert!(
                validate_latency_ms(invalid).is_err(),
                "expected {} to be rejected",
                invalid
            );
        }
    }

    #[tokio::test]
    async fn schedule_rejects_when_pending_permits_exhausted() {
        use crate::{
            runtime::session_router::ActiveSessionHandle,
            throttling::ThrottleGuard, SendQueuePriority, SessionId,
        };
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};

        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut sched =
            DelayScheduler::spawn(&tokio::runtime::Handle::current(), shutdown_rx);
        sched.pending_permits = Arc::new(Semaphore::new(1));

        let (h, _high_rx, mut normal_rx, _low_rx, _disc_rx) =
            ActiveSessionHandle::new(
            1,
            SessionId::default(),
            NodeId::from_low_u64_be(1),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323),
            true,
            vec![],
            0,
        );
        let make_frame = || OutboundFrame {
            bytes: vec![1],
            created_at: std::time::Instant::now(),
            is_high_priority: false,
            _guard: ThrottleGuard::try_acquire(1, false).unwrap(),
            _queue_guard: None,
        };
        let slot1 = h.try_reserve_slot(SendQueuePriority::Normal).unwrap();
        let slot2 = h.try_reserve_slot(SendQueuePriority::Normal).unwrap();
        sched
            .schedule(Duration::from_millis(50), slot1, make_frame())
            .unwrap();
        let err = sched
            .schedule(Duration::from_millis(50), slot2, make_frame())
            .unwrap_err();
        assert!(matches!(
            err,
            Error::Throttling(crate::ThrottlingReason::QueueFull)
        ));

        let delivered =
            tokio::time::timeout(Duration::from_secs(2), normal_rx.recv())
                .await
                .expect("first delayed frame delivered")
                .expect("normal_rx open");
        assert_eq!(delivered.bytes, vec![1]);
        tokio::time::timeout(Duration::from_secs(2), async {
            while sched.pending_permits.available_permits() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("permit released after delivery");
        let slot3 = h.try_reserve_slot(SendQueuePriority::Normal).unwrap();
        sched
            .schedule(Duration::from_millis(10), slot3, make_frame())
            .unwrap();
    }

    #[tokio::test]
    async fn latency_decrease_preserves_per_session_fifo() {
        use crate::{
            runtime::session_router::ActiveSessionHandle,
            throttling::ThrottleGuard, SendQueuePriority, SessionId,
        };
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};

        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let sched =
            DelayScheduler::spawn(&tokio::runtime::Handle::current(), shutdown_rx);
        let (h, _high_rx, mut normal_rx, _low_rx, _disc_rx) =
            ActiveSessionHandle::new(
                7,
                SessionId::default(),
                NodeId::from_low_u64_be(7),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 32323),
                true,
                vec![],
                0,
            );
        let make_frame = |b: u8| OutboundFrame {
            bytes: vec![b],
            created_at: std::time::Instant::now(),
            is_high_priority: false,
            _guard: ThrottleGuard::try_acquire(1, false).unwrap(),
            _queue_guard: None,
        };

        let slot1 = h.try_reserve_slot(SendQueuePriority::Normal).unwrap();
        let slot2 = h.try_reserve_slot(SendQueuePriority::Normal).unwrap();
        sched
            .schedule(Duration::from_millis(150), slot1, make_frame(1))
            .unwrap();
        sched
            .schedule(Duration::from_millis(0), slot2, make_frame(2))
            .unwrap();

        let first =
            tokio::time::timeout(Duration::from_secs(2), normal_rx.recv())
                .await
                .unwrap()
                .unwrap();
        let second =
            tokio::time::timeout(Duration::from_secs(2), normal_rx.recv())
                .await
                .unwrap()
                .unwrap();
        assert_eq!(first.bytes, vec![1]);
        assert_eq!(second.bytes, vec![2]);
    }
}
