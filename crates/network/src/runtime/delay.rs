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
    time::Duration,
};
use tokio::{
    runtime::Handle,
    sync::{mpsc, watch},
    time::{Instant, MissedTickBehavior},
};

const EXPIRED_CLEANUP_INTERVAL: Duration = Duration::from_millis(250);
const MAX_LATENCY_ENTRIES: usize = 4096;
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
    tx: mpsc::UnboundedSender<DelayedEntry>,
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
            tx,
            next_seq: std::sync::atomic::AtomicU64::new(0),
        }
    }

    pub fn set_latency(
        &self, node_id: NodeId, latency_ms: f64,
    ) -> Result<(), Error> {
        let duration = validate_latency_ms(latency_ms)?;
        if duration.is_zero() {
            self.latencies.write().remove(&node_id);
            return Ok(());
        }
        let mut map = self.latencies.write();
        if !map.contains_key(&node_id) && map.len() >= MAX_LATENCY_ENTRIES {
            return Err(Error::Msg(format!(
                "latency table full (max {} entries)",
                MAX_LATENCY_ENTRIES
            )));
        }
        map.insert(node_id, duration);
        Ok(())
    }

    pub fn remove_latency(&self, node_id: &NodeId) {
        self.latencies.write().remove(node_id);
    }

    pub fn latency_for(&self, node_id: &NodeId) -> Option<Duration> {
        self.latencies.read().get(node_id).copied()
    }

    pub fn schedule(
        &self, delay: Duration, slot: ReservedOutboundSlot,
        frame: OutboundFrame,
    ) -> Result<(), Error> {
        let seq = self
            .next_seq
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let entry = DelayedEntry {
            due: Instant::now() + delay,
            seq,
            slot,
            frame,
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
    async fn latency_map_removes_zero_and_caps_entries() {
        let (_tx, rx) = watch::channel(false);
        let scheduler =
            DelayScheduler::spawn(&tokio::runtime::Handle::current(), rx);
        let id0 = NodeId::from_low_u64_be(0);
        scheduler.set_latency(id0, 50.0).unwrap();
        assert_eq!(scheduler.latency_for(&id0), Some(Duration::from_millis(50)));
        scheduler.set_latency(id0, 0.0).unwrap();
        assert_eq!(scheduler.latency_for(&id0), None);

        scheduler.set_latency(id0, 25.0).unwrap();
        scheduler.remove_latency(&id0);
        assert_eq!(scheduler.latency_for(&id0), None);

        for i in 0..MAX_LATENCY_ENTRIES {
            scheduler
                .set_latency(NodeId::from_low_u64_be(1000 + i as u64), 10.0)
                .unwrap();
        }
        // Updating an existing entry still succeeds when at capacity.
        scheduler
            .set_latency(NodeId::from_low_u64_be(1000), 20.0)
            .unwrap();
        // Adding a new entry past capacity is rejected.
        assert!(scheduler
            .set_latency(NodeId::from_low_u64_be(999_999), 10.0)
            .is_err());
    }
}
