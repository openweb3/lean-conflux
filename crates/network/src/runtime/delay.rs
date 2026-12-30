// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{
    node_table::NodeId,
    runtime::session_router::{ActiveSessionHandle, OutboundFrame},
    Error,
};
use parking_lot::RwLock;
use priority_send_queue::SendQueuePriority;
use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashMap},
    sync::Arc,
    time::Duration,
};
use tokio::{
    runtime::Handle,
    sync::{mpsc, watch},
    time::Instant,
};

struct DelayedEntry {
    due: Instant,
    seq: u64,
    handle: Arc<ActiveSessionHandle>,
    frame: OutboundFrame,
    priority: SendQueuePriority,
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
            loop {
                let next_due = heap.peek().map(|entry| entry.0.due);
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    maybe_entry = rx.recv() => {
                        match maybe_entry {
                            Some(entry) => heap.push(Reverse(entry)),
                            None => break,
                        }
                    }
                    _ = async {
                        if let Some(due) = next_due {
                            tokio::time::sleep_until(due).await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    }, if next_due.is_some() => {
                        let now = Instant::now();
                        while let Some(peek) = heap.peek() {
                            if peek.0.due <= now {
                                let entry = heap.pop().unwrap().0;
                                if !entry.handle.is_expired() {
                                    let _ = entry.handle.try_send_frame(entry.frame, entry.priority);
                                }
                            } else {
                                break;
                            }
                        }
                    }
                }
            }
            // Dropping `heap` releases all remaining ThrottleGuards.
        });

        Self {
            latencies: RwLock::new(HashMap::new()),
            tx,
            next_seq: std::sync::atomic::AtomicU64::new(0),
        }
    }

    pub fn set_latency(&self, node_id: NodeId, latency_ms: f64) {
        self.latencies
            .write()
            .insert(node_id, Duration::from_millis(latency_ms as u64));
    }

    pub fn latency_for(&self, node_id: &NodeId) -> Option<Duration> {
        self.latencies.read().get(node_id).copied()
    }

    pub fn schedule(
        &self, delay: Duration, handle: Arc<ActiveSessionHandle>,
        frame: OutboundFrame, priority: SendQueuePriority,
    ) -> Result<(), Error> {
        let seq = self
            .next_seq
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let entry = DelayedEntry {
            due: Instant::now() + delay,
            seq,
            handle,
            frame,
            priority,
        };
        self.tx.send(entry).map_err(|_| Error::Expired)
    }
}
