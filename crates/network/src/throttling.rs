// Copyright 2019 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{Error, ThrottlingReason};
use byte_unit::n_mb_bytes;
use cfx_util_macros::bail;
use lazy_static::lazy_static;
use log::{debug, error, info, trace};
use metrics::{Gauge, GaugeUsize};
use parking_lot::RwLock;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

lazy_static! {
    pub static ref THROTTLING_SERVICE: RwLock<Service> =
        RwLock::new(Service::new());
    static ref QUEUE_SIZE_GAUGE: Arc<dyn Gauge<usize>> =
        GaugeUsize::register_with_group(
            "network_system_data",
            "network_throttling_queue_size"
        );
    static ref HIGH_QUEUE_SIZE_GAUGE: Arc<dyn Gauge<usize>> =
        GaugeUsize::register_with_group(
            "network_system_data",
            "high_throttling_queue_size"
        );
    static ref LOW_QUEUE_SIZE_GAUGE: Arc<dyn Gauge<usize>> =
        GaugeUsize::register_with_group(
            "network_system_data",
            "low_throttling_queue_size"
        );
}

/// Throttling service is used to control the egress bandwidth, so as to avoid
/// too much egress data cached in buffer.
///
/// The throttling is achieved by monitoring the message send queue size of all
/// TCP sockets. Basically, the throttling is used in 2 ways:
///
/// 1. When the queue size reaches the configured threshold, the synchronization
///    layer will reduce the number of peers to broadcast messages, e.g. new
///    block hashes, transaction digests.
///
/// 2. On the other hand, synchronization layer will also refuse to respond any
///    size sensitive message, e.g. blocks.
#[derive(Debug)]
pub struct Service {
    /// Maximum queue size.
    /// When reached, the queue will refuse any new data.
    queue_capacity: usize,
    /// Minimum queue size for throttling in manner of ratio.
    /// If queue size is less than `min_throttle_queue_size`, the throttling
    /// does not work. Once queue size exceeds the `min_throttle_queue_size`,
    /// the throttling begins to work in manner of linear ratio. Then, the
    /// synchronization layer will broadcast messages to less peers.
    min_throttle_queue_size: usize,
    /// Maximum queue size for throttling in manner of ratio.
    /// If queue size is between `min_throttle_queue_size` and
    /// `max_throttle_queue_size`, the throttling works in manner of linear
    /// ratio. Once queue size exceeds the `max_throttle_queue_size`, the
    /// throttling not only works in ratio manner, but also blocks any
    /// message size sensitive operations.
    max_throttle_queue_size: usize,
    /// Current queue size (updated lock-free via atomics).
    cur_queue_size: AtomicUsize,
    high_queue_size: AtomicUsize,
    low_queue_size: AtomicUsize,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ServiceSnapshot {
    queue_capacity: usize,
    min_throttle_queue_size: usize,
    max_throttle_queue_size: usize,
    cur_queue_size: usize,
    high_queue_size: usize,
    low_queue_size: usize,
}

impl Service {
    fn snapshot(&self) -> ServiceSnapshot {
        ServiceSnapshot {
            queue_capacity: self.queue_capacity,
            min_throttle_queue_size: self.min_throttle_queue_size,
            max_throttle_queue_size: self.max_throttle_queue_size,
            cur_queue_size: self.cur_queue_size.load(Ordering::Relaxed),
            high_queue_size: self.high_queue_size.load(Ordering::Relaxed),
            low_queue_size: self.low_queue_size.load(Ordering::Relaxed),
        }
    }
}

impl Clone for Service {
    fn clone(&self) -> Self {
        let s = self.snapshot();
        Service {
            queue_capacity: s.queue_capacity,
            min_throttle_queue_size: s.min_throttle_queue_size,
            max_throttle_queue_size: s.max_throttle_queue_size,
            cur_queue_size: AtomicUsize::new(s.cur_queue_size),
            high_queue_size: AtomicUsize::new(s.high_queue_size),
            low_queue_size: AtomicUsize::new(s.low_queue_size),
        }
    }
}

impl Serialize for Service {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.snapshot().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Service {
    fn deserialize<D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Self, D::Error> {
        let s = ServiceSnapshot::deserialize(deserializer)?;
        Ok(Service {
            queue_capacity: s.queue_capacity,
            min_throttle_queue_size: s.min_throttle_queue_size,
            max_throttle_queue_size: s.max_throttle_queue_size,
            cur_queue_size: AtomicUsize::new(s.cur_queue_size),
            high_queue_size: AtomicUsize::new(s.high_queue_size),
            low_queue_size: AtomicUsize::new(s.low_queue_size),
        })
    }
}

impl Service {
    fn new() -> Service {
        Service {
            queue_capacity: n_mb_bytes!(256) as usize,
            min_throttle_queue_size: n_mb_bytes!(10) as usize,
            max_throttle_queue_size: n_mb_bytes!(64) as usize,
            cur_queue_size: AtomicUsize::new(0),
            high_queue_size: AtomicUsize::new(0),
            low_queue_size: AtomicUsize::new(0),
        }
    }

    /// Initialize the throttling service.
    pub fn initialize(
        &mut self, cap_mb: usize, min_throttle_mb: usize,
        max_throttle_mb: usize,
    ) {
        // 0 < min_throttle_mb < max_throttle_mb < cap_mb
        assert!(cap_mb > max_throttle_mb);
        assert!(max_throttle_mb > min_throttle_mb);
        assert!(min_throttle_mb > 0);

        // capacity cannot overflow with usize type.
        let mb = n_mb_bytes!(1) as usize;
        assert!(usize::MAX / mb >= cap_mb);

        // ensure the current queue size will not exceed the capacity.
        let cap = cap_mb * mb;
        assert!(self.cur_queue_size.load(Ordering::Acquire) <= cap);

        self.queue_capacity = cap;
        self.min_throttle_queue_size = min_throttle_mb * mb;
        self.max_throttle_queue_size = max_throttle_mb * mb;

        info!(
            "throttling.initialize: min = {}M, max = {}M, cap = {}M",
            min_throttle_mb, max_throttle_mb, cap_mb
        );
    }

    /// Mark data enqueued with specified `data_size`, and return the new queue
    /// size. If exceeds the queue capacity, return error with concrete reason.
    pub(crate) fn on_enqueue(
        &self, data_size: usize, is_high_priority: bool,
    ) -> Result<usize, Error> {
        if data_size > self.queue_capacity {
            debug!("throttling.on_enqueue: enqueue too large data, data size = {}, queue capacity = {}", data_size, self.queue_capacity);
            bail!(Error::Throttling(ThrottlingReason::QueueFull));
        }

        let max_before = self.queue_capacity - data_size;
        let mut cur = self.cur_queue_size.load(Ordering::Relaxed);
        let new_total = loop {
            if cur > max_before {
                debug!("throttling.on_enqueue: queue size not enough, data size = {}, queue size = {}", data_size, cur);
                bail!(Error::Throttling(ThrottlingReason::QueueFull));
            }
            let next = cur + data_size;
            match self.cur_queue_size.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => break next,
                Err(actual) => cur = actual,
            }
        };

        if is_high_priority {
            let new_high = self
                .high_queue_size
                .fetch_add(data_size, Ordering::Relaxed)
                + data_size;
            HIGH_QUEUE_SIZE_GAUGE.update(new_high);
        } else {
            let new_low = self
                .low_queue_size
                .fetch_add(data_size, Ordering::Relaxed)
                + data_size;
            LOW_QUEUE_SIZE_GAUGE.update(new_low);
        }
        trace!("throttling.on_enqueue: queue size = {}", new_total);
        QUEUE_SIZE_GAUGE.update(new_total);

        Ok(new_total)
    }

    /// Mark data dequeued with specified `data_size`, and return the updated
    /// queue size.
    pub(crate) fn on_dequeue(
        &self, data_size: usize, is_high_priority: bool,
    ) -> usize {
        let mut underflowed = false;
        let prev = self
            .cur_queue_size
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                if data_size > cur {
                    underflowed = true;
                    Some(0)
                } else {
                    underflowed = false;
                    Some(cur - data_size)
                }
            })
            .unwrap_or(0);

        let new_total = if underflowed {
            error!(
                "throttling.on_dequeue: dequeue too much data, data size = {}, queue size = {}",
                data_size, prev
            );
            self.high_queue_size.store(0, Ordering::Relaxed);
            self.low_queue_size.store(0, Ordering::Relaxed);
            HIGH_QUEUE_SIZE_GAUGE.update(0);
            LOW_QUEUE_SIZE_GAUGE.update(0);
            0
        } else {
            if is_high_priority {
                let new_high = self
                    .high_queue_size
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                        Some(cur.saturating_sub(data_size))
                    })
                    .unwrap_or(0)
                    .saturating_sub(data_size);
                HIGH_QUEUE_SIZE_GAUGE.update(new_high);
            } else {
                let new_low = self
                    .low_queue_size
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                        Some(cur.saturating_sub(data_size))
                    })
                    .unwrap_or(0)
                    .saturating_sub(data_size);
                LOW_QUEUE_SIZE_GAUGE.update(new_low);
            }
            prev - data_size
        };

        trace!("throttling.on_dequeue: queue size = {}", new_total);
        QUEUE_SIZE_GAUGE.update(new_total);

        new_total
    }

    #[cfg(test)]
    pub(crate) fn current_queue_size(&self) -> usize {
        self.cur_queue_size.load(Ordering::Acquire)
    }

    /// Validate the throttling queue size for any data size sensitive
    /// operations. If the queue size exceeds the `max_throttle_queue_size`,
    /// return error with concrete reason.
    pub fn check_throttling(&self) -> Result<(), Error> {
        let cur = self.cur_queue_size.load(Ordering::Relaxed);
        if cur > self.max_throttle_queue_size {
            debug!("throttling.check_throttling: throttled, queue size = {}, max throttling size = {}", cur, self.max_throttle_queue_size);
            bail!(Error::Throttling(ThrottlingReason::Throttled));
        }

        Ok(())
    }

    /// Get the throttling ratio according to the current queue size.
    ///
    /// If the queue size is smaller than `min_throttle_queue_size`, return 1.0
    /// as throttling ratio. Then, it allows to broadcast messages to all peers.
    ///
    /// If the queue size is larger than `max_throttle_queue_size`, return 0 as
    /// throttling ratio. Then, it allows to broadcast messages to configured
    /// minimum peers.
    ///
    /// Otherwise, the throttling works in manner of linear ratio (0, 1), in
    /// which case it allows to broadcast messages to partial peers.
    pub fn get_throttling_ratio(&self) -> f64 {
        let cur = self.cur_queue_size.load(Ordering::Relaxed);
        if cur <= self.min_throttle_queue_size {
            return 1.0;
        }

        if cur >= self.max_throttle_queue_size {
            debug!("throttling.get_throttling_ratio: fully throttled, queue size = {}, max throttling size = {}", cur, self.max_throttle_queue_size);
            return 0.0;
        }

        let ratio = (self.max_throttle_queue_size - cur) as f64
            / (self.max_throttle_queue_size - self.min_throttle_queue_size)
                as f64;

        debug!("throttling.get_throttling_ratio: partially throttled, queue size = {}, throttling ratio = {}", cur, ratio);

        ratio
    }
}

/// RAII token accounting for queued egress bytes in `THROTTLING_SERVICE`.
///
/// Releasing the guard on drop guarantees zero quota leaks across disconnects,
/// delayed-send expirations, and channel closures.
#[derive(Debug)]
pub(crate) struct ThrottleGuard {
    bytes: usize,
    is_high_priority: bool,
}

impl ThrottleGuard {
    pub(crate) fn try_acquire(
        bytes: usize, is_high_priority: bool,
    ) -> Result<Self, Error> {
        THROTTLING_SERVICE
            .read()
            .on_enqueue(bytes, is_high_priority)?;
        Ok(Self {
            bytes,
            is_high_priority,
        })
    }
}

impl Drop for ThrottleGuard {
    fn drop(&mut self) {
        if self.bytes > 0 {
            THROTTLING_SERVICE
                .read()
                .on_dequeue(self.bytes, self.is_high_priority);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn test_enqueue() {
        let service = Service::new();
        assert_eq!(service.on_enqueue(10, false).unwrap(), 10);
        assert_eq!(service.on_enqueue(20, false).unwrap(), 30);

        // enqueue data size is 0.
        assert_eq!(service.on_enqueue(0, false).unwrap(), 30);
    }

    #[test]
    fn test_enqueue_too_large_data() {
        let service = Service::new();
        assert!(service.queue_capacity < usize::MAX);
        assert!(service
            .on_enqueue(service.queue_capacity + 1, false)
            .is_err());
    }

    #[test]
    fn test_enqueue_full() {
        let service = Service::new();
        assert!(service.on_enqueue(service.queue_capacity, false).is_ok());
        assert!(service.on_enqueue(1, false).is_err());
    }

    #[test]
    fn test_dequeue() {
        let service = Service::new();
        assert_eq!(service.on_enqueue(10, false).unwrap(), 10);
        assert_eq!(service.on_dequeue(6, false), 4);
        assert_eq!(service.on_dequeue(3, false), 1);

        // queue size not enough.
        assert_eq!(service.on_dequeue(2, false), 0);
    }

    #[test]
    fn test_throttle() {
        let service = Service::new();

        // not throttled by default.
        assert!(service.check_throttling().is_ok());

        // throttled once more than max_throttle_queue_size data queued.
        let max = service.max_throttle_queue_size;
        assert_eq!(service.on_enqueue(max + 1, false).unwrap(), max + 1);
        assert!(service.check_throttling().is_err());

        // not throttled after some data dequeued.
        assert_eq!(service.on_dequeue(1, false), max);
        assert!(service.check_throttling().is_ok());
    }

    #[test]
    fn test_get_throttling_ratio() {
        let service = Service::new();

        // default ratio is 1.0
        assert_throttling_ratio(&service, 100);

        // no more than min_throttle_queue_size queued.
        let min = service.min_throttle_queue_size;
        assert_eq!(service.on_enqueue(min - 1, false).unwrap(), min - 1);
        assert_throttling_ratio(&service, 100);
        assert_eq!(service.on_enqueue(1, false).unwrap(), min);
        assert_throttling_ratio(&service, 100);

        // more than max_throttle_queue_size queued.
        assert_eq!(service.on_dequeue(min, false), 0);
        let max = service.max_throttle_queue_size;
        assert_eq!(service.on_enqueue(max, false).unwrap(), max);
        assert_throttling_ratio(&service, 0);
        assert_eq!(service.on_enqueue(1, false).unwrap(), max + 1);
        assert_throttling_ratio(&service, 0);

        // partial throttled
        assert_eq!(service.on_dequeue(max + 1, false), 0);
        assert!(service.on_enqueue(min + (max - min) / 2, false).is_ok());
        assert_throttling_ratio(&service, 50);
    }

    #[test]
    fn test_serde_snapshot_compat() {
        let service = Service::new();
        service.on_enqueue(123, true).unwrap();
        service.on_enqueue(456, false).unwrap();

        let json = serde_json::to_value(&service).unwrap();
        assert_eq!(json["curQueueSize"], 579);
        assert_eq!(json["highQueueSize"], 123);
        assert_eq!(json["lowQueueSize"], 456);
        assert_eq!(json["queueCapacity"], service.queue_capacity);
        assert_eq!(
            json["minThrottleQueueSize"],
            service.min_throttle_queue_size
        );
        assert_eq!(
            json["maxThrottleQueueSize"],
            service.max_throttle_queue_size
        );

        let decoded: Service = serde_json::from_value(json).unwrap();
        assert_eq!(decoded.current_queue_size(), 579);
        assert_eq!(decoded.high_queue_size.load(Ordering::Relaxed), 123);
        assert_eq!(decoded.low_queue_size.load(Ordering::Relaxed), 456);
    }

    #[test]
    fn test_concurrent_enqueue_dequeue() {
        let service = Arc::new(Service::new());
        let mut handles = Vec::new();
        for t in 0..8 {
            let s = service.clone();
            handles.push(thread::spawn(move || {
                let high = t % 2 == 0;
                for _ in 0..1_000 {
                    s.on_enqueue(1024, high).unwrap();
                    s.on_dequeue(1024, high);
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(service.current_queue_size(), 0);
        assert_eq!(service.high_queue_size.load(Ordering::Relaxed), 0);
        assert_eq!(service.low_queue_size.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn test_throttle_guard_releases_on_drop() {
        let before = THROTTLING_SERVICE.read().current_queue_size();
        {
            let guard = ThrottleGuard::try_acquire(2048, true).unwrap();
            assert!(
                THROTTLING_SERVICE.read().current_queue_size() >= before + 2048
            );
            drop(guard);
        }
        let after = THROTTLING_SERVICE.read().current_queue_size();
        assert!(after <= before);
    }

    fn assert_throttling_ratio(service: &Service, percentage: usize) {
        assert!(percentage <= 100);
        let ratio = service.get_throttling_ratio() * 100.0;
        assert_eq!(ratio as usize, percentage);
    }
}
