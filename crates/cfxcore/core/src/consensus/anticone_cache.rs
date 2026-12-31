// Copyright 2019 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use hibitset::{BitSet, BitSetLike};
use malloc_size_of::{MallocSizeOf, MallocSizeOfOps};
use std::{
    cmp::max,
    collections::{HashMap, HashSet},
};

const CACHE_INDEX_STRIDE: usize = 2048;
const MAX_ANTICONE_SIZE: usize = 2048;
const MAX_TOTAL_CACHED_ELEMENTS: usize = 1_000_000;
const MAX_LARGE_ENTRIES: usize = 128;

struct LargeAnticoneEntry {
    anticone: BitSet,
    barrier: BitSet,
    seq: u64,
}

impl MallocSizeOf for LargeAnticoneEntry {
    fn size_of(&self, ops: &mut MallocSizeOfOps) -> usize {
        self.anticone.size_of(ops) + self.barrier.size_of(ops)
    }
}

pub enum AnticoneCacheEntry<'a> {
    Small(&'a HashSet<usize>),
    Large {
        anticone: &'a BitSet,
        barrier: &'a BitSet,
    },
}

impl<'a> AnticoneCacheEntry<'a> {
    #[cfg(test)]
    pub fn len(&self) -> usize {
        match self {
            AnticoneCacheEntry::Small(s) => s.len(),
            AnticoneCacheEntry::Large { anticone, .. } => anticone.len(),
        }
    }

    #[cfg(test)]
    pub fn contains(&self, index: usize) -> bool {
        match self {
            AnticoneCacheEntry::Small(s) => s.contains(&index),
            AnticoneCacheEntry::Large { anticone, .. } => {
                anticone.contains(index as u32)
            }
        }
    }

    pub fn to_bitset(&self) -> BitSet {
        match self {
            AnticoneCacheEntry::Small(s) => {
                let mut bs = BitSet::new();
                for &idx in *s {
                    bs.add(idx as u32);
                }
                bs
            }
            AnticoneCacheEntry::Large { anticone, .. } => (*anticone).clone(),
        }
    }
}

/// AnticoneCache keeps only the anticone set of the recent CACHE_INDEX_STRIDE
/// blocks. Small entries (< MAX_ANTICONE_SIZE) are stored as `HashSet<usize>`
/// bounded by MAX_TOTAL_CACHED_ELEMENTS; large entries (>= MAX_ANTICONE_SIZE)
/// are stored as `(anticone, barrier)` `BitSet` pairs bounded by
/// MAX_LARGE_ENTRIES with oldest-first eviction.
pub struct AnticoneCache {
    max_seen_index: usize,
    seq_number: u64,
    total_elements: usize,
    data: HashMap<usize, (HashSet<usize>, u64)>,
    large_data: HashMap<usize, LargeAnticoneEntry>,
}

impl MallocSizeOf for AnticoneCache {
    fn size_of(&self, ops: &mut MallocSizeOfOps) -> usize {
        self.data.size_of(ops) + self.large_data.size_of(ops)
    }
}

impl AnticoneCache {
    pub fn new() -> Self {
        Self {
            max_seen_index: 0,
            seq_number: 0,
            total_elements: 0,
            data: HashMap::new(),
            large_data: HashMap::new(),
        }
    }

    pub fn update(
        &mut self, me: usize, anticone: &BitSet, barrier: &BitSet,
        parent: Option<usize>,
    ) {
        self.seq_number += 1;
        self.max_seen_index = max(self.max_seen_index, me);
        let anticone_len = anticone.len();
        if anticone_len < MAX_ANTICONE_SIZE {
            self.large_data.remove(&me);
            let mut tmp = HashSet::with_capacity(anticone_len);
            for index in anticone.iter() {
                tmp.insert(index as usize);
            }
            let new_len = tmp.len();
            if let Some((old, _)) =
                self.data.insert(me, (tmp, self.seq_number))
            {
                self.total_elements -= old.len();
            }
            self.total_elements += new_len;
        } else {
            if let Some((old, _)) = self.data.remove(&me) {
                self.total_elements -= old.len();
            }
            self.large_data.insert(
                me,
                LargeAnticoneEntry {
                    anticone: anticone.clone(),
                    barrier: barrier.clone(),
                    seq: self.seq_number,
                },
            );
        }

        let seq_number = self.seq_number;
        if anticone_len < self.data.len() {
            for index in anticone.iter() {
                let index_usize = index as usize;
                let should_remove =
                    if let Some((s, _)) = self.data.get_mut(&index_usize) {
                        if s.insert(me) {
                            self.total_elements += 1;
                        }
                        s.len() > MAX_ANTICONE_SIZE
                    } else {
                        false
                    };
                if should_remove {
                    if let Some((old, _)) = self.data.remove(&index_usize) {
                        self.total_elements -= old.len();
                    }
                }
            }
            if self.data.len() > 2 * CACHE_INDEX_STRIDE {
                let total_elements = &mut self.total_elements;
                self.data.retain(|_, (s, k)| {
                    let keep = seq_number - *k <= CACHE_INDEX_STRIDE as u64;
                    if !keep {
                        *total_elements -= s.len();
                    }
                    keep
                });
            }
        } else {
            let total_elements = &mut self.total_elements;
            self.data.retain(|k, v| {
                if anticone.contains(*k as u32) && v.0.insert(me) {
                    *total_elements += 1;
                }
                let keep = (v.0.len() <= MAX_ANTICONE_SIZE)
                    && (seq_number - v.1 <= CACHE_INDEX_STRIDE as u64);
                if !keep {
                    *total_elements -= v.0.len();
                }
                keep
            });
        }

        if self.total_elements > MAX_TOTAL_CACHED_ELEMENTS {
            let mut entries: Vec<(u64, usize)> = self
                .data
                .iter()
                .map(|(&k, &(_, seq))| (seq, k))
                .collect();
            entries.sort_unstable_by_key(|&(seq, _)| seq);
            for (_, k) in entries {
                if self.total_elements <= MAX_TOTAL_CACHED_ELEMENTS / 2 {
                    break;
                }
                if let Some((old, _)) = self.data.remove(&k) {
                    self.total_elements -= old.len();
                }
            }
        }

        let me_u32 = me as u32;
        self.large_data.retain(|&k, entry| {
            if k != me && anticone.contains(k as u32) {
                // `me` is newly preactivated and has no preactivated children
                // yet, so adding it cannot invalidate existing barrier entries,
                // and it enters the barrier iff its parent is not in the set.
                if !entry.anticone.add(me_u32)
                    && parent
                        .map_or(true, |p| !entry.anticone.contains(p as u32))
                {
                    entry.barrier.add(me_u32);
                }
            }
            seq_number - entry.seq <= CACHE_INDEX_STRIDE as u64
        });
        while self.large_data.len() > MAX_LARGE_ENTRIES {
            if let Some(&oldest_k) = self
                .large_data
                .iter()
                .min_by_key(|(_, e)| e.seq)
                .map(|(k, _)| k)
            {
                self.large_data.remove(&oldest_k);
            } else {
                break;
            }
        }

        debug_assert_eq!(
            self.total_elements,
            self.data.values().map(|(s, _)| s.len()).sum::<usize>()
        );
        debug_assert!(self.large_data.len() <= MAX_LARGE_ENTRIES);
        debug_assert!(self.large_data.keys().all(|k| !self.data.contains_key(k)));
    }

    pub fn get(&self, me: usize) -> Option<AnticoneCacheEntry<'_>> {
        if let Some(v) = self.data.get(&me) {
            Some(AnticoneCacheEntry::Small(&v.0))
        } else if let Some(v) = self.large_data.get(&me) {
            Some(AnticoneCacheEntry::Large {
                anticone: &v.anticone,
                barrier: &v.barrier,
            })
        } else {
            None
        }
    }

    pub fn intersect_update(&mut self, era_blockset: &HashSet<usize>) {
        let seq_number = self.seq_number;
        let mut new_total = 0;
        self.data.retain(|_, (s, seq)| {
            if seq_number - *seq <= CACHE_INDEX_STRIDE as u64 {
                s.retain(|v| era_blockset.contains(v));
                new_total += s.len();
                true
            } else {
                false
            }
        });
        self.total_elements = new_total;
        // Checkpoints run only once per era_epoch_count epochs; clearing
        // large_data avoids stale barrier/parent invariants across legacy
        // transitions at the cost of at most one bruteforce per era.
        self.large_data.clear();
        debug_assert_eq!(
            self.total_elements,
            self.data.values().map(|(s, _)| s.len()).sum::<usize>()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bitset_from_range(start: u32, end: u32) -> BitSet {
        let mut bs = BitSet::new();
        for i in start..end {
            bs.add(i);
        }
        bs
    }

    fn assert_bitset_eq(actual: &BitSet, expected: &BitSet) {
        assert_eq!(actual.len(), expected.len());
        // `BitSetXor::is_empty()` only inspects `layer3`, which is always
        // non-zero for non-empty inputs because `BitSetNot::layer3()` is `!0`.
        assert!((actual ^ expected).iter().next().is_none());
    }

    #[test]
    fn caches_anticone_above_legacy_300_cap() {
        let mut cache = AnticoneCache::new();
        let anticone = bitset_from_range(0, 500);
        let empty = BitSet::new();
        cache.update(1000, &anticone, &empty, None);
        let cached = cache.get(1000).expect("500 < MAX_ANTICONE_SIZE");
        assert!(matches!(cached, AnticoneCacheEntry::Small(_)));
        assert_eq!(cached.len(), 500);
        assert!(cached.contains(0));
        assert!(cached.contains(499));
    }

    #[test]
    fn routes_large_entries_and_evicts_grown_small_entries() {
        let mut cache = AnticoneCache::new();
        let empty = BitSet::new();
        let too_large = bitset_from_range(0, MAX_ANTICONE_SIZE as u32);
        cache.update(1, &too_large, &empty, None);
        match cache.get(1).expect(">= MAX_ANTICONE_SIZE stored in large tier") {
            AnticoneCacheEntry::Large { anticone, barrier } => {
                assert_bitset_eq(anticone, &too_large);
                assert_bitset_eq(barrier, &empty);
            }
            AnticoneCacheEntry::Small(_) => panic!("expected Large entry"),
        }

        // Small entry starts at exact MAX_ANTICONE_SIZE - 1, then grows past
        // limit when subsequent blocks include it in their anticone.
        let near_cap = bitset_from_range(100, 100 + MAX_ANTICONE_SIZE as u32 - 1);
        cache.update(2, &near_cap, &empty, None);
        assert!(matches!(cache.get(2), Some(AnticoneCacheEntry::Small(_))));

        let mut bs_with_2 = BitSet::new();
        bs_with_2.add(2);
        cache.update(3, &bs_with_2, &empty, None);
        assert_eq!(cache.get(2).unwrap().len(), MAX_ANTICONE_SIZE);

        cache.update(4, &bs_with_2, &empty, None);
        assert!(cache.get(2).is_none());
    }

    #[test]
    fn keeps_small_and_large_tiers_disjoint_for_same_key() {
        let mut cache = AnticoneCache::new();
        let empty = BitSet::new();
        let large = bitset_from_range(100, 100 + MAX_ANTICONE_SIZE as u32);
        let small = bitset_from_range(10, 20);

        cache.update(5, &large, &empty, None);
        assert!(cache.large_data.contains_key(&5));
        assert!(!cache.data.contains_key(&5));

        cache.update(5, &small, &empty, None);
        assert!(!cache.large_data.contains_key(&5));
        assert!(cache.data.contains_key(&5));
        assert_eq!(cache.total_elements, small.len());

        cache.update(5, &large, &empty, None);
        assert!(cache.large_data.contains_key(&5));
        assert!(!cache.data.contains_key(&5));
        assert_eq!(cache.total_elements, 0);
    }

    #[test]
    fn updates_large_entry_barrier_incrementally() {
        let mut cache = AnticoneCache::new();
        let anticone_k = bitset_from_range(10, 10 + MAX_ANTICONE_SIZE as u32);
        let mut barrier_k = BitSet::new();
        barrier_k.add(10);
        let k = 5000usize;
        cache.update(k, &anticone_k, &barrier_k, None);

        // Child whose parent (1) is NOT in anticone_k enters barrier.
        let mut anticone_a = BitSet::new();
        anticone_a.add(k as u32);
        cache.update(6000, &anticone_a, &BitSet::new(), Some(1));

        // Child whose parent (6000) IS in anticone_k does NOT enter barrier.
        cache.update(6001, &anticone_a, &BitSet::new(), Some(6000));

        // Block without parent enters barrier.
        cache.update(6002, &anticone_a, &BitSet::new(), None);

        match cache.get(k).expect("large entry present") {
            AnticoneCacheEntry::Large { anticone, barrier } => {
                assert!(anticone.contains(6000));
                assert!(anticone.contains(6001));
                assert!(anticone.contains(6002));
                assert!(barrier.contains(10));
                assert!(barrier.contains(6000));
                assert!(!barrier.contains(6001));
                assert!(barrier.contains(6002));
            }
            AnticoneCacheEntry::Small(_) => panic!("expected Large entry"),
        }
    }

    #[test]
    fn enforces_max_large_entries_evicting_oldest_first() {
        let mut cache = AnticoneCache::new();
        let empty = BitSet::new();
        let large = bitset_from_range(1000, 1000 + MAX_ANTICONE_SIZE as u32);
        for i in 1..=(MAX_LARGE_ENTRIES + 5) {
            cache.update(i, &large, &empty, None);
        }
        assert_eq!(cache.large_data.len(), MAX_LARGE_ENTRIES);
        for i in 1..=5 {
            assert!(cache.get(i).is_none());
        }
        assert!(matches!(cache.get(6), Some(AnticoneCacheEntry::Large { .. })));
        assert!(matches!(
            cache.get(MAX_LARGE_ENTRIES + 5),
            Some(AnticoneCacheEntry::Large { .. })
        ));
    }

    #[test]
    fn evicts_entries_older_than_stride() {
        let mut cache = AnticoneCache::new();
        let empty = BitSet::new();
        let large = bitset_from_range(10_000, 10_000 + MAX_ANTICONE_SIZE as u32);
        cache.update(1, &empty, &empty, None);
        cache.update(999_999, &large, &empty, None);
        assert!(cache.get(1).is_some());
        assert!(cache.get(999_999).is_some());

        // Advance well past 2 * CACHE_INDEX_STRIDE so the retain path triggers.
        for i in 2..=(2 * CACHE_INDEX_STRIDE + 5) {
            cache.update(i, &empty, &empty, None);
        }
        assert!(cache.get(1).is_none());
        assert!(cache.get(999_999).is_none());
        assert!(cache.get(2 * CACHE_INDEX_STRIDE + 5).is_some());
    }

    #[test]
    fn intersect_update_filters_small_and_clears_large_entries() {
        let mut cache = AnticoneCache::new();
        let empty = BitSet::new();
        let bs = bitset_from_range(10, 14);
        let large = bitset_from_range(100, 100 + MAX_ANTICONE_SIZE as u32);
        cache.update(1, &bs, &empty, None);
        cache.update(2, &large, &empty, None);
        let mut keep = HashSet::new();
        keep.insert(11);
        keep.insert(13);
        cache.intersect_update(&keep);
        match cache.get(1).expect("entry within stride") {
            AnticoneCacheEntry::Small(entry) => assert_eq!(entry, &keep),
            AnticoneCacheEntry::Large { .. } => panic!("expected Small entry"),
        }
        assert!(cache.get(2).is_none());

        // Advance past stride and verify intersect_update drops stale entry.
        for i in 3..=(CACHE_INDEX_STRIDE + 3) {
            cache.update(i, &empty, &empty, None);
        }
        cache.intersect_update(&keep);
        assert!(cache.get(1).is_none());
    }

    #[test]
    fn enforces_total_element_budget_evicting_oldest_first() {
        let mut cache = AnticoneCache::new();
        let empty = BitSet::new();
        let entry_size = 2000u32;
        let anticone = bitset_from_range(10_000, 10_000 + entry_size);
        let count = MAX_TOTAL_CACHED_ELEMENTS / entry_size as usize + 1;
        for i in 1..=count {
            cache.update(i, &anticone, &empty, None);
        }
        assert!(cache.total_elements <= MAX_TOTAL_CACHED_ELEMENTS / 2);
        assert!(cache.get(1).is_none());
        assert!(cache.get(count - 1).is_some());
        assert!(cache.get(count).is_some());
        assert_eq!(
            cache.total_elements,
            cache.data.values().map(|(s, _)| s.len()).sum::<usize>()
        );
    }
}
