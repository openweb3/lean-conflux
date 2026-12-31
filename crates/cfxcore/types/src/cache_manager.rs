// Copyright 2015-2018 Parity Technologies (UK) Ltd.
// This file is part of Parity.

// Parity is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

// Parity is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.

// You should have received a copy of the GNU General Public License
// along with Parity.  If not, see <http://www.gnu.org/licenses/>.

// Copyright 2019 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use cfx_types::H256;
use log::debug;
use malloc_size_of::{
    new_malloc_size_ops, MallocShallowSizeOf, MallocSizeOf, MallocSizeOfOps,
};
use malloc_size_of_derive::MallocSizeOf as DeriveMallocSizeOf;
use std::{
    collections::{HashSet, VecDeque},
    hash::Hash,
};

const COLLECTION_QUEUE_SIZE: usize = 8;

#[derive(Debug, Hash, Eq, PartialEq, Clone, DeriveMallocSizeOf)]
pub enum CacheId {
    Block(H256),
    BlockHeader(H256),
    CompactBlock(H256),
    BlockReceipts(H256),
    BlockRewards(H256),
    BlockTraces(H256),
    TransactionAddress(H256),
    LocalBlockInfo(H256),
    BlamedHeaderVerifiedRoots(u64),
    HashByBlockNumber(u64),
}

pub struct CacheManager<T> {
    pref_cache_size: usize,
    max_cache_size: usize,
    bytes_per_cache_entry: usize,
    cache_usage: VecDeque<HashSet<T>>,
}

impl<T: MallocSizeOf + Eq + Hash> MallocSizeOf for CacheManager<T> {
    fn size_of(&self, ops: &mut MallocSizeOfOps) -> usize {
        self.cache_usage.size_of(ops)
    }
}

impl<T> CacheManager<T>
where T: Eq + Hash
{
    pub fn new(
        pref_cache_size: usize, max_cache_size: usize,
        bytes_per_cache_entry: usize,
    ) -> Self {
        CacheManager {
            pref_cache_size,
            max_cache_size,
            bytes_per_cache_entry,
            cache_usage: (0..COLLECTION_QUEUE_SIZE)
                .into_iter()
                .map(|_| Default::default())
                .collect(),
        }
    }

    pub fn note_used(&mut self, id: T) {
        if !self.cache_usage[0].contains(&id) {
            if let Some(c) = self
                .cache_usage
                .iter_mut()
                .skip(1)
                .find(|e| e.contains(&id))
            {
                c.remove(&id);
            }
            self.cache_usage[0].insert(id);
        }
    }

    pub fn note_removed(&mut self, id: &T) {
        for cache in &mut self.cache_usage {
            if cache.remove(id) {
                break;
            }
        }
    }

    pub fn len(&self) -> usize {
        self.cache_usage.iter().map(HashSet::len).sum()
    }

    pub fn shrink_to_fit(&mut self) {
        for cache in &mut self.cache_usage {
            if cache.capacity() > cache.len().saturating_mul(2).max(1024) {
                cache.shrink_to_fit();
            }
        }
    }

    /// Estimate tracking set heap overhead in O(buckets) using shallow sizes
    /// (exact for heap-free keys such as `CacheId`).
    pub fn shallow_tracking_size(&self, ops: &mut MallocSizeOfOps) -> usize {
        self.cache_usage.shallow_size_of(ops)
            + self
                .cache_usage
                .iter()
                .map(|c| c.shallow_size_of(ops))
                .sum::<usize>()
    }

    /// Collects unused objects from cache.
    /// First params is the current size of the cache.
    /// Second one is an with objects to remove. It should also return new size
    /// of the cache.
    pub fn collect_garbage<F>(
        &mut self, current_size: usize, mut notify_unused: F,
    ) where F: FnMut(HashSet<T>) -> usize {
        if current_size < self.pref_cache_size {
            self.rotate_cache_if_needed();
            return;
        }

        for _ in 0..COLLECTION_QUEUE_SIZE {
            if let Some(back) = self.cache_usage.pop_back() {
                let new_size = notify_unused(back);
                debug!("Cache Manager new_size={}", new_size);
                self.cache_usage.push_front(Default::default());
                let mut malloc_ops = new_malloc_size_ops();
                let tracking_bytes = self.shallow_tracking_size(&mut malloc_ops);
                if new_size.saturating_add(tracking_bytes)
                    < self.max_cache_size
                {
                    break;
                }
            }
        }
    }

    fn rotate_cache_if_needed(&mut self) {
        if self.cache_usage.is_empty() {
            return;
        }

        if self.cache_usage[0].len() * self.bytes_per_cache_entry
            > self.pref_cache_size / COLLECTION_QUEUE_SIZE
        {
            if let Some(cache) = self.cache_usage.pop_back() {
                self.cache_usage.push_front(cache);
            }
        }
    }
}

#[derive(Debug)]
pub struct CacheSize {
    /// Blocks header cache size.
    pub block_headers: usize,
    /// Blocks cache size.
    pub blocks: usize,
    /// Compact blocks cache size.
    pub compact_blocks: usize,
    /// Block Receipts cache size.
    pub block_receipts: usize,
    /// Block Rewards cache size.
    pub block_rewards: usize,
    /// Block Traces cache size.
    pub block_traces: usize,
    /// Transaction indices cache size.
    pub transaction_indices: usize,
    /// Local block info cache size.
    pub local_block_infos: usize,
    /// Block number index cache size.
    pub hash_by_block_number: usize,
    /// Blamed header verified roots cache size.
    pub blamed_header_verified_roots: usize,
    /// Cache manager tracking set overhead.
    pub cache_manager: usize,
}

impl CacheSize {
    /// Total amount used by the cache.
    pub fn total(&self) -> usize {
        self.block_headers
            + self.blocks
            + self.compact_blocks
            + self.block_receipts
            + self.block_rewards
            + self.block_traces
            + self.transaction_indices
            + self.local_block_infos
            + self.hash_by_block_number
            + self.blamed_header_verified_roots
            + self.cache_manager
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_note_removed_and_shrink_to_fit() {
        let mut cache_man = CacheManager::new(1024, 2048, 1);
        for i in 0..2000u64 {
            cache_man.note_used(CacheId::HashByBlockNumber(i));
        }
        // `note_used` does not rotate buckets, so bucket 0 grows past capacity 1024.
        assert!(cache_man.cache_usage[0].capacity() > 1024);
        cache_man.rotate_cache_if_needed();
        for i in 2000..2500u64 {
            cache_man.note_used(CacheId::HashByBlockNumber(i));
        }
        assert_eq!(cache_man.len(), 2500);

        for i in 0..2500u64 {
            cache_man.note_removed(&CacheId::HashByBlockNumber(i));
        }
        assert_eq!(cache_man.len(), 0);
        assert!(cache_man.cache_usage.iter().any(|b| b.capacity() > 1024));

        cache_man.shrink_to_fit();
        for bucket in &cache_man.cache_usage {
            assert!(bucket.capacity() <= 1024);
        }
    }

    #[test]
    fn test_repeated_insert_remove_gc_stays_bounded() {
        let mut cache_man =
            CacheManager::new(1024 * 1024, 2 * 1024 * 1024, 1024);
        for round in 0..20u64 {
            for j in 0..200u64 {
                let id =
                    CacheId::BlockHeader(H256::from_low_u64_be(round * 200 + j));
                cache_man.note_used(id.clone());
                cache_man.note_removed(&id);
            }
            cache_man.collect_garbage(0, |_| 0);
            cache_man.shrink_to_fit();
            assert_eq!(cache_man.len(), 0);
        }
        let max_cap: usize =
            cache_man.cache_usage.iter().map(HashSet::capacity).sum();
        assert!(max_cap <= COLLECTION_QUEUE_SIZE * 1024);
    }

    #[test]
    fn test_collect_garbage_evicts_when_tracking_bytes_exceed_budget() {
        let entry_size = std::mem::size_of::<CacheId>();
        let pref = entry_size * 500;
        let max = entry_size * 1000;
        let mut cache_man = CacheManager::new(pref, max, entry_size);

        for i in 0..3000u64 {
            cache_man.note_used(CacheId::BlockHeader(H256::from_low_u64_be(i)));
            if i % 400 == 399 {
                cache_man.rotate_cache_if_needed();
            }
        }
        let initial_len = cache_man.len();
        assert_eq!(initial_len, 3000);

        let tracking_bytes =
            cache_man.shallow_tracking_size(&mut new_malloc_size_ops());
        assert_eq!(tracking_bytes, cache_man.size_of(&mut new_malloc_size_ops()));
        assert!(tracking_bytes > pref);

        let mut evicted = 0usize;
        cache_man.collect_garbage(tracking_bytes, |ids| {
            evicted += ids.len();
            0
        });
        assert!(evicted > 0);
        assert!(cache_man.len() < initial_len);
        let remaining_tracking =
            cache_man.shallow_tracking_size(&mut new_malloc_size_ops());
        assert!(remaining_tracking < max);
    }
}
