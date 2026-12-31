// Copyright 2019 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

#[derive(Clone)]
pub struct DeltaMptIterator {
    pub mpt: Arc<DeltaMpt>,
    pub maybe_root_node: Option<NodeRefDeltaMpt>,
}

impl DeltaMptIterator {
    pub fn iterate<'a, DeltaMptDumper: KVInserter<MptKeyValue>>(
        &self, dumper: &mut DeltaMptDumper,
    ) -> Result<()> {
        match &self.maybe_root_node {
            None => {}
            Some(root_node) => {
                let arc_db = self.mpt.get_arc_db()?;
                let db = &mut *arc_db.to_owned_read()?;
                let owned_node_set = Default::default();
                let mut cow_root_node = CowNodeRef::new(
                    root_node.clone(),
                    &owned_node_set,
                    self.mpt.get_mpt_id(),
                );
                let guarded_trie_node =
                    GuardedValue::take(cow_root_node.get_trie_node(
                        self.mpt.get_node_memory_manager(),
                        &self.mpt.get_node_memory_manager().get_allocator(),
                        db,
                    )?);
                cow_root_node.iterate_internal(
                    &owned_node_set,
                    &self.mpt,
                    guarded_trie_node,
                    CompressedPathRaw::new_zeroed(0, 0),
                    dumper,
                    db,
                )?;
            }
        }

        Ok(())
    }

    /// Stream all key-value pairs in bounded per-shard batches partitioned by
    /// snapshot shard. Rejects `num_shards == 0` consistently even on empty
    /// tries.
    pub fn for_each_sharded_batch_for_snapshot<F>(
        &self, num_shards: usize, batch_bytes_limit: usize, flush_shard: F,
    ) -> Result<()>
    where
        F: Fn(
                usize,
                &mut Vec<(Vec<u8>, Box<[u8]>)>,
                &mut Vec<Vec<u8>>,
            ) -> Result<()>
            + Sync,
    {
        if num_shards == 0 {
            bail!("num_shards must be > 0");
        }
        let batch_bytes_limit = batch_bytes_limit.max(1);

        let Some(root_node) = self.maybe_root_node.as_ref() else {
            return Ok(());
        };

        let arc_db = self.mpt.get_arc_db()?;
        let owned_node_set = Default::default();
        let node_memory_manager = self.mpt.get_node_memory_manager();
        let allocator = node_memory_manager.get_allocator();
        let mut cow_root_node = CowNodeRef::new(
            root_node.clone(),
            &owned_node_set,
            self.mpt.get_mpt_id(),
        );

        let (root_path, root_val, children) = {
            let db = &mut *arc_db.to_owned_read()?;
            let root_node_ref = cow_root_node.get_trie_node(
                node_memory_manager,
                &allocator,
                db,
            )?;
            let path = CompressedPathRaw::from(
                root_node_ref.compressed_path_ref(),
            );
            let val = if root_node_ref.has_value() {
                Some(root_node_ref.value_clone().unwrap())
            } else {
                None
            };
            let children_table = root_node_ref.children_table.clone();
            drop(root_node_ref);
            let children: Vec<(u8, NodeRefDeltaMpt)> = children_table
                .iter()
                .map(|(i, nr)| (i, (*nr).into()))
                .collect();
            (path, val, children)
        };

        struct StreamingInserter<'a, F> {
            buckets: Vec<(Vec<(Vec<u8>, Box<[u8]>)>, Vec<Vec<u8>>, usize)>,
            num_shards: usize,
            batch_bytes_limit: usize,
            total_buffered_bytes: usize,
            flush_shard: &'a F,
        }
        impl<F> StreamingInserter<'_, F>
        where
            F: Fn(
                    usize,
                    &mut Vec<(Vec<u8>, Box<[u8]>)>,
                    &mut Vec<Vec<u8>>,
                ) -> Result<()>
                + Sync,
        {
            fn new(
                num_shards: usize, batch_bytes_limit: usize, flush_shard: &F,
            ) -> StreamingInserter<'_, F> {
                StreamingInserter {
                    buckets: (0..num_shards)
                        .map(|_| (Vec::new(), Vec::new(), 0usize))
                        .collect(),
                    num_shards,
                    batch_bytes_limit,
                    total_buffered_bytes: 0,
                    flush_shard,
                }
            }

            fn flush_one(&mut self, shard: usize) -> Result<()> {
                let (sets, deletes, bytes) = &mut self.buckets[shard];
                if sets.is_empty() && deletes.is_empty() {
                    return Ok(());
                }
                (self.flush_shard)(shard, sets, deletes)?;
                sets.clear();
                deletes.clear();
                self.total_buffered_bytes =
                    self.total_buffered_bytes.saturating_sub(*bytes);
                *bytes = 0;
                Ok(())
            }

            fn flush_all(&mut self) -> Result<()> {
                for shard in 0..self.num_shards {
                    self.flush_one(shard)?;
                }
                Ok(())
            }
        }
        impl<F> KVInserter<MptKeyValue> for StreamingInserter<'_, F>
        where
            F: Fn(
                    usize,
                    &mut Vec<(Vec<u8>, Box<[u8]>)>,
                    &mut Vec<Vec<u8>>,
                ) -> Result<()>
                + Sync,
        {
            fn push(&mut self, x: MptKeyValue) -> Result<()> {
                let (mpt_key, value) = x;
                let snapshot_key =
                    StorageKeyWithSpace::from_delta_mpt_key(&mpt_key)
                        .to_key_bytes();
                let shard = key_to_shard_id(&snapshot_key, self.num_shards);
                let entry_bytes = snapshot_key.len() + value.len();
                let shard_bytes = {
                    let (sets, deletes, bytes) = &mut self.buckets[shard];
                    if !value.is_empty() {
                        sets.push((snapshot_key, value));
                    } else {
                        deletes.push(snapshot_key);
                    }
                    *bytes += entry_bytes;
                    *bytes
                };
                self.total_buffered_bytes += entry_bytes;
                let worker_limit = self.batch_bytes_limit.saturating_mul(8);
                if shard_bytes >= self.batch_bytes_limit {
                    self.flush_one(shard)?;
                } else if self.total_buffered_bytes >= worker_limit {
                    self.flush_all()?;
                }
                Ok(())
            }
        }

        // Fall back to serial traversal for small or spine-only roots.
        if root_path.path_steps() > 0 || children.len() < 2 {
            drop(allocator);
            let mut inserter = StreamingInserter::new(
                num_shards,
                batch_bytes_limit,
                &flush_shard,
            );
            self.iterate(&mut inserter)?;
            inserter.flush_all()?;
            return Ok(());
        }

        drop(allocator);

        if let Some(val) = root_val {
            assert!(CompressedPathRaw::has_second_nibble(root_path.path_mask()));
            let snapshot_key =
                StorageKeyWithSpace::from_delta_mpt_key(root_path.path_slice())
                    .to_key_bytes();
            let shard = key_to_shard_id(&snapshot_key, num_shards);
            let mut sets = Vec::new();
            let mut deletes = Vec::new();
            if !val.is_empty() {
                sets.push((snapshot_key, val));
            } else {
                deletes.push(snapshot_key);
            }
            flush_shard(shard, &mut sets, &mut deletes)?;
        }

        let mpt = &self.mpt;
        let mpt_id = mpt.get_mpt_id();
        storage_thread_pool().install(|| {
            children.into_par_iter().try_for_each(|(i, child_ref)| {
                let local_db = arc_db.clone_pinned();
                let db = &mut *local_db.to_owned_read()?;
                let local_owned = Default::default();
                let (key_prefix, child_val, child_children) = {
                    let mut cow_child =
                        CowNodeRef::new(child_ref.clone(), &local_owned, mpt_id);
                    let allocator = mpt.get_node_memory_manager().get_allocator();
                    let child_node = cow_child.get_trie_node(
                        mpt.get_node_memory_manager(),
                        &allocator,
                        db,
                    )?;
                    let key_prefix = CompressedPathRaw::join_connected_paths(
                        &root_path,
                        i,
                        &child_node.compressed_path_ref(),
                    );
                    let child_val = if child_node.has_value() {
                        assert!(CompressedPathRaw::has_second_nibble(
                            key_prefix.path_mask()
                        ));
                        Some(child_node.value_clone().unwrap())
                    } else {
                        None
                    };
                    let child_children = child_node.children_table.clone();
                    drop(child_node);
                    drop(allocator);
                    (key_prefix, child_val, child_children)
                };
                let cow_child =
                    CowNodeRef::new(child_ref, &local_owned, mpt_id);
                let mut inserter = StreamingInserter::new(
                    num_shards,
                    batch_bytes_limit,
                    &flush_shard,
                );
                cow_child.iterate_unpacked(
                    &local_owned,
                    mpt,
                    key_prefix,
                    child_val,
                    child_children,
                    &mut inserter,
                    db,
                )?;
                inserter.flush_all()?;
                Ok(())
            })
        })
    }

    /// Collect all key-value pairs in parallel partitioned by snapshot shard.
    pub fn collect_sharded_for_snapshot(
        &self, num_shards: usize,
    ) -> Result<Vec<(Vec<(Vec<u8>, Box<[u8]>)>, Vec<Vec<u8>>)>> {
        if num_shards == 0 {
            bail!("num_shards must be > 0");
        }
        let buckets: Vec<
            parking_lot::Mutex<(Vec<(Vec<u8>, Box<[u8]>)>, Vec<Vec<u8>>)>,
        > = (0..num_shards)
            .map(|_| parking_lot::Mutex::new((Vec::new(), Vec::new())))
            .collect();
        self.for_each_sharded_batch_for_snapshot(
            num_shards,
            256 * 1024,
            |shard, sets, deletes| {
                let mut bucket = buckets[shard].lock();
                bucket.0.append(sets);
                bucket.1.append(deletes);
                Ok(())
            },
        )?;
        Ok(buckets.into_iter().map(parking_lot::Mutex::into_inner).collect())
    }
}

use crate::{
    impls::{
        delta_mpt::{
            storage_thread_pool, CowNodeRef, DeltaMpt, NodeRefDeltaMpt,
        },
        errors::Result,
        merkle_patricia_trie::{
            trie_node::TrieNodeTrait, CompressedPathRaw, CompressedPathTrait,
            KVInserter, MptKeyValue,
        },
        storage_db::kvdb_sqlite_sharded::key_to_shard_id,
    },
    utils::guarded_value::GuardedValue,
};
use primitives::StorageKeyWithSpace;
use rayon::prelude::*;
use std::sync::Arc;
