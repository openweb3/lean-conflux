// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::Arc,
};

use primitives::{EpochId, NULL_EPOCH};

use super::rocksdb_store::{V2RocksDb, CF_FLAT_STATE};
use crate::impls::errors::*;

const MAX_HOT_CACHE_ENTRIES: usize = 1_000_000;
const MAX_ANCESTOR_WALK: usize = 64;

pub enum FlatLookup {
    Hit(Option<Box<[u8]>>),
    Miss,
}

/// An epoch applied to the tip: its id, height and the values it replaced.
pub type AppliedEpoch = (EpochId, u64, Vec<(Vec<u8>, Option<Box<[u8]>>)>);

/// Epochs that `FlatStateManager::commit_epoch` applied to the tip, including
/// the ones it replayed to reach the parent.
#[derive(Debug, Default)]
pub struct FlatCommitRecord {
    pub applied: Vec<AppliedEpoch>,
}

/// Outcome of attempting to apply an epoch's writes to `FlatStateManager`.
#[derive(Debug)]
pub enum FlatCommitOutcome {
    Aligned(FlatCommitRecord),
    Noop,
    AlignmentFailed {
        expected_parent: EpochId,
        current_tip: EpochId,
    },
}

pub type EncodedEpochDiff = (
    EpochId,
    EpochId,
    u64,
    Vec<(Vec<u8>, Option<Box<[u8]>>)>,
    Vec<(Vec<u8>, Option<Box<[u8]>>)>,
);

struct EpochFlatDiff {
    parent: EpochId,
    height: u64,
    forward: Vec<(Vec<u8>, Option<Box<[u8]>>)>,
    reverse: HashMap<Vec<u8>, Option<Box<[u8]>>>,
}

/// O(1) flat KV cache + epoch diff ring buffer supporting fork-safe reads and
/// reorg rewinding without touching RocksDB on the hot execution path.
pub struct FlatStateManager {
    db: Arc<V2RocksDb>,
    tip_epoch: EpochId,
    hot_cache: HashMap<Vec<u8>, Option<Box<[u8]>>>,
    dirty_keys: HashMap<Vec<u8>, Option<Box<[u8]>>>,
    epoch_diffs: HashMap<EpochId, EpochFlatDiff>,
}

impl FlatStateManager {
    pub fn new(db: Arc<V2RocksDb>, tip_epoch: EpochId) -> Self {
        Self {
            db,
            tip_epoch,
            hot_cache: HashMap::new(),
            dirty_keys: HashMap::new(),
            epoch_diffs: HashMap::new(),
        }
    }

    pub fn tip_epoch(&self) -> EpochId { self.tip_epoch }

    #[inline]
    pub fn get_tip_value(&self, key: &[u8]) -> Result<Option<Box<[u8]>>> {
        if let Some(v) = self.dirty_keys.get(key) {
            return Ok(v.clone());
        }
        if let Some(v) = self.hot_cache.get(key) {
            return Ok(v.clone());
        }
        self.db.get_flat(key)
    }

    /// Scan all live keys starting with `prefix` at the current flat tip.
    pub fn scan_prefix_tip(&self, prefix: &[u8]) -> Result<BTreeMap<Vec<u8>, Box<[u8]>>> {
        let mut out = BTreeMap::new();
        for (k, v) in self.db.scan_prefix_cf(CF_FLAT_STATE, prefix)? {
            out.insert(k, v);
        }
        for (k, v) in &self.hot_cache {
            if k.starts_with(prefix) {
                match v {
                    Some(val) => {
                        out.insert(k.clone(), val.clone());
                    }
                    None => {
                        out.remove(k);
                    }
                }
            }
        }
        for (k, v) in &self.dirty_keys {
            if k.starts_with(prefix) {
                match v {
                    Some(val) => {
                        out.insert(k.clone(), val.clone());
                    }
                    None => {
                        out.remove(k);
                    }
                }
            }
        }
        Ok(out)
    }

    /// Look up `key` at `epoch_id` using the tip fast-path or bounded ancestor walk.
    /// Returns `FlatLookup::Miss` if `epoch_id` is outside the recent diff ring buffer.
    pub fn get_at_epoch(&self, epoch_id: &EpochId, key: &[u8]) -> Result<FlatLookup> {
        if epoch_id == &self.tip_epoch {
            return Ok(FlatLookup::Hit(self.get_tip_value(key)?));
        }

        let mut cur = self.tip_epoch;
        let mut earliest_reverse: Option<&Option<Box<[u8]>>> = None;
        for _ in 0..MAX_ANCESTOR_WALK {
            let Some(diff) = self.epoch_diffs.get(&cur) else {
                return Ok(FlatLookup::Miss);
            };
            if let Some(old_val) = diff.reverse.get(key) {
                earliest_reverse = Some(old_val);
            }
            cur = diff.parent;
            if &cur == epoch_id {
                return match earliest_reverse {
                    Some(v) => Ok(FlatLookup::Hit(v.clone())),
                    None => Ok(FlatLookup::Hit(self.get_tip_value(key)?)),
                };
            }
        }
        Ok(FlatLookup::Miss)
    }

    /// The epochs to rewind (tip first) and then to replay (oldest first) to
    /// move the tip to `target`. `None` if `epoch_diffs` does not connect them.
    fn path_from_tip(
        &self, target: &EpochId,
    ) -> Option<(Vec<EpochId>, Vec<EpochId>)> {
        if target == &self.tip_epoch {
            return Some((Vec::new(), Vec::new()));
        }
        let mut tip_chain = Vec::new();
        let mut tip_set = HashSet::new();
        let mut cur = self.tip_epoch;
        tip_set.insert(cur);
        while let Some(diff) = self.epoch_diffs.get(&cur) {
            tip_chain.push(cur);
            cur = diff.parent;
            tip_set.insert(cur);
        }

        // Walk back from the target to the common ancestor.
        let mut replay = Vec::new();
        let mut ancestor = *target;
        while !tip_set.contains(&ancestor) {
            replay.push(ancestor);
            ancestor = self.epoch_diffs.get(&ancestor)?.parent;
        }
        replay.reverse();
        tip_chain.truncate(
            tip_chain
                .iter()
                .position(|ep| *ep == ancestor)
                .unwrap_or(tip_chain.len()),
        );
        Some((tip_chain, replay))
    }

    /// Whether a child of `epoch_id` can be committed on top of the tip.
    pub fn can_align_to(&self, epoch_id: &EpochId) -> bool {
        self.path_from_tip(epoch_id).is_some()
    }

    fn rewind(&mut self, epochs: Vec<EpochId>) -> Vec<(EpochId, u64)> {
        let mut rewound = Vec::with_capacity(epochs.len());
        for ep in epochs {
            let diff = &self.epoch_diffs[&ep];
            for (k, old_v) in &diff.reverse {
                self.dirty_keys.insert(k.clone(), old_v.clone());
                self.hot_cache.insert(k.clone(), old_v.clone());
            }
            rewound.push((ep, diff.height));
            self.tip_epoch = diff.parent;
        }
        rewound
    }

    fn replay(&mut self, epochs: Vec<EpochId>) -> Vec<AppliedEpoch> {
        let mut replayed = Vec::with_capacity(epochs.len() + 1);
        for ep in epochs {
            let diff = &self.epoch_diffs[&ep];
            for (k, new_v) in &diff.forward {
                self.dirty_keys.insert(k.clone(), new_v.clone());
                self.hot_cache.insert(k.clone(), new_v.clone());
            }
            let pre_values = diff
                .reverse
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            replayed.push((ep, diff.height, pre_values));
            self.tip_epoch = ep;
        }
        replayed
    }

    /// The epochs to rewind and to replay before `epoch_id` is committed on
    /// top of `parent_epoch_id`. If `epoch_id` itself is known already, it is
    /// the last one to replay, or nothing is to be done if the tip descends
    /// from it. The latter is normal when a restarted node executes epochs
    /// again. The former happens when it does so on another fork.
    fn path_for_commit(
        &self, epoch_id: &EpochId, parent_epoch_id: &EpochId,
    ) -> Option<(Vec<EpochId>, Vec<EpochId>)> {
        if epoch_id == &self.tip_epoch {
            return Some((Vec::new(), Vec::new()));
        }
        if !self.epoch_diffs.contains_key(epoch_id) {
            return self.path_from_tip(parent_epoch_id);
        }
        let (rewind, replay) = self.path_from_tip(epoch_id)?;
        if replay.is_empty() {
            return Some((Vec::new(), Vec::new()));
        }
        Some((rewind, replay))
    }

    /// Rewind the epochs that are not ancestors of `epoch_id`, as
    /// `commit_epoch` with the same arguments would do first. Returns them, tip
    /// first. The archive removes their history before the new epoch is added.
    pub fn rewind_for_commit(
        &mut self, epoch_id: &EpochId, parent_epoch_id: &EpochId,
    ) -> Vec<(EpochId, u64)> {
        match self.path_for_commit(epoch_id, parent_epoch_id) {
            Some((rewind, _)) => self.rewind(rewind),
            None => Vec::new(),
        }
    }

    /// Commit an epoch's raw KV mutations into `flat_state` (pure RAM; flushed at
    /// snapshot boundaries or graceful shutdown).
    /// Returns a `FlatCommitRecord` containing pre-modification values for archive
    /// indexing when the commit was newly applied to the tip.
    pub fn commit_epoch(
        &mut self,
        epoch_id: EpochId,
        parent_epoch_id: EpochId,
        height: u64,
        writes: Vec<(Vec<u8>, Option<Box<[u8]>>)>,
    ) -> Result<FlatCommitOutcome> {
        let is_known = epoch_id == self.tip_epoch
            || self.epoch_diffs.contains_key(&epoch_id);
        let path = self.path_for_commit(&epoch_id, &parent_epoch_id);
        if is_known {
            let Some((rewind, replay)) = path else {
                return Ok(FlatCommitOutcome::Noop);
            };
            if replay.is_empty() {
                return Ok(FlatCommitOutcome::Noop);
            }
            self.rewind(rewind);
            let applied = self.replay(replay);
            return Ok(FlatCommitOutcome::Aligned(FlatCommitRecord { applied }));
        }

        let mut applied = match path {
            Some((rewind, replay)) => {
                self.rewind(rewind);
                self.replay(replay)
            }
            // The first commit into an empty state.
            None if self.tip_epoch == NULL_EPOCH => Vec::new(),
            None => {
                return Ok(FlatCommitOutcome::AlignmentFailed {
                    expected_parent: parent_epoch_id,
                    current_tip: self.tip_epoch,
                })
            }
        };

        let mut reverse = HashMap::with_capacity(writes.len());
        for (k, new_v) in &writes {
            if !reverse.contains_key(k) {
                let old_v = self.get_tip_value(k)?;
                reverse.insert(k.clone(), old_v);
            }
            self.dirty_keys.insert(k.clone(), new_v.clone());
            self.hot_cache.insert(k.clone(), new_v.clone());
        }

        let pre_values: Vec<(Vec<u8>, Option<Box<[u8]>>)> =
            reverse.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        applied.push((epoch_id, height, pre_values));

        self.epoch_diffs.insert(
            epoch_id,
            EpochFlatDiff {
                parent: parent_epoch_id,
                height,
                forward: writes,
                reverse,
            },
        );
        self.tip_epoch = epoch_id;

        if self.hot_cache.len() > MAX_HOT_CACHE_ENTRIES {
            let dirty = &self.dirty_keys;
            self.hot_cache.retain(|k, _| dirty.contains_key(k));
        }

        Ok(FlatCommitOutcome::Aligned(FlatCommitRecord { applied }))
    }

    /// Adjust the in-memory tip overlay after `CF_FLAT_STATE` on disk advances
    /// from the previous snapshot to a new snapshot so that
    /// `CF_FLAT_STATE + dirty_keys` continues to represent the exact `tip_epoch`.
    pub fn on_snapshot_advanced(
        &mut self,
        kv_deletes: &[(Vec<u8>, ())],
        kv_sets: &[(Vec<u8>, Box<[u8]>)],
        old_snapshot_vals: &HashMap<Vec<u8>, Option<Box<[u8]>>>,
    ) {
        for (k, _) in kv_sets {
            self.hot_cache.remove(k);
        }
        for (k, ()) in kv_deletes {
            self.hot_cache.remove(k);
        }
        apply_snapshot_rebase(
            &mut self.dirty_keys,
            kv_deletes,
            kv_sets,
            old_snapshot_vals,
        );
    }

    /// Compute the encoded rebased tip overlay, epoch diffs, and tip epoch
    /// without mutating `self`, so callers can commit them atomically in the
    /// same RocksDB `WriteBatch` as the snapshot transition or rollback.
    #[allow(clippy::too_many_arguments)]
    pub fn encode_rebased_state(
        &self,
        overlay_magic: &[u8; 8],
        diffs_magic: &[u8; 8],
        new_base_snapshot_epoch: &EpochId,
        kv_deletes: &[(Vec<u8>, ())],
        kv_sets: &[(Vec<u8>, Box<[u8]>)],
        old_snapshot_vals: &HashMap<Vec<u8>, Option<Box<[u8]>>>,
    ) -> (Vec<u8>, Vec<u8>, EpochId) {
        let mut rebased_dirty = self.dirty_keys.clone();
        apply_snapshot_rebase(
            &mut rebased_dirty,
            kv_deletes,
            kv_sets,
            old_snapshot_vals,
        );
        let encoded_overlay =
            encode_dirty_keys(overlay_magic, new_base_snapshot_epoch, &rebased_dirty);
        let encoded_diffs =
            self.encode_epoch_diffs(diffs_magic, new_base_snapshot_epoch);
        (encoded_overlay, encoded_diffs, self.tip_epoch)
    }

    pub fn encode_tip_overlay(
        &self, magic: &[u8; 8], base_snapshot_epoch: &EpochId,
    ) -> Vec<u8> {
        encode_dirty_keys(magic, base_snapshot_epoch, &self.dirty_keys)
    }

    pub fn export_tip_overlay(&self) -> Vec<(Vec<u8>, Option<Box<[u8]>>)> {
        self.dirty_keys
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    pub fn restore_tip_overlay(&mut self, ops: Vec<(Vec<u8>, Option<Box<[u8]>>)>) {
        self.dirty_keys.clear();
        self.hot_cache.clear();
        for (k, v) in ops {
            self.dirty_keys.insert(k.clone(), v.clone());
            self.hot_cache.insert(k, v);
        }
    }

    pub fn encode_epoch_diffs(
        &self, magic: &[u8; 8], base_snapshot_epoch: &EpochId,
    ) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(magic);
        buf.extend_from_slice(base_snapshot_epoch.as_bytes());
        buf.extend_from_slice(&(self.epoch_diffs.len() as u32).to_be_bytes());
        for (ep, d) in &self.epoch_diffs {
            buf.extend_from_slice(ep.as_bytes());
            buf.extend_from_slice(d.parent.as_bytes());
            buf.extend_from_slice(&d.height.to_be_bytes());
            buf.extend_from_slice(&(d.forward.len() as u32).to_be_bytes());
            for (k, v) in &d.forward {
                buf.extend_from_slice(&(k.len() as u32).to_be_bytes());
                buf.extend_from_slice(k);
                match v {
                    None => buf.push(0),
                    Some(bytes) => {
                        buf.push(1);
                        buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
                        buf.extend_from_slice(bytes);
                    }
                }
            }
            buf.extend_from_slice(&(d.reverse.len() as u32).to_be_bytes());
            for (k, v) in &d.reverse {
                buf.extend_from_slice(&(k.len() as u32).to_be_bytes());
                buf.extend_from_slice(k);
                match v {
                    None => buf.push(0),
                    Some(bytes) => {
                        buf.push(1);
                        buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
                        buf.extend_from_slice(bytes);
                    }
                }
            }
        }
        buf
    }

    pub fn export_epoch_diffs(&self) -> Vec<EncodedEpochDiff> {
        self.epoch_diffs
            .iter()
            .map(|(ep, d)| {
                (
                    *ep,
                    d.parent,
                    d.height,
                    d.forward.clone(),
                    d.reverse
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect(),
                )
            })
            .collect()
    }

    pub fn restore_epoch_diffs(&mut self, diffs: Vec<EncodedEpochDiff>) {
        self.epoch_diffs.clear();
        for (ep, parent, height, forward, reverse_vec) in diffs {
            self.epoch_diffs.insert(
                ep,
                EpochFlatDiff {
                    parent,
                    height,
                    forward,
                    reverse: reverse_vec.into_iter().collect(),
                },
            );
        }
    }

    pub fn reset_to_tip_overlay(
        &mut self, tip_epoch: EpochId, ops: Vec<(Vec<u8>, Option<Box<[u8]>>)>,
    ) {
        self.tip_epoch = tip_epoch;
        self.epoch_diffs.clear();
        self.restore_tip_overlay(ops);
    }

    pub fn prune_diffs_below_height(&mut self, min_height: u64) {
        self.epoch_diffs.retain(|_, diff| diff.height >= min_height);
    }
}

fn apply_snapshot_rebase(
    dirty_keys: &mut HashMap<Vec<u8>, Option<Box<[u8]>>>,
    kv_deletes: &[(Vec<u8>, ())],
    kv_sets: &[(Vec<u8>, Box<[u8]>)],
    old_snapshot_vals: &HashMap<Vec<u8>, Option<Box<[u8]>>>,
) {
    for (k, new_val) in kv_sets {
        match dirty_keys.get(k) {
            Some(Some(tip_val)) if tip_val.as_ref() == new_val.as_ref() => {
                dirty_keys.remove(k);
            }
            Some(_) => {}
            None => {
                let old_val = old_snapshot_vals.get(k).cloned().flatten();
                dirty_keys.insert(k.clone(), old_val);
            }
        }
    }
    for (k, ()) in kv_deletes {
        match dirty_keys.get(k) {
            Some(None) => {
                dirty_keys.remove(k);
            }
            Some(_) => {}
            None => {
                if let Some(Some(old_val)) = old_snapshot_vals.get(k) {
                    dirty_keys.insert(k.clone(), Some(old_val.clone()));
                }
            }
        }
    }
}

fn encode_dirty_keys(
    magic: &[u8; 8],
    base_snapshot_epoch: &EpochId,
    dirty_keys: &HashMap<Vec<u8>, Option<Box<[u8]>>>,
) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(magic);
    buf.extend_from_slice(base_snapshot_epoch.as_bytes());
    buf.extend_from_slice(&(dirty_keys.len() as u32).to_be_bytes());
    for (k, v) in dirty_keys {
        buf.extend_from_slice(&(k.len() as u32).to_be_bytes());
        buf.extend_from_slice(k);
        match v {
            None => buf.push(0),
            Some(bytes) => {
                buf.push(1);
                buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
                buf.extend_from_slice(bytes);
            }
        }
    }
    buf
}
