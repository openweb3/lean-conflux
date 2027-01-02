// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use std::{
    collections::{HashMap, VecDeque},
    fs,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
};

use fallible_iterator::FallibleIterator;
use parking_lot::{Mutex, RwLock};
use primitives::{
    DeltaMptKeyPadding, EpochId, MerkleHash, StorageKeyWithSpace,
    GENESIS_DELTA_MPT_KEY_PADDING, MERKLE_NULL_NODE, NULL_EPOCH,
};
use rayon::prelude::*;

use super::{
    archive::{V2ArchiveState, V2ArchiveStore},
    delta_mpt::{ByteCursor, V2DeltaMpt, V2TrieNode},
    flat_state::{EncodedEpochDiff, FlatCommitOutcome, FlatStateManager},
    rocksdb_store::{
        RocksDbSnapshotMpt, StagingSnapshotMpt, V2RocksDb, WriteOp,
        CF_CHANGE_SETS, CF_FLAT_STATE, CF_HISTORY_INDEX, CF_META, CF_REVERSE_DIFF,
        CF_SNAPSHOT_KV, CF_SNAPSHOT_MPT, CF_WINDOW_DELTA,
        META_ARCHIVE_EP_HEIGHT_PREFIX, META_ARCHIVE_MAX_HEIGHT,
        META_CURRENT_SNAPSHOT_EPOCH, META_CURRENT_SNAPSHOT_ROOT,
        META_FLAT_EPOCH_DIFFS, META_FLAT_OVERLAY, META_FLAT_TIP_EPOCH,
        META_RESTORED_INTERMEDIATE_ROOT, META_RESTORE_IN_PROGRESS,
        META_REVERSE_DIFF_BASE_EPOCH, META_REVERSE_DIFF_EPOCHS,
        META_SNAPSHOT_ROOT_PREFIX, META_WINDOW_CHECKPOINT,
    },
    state::V2State,
    window_boundary::SavedBoundaries,
};
use crate::{
    impls::{
        errors::*,
        merkle_patricia_trie::{MptKeyValue, MptMerger},
    },
    state::StateTrait,
    state_manager::StateIndex,
    StorageConfiguration,
};

const WINDOW_CHECKPOINT_MAGIC: &[u8; 8] = b"V2WC0002";
const FLAT_OVERLAY_MAGIC: &[u8; 8] = b"V2FO0002";
const FLAT_DIFFS_MAGIC: &[u8; 8] = b"V2FD0002";

#[derive(Clone)]
pub struct V2EpochMeta {
    pub epoch_id: EpochId,
    pub parent_epoch_id: EpochId,
    pub height: u64,
    pub delta_trie_height: u32,
    pub snapshot_epoch_id: EpochId,
    pub snapshot_merkle_root: MerkleHash,
    pub intermediate_epoch_id: EpochId,
    pub intermediate_trie_root_merkle: MerkleHash,
    pub maybe_intermediate_mpt_key_padding: Option<DeltaMptKeyPadding>,
    pub delta_mpt_key_padding: DeltaMptKeyPadding,
    pub delta_root: Option<Arc<V2TrieNode>>,
    /// `None` only when deferred or pruned after snapshot materialization.
    pub merkle_root: Option<MerkleHash>,
}

pub enum V2ReadOnlyState {
    Live(V2State),
    Archive(V2ArchiveState),
}

struct VecDeleteIter {
    inner: std::vec::IntoIter<(Vec<u8>, ())>,
}

impl FallibleIterator for VecDeleteIter {
    type Error = Error;
    type Item = (Vec<u8>, ());

    fn next(&mut self) -> Result<Option<Self::Item>> { Ok(self.inner.next()) }
}

struct VecSetIter {
    inner: std::vec::IntoIter<MptKeyValue>,
}

impl FallibleIterator for VecSetIter {
    type Error = Error;
    type Item = MptKeyValue;

    fn next(&mut self) -> Result<Option<Self::Item>> { Ok(self.inner.next()) }
}

pub struct V2StateManager {
    pub conf: StorageConfiguration,
    pub db: Arc<V2RocksDb>,
    pub flat_state: RwLock<FlatStateManager>,
    pub archive: Option<RwLock<V2ArchiveStore>>,
    pub epochs: RwLock<HashMap<EpochId, V2EpochMeta>>,
    pub snapshot_roots_by_epoch: RwLock<HashMap<EpochId, MerkleHash>>,
    pub current_snapshot_epoch: RwLock<EpochId>,
    pub current_snapshot_root: RwLock<MerkleHash>,
    pub reverse_diff_epochs: RwLock<VecDeque<EpochId>>,
    pub reverse_diff_base_epoch: RwLock<EpochId>,
    saved_boundaries: RwLock<SavedBoundaries>,
    /// `(restored_snapshot_epoch_id, intermediate_trie_root_merkle, snapshot_height)`
    /// used when shifting past a streaming-restored snapshot boundary.
    pub restored_intermediate_trie_root_merkle:
        RwLock<Option<(EpochId, MerkleHash, Option<u64>)>>,
    reverse_diff_pruned_since_compact: AtomicUsize,
    unavailable: AtomicBool,
    pub(crate) snapshot_transition_lock: Mutex<()>,
}

impl V2StateManager {
    pub fn new(conf: &StorageConfiguration) -> Result<Self> {
        let db_path = conf.path_storage_dir.join("v2_rocksdb");
        let db = Arc::new(V2RocksDb::open(&db_path)?);

        if db.get_meta(META_RESTORE_IN_PROGRESS)?.is_some() {
            return Err(Error::Msg(
                "v2 storage detected an incomplete snapshot restore (crash during restore); \
                 please wipe v2_rocksdb and resync from a snapshot"
                    .into(),
            ));
        }

        let current_snapshot_epoch = db
            .get_meta(META_CURRENT_SNAPSHOT_EPOCH)?
            .map(|b| h256_from_bytes(&b))
            .transpose()?
            .unwrap_or(NULL_EPOCH);
        let current_snapshot_root = db
            .get_meta(META_CURRENT_SNAPSHOT_ROOT)?
            .map(|b| h256_from_bytes(&b))
            .transpose()?
            .unwrap_or(MERKLE_NULL_NODE);
        let persisted_flat_tip_epoch = db
            .get_meta(META_FLAT_TIP_EPOCH)?
            .map(|b| h256_from_bytes(&b))
            .transpose()?
            .unwrap_or(NULL_EPOCH);

        let mut snapshot_roots_by_epoch = HashMap::new();
        snapshot_roots_by_epoch.insert(NULL_EPOCH, MERKLE_NULL_NODE);
        for (k, v) in db.scan_prefix_cf(
            super::rocksdb_store::CF_META,
            META_SNAPSHOT_ROOT_PREFIX,
        )? {
            if k.len() == META_SNAPSHOT_ROOT_PREFIX.len() + 32 && v.len() == 32 {
                let ep = h256_from_bytes(&k[META_SNAPSHOT_ROOT_PREFIX.len()..])?;
                let root = h256_from_bytes(&v)?;
                snapshot_roots_by_epoch.insert(ep, root);
            }
        }
        snapshot_roots_by_epoch.insert(current_snapshot_epoch, current_snapshot_root);

        let mut epochs =
            Self::restore_window_epochs(&db, &current_snapshot_epoch)?;
        let (saved_boundaries, boundary_metas) = SavedBoundaries::load(&db)?;
        for meta in boundary_metas {
            epochs.entry(meta.epoch_id).or_insert(meta);
        }
        let reverse_diff_epochs = db
            .get_meta(META_REVERSE_DIFF_EPOCHS)?
            .map(|b| decode_epoch_queue(&b))
            .transpose()?
            .unwrap_or_default();
        let reverse_diff_base_epoch = db
            .get_meta(META_REVERSE_DIFF_BASE_EPOCH)?
            .map(|b| h256_from_bytes(&b))
            .transpose()?
            .unwrap_or(NULL_EPOCH);

        // Only restore flat overlay / diffs when they were persisted against
        // the exact current on-disk snapshot epoch.
        let mut flat_state = FlatStateManager::new(db.clone(), current_snapshot_epoch);
        let overlay_match = match db.get_meta(META_FLAT_OVERLAY)? {
            Some(overlay_bytes) => {
                match decode_flat_overlay(&overlay_bytes)? {
                    Some((base_snap, ops)) if base_snap == current_snapshot_epoch => {
                        flat_state =
                            FlatStateManager::new(db.clone(), persisted_flat_tip_epoch);
                        flat_state.restore_tip_overlay(ops);
                        true
                    }
                    _ => {
                        warn!(
                            "v2 ignoring stale flat_overlay (current_snapshot_epoch={:?})",
                            current_snapshot_epoch
                        );
                        false
                    }
                }
            }
            None => false,
        };
        if overlay_match {
            if let Some(diffs_bytes) = db.get_meta(META_FLAT_EPOCH_DIFFS)? {
                if let Some((base_snap, diffs)) = decode_flat_epoch_diffs(&diffs_bytes)? {
                    if base_snap == current_snapshot_epoch {
                        flat_state.restore_epoch_diffs(diffs);
                    }
                }
            }
        }

        let restored_intermediate_trie_root_merkle = db
            .get_meta(META_RESTORED_INTERMEDIATE_ROOT)?
            .filter(|b| b.len() == 64 || b.len() == 72)
            .map(|b| {
                let ep = h256_from_bytes(&b[..32])?;
                let root = h256_from_bytes(&b[32..64])?;
                let height = if b.len() == 72 {
                    Some(u64::from_be_bytes(b[64..72].try_into().unwrap()))
                } else {
                    None
                };
                Ok::<_, Error>((ep, root, height))
            })
            .transpose()?;

        let archive = if conf.v2_archive_history {
            let store = V2ArchiveStore::open(db.clone())?;
            if !overlay_match {
                let has_archive_history = store.min_height().is_some()
                    || db.get_meta(META_ARCHIVE_MAX_HEIGHT)?.is_some()
                    || !db
                        .scan_prefix_cf(CF_META, META_ARCHIVE_EP_HEIGHT_PREFIX)?
                        .is_empty();
                if has_archive_history {
                    return Err(Error::Msg(format!(
                        "v2 archive history cannot be served safely without a matching flat_overlay for current_snapshot_epoch={:?}; restore or resync v2_rocksdb",
                        current_snapshot_epoch
                    )));
                }
            }
            Some(RwLock::new(store))
        } else {
            None
        };

        Ok(Self {
            conf: conf.clone(),
            db,
            flat_state: RwLock::new(flat_state),
            archive,
            epochs: RwLock::new(epochs),
            snapshot_roots_by_epoch: RwLock::new(snapshot_roots_by_epoch),
            current_snapshot_epoch: RwLock::new(current_snapshot_epoch),
            current_snapshot_root: RwLock::new(current_snapshot_root),
            reverse_diff_epochs: RwLock::new(reverse_diff_epochs),
            reverse_diff_base_epoch: RwLock::new(reverse_diff_base_epoch),
            saved_boundaries: RwLock::new(saved_boundaries),
            restored_intermediate_trie_root_merkle: RwLock::new(
                restored_intermediate_trie_root_merkle,
            ),
            reverse_diff_pruned_since_compact: AtomicUsize::new(0),
            unavailable: AtomicBool::new(false),
            snapshot_transition_lock: Mutex::new(()),
        })
    }

    #[inline]
    pub(crate) fn ensure_available(&self) -> Result<()> {
        if self.unavailable.load(Ordering::Acquire) {
            return Err(Error::Msg(
                "v2 storage is unavailable due to an in-progress or failed destructive operation; wipe v2_rocksdb and resync from a snapshot"
                    .into(),
            ));
        }
        Ok(())
    }

    pub fn full_state_start_height(&self) -> Option<u64> {
        let archive = self.archive.as_ref()?;
        if let Some(min_h) = archive.read().min_height() {
            return Some(min_h);
        }
        if *self.current_snapshot_epoch.read() == NULL_EPOCH
            && self.epochs.read().is_empty()
        {
            Some(0)
        } else {
            None
        }
    }

    pub fn has_live_state(&self, state_index: &StateIndex) -> bool {
        if self.unavailable.load(Ordering::Acquire) {
            return false;
        }
        let cur_snap = *self.current_snapshot_epoch.read();
        let epochs = self.epochs.read();
        epochs
            .get(&state_index.epoch_id)
            .is_some_and(|meta| Self::is_live(meta, cur_snap, &epochs))
    }

    /// Whether the state of `meta` can be read from the snapshot on disk and
    /// the delta tries in memory.
    fn is_live(
        meta: &V2EpochMeta, cur_snap: EpochId,
        epochs: &HashMap<EpochId, V2EpochMeta>,
    ) -> bool {
        Self::matches_current_snapshot(meta, cur_snap)
            && Self::has_intermediate(meta, epochs)
    }

    /// Whether the epoch whose delta trie `meta` reads through is in memory.
    /// After an unclean stop a saved window boundary can be there without it.
    fn has_intermediate(
        meta: &V2EpochMeta, epochs: &HashMap<EpochId, V2EpochMeta>,
    ) -> bool {
        meta.maybe_intermediate_mpt_key_padding.is_none()
            || meta.intermediate_epoch_id == NULL_EPOCH
            || epochs.contains_key(&meta.intermediate_epoch_id)
    }

    /// Whether the next epoch can be executed after `epoch_id` because this is
    /// the last epoch of a snapshot window. Its own state need not be live: the
    /// next epoch starts a new window, and `get_state_for_next_epoch` moves the
    /// snapshot on disk to the one that this window needs.
    pub fn can_resume_after(&self, epoch_id: &EpochId) -> bool {
        if self.unavailable.load(Ordering::Acquire)
            || !self.flat_state.read().can_align_to(epoch_id)
        {
            return false;
        }
        let cur_snap = *self.current_snapshot_epoch.read();
        let maybe_meta = self
            .epochs
            .read()
            .get(epoch_id)
            .map(|m| (m.delta_trie_height, m.intermediate_epoch_id));
        match maybe_meta {
            Some((delta_trie_height, snapshot)) => {
                delta_trie_height == self.snapshot_epoch_count()
                    && (snapshot == NULL_EPOCH
                        || snapshot == cur_snap
                        || self.can_rollback_to(
                            &self.reverse_diff_epochs.read().clone(),
                            &self.reverse_diff_base_epoch.read().clone(),
                            &snapshot,
                        ))
            }
            // A snapshot restored from a peer is such a boundary too.
            None => {
                cur_snap == *epoch_id
                    && self
                        .restored_intermediate_trie_root_merkle
                        .read()
                        .is_some_and(|(restored, _, _)| restored == *epoch_id)
            }
        }
    }

    /// Check that the next epoch can be executed after `epoch_id`, the oldest
    /// epoch from which the node can start.
    pub fn check_can_execute_after(&self, epoch_id: &EpochId) -> Result<()> {
        let cur_snap = *self.current_snapshot_epoch.read();
        if cur_snap == NULL_EPOCH || self.can_resume_after(epoch_id) {
            return Ok(());
        }
        let is_live = {
            let epochs = self.epochs.read();
            epochs
                .get(epoch_id)
                .is_some_and(|meta| Self::is_live(meta, cur_snap, &epochs))
        };
        if is_live && self.flat_state.read().can_align_to(epoch_id) {
            return Ok(());
        }
        Err(Error::Msg(format!(
            "v2 storage has no state on the current chain to continue from (oldest usable epoch {:?}, snapshot on disk {:?}). This happens after an unclean stop of a version that did not save window boundaries, or when the block database is far behind the state. Please delete v2_rocksdb in the storage directory and sync again",
            epoch_id, cur_snap
        )))
    }

    pub fn snapshot_epoch_count(&self) -> u32 {
        self.conf.consensus_param.snapshot_epoch_count
    }

    pub fn get_state_for_genesis_write(self: &Arc<Self>) -> V2State {
        V2State::new_writable(
            self.clone(),
            NULL_EPOCH,
            NULL_EPOCH,
            MERKLE_NULL_NODE,
            NULL_EPOCH,
            MERKLE_NULL_NODE,
            None,
            None,
            GENESIS_DELTA_MPT_KEY_PADDING.clone(),
            None,
            Some(1),
            Some(0),
            NULL_EPOCH,
            true,
        )
    }

    #[inline]
    fn matches_current_snapshot(meta: &V2EpochMeta, cur_snap: EpochId) -> bool {
        meta.snapshot_epoch_id == NULL_EPOCH
            || meta.snapshot_epoch_id == cur_snap
            || (meta.maybe_intermediate_mpt_key_padding.is_none()
                && meta.intermediate_epoch_id == cur_snap)
    }

    pub fn get_state_no_commit_v2(
        self: &Arc<Self>, state_index: &StateIndex,
    ) -> Result<Option<V2ReadOnlyState>> {
        self.ensure_available()?;
        let cur_snap = *self.current_snapshot_epoch.read();
        // Single read-lock acquisition on `self.epochs` to avoid parking_lot
        // writer-starvation deadlock from recursive read locks.
        let maybe_meta_and_inter = {
            let epochs_guard = self.epochs.read();
            epochs_guard.get(&state_index.epoch_id).cloned().map(|meta| {
                let is_live = Self::is_live(&meta, cur_snap, &epochs_guard);
                let intermediate_root = if meta.maybe_intermediate_mpt_key_padding.is_some() {
                    epochs_guard
                        .get(&meta.intermediate_epoch_id)
                        .and_then(|m| m.delta_root.clone())
                } else {
                    None
                };
                (meta, intermediate_root, is_live)
            })
        };

        if let Some((meta, intermediate_root, is_live)) = maybe_meta_and_inter {
            if !is_live {
                if let Some(archive) = &self.archive {
                    let archive_h =
                        archive.read().get_height_by_epoch(&meta.epoch_id)?;
                    if archive_h == Some(meta.height) {
                        return Ok(Some(V2ReadOnlyState::Archive(
                            V2ArchiveState::new(self.clone(), meta.epoch_id, meta.height),
                        )));
                    }
                }
                return Ok(None);
            }
            return Ok(Some(V2ReadOnlyState::Live(V2State::new_readonly(
                self.clone(),
                meta.epoch_id,
                meta.snapshot_epoch_id,
                meta.snapshot_merkle_root,
                meta.intermediate_epoch_id,
                meta.intermediate_trie_root_merkle,
                meta.maybe_intermediate_mpt_key_padding,
                intermediate_root,
                meta.delta_mpt_key_padding,
                meta.delta_root,
                Some(meta.delta_trie_height),
                Some(meta.height),
                meta.parent_epoch_id,
                meta.merkle_root,
            ))));
        }

        if let Some(archive) = &self.archive {
            // Always verify against the archive epoch->height index so rewound
            // fork epochs are never served via a caller-supplied height hint.
            if let Some(h) = archive.read().get_height_by_epoch(&state_index.epoch_id)? {
                return Ok(Some(V2ReadOnlyState::Archive(V2ArchiveState::new(
                    self.clone(),
                    state_index.epoch_id,
                    h,
                ))));
            }
        }
        Ok(None)
    }

    pub fn get_state_no_commit(
        self: &Arc<Self>, state_index: &StateIndex,
    ) -> Result<Option<Box<dyn StateTrait>>> {
        Ok(self.get_state_no_commit_v2(state_index)?.map(|s| match s {
            V2ReadOnlyState::Live(st) => Box::new(st) as Box<dyn StateTrait>,
            V2ReadOnlyState::Archive(st) => Box::new(st) as Box<dyn StateTrait>,
        }))
    }

    /// Point-in-time read using consistent lock ordering (`archive` -> `flat_state`).
    pub fn archive_get_at_height(
        &self, height: u64, raw_key: &[u8],
    ) -> Result<Option<Box<[u8]>>> {
        self.ensure_available()?;
        let Some(archive) = &self.archive else {
            return Ok(None);
        };
        let archive_guard = archive.read();
        archive_guard.get_at_height(height, raw_key, |k| {
            self.flat_state.read().get_tip_value(k)
        })
    }

    pub fn get_state_for_next_epoch(
        self: &Arc<Self>, parent_state_index: &StateIndex,
    ) -> Result<Option<V2State>> {
        self.ensure_available()?;
        let maybe_height = parent_state_index.maybe_height.map(|h| h + 1);
        let snapshot_epoch_count = self.snapshot_epoch_count();

        if parent_state_index.maybe_delta_trie_height.unwrap_or_default()
            == snapshot_epoch_count
        {
            // Shift to a new snapshot window, matching v1 StateManager rules.
            let new_snapshot_epoch_id = parent_state_index.intermediate_epoch_id;
            let new_intermediate_epoch_id = parent_state_index.epoch_id;

            let cur_snap = *self.current_snapshot_epoch.read();
            let is_post_restore_special = cur_snap == new_intermediate_epoch_id
                && !self.epochs.read().contains_key(&new_intermediate_epoch_id);

            if is_post_restore_special {
                let (intermediate_trie_root_merkle, restored_snapshot_height) = {
                    let guard = self.restored_intermediate_trie_root_merkle.read();
                    match *guard {
                        Some((ep, root, h)) if ep == new_intermediate_epoch_id => {
                            (root, h)
                        }
                        _ => {
                            warn!(
                                "v2 get_state_for_next_epoch (post-restore): persisted intermediate_trie_root_merkle missing for {:?}",
                                new_intermediate_epoch_id
                            );
                            return Ok(None);
                        }
                    }
                };
                let is_first_snapshot_window =
                    restored_snapshot_height == Some(snapshot_epoch_count as u64)
                        || parent_state_index.maybe_height
                            == Some(snapshot_epoch_count as u64);
                let (effective_snapshot_epoch_id, new_snapshot_merkle_root) =
                    if new_snapshot_epoch_id == NULL_EPOCH {
                        (NULL_EPOCH, MERKLE_NULL_NODE)
                    } else if let Some(root) = self
                        .snapshot_roots_by_epoch
                        .read()
                        .get(&new_snapshot_epoch_id)
                        .copied()
                    {
                        (new_snapshot_epoch_id, root)
                    } else if is_first_snapshot_window {
                        (NULL_EPOCH, MERKLE_NULL_NODE)
                    } else {
                        warn!(
                            "v2 get_state_for_next_epoch (post-restore): snapshot root missing for {:?}",
                            new_snapshot_epoch_id
                        );
                        return Ok(None);
                    };
                let new_delta_mpt_key_padding = StorageKeyWithSpace::delta_mpt_padding(
                    &new_snapshot_merkle_root,
                    &intermediate_trie_root_merkle,
                );
                return Ok(Some(V2State::new_writable(
                    self.clone(),
                    parent_state_index.epoch_id,
                    effective_snapshot_epoch_id,
                    new_snapshot_merkle_root,
                    new_intermediate_epoch_id,
                    intermediate_trie_root_merkle,
                    None,
                    None,
                    new_delta_mpt_key_padding,
                    None,
                    Some(1),
                    maybe_height,
                    parent_state_index.epoch_id,
                    false,
                )));
            }

            if new_snapshot_epoch_id != NULL_EPOCH && cur_snap != new_snapshot_epoch_id {
                self.advance_snapshot_to(&new_snapshot_epoch_id)?;
            }

            let new_snapshot_merkle_root = self
                .snapshot_roots_by_epoch
                .read()
                .get(&new_snapshot_epoch_id)
                .copied()
                .unwrap_or_else(|| {
                    if new_snapshot_epoch_id == NULL_EPOCH {
                        MERKLE_NULL_NODE
                    } else {
                        panic!(
                            "v2 snapshot root missing for {:?}",
                            new_snapshot_epoch_id
                        )
                    }
                });

            let (intermediate_root_node, intermediate_trie_root_merkle) = {
                let mut epochs = self.epochs.write();
                let Some(inter_meta) = epochs.get_mut(&new_intermediate_epoch_id) else {
                    warn!(
                        "v2 get_state_for_next_epoch: intermediate epoch {:?} missing",
                        new_intermediate_epoch_id
                    );
                    return Ok(None);
                };
                let merkle = match inter_meta.merkle_root {
                    Some(h) => h,
                    None => {
                        let h = V2DeltaMpt::compute_merkle(&mut inter_meta.delta_root, true);
                        inter_meta.merkle_root = Some(h);
                        h
                    }
                };
                (inter_meta.delta_root.clone(), merkle)
            };

            let maybe_intermediate_mpt_key_padding =
                Some(parent_state_index.delta_mpt_key_padding.clone());
            let new_delta_mpt_key_padding = StorageKeyWithSpace::delta_mpt_padding(
                &new_snapshot_merkle_root,
                &intermediate_trie_root_merkle,
            );

            Ok(Some(V2State::new_writable(
                self.clone(),
                parent_state_index.epoch_id,
                new_snapshot_epoch_id,
                new_snapshot_merkle_root,
                new_intermediate_epoch_id,
                intermediate_trie_root_merkle,
                maybe_intermediate_mpt_key_padding,
                intermediate_root_node,
                new_delta_mpt_key_padding,
                None,
                Some(1),
                maybe_height,
                parent_state_index.epoch_id,
                false,
            )))
        } else {
            // Stay in current snapshot window: O(1) Arc clone of parent delta root.
            let (parent_delta_root, intermediate_root_node) = {
                let epochs = self.epochs.read();
                let Some(parent_meta) = epochs.get(&parent_state_index.epoch_id) else {
                    warn!(
                        "v2 get_state_for_next_epoch: parent epoch {:?} missing",
                        parent_state_index.epoch_id
                    );
                    return Ok(None);
                };
                if !Self::has_intermediate(parent_meta, &epochs) {
                    warn!(
                        "v2 get_state_for_next_epoch: intermediate epoch {:?} missing",
                        parent_meta.intermediate_epoch_id
                    );
                    return Ok(None);
                }
                let inter_root =
                    if parent_state_index.maybe_intermediate_mpt_key_padding.is_some() {
                        epochs
                            .get(&parent_state_index.intermediate_epoch_id)
                            .and_then(|m| m.delta_root.clone())
                    } else {
                        None
                    };
                (parent_meta.delta_root.clone(), inter_root)
            };

            let maybe_delta_trie_height =
                parent_state_index.maybe_delta_trie_height.map(|h| h + 1);

            Ok(Some(V2State::new_writable(
                self.clone(),
                parent_state_index.epoch_id,
                parent_state_index.snapshot_epoch_id,
                parent_state_index.snapshot_merkle_root,
                parent_state_index.intermediate_epoch_id,
                parent_state_index.intermediate_trie_root_merkle,
                parent_state_index.maybe_intermediate_mpt_key_padding.clone(),
                intermediate_root_node,
                parent_state_index.delta_mpt_key_padding.clone(),
                parent_delta_root,
                maybe_delta_trie_height,
                maybe_height,
                parent_state_index.epoch_id,
                false,
            )))
        }
    }

    fn can_rollback_to(
        &self, rev_q: &VecDeque<EpochId>, base: &EpochId, target: &EpochId,
    ) -> bool {
        if rev_q.contains(target) {
            return true;
        }
        if rev_q.is_empty() || target != base {
            return false;
        }
        if *target != NULL_EPOCH {
            return true;
        }
        rev_q
            .front()
            .and_then(|first| {
                self.epochs
                    .read()
                    .get(first)
                    .map(|m| m.intermediate_epoch_id == NULL_EPOCH)
            })
            .unwrap_or(false)
    }

    /// Merge `target_snapshot_epoch`'s DeltaMPT in-place into RocksDB's
    /// `CF_SNAPSHOT_MPT` + `CF_FLAT_STATE` with `CF_REVERSE_DIFF` rollback log.
    pub fn advance_snapshot_to(&self, target_snapshot_epoch: &EpochId) -> Result<MerkleHash> {
        self.ensure_available()?;
        let _guard = self.snapshot_transition_lock.lock();
        let cur_snap = *self.current_snapshot_epoch.read();
        if &cur_snap == target_snapshot_epoch {
            return Ok(*self.current_snapshot_root.read());
        }
        let existing_root = self
            .snapshot_roots_by_epoch
            .read()
            .get(target_snapshot_epoch)
            .copied();
        if let Some(existing) = existing_root {
            // Target was already materialized earlier; check if it can be restored
            // via reverse_diff rollback.
            let rev_q = self.reverse_diff_epochs.read().clone();
            let rev_base = *self.reverse_diff_base_epoch.read();
            if self.can_rollback_to(&rev_q, &rev_base, target_snapshot_epoch) {
                self.rollback_to_snapshot_locked(target_snapshot_epoch)?;
                return Ok(existing);
            }
            return Err(Error::Msg(format!(
                "v2 advance_snapshot_to: target {:?} already superseded (current {:?}) and outside reverse_diff window",
                target_snapshot_epoch, cur_snap
            )));
        }

        let _profile = cfx_internal_common::sync_profiler::scope(
            cfx_internal_common::sync_profiler::Stage::SnapshotDirectMerge,
        );

        let (delta_root, target_height, inter_ep) = {
            let epochs = self.epochs.read();
            let meta = epochs.get(target_snapshot_epoch).ok_or_else(|| {
                Error::Msg(format!(
                    "v2 advance_snapshot_to: missing epoch {:?}",
                    target_snapshot_epoch
                ))
            })?;
            (
                meta.delta_root.clone(),
                meta.height,
                meta.intermediate_epoch_id,
            )
        };

        // In Conflux's 2-window DeltaMPT model, `delta_root` is always the
        // delta starting from `intermediate_epoch_id` (while `snapshot_epoch_id`
        // lags by one window).
        let expected_base = inter_ep;
        if expected_base != cur_snap {
            let rev_q = self.reverse_diff_epochs.read().clone();
            let rev_base = *self.reverse_diff_base_epoch.read();
            if self.can_rollback_to(&rev_q, &rev_base, &expected_base) {
                self.rollback_to_snapshot_locked(&expected_base)?;
            } else {
                return Err(Error::Msg(format!(
                    "v2 advance_snapshot_to: expected base snapshot {:?} for target {:?} does not match current on-disk snapshot {:?}",
                    expected_base, target_snapshot_epoch, cur_snap
                )));
            }
        }

        // Iterate the in-memory DeltaMPT and convert to canonical raw KV keys.
        let all_delta_kvs = V2DeltaMpt::iterate_all(&delta_root);
        let mut delete_keys: Vec<(Vec<u8>, ())> = Vec::new();
        let mut set_keys: Vec<MptKeyValue> = Vec::new();
        for (delta_key, val) in all_delta_kvs {
            let raw_key = StorageKeyWithSpace::from_delta_mpt_key(&delta_key).to_key_bytes();
            if val.is_empty() {
                delete_keys.push((raw_key, ()));
            } else {
                set_keys.push((raw_key, val));
            }
        }

        if delete_keys.len() >= 256 {
            delete_keys.par_sort_unstable_by(|a, b| a.0.cmp(&b.0));
        } else {
            delete_keys.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        }
        if set_keys.len() >= 256 {
            set_keys.par_sort_unstable_by(|a, b| a.0.cmp(&b.0));
        } else {
            set_keys.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        }

        // In-place merge using Conflux's exact `MptMerger` for bit-exact `snapshot_root`.
        let mut mpt = RocksDbSnapshotMpt::new(&self.db)?;
        let new_snapshot_root = MptMerger::new(None, &mut mpt)
            .merge_insertion_deletion_separated(
                VecDeleteIter {
                    inner: delete_keys.clone().into_iter(),
                },
                VecSetIter {
                    inner: set_keys.clone().into_iter(),
                },
                false,
            )?;
        let (mpt_overlay, mpt_reverse_diff) = mpt.into_changes();

        let max_reverse_diff_windows =
            2 + self.conf.additional_maintained_snapshot_count as usize;
        let (
            prune_reverse_diff_epochs,
            encoded_reverse_diff_epochs,
            new_reverse_diff_base,
            keep_restored_intermediate,
        ) = {
            let mut q = self.reverse_diff_epochs.read().clone();
            let mut base = *self.reverse_diff_base_epoch.read();
            q.push_back(*target_snapshot_epoch);
            let mut pruned = Vec::new();
            while q.len() > max_reverse_diff_windows {
                if let Some(old_ep) = q.pop_front() {
                    pruned.push(old_ep);
                    base = old_ep;
                }
            }
            let keep_restored = self
                .restored_intermediate_trie_root_merkle
                .read()
                .map(|(ep, _, _)| {
                    ep == *target_snapshot_epoch || ep == base || q.contains(&ep)
                })
                .unwrap_or(false);
            (pruned, encode_epoch_queue(&q), base, keep_restored)
        };

        // Keep at least 2 full snapshot windows (plus additional_maintained_snapshot_count).
        let keep_windows = 2u64 + self.conf.additional_maintained_snapshot_count as u64;
        let retain_span = keep_windows * self.snapshot_epoch_count() as u64;
        let min_height = target_height.saturating_sub(retain_span);
        let (mut extra_ops, saved_boundaries) =
            self.saved_boundaries.read().prepare_update(
                &self.epochs.read(),
                self.snapshot_epoch_count(),
                min_height,
            );

        {
            // Strict lock order: archive -> flat_state.
            let mut archive_guard = self.archive.as_ref().map(|a| a.write());
            if let Some(archive) = &archive_guard {
                extra_ops.extend(archive.prepare_flush()?);
            }
            // Hold flat_state write lock across the DB swap and overlay rebase
            // so concurrent readers never observe mismatched CF_FLAT_STATE + dirty_keys.
            let mut flat_guard = self.flat_state.write();
            let old_snapshot_vals = self.db.commit_snapshot_transition(
                target_snapshot_epoch,
                &new_snapshot_root,
                mpt_overlay,
                mpt_reverse_diff,
                &delete_keys,
                &set_keys,
                &prune_reverse_diff_epochs,
                &encoded_reverse_diff_epochs,
                &new_reverse_diff_base,
                !keep_restored_intermediate,
                |old_vals| {
                    flat_guard.encode_rebased_state(
                        FLAT_OVERLAY_MAGIC,
                        FLAT_DIFFS_MAGIC,
                        target_snapshot_epoch,
                        &delete_keys,
                        &set_keys,
                        old_vals,
                    )
                },
                extra_ops,
            )?;
            if let Some(archive) = &mut archive_guard {
                archive.finish_flush();
            }
            *self.saved_boundaries.write() = saved_boundaries;
            {
                let mut q = self.reverse_diff_epochs.write();
                q.push_back(*target_snapshot_epoch);
                while q.len() > max_reverse_diff_windows {
                    q.pop_front();
                }
            }
            *self.reverse_diff_base_epoch.write() = new_reverse_diff_base;
            *self.current_snapshot_epoch.write() = *target_snapshot_epoch;
            *self.current_snapshot_root.write() = new_snapshot_root;
            flat_guard.on_snapshot_advanced(
                &delete_keys,
                &set_keys,
                &old_snapshot_vals,
            );
        }
        if !prune_reverse_diff_epochs.is_empty() {
            let prev = self
                .reverse_diff_pruned_since_compact
                .fetch_add(prune_reverse_diff_epochs.len(), Ordering::Relaxed);
            if prev + prune_reverse_diff_epochs.len() >= 4 {
                self.reverse_diff_pruned_since_compact
                    .store(0, Ordering::Relaxed);
                let _ = self.db.compact_cf(CF_REVERSE_DIFF);
            }
        }
        if !keep_restored_intermediate {
            *self.restored_intermediate_trie_root_merkle.write() = None;
        }
        self.snapshot_roots_by_epoch
            .write()
            .insert(*target_snapshot_epoch, new_snapshot_root);

        if min_height > 0 {
            let mut epochs = self.epochs.write();
            epochs.retain(|ep, meta| {
                if *ep == *target_snapshot_epoch {
                    if meta.height < min_height {
                        meta.delta_root = None;
                    }
                    true
                } else {
                    meta.height >= min_height
                }
            });
            drop(epochs);
            self.flat_state.write().prune_diffs_below_height(min_height);
        }

        Ok(new_snapshot_root)
    }

    fn rollback_to_snapshot_locked(&self, target_base: &EpochId) -> Result<()> {
        loop {
            let cur = *self.current_snapshot_epoch.read();
            if &cur == target_base {
                return Ok(());
            }
            let (prev_ep, encoded_q) = {
                let q = self.reverse_diff_epochs.read();
                let Some(back) = q.back() else {
                    return Err(Error::Msg(format!(
                        "v2 rollback: reverse_diff_epochs empty before reaching {:?}",
                        target_base
                    )));
                };
                if *back != cur {
                    return Err(Error::Msg(format!(
                        "v2 rollback: reverse_diff tail {:?} != current snapshot {:?}",
                        back, cur
                    )));
                }
                let mut next_q = q.clone();
                next_q.pop_back();
                let base = *self.reverse_diff_base_epoch.read();
                let prev = next_q.back().copied().unwrap_or(base);
                (prev, encode_epoch_queue(&next_q))
            };
            let prev_root = self
                .snapshot_roots_by_epoch
                .read()
                .get(&prev_ep)
                .copied()
                .unwrap_or(MERKLE_NULL_NODE);
            {
                // Strict lock order: archive -> flat_state.
                let mut archive_guard =
                    self.archive.as_ref().map(|a| a.write());
                let archive_ops = match &archive_guard {
                    Some(archive) => archive.prepare_flush()?,
                    None => Vec::new(),
                };
                let mut flat_guard = self.flat_state.write();
                let (rollback_deletes, rollback_sets, pre_rollback_vals) = self
                    .db
                    .rollback_snapshot_transition(
                        &cur,
                        &prev_ep,
                        &prev_root,
                        &encoded_q,
                        |del, set, pre_vals| {
                            flat_guard.encode_rebased_state(
                                FLAT_OVERLAY_MAGIC,
                                FLAT_DIFFS_MAGIC,
                                &prev_ep,
                                del,
                                set,
                                pre_vals,
                            )
                        },
                        archive_ops,
                    )?;
                if let Some(archive) = &mut archive_guard {
                    archive.finish_flush();
                }
                self.reverse_diff_epochs.write().pop_back();
                self.snapshot_roots_by_epoch.write().remove(&cur);
                *self.current_snapshot_epoch.write() = prev_ep;
                *self.current_snapshot_root.write() = prev_root;
                flat_guard.on_snapshot_advanced(
                    &rollback_deletes,
                    &rollback_sets,
                    &pre_rollback_vals,
                );
            }
        }
    }

    fn reconstruct_flat_overlay_for_meta(
        &self, meta: &V2EpochMeta,
    ) -> Vec<(Vec<u8>, Option<Box<[u8]>>)> {
        let mut ops_map: HashMap<Vec<u8>, Option<Box<[u8]>>> = HashMap::new();
        if meta.maybe_intermediate_mpt_key_padding.is_some() {
            if let Some(inter_root) = self
                .epochs
                .read()
                .get(&meta.intermediate_epoch_id)
                .and_then(|m| m.delta_root.clone())
            {
                for (delta_key, val) in V2DeltaMpt::iterate_all(&Some(inter_root)) {
                    let raw_key =
                        StorageKeyWithSpace::from_delta_mpt_key(&delta_key).to_key_bytes();
                    let v = if val.is_empty() { None } else { Some(val) };
                    ops_map.insert(raw_key, v);
                }
            }
        }
        for (delta_key, val) in V2DeltaMpt::iterate_all(&meta.delta_root) {
            let raw_key =
                StorageKeyWithSpace::from_delta_mpt_key(&delta_key).to_key_bytes();
            let v = if val.is_empty() { None } else { Some(val) };
            ops_map.insert(raw_key, v);
        }
        ops_map.into_iter().collect()
    }

    /// The node builds and commits the genesis state on every start. Once the
    /// flat tip has moved on and the genesis diff is pruned, that commit no
    /// longer connects to the tip. It is a repetition, not a reorg, unless the
    /// archive starts with a different genesis.
    fn is_repeated_genesis_commit(
        meta: &V2EpochMeta, archive: &V2ArchiveStore,
    ) -> Result<bool> {
        if meta.parent_epoch_id != NULL_EPOCH {
            return Ok(false);
        }
        let archive_covers_genesis =
            archive.min_height().is_some_and(|min| min <= meta.height);
        Ok(!archive_covers_genesis
            || archive.get_height_by_epoch(&meta.epoch_id)?
                == Some(meta.height))
    }

    /// Save the flat tip on disk in one batch with `archive_ops`.
    fn save_flat_tip(
        &self, flat: &FlatStateManager, archive_ops: Vec<WriteOp>,
    ) -> Result<()> {
        let cur_snap = *self.current_snapshot_epoch.read();
        self.db.save_flat_overlay(
            &flat.encode_tip_overlay(FLAT_OVERLAY_MAGIC, &cur_snap),
            &flat.encode_epoch_diffs(FLAT_DIFFS_MAGIC, &cur_snap),
            &flat.tip_epoch(),
            archive_ops,
        )
    }

    /// Remove epochs that the flat tip rewound from the archive history.
    fn rewind_archive(
        &self, archive: &mut V2ArchiveStore, flat: &FlatStateManager,
        rewound: &[(EpochId, u64)],
    ) -> Result<()> {
        let ops = archive.prepare_rewind(rewound)?;
        if !ops.is_empty() {
            self.save_flat_tip(flat, ops)?;
        }
        archive.finish_rewind(rewound);
        Ok(())
    }

    pub fn commit_epoch(
        &self,
        meta: V2EpochMeta,
        flat_writes: Vec<(Vec<u8>, Option<Box<[u8]>>)>,
    ) -> Result<()> {
        self.ensure_available()?;
        let epoch_id = meta.epoch_id;
        let parent_epoch_id = meta.parent_epoch_id;
        let height = meta.height;

        // Strict lock order: archive -> flat_state (consistent with V2ArchiveState).
        if let Some(archive_lock) = &self.archive {
            let mut archive_guard = archive_lock.write();
            let mut flat_guard = self.flat_state.write();
            let rewound =
                flat_guard.rewind_for_commit(&epoch_id, &parent_epoch_id);
            if !rewound.is_empty() {
                if let Err(e) = self.rewind_archive(
                    &mut archive_guard,
                    &flat_guard,
                    &rewound,
                ) {
                    self.unavailable.store(true, Ordering::Release);
                    return Err(e);
                }
            }
            let outcome = flat_guard.commit_epoch(
                epoch_id,
                parent_epoch_id,
                height,
                flat_writes,
            )?;
            match outcome {
                FlatCommitOutcome::Aligned(record) => {
                    archive_guard.apply_commit_record(record)
                }
                FlatCommitOutcome::Noop => {}
                FlatCommitOutcome::AlignmentFailed { .. }
                    if Self::is_repeated_genesis_commit(
                        &meta,
                        &archive_guard,
                    )? => {}
                FlatCommitOutcome::AlignmentFailed {
                    expected_parent,
                    current_tip,
                } => {
                    return Err(Error::Msg(format!(
                        "v2 archive commit alignment failed for epoch {:?}: parent {:?} unreachable from flat tip {:?}",
                        epoch_id, expected_parent, current_tip
                    )));
                }
            }
        } else {
            let outcome = self.flat_state.write().commit_epoch(
                epoch_id,
                parent_epoch_id,
                height,
                flat_writes,
            )?;
            // A repeated genesis commit must not replace the recovered tip.
            if matches!(outcome, FlatCommitOutcome::AlignmentFailed { .. })
                && parent_epoch_id != NULL_EPOCH
            {
                let ops = self.reconstruct_flat_overlay_for_meta(&meta);
                self.flat_state
                    .write()
                    .reset_to_tip_overlay(epoch_id, ops);
            }
        }

        self.epochs.write().insert(epoch_id, meta);
        Ok(())
    }

    /// Compute and cache the exact `delta_root` for any epoch currently in memory.
    pub fn compute_merkle_for_epoch(
        &self, epoch_id: &EpochId,
    ) -> Result<Option<MerkleHash>> {
        let mut epochs = self.epochs.write();
        let Some(meta) = epochs.get_mut(epoch_id) else {
            return Ok(None);
        };
        if let Some(h) = meta.merkle_root {
            return Ok(Some(h));
        }
        let h = V2DeltaMpt::compute_merkle(&mut meta.delta_root, true);
        meta.merkle_root = Some(h);
        Ok(Some(h))
    }

    /// Window verifier: checks the boundary epoch first; if it mismatches,
    /// scans sequentially from index 0 to return the exact first diverging
    /// `EpochId` (handles non-monotonic later-window cancellations).
    pub fn verify_or_bisect_window(
        &self, window_epochs: &[(EpochId, MerkleHash)],
    ) -> Result<Option<EpochId>> {
        if window_epochs.is_empty() {
            return Ok(None);
        }
        let (last_ep, last_expected) = window_epochs.last().unwrap();
        let last_actual = self.compute_merkle_for_epoch(last_ep)?.ok_or_else(|| {
            Error::Msg(format!("v2 bisect: missing boundary epoch {:?}", last_ep))
        })?;
        if &last_actual == last_expected {
            return Ok(None);
        }

        for (ep, expected) in window_epochs {
            let actual = self.compute_merkle_for_epoch(ep)?.ok_or_else(|| {
                Error::Msg(format!("v2 bisect: missing epoch {:?}", ep))
            })?;
            if &actual != expected {
                return Ok(Some(*ep));
            }
        }
        Ok(None)
    }

    /// Begin a streaming snapshot restore into an isolated staging `V2RocksDb`.
    /// The live DB is left untouched until `finalize` verifies the merkle root.
    pub fn begin_streaming_snapshot_restore(
        self: &Arc<Self>, snapshot_epoch_id: EpochId,
        expected_merkle_root: MerkleHash,
    ) -> Result<V2SnapshotRestorer> {
        let staging_dir = self
            .conf
            .path_storage_dir
            .join(format!("v2_restore_staging_{:x}", snapshot_epoch_id));
        if staging_dir.exists() {
            if let Err(e) = fs::remove_dir_all(&staging_dir) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    return Err(Error::Msg(format!(
                        "failed to clean stale v2 restore staging dir {:?}: {}",
                        staging_dir, e
                    )));
                }
            }
        }
        let staging_db = V2RocksDb::open(&staging_dir)?;
        Ok(V2SnapshotRestorer {
            manager: self.clone(),
            snapshot_epoch_id,
            expected_merkle_root,
            staging_dir,
            staging_db: Some(staging_db),
        })
    }

    pub fn graceful_shutdown(&self) {
        let cur_snap = *self.current_snapshot_epoch.read();
        if let Err(e) = self.persist_flat_tip_and_archive() {
            error!("v2 failed to persist flat tip and archive history on shutdown: {:?}", e);
        }
        if let Err(e) = self.persist_window_epochs(&cur_snap) {
            error!("v2 failed to persist window delta on shutdown: {:?}", e);
        }
        if let Err(e) = self.db.flush_all(true) {
            error!("v2 failed to flush rocksdb on shutdown: {:?}", e);
        }
    }

    pub(super) fn persist_flat_tip_and_archive(&self) -> Result<()> {
        // Strict lock order: archive -> flat_state.
        let mut archive_guard = self.archive.as_ref().map(|a| a.write());
        let archive_ops = match &archive_guard {
            Some(archive) => archive.prepare_flush()?,
            None => Vec::new(),
        };
        self.save_flat_tip(&self.flat_state.read(), archive_ops)?;
        if let Some(archive) = &mut archive_guard {
            archive.finish_flush();
        }
        Ok(())
    }

    fn persist_window_epochs(&self, base_snapshot_epoch: &EpochId) -> Result<()> {
        let epochs = self.epochs.read();
        let mut next_row: u64 = 1;
        let mut node_rows: Vec<(u64, Vec<u8>)> = Vec::new();
        let mut seen_nodes: HashMap<usize, u64> = HashMap::new();

        let mut meta_buf = Vec::new();
        meta_buf.extend_from_slice(WINDOW_CHECKPOINT_MAGIC);
        meta_buf.extend_from_slice(base_snapshot_epoch.as_bytes());
        let count = epochs.len() as u32;
        meta_buf.extend_from_slice(&count.to_be_bytes());

        for meta in epochs.values() {
            let delta_row = match &meta.delta_root {
                None => 0u64,
                Some(arc) => V2DeltaMpt::serialize_node(
                    arc.as_ref(),
                    &mut next_row,
                    &mut seen_nodes,
                    &mut node_rows,
                ),
            };
            encode_epoch_meta(&mut meta_buf, meta, delta_row);
        }

        self.db.replace_window_delta(&node_rows, &meta_buf)
    }

    fn restore_window_epochs(
        db: &V2RocksDb, current_snapshot_epoch: &EpochId,
    ) -> Result<HashMap<EpochId, V2EpochMeta>> {
        let Some(meta_buf) = db.get_meta(META_WINDOW_CHECKPOINT)? else {
            return Ok(HashMap::new());
        };
        let mut cur = ByteCursor::new(&meta_buf, "v2 window checkpoint");
        if cur.remaining() < 8 + 32 + 4 {
            return Ok(HashMap::new());
        }
        let magic = cur.take_slice(8)?;
        if magic != WINDOW_CHECKPOINT_MAGIC {
            warn!("v2 ignoring untagged/legacy window checkpoint");
            return Ok(HashMap::new());
        }
        let base_snap = cur.take_h256()?;
        if &base_snap != current_snapshot_epoch {
            warn!(
                "v2 ignoring stale window checkpoint for snapshot {:?} (current {:?})",
                base_snap, current_snapshot_epoch
            );
            return Ok(HashMap::new());
        }

        let rows = db.load_window_delta_rows()?;
        let row_map: HashMap<u64, Vec<u8>> = rows.into_iter().collect();
        let mut node_cache: HashMap<u64, Arc<V2TrieNode>> = HashMap::new();

        let count = cur.take_u32()? as usize;
        let min_entry_bytes =
            32 * 6 + 8 + 4 + 1 + DeltaMptKeyPadding::default().len() + 1 + 8;
        let mut epochs =
            HashMap::with_capacity(count.min(cur.remaining() / min_entry_bytes));
        for _ in 0..count {
            let (meta, delta_row) = decode_epoch_meta(&mut cur)?;
            let delta_root = if delta_row == 0 {
                None
            } else {
                Some(V2DeltaMpt::deserialize_node(
                    delta_row,
                    &row_map,
                    &mut node_cache,
                )?)
            };
            let mut full_meta = meta;
            full_meta.delta_root = delta_root;
            epochs.insert(full_meta.epoch_id, full_meta);
        }

        Ok(epochs)
    }
}

/// Streaming snapshot restorer for v2 storage (§4.3.2): writes verified chunks
/// into an isolated staging `V2RocksDb`, builds `CF_SNAPSHOT_MPT` directly from
/// the sorted staging `CF_FLAT_STATE` in bounded batches (O(1) RAM), verifies
/// the Merkle root, and only then swaps data into the live database.
pub struct V2SnapshotRestorer {
    manager: Arc<V2StateManager>,
    snapshot_epoch_id: EpochId,
    expected_merkle_root: MerkleHash,
    staging_dir: PathBuf,
    staging_db: Option<V2RocksDb>,
}

impl Drop for V2SnapshotRestorer {
    fn drop(&mut self) {
        self.staging_db.take();
        if self.staging_dir.exists() {
            let _ = fs::remove_dir_all(&self.staging_dir);
        }
    }
}

impl V2SnapshotRestorer {
    pub fn append_chunk(
        &mut self, keys: &[Vec<u8>], values: &[Vec<u8>],
    ) -> Result<()> {
        let staging = self
            .staging_db
            .as_ref()
            .ok_or_else(|| Error::Msg("v2 staging restore db already closed".into()))?;
        staging.write_snapshot_restore_chunk(keys, values)
    }

    pub fn finalize(
        mut self,
        snapshot_height: u64,
        parent_snapshot_info: Option<(EpochId, MerkleHash)>,
        intermediate_trie_root_merkle: MerkleHash,
    ) -> Result<MerkleHash> {
        let staging = self
            .staging_db
            .as_ref()
            .ok_or_else(|| Error::Msg("v2 staging restore db already closed".into()))?;

        // 1. Build CF_SNAPSHOT_MPT inside staging_db directly from sorted CF_FLAT_STATE.
        let mut staging_mpt = StagingSnapshotMpt::new(staging)?;
        let computed_root = MptMerger::new(None, &mut staging_mpt)
            .merge_insertion_deletion_separated(
                VecDeleteIter {
                    inner: Vec::new().into_iter(),
                },
                staging.iter_kv_cf(CF_FLAT_STATE)?,
                false,
            )?;
        staging_mpt.flush()?;

        // 2. Verify Merkle root before touching the live DB.
        if computed_root != self.expected_merkle_root {
            return Err(Error::Msg(format!(
                "v2 streaming snapshot restore merkle root mismatch: expected {:?}, computed {:?}",
                self.expected_merkle_root, computed_root
            )));
        }

        // 3. Copy verified state into the live DB behind META_RESTORE_IN_PROGRESS
        // and mark this manager unavailable until in-memory state is reset.
        let _guard = self.manager.snapshot_transition_lock.lock();
        self.manager.unavailable.store(true, Ordering::Release);
        self.manager.db.put_meta(META_RESTORE_IN_PROGRESS, b"1")?;
        self.manager.db.clear_cf(CF_FLAT_STATE)?;
        self.manager.db.clear_cf(CF_SNAPSHOT_KV)?;
        self.manager.db.clear_cf(CF_SNAPSHOT_MPT)?;
        self.manager.db.clear_cf(CF_REVERSE_DIFF)?;
        self.manager.db.clear_cf(CF_WINDOW_DELTA)?;
        self.manager.db.clear_cf(CF_CHANGE_SETS)?;
        self.manager.db.clear_cf(CF_HISTORY_INDEX)?;
        self.manager.db.clear_archive_meta()?;
        self.manager.db.clear_snapshot_roots_meta()?;
        self.manager.db.copy_cf_from(staging, CF_FLAT_STATE)?;
        self.manager.db.copy_cf_from(staging, CF_SNAPSHOT_MPT)?;

        let parent_ref = parent_snapshot_info.as_ref().map(|(e, r)| (e, r));
        self.manager.db.commit_restored_snapshot_meta(
            &self.snapshot_epoch_id,
            &computed_root,
            snapshot_height,
            parent_ref,
            &intermediate_trie_root_merkle,
        )?;
        if let Some(archive) = &self.manager.archive {
            archive.write().reset_empty();
        }

        // 4. Update in-memory manager state.
        *self.manager.current_snapshot_epoch.write() = self.snapshot_epoch_id;
        *self.manager.current_snapshot_root.write() = computed_root;
        {
            let mut roots = self.manager.snapshot_roots_by_epoch.write();
            roots.clear();
            roots.insert(NULL_EPOCH, MERKLE_NULL_NODE);
            if let Some((parent_ep, parent_root)) = parent_snapshot_info {
                roots.insert(parent_ep, parent_root);
            }
            roots.insert(self.snapshot_epoch_id, computed_root);
        }
        self.manager.reverse_diff_epochs.write().clear();
        *self.manager.reverse_diff_base_epoch.write() = self.snapshot_epoch_id;
        *self.manager.restored_intermediate_trie_root_merkle.write() =
            Some((self.snapshot_epoch_id, intermediate_trie_root_merkle, Some(snapshot_height)));
        *self.manager.flat_state.write() =
            FlatStateManager::new(self.manager.db.clone(), self.snapshot_epoch_id);
        self.manager.epochs.write().clear();
        *self.manager.saved_boundaries.write() = SavedBoundaries::default();
        self.manager.unavailable.store(false, Ordering::Release);

        // 5. Close and remove staging DB (also ensured by Drop).
        self.staging_db.take();
        if self.staging_dir.exists() {
            let _ = fs::remove_dir_all(&self.staging_dir);
        }

        Ok(computed_root)
    }
}

pub(super) fn h256_from_bytes(bytes: &[u8]) -> Result<MerkleHash> {
    if bytes.len() != 32 {
        return Err(Error::Msg(format!(
            "invalid h256 length in v2 metadata: expected 32, got {}",
            bytes.len()
        )));
    }
    let mut h = MerkleHash::zero();
    h.as_bytes_mut().copy_from_slice(bytes);
    Ok(h)
}

fn encode_epoch_queue(q: &VecDeque<EpochId>) -> Vec<u8> {
    let mut buf = Vec::with_capacity(4 + q.len() * 32);
    buf.extend_from_slice(&(q.len() as u32).to_be_bytes());
    for ep in q {
        buf.extend_from_slice(ep.as_bytes());
    }
    buf
}

fn decode_epoch_queue(buf: &[u8]) -> Result<VecDeque<EpochId>> {
    let mut cur = ByteCursor::new(buf, "v2 reverse_diff_epochs");
    let count = cur.take_u32()? as usize;
    let mut q = VecDeque::with_capacity(count.min(cur.remaining() / 32));
    for _ in 0..count {
        q.push_back(cur.take_h256()?);
    }
    if !cur.is_empty() {
        return Err(Error::Msg(format!(
            "trailing bytes in v2 reverse_diff_epochs: {}",
            cur.remaining()
        )));
    }
    Ok(q)
}

fn decode_flat_overlay(
    buf: &[u8],
) -> Result<Option<(EpochId, Vec<(Vec<u8>, Option<Box<[u8]>>)>)>> {
    if buf.len() < 8 + 32 + 4 || &buf[..8] != FLAT_OVERLAY_MAGIC {
        return Ok(None);
    }
    let mut cur = ByteCursor::new(buf, "v2 flat_overlay");
    let _ = cur.take_slice(8)?;
    let base_snap = cur.take_h256()?;
    let count = cur.take_u32()? as usize;
    let mut out = Vec::with_capacity(count.min(cur.remaining() / 5));
    for _ in 0..count {
        let klen = cur.take_u32()? as usize;
        let key = cur.take_slice(klen)?.to_vec();
        let val = match cur.take_u8()? {
            0 => None,
            1 => {
                let vlen = cur.take_u32()? as usize;
                Some(cur.take_slice(vlen)?.to_vec().into_boxed_slice())
            }
            t => return Err(Error::Msg(format!("invalid flat overlay tag {}", t))),
        };
        out.push((key, val));
    }
    if !cur.is_empty() {
        return Err(Error::Msg(format!(
            "trailing bytes in v2 flat_overlay: {}",
            cur.remaining()
        )));
    }
    Ok(Some((base_snap, out)))
}

fn decode_kv_opt_vec(
    cur: &mut ByteCursor<'_>,
) -> Result<Vec<(Vec<u8>, Option<Box<[u8]>>)>> {
    let count = cur.take_u32()? as usize;
    let mut out = Vec::with_capacity(count.min(cur.remaining() / 5));
    for _ in 0..count {
        let klen = cur.take_u32()? as usize;
        let key = cur.take_slice(klen)?.to_vec();
        let val = match cur.take_u8()? {
            0 => None,
            1 => {
                let vlen = cur.take_u32()? as usize;
                Some(cur.take_slice(vlen)?.to_vec().into_boxed_slice())
            }
            t => return Err(Error::Msg(format!("invalid flat diff value tag {}", t))),
        };
        out.push((key, val));
    }
    Ok(out)
}

fn decode_flat_epoch_diffs(
    buf: &[u8],
) -> Result<Option<(EpochId, Vec<EncodedEpochDiff>)>> {
    if buf.len() < 8 + 32 + 4 || &buf[..8] != FLAT_DIFFS_MAGIC {
        return Ok(None);
    }
    let mut cur = ByteCursor::new(buf, "v2 flat_epoch_diffs");
    let _ = cur.take_slice(8)?;
    let base_snap = cur.take_h256()?;
    let count = cur.take_u32()? as usize;
    let mut out = Vec::with_capacity(count.min(cur.remaining() / 80));
    for _ in 0..count {
        let ep = cur.take_h256()?;
        let parent = cur.take_h256()?;
        let height = cur.take_u64()?;
        let forward = decode_kv_opt_vec(&mut cur)?;
        let reverse = decode_kv_opt_vec(&mut cur)?;
        out.push((ep, parent, height, forward, reverse));
    }
    if !cur.is_empty() {
        return Err(Error::Msg(format!(
            "trailing bytes in v2 flat_epoch_diffs: {}",
            cur.remaining()
        )));
    }
    Ok(Some((base_snap, out)))
}

pub(super) fn encode_epoch_meta(buf: &mut Vec<u8>, meta: &V2EpochMeta, delta_row: u64) {
    buf.extend_from_slice(meta.epoch_id.as_bytes());
    buf.extend_from_slice(meta.parent_epoch_id.as_bytes());
    buf.extend_from_slice(&meta.height.to_be_bytes());
    buf.extend_from_slice(&meta.delta_trie_height.to_be_bytes());
    buf.extend_from_slice(meta.snapshot_epoch_id.as_bytes());
    buf.extend_from_slice(meta.snapshot_merkle_root.as_bytes());
    buf.extend_from_slice(meta.intermediate_epoch_id.as_bytes());
    buf.extend_from_slice(meta.intermediate_trie_root_merkle.as_bytes());
    match &meta.maybe_intermediate_mpt_key_padding {
        None => buf.push(0),
        Some(pad) => {
            buf.push(1);
            buf.extend_from_slice(pad.as_ref());
        }
    }
    buf.extend_from_slice(meta.delta_mpt_key_padding.as_ref());
    match meta.merkle_root {
        None => buf.push(0),
        Some(h) => {
            buf.push(1);
            buf.extend_from_slice(h.as_bytes());
        }
    }
    buf.extend_from_slice(&delta_row.to_be_bytes());
}

pub(super) fn decode_epoch_meta(cur: &mut ByteCursor<'_>) -> Result<(V2EpochMeta, u64)> {
    let take_padding = |c: &mut ByteCursor<'_>| -> Result<DeltaMptKeyPadding> {
        let mut pad = DeltaMptKeyPadding::default();
        let len = pad.len();
        pad.copy_from_slice(c.take_slice(len)?);
        Ok(pad)
    };

    let epoch_id = cur.take_h256()?;
    let parent_epoch_id = cur.take_h256()?;
    let height = cur.take_u64()?;
    let delta_trie_height = cur.take_u32()?;
    let snapshot_epoch_id = cur.take_h256()?;
    let snapshot_merkle_root = cur.take_h256()?;
    let intermediate_epoch_id = cur.take_h256()?;
    let intermediate_trie_root_merkle = cur.take_h256()?;
    let maybe_intermediate_mpt_key_padding = match cur.take_u8()? {
        0 => None,
        1 => Some(take_padding(cur)?),
        t => return Err(Error::Msg(format!("invalid v2 padding tag {}", t))),
    };
    let delta_mpt_key_padding = take_padding(cur)?;
    let merkle_root = match cur.take_u8()? {
        0 => None,
        1 => Some(cur.take_h256()?),
        t => return Err(Error::Msg(format!("invalid v2 merkle tag {}", t))),
    };
    let delta_row = cur.take_u64()?;

    Ok((
        V2EpochMeta {
            epoch_id,
            parent_epoch_id,
            height,
            delta_trie_height,
            snapshot_epoch_id,
            snapshot_merkle_root,
            intermediate_epoch_id,
            intermediate_trie_root_merkle,
            maybe_intermediate_mpt_key_padding,
            delta_mpt_key_padding,
            delta_root: None,
            merkle_root,
        },
        delta_row,
    ))
}
