// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{
    block_data_manager::{
        BlockDataManager, BlockStatus, EpochExecutionContext, LocalBlockInfo,
    },
    pow::ProofOfWorkConfig,
};
#[cfg(test)]
use cfx_parameters::consensus_internal::REWARD_EPOCH_COUNT;
use cfx_types::{H256, U256};
use malloc_size_of_derive::MallocSizeOf as DeriveMallocSizeOf;
use primitives::BlockHeader;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::Arc,
};
use tiny_keccak::{Hasher, Keccak};

pub const CHECKPOINT_BUNDLE_VERSION: u32 = 1;
/// Number of epochs before `era_epoch` included in checkpoint boundary headers
/// and epoch sets. Sized to cover worst-case PoS pivot decision lookback
/// (`pos_pivot_decision_defer_epoch_count` up to 50 + up to 2
/// `POS_TERM_EPOCHS` of 60 = 170 epochs) while staying within
/// `MAX_EXECUTED_EPOCH_SETS = 256`, so `block_header_by_hash`,
/// `local_block_info_by_hash`, and `executed_epoch_set_hashes_from_db` are all
/// present for pre-checkpoint PoS pivot decisions.
pub const DEFAULT_BOUNDARY_HEADER_WINDOW: u64 = 180;
pub const MAX_BOUNDARY_HEADERS: usize = 8_192;
pub const MAX_EXECUTED_EPOCH_SETS: usize = 256;
pub const MAX_EPOCH_SET_HASHES: usize = 4_096;
pub const MAX_HEADER_RLP_BYTES: usize = 16 * 1024;
/// Upper bound on imported `LocalBlockInfo::seq_num` so callers such as
/// `set_initial_sequence_number(seq_num + 1)` cannot overflow `u64`.
pub const MAX_IMPORTED_SEQ_NUM: u64 = u64::MAX / 2;

fn read_atomic_checkpoint_hashes(data_man: &BlockDataManager) -> (H256, H256) {
    data_man
        .db_manager
        .checkpoint_hashes_from_db()
        .unwrap_or_else(|| {
            let genesis = data_man.true_genesis.hash();
            (genesis, genesis)
        })
}

#[cfg(test)]
fn required_era_reward_epochs(era_epoch: u64) -> std::ops::RangeInclusive<u64> {
    let start = if era_epoch >= REWARD_EPOCH_COUNT {
        era_epoch - REWARD_EPOCH_COUNT + 1
    } else {
        1
    };
    start..=era_epoch
}

fn required_boundary_header_epochs(
    era_epoch: u64,
) -> std::ops::RangeInclusive<u64> {
    let start = era_epoch
        .saturating_sub(DEFAULT_BOUNDARY_HEADER_WINDOW)
        .max(1);
    start..=era_epoch
}

fn foreign_instance_id(current_instance_id: u64) -> u64 {
    if current_instance_id == u64::MAX {
        u64::MAX - 1
    } else {
        u64::MAX
    }
}

mod hex_bytes {
    use serde::{de::Error as _, Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where S: Serializer {
        let mut s = String::with_capacity(2 + bytes.len() * 2);
        s.push_str("0x");
        s.push_str(&hex::encode(bytes));
        serializer.serialize_str(&s)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where D: Deserializer<'de> {
        let raw = String::deserialize(deserializer)?;
        let stripped = raw
            .strip_prefix("0x")
            .or_else(|| raw.strip_prefix("0X"))
            .unwrap_or(&raw);
        hex::decode(stripped).map_err(D::Error::custom)
    }
}

/// Weak-subjectivity PoS / Era checkpoint configuration (§4.1) allowing a fresh
/// node to anchor directly at a trusted Era Genesis and skip historical header
/// download and PoW verification for `0..era_epoch`.
#[derive(Clone, Debug, PartialEq, Eq, DeriveMallocSizeOf)]
pub struct EraCheckpointConfig {
    pub era_epoch: u64,
    pub era_pivot_hash: H256,
    pub stable_hash: H256,
    pub trusted_blame_block: Option<H256>,
}

impl EraCheckpointConfig {
    pub fn validate(&self, era_epoch_count: u64) -> Result<(), String> {
        if self.era_epoch == 0 {
            return Err("weak_subjectivity_era_epoch must be > 0".into());
        }
        if era_epoch_count == 0 {
            return Err("era_epoch_count must be > 0".into());
        }
        if self.era_epoch % era_epoch_count != 0 {
            return Err(format!(
                "weak_subjectivity_era_epoch ({}) must be a multiple of era_epoch_count ({})",
                self.era_epoch, era_epoch_count
            ));
        }
        if self.era_pivot_hash.is_zero() {
            return Err("weak_subjectivity_era_hash must be non-zero".into());
        }
        if self.stable_hash.is_zero() {
            return Err(
                "weak_subjectivity_stable_hash must be non-zero".into(),
            );
        }
        if self.trusted_blame_block == Some(H256::zero()) {
            return Err(
                "weak_subjectivity_trusted_blame_block must be non-zero".into(),
            );
        }
        Ok(())
    }

    fn is_db_already_anchored(data_man: &BlockDataManager) -> bool {
        data_man.db_manager.checkpoint_hashes_from_db().is_some()
            || data_man.get_cur_consensus_era_genesis_hash()
                != data_man.true_genesis.hash()
    }

    /// Persist the minimum prerequisite records required by
    /// `ConsensusGraphInner::with_era_genesis` before anchoring a fresh DB.
    #[allow(clippy::too_many_arguments)]
    pub fn bootstrap_fresh_db(
        &self, data_man: &BlockDataManager, era_epoch_count: u64,
        pivot_header: BlockHeader, stable_header: BlockHeader,
        execution_context: EpochExecutionContext,
        pivot_executed_epoch_set: Vec<H256>, pivot_seq_num: u64,
        stable_seq_num: u64,
    ) -> Result<bool, String> {
        self.validate(era_epoch_count)?;
        if Self::is_db_already_anchored(data_man) {
            return Ok(false);
        }
        if pivot_header.hash() != self.era_pivot_hash
            || pivot_header.height() != self.era_epoch
        {
            return Err(format!(
                "pivot header mismatch: got hash={:?} height={}, expected hash={:?} height={}",
                pivot_header.hash(),
                pivot_header.height(),
                self.era_pivot_hash,
                self.era_epoch
            ));
        }
        if stable_header.hash() != self.stable_hash {
            return Err(format!(
                "stable header mismatch: got hash={:?}, expected hash={:?}",
                stable_header.hash(),
                self.stable_hash
            ));
        }
        if self.stable_hash == self.era_pivot_hash {
            if stable_header.height() != self.era_epoch {
                return Err(format!(
                    "stable header height {} must equal era_epoch {} when stable_hash == era_pivot_hash",
                    stable_header.height(),
                    self.era_epoch
                ));
            }
        } else if stable_header.height() <= self.era_epoch {
            return Err(format!(
                "stable header height {} must be > era_epoch {} when stable_hash != era_pivot_hash",
                stable_header.height(),
                self.era_epoch
            ));
        }
        if pivot_executed_epoch_set.last() != Some(&self.era_pivot_hash) {
            return Err(format!(
                "pivot executed epoch set must be non-empty and end with pivot hash {:?}",
                self.era_pivot_hash
            ));
        }
        if self.stable_hash != self.era_pivot_hash
            && stable_seq_num < pivot_seq_num
        {
            return Err(format!(
                "stable_seq_num {} must be >= pivot_seq_num {}",
                stable_seq_num, pivot_seq_num
            ));
        }
        let instance_id = data_man.get_instance_id();
        data_man.insert_block_header(
            self.era_pivot_hash,
            std::sync::Arc::new(pivot_header),
            true,
        );
        if self.stable_hash != self.era_pivot_hash {
            data_man.insert_block_header(
                self.stable_hash,
                std::sync::Arc::new(stable_header),
                true,
            );
        }
        data_man.insert_epoch_execution_context(
            self.era_pivot_hash,
            execution_context,
            true,
        );
        data_man.insert_executed_epoch_set_hashes_to_db(
            self.era_epoch,
            &pivot_executed_epoch_set,
        );
        data_man.insert_local_block_info(
            &self.era_pivot_hash,
            LocalBlockInfo::new(BlockStatus::Valid, pivot_seq_num, instance_id),
        );
        if self.stable_hash != self.era_pivot_hash {
            data_man.insert_local_block_info(
                &self.stable_hash,
                LocalBlockInfo::new(
                    BlockStatus::Valid,
                    stable_seq_num,
                    instance_id.wrapping_sub(1),
                ),
            );
        }
        self.apply_to_fresh_db(data_man, era_epoch_count)
    }

    /// Anchor a fresh database to this checkpoint. Returns `Ok(true)` if the
    /// checkpoint was applied, or `Ok(false)` if the DB already has an anchored
    /// checkpoint (idempotent safety guard).
    ///
    /// Refuses to write dangling checkpoint hashes unless the pivot header
    /// (at `era_epoch`), stable header, execution context, and local block
    /// info for both pivot and stable blocks are already present in the DB.
    pub fn apply_to_fresh_db(
        &self, data_man: &BlockDataManager, era_epoch_count: u64,
    ) -> Result<bool, String> {
        self.validate(era_epoch_count)?;

        if Self::is_db_already_anchored(data_man) {
            return Ok(false);
        }

        match data_man.block_header_by_hash(&self.era_pivot_hash) {
            Some(header) if header.height() == self.era_epoch => {}
            Some(header) => {
                return Err(format!(
                    "checkpoint pivot header {:?} has height {}, expected {}",
                    self.era_pivot_hash,
                    header.height(),
                    self.era_epoch
                ));
            }
            None => {
                return Err(format!(
                    "missing checkpoint pivot header {:?} in DB",
                    self.era_pivot_hash
                ));
            }
        }
        match data_man.block_header_by_hash(&self.stable_hash) {
            Some(header)
                if (self.stable_hash == self.era_pivot_hash
                    && header.height() == self.era_epoch)
                    || (self.stable_hash != self.era_pivot_hash
                        && header.height() > self.era_epoch) => {}
            Some(header) => {
                return Err(format!(
                    "checkpoint stable header {:?} has height {}, invalid for era_epoch {}",
                    self.stable_hash,
                    header.height(),
                    self.era_epoch
                ));
            }
            None => {
                return Err(format!(
                    "missing checkpoint stable header {:?} in DB",
                    self.stable_hash
                ));
            }
        }
        if data_man
            .get_epoch_execution_context(&self.era_pivot_hash)
            .is_none()
        {
            return Err(format!(
                "missing checkpoint epoch execution context for {:?} in DB",
                self.era_pivot_hash
            ));
        }
        match data_man.executed_epoch_set_hashes_from_db(self.era_epoch) {
            Some(set) if set.last() == Some(&self.era_pivot_hash) => {}
            Some(_) => {
                return Err(format!(
                    "checkpoint executed epoch set at {} does not end with pivot {:?}",
                    self.era_epoch, self.era_pivot_hash
                ));
            }
            None => {
                return Err(format!(
                    "missing checkpoint executed epoch set for epoch {} in DB",
                    self.era_epoch
                ));
            }
        }
        let pivot_info = data_man
            .local_block_info_by_hash(&self.era_pivot_hash)
            .ok_or_else(|| {
                format!(
                    "missing checkpoint local block info for pivot {:?} in DB",
                    self.era_pivot_hash
                )
            })?;
        let stable_info = data_man
            .local_block_info_by_hash(&self.stable_hash)
            .ok_or_else(|| {
                format!(
                    "missing checkpoint local block info for stable {:?} in DB",
                    self.stable_hash
                )
            })?;
        if pivot_info.get_status() != BlockStatus::Valid {
            return Err(format!(
                "checkpoint pivot block {:?} has invalid status {}",
                self.era_pivot_hash,
                pivot_info.get_status() as u8
            ));
        }
        if stable_info.get_status() != BlockStatus::Valid {
            return Err(format!(
                "checkpoint stable block {:?} has invalid status {}",
                self.stable_hash,
                stable_info.get_status() as u8
            ));
        }
        if self.stable_hash != self.era_pivot_hash
            && stable_info.get_seq_num() < pivot_info.get_seq_num()
        {
            return Err(format!(
                "checkpoint stable seq_num {} must be >= pivot seq_num {}",
                stable_info.get_seq_num(),
                pivot_info.get_seq_num()
            ));
        }

        data_man.set_cur_consensus_era_genesis_hash(
            &self.era_pivot_hash,
            &self.stable_hash,
        );
        Ok(true)
    }
}

/// Returns `true` if `data_man` represents a fresh database that has not yet
/// been anchored to an era checkpoint and has no persisted terminals.
pub fn is_fresh_for_checkpoint_sync(data_man: &BlockDataManager) -> bool {
    data_man.db_manager.checkpoint_hashes_from_db().is_none()
        && data_man.get_cur_consensus_era_genesis_hash()
            == data_man.true_genesis.hash()
        && data_man.terminals_from_db().is_none()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointLocalBlockInfo {
    pub status: u8,
    pub seq_num: u64,
    pub instance_id: u64,
}

impl From<LocalBlockInfo> for CheckpointLocalBlockInfo {
    fn from(info: LocalBlockInfo) -> Self {
        Self {
            status: info.get_status().to_db_status(),
            seq_num: info.get_seq_num(),
            instance_id: info.get_instance_id(),
        }
    }
}

impl CheckpointLocalBlockInfo {
    pub fn try_into_local_block_info(
        &self, override_instance_id: Option<u64>,
    ) -> Result<LocalBlockInfo, String> {
        if self.status > 3 {
            return Err(format!(
                "invalid LocalBlockInfo status byte {} (expected 0..=3)",
                self.status
            ));
        }
        let status = BlockStatus::from_db_status(self.status);
        let instance_id = override_instance_id.unwrap_or(self.instance_id);
        Ok(LocalBlockInfo::new(status, self.seq_num, instance_id))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointBoundaryHeader {
    pub hash: H256,
    #[serde(with = "hex_bytes")]
    pub header_rlp: Vec<u8>,
    pub local_info: CheckpointLocalBlockInfo,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointStatus {
    pub version: u32,
    pub ready: bool,
    pub true_genesis_hash: H256,
    pub era_epoch_count: u64,
    pub era_epoch: u64,
    pub era_pivot_hash: H256,
    pub bundle_hash: Option<H256>,
}

fn validate_pow_alignment(
    era_epoch: u64, pow_config: &ProofOfWorkConfig,
) -> Result<(), String> {
    let period_at_era =
        pow_config.difficulty_adjustment_epoch_period(era_epoch);
    let period_after_era =
        pow_config.difficulty_adjustment_epoch_period(era_epoch.saturating_add(1));
    if period_at_era == 0 || era_epoch % period_at_era != 0 {
        return Err(format!(
            "era_epoch ({}) must be a multiple of PoW difficulty adjustment period ({})",
            era_epoch, period_at_era
        ));
    }
    if period_after_era == 0 || era_epoch % period_after_era != 0 {
        return Err(format!(
            "era_epoch ({}) must be a multiple of next-epoch PoW difficulty adjustment period ({})",
            era_epoch, period_after_era
        ));
    }
    Ok(())
}

fn validate_era_snapshot_span(
    data_man: &BlockDataManager, era_epoch_count: u64,
) -> Result<(), String> {
    let min_era_epoch_count = 2 * data_man.get_snapshot_epoch_count() as u64;
    if era_epoch_count < min_era_epoch_count {
        return Err(format!(
            "era_epoch_count ({}) must be >= 2 * snapshot_epoch_count ({}) for checkpoint sync",
            era_epoch_count, min_era_epoch_count
        ));
    }
    Ok(())
}

impl CheckpointStatus {
    pub fn from_data_manager(
        data_man: &BlockDataManager, era_epoch_count: u64,
        pow_config: &ProofOfWorkConfig,
    ) -> Self {
        let true_genesis_hash = data_man.true_genesis.hash();
        let (era_pivot_hash, _) = read_atomic_checkpoint_hashes(data_man);
        if era_pivot_hash != true_genesis_hash {
            if let Ok(bundle) = EraCheckpointBundle::extract_from_data_manager(
                data_man,
                era_epoch_count,
                pow_config,
            ) {
                let bundle_hash = bundle.bundle_hash();
                return Self {
                    version: CHECKPOINT_BUNDLE_VERSION,
                    ready: true,
                    true_genesis_hash,
                    era_epoch_count,
                    era_epoch: bundle.era_epoch,
                    era_pivot_hash: bundle.era_pivot_hash,
                    bundle_hash: Some(bundle_hash),
                };
            }
        }
        let era_epoch = data_man
            .block_header_by_hash(&era_pivot_hash)
            .map(|h| h.height())
            .unwrap_or(0);
        Self {
            version: CHECKPOINT_BUNDLE_VERSION,
            ready: false,
            true_genesis_hash,
            era_epoch_count,
            era_epoch,
            era_pivot_hash,
            bundle_hash: None,
        }
    }
}

/// Self-contained era checkpoint bundle served over HTTP (analogous to
/// Ethereum consensus checkpoint sync) so a fresh node can anchor directly at
/// `era_epoch` and skip historical header sync for `0..era_epoch`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EraCheckpointBundle {
    pub version: u32,
    pub true_genesis_hash: H256,
    pub era_epoch_count: u64,
    pub era_epoch: u64,
    pub era_pivot_hash: H256,
    #[serde(with = "hex_bytes")]
    pub era_genesis_header_rlp: Vec<u8>,
    pub era_genesis_local_info: CheckpointLocalBlockInfo,
    pub era_genesis_start_block_number: u64,
    pub era_genesis_next_difficulty: U256,
    pub executed_epoch_sets: Vec<(u64, Vec<H256>)>,
    pub skipped_epoch_sets: Vec<(u64, Vec<H256>)>,
    pub boundary_headers: Vec<CheckpointBoundaryHeader>,
}

/// Decoded and structurally verified contents of an [`EraCheckpointBundle`],
/// ready to be written into a fresh DB.
pub struct VerifiedCheckpointBundle {
    pub era_genesis_header: BlockHeader,
    pub era_genesis_local_info: LocalBlockInfo,
    pub boundary_headers: Vec<(H256, BlockHeader, LocalBlockInfo)>,
}

impl EraCheckpointBundle {
    /// Compute the domain-separated Keccak-256 digest committing to every
    /// validated and imported field in this bundle.
    pub fn bundle_hash(&self) -> H256 {
        let mut hasher = Keccak::v256();
        hasher.update(b"conflux-era-checkpoint-bundle-v1");
        hasher.update(&self.version.to_be_bytes());
        hasher.update(self.true_genesis_hash.as_bytes());
        hasher.update(&self.era_epoch_count.to_be_bytes());
        hasher.update(&self.era_epoch.to_be_bytes());
        hasher.update(self.era_pivot_hash.as_bytes());
        hasher.update(&(self.era_genesis_header_rlp.len() as u64).to_be_bytes());
        hasher.update(&self.era_genesis_header_rlp);
        hasher.update(&[self.era_genesis_local_info.status]);
        hasher.update(&self.era_genesis_local_info.seq_num.to_be_bytes());
        hasher.update(&self.era_genesis_start_block_number.to_be_bytes());
        hasher.update(&self.era_genesis_next_difficulty.to_big_endian());

        let mut sorted_sets: Vec<&(u64, Vec<H256>)> =
            self.executed_epoch_sets.iter().collect();
        sorted_sets.sort_by_key(|(epoch, _)| *epoch);
        hasher.update(&(sorted_sets.len() as u64).to_be_bytes());
        for (epoch, hashes) in sorted_sets {
            hasher.update(&epoch.to_be_bytes());
            hasher.update(&(hashes.len() as u64).to_be_bytes());
            for h in hashes {
                hasher.update(h.as_bytes());
            }
        }

        let mut sorted_skipped: Vec<&(u64, Vec<H256>)> =
            self.skipped_epoch_sets.iter().collect();
        sorted_skipped.sort_by_key(|(epoch, _)| *epoch);
        hasher.update(&(sorted_skipped.len() as u64).to_be_bytes());
        for (epoch, hashes) in sorted_skipped {
            hasher.update(&epoch.to_be_bytes());
            hasher.update(&(hashes.len() as u64).to_be_bytes());
            for h in hashes {
                hasher.update(h.as_bytes());
            }
        }

        let mut sorted_headers: Vec<&CheckpointBoundaryHeader> =
            self.boundary_headers.iter().collect();
        sorted_headers.sort_by_key(|entry| entry.hash);
        hasher.update(&(sorted_headers.len() as u64).to_be_bytes());
        for entry in sorted_headers {
            hasher.update(entry.hash.as_bytes());
            hasher.update(&(entry.header_rlp.len() as u64).to_be_bytes());
            hasher.update(&entry.header_rlp);
            hasher.update(&[entry.local_info.status]);
            hasher.update(&entry.local_info.seq_num.to_be_bytes());
        }

        let mut out = [0u8; 32];
        hasher.finalize(&mut out);
        H256::from(out)
    }

    /// Extract the current era checkpoint bundle from a synced node's database.
    pub fn extract_from_data_manager(
        data_man: &BlockDataManager, era_epoch_count: u64,
        pow_config: &ProofOfWorkConfig,
    ) -> Result<Self, String> {
        if era_epoch_count == 0 {
            return Err("era_epoch_count must be > 0".into());
        }
        validate_era_snapshot_span(data_man, era_epoch_count)?;
        let true_genesis_hash = data_man.true_genesis.hash();
        let (era_pivot_hash, _) = read_atomic_checkpoint_hashes(data_man);
        if era_pivot_hash == true_genesis_hash {
            return Err("No non-zero era checkpoint is available yet".into());
        }

        let era_genesis_header = data_man
            .block_header_by_hash(&era_pivot_hash)
            .ok_or_else(|| {
                format!(
                    "missing era genesis block header {:?}",
                    era_pivot_hash
                )
            })?;
        let era_epoch = era_genesis_header.height();
        if era_epoch == 0 || era_epoch % era_epoch_count != 0 {
            return Err(format!(
                "era_epoch ({}) must be > 0 and a multiple of era_epoch_count ({})",
                era_epoch, era_epoch_count
            ));
        }
        validate_pow_alignment(era_epoch, pow_config)?;
        let era_genesis_local_info = data_man
            .local_block_info_by_hash(&era_pivot_hash)
            .ok_or_else(|| {
                format!(
                    "missing era genesis local_block_info {:?}",
                    era_pivot_hash
                )
            })?;
        if era_genesis_local_info.get_status() == BlockStatus::Invalid {
            return Err("era_genesis local_info status cannot be Invalid".into());
        }
        if era_genesis_local_info.get_seq_num() > MAX_IMPORTED_SEQ_NUM {
            return Err(format!(
                "era_genesis seq_num {} exceeds limit {}",
                era_genesis_local_info.get_seq_num(),
                MAX_IMPORTED_SEQ_NUM
            ));
        }
        let era_genesis_start_block_number = data_man
            .get_epoch_execution_context(&era_pivot_hash)
            .ok_or_else(|| {
                format!(
                    "missing era genesis execution context {:?}",
                    era_pivot_hash
                )
            })?
            .start_block_number;

        // Capture the validated next-period target difficulty so the first
        // child of the anchored era genesis can be validated without parent
        // arena entries in memory.
        let cached_next_diff =
            data_man.target_difficulty_manager.get(&era_pivot_hash);
        let next_epoch_diff = data_man
            .executed_epoch_set_hashes_from_db(era_epoch + 1)
            .and_then(|next_hashes| next_hashes.last().copied())
            .and_then(|next_pivot| data_man.block_header_by_hash(&next_pivot))
            .filter(|next_hdr| *next_hdr.parent_hash() == era_pivot_hash)
            .map(|next_hdr| *next_hdr.difficulty());
        if let (Some(cached), Some(from_child)) =
            (cached_next_diff, next_epoch_diff)
        {
            if cached != from_child {
                return Err(format!(
                    "target difficulty mismatch for era_pivot_hash {:?}: cached {} != child {}",
                    era_pivot_hash, cached, from_child
                ));
            }
        }
        let era_genesis_next_difficulty = cached_next_diff
            .or(next_epoch_diff)
            .ok_or_else(|| {
                format!(
                    "missing target difficulty for era_pivot_hash {:?}",
                    era_pivot_hash
                )
            })?;
        if era_genesis_next_difficulty.is_zero() {
            return Err("era_genesis_next_difficulty must be non-zero".into());
        }

        // Collect the complete boundary header window (which strictly contains
        // the reward window ending at era_epoch) so imported nodes can both
        // serve rewards/GC and immediately re-export an identical checkpoint
        // bundle.
        let required_epochs = required_boundary_header_epochs(era_epoch);
        let mut epoch_sets_map: BTreeMap<u64, Vec<H256>> = BTreeMap::new();
        let mut skipped_epoch_sets_map: BTreeMap<u64, Vec<H256>> =
            BTreeMap::new();
        let mut executed_hashes: HashSet<H256> = HashSet::new();
        let mut seen_in_window: HashSet<H256> = HashSet::new();
        for epoch in required_epochs.clone() {
            let hashes = data_man
                .executed_epoch_set_hashes_from_db(epoch)
                .ok_or_else(|| {
                    format!(
                        "missing executed epoch set for required epoch {}",
                        epoch
                    )
                })?;
            if hashes.is_empty() {
                return Err(format!(
                    "executed epoch set for required epoch {} is empty",
                    epoch
                ));
            }
            if hashes.len() > MAX_EPOCH_SET_HASHES {
                return Err(format!(
                    "executed epoch set for epoch {} has {} hashes (limit {})",
                    epoch,
                    hashes.len(),
                    MAX_EPOCH_SET_HASHES
                ));
            }
            for h in &hashes {
                if !seen_in_window.insert(*h) {
                    return Err(format!(
                        "duplicate hash {:?} in boundary window at executed epoch {}",
                        h, epoch
                    ));
                }
                if *h != true_genesis_hash && *h != era_pivot_hash {
                    executed_hashes.insert(*h);
                }
            }
            if epoch == era_epoch {
                if hashes.last() != Some(&era_pivot_hash) {
                    return Err(format!(
                        "executed epoch set for era_epoch {} must end with era_pivot_hash {:?}",
                        era_epoch, era_pivot_hash
                    ));
                }
                if era_genesis_start_block_number
                    .checked_add(hashes.len() as u64)
                    .is_none()
                {
                    return Err(format!(
                        "era_genesis_start_block_number {} overflows with era epoch set len {}",
                        era_genesis_start_block_number,
                        hashes.len()
                    ));
                }
            }
            epoch_sets_map.insert(epoch, hashes);

            let skipped = data_man
                .db_manager
                .skipped_epoch_set_hashes_from_db(epoch)
                .ok_or_else(|| {
                    format!(
                        "missing skipped epoch set for required epoch {}",
                        epoch
                    )
                })?;
            if skipped.len() > MAX_EPOCH_SET_HASHES {
                return Err(format!(
                    "skipped epoch set for epoch {} has {} hashes (limit {})",
                    epoch,
                    skipped.len(),
                    MAX_EPOCH_SET_HASHES
                ));
            }
            for h in &skipped {
                if *h == true_genesis_hash || *h == era_pivot_hash {
                    return Err(format!(
                        "skipped epoch set for epoch {} cannot contain genesis or era_pivot_hash {:?}",
                        epoch, h
                    ));
                }
                if !seen_in_window.insert(*h) {
                    return Err(format!(
                        "duplicate hash {:?} in boundary window at skipped epoch {}",
                        h, epoch
                    ));
                }
            }
            skipped_epoch_sets_map.insert(epoch, skipped);
        }
        if epoch_sets_map.len() > MAX_EXECUTED_EPOCH_SETS {
            return Err(format!(
                "executed_epoch_sets count {} exceeds limit {}",
                epoch_sets_map.len(),
                MAX_EXECUTED_EPOCH_SETS
            ));
        }

        // Collect the complete pre-checkpoint boundary header window so
        // references across the era boundary resolve as graph-ready from DB.
        // Only record a hash as collected after it passes eligibility checks so
        // a later required call (e.g. era genesis parent/referee) still
        // enforces the requirement instead of silently returning early.
        let era_seq_num = era_genesis_local_info.get_seq_num();
        let mut boundary_headers = Vec::new();
        let mut collected_headers: HashMap<H256, Arc<BlockHeader>> =
            HashMap::new();

        let mut push_boundary =
            |hash: H256, is_required: bool| -> Result<(), String> {
                if hash == true_genesis_hash
                    || hash == era_pivot_hash
                    || collected_headers.contains_key(&hash)
                {
                    return Ok(());
                }
                let header = match data_man.block_header_by_hash(&hash) {
                    Some(h) => h,
                    None if !is_required => return Ok(()),
                    None => {
                        return Err(format!("missing boundary header {:?}", hash));
                    }
                };
                let local_info = match data_man.local_block_info_by_hash(&hash) {
                    Some(info) => info,
                    None if !is_required => return Ok(()),
                    None => {
                        return Err(format!(
                            "missing boundary local_block_info {:?}",
                            hash
                        ));
                    }
                };
                if local_info.get_status() == BlockStatus::Invalid
                    || local_info.get_seq_num() >= era_seq_num
                {
                    if is_required {
                        return Err(format!(
                            "required boundary header {:?} is invalid or outside era boundary (status={}, seq_num={}, era_seq_num={}, height={}, era_epoch={})",
                            hash,
                            local_info.get_status().to_db_status(),
                            local_info.get_seq_num(),
                            era_seq_num,
                            header.height(),
                            era_epoch
                        ));
                    }
                    return Ok(());
                }
                if boundary_headers.len() >= MAX_BOUNDARY_HEADERS {
                    return Err(format!(
                        "boundary_headers count exceeds limit {}",
                        MAX_BOUNDARY_HEADERS
                    ));
                }
                let header_rlp = rlp::encode(header.as_ref()).to_vec();
                if header_rlp.len() > MAX_HEADER_RLP_BYTES {
                    return Err(format!(
                        "boundary header {:?} RLP exceeds limit ({} > {})",
                        hash,
                        header_rlp.len(),
                        MAX_HEADER_RLP_BYTES
                    ));
                }
                boundary_headers.push(CheckpointBoundaryHeader {
                    hash,
                    header_rlp,
                    local_info: CheckpointLocalBlockInfo::from(local_info),
                });
                collected_headers.insert(hash, header);
                Ok(())
            };

        for epoch in required_epochs.clone() {
            for hash in epoch_sets_map[&epoch]
                .iter()
                .chain(skipped_epoch_sets_map[&epoch].iter())
            {
                let is_required = executed_hashes.contains(hash);
                push_boundary(*hash, is_required)?;
            }
        }

        // Ensure direct parent and referees of the era genesis header are included.
        push_boundary(*era_genesis_header.parent_hash(), true)?;
        for referee_hash in era_genesis_header.referee_hashes() {
            push_boundary(*referee_hash, true)?;
        }

        // Verify every executed boundary-window block is present and that the
        // pivot chain links consistently. Non-pivot blocks reached through
        // referees may have height > epoch.
        let mut prev_pivot: Option<H256> = None;
        for epoch in required_epochs {
            let hashes = &epoch_sets_map[&epoch];
            for hash in hashes {
                if *hash != era_pivot_hash && !collected_headers.contains_key(hash)
                {
                    return Err(format!(
                        "missing boundary header {:?} referenced by executed epoch {}",
                        hash, epoch
                    ));
                }
            }
            let pivot_hash = *hashes
                .last()
                .expect("non-empty executed epoch set checked above");
            let pivot_hdr = if pivot_hash == era_pivot_hash {
                &era_genesis_header
            } else {
                collected_headers.get(&pivot_hash).ok_or_else(|| {
                    format!(
                        "missing pivot header {:?} for executed epoch {}",
                        pivot_hash, epoch
                    )
                })?
            };
            if pivot_hdr.height() != epoch {
                return Err(format!(
                    "pivot header {:?} height {} does not match executed epoch {}",
                    pivot_hash,
                    pivot_hdr.height(),
                    epoch
                ));
            }
            if let Some(expected_parent) = prev_pivot {
                if *pivot_hdr.parent_hash() != expected_parent {
                    return Err(format!(
                        "pivot header {:?} parent {:?} does not match previous pivot {:?}",
                        pivot_hash,
                        pivot_hdr.parent_hash(),
                        expected_parent
                    ));
                }
            } else if epoch == 1 && *pivot_hdr.parent_hash() != true_genesis_hash
            {
                return Err(format!(
                    "epoch 1 pivot header {:?} parent {:?} does not match true_genesis {:?}",
                    pivot_hash,
                    pivot_hdr.parent_hash(),
                    true_genesis_hash
                ));
            }
            prev_pivot = Some(pivot_hash);
        }

        // Normalize boundary and era genesis sequence numbers deterministically
        // by hash order so independent nodes with different graph insertion
        // orders produce the exact same bundle and `bundle_hash()`.
        boundary_headers.sort_by_key(|entry| entry.hash);
        for (idx, entry) in boundary_headers.iter_mut().enumerate() {
            entry.local_info.seq_num = idx as u64;
            entry.local_info.instance_id = 0;
        }
        let canonical_era_local_info = CheckpointLocalBlockInfo {
            status: era_genesis_local_info.get_status().to_db_status(),
            seq_num: boundary_headers.len() as u64,
            instance_id: 0,
        };

        let executed_epoch_sets: Vec<(u64, Vec<H256>)> =
            epoch_sets_map.into_iter().collect();
        let skipped_epoch_sets: Vec<(u64, Vec<H256>)> =
            skipped_epoch_sets_map.into_iter().collect();

        Ok(Self {
            version: CHECKPOINT_BUNDLE_VERSION,
            true_genesis_hash,
            era_epoch_count,
            era_epoch,
            era_pivot_hash,
            era_genesis_header_rlp: rlp::encode(era_genesis_header.as_ref())
                .to_vec(),
            era_genesis_local_info: canonical_era_local_info,
            era_genesis_start_block_number,
            era_genesis_next_difficulty,
            executed_epoch_sets,
            skipped_epoch_sets,
            boundary_headers,
        })
    }

    /// Validate metadata, bounds, PoW alignment, headers, hashes, epoch sets,
    /// chain linkage, and required trusted bundle digest before touching the
    /// database.
    pub fn validate_and_verify(
        &self, expected_true_genesis: H256, expected_era_epoch_count: u64,
        pow_config: &ProofOfWorkConfig, expected_trusted_hash: H256,
    ) -> Result<VerifiedCheckpointBundle, String> {
        if self.version != CHECKPOINT_BUNDLE_VERSION {
            return Err(format!(
                "unsupported checkpoint bundle version {} (expected {})",
                self.version, CHECKPOINT_BUNDLE_VERSION
            ));
        }
        if expected_era_epoch_count == 0 {
            return Err("era_epoch_count must be > 0".into());
        }
        if self.era_epoch_count != expected_era_epoch_count {
            return Err(format!(
                "era_epoch_count mismatch: expected {}, got {}",
                expected_era_epoch_count, self.era_epoch_count
            ));
        }
        if self.true_genesis_hash != expected_true_genesis {
            return Err(format!(
                "true_genesis_hash mismatch: expected {:?}, got {:?}",
                expected_true_genesis, self.true_genesis_hash
            ));
        }
        if self.era_epoch == 0 || self.era_epoch % expected_era_epoch_count != 0
        {
            return Err(format!(
                "era_epoch ({}) must be > 0 and a multiple of era_epoch_count ({})",
                self.era_epoch, expected_era_epoch_count
            ));
        }
        validate_pow_alignment(self.era_epoch, pow_config)?;
        if self.era_pivot_hash.is_zero() {
            return Err("era_pivot_hash must be non-zero".into());
        }
        if self.era_pivot_hash == expected_true_genesis {
            return Err(
                "era_pivot_hash must not equal true_genesis_hash".into(),
            );
        }
        if expected_trusted_hash.is_zero() {
            return Err("expected_trusted_hash must be non-zero".into());
        }

        // Enforce collection and RLP size bounds before allocating/sorting in
        // `bundle_hash()`.
        if self.era_genesis_header_rlp.len() > MAX_HEADER_RLP_BYTES {
            return Err(format!(
                "era_genesis_header_rlp exceeds limit ({} > {})",
                self.era_genesis_header_rlp.len(),
                MAX_HEADER_RLP_BYTES
            ));
        }
        if self.boundary_headers.len() > MAX_BOUNDARY_HEADERS {
            return Err(format!(
                "boundary_headers count {} exceeds limit {}",
                self.boundary_headers.len(),
                MAX_BOUNDARY_HEADERS
            ));
        }
        for entry in &self.boundary_headers {
            if entry.header_rlp.len() > MAX_HEADER_RLP_BYTES {
                return Err(format!(
                    "boundary header {:?} RLP exceeds limit ({} > {})",
                    entry.hash,
                    entry.header_rlp.len(),
                    MAX_HEADER_RLP_BYTES
                ));
            }
        }
        if self.executed_epoch_sets.len() > MAX_EXECUTED_EPOCH_SETS {
            return Err(format!(
                "executed_epoch_sets count {} exceeds limit {}",
                self.executed_epoch_sets.len(),
                MAX_EXECUTED_EPOCH_SETS
            ));
        }
        for (epoch, hashes) in &self.executed_epoch_sets {
            if hashes.len() > MAX_EPOCH_SET_HASHES {
                return Err(format!(
                    "executed_epoch_sets entry for epoch {} has {} hashes (limit {})",
                    epoch,
                    hashes.len(),
                    MAX_EPOCH_SET_HASHES
                ));
            }
        }
        if self.skipped_epoch_sets.len() > MAX_EXECUTED_EPOCH_SETS {
            return Err(format!(
                "skipped_epoch_sets count {} exceeds limit {}",
                self.skipped_epoch_sets.len(),
                MAX_EXECUTED_EPOCH_SETS
            ));
        }
        for (epoch, hashes) in &self.skipped_epoch_sets {
            if hashes.len() > MAX_EPOCH_SET_HASHES {
                return Err(format!(
                    "skipped_epoch_sets entry for epoch {} has {} hashes (limit {})",
                    epoch,
                    hashes.len(),
                    MAX_EPOCH_SET_HASHES
                ));
            }
        }

        let actual = self.bundle_hash();
        if expected_trusted_hash != actual {
            return Err(format!(
                "checkpoint trusted bundle_hash mismatch: expected {:?}, got {:?}",
                expected_trusted_hash, actual
            ));
        }

        let mut era_genesis_header: BlockHeader =
            rlp::decode(&self.era_genesis_header_rlp).map_err(|e| {
                format!("failed to decode era_genesis_header_rlp: {}", e)
            })?;
        era_genesis_header.compute_hash();
        if era_genesis_header.hash() != self.era_pivot_hash {
            return Err(format!(
                "era_genesis header hash mismatch: expected {:?}, computed {:?}",
                self.era_pivot_hash,
                era_genesis_header.hash()
            ));
        }
        if era_genesis_header.height() != self.era_epoch {
            return Err(format!(
                "era_genesis header height mismatch: expected {}, got {}",
                self.era_epoch,
                era_genesis_header.height()
            ));
        }

        let era_genesis_local_info = self
            .era_genesis_local_info
            .try_into_local_block_info(None)?;
        if era_genesis_local_info.get_status() == BlockStatus::Invalid {
            return Err("era_genesis local_info status cannot be Invalid".into());
        }
        if era_genesis_local_info.get_seq_num() > MAX_IMPORTED_SEQ_NUM {
            return Err(format!(
                "era_genesis seq_num {} exceeds limit {}",
                era_genesis_local_info.get_seq_num(),
                MAX_IMPORTED_SEQ_NUM
            ));
        }
        if self.era_genesis_next_difficulty.is_zero() {
            return Err("era_genesis_next_difficulty must be non-zero".into());
        }

        let era_seq_num = era_genesis_local_info.get_seq_num();
        let mut boundary_headers =
            Vec::with_capacity(self.boundary_headers.len());
        let mut boundary_header_indices: HashMap<H256, usize> =
            HashMap::with_capacity(self.boundary_headers.len());
        for entry in &self.boundary_headers {
            if entry.hash == expected_true_genesis
                || entry.hash == self.era_pivot_hash
            {
                return Err(format!(
                    "boundary header {:?} duplicates genesis or era pivot hash",
                    entry.hash
                ));
            }
            if boundary_header_indices.contains_key(&entry.hash) {
                return Err(format!(
                    "duplicate boundary header hash {:?}",
                    entry.hash
                ));
            }
            let mut header: BlockHeader =
                rlp::decode(&entry.header_rlp).map_err(|e| {
                    format!(
                        "failed to decode boundary header {:?}: {}",
                        entry.hash, e
                    )
                })?;
            header.compute_hash();
            if header.hash() != entry.hash {
                return Err(format!(
                    "boundary header hash mismatch: expected {:?}, computed {:?}",
                    entry.hash,
                    header.hash()
                ));
            }
            let local_info =
                entry.local_info.try_into_local_block_info(Some(0))?;
            if local_info.get_status() == BlockStatus::Invalid {
                return Err(format!(
                    "boundary header {:?} status cannot be Invalid",
                    entry.hash
                ));
            }
            if local_info.get_seq_num() >= era_seq_num {
                return Err(format!(
                    "boundary header {:?} seq_num {} must be < era_genesis seq_num {}",
                    entry.hash,
                    local_info.get_seq_num(),
                    era_seq_num
                ));
            }
            let idx = boundary_headers.len();
            boundary_header_indices.insert(entry.hash, idx);
            boundary_headers.push((entry.hash, header, local_info));
        }

        // Ensure the era genesis parent and referees resolve from the bundle.
        let era_parent = *era_genesis_header.parent_hash();
        if era_parent != expected_true_genesis
            && !boundary_header_indices.contains_key(&era_parent)
        {
            return Err(format!(
                "boundary_headers missing era_genesis parent {:?}",
                era_parent
            ));
        }
        for referee_hash in era_genesis_header.referee_hashes() {
            if *referee_hash != expected_true_genesis
                && !boundary_header_indices.contains_key(referee_hash)
            {
                return Err(format!(
                    "boundary_headers missing era_genesis referee {:?}",
                    referee_hash
                ));
            }
        }

        let required_epochs = required_boundary_header_epochs(self.era_epoch);
        let mut epoch_sets_by_epoch: BTreeMap<u64, &Vec<H256>> =
            BTreeMap::new();
        let mut skipped_sets_by_epoch: BTreeMap<u64, &Vec<H256>> =
            BTreeMap::new();
        let mut seen_in_window: HashSet<H256> = HashSet::new();
        for (epoch, hashes) in &self.executed_epoch_sets {
            if !required_epochs.contains(epoch) {
                return Err(format!(
                    "unexpected epoch {} in executed_epoch_sets (expected {}..={})",
                    epoch,
                    required_epochs.start(),
                    required_epochs.end()
                ));
            }
            if epoch_sets_by_epoch.insert(*epoch, hashes).is_some() {
                return Err(format!(
                    "duplicate epoch {} in executed_epoch_sets",
                    epoch
                ));
            }
            if hashes.is_empty() {
                return Err(format!(
                    "executed_epoch_sets entry for epoch {} must be non-empty",
                    epoch
                ));
            }
            for h in hashes {
                if !seen_in_window.insert(*h) {
                    return Err(format!(
                        "duplicate hash {:?} in reward window at executed epoch {}",
                        h, epoch
                    ));
                }
            }
            if *epoch == self.era_epoch {
                if hashes.last() != Some(&self.era_pivot_hash) {
                    return Err(format!(
                        "executed_epoch_sets for era_epoch {} must end with era_pivot_hash {:?}",
                        self.era_epoch, self.era_pivot_hash
                    ));
                }
                if self
                    .era_genesis_start_block_number
                    .checked_add(hashes.len() as u64)
                    .is_none()
                {
                    return Err(format!(
                        "era_genesis_start_block_number {} overflows with era epoch set len {}",
                        self.era_genesis_start_block_number,
                        hashes.len()
                    ));
                }
            }
        }
        for (epoch, hashes) in &self.skipped_epoch_sets {
            if !required_epochs.contains(epoch) {
                return Err(format!(
                    "unexpected epoch {} in skipped_epoch_sets (expected {}..={})",
                    epoch,
                    required_epochs.start(),
                    required_epochs.end()
                ));
            }
            if skipped_sets_by_epoch.insert(*epoch, hashes).is_some() {
                return Err(format!(
                    "duplicate epoch {} in skipped_epoch_sets",
                    epoch
                ));
            }
            for h in hashes {
                if *h == expected_true_genesis || *h == self.era_pivot_hash {
                    return Err(format!(
                        "skipped_epoch_sets for epoch {} cannot contain genesis or era_pivot_hash {:?}",
                        epoch, h
                    ));
                }
                if !seen_in_window.insert(*h) {
                    return Err(format!(
                        "duplicate hash {:?} in reward window at skipped epoch {}",
                        h, epoch
                    ));
                }
            }
        }
        let mut prev_pivot: Option<H256> = None;
        for epoch in required_epochs {
            let hashes = epoch_sets_by_epoch.get(&epoch).ok_or_else(|| {
                format!(
                    "executed_epoch_sets missing required epoch {}",
                    epoch
                )
            })?;
            if !skipped_sets_by_epoch.contains_key(&epoch) {
                return Err(format!(
                    "skipped_epoch_sets missing required epoch {}",
                    epoch
                ));
            }
            for hash in *hashes {
                if *hash != self.era_pivot_hash
                    && !boundary_header_indices.contains_key(hash)
                {
                    return Err(format!(
                        "executed_epoch_sets for epoch {} references missing boundary header {:?}",
                        epoch, hash
                    ));
                }
            }
            let pivot_hash = *hashes
                .last()
                .expect("non-empty executed epoch set checked above");
            let pivot_hdr = if pivot_hash == self.era_pivot_hash {
                &era_genesis_header
            } else {
                boundary_header_indices
                    .get(&pivot_hash)
                    .map(|&idx| &boundary_headers[idx].1)
                    .ok_or_else(|| {
                        format!(
                            "executed_epoch_sets for epoch {} pivot {:?} missing from boundary_headers",
                            epoch, pivot_hash
                        )
                    })?
            };
            if pivot_hdr.height() != epoch {
                return Err(format!(
                    "executed_epoch_sets pivot {:?} height {} does not match epoch {}",
                    pivot_hash,
                    pivot_hdr.height(),
                    epoch
                ));
            }
            if let Some(expected_parent) = prev_pivot {
                if *pivot_hdr.parent_hash() != expected_parent {
                    return Err(format!(
                        "executed_epoch_sets pivot {:?} parent {:?} does not match previous pivot {:?}",
                        pivot_hash,
                        pivot_hdr.parent_hash(),
                        expected_parent
                    ));
                }
            } else if epoch == 1
                && *pivot_hdr.parent_hash() != expected_true_genesis
            {
                return Err(format!(
                    "epoch 1 pivot {:?} parent {:?} does not match true_genesis {:?}",
                    pivot_hash,
                    pivot_hdr.parent_hash(),
                    expected_true_genesis
                ));
            }
            prev_pivot = Some(pivot_hash);
        }

        Ok(VerifiedCheckpointBundle {
            era_genesis_header,
            era_genesis_local_info,
            boundary_headers,
        })
    }

    /// Verify and apply this bundle atomically to a fresh RocksDB database.
    /// Returns `Ok(true)` if applied, `Ok(false)` if the DB is already anchored
    /// or contains terminals (idempotent restart), or `Err` if verification
    /// fails or the database does not support atomic cross-column batches.
    ///
    /// NOTE: Intentionally does NOT write an `EpochExecutionCommitment` for
    /// `stable_hash` so `CatchUpCheckpointPhase` still fetches the state
    /// snapshot from peers.
    pub fn apply_to_fresh_db(
        &self, data_man: &BlockDataManager, era_epoch_count: u64,
        pow_config: &ProofOfWorkConfig, expected_trusted_hash: H256,
    ) -> Result<bool, String> {
        if !is_fresh_for_checkpoint_sync(data_man) {
            return Ok(false);
        }
        if !data_man.db_manager.supports_atomic_batch() {
            return Err(
                "checkpoint sync requires RocksDB for atomic batch import"
                    .into(),
            );
        }
        validate_era_snapshot_span(data_man, era_epoch_count)?;

        let verified = self.validate_and_verify(
            data_man.true_genesis.hash(),
            era_epoch_count,
            pow_config,
            expected_trusted_hash,
        )?;

        let current_instance_id = data_man.get_instance_id();
        let foreign_id = foreign_instance_id(current_instance_id);
        let mut batch = crate::block_data_manager::db_manager::EpochDbBatch::new();

        // 1. Pre-checkpoint boundary headers (stamped with a foreign
        //    instance_id distinct from this node's instance so fresh DBs with
        //    instance_id == 0 do not treat them as locally inserted).
        for (hash, header, local_info) in &verified.boundary_headers {
            let boundary_local_info = LocalBlockInfo::new(
                local_info.get_status(),
                local_info.get_seq_num(),
                foreign_id,
            );
            data_man.db_manager.batch_insert_block_header(&mut batch, header);
            data_man.db_manager.batch_insert_local_block_info(
                &mut batch,
                hash,
                &boundary_local_info,
            );
        }

        // 2. Era genesis header and local info (stamped with current instance).
        let era_local_info = LocalBlockInfo::new(
            verified.era_genesis_local_info.get_status(),
            verified.era_genesis_local_info.get_seq_num(),
            current_instance_id,
        );
        data_man
            .db_manager
            .batch_insert_block_header(&mut batch, &verified.era_genesis_header);
        data_man.db_manager.batch_insert_local_block_info(
            &mut batch,
            &self.era_pivot_hash,
            &era_local_info,
        );

        // 3. Era genesis execution context.
        let era_exec_ctx = EpochExecutionContext {
            start_block_number: self.era_genesis_start_block_number,
        };
        data_man.db_manager.batch_insert_execution_context(
            &mut batch,
            &self.era_pivot_hash,
            &era_exec_ctx,
        );

        // 4. Executed and skipped epoch sets (complete boundary header window
        //    ending at era_epoch) so `all_epoch_set_hashes_from_db()` works for
        //    GC, skipped-block queries, and checkpoint re-export.
        for (epoch, hashes) in &self.executed_epoch_sets {
            data_man.db_manager.batch_insert_executed_epoch_set_hashes(
                &mut batch,
                *epoch,
                hashes,
            );
        }
        for (epoch, hashes) in &self.skipped_epoch_sets {
            data_man.db_manager.batch_insert_skipped_epoch_set_hashes(
                &mut batch,
                *epoch,
                hashes,
            );
        }

        // 5. Persist target difficulty for the next period so the first child
        //    of era_pivot_hash validates without parent arena entries.
        data_man
            .db_manager
            .batch_insert_checkpoint_target_difficulty(
                &mut batch,
                &self.era_pivot_hash,
                &self.era_genesis_next_difficulty,
            );

        // 6. Initialize GC cursor to the first imported boundary epoch so the
        //    next GC pass skips absent pre-checkpoint history, and commit
        //    checkpoint hashes in the same atomic batch (anchoring both era
        //    genesis and stable hash to the pinned era_pivot_hash).
        let first_boundary_epoch =
            *required_boundary_header_epochs(self.era_epoch).start();
        data_man
            .db_manager
            .batch_insert_gc_progress(&mut batch, first_boundary_epoch);
        data_man.db_manager.batch_insert_checkpoint_hashes(
            &mut batch,
            &self.era_pivot_hash,
            &self.era_pivot_hash,
        );

        data_man.db_manager.try_flush_epoch_batch(batch)?;

        // Update in-memory caches only after the atomic DB commit succeeds.
        for (hash, header, _) in verified.boundary_headers {
            data_man.insert_block_header(hash, Arc::new(header), false);
        }
        data_man.insert_block_header(
            self.era_pivot_hash,
            Arc::new(verified.era_genesis_header),
            false,
        );
        data_man.insert_epoch_execution_context(
            self.era_pivot_hash,
            era_exec_ctx,
            false,
        );
        data_man
            .target_difficulty_manager
            .set(self.era_pivot_hash, self.era_genesis_next_difficulty);
        data_man.set_gc_progress_in_memory(first_boundary_epoch);
        data_man.set_cur_consensus_era_genesis_hash_in_memory(
            &self.era_pivot_hash,
            &self.era_pivot_hash,
        );

        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        block_data_manager::DbType,
        pow::PowComputer,
        sync::utils::{
            create_simple_block_impl, initialize_data_manager,
            initialize_synchronization_graph_with_data_manager,
        },
    };
    use cfx_executor::machine::VmFactory;
    use cfx_types::U256;
    use primitives::BlockHeaderBuilder;
    use std::{fs, path::PathBuf, sync::Arc};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "cfx_era_ckpt_test_{}_{}",
                std::process::id(),
                rand::random::<u64>()
            ));
            fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }

        fn path(&self) -> &std::path::Path { &self.0 }
    }

    impl Drop for TempDir {
        fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
    }

    fn test_pow_config() -> ProofOfWorkConfig {
        ProofOfWorkConfig::new(
            false,
            false,
            "disable",
            None,
            String::new(),
            0,
            None,
            100,
            0,
        )
    }

    fn make_data_man(dir: &std::path::Path) -> Arc<BlockDataManager> {
        initialize_data_manager(
            dir.to_str().unwrap(),
            DbType::Rocksdb,
            Arc::new(PowComputer::new(true)),
            VmFactory::new(1024 * 32),
        )
        .0
    }

    fn populate_source_db(
        data_man: &BlockDataManager, era_epoch_count: u64,
    ) -> (H256, H256, H256) {
        let genesis_hash = data_man.true_genesis.hash();
        let boundary_epochs = required_boundary_header_epochs(era_epoch_count);
        let boundary_start = *boundary_epochs.start();
        let mut parent = genesis_hash;
        for epoch in boundary_epochs {
            if epoch == era_epoch_count {
                break;
            }
            let offset = epoch - boundary_start;
            let (hash, block) = create_simple_block_impl(
                parent,
                vec![],
                epoch,
                U256::from(1),
                U256::from(10),
                (offset + 1) as u32,
                false,
            );
            data_man.insert_block_header(
                hash,
                Arc::new(block.block_header.clone()),
                true,
            );
            data_man.insert_local_block_info(
                &hash,
                LocalBlockInfo::new(
                    BlockStatus::Valid,
                    10 + offset,
                    data_man.get_instance_id(),
                ),
            );
            data_man.insert_executed_epoch_set_hashes_to_db(epoch, &vec![hash]);
            if epoch == era_epoch_count - 1 {
                let (skipped_hash, skipped_block) = create_simple_block_impl(
                    parent,
                    vec![],
                    epoch,
                    U256::from(99),
                    U256::from(10),
                    1,
                    false,
                );
                data_man.insert_block_header(
                    skipped_hash,
                    Arc::new(skipped_block.block_header.clone()),
                    true,
                );
                data_man.insert_local_block_info(
                    &skipped_hash,
                    LocalBlockInfo::new(
                        BlockStatus::PartialInvalid,
                        10 + offset,
                        data_man.get_instance_id(),
                    ),
                );
                data_man.insert_skipped_epoch_set_hashes_to_db(
                    epoch,
                    &vec![skipped_hash],
                );
            } else {
                data_man.insert_skipped_epoch_set_hashes_to_db(epoch, &vec![]);
            }
            parent = hash;
        }

        let era_seq = DEFAULT_BOUNDARY_HEADER_WINDOW + 100;
        let (era_hash, era_block) = create_simple_block_impl(
            parent,
            vec![],
            era_epoch_count,
            U256::from(2),
            U256::from(10),
            (DEFAULT_BOUNDARY_HEADER_WINDOW + 2) as u32,
            false,
        );
        data_man.insert_block_header(
            era_hash,
            Arc::new(era_block.block_header.clone()),
            true,
        );
        data_man.insert_local_block_info(
            &era_hash,
            LocalBlockInfo::new(
                BlockStatus::Valid,
                era_seq,
                data_man.get_instance_id(),
            ),
        );
        data_man.insert_epoch_execution_context(
            era_hash,
            EpochExecutionContext {
                start_block_number: 42,
            },
            true,
        );
        data_man.insert_executed_epoch_set_hashes_to_db(
            era_epoch_count,
            &vec![era_hash],
        );
        data_man
            .insert_skipped_epoch_set_hashes_to_db(era_epoch_count, &vec![]);

        let (child_hash, child_block) = create_simple_block_impl(
            era_hash,
            vec![],
            era_epoch_count + 1,
            U256::from(3),
            U256::from(12),
            (DEFAULT_BOUNDARY_HEADER_WINDOW + 3) as u32,
            false,
        );
        data_man.insert_block_header(
            child_hash,
            Arc::new(child_block.block_header.clone()),
            true,
        );
        data_man.insert_local_block_info(
            &child_hash,
            LocalBlockInfo::new(
                BlockStatus::Valid,
                era_seq + 1,
                data_man.get_instance_id(),
            ),
        );
        data_man.insert_executed_epoch_set_hashes_to_db(
            era_epoch_count + 1,
            &vec![child_hash],
        );
        data_man
            .insert_skipped_epoch_set_hashes_to_db(era_epoch_count + 1, &vec![]);
        data_man
            .target_difficulty_manager
            .set(era_hash, U256::from(12));

        let (stable_hash, stable_block) = create_simple_block_impl(
            child_hash,
            vec![],
            era_epoch_count + 5,
            U256::from(4),
            U256::from(12),
            (DEFAULT_BOUNDARY_HEADER_WINDOW + 4) as u32,
            false,
        );
        data_man.insert_block_header(
            stable_hash,
            Arc::new(stable_block.block_header.clone()),
            true,
        );
        data_man.insert_local_block_info(
            &stable_hash,
            LocalBlockInfo::new(
                BlockStatus::Valid,
                era_seq + 5,
                data_man.get_instance_id(),
            ),
        );

        data_man.set_cur_consensus_era_genesis_hash(&era_hash, &stable_hash);
        (genesis_hash, era_hash, stable_hash)
    }

    fn build_source_bundle(era_epoch_count: u64) -> (H256, EraCheckpointBundle) {
        primitives::block_header::CIP112_TRANSITION_HEIGHT
            .get_or_init(|| u64::MAX);
        let dir = TempDir::new();
        let data_man = make_data_man(dir.path());
        let (genesis_hash, era_hash, _stable_hash) =
            populate_source_db(&data_man, era_epoch_count);

        let pow_conf = test_pow_config();
        let status = CheckpointStatus::from_data_manager(
            &data_man,
            era_epoch_count,
            &pow_conf,
        );
        assert!(status.ready);
        assert_eq!(status.era_epoch, era_epoch_count);
        assert_eq!(status.era_pivot_hash, era_hash);
        assert!(status.bundle_hash.is_some());

        let bundle = EraCheckpointBundle::extract_from_data_manager(
            &data_man,
            era_epoch_count,
            &pow_conf,
        )
        .expect("extract bundle");
        assert_eq!(status.bundle_hash, Some(bundle.bundle_hash()));
        (genesis_hash, bundle)
    }

    fn build_header(height: u64, nonce: u64) -> BlockHeader {
        let mut header = BlockHeaderBuilder::new()
            .with_height(height)
            .with_nonce(nonce.into())
            .build();
        header.compute_hash();
        header
    }

    #[test]
    fn test_era_checkpoint_validation() {
        let valid = EraCheckpointConfig {
            era_epoch: 40_000,
            era_pivot_hash: H256::from_low_u64_be(1),
            stable_hash: H256::from_low_u64_be(2),
            trusted_blame_block: Some(H256::from_low_u64_be(3)),
        };
        assert!(valid.validate(20_000).is_ok());

        let zero_epoch = EraCheckpointConfig {
            era_epoch: 0,
            ..valid.clone()
        };
        assert!(zero_epoch.validate(20_000).is_err());

        let misaligned = EraCheckpointConfig {
            era_epoch: 25_000,
            ..valid.clone()
        };
        assert!(misaligned.validate(20_000).is_err());

        let zero_hash = EraCheckpointConfig {
            era_pivot_hash: H256::zero(),
            ..valid.clone()
        };
        assert!(zero_hash.validate(20_000).is_err());

        let zero_stable = EraCheckpointConfig {
            stable_hash: H256::zero(),
            ..valid.clone()
        };
        assert!(zero_stable.validate(20_000).is_err());

        let zero_blame = EraCheckpointConfig {
            trusted_blame_block: Some(H256::zero()),
            ..valid
        };
        assert!(zero_blame.validate(20_000).is_err());
    }

    #[test]
    fn test_era_checkpoint_apply_and_idempotency() {
        let dir = TempDir::new();
        let data_man = make_data_man(dir.path());
        let pivot_header = build_header(40_000, 1);
        let invalid_stable_header = build_header(30_000, 2);
        let invalid_ckpt = EraCheckpointConfig {
            era_epoch: 40_000,
            era_pivot_hash: pivot_header.hash(),
            stable_hash: invalid_stable_header.hash(),
            trusted_blame_block: None,
        };
        assert!(invalid_ckpt
            .bootstrap_fresh_db(
                &data_man,
                20_000,
                pivot_header.clone(),
                invalid_stable_header,
                EpochExecutionContext {
                    start_block_number: 100
                },
                vec![pivot_header.hash()],
                100,
                120,
            )
            .is_err());
        assert!(data_man.db_manager.checkpoint_hashes_from_db().is_none());

        // Distinct stable block at the same height as pivot must be rejected.
        let same_height_stable = build_header(40_000, 99);
        assert_ne!(same_height_stable.hash(), pivot_header.hash());
        let same_height_ckpt = EraCheckpointConfig {
            era_epoch: 40_000,
            era_pivot_hash: pivot_header.hash(),
            stable_hash: same_height_stable.hash(),
            trusted_blame_block: None,
        };
        assert!(same_height_ckpt
            .bootstrap_fresh_db(
                &data_man,
                20_000,
                pivot_header.clone(),
                same_height_stable.clone(),
                EpochExecutionContext {
                    start_block_number: 100
                },
                vec![pivot_header.hash()],
                100,
                120,
            )
            .is_err());
        assert!(data_man.db_manager.checkpoint_hashes_from_db().is_none());

        // apply_to_fresh_db must also reject distinct same-height stable block
        // and BlockStatus::Invalid local records.
        let bad_dir = TempDir::new();
        let bad_dm = make_data_man(bad_dir.path());
        bad_dm.insert_block_header(
            pivot_header.hash(),
            Arc::new(pivot_header.clone()),
            true,
        );
        bad_dm.insert_block_header(
            same_height_stable.hash(),
            Arc::new(same_height_stable.clone()),
            true,
        );
        bad_dm.insert_epoch_execution_context(
            pivot_header.hash(),
            EpochExecutionContext {
                start_block_number: 100,
            },
            true,
        );
        bad_dm.insert_executed_epoch_set_hashes_to_db(
            40_000,
            &vec![pivot_header.hash()],
        );
        bad_dm.insert_local_block_info(
            &pivot_header.hash(),
            LocalBlockInfo::new(BlockStatus::Valid, 100, 0),
        );
        bad_dm.insert_local_block_info(
            &same_height_stable.hash(),
            LocalBlockInfo::new(BlockStatus::Valid, 120, 0),
        );
        assert!(same_height_ckpt.apply_to_fresh_db(&bad_dm, 20_000).is_err());
        assert!(bad_dm.db_manager.checkpoint_hashes_from_db().is_none());

        let invalid_status_stable = build_header(45_000, 77);
        bad_dm.insert_block_header(
            invalid_status_stable.hash(),
            Arc::new(invalid_status_stable.clone()),
            true,
        );
        bad_dm.insert_local_block_info(
            &invalid_status_stable.hash(),
            LocalBlockInfo::new(BlockStatus::Invalid, u64::MAX, 0),
        );
        let invalid_status_ckpt = EraCheckpointConfig {
            era_epoch: 40_000,
            era_pivot_hash: pivot_header.hash(),
            stable_hash: invalid_status_stable.hash(),
            trusted_blame_block: None,
        };
        assert!(invalid_status_ckpt
            .apply_to_fresh_db(&bad_dm, 20_000)
            .is_err());
        assert!(bad_dm.db_manager.checkpoint_hashes_from_db().is_none());

        let stable_header = build_header(45_000, 2);
        let ckpt1 = EraCheckpointConfig {
            era_epoch: 40_000,
            era_pivot_hash: pivot_header.hash(),
            stable_hash: stable_header.hash(),
            trusted_blame_block: None,
        };

        // Missing prerequisites must fail without mutating DB checkpoint hashes.
        assert!(ckpt1.apply_to_fresh_db(&data_man, 20_000).is_err());
        assert!(data_man.db_manager.checkpoint_hashes_from_db().is_none());

        // Executed epoch set and seq_num validation must reject invalid inputs.
        assert!(ckpt1
            .bootstrap_fresh_db(
                &data_man,
                20_000,
                pivot_header.clone(),
                stable_header.clone(),
                EpochExecutionContext {
                    start_block_number: 100
                },
                vec![],
                100,
                120,
            )
            .is_err());
        assert!(ckpt1
            .bootstrap_fresh_db(
                &data_man,
                20_000,
                pivot_header.clone(),
                stable_header.clone(),
                EpochExecutionContext {
                    start_block_number: 100
                },
                vec![pivot_header.hash()],
                100,
                80,
            )
            .is_err());

        assert!(ckpt1
            .bootstrap_fresh_db(
                &data_man,
                20_000,
                pivot_header.clone(),
                stable_header,
                EpochExecutionContext {
                    start_block_number: 100
                },
                vec![pivot_header.hash()],
                100,
                120,
            )
            .unwrap());
        assert_eq!(
            data_man.get_cur_consensus_era_genesis_hash(),
            ckpt1.era_pivot_hash
        );
        assert_eq!(
            data_man.get_cur_consensus_era_stable_hash(),
            ckpt1.stable_hash
        );

        // Must not overwrite an already anchored database via apply or bootstrap.
        let ckpt2_pivot = build_header(60_000, 3);
        let ckpt2_stable = build_header(65_000, 4);
        let ckpt2 = EraCheckpointConfig {
            era_epoch: 60_000,
            era_pivot_hash: ckpt2_pivot.hash(),
            stable_hash: ckpt2_stable.hash(),
            trusted_blame_block: None,
        };
        assert!(!ckpt2.apply_to_fresh_db(&data_man, 20_000).unwrap());
        assert!(!ckpt2
            .bootstrap_fresh_db(
                &data_man,
                20_000,
                ckpt2_pivot.clone(),
                ckpt2_stable,
                EpochExecutionContext {
                    start_block_number: 200
                },
                vec![ckpt2_pivot.hash()],
                200,
                220,
            )
            .unwrap());
        assert!(data_man
            .block_header_by_hash(&ckpt2_pivot.hash())
            .is_none());
        assert_eq!(
            data_man.get_cur_consensus_era_genesis_hash(),
            ckpt1.era_pivot_hash
        );

        // Reopening the DB sees the persisted checkpoint hashes and prerequisites,
        // and initializes ConsensusGraphInner::with_era_genesis cleanly.
        drop(data_man);
        let reopened = make_data_man(dir.path());
        assert_eq!(
            reopened.get_cur_consensus_era_genesis_hash(),
            ckpt1.era_pivot_hash
        );
        assert_eq!(
            reopened.get_cur_consensus_era_stable_hash(),
            ckpt1.stable_hash
        );
        assert!(reopened
            .block_header_by_hash(&ckpt1.era_pivot_hash)
            .is_some());
        assert!(reopened
            .get_epoch_execution_context(&ckpt1.era_pivot_hash)
            .is_some());
        assert!(reopened
            .executed_epoch_set_hashes_from_db(ckpt1.era_epoch)
            .is_some());
        assert!(reopened
            .local_block_info_by_hash(&ckpt1.era_pivot_hash)
            .is_some());
        let stable_info = reopened
            .local_block_info_by_hash(&ckpt1.stable_hash)
            .expect("stable local_block_info");
        assert_ne!(stable_info.get_instance_id(), reopened.get_instance_id());
        let (_sync, consensus) =
            crate::sync::utils::initialize_synchronization_graph_with_data_manager(
                reopened.clone(),
                150,
                40,
                60,
                10,
                20_000,
                Arc::new(PowComputer::new(true)),
                VmFactory::new(1024 * 32),
            );
        assert_eq!(
            consensus.inner.read().get_cur_era_genesis_height(),
            ckpt1.era_epoch
        );
    }

    #[test]
    fn test_bundle_extract_validate_and_apply_roundtrip() {
        let era_epoch_count = 20_000;
        let (true_genesis, bundle) = build_source_bundle(era_epoch_count);

        // JSON round-trip with hex_bytes encoding.
        let encoded = serde_json::to_string(&bundle).expect("serialize");
        let decoded: EraCheckpointBundle =
            serde_json::from_str(&encoded).expect("deserialize");
        assert_eq!(decoded, bundle);

        let target_dir = TempDir::new();
        let pow = Arc::new(PowComputer::new(true));
        let (target_dm, _genesis) = initialize_data_manager(
            target_dir.path().to_str().unwrap(),
            DbType::Rocksdb,
            pow.clone(),
            VmFactory::new(1024 * 32),
        );
        assert_eq!(target_dm.true_genesis.hash(), true_genesis);
        assert!(is_fresh_for_checkpoint_sync(&target_dm));

        let applied = decoded
            .apply_to_fresh_db(
                &target_dm,
                era_epoch_count,
                &test_pow_config(),
                bundle.bundle_hash(),
            )
            .expect("apply bundle");
        assert!(applied);
        assert!(!is_fresh_for_checkpoint_sync(&target_dm));
        assert_eq!(
            target_dm.get_cur_consensus_era_genesis_hash(),
            bundle.era_pivot_hash
        );
        // Stable hash is anchored to era_pivot_hash until header sync advances.
        assert_eq!(
            target_dm.get_cur_consensus_era_stable_hash(),
            bundle.era_pivot_hash
        );
        let current_instance_id = target_dm.get_instance_id();
        for entry in &bundle.boundary_headers {
            let info = target_dm
                .local_block_info_by_hash(&entry.hash)
                .expect("boundary local info inserted");
            assert_ne!(info.get_instance_id(), current_instance_id);
        }
        // Must not fabricate an execution commitment for era_pivot_hash so state
        // sync still downloads the snapshot from peers.
        assert!(target_dm
            .load_epoch_execution_commitment_from_db(&bundle.era_pivot_hash)
            .is_none());

        assert_eq!(
            target_dm.db_manager.gc_progress_from_db(),
            Some(*required_boundary_header_epochs(era_epoch_count).start())
        );

        // Drop and reopen DB to verify persisted skipped sets, GC cursor, and
        // target difficulty survive restart.
        drop(target_dm);
        let (reopened_dm, _genesis) = initialize_data_manager(
            target_dir.path().to_str().unwrap(),
            DbType::Rocksdb,
            pow.clone(),
            VmFactory::new(1024 * 32),
        );
        assert_eq!(
            reopened_dm.db_manager.gc_progress_from_db(),
            Some(*required_boundary_header_epochs(era_epoch_count).start())
        );
        assert_eq!(bundle.era_genesis_next_difficulty, U256::from(12));
        for epoch in required_boundary_header_epochs(era_epoch_count) {
            let all_hashes = reopened_dm
                .all_epoch_set_hashes_from_db(epoch)
                .expect("all_epoch_set_hashes_from_db must return Some");
            let (_, exec_hashes) = bundle
                .executed_epoch_sets
                .iter()
                .find(|(e, _)| *e == epoch)
                .unwrap();
            let (_, skip_hashes) = bundle
                .skipped_epoch_sets
                .iter()
                .find(|(e, _)| *e == epoch)
                .unwrap();
            assert_eq!(all_hashes.len(), exec_hashes.len() + skip_hashes.len());
            for h in exec_hashes.iter().chain(skip_hashes.iter()) {
                assert!(all_hashes.contains(h));
            }
        }
        // Re-exporting from the reopened imported node must succeed and yield
        // the exact same bundle digest.
        let reexported = EraCheckpointBundle::extract_from_data_manager(
            &reopened_dm,
            era_epoch_count,
            &test_pow_config(),
        )
        .expect("re-export after import must succeed");
        assert_eq!(reexported.bundle_hash(), bundle.bundle_hash());
        assert_eq!(reexported, bundle);
        assert!(bundle
            .skipped_epoch_sets
            .iter()
            .any(|(e, hs)| *e == era_epoch_count - 1 && !hs.is_empty()));

        // SynchronizationGraph must initialize directly on the reopened DB.
        let (sync_graph, consensus) =
            initialize_synchronization_graph_with_data_manager(
                reopened_dm,
                1,
                1,
                1,
                1,
                era_epoch_count,
                pow,
                VmFactory::new(1024 * 32),
            );
        assert_eq!(
            sync_graph.get_genesis_hash_and_height_in_current_era(),
            (bundle.era_pivot_hash, era_epoch_count)
        );
        assert_eq!(
            sync_graph
                .inner
                .read()
                .get_stable_hash_and_height_in_current_era(),
            (bundle.era_pivot_hash, era_epoch_count)
        );
        assert_eq!(
            consensus.expected_difficulty(&bundle.era_pivot_hash),
            bundle.era_genesis_next_difficulty
        );
        // Right after checkpoint import, stable == era genesis with no
        // execution commitment; both catch_up_completed and the direct
        // ancestry prerequisite (used by no-peer transition) must return false.
        assert!(!consensus.has_snapshot_sync_ancestry());
        assert!(!consensus.catch_up_completed(era_epoch_count));
        assert!(!consensus.catch_up_completed(era_epoch_count + 1));
        let needing_bodies = consensus.get_blocks_needing_bodies();
        let reward_epochs = required_era_reward_epochs(era_epoch_count);
        assert!(needing_bodies.contains(&bundle.era_pivot_hash));
        for (epoch, hashes) in &bundle.executed_epoch_sets {
            if !reward_epochs.contains(epoch) {
                continue;
            }
            for hash in hashes {
                assert!(needing_bodies.contains(hash));
            }
        }

        // Inserting the first child of the anchored era genesis must validate
        // difficulty cleanly without panicking on NULL parent.
        let (child_hash, mut child_block) = create_simple_block_impl(
            bundle.era_pivot_hash,
            vec![],
            era_epoch_count + 1,
            U256::from(100),
            bundle.era_genesis_next_difficulty,
            1,
            false,
        );
        let (insert_res, _) = sync_graph.insert_block_header(
            &mut child_block.block_header,
            false,
            false,
            true,
            true,
        );
        assert!(matches!(
            insert_res,
            crate::sync::synchronization_graph::BlockHeaderInsertionResult::NewValid
        ));
        let deadline =
            std::time::Instant::now() + std::time::Duration::from_secs(10);
        while sync_graph.is_consensus_worker_busy() {
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for consensus worker to process {child_hash:?}"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(consensus.best_epoch_number(), era_epoch_count + 1);
        assert_eq!(consensus.best_block_hash(), child_hash);
    }

    #[test]
    fn test_bundle_validation_rejects_invalid_inputs() {
        let era_epoch_count = 20_000;
        let (genesis, valid) = build_source_bundle(era_epoch_count);
        let valid_bundle_hash = valid.bundle_hash();
        let pow_conf = test_pow_config();
        assert!(valid
            .validate_and_verify(
                genesis,
                era_epoch_count,
                &pow_conf,
                valid_bundle_hash
            )
            .is_ok());

        // Zero trusted hash must be rejected.
        assert!(valid
            .validate_and_verify(
                genesis,
                era_epoch_count,
                &pow_conf,
                H256::zero()
            )
            .is_err());

        let mut bad_version = valid.clone();
        bad_version.version = CHECKPOINT_BUNDLE_VERSION + 1;
        assert!(bad_version
            .validate_and_verify(
                genesis,
                era_epoch_count,
                &pow_conf,
                bad_version.bundle_hash()
            )
            .is_err());

        assert!(valid
            .validate_and_verify(
                H256::from_low_u64_be(999),
                era_epoch_count,
                &pow_conf,
                valid_bundle_hash
            )
            .is_err());

        assert!(valid
            .validate_and_verify(
                genesis,
                era_epoch_count,
                &pow_conf,
                H256::from_low_u64_be(888)
            )
            .is_err());

        // Trusted bundle_hash rejects tampering with execution metadata,
        // epoch sets, and boundary headers even when era_pivot_hash matches.
        let mut tampered_start_block = valid.clone();
        tampered_start_block.era_genesis_start_block_number += 1;
        assert!(tampered_start_block
            .validate_and_verify(
                genesis,
                era_epoch_count,
                &pow_conf,
                valid_bundle_hash
            )
            .is_err());

        let mut tampered_epoch_set = valid.clone();
        tampered_epoch_set.executed_epoch_sets[0]
            .1
            .insert(0, tampered_epoch_set.boundary_headers[0].hash);
        assert!(tampered_epoch_set
            .validate_and_verify(
                genesis,
                era_epoch_count,
                &pow_conf,
                valid_bundle_hash
            )
            .is_err());

        let mut tampered_boundary_seq = valid.clone();
        tampered_boundary_seq.boundary_headers[0].local_info.seq_num += 1;
        assert!(tampered_boundary_seq
            .validate_and_verify(
                genesis,
                era_epoch_count,
                &pow_conf,
                valid_bundle_hash
            )
            .is_err());

        let mut tampered_rlp = valid.clone();
        tampered_rlp.era_genesis_header_rlp.push(0x01);
        assert!(tampered_rlp
            .validate_and_verify(
                genesis,
                era_epoch_count,
                &pow_conf,
                tampered_rlp.bundle_hash()
            )
            .is_err());

        let mut invalid_status = valid.clone();
        invalid_status.era_genesis_local_info.status =
            BlockStatus::Invalid.to_db_status();
        assert!(invalid_status
            .validate_and_verify(
                genesis,
                era_epoch_count,
                &pow_conf,
                invalid_status.bundle_hash()
            )
            .is_err());

        let mut dup_epoch = valid.clone();
        dup_epoch
            .executed_epoch_sets
            .push((era_epoch_count, vec![valid.era_pivot_hash]));
        assert!(dup_epoch
            .validate_and_verify(
                genesis,
                era_epoch_count,
                &pow_conf,
                dup_epoch.bundle_hash()
            )
            .is_err());

        let mut dup_boundary = valid.clone();
        let first = dup_boundary.boundary_headers[0].clone();
        dup_boundary.boundary_headers.push(first);
        assert!(dup_boundary
            .validate_and_verify(
                genesis,
                era_epoch_count,
                &pow_conf,
                dup_boundary.bundle_hash()
            )
            .is_err());

        let mut zero_pivot = valid.clone();
        zero_pivot.era_pivot_hash = H256::zero();
        assert!(zero_pivot
            .validate_and_verify(
                genesis,
                era_epoch_count,
                &pow_conf,
                zero_pivot.bundle_hash()
            )
            .is_err());

        let mut bad_boundary_seq = valid.clone();
        bad_boundary_seq.boundary_headers[0].local_info.seq_num =
            bad_boundary_seq.era_genesis_local_info.seq_num;
        assert!(bad_boundary_seq
            .validate_and_verify(
                genesis,
                era_epoch_count,
                &pow_conf,
                bad_boundary_seq.bundle_hash()
            )
            .is_err());

        let mut pivot_not_last = valid.clone();
        if let Some((_, hashes)) = pivot_not_last
            .executed_epoch_sets
            .iter_mut()
            .find(|(epoch, _)| *epoch == era_epoch_count)
        {
            hashes.push(H256::from_low_u64_be(0xabc));
        }
        assert!(pivot_not_last
            .validate_and_verify(
                genesis,
                era_epoch_count,
                &pow_conf,
                pivot_not_last.bundle_hash()
            )
            .is_err());

        let mut missing_boundary_epoch = valid.clone();
        missing_boundary_epoch.executed_epoch_sets.remove(0);
        assert!(missing_boundary_epoch
            .validate_and_verify(
                genesis,
                era_epoch_count,
                &pow_conf,
                missing_boundary_epoch.bundle_hash()
            )
            .is_err());

        let mut extra_epoch = valid.clone();
        extra_epoch
            .executed_epoch_sets
            .push((era_epoch_count + 1, vec![H256::from_low_u64_be(0xdef)]));
        assert!(extra_epoch
            .validate_and_verify(
                genesis,
                era_epoch_count,
                &pow_conf,
                extra_epoch.bundle_hash()
            )
            .is_err());

        let mut start_block_overflow = valid.clone();
        start_block_overflow.era_genesis_start_block_number = u64::MAX;
        if let Some((_, hashes)) = start_block_overflow
            .executed_epoch_sets
            .iter_mut()
            .find(|(epoch, _)| *epoch == era_epoch_count)
        {
            hashes.insert(0, H256::from_low_u64_be(0x1234));
        }
        assert!(start_block_overflow
            .validate_and_verify(
                genesis,
                era_epoch_count,
                &pow_conf,
                start_block_overflow.bundle_hash()
            )
            .is_err());

        let mut era_seq_overflow = valid.clone();
        era_seq_overflow.era_genesis_local_info.seq_num =
            MAX_IMPORTED_SEQ_NUM + 1;
        assert!(era_seq_overflow
            .validate_and_verify(
                genesis,
                era_epoch_count,
                &pow_conf,
                era_seq_overflow.bundle_hash()
            )
            .is_err());

        // Removing a boundary header referenced by executed_epoch_sets fails.
        let mut missing_exec_header = valid.clone();
        let reward_hash = missing_exec_header.executed_epoch_sets[0].1[0];
        missing_exec_header
            .boundary_headers
            .retain(|entry| entry.hash != reward_hash);
        assert!(missing_exec_header
            .validate_and_verify(
                genesis,
                era_epoch_count,
                &pow_conf,
                missing_exec_header.bundle_hash()
            )
            .is_err());

        // Breaking pivot parent_hash linkage in executed_epoch_sets fails.
        let mut broken_pivot_chain = valid.clone();
        let replacement_hash = broken_pivot_chain.boundary_headers[0].hash;
        broken_pivot_chain.executed_epoch_sets[0].1 = vec![replacement_hash];
        assert!(broken_pivot_chain
            .validate_and_verify(
                genesis,
                era_epoch_count,
                &pow_conf,
                broken_pivot_chain.bundle_hash()
            )
            .is_err());

        // Prepending the preceding epoch's pivot to era_epoch fails even when
        // the digest matches (cross-epoch uniqueness).
        let mut dup_across_epochs = valid.clone();
        let prev_pivot = dup_across_epochs
            .executed_epoch_sets
            .iter()
            .find(|(e, _)| *e == era_epoch_count - 1)
            .and_then(|(_, hs)| hs.last().copied())
            .expect("prev pivot exists");
        if let Some((_, hashes)) = dup_across_epochs
            .executed_epoch_sets
            .iter_mut()
            .find(|(e, _)| *e == era_epoch_count)
        {
            hashes.insert(0, prev_pivot);
        }
        assert!(dup_across_epochs
            .validate_and_verify(
                genesis,
                era_epoch_count,
                &pow_conf,
                dup_across_epochs.bundle_hash()
            )
            .is_err());

        // Zero next difficulty must be rejected.
        let mut zero_next_diff = valid.clone();
        zero_next_diff.era_genesis_next_difficulty = U256::zero();
        assert!(zero_next_diff
            .validate_and_verify(
                genesis,
                era_epoch_count,
                &pow_conf,
                zero_next_diff.bundle_hash()
            )
            .is_err());

        // Missing skipped epoch set must be rejected.
        let mut missing_skipped = valid.clone();
        missing_skipped.skipped_epoch_sets.remove(0);
        assert!(missing_skipped
            .validate_and_verify(
                genesis,
                era_epoch_count,
                &pow_conf,
                missing_skipped.bundle_hash()
            )
            .is_err());

        // Extra skipped epoch outside boundary window must be rejected.
        let mut extra_skipped = valid.clone();
        extra_skipped
            .skipped_epoch_sets
            .push((era_epoch_count + 1, vec![]));
        assert!(extra_skipped
            .validate_and_verify(
                genesis,
                era_epoch_count,
                &pow_conf,
                extra_skipped.bundle_hash()
            )
            .is_err());

        // Duplicate hash between executed_epoch_sets and skipped_epoch_sets
        // must be rejected.
        let mut dup_exec_skipped = valid;
        let exec_hash = dup_exec_skipped.executed_epoch_sets[0].1[0];
        dup_exec_skipped.skipped_epoch_sets[0].1.push(exec_hash);
        assert!(dup_exec_skipped
            .validate_and_verify(
                genesis,
                era_epoch_count,
                &pow_conf,
                dup_exec_skipped.bundle_hash()
            )
            .is_err());
    }

    #[test]
    fn test_extract_fails_when_boundary_window_incomplete() {
        primitives::block_header::CIP112_TRANSITION_HEIGHT
            .get_or_init(|| u64::MAX);
        let era_epoch_count = 20_000;

        // 1. Missing an epoch set inside required_boundary_header_epochs.
        let dir1 = TempDir::new();
        let dm1 = make_data_man(dir1.path());
        populate_source_db(&dm1, era_epoch_count);
        let missing_epoch =
            *required_boundary_header_epochs(era_epoch_count).start();
        dm1.db_manager
            .remove_all_epoch_set_hashes_from_db(missing_epoch);
        assert!(
            EraCheckpointBundle::extract_from_data_manager(
                &dm1,
                era_epoch_count,
                &test_pow_config(),
            )
            .is_err()
        );

        // 2. Missing a header referenced by an epoch in the boundary window.
        let dir2 = TempDir::new();
        let dm2 = make_data_man(dir2.path());
        populate_source_db(&dm2, era_epoch_count);
        let missing_header_hash = dm2
            .executed_epoch_set_hashes_from_db(missing_epoch)
            .expect("boundary epoch set exists")[0];
        dm2.remove_block_header(&missing_header_hash, true);
        assert!(
            EraCheckpointBundle::extract_from_data_manager(
                &dm2,
                era_epoch_count,
                &test_pow_config(),
            )
            .is_err()
        );
    }

    #[test]
    fn test_bundle_apply_is_idempotent_on_populated_db() {
        let era_epoch_count = 20_000;
        let (_genesis, bundle) = build_source_bundle(era_epoch_count);

        // Populated via terminals even without checkpoint hashes.
        let dir = TempDir::new();
        let dm = make_data_man(dir.path());
        dm.insert_terminals_to_db(vec![H256::from_low_u64_be(0x777)]);
        assert!(!is_fresh_for_checkpoint_sync(&dm));
        assert!(!bundle
            .apply_to_fresh_db(
                &dm,
                era_epoch_count,
                &test_pow_config(),
                bundle.bundle_hash(),
            )
            .expect("idempotent skip"));
        assert_eq!(
            dm.get_cur_consensus_era_genesis_hash(),
            dm.true_genesis.hash()
        );

        // SQLite backend does not support atomic cross-column batches and
        // must fail cleanly without touching the database.
        let sqlite_dir = TempDir::new();
        let (sqlite_dm, _) = initialize_data_manager(
            sqlite_dir.path().to_str().unwrap(),
            DbType::Sqlite,
            Arc::new(PowComputer::new(true)),
            VmFactory::new(1024 * 32),
        );
        let err = bundle
            .apply_to_fresh_db(
                &sqlite_dm,
                era_epoch_count,
                &test_pow_config(),
                bundle.bundle_hash(),
            )
            .expect_err("SQLite backend must be rejected");
        assert!(err.contains("RocksDB"), "unexpected error: {}", err);
        assert!(is_fresh_for_checkpoint_sync(&sqlite_dm));
    }

    #[test]
    fn test_bundle_hash_is_deterministic_across_local_seq_orders() {
        primitives::block_header::CIP112_TRANSITION_HEIGHT
            .get_or_init(|| u64::MAX);
        let era_epoch_count = 20_000;

        let dir1 = TempDir::new();
        let dm1 = make_data_man(dir1.path());
        let (_g1, era1, _s1) = populate_source_db(&dm1, era_epoch_count);

        let dir2 = TempDir::new();
        let dm2 = make_data_man(dir2.path());
        let (_g2, era2, _s2) = populate_source_db(&dm2, era_epoch_count);
        assert_eq!(era1, era2);

        // Rewrite local sequence numbers with a different insertion order and
        // larger offset on dm2.
        let era_info = dm2.local_block_info_by_hash(&era2).unwrap();
        dm2.insert_local_block_info(
            &era2,
            LocalBlockInfo::new(era_info.get_status(), 5_000, 9),
        );
        let boundary_start =
            *required_boundary_header_epochs(era_epoch_count).start();
        for epoch in required_boundary_header_epochs(era_epoch_count) {
            if epoch == era_epoch_count {
                continue;
            }
            for h in dm2.all_epoch_set_hashes_from_db(epoch).unwrap() {
                let info = dm2.local_block_info_by_hash(&h).unwrap();
                dm2.insert_local_block_info(
                    &h,
                    LocalBlockInfo::new(
                        info.get_status(),
                        4_000 - (epoch - boundary_start),
                        9,
                    ),
                );
            }
        }

        let pow_conf = test_pow_config();
        let b1 = EraCheckpointBundle::extract_from_data_manager(
            &dm1,
            era_epoch_count,
            &pow_conf,
        )
        .expect("extract b1");
        let b2 = EraCheckpointBundle::extract_from_data_manager(
            &dm2,
            era_epoch_count,
            &pow_conf,
        )
        .expect("extract b2");
        assert_eq!(b1.bundle_hash(), b2.bundle_hash());
        assert_eq!(b1, b2);
    }

    #[test]
    fn test_taller_non_pivot_block_in_epoch_is_accepted() {
        primitives::block_header::CIP112_TRANSITION_HEIGHT
            .get_or_init(|| u64::MAX);
        let era_epoch_count = 20_000;
        let dir = TempDir::new();
        let dm = make_data_man(dir.path());
        let (genesis, era_hash, _) = populate_source_db(&dm, era_epoch_count);

        let target_epoch = era_epoch_count - 2;
        let mut exec_set = dm
            .executed_epoch_set_hashes_from_db(target_epoch)
            .expect("exec set exists");
        let pivot_hash = *exec_set.last().unwrap();
        let pivot_parent = *dm.block_header_by_hash(&pivot_hash).unwrap().parent_hash();

        // A competing branch block referenced in target_epoch can have height >
        // target_epoch (and even > era_epoch_count).
        let (tall_hash, tall_block) = create_simple_block_impl(
            pivot_parent,
            vec![],
            era_epoch_count + 1,
            U256::from(5),
            U256::from(10),
            1,
            false,
        );
        dm.insert_block_header(
            tall_hash,
            Arc::new(tall_block.block_header.clone()),
            true,
        );
        dm.insert_local_block_info(
            &tall_hash,
            LocalBlockInfo::new(
                BlockStatus::Valid,
                DEFAULT_BOUNDARY_HEADER_WINDOW + 80,
                dm.get_instance_id(),
            ),
        );
        exec_set.insert(0, tall_hash);
        dm.insert_executed_epoch_set_hashes_to_db(target_epoch, &exec_set);

        let bundle = EraCheckpointBundle::extract_from_data_manager(
            &dm,
            era_epoch_count,
            &test_pow_config(),
        )
        .expect("taller non-pivot block must be accepted");
        assert!(bundle
            .validate_and_verify(
                genesis,
                era_epoch_count,
                &test_pow_config(),
                bundle.bundle_hash()
            )
            .is_ok());
        assert_eq!(bundle.era_pivot_hash, era_hash);
    }

    #[test]
    fn test_skipped_then_required_invalid_referee_is_rejected() {
        primitives::block_header::CIP112_TRANSITION_HEIGHT
            .get_or_init(|| u64::MAX);
        let era_epoch_count = 20_000;
        let dir = TempDir::new();
        let dm = make_data_man(dir.path());
        let (_genesis, era_hash, _) = populate_source_db(&dm, era_epoch_count);

        let skipped_epoch = era_epoch_count - 1;
        let skipped_hash = dm
            .skipped_epoch_set_hashes_from_db(skipped_epoch)
            .expect("skipped set exists")[0];
        // Mark the skipped block Invalid so it is discarded during the optional
        // skipped-epoch scan.
        dm.insert_local_block_info(
            &skipped_hash,
            LocalBlockInfo::new(
                BlockStatus::Invalid,
                50,
                dm.get_instance_id(),
            ),
        );

        // Rebuild era_pivot_hash referencing that Invalid skipped block as a
        // direct referee.
        let era_hdr = dm.block_header_by_hash(&era_hash).unwrap();
        let (new_era_hash, new_era_block) = create_simple_block_impl(
            *era_hdr.parent_hash(),
            vec![skipped_hash],
            era_epoch_count,
            U256::from(2),
            U256::from(10),
            (DEFAULT_BOUNDARY_HEADER_WINDOW + 2) as u32,
            false,
        );
        dm.insert_block_header(
            new_era_hash,
            Arc::new(new_era_block.block_header.clone()),
            true,
        );
        dm.insert_local_block_info(
            &new_era_hash,
            LocalBlockInfo::new(
                BlockStatus::Valid,
                DEFAULT_BOUNDARY_HEADER_WINDOW + 100,
                dm.get_instance_id(),
            ),
        );
        dm.insert_epoch_execution_context(
            new_era_hash,
            EpochExecutionContext {
                start_block_number: 42,
            },
            true,
        );
        dm.insert_executed_epoch_set_hashes_to_db(
            era_epoch_count,
            &vec![new_era_hash],
        );
        dm.target_difficulty_manager
            .set(new_era_hash, U256::from(12));
        dm.set_cur_consensus_era_genesis_hash(&new_era_hash, &new_era_hash);

        let err = EraCheckpointBundle::extract_from_data_manager(
            &dm,
            era_epoch_count,
            &test_pow_config(),
        )
        .expect_err("invalid direct referee must fail extraction");
        assert!(
            err.contains("required boundary header"),
            "unexpected error: {}",
            err
        );
    }

    #[test]
    fn test_validate_rejects_misaligned_pow_period_and_runs_bounds_before_hash() {
        primitives::block_header::CIP112_TRANSITION_HEIGHT
            .get_or_init(|| u64::MAX);

        // 0. Export rejects era_epoch_count < 2 * snapshot_epoch_count.
        let dir0 = TempDir::new();
        let dm0 = make_data_man(dir0.path());
        populate_source_db(&dm0, 1_000);
        let span_err = EraCheckpointBundle::extract_from_data_manager(
            &dm0,
            1_000,
            &test_pow_config(),
        )
        .expect_err("era_epoch_count < 2 * snapshot_epoch_count must fail");
        assert!(
            span_err.contains("snapshot_epoch_count"),
            "unexpected error: {}",
            span_err
        );

        // 1. Misaligned pre-CIP86 PoW period (5000) rejects era_epoch = 4000
        //    on both export and import, while post-CIP86 (250) accepts export.
        let dir1 = TempDir::new();
        let dm1 = make_data_man(dir1.path());
        let (genesis1, _, _) = populate_source_db(&dm1, 4_000);
        let pre_cip86 = ProofOfWorkConfig::new(
            false,
            false,
            "disable",
            None,
            String::new(),
            0,
            None,
            100,
            u64::MAX,
        );
        let export_err1 = EraCheckpointBundle::extract_from_data_manager(
            &dm1,
            4_000,
            &pre_cip86,
        )
        .expect_err("export must reject misaligned pre-CIP86 era_epoch=4000");
        assert!(
            export_err1.contains("PoW difficulty adjustment period"),
            "unexpected error: {}",
            export_err1
        );
        let b1 = EraCheckpointBundle::extract_from_data_manager(
            &dm1,
            4_000,
            &test_pow_config(),
        )
        .expect("extract 4000 under post-CIP86");
        let err1 = b1
            .validate_and_verify(genesis1, 4_000, &pre_cip86, b1.bundle_hash())
            .err()
            .expect("era_epoch=4000 not aligned to period 5000");
        assert!(
            err1.contains("PoW difficulty adjustment period"),
            "unexpected error: {}",
            err1
        );

        // 2. Misaligned post-CIP86 PoW period (250) rejects era_epoch = 4100
        //    on both export and import, while test_mode (period 20) extracts it.
        let dir2 = TempDir::new();
        let dm2 = make_data_man(dir2.path());
        let (genesis2, _, _) = populate_source_db(&dm2, 4_100);
        let post_cip86 = test_pow_config();
        let export_err2 = EraCheckpointBundle::extract_from_data_manager(
            &dm2,
            4_100,
            &post_cip86,
        )
        .expect_err("export must reject misaligned post-CIP86 era_epoch=4100");
        assert!(
            export_err2.contains("PoW difficulty adjustment period"),
            "unexpected error: {}",
            export_err2
        );
        let test_mode_pow = ProofOfWorkConfig::new(
            true,
            false,
            "disable",
            None,
            String::new(),
            0,
            None,
            100,
            0,
        );
        let b2 = EraCheckpointBundle::extract_from_data_manager(
            &dm2,
            4_100,
            &test_mode_pow,
        )
        .expect("extract 4100 under test_mode period 20");
        let err2 = b2
            .validate_and_verify(genesis2, 4_100, &post_cip86, b2.bundle_hash())
            .err()
            .expect("era_epoch=4100 not aligned to period 250");
        assert!(
            err2.contains("PoW difficulty adjustment period"),
            "unexpected error: {}",
            err2
        );

        // 3. Collection bounds must reject BEFORE computing/checking bundle_hash.
        let (genesis, mut oversized) = build_source_bundle(20_000);
        for i in 0..=MAX_EXECUTED_EPOCH_SETS {
            oversized.executed_epoch_sets.push((i as u64, vec![]));
        }
        let err3 = oversized
            .validate_and_verify(
                genesis,
                20_000,
                &test_pow_config(),
                H256::from_low_u64_be(0xdead),
            )
            .err()
            .expect("oversized executed_epoch_sets must fail bounds check");
        assert!(
            err3.contains("executed_epoch_sets count")
                && err3.contains("exceeds limit"),
            "expected bounds error before hash mismatch, got: {}",
            err3
        );
    }

    #[test]
    fn test_reexport_succeeds_when_optional_skipped_block_header_absent() {
        primitives::block_header::CIP112_TRANSITION_HEIGHT
            .get_or_init(|| u64::MAX);
        let era_epoch_count = 20_000;
        let src_dir = TempDir::new();
        let src_dm = make_data_man(src_dir.path());
        let (_genesis, _era_hash, _) =
            populate_source_db(&src_dm, era_epoch_count);

        let skipped_epoch = era_epoch_count - 1;
        let skipped_hash = src_dm
            .skipped_epoch_set_hashes_from_db(skipped_epoch)
            .expect("skipped set exists")[0];
        src_dm.insert_local_block_info(
            &skipped_hash,
            LocalBlockInfo::new(
                BlockStatus::Invalid,
                50,
                src_dm.get_instance_id(),
            ),
        );

        // Source exports bundle omitting the Invalid skipped block header
        // while keeping its hash in skipped_epoch_sets.
        let bundle = EraCheckpointBundle::extract_from_data_manager(
            &src_dm,
            era_epoch_count,
            &test_pow_config(),
        )
        .expect("source extract");
        assert!(!bundle
            .boundary_headers
            .iter()
            .any(|entry| entry.hash == skipped_hash));
        assert!(bundle
            .skipped_epoch_sets
            .iter()
            .any(|(e, hs)| *e == skipped_epoch && hs.contains(&skipped_hash)));

        let dst_dir = TempDir::new();
        let dst_dm = make_data_man(dst_dir.path());
        assert!(bundle
            .apply_to_fresh_db(
                &dst_dm,
                era_epoch_count,
                &test_pow_config(),
                bundle.bundle_hash(),
            )
            .expect("apply bundle to fresh db"));

        let reexported = EraCheckpointBundle::extract_from_data_manager(
            &dst_dm,
            era_epoch_count,
            &test_pow_config(),
        )
        .expect("re-export must tolerate absent optional skipped block");
        assert_eq!(reexported.bundle_hash(), bundle.bundle_hash());
        assert_eq!(reexported, bundle);
    }

    #[test]
    fn test_ordinary_node_with_full_ancestry_passes_catch_up_guard() {
        primitives::block_header::CIP112_TRANSITION_HEIGHT
            .get_or_init(|| u64::MAX);
        // Simulate an ordinary non-checkpoint node with era_epoch_count <
        // 2 * snapshot_epoch_count (e.g., 2000 < 4000) that retains headers
        // all the way back to true genesis.
        let era_epoch_count = 4;
        let dir = TempDir::new();
        let pow = Arc::new(PowComputer::new(true));
        let (dm, _genesis) = initialize_data_manager(
            dir.path().to_str().unwrap(),
            DbType::Rocksdb,
            pow.clone(),
            VmFactory::new(1024 * 32),
        );
        let mut parent = dm.true_genesis.hash();
        let mut era_hash = parent;
        let mut stable_hash = parent;
        for height in 1..=8u64 {
            let (h, blk) = create_simple_block_impl(
                parent,
                vec![],
                height,
                U256::from(1),
                U256::from(10),
                1,
                false,
            );
            dm.insert_block_header(h, Arc::new(blk.block_header), true);
            dm.insert_local_block_info(
                &h,
                LocalBlockInfo::new(
                    BlockStatus::Valid,
                    height,
                    dm.get_instance_id(),
                ),
            );
            dm.insert_executed_epoch_set_hashes_to_db(height, &vec![h]);
            dm.insert_skipped_epoch_set_hashes_to_db(height, &vec![]);
            if height == 4 {
                dm.insert_epoch_execution_context(
                    h,
                    EpochExecutionContext {
                        start_block_number: height,
                    },
                    true,
                );
                era_hash = h;
                stable_hash = h;
            }
            parent = h;
        }
        dm.set_cur_consensus_era_genesis_hash(&era_hash, &stable_hash);
        let (_sync_graph, consensus) =
            initialize_synchronization_graph_with_data_manager(
                dm,
                1,
                1,
                1,
                1,
                era_epoch_count,
                pow,
                VmFactory::new(1024 * 32),
            );
        assert!(consensus.has_snapshot_sync_ancestry());
        assert!(consensus.catch_up_completed(4));
    }

    #[test]
    fn test_multi_block_era_epoch_survives_pivot_extension_and_reopen() {
        primitives::block_header::CIP112_TRANSITION_HEIGHT
            .get_or_init(|| u64::MAX);
        let era_epoch_count = 20_000;
        let era_seq = DEFAULT_BOUNDARY_HEADER_WINDOW + 100;
        let src_dir = TempDir::new();
        let src_dm = make_data_man(src_dir.path());
        let (_genesis, era_hash, _) =
            populate_source_db(&src_dm, era_epoch_count);

        let era_parent = *src_dm
            .block_header_by_hash(&era_hash)
            .unwrap()
            .parent_hash();
        let (extra_exec_hash, extra_exec_block) = create_simple_block_impl(
            era_parent,
            vec![],
            era_epoch_count,
            U256::from(201),
            U256::from(10),
            (DEFAULT_BOUNDARY_HEADER_WINDOW + 2) as u32,
            false,
        );
        src_dm.insert_block_header(
            extra_exec_hash,
            Arc::new(extra_exec_block.block_header.clone()),
            true,
        );
        src_dm.insert_local_block_info(
            &extra_exec_hash,
            LocalBlockInfo::new(
                BlockStatus::Valid,
                era_seq - 1,
                src_dm.get_instance_id(),
            ),
        );

        let (extra_skip_hash, extra_skip_block) = create_simple_block_impl(
            era_parent,
            vec![],
            era_epoch_count,
            U256::from(202),
            U256::from(10),
            (DEFAULT_BOUNDARY_HEADER_WINDOW + 2) as u32,
            false,
        );
        src_dm.insert_block_header(
            extra_skip_hash,
            Arc::new(extra_skip_block.block_header.clone()),
            true,
        );
        src_dm.insert_local_block_info(
            &extra_skip_hash,
            LocalBlockInfo::new(
                BlockStatus::PartialInvalid,
                era_seq - 1,
                src_dm.get_instance_id(),
            ),
        );

        src_dm.insert_executed_epoch_set_hashes_to_db(
            era_epoch_count,
            &vec![extra_exec_hash, era_hash],
        );
        src_dm.insert_skipped_epoch_set_hashes_to_db(
            era_epoch_count,
            &vec![extra_skip_hash],
        );

        let bundle = EraCheckpointBundle::extract_from_data_manager(
            &src_dm,
            era_epoch_count,
            &test_pow_config(),
        )
        .expect("extract multi-block era bundle");
        let bundle_hash = bundle.bundle_hash();

        // PoS pivot decision lookback heights must be covered by the widened window.
        for pos_height in [19_920u64, 19_860u64] {
            let (_, exec_hashes) = bundle
                .executed_epoch_sets
                .iter()
                .find(|(e, _)| *e == pos_height)
                .unwrap_or_else(|| {
                    panic!("missing executed_epoch_set for {pos_height}")
                });
            let pivot = exec_hashes
                .last()
                .expect("non-empty executed epoch set for PoS height");
            assert!(
                bundle.boundary_headers.iter().any(|entry| entry.hash == *pivot),
                "missing boundary header for PoS height {pos_height}"
            );
        }

        let target_dir = TempDir::new();
        let pow = Arc::new(PowComputer::new(true));
        let (target_dm, _genesis) = initialize_data_manager(
            target_dir.path().to_str().unwrap(),
            DbType::Rocksdb,
            pow.clone(),
            VmFactory::new(1024 * 32),
        );
        assert!(bundle
            .apply_to_fresh_db(
                &target_dm,
                era_epoch_count,
                &test_pow_config(),
                bundle_hash,
            )
            .expect("apply multi-block era bundle"));

        for pos_height in [19_920u64, 19_860u64] {
            let exec_hashes = target_dm
                .executed_epoch_set_hashes_from_db(pos_height)
                .expect("PoS executed_epoch_set in db");
            let pivot = exec_hashes.last().expect("non-empty PoS exec set");
            assert!(target_dm.block_header_by_hash(pivot).is_some());
            assert!(target_dm.local_block_info_by_hash(pivot).is_some());
        }

        let (sync_graph, consensus) =
            initialize_synchronization_graph_with_data_manager(
                target_dm.clone(),
                1,
                1,
                1,
                1,
                era_epoch_count,
                pow.clone(),
                VmFactory::new(1024 * 32),
            );

        // Extend pivot_chain by 6 blocks so pivot_chain.len() passes
        // EPOCH_SET_PERSISTENCE_DELAY (5) and hits start_pivot_index == 0.
        let mut parent = bundle.era_pivot_hash;
        for step in 1..=6u64 {
            let difficulty = consensus.expected_difficulty(&parent);
            let (child_hash, mut child_block) = create_simple_block_impl(
                parent,
                vec![],
                era_epoch_count + step,
                U256::from(200 + step),
                difficulty,
                (DEFAULT_BOUNDARY_HEADER_WINDOW + 10 + step) as u32,
                false,
            );
            let (insert_res, _) = sync_graph.insert_block_header(
                &mut child_block.block_header,
                false,
                false,
                true,
                true,
            );
            assert!(matches!(
                insert_res,
                crate::sync::synchronization_graph::BlockHeaderInsertionResult::NewValid
            ));
            let deadline =
                std::time::Instant::now() + std::time::Duration::from_secs(10);
            while sync_graph.is_consensus_worker_busy() {
                assert!(
                    std::time::Instant::now() < deadline,
                    "timed out waiting for consensus worker on step {step}"
                );
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            parent = child_hash;
        }

        assert_eq!(consensus.best_epoch_number(), era_epoch_count + 6);
        assert_eq!(
            target_dm.executed_epoch_set_hashes_from_db(era_epoch_count),
            Some(vec![extra_exec_hash, era_hash])
        );
        assert_eq!(
            target_dm.skipped_epoch_set_hashes_from_db(era_epoch_count),
            Some(vec![extra_skip_hash])
        );

        let reexported = EraCheckpointBundle::extract_from_data_manager(
            &target_dm,
            era_epoch_count,
            &test_pow_config(),
        )
        .expect("re-export after 6 pivot extensions must succeed");
        assert_eq!(reexported.bundle_hash(), bundle_hash);
        assert_eq!(reexported, bundle);

        drop((sync_graph, consensus, target_dm));
        let (reopened_dm, _genesis) = initialize_data_manager(
            target_dir.path().to_str().unwrap(),
            DbType::Rocksdb,
            pow.clone(),
            VmFactory::new(1024 * 32),
        );
        let (_reopened_sync, reopened_consensus) =
            initialize_synchronization_graph_with_data_manager(
                reopened_dm,
                1,
                1,
                1,
                1,
                era_epoch_count,
                pow,
                VmFactory::new(1024 * 32),
            );
        assert_eq!(
            reopened_consensus.inner.read().get_cur_era_genesis_height(),
            era_epoch_count
        );
    }
}
