// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::block_data_manager::{
    BlockDataManager, BlockStatus, EpochExecutionContext, LocalBlockInfo,
};
use cfx_parameters::consensus_internal::REWARD_EPOCH_COUNT;
use cfx_types::H256;
use malloc_size_of_derive::MallocSizeOf as DeriveMallocSizeOf;
use primitives::BlockHeader;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashSet},
    sync::Arc,
};

pub const CHECKPOINT_BUNDLE_VERSION: u32 = 1;
pub const DEFAULT_BOUNDARY_HEADER_WINDOW: u64 = 64;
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

fn required_era_reward_epochs(era_epoch: u64) -> std::ops::RangeInclusive<u64> {
    let start = if era_epoch >= REWARD_EPOCH_COUNT {
        era_epoch - REWARD_EPOCH_COUNT + 1
    } else {
        1
    };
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
        Ok(())
    }

    /// Anchor a fresh database to this checkpoint. Returns `Ok(true)` if the
    /// checkpoint was applied, or `Ok(false)` if the DB already has an anchored
    /// checkpoint (idempotent safety guard).
    pub fn apply_to_fresh_db(
        &self, data_man: &BlockDataManager, era_epoch_count: u64,
    ) -> Result<bool, String> {
        self.validate(era_epoch_count)?;

        if data_man.db_manager.checkpoint_hashes_from_db().is_some()
            || data_man.get_cur_consensus_era_genesis_hash()
                != data_man.true_genesis.hash()
        {
            return Ok(false);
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
    pub stable_epoch: u64,
    pub stable_hash: H256,
    pub stable_state_root: Option<H256>,
}

impl CheckpointStatus {
    pub fn from_data_manager(
        data_man: &BlockDataManager, era_epoch_count: u64,
    ) -> Self {
        let true_genesis_hash = data_man.true_genesis.hash();
        let (era_pivot_hash, stable_hash) =
            read_atomic_checkpoint_hashes(data_man);
        let era_epoch = data_man
            .block_header_by_hash(&era_pivot_hash)
            .map(|h| h.height())
            .unwrap_or(0);
        let stable_epoch = data_man
            .block_header_by_hash(&stable_hash)
            .map(|h| h.height())
            .unwrap_or(0);
        let stable_state_root = data_man
            .get_epoch_execution_commitment_with_db(&stable_hash)
            .map(|c| {
                c.state_root_with_aux_info
                    .state_root
                    .compute_state_root_hash()
            });
        let ready = era_epoch_count > 0
            && era_pivot_hash != true_genesis_hash
            && era_epoch > 0
            && era_epoch % era_epoch_count == 0
            && stable_epoch >= era_epoch;
        Self {
            version: CHECKPOINT_BUNDLE_VERSION,
            ready,
            true_genesis_hash,
            era_epoch_count,
            era_epoch,
            era_pivot_hash,
            stable_epoch,
            stable_hash,
            stable_state_root,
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
    pub stable_epoch: u64,
    pub stable_hash: H256,
    pub trusted_blame_block: Option<H256>,
    #[serde(with = "hex_bytes")]
    pub era_genesis_header_rlp: Vec<u8>,
    pub era_genesis_local_info: CheckpointLocalBlockInfo,
    pub era_genesis_start_block_number: u64,
    #[serde(with = "hex_bytes")]
    pub stable_header_rlp: Vec<u8>,
    pub stable_local_info: CheckpointLocalBlockInfo,
    pub stable_state_root: Option<H256>,
    pub executed_epoch_sets: Vec<(u64, Vec<H256>)>,
    pub boundary_headers: Vec<CheckpointBoundaryHeader>,
}

/// Decoded and structurally verified contents of an [`EraCheckpointBundle`],
/// ready to be written into a fresh DB.
pub struct VerifiedCheckpointBundle {
    pub era_genesis_header: BlockHeader,
    pub era_genesis_local_info: LocalBlockInfo,
    pub stable_header: BlockHeader,
    pub stable_local_info: LocalBlockInfo,
    pub boundary_headers: Vec<(H256, BlockHeader, LocalBlockInfo)>,
}

impl EraCheckpointBundle {
    /// Extract the current era checkpoint bundle from a synced node's database.
    pub fn extract_from_data_manager(
        data_man: &BlockDataManager, era_epoch_count: u64,
        trusted_blame_block: Option<H256>,
    ) -> Result<Self, String> {
        if era_epoch_count == 0 {
            return Err("era_epoch_count must be > 0".into());
        }
        let true_genesis_hash = data_man.true_genesis.hash();
        let (era_pivot_hash, stable_hash) =
            read_atomic_checkpoint_hashes(data_man);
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

        let stable_header =
            data_man.block_header_by_hash(&stable_hash).ok_or_else(|| {
                format!("missing stable block header {:?}", stable_hash)
            })?;
        let stable_epoch = stable_header.height();
        if stable_epoch < era_epoch {
            return Err(format!(
                "stable_epoch ({}) must be >= era_epoch ({})",
                stable_epoch, era_epoch
            ));
        }
        let stable_local_info = data_man
            .local_block_info_by_hash(&stable_hash)
            .ok_or_else(|| {
                format!("missing stable local_block_info {:?}", stable_hash)
            })?;
        if stable_local_info.get_status() == BlockStatus::Invalid {
            return Err("stable local_info status cannot be Invalid".into());
        }
        if stable_local_info.get_seq_num() > MAX_IMPORTED_SEQ_NUM {
            return Err(format!(
                "stable seq_num {} exceeds limit {}",
                stable_local_info.get_seq_num(),
                MAX_IMPORTED_SEQ_NUM
            ));
        }
        if stable_hash != era_pivot_hash
            && stable_local_info.get_seq_num()
                <= era_genesis_local_info.get_seq_num()
        {
            return Err(format!(
                "stable seq_num ({}) must be > era_genesis seq_num ({}) for distinct stable_hash",
                stable_local_info.get_seq_num(),
                era_genesis_local_info.get_seq_num()
            ));
        }

        let stable_state_root = data_man
            .get_epoch_execution_commitment_with_db(&stable_hash)
            .map(|c| {
                c.state_root_with_aux_info
                    .state_root
                    .compute_state_root_hash()
            });

        // Collect the complete reward window ending at era_epoch so
        // `ConsensusGraph::get_blocks_needing_bodies()` can read every epoch
        // without missing sets.
        let required_epochs = required_era_reward_epochs(era_epoch);
        let mut epoch_sets_map: BTreeMap<u64, Vec<H256>> = BTreeMap::new();
        for epoch in required_epochs {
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
            let mut seen_in_epoch = HashSet::new();
            for h in &hashes {
                if !seen_in_epoch.insert(*h) {
                    return Err(format!(
                        "duplicate hash {:?} in executed epoch set for epoch {}",
                        h, epoch
                    ));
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
        }
        if epoch_sets_map.len() > MAX_EXECUTED_EPOCH_SETS {
            return Err(format!(
                "executed_epoch_sets count {} exceeds limit {}",
                epoch_sets_map.len(),
                MAX_EXECUTED_EPOCH_SETS
            ));
        }
        let executed_epoch_sets: Vec<(u64, Vec<H256>)> =
            epoch_sets_map.into_iter().collect();

        // Collect pre-checkpoint boundary headers so references across the era
        // boundary can be resolved as graph-ready from DB.
        let boundary_start =
            era_epoch.saturating_sub(DEFAULT_BOUNDARY_HEADER_WINDOW);
        let mut seen_hashes = HashSet::new();
        seen_hashes.insert(true_genesis_hash);
        seen_hashes.insert(era_pivot_hash);
        seen_hashes.insert(stable_hash);
        let era_seq_num = era_genesis_local_info.get_seq_num();
        let mut boundary_headers = Vec::new();
        'outer: for epoch in boundary_start..=era_epoch {
            let hashes = data_man
                .all_epoch_set_hashes_from_db(epoch)
                .or_else(|| data_man.executed_epoch_set_hashes_from_db(epoch));
            let Some(hashes) = hashes else {
                continue;
            };
            for hash in hashes {
                if boundary_headers.len() >= MAX_BOUNDARY_HEADERS {
                    break 'outer;
                }
                if !seen_hashes.insert(hash) {
                    continue;
                }
                let (Some(header), Some(local_info)) = (
                    data_man.block_header_by_hash(&hash),
                    data_man.local_block_info_by_hash(&hash),
                ) else {
                    continue;
                };
                if local_info.get_status() == BlockStatus::Invalid
                    || local_info.get_seq_num() >= era_seq_num
                    || header.height() > era_epoch
                {
                    continue;
                }
                let header_rlp = rlp::encode(header.as_ref()).to_vec();
                if header_rlp.len() > MAX_HEADER_RLP_BYTES {
                    continue;
                }
                boundary_headers.push(CheckpointBoundaryHeader {
                    hash,
                    header_rlp,
                    local_info: CheckpointLocalBlockInfo::from(local_info),
                });
            }
        }

        Ok(Self {
            version: CHECKPOINT_BUNDLE_VERSION,
            true_genesis_hash,
            era_epoch_count,
            era_epoch,
            era_pivot_hash,
            stable_epoch,
            stable_hash,
            trusted_blame_block,
            era_genesis_header_rlp: rlp::encode(era_genesis_header.as_ref())
                .to_vec(),
            era_genesis_local_info: CheckpointLocalBlockInfo::from(
                era_genesis_local_info,
            ),
            era_genesis_start_block_number,
            stable_header_rlp: rlp::encode(stable_header.as_ref()).to_vec(),
            stable_local_info: CheckpointLocalBlockInfo::from(
                stable_local_info,
            ),
            stable_state_root,
            executed_epoch_sets,
            boundary_headers,
        })
    }

    /// Validate metadata, bounds, headers, hashes, epoch sets, and optional
    /// trusted pivot hash before touching the database.
    pub fn validate_and_verify(
        &self, expected_true_genesis: H256, expected_era_epoch_count: u64,
        expected_trusted_hash: Option<H256>,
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
        if self.stable_epoch < self.era_epoch {
            return Err(format!(
                "stable_epoch ({}) must be >= era_epoch ({})",
                self.stable_epoch, self.era_epoch
            ));
        }
        if self.era_pivot_hash.is_zero() || self.stable_hash.is_zero() {
            return Err(
                "era_pivot_hash and stable_hash must be non-zero".into(),
            );
        }
        if self.era_pivot_hash == expected_true_genesis
            || self.stable_hash == expected_true_genesis
        {
            return Err(
                "era_pivot_hash and stable_hash must not equal true_genesis_hash"
                    .into(),
            );
        }
        if (self.stable_epoch == self.era_epoch)
            != (self.stable_hash == self.era_pivot_hash)
        {
            return Err(format!(
                "stable_epoch ({}) / stable_hash ({:?}) inconsistent with era_epoch ({}) / era_pivot_hash ({:?})",
                self.stable_epoch,
                self.stable_hash,
                self.era_epoch,
                self.era_pivot_hash
            ));
        }
        if let Some(trusted) = expected_trusted_hash {
            if trusted != self.era_pivot_hash {
                return Err(format!(
                    "checkpoint trusted hash mismatch: expected {:?}, got {:?}",
                    trusted, self.era_pivot_hash
                ));
            }
        }

        if self.era_genesis_header_rlp.len() > MAX_HEADER_RLP_BYTES {
            return Err(format!(
                "era_genesis_header_rlp exceeds limit ({} > {})",
                self.era_genesis_header_rlp.len(),
                MAX_HEADER_RLP_BYTES
            ));
        }
        if self.stable_header_rlp.len() > MAX_HEADER_RLP_BYTES {
            return Err(format!(
                "stable_header_rlp exceeds limit ({} > {})",
                self.stable_header_rlp.len(),
                MAX_HEADER_RLP_BYTES
            ));
        }
        if self.stable_hash == self.era_pivot_hash
            && self.stable_header_rlp != self.era_genesis_header_rlp
        {
            return Err(
                "stable_header_rlp must match era_genesis_header_rlp when stable_hash == era_pivot_hash"
                    .into(),
            );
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

        let mut stable_header: BlockHeader =
            rlp::decode(&self.stable_header_rlp).map_err(|e| {
                format!("failed to decode stable_header_rlp: {}", e)
            })?;
        stable_header.compute_hash();
        if stable_header.hash() != self.stable_hash {
            return Err(format!(
                "stable header hash mismatch: expected {:?}, computed {:?}",
                self.stable_hash,
                stable_header.hash()
            ));
        }
        if stable_header.height() != self.stable_epoch {
            return Err(format!(
                "stable header height mismatch: expected {}, got {}",
                self.stable_epoch,
                stable_header.height()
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
        let stable_local_info =
            self.stable_local_info.try_into_local_block_info(Some(0))?;
        if stable_local_info.get_status() == BlockStatus::Invalid {
            return Err("stable local_info status cannot be Invalid".into());
        }
        if stable_local_info.get_seq_num() > MAX_IMPORTED_SEQ_NUM {
            return Err(format!(
                "stable seq_num {} exceeds limit {}",
                stable_local_info.get_seq_num(),
                MAX_IMPORTED_SEQ_NUM
            ));
        }
        if self.stable_hash != self.era_pivot_hash
            && stable_local_info.get_seq_num()
                <= era_genesis_local_info.get_seq_num()
        {
            return Err(format!(
                "stable seq_num ({}) must be > era_genesis seq_num ({}) for distinct stable_hash",
                stable_local_info.get_seq_num(),
                era_genesis_local_info.get_seq_num()
            ));
        }

        if self.executed_epoch_sets.len() > MAX_EXECUTED_EPOCH_SETS {
            return Err(format!(
                "executed_epoch_sets count {} exceeds limit {}",
                self.executed_epoch_sets.len(),
                MAX_EXECUTED_EPOCH_SETS
            ));
        }
        let required_epochs = required_era_reward_epochs(self.era_epoch);
        let mut seen_epochs = HashSet::new();
        for (epoch, hashes) in &self.executed_epoch_sets {
            if !required_epochs.contains(epoch) {
                return Err(format!(
                    "unexpected epoch {} in executed_epoch_sets (expected {}..={})",
                    epoch,
                    required_epochs.start(),
                    required_epochs.end()
                ));
            }
            if !seen_epochs.insert(*epoch) {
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
            if hashes.len() > MAX_EPOCH_SET_HASHES {
                return Err(format!(
                    "executed_epoch_sets entry for epoch {} has {} hashes (limit {})",
                    epoch,
                    hashes.len(),
                    MAX_EPOCH_SET_HASHES
                ));
            }
            let mut seen_in_epoch = HashSet::new();
            for h in hashes {
                if !seen_in_epoch.insert(*h) {
                    return Err(format!(
                        "duplicate hash {:?} in executed_epoch_sets for epoch {}",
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
        for epoch in required_epochs {
            if !seen_epochs.contains(&epoch) {
                return Err(format!(
                    "executed_epoch_sets missing required epoch {}",
                    epoch
                ));
            }
        }

        if self.boundary_headers.len() > MAX_BOUNDARY_HEADERS {
            return Err(format!(
                "boundary_headers count {} exceeds limit {}",
                self.boundary_headers.len(),
                MAX_BOUNDARY_HEADERS
            ));
        }
        let era_seq_num = era_genesis_local_info.get_seq_num();
        let mut seen_boundary = HashSet::new();
        let mut boundary_headers =
            Vec::with_capacity(self.boundary_headers.len());
        for entry in &self.boundary_headers {
            if entry.hash == expected_true_genesis
                || entry.hash == self.era_pivot_hash
                || entry.hash == self.stable_hash
            {
                return Err(format!(
                    "boundary header {:?} duplicates genesis, era pivot, or stable hash",
                    entry.hash
                ));
            }
            if !seen_boundary.insert(entry.hash) {
                return Err(format!(
                    "duplicate boundary header hash {:?}",
                    entry.hash
                ));
            }
            if entry.header_rlp.len() > MAX_HEADER_RLP_BYTES {
                return Err(format!(
                    "boundary header {:?} RLP exceeds limit ({} > {})",
                    entry.hash,
                    entry.header_rlp.len(),
                    MAX_HEADER_RLP_BYTES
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
            if header.height() > self.era_epoch {
                return Err(format!(
                    "boundary header {:?} height {} exceeds era_epoch {}",
                    entry.hash,
                    header.height(),
                    self.era_epoch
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
            boundary_headers.push((entry.hash, header, local_info));
        }

        Ok(VerifiedCheckpointBundle {
            era_genesis_header,
            era_genesis_local_info,
            stable_header,
            stable_local_info,
            boundary_headers,
        })
    }

    /// Verify and apply this bundle to a fresh database, committing checkpoint
    /// hashes last. Returns `Ok(true)` if applied, or `Ok(false)` if the DB is
    /// already anchored or contains terminals (idempotent restart).
    ///
    /// NOTE: Intentionally does NOT write an `EpochExecutionCommitment` for
    /// `stable_hash` so `CatchUpCheckpointPhase` still fetches the state
    /// snapshot from peers.
    pub fn apply_to_fresh_db(
        &self, data_man: &BlockDataManager, era_epoch_count: u64,
        expected_trusted_hash: Option<H256>,
    ) -> Result<bool, String> {
        if !is_fresh_for_checkpoint_sync(data_man) {
            return Ok(false);
        }

        let verified = self.validate_and_verify(
            data_man.true_genesis.hash(),
            era_epoch_count,
            expected_trusted_hash,
        )?;

        let current_instance_id = data_man.get_instance_id();
        let foreign_id = foreign_instance_id(current_instance_id);

        // 1. Pre-checkpoint boundary headers (stamped with a foreign
        //    instance_id distinct from this node's instance so fresh DBs with
        //    instance_id == 0 do not treat them as locally inserted).
        for (hash, header, local_info) in verified.boundary_headers {
            let boundary_local_info = LocalBlockInfo::new(
                local_info.get_status(),
                local_info.get_seq_num(),
                foreign_id,
            );
            data_man.insert_block_header(hash, Arc::new(header), true);
            data_man.insert_local_block_info(&hash, boundary_local_info);
        }

        // 2. Era genesis header and local info (stamped with current instance).
        let era_local_info = LocalBlockInfo::new(
            verified.era_genesis_local_info.get_status(),
            verified.era_genesis_local_info.get_seq_num(),
            current_instance_id,
        );
        data_man.insert_block_header(
            self.era_pivot_hash,
            Arc::new(verified.era_genesis_header),
            true,
        );
        data_man.insert_local_block_info(&self.era_pivot_hash, era_local_info);

        // 3. Era genesis execution context.
        data_man.insert_epoch_execution_context(
            self.era_pivot_hash,
            EpochExecutionContext {
                start_block_number: self.era_genesis_start_block_number,
            },
            true,
        );

        // 4. Executed epoch sets (complete reward window ending at era_epoch).
        for (epoch, hashes) in &self.executed_epoch_sets {
            data_man.insert_executed_epoch_set_hashes_to_db(*epoch, hashes);
        }

        // 5. Commit checkpoint hashes last, anchoring both era genesis and
        //    stable hash to the pinned era_pivot_hash so any distinct
        //    unverified stable_hash is deferred until header sync establishes
        //    the verified chain.
        data_man.set_cur_consensus_era_genesis_hash(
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

    fn make_data_man(dir: &std::path::Path) -> Arc<BlockDataManager> {
        initialize_data_manager(
            dir.to_str().unwrap(),
            DbType::Rocksdb,
            Arc::new(PowComputer::new(true)),
            VmFactory::new(1024 * 32),
        )
        .0
    }

    fn build_source_bundle(era_epoch_count: u64) -> (H256, EraCheckpointBundle) {
        primitives::block_header::CIP112_TRANSITION_HEIGHT
            .get_or_init(|| u64::MAX);
        let dir = TempDir::new();
        let data_man = make_data_man(dir.path());
        let genesis_hash = data_man.true_genesis.hash();

        let reward_epochs = required_era_reward_epochs(era_epoch_count);
        let reward_start = *reward_epochs.start();
        let mut parent = genesis_hash;
        for epoch in reward_epochs {
            if epoch == era_epoch_count {
                break;
            }
            let offset = epoch - reward_start;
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
            parent = hash;
        }

        let (era_hash, era_block) = create_simple_block_impl(
            parent,
            vec![],
            era_epoch_count,
            U256::from(2),
            U256::from(10),
            (REWARD_EPOCH_COUNT + 1) as u32,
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
                30,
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

        let (stable_hash, stable_block) = create_simple_block_impl(
            era_hash,
            vec![],
            era_epoch_count + 5,
            U256::from(3),
            U256::from(10),
            (REWARD_EPOCH_COUNT + 2) as u32,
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
                35,
                data_man.get_instance_id(),
            ),
        );

        data_man.set_cur_consensus_era_genesis_hash(&era_hash, &stable_hash);

        let status =
            CheckpointStatus::from_data_manager(&data_man, era_epoch_count);
        assert!(status.ready);
        assert_eq!(status.era_epoch, era_epoch_count);
        assert_eq!(status.stable_epoch, era_epoch_count + 5);

        let bundle = EraCheckpointBundle::extract_from_data_manager(
            &data_man,
            era_epoch_count,
            None,
        )
        .expect("extract bundle");
        (genesis_hash, bundle)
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
            ..valid
        };
        assert!(zero_stable.validate(20_000).is_err());
    }

    #[test]
    fn test_era_checkpoint_apply_and_idempotency() {
        let dir = TempDir::new();
        let data_man = make_data_man(dir.path());
        let ckpt1 = EraCheckpointConfig {
            era_epoch: 40_000,
            era_pivot_hash: H256::from_low_u64_be(0x1111),
            stable_hash: H256::from_low_u64_be(0x2222),
            trusted_blame_block: None,
        };
        assert!(ckpt1.apply_to_fresh_db(&data_man, 20_000).unwrap());
        assert_eq!(
            data_man.get_cur_consensus_era_genesis_hash(),
            ckpt1.era_pivot_hash
        );
        assert_eq!(
            data_man.get_cur_consensus_era_stable_hash(),
            ckpt1.stable_hash
        );

        // Must not overwrite an already anchored database.
        let ckpt2 = EraCheckpointConfig {
            era_epoch: 60_000,
            era_pivot_hash: H256::from_low_u64_be(0x3333),
            stable_hash: H256::from_low_u64_be(0x4444),
            trusted_blame_block: None,
        };
        assert!(!ckpt2.apply_to_fresh_db(&data_man, 20_000).unwrap());
        assert_eq!(
            data_man.get_cur_consensus_era_genesis_hash(),
            ckpt1.era_pivot_hash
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
                Some(bundle.era_pivot_hash),
            )
            .expect("apply bundle");
        assert!(applied);
        assert!(!is_fresh_for_checkpoint_sync(&target_dm));
        assert_eq!(
            target_dm.get_cur_consensus_era_genesis_hash(),
            bundle.era_pivot_hash
        );
        // Distinct stable_hash is deferred until header sync establishes it.
        assert_eq!(
            target_dm.get_cur_consensus_era_stable_hash(),
            bundle.era_pivot_hash
        );
        assert!(target_dm.block_header_by_hash(&bundle.stable_hash).is_none());
        let current_instance_id = target_dm.get_instance_id();
        for entry in &bundle.boundary_headers {
            let info = target_dm
                .local_block_info_by_hash(&entry.hash)
                .expect("boundary local info inserted");
            assert_ne!(info.get_instance_id(), current_instance_id);
        }
        // Must not fabricate an execution commitment for stable block so state
        // sync still downloads the snapshot from peers.
        assert!(target_dm
            .load_epoch_execution_commitment_from_db(&bundle.stable_hash)
            .is_none());

        // SynchronizationGraph must initialize directly on the bootstrapped DB.
        let (sync_graph, consensus) =
            initialize_synchronization_graph_with_data_manager(
                target_dm,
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
        let needing_bodies = consensus.get_blocks_needing_bodies();
        assert!(needing_bodies.contains(&bundle.era_pivot_hash));
        for (_epoch, hashes) in &bundle.executed_epoch_sets {
            for hash in hashes {
                assert!(needing_bodies.contains(hash));
            }
        }
    }

    #[test]
    fn test_bundle_validation_rejects_invalid_inputs() {
        let era_epoch_count = 20_000;
        let (genesis, valid) = build_source_bundle(era_epoch_count);
        assert!(valid
            .validate_and_verify(
                genesis,
                era_epoch_count,
                Some(valid.era_pivot_hash)
            )
            .is_ok());

        let mut bad_version = valid.clone();
        bad_version.version = CHECKPOINT_BUNDLE_VERSION + 1;
        assert!(bad_version
            .validate_and_verify(genesis, era_epoch_count, None)
            .is_err());

        assert!(valid
            .validate_and_verify(
                H256::from_low_u64_be(999),
                era_epoch_count,
                None
            )
            .is_err());

        assert!(valid
            .validate_and_verify(
                genesis,
                era_epoch_count,
                Some(H256::from_low_u64_be(888))
            )
            .is_err());

        let mut tampered_rlp = valid.clone();
        tampered_rlp.era_genesis_header_rlp.push(0x01);
        assert!(tampered_rlp
            .validate_and_verify(genesis, era_epoch_count, None)
            .is_err());

        let mut invalid_status = valid.clone();
        invalid_status.era_genesis_local_info.status =
            BlockStatus::Invalid.to_db_status();
        assert!(invalid_status
            .validate_and_verify(genesis, era_epoch_count, None)
            .is_err());

        let mut dup_epoch = valid.clone();
        dup_epoch
            .executed_epoch_sets
            .push((era_epoch_count, vec![valid.era_pivot_hash]));
        assert!(dup_epoch
            .validate_and_verify(genesis, era_epoch_count, None)
            .is_err());

        let mut dup_boundary = valid.clone();
        let first = dup_boundary.boundary_headers[0].clone();
        dup_boundary.boundary_headers.push(first);
        assert!(dup_boundary
            .validate_and_verify(genesis, era_epoch_count, None)
            .is_err());

        let mut zero_pivot = valid.clone();
        zero_pivot.era_pivot_hash = H256::zero();
        assert!(zero_pivot
            .validate_and_verify(genesis, era_epoch_count, None)
            .is_err());

        let mut mismatched_stable = valid.clone();
        mismatched_stable.stable_epoch = mismatched_stable.era_epoch;
        assert!(mismatched_stable
            .validate_and_verify(genesis, era_epoch_count, None)
            .is_err());

        let mut bad_boundary_seq = valid.clone();
        bad_boundary_seq.boundary_headers[0].local_info.seq_num =
            bad_boundary_seq.era_genesis_local_info.seq_num;
        assert!(bad_boundary_seq
            .validate_and_verify(genesis, era_epoch_count, None)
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
            .validate_and_verify(genesis, era_epoch_count, None)
            .is_err());

        let mut missing_reward_epoch = valid.clone();
        missing_reward_epoch.executed_epoch_sets.remove(0);
        assert!(missing_reward_epoch
            .validate_and_verify(genesis, era_epoch_count, None)
            .is_err());

        let mut extra_epoch = valid.clone();
        extra_epoch
            .executed_epoch_sets
            .push((era_epoch_count + 1, vec![H256::from_low_u64_be(0xdef)]));
        assert!(extra_epoch
            .validate_and_verify(genesis, era_epoch_count, None)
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
            .validate_and_verify(genesis, era_epoch_count, None)
            .is_err());

        let mut era_seq_overflow = valid.clone();
        era_seq_overflow.era_genesis_local_info.seq_num =
            MAX_IMPORTED_SEQ_NUM + 1;
        assert!(era_seq_overflow
            .validate_and_verify(genesis, era_epoch_count, None)
            .is_err());

        let mut stable_seq_not_after_era = valid;
        stable_seq_not_after_era.stable_local_info.seq_num =
            stable_seq_not_after_era.era_genesis_local_info.seq_num;
        assert!(stable_seq_not_after_era
            .validate_and_verify(genesis, era_epoch_count, None)
            .is_err());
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
            .apply_to_fresh_db(&dm, era_epoch_count, None)
            .expect("idempotent skip"));
        assert_eq!(
            dm.get_cur_consensus_era_genesis_hash(),
            dm.true_genesis.hash()
        );
    }
}
