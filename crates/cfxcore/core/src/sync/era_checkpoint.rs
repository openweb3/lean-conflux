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
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    sync::Arc,
};

pub const CHECKPOINT_BUNDLE_VERSION: u32 = 1;
pub const DEFAULT_BOUNDARY_HEADER_WINDOW: u64 = 64;
pub const MAX_PRE_CHECKPOINT_PIVOT_DEPTH: u64 = 4096;
pub const MAX_BOUNDARY_HEADERS: usize = 16_384;

fn required_reward_start_epoch(era_epoch: u64) -> u64 {
    if era_epoch >= REWARD_EPOCH_COUNT {
        era_epoch - REWARD_EPOCH_COUNT + 1
    } else {
        1
    }
}

fn validate_era_start_block_number(
    start_block_number: u64, era_epoch: u64, era_epoch_size: usize,
) -> Result<(), String> {
    if start_block_number < era_epoch {
        return Err(format!(
            "era_genesis_start_block_number ({}) must be >= era_epoch ({})",
            start_block_number, era_epoch
        ));
    }
    if era_epoch_size == 0 {
        return Err("era epoch set must be non-empty".into());
    }
    start_block_number
        .checked_add((era_epoch_size as u64) - 1)
        .and_then(|end| end.checked_add(1))
        .ok_or_else(|| {
            format!(
                "era_genesis_start_block_number ({}) + era_epoch_size ({}) overflows u64",
                start_block_number, era_epoch_size
            )
        })?;
    Ok(())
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
        let era_pivot_hash = data_man.get_cur_consensus_era_genesis_hash();
        let stable_hash = data_man.get_cur_consensus_era_stable_hash();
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
        let ready = era_pivot_hash != true_genesis_hash && era_epoch > 0;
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

/// Decoded and cryptographically/structurally verified contents of an
/// [`EraCheckpointBundle`], ready to be written into a fresh DB.
pub struct VerifiedCheckpointBundle {
    pub era_genesis_header: BlockHeader,
    pub era_genesis_local_info: LocalBlockInfo,
    pub stable_header: BlockHeader,
    pub stable_local_info: LocalBlockInfo,
    pub boundary_headers: Vec<(H256, BlockHeader, LocalBlockInfo)>,
    pub executed_epoch_sets: BTreeMap<u64, Vec<H256>>,
}

impl EraCheckpointBundle {
    /// Extract the current era checkpoint bundle from a synced node's database.
    ///
    /// When `min_pivot_epoch` is provided (e.g. the PoW height of
    /// `era_genesis.pos_reference()`'s pivot decision), the extracted parent
    /// pivot chain and `executed_epoch_sets` are extended back to at least
    /// that epoch (bounded by [`MAX_PRE_CHECKPOINT_PIVOT_DEPTH`]).
    pub fn extract_from_data_manager(
        data_man: &BlockDataManager, era_epoch_count: u64,
        trusted_blame_block: Option<H256>, min_pivot_epoch: Option<u64>,
    ) -> Result<Self, String> {
        if era_epoch_count == 0 {
            return Err("era_epoch_count must be > 0".into());
        }
        let true_genesis_hash = data_man.true_genesis.hash();
        let era_pivot_hash = data_man.get_cur_consensus_era_genesis_hash();
        if era_pivot_hash == true_genesis_hash {
            return Err("No non-zero era checkpoint is available yet".into());
        }
        let stable_hash = data_man.get_cur_consensus_era_stable_hash();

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
                "invalid era_epoch {} for era_epoch_count {}",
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
        if stable_epoch < era_epoch || stable_epoch % era_epoch_count != 0 {
            return Err(format!(
                "invalid stable_epoch {} (era_epoch={}, era_epoch_count={})",
                stable_epoch, era_epoch, era_epoch_count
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

        let stable_state_root = data_man
            .get_epoch_execution_commitment_with_db(&stable_hash)
            .map(|c| {
                c.state_root_with_aux_info
                    .state_root
                    .compute_state_root_hash()
            });

        let required_reward_start = required_reward_start_epoch(era_epoch);
        let boundary_start =
            era_epoch.saturating_sub(DEFAULT_BOUNDARY_HEADER_WINDOW).max(1);
        let min_supported_pivot =
            era_epoch.saturating_sub(MAX_PRE_CHECKPOINT_PIVOT_DEPTH).max(1);
        if let Some(floor) = min_pivot_epoch {
            if floor > 0 && floor < min_supported_pivot {
                return Err(format!(
                    "required pre-checkpoint pivot epoch {} exceeds MAX_PRE_CHECKPOINT_PIVOT_DEPTH ({}) before era_epoch {}",
                    floor, MAX_PRE_CHECKPOINT_PIVOT_DEPTH, era_epoch
                ));
            }
        }
        let required_epoch_set_start = match min_pivot_epoch {
            Some(f) if f > 0 && f < era_epoch => required_reward_start.min(f),
            _ => required_reward_start,
        };
        let pivot_floor = required_epoch_set_start.min(boundary_start);

        // Walk the direct parent pivot chain backward from era_genesis down to
        // `pivot_floor`. Every required epoch must be present, valid, and have
        // `seq_num < era_genesis_local_info.seq_num`.
        let era_seq_num = era_genesis_local_info.get_seq_num();
        let mut parent_pivot_chain: BTreeMap<u64, H256> = BTreeMap::new();
        parent_pivot_chain.insert(era_epoch, era_pivot_hash);

        let mut seen_hashes = HashSet::new();
        seen_hashes.insert(true_genesis_hash);
        seen_hashes.insert(era_pivot_hash);
        seen_hashes.insert(stable_hash);

        let mut boundary_headers = Vec::new();
        let mut bfs_queue = VecDeque::new();
        bfs_queue.push_back(era_genesis_header.clone());

        if era_epoch > 1 {
            let mut cur_hash = *era_genesis_header.parent_hash();
            let mut expected_height = era_epoch - 1;
            while expected_height >= pivot_floor && cur_hash != true_genesis_hash
            {
                let is_required = expected_height >= required_epoch_set_start;
                let Some(header) = data_man.block_header_by_hash(&cur_hash)
                else {
                    if is_required {
                        return Err(format!(
                            "missing required pre-checkpoint pivot header {:?} at height {}",
                            cur_hash, expected_height
                        ));
                    }
                    break;
                };
                if header.height() != expected_height {
                    if is_required {
                        return Err(format!(
                            "pre-checkpoint pivot header {:?} height mismatch: expected {}, got {}",
                            cur_hash, expected_height, header.height()
                        ));
                    }
                    break;
                }
                let Some(local_info) =
                    data_man.local_block_info_by_hash(&cur_hash)
                else {
                    if is_required {
                        return Err(format!(
                            "missing required pre-checkpoint pivot local_block_info {:?} at height {}",
                            cur_hash, expected_height
                        ));
                    }
                    break;
                };
                if local_info.get_status() == BlockStatus::Invalid {
                    if is_required {
                        return Err(format!(
                            "pre-checkpoint pivot header {:?} at height {} is Invalid",
                            cur_hash, expected_height
                        ));
                    }
                    break;
                }
                if local_info.get_seq_num() >= era_seq_num {
                    if is_required {
                        return Err(format!(
                            "pre-checkpoint pivot header {:?} at height {} has seq_num {} >= era_genesis seq_num {}",
                            cur_hash, expected_height, local_info.get_seq_num(), era_seq_num
                        ));
                    }
                    break;
                }

                parent_pivot_chain.insert(expected_height, cur_hash);
                if seen_hashes.insert(cur_hash) {
                    boundary_headers.push(CheckpointBoundaryHeader {
                        hash: cur_hash,
                        header_rlp: rlp::encode(header.as_ref()).to_vec(),
                        local_info: CheckpointLocalBlockInfo::from(local_info),
                    });
                    if expected_height >= boundary_start {
                        bfs_queue.push_back(header.clone());
                    }
                }
                if expected_height == 1 {
                    break;
                }
                cur_hash = *header.parent_hash();
                expected_height -= 1;
            }
        }

        // Collect required executed_epoch_sets strictly for
        // `required_epoch_set_start..=era_epoch` (never post-era epochs).
        let mut epoch_sets_map: BTreeMap<u64, Vec<H256>> = BTreeMap::new();
        for epoch in required_epoch_set_start..=era_epoch {
            let expected_pivot =
                parent_pivot_chain.get(&epoch).ok_or_else(|| {
                    format!(
                        "missing pre-checkpoint pivot chain entry for required epoch {}",
                        epoch
                    )
                })?;
            let hashes = data_man
                .executed_epoch_set_hashes_from_db(epoch)
                .ok_or_else(|| {
                    format!(
                        "missing required executed epoch set for epoch {}",
                        epoch
                    )
                })?;
            if hashes.is_empty() || hashes.last() != Some(expected_pivot) {
                return Err(format!(
                    "executed epoch set for epoch {} is empty or does not end with pivot {:?}",
                    epoch, expected_pivot
                ));
            }
            epoch_sets_map.insert(epoch, hashes);
        }
        let era_epoch_set_len = epoch_sets_map[&era_epoch].len();
        validate_era_start_block_number(
            era_genesis_start_block_number,
            era_epoch,
            era_epoch_set_len,
        )?;
        let executed_epoch_sets: Vec<(u64, Vec<H256>)> =
            epoch_sets_map.into_iter().collect();

        // Collect additional referee/DAG boundary headers strictly reachable in
        // `Past(era_genesis)` within `boundary_start..=era_epoch`.
        while let Some(hdr) = bfs_queue.pop_front() {
            if boundary_headers.len() >= MAX_BOUNDARY_HEADERS {
                break;
            }
            for h in std::iter::once(*hdr.parent_hash())
                .chain(hdr.referee_hashes().iter().copied())
            {
                if boundary_headers.len() >= MAX_BOUNDARY_HEADERS {
                    break;
                }
                if seen_hashes.contains(&h) {
                    continue;
                }
                let (Some(child_hdr), Some(local_info)) = (
                    data_man.block_header_by_hash(&h),
                    data_man.local_block_info_by_hash(&h),
                ) else {
                    continue;
                };
                if child_hdr.height() < boundary_start
                    || local_info.get_status() == BlockStatus::Invalid
                    || local_info.get_seq_num() >= era_seq_num
                {
                    continue;
                }
                seen_hashes.insert(h);
                boundary_headers.push(CheckpointBoundaryHeader {
                    hash: h,
                    header_rlp: rlp::encode(child_hdr.as_ref()).to_vec(),
                    local_info: CheckpointLocalBlockInfo::from(local_info),
                });
                bfs_queue.push_back(child_hdr);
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

    /// Validate all structural, chain-parameter, trusted-hash, and RLP header
    /// hash invariants of this bundle before applying it to a fresh DB.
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
        if self.true_genesis_hash != expected_true_genesis {
            return Err(format!(
                "checkpoint bundle true_genesis_hash mismatch: expected {:?}, got {:?}",
                expected_true_genesis, self.true_genesis_hash
            ));
        }
        if expected_era_epoch_count == 0 {
            return Err("expected era_epoch_count must be > 0".into());
        }
        if self.era_epoch_count != expected_era_epoch_count {
            return Err(format!(
                "checkpoint bundle era_epoch_count mismatch: expected {}, got {}",
                expected_era_epoch_count, self.era_epoch_count
            ));
        }
        if self.era_epoch == 0 || self.era_epoch % self.era_epoch_count != 0 {
            return Err(format!(
                "invalid era_epoch {} for era_epoch_count {}",
                self.era_epoch, self.era_epoch_count
            ));
        }
        if self.stable_epoch < self.era_epoch
            || self.stable_epoch % self.era_epoch_count != 0
        {
            return Err(format!(
                "invalid stable_epoch {} (era_epoch={}, era_epoch_count={})",
                self.stable_epoch, self.era_epoch, self.era_epoch_count
            ));
        }
        if self.era_pivot_hash.is_zero() || self.stable_hash.is_zero() {
            return Err(
                "era_pivot_hash and stable_hash must be non-zero".into(),
            );
        }
        if self.stable_epoch == self.era_epoch
            && self.stable_hash != self.era_pivot_hash
        {
            return Err(format!(
                "stable_hash {:?} must equal era_pivot_hash {:?} when stable_epoch == era_epoch ({})",
                self.stable_hash, self.era_pivot_hash, self.era_epoch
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

        let era_genesis_header: BlockHeader =
            rlp::decode(&self.era_genesis_header_rlp).map_err(|e| {
                format!("failed to decode era_genesis_header_rlp: {}", e)
            })?;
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

        let stable_header: BlockHeader =
            rlp::decode(&self.stable_header_rlp).map_err(|e| {
                format!("failed to decode stable_header_rlp: {}", e)
            })?;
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
        if self.stable_epoch == self.era_epoch
            && stable_header != era_genesis_header
        {
            return Err(
                "stable_header must equal era_genesis_header when stable_epoch == era_epoch"
                    .into(),
            );
        }

        let era_genesis_local_info = self
            .era_genesis_local_info
            .try_into_local_block_info(None)?;
        if era_genesis_local_info.get_status() == BlockStatus::Invalid {
            return Err("era_genesis local_info status cannot be Invalid".into());
        }
        let stable_local_info =
            self.stable_local_info.try_into_local_block_info(Some(0))?;
        if stable_local_info.get_status() == BlockStatus::Invalid {
            return Err("stable local_info status cannot be Invalid".into());
        }

        if self.boundary_headers.len() > MAX_BOUNDARY_HEADERS {
            return Err(format!(
                "too many boundary_headers: {} (max {})",
                self.boundary_headers.len(),
                MAX_BOUNDARY_HEADERS
            ));
        }

        let era_seq_num = era_genesis_local_info.get_seq_num();
        let mut decoded_boundary: HashMap<H256, (BlockHeader, LocalBlockInfo)> =
            HashMap::with_capacity(self.boundary_headers.len());
        let mut boundary_headers =
            Vec::with_capacity(self.boundary_headers.len());
        for entry in &self.boundary_headers {
            if entry.hash == expected_true_genesis
                || entry.hash == self.era_pivot_hash
                || (self.stable_hash != self.era_pivot_hash
                    && entry.hash == self.stable_hash)
            {
                return Err(format!(
                    "boundary_headers must not contain genesis, era pivot, or stable hash {:?}",
                    entry.hash
                ));
            }
            if decoded_boundary.contains_key(&entry.hash) {
                return Err(format!(
                    "duplicate boundary header hash {:?}",
                    entry.hash
                ));
            }
            let header: BlockHeader =
                rlp::decode(&entry.header_rlp).map_err(|e| {
                    format!(
                        "failed to decode boundary header {:?}: {}",
                        entry.hash, e
                    )
                })?;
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
            decoded_boundary
                .insert(entry.hash, (header.clone(), local_info.clone()));
            boundary_headers.push((entry.hash, header, local_info));
        }

        // Every boundary header must be cryptographically reachable in
        // `Past(era_genesis)` via parent/referee links.
        let mut reachable: HashSet<H256> = HashSet::new();
        let mut queue: VecDeque<&BlockHeader> = VecDeque::new();
        queue.push_back(&era_genesis_header);
        while let Some(hdr) = queue.pop_front() {
            for h in std::iter::once(*hdr.parent_hash())
                .chain(hdr.referee_hashes().iter().copied())
            {
                if let Some((b_hdr, _)) = decoded_boundary.get(&h) {
                    if reachable.insert(h) {
                        queue.push_back(b_hdr);
                    }
                }
            }
        }
        if reachable.len() != decoded_boundary.len() {
            return Err(
                "boundary_headers contains block not reachable in Past(era_genesis)"
                    .into(),
            );
        }

        // Reconstruct the cryptographically linked parent pivot chain back
        // through `decoded_boundary`.
        let mut parent_pivot_chain: BTreeMap<u64, H256> = BTreeMap::new();
        parent_pivot_chain.insert(self.era_epoch, self.era_pivot_hash);
        if self.era_epoch > 1 {
            let mut cur_hash = *era_genesis_header.parent_hash();
            let mut expected_height = self.era_epoch - 1;
            while expected_height >= 1 && cur_hash != expected_true_genesis {
                let Some((hdr, _)) = decoded_boundary.get(&cur_hash) else {
                    break;
                };
                if hdr.height() != expected_height {
                    return Err(format!(
                        "parent pivot header {:?} height mismatch: expected {}, got {}",
                        cur_hash,
                        expected_height,
                        hdr.height()
                    ));
                }
                parent_pivot_chain.insert(expected_height, cur_hash);
                if expected_height == 1 {
                    break;
                }
                cur_hash = *hdr.parent_hash();
                expected_height -= 1;
            }
        }

        // Validate every entry in `executed_epoch_sets` and collect into a
        // deduplicated map before persisting anything.
        let required_reward_start = required_reward_start_epoch(self.era_epoch);
        let min_allowed_epoch = self
            .era_epoch
            .saturating_sub(MAX_PRE_CHECKPOINT_PIVOT_DEPTH)
            .max(1);
        let mut validated_epoch_sets: BTreeMap<u64, Vec<H256>> =
            BTreeMap::new();
        for (epoch, hashes) in &self.executed_epoch_sets {
            if *epoch == 0
                || *epoch > self.era_epoch
                || *epoch < min_allowed_epoch
            {
                return Err(format!(
                    "executed_epoch_sets epoch {} is outside allowed window {}..={}",
                    epoch, min_allowed_epoch, self.era_epoch
                ));
            }
            if validated_epoch_sets.contains_key(epoch) {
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
            let mut seen_in_epoch = HashSet::with_capacity(hashes.len());
            for h in hashes {
                if h.is_zero() {
                    return Err(format!(
                        "executed_epoch_sets entry for epoch {} contains zero hash",
                        epoch
                    ));
                }
                if !seen_in_epoch.insert(*h) {
                    return Err(format!(
                        "executed_epoch_sets entry for epoch {} contains duplicate hash {:?}",
                        epoch, h
                    ));
                }
            }
            let expected_pivot =
                parent_pivot_chain.get(epoch).ok_or_else(|| {
                    format!(
                        "executed_epoch_sets epoch {} is missing from verified parent pivot chain",
                        epoch
                    )
                })?;
            if hashes.last() != Some(expected_pivot) {
                return Err(format!(
                    "executed_epoch_sets for epoch {} must end with pivot {:?}, got {:?}",
                    epoch,
                    expected_pivot,
                    hashes.last()
                ));
            }
            validated_epoch_sets.insert(*epoch, hashes.clone());
        }

        for epoch in required_reward_start..=self.era_epoch {
            if !validated_epoch_sets.contains_key(&epoch) {
                return Err(format!(
                    "executed_epoch_sets missing required epoch {} (reward window {}..={})",
                    epoch, required_reward_start, self.era_epoch
                ));
            }
        }

        let era_epoch_size = validated_epoch_sets[&self.era_epoch].len();
        validate_era_start_block_number(
            self.era_genesis_start_block_number,
            self.era_epoch,
            era_epoch_size,
        )?;

        Ok(VerifiedCheckpointBundle {
            era_genesis_header,
            era_genesis_local_info,
            stable_header,
            stable_local_info,
            boundary_headers,
            executed_epoch_sets: validated_epoch_sets,
        })
    }

    /// Verify and apply this bundle to a fresh database, committing checkpoint
    /// hashes last. Returns `Ok(true)` if applied, or `Ok(false)` if the DB is
    /// already anchored or contains terminals (idempotent restart).
    ///
    /// NOTE:
    /// - Intentionally anchors BOTH `cur_consensus_era_genesis_hash` and
    ///   `cur_consensus_era_stable_hash` to `era_pivot_hash` (and does NOT
    ///   persist a distinct `stable_header` / `stable_local_info`) so a
    ///   downloaded post-era `stable_hash` cannot poison fork choice or trigger
    ///   `AlreadyProcessedInConsensus` on a fresh DB (`instance_id == 0`).
    ///   Consensus advances `cur_era_stable_height` naturally once ancestry is
    ///   verified.
    /// - Intentionally does NOT write an `EpochExecutionCommitment` for the
    ///   checkpoint so `CatchUpCheckpointPhase` still fetches the state
    ///   snapshot from peers.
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

        // 1. Pre-checkpoint boundary headers (instance_id = 0 and verified
        //    `seq_num < era_genesis.seq_num` so they resolve as graph-ready via
        //    `is_graph_ready_in_db`).
        let true_genesis_hash = data_man.true_genesis.hash();
        for (hash, header, local_info) in verified.boundary_headers {
            if hash == true_genesis_hash {
                continue;
            }
            data_man.insert_block_header(hash, Arc::new(header), true);
            data_man.insert_local_block_info(&hash, local_info);
        }

        // 2. Era genesis header and local info (stamped with current instance).
        let era_local_info = LocalBlockInfo::new(
            verified.era_genesis_local_info.get_status(),
            verified.era_genesis_local_info.get_seq_num(),
            data_man.get_instance_id(),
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

        // 4. Validated executed epoch sets only (never raw bundle entries).
        for (epoch, hashes) in &verified.executed_epoch_sets {
            data_man.insert_executed_epoch_set_hashes_to_db(*epoch, hashes);
        }

        // 5. Commit checkpoint hashes last so partial writes never leave a
        //    half-anchored DB marked as checkpointed. Anchor stable_hash to
        //    era_pivot_hash until consensus confirms any later stable block.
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

    pub(crate) fn build_sample_checkpoint_source(
        dir: &std::path::Path, era_epoch_count: u64,
    ) -> (Arc<BlockDataManager>, EraCheckpointBundle) {
        let data_man = make_data_man(dir);
        let genesis_hash = data_man.true_genesis.hash();

        let mut parent = genesis_hash;
        for height in 1..era_epoch_count {
            let (hash, block) = create_simple_block_impl(
                parent,
                vec![],
                height,
                U256::from(height),
                U256::from(10),
                1,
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
                    height,
                    data_man.get_instance_id(),
                ),
            );
            data_man.insert_executed_epoch_set_hashes_to_db(height, &vec![hash]);
            parent = hash;
        }

        let (era_hash, era_block) = create_simple_block_impl(
            parent,
            vec![],
            era_epoch_count,
            U256::from(era_epoch_count),
            U256::from(10),
            1,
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
                era_epoch_count,
                data_man.get_instance_id(),
            ),
        );
        data_man.insert_epoch_execution_context(
            era_hash,
            EpochExecutionContext {
                start_block_number: 100,
            },
            true,
        );
        data_man.insert_executed_epoch_set_hashes_to_db(
            era_epoch_count,
            &vec![era_hash],
        );

        let stable_epoch = era_epoch_count * 2;
        let mut stable_parent = era_hash;
        for height in (era_epoch_count + 1)..stable_epoch {
            let (hash, block) = create_simple_block_impl(
                stable_parent,
                vec![],
                height,
                U256::from(height),
                U256::from(10),
                1,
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
                    height,
                    data_man.get_instance_id(),
                ),
            );
            data_man.insert_executed_epoch_set_hashes_to_db(height, &vec![hash]);
            stable_parent = hash;
        }
        let (stable_hash, stable_block) = create_simple_block_impl(
            stable_parent,
            vec![],
            stable_epoch,
            U256::from(stable_epoch),
            U256::from(10),
            1,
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
                stable_epoch,
                data_man.get_instance_id(),
            ),
        );
        data_man.insert_executed_epoch_set_hashes_to_db(
            stable_epoch,
            &vec![stable_hash],
        );

        data_man.set_cur_consensus_era_genesis_hash(&era_hash, &stable_hash);

        let bundle = EraCheckpointBundle::extract_from_data_manager(
            &data_man,
            era_epoch_count,
            None,
            None,
        )
        .expect("extract bundle");

        (data_man, bundle)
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
    fn test_checkpoint_status_and_extract_on_fresh_genesis_db() {
        let dir = TempDir::new();
        let data_man = make_data_man(dir.path());

        let status = CheckpointStatus::from_data_manager(&data_man, 20);
        assert!(!status.ready);
        assert_eq!(status.version, CHECKPOINT_BUNDLE_VERSION);
        assert_eq!(status.era_epoch, 0);
        assert_eq!(status.era_pivot_hash, data_man.true_genesis.hash());

        assert!(EraCheckpointBundle::extract_from_data_manager(
            &data_man, 20, None, None
        )
        .is_err());
    }

    #[test]
    fn test_checkpoint_bundle_roundtrip_and_graph_init() {
        let src_dir = TempDir::new();
        let dst_dir = TempDir::new();
        let era_epoch_count = 20;

        let (src_data_man, bundle) =
            build_sample_checkpoint_source(src_dir.path(), era_epoch_count);

        let status =
            CheckpointStatus::from_data_manager(&src_data_man, era_epoch_count);
        assert!(status.ready);
        assert_eq!(status.era_epoch, era_epoch_count);
        assert_eq!(status.stable_epoch, era_epoch_count * 2);

        // JSON serialization roundtrip.
        let json = serde_json::to_string(&bundle).expect("serialize bundle");
        let decoded: EraCheckpointBundle =
            serde_json::from_str(&json).expect("deserialize bundle");
        assert_eq!(decoded, bundle);

        let dst_data_man = make_data_man(dst_dir.path());
        assert!(is_fresh_for_checkpoint_sync(&dst_data_man));
        assert!(decoded
            .apply_to_fresh_db(
                &dst_data_man,
                era_epoch_count,
                Some(bundle.era_pivot_hash),
            )
            .expect("apply bundle"));
        assert!(!is_fresh_for_checkpoint_sync(&dst_data_man));

        assert_eq!(
            dst_data_man.get_cur_consensus_era_genesis_hash(),
            bundle.era_pivot_hash
        );
        // Distinct stable block must be deferred (anchored to era_pivot_hash)
        // and its local_block_info must NOT be persisted prematurely.
        assert_eq!(
            dst_data_man.get_cur_consensus_era_stable_hash(),
            bundle.era_pivot_hash
        );
        assert!(dst_data_man
            .local_block_info_by_hash(&bundle.stable_hash)
            .is_none());
        // Post-era epoch sets must not be included in the bundle.
        assert!(bundle
            .executed_epoch_sets
            .iter()
            .all(|(epoch, _)| *epoch <= bundle.era_epoch));
        // Must NOT insert an execution commitment for stable_hash so state
        // snapshot sync is still triggered.
        assert!(dst_data_man
            .get_epoch_execution_commitment_with_db(&bundle.stable_hash)
            .is_none());

        // Boundary headers must be persisted with instance_id = 0 and seq_num
        // strictly less than era_genesis.
        assert_eq!(decoded.boundary_headers.len(), (era_epoch_count - 1) as usize);
        let b_hash = decoded.boundary_headers[0].hash;
        let b_info = dst_data_man
            .local_block_info_by_hash(&b_hash)
            .expect("boundary local info");
        assert_eq!(b_info.get_instance_id(), 0);
        assert!(b_info.get_seq_num() < decoded.era_genesis_local_info.seq_num);

        // Both ConsensusGraphInner and SynchronizationGraphInner must start
        // cleanly from the bootstrapped DB.
        let (sync, consensus) =
            initialize_synchronization_graph_with_data_manager(
                dst_data_man,
                50,
                20000,
                500,
                50,
                era_epoch_count,
                Arc::new(PowComputer::new(true)),
                VmFactory::new(1024 * 32),
            );
        assert_eq!(consensus.best_epoch_number(), era_epoch_count);
        // Must not panic when collecting bodies across the reward window.
        let _ = consensus.get_blocks_needing_bodies();

        // Inserting the distinct stable header on a fresh DB (instance_id == 0)
        // must be treated as NewValid, NOT AlreadyProcessedInConsensus.
        let mut stable_header: BlockHeader =
            rlp::decode(&bundle.stable_header_rlp).expect("decode stable");
        let (res, _) =
            sync.insert_block_header(&mut stable_header, false, true, true, true);
        assert!(matches!(
            res,
            crate::sync::synchronization_graph::BlockHeaderInsertionResult::NewValid
        ));

        // Pre-checkpoint boundary header must be treated as already processed.
        let mut boundary_header: BlockHeader =
            rlp::decode(&bundle.boundary_headers[0].header_rlp)
                .expect("decode boundary");
        let (b_res, _) = sync.insert_block_header(
            &mut boundary_header,
            false,
            true,
            true,
            true,
        );
        assert!(matches!(
            b_res,
            crate::sync::synchronization_graph::BlockHeaderInsertionResult::AlreadyProcessedInConsensus
        ));
    }

    #[test]
    fn test_checkpoint_bundle_validation_failures() {
        let src_dir = TempDir::new();
        let era_epoch_count = 20;
        let (src_data_man, bundle) =
            build_sample_checkpoint_source(src_dir.path(), era_epoch_count);
        let true_genesis = src_data_man.true_genesis.hash();

        // Wrong version.
        let mut bad = bundle.clone();
        bad.version = CHECKPOINT_BUNDLE_VERSION + 1;
        assert!(bad
            .validate_and_verify(true_genesis, era_epoch_count, None)
            .is_err());

        // Wrong true_genesis_hash.
        assert!(bundle
            .validate_and_verify(
                H256::from_low_u64_be(0xdead),
                era_epoch_count,
                None,
            )
            .is_err());

        // Wrong era_epoch_count.
        assert!(bundle
            .validate_and_verify(true_genesis, era_epoch_count + 1, None)
            .is_err());

        // Misaligned era_epoch.
        let mut bad = bundle.clone();
        bad.era_epoch = era_epoch_count + 1;
        assert!(bad
            .validate_and_verify(true_genesis, era_epoch_count, None)
            .is_err());

        // Tampered header RLP.
        let mut bad = bundle.clone();
        let last = bad.era_genesis_header_rlp.len() - 1;
        bad.era_genesis_header_rlp[last] ^= 0xff;
        assert!(bad
            .validate_and_verify(true_genesis, era_epoch_count, None)
            .is_err());

        // Wrong trusted hash.
        assert!(bundle
            .validate_and_verify(
                true_genesis,
                era_epoch_count,
                Some(H256::from_low_u64_be(0xbeef)),
            )
            .is_err());

        // Missing era_epoch in executed_epoch_sets.
        let mut bad = bundle.clone();
        bad.executed_epoch_sets
            .retain(|(epoch, _)| *epoch != bundle.era_epoch);
        assert!(bad
            .validate_and_verify(true_genesis, era_epoch_count, None)
            .is_err());

        // Duplicate epoch entry in executed_epoch_sets.
        let mut bad = bundle.clone();
        bad.executed_epoch_sets.push((bundle.era_epoch, vec![]));
        assert!(bad
            .validate_and_verify(true_genesis, era_epoch_count, None)
            .is_err());

        // Non-pivot last hash in executed_epoch_sets.
        let mut bad = bundle.clone();
        if let Some((_, hashes)) = bad
            .executed_epoch_sets
            .iter_mut()
            .find(|(e, _)| *e == bundle.era_epoch)
        {
            hashes.push(H256::from_low_u64_be(0x1234));
        }
        assert!(bad
            .validate_and_verify(true_genesis, era_epoch_count, None)
            .is_err());

        // Out-of-window / post-era epoch in executed_epoch_sets.
        let mut bad = bundle.clone();
        bad.executed_epoch_sets
            .push((bundle.era_epoch + 1, vec![H256::from_low_u64_be(0x5678)]));
        assert!(bad
            .validate_and_verify(true_genesis, era_epoch_count, None)
            .is_err());

        // Missing required pre-era reward epoch in executed_epoch_sets.
        let mut bad = bundle.clone();
        let missing_reward_epoch = required_reward_start_epoch(bundle.era_epoch);
        bad.executed_epoch_sets
            .retain(|(epoch, _)| *epoch != missing_reward_epoch);
        assert!(bad
            .validate_and_verify(true_genesis, era_epoch_count, None)
            .is_err());

        // Unreachable / post-checkpoint block injected into boundary_headers.
        let mut bad = bundle.clone();
        let (orphan_hash, orphan_block) = create_simple_block_impl(
            bundle.era_pivot_hash,
            vec![],
            bundle.era_epoch + 1,
            U256::from(999),
            U256::from(10),
            1,
            false,
        );
        bad.boundary_headers.push(CheckpointBoundaryHeader {
            hash: orphan_hash,
            header_rlp: rlp::encode(&orphan_block.block_header).to_vec(),
            local_info: CheckpointLocalBlockInfo {
                status: BlockStatus::Valid.to_db_status(),
                seq_num: 1,
                instance_id: 0,
            },
        });
        assert!(bad
            .validate_and_verify(true_genesis, era_epoch_count, None)
            .is_err());

        // Boundary header with seq_num >= era_genesis seq_num.
        let mut bad = bundle.clone();
        bad.boundary_headers[0].local_info.seq_num =
            bad.era_genesis_local_info.seq_num;
        assert!(bad
            .validate_and_verify(true_genesis, era_epoch_count, None)
            .is_err());

        // Invalid era_genesis_start_block_number (< era_epoch and overflow).
        let mut bad = bundle.clone();
        bad.era_genesis_start_block_number = 0;
        assert!(bad
            .validate_and_verify(true_genesis, era_epoch_count, None)
            .is_err());

        let mut bad = bundle.clone();
        bad.era_genesis_start_block_number = u64::MAX;
        assert!(bad
            .validate_and_verify(true_genesis, era_epoch_count, None)
            .is_err());

        // Invalid block status.
        let mut bad = bundle.clone();
        bad.era_genesis_local_info.status = BlockStatus::Invalid.to_db_status();
        assert!(bad
            .validate_and_verify(true_genesis, era_epoch_count, None)
            .is_err());

        let mut bad = bundle;
        bad.boundary_headers[0].local_info.status =
            BlockStatus::Invalid.to_db_status();
        assert!(bad
            .validate_and_verify(true_genesis, era_epoch_count, None)
            .is_err());
    }

    #[test]
    fn test_extract_requires_reward_sets_and_honors_min_pivot_epoch() {
        let dir = TempDir::new();
        let era_epoch_count = 20u64;
        let (src_dm, _) =
            build_sample_checkpoint_source(dir.path(), era_epoch_count);

        // Asking for min_pivot_epoch earlier than the reward window includes
        // epochs back to min_pivot_epoch.
        let bundle = EraCheckpointBundle::extract_from_data_manager(
            &src_dm,
            era_epoch_count,
            None,
            Some(3),
        )
        .expect("extract with min_pivot_epoch=3");
        assert!(bundle.executed_epoch_sets.iter().any(|(e, _)| *e == 3));
        assert!(bundle.executed_epoch_sets.iter().all(|(e, _)| *e >= 3 && *e <= era_epoch_count));

        // Corrupting/removing a required reward epoch set causes extraction to fail.
        let reward_epoch = required_reward_start_epoch(era_epoch_count);
        src_dm.insert_executed_epoch_set_hashes_to_db(reward_epoch, &vec![]);
        assert!(EraCheckpointBundle::extract_from_data_manager(
            &src_dm,
            era_epoch_count,
            None,
            None,
        )
        .is_err());
    }

    #[test]
    fn test_checkpoint_bundle_idempotent_guards() {
        let src_dir = TempDir::new();
        let era_epoch_count = 20;
        let (_src_data_man, bundle) =
            build_sample_checkpoint_source(src_dir.path(), era_epoch_count);

        // Already anchored DB returns Ok(false) without overwriting.
        let anchored_dir = TempDir::new();
        let anchored_dm = make_data_man(anchored_dir.path());
        let existing_era = H256::from_low_u64_be(0x1111);
        let existing_stable = H256::from_low_u64_be(0x2222);
        anchored_dm
            .set_cur_consensus_era_genesis_hash(&existing_era, &existing_stable);
        assert!(!bundle
            .apply_to_fresh_db(&anchored_dm, era_epoch_count, None)
            .unwrap());
        assert_eq!(
            anchored_dm.get_cur_consensus_era_genesis_hash(),
            existing_era
        );

        // DB with persisted terminals returns Ok(false) without mutating.
        let term_dir = TempDir::new();
        let term_dm = make_data_man(term_dir.path());
        term_dm.insert_terminals_to_db(vec![H256::from_low_u64_be(0x9999)]);
        assert!(!is_fresh_for_checkpoint_sync(&term_dm));
        assert!(!bundle
            .apply_to_fresh_db(&term_dm, era_epoch_count, None)
            .unwrap());
        assert_eq!(
            term_dm.get_cur_consensus_era_genesis_hash(),
            term_dm.true_genesis.hash()
        );
    }
}
