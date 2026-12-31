// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{
    block_data_manager::{
        BlockDataManager, BlockStatus, EpochExecutionContext, LocalBlockInfo,
    },
    pow::{PowComputer, ProofOfWorkConfig},
    verification::VerificationConfig,
};
use cfx_parameters::consensus_internal::{
    ELASTICITY_MULTIPLIER, EPOCH_EXECUTED_BLOCK_BOUND, REWARD_EPOCH_COUNT,
};
use cfx_types::H256;
use keccak_hash::keccak;
use malloc_size_of_derive::MallocSizeOf as DeriveMallocSizeOf;
use primitives::BlockHeader;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

pub const CHECKPOINT_BUNDLE_VERSION: u32 = 1;
pub const DEFAULT_BOUNDARY_HEADER_WINDOW: u64 = 64;
pub const MAX_PRE_CHECKPOINT_PIVOT_DEPTH: u64 = 5120;
pub const MAX_BOUNDARY_HEADERS: usize = 32_768;
pub const MAX_CHECKPOINT_HEADER_RLP_BYTES: usize = 32 * 1024;
pub const MAX_CHECKPOINT_BUNDLE_HEADER_BYTES: usize = 32 * 1024 * 1024;

/// Error returned by [`EraCheckpointBundle::extract_from_data_manager_for_era`]
/// so callers can distinguish a concurrent era advance (safe to retry) or
/// shutdown cancellation from a hard extraction failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExtractCheckpointError {
    EraChanged,
    Cancelled,
    Failed(String),
}

impl From<String> for ExtractCheckpointError {
    fn from(s: String) -> Self { Self::Failed(s) }
}

impl std::fmt::Display for ExtractCheckpointError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EraChanged => {
                write!(f, "current consensus era changed during extraction")
            }
            Self::Cancelled => {
                write!(f, "checkpoint extraction cancelled")
            }
            Self::Failed(msg) => write!(f, "{}", msg),
        }
    }
}

#[inline]
fn is_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|c| c.load(Ordering::Acquire))
}

#[inline]
fn check_cancelled_str(cancel: Option<&AtomicBool>) -> Result<(), String> {
    if is_cancelled(cancel) {
        Err("checkpoint extraction cancelled".into())
    } else {
        Ok(())
    }
}

pub fn required_difficulty_period_start(
    era_epoch: u64, diff_period: u64,
) -> u64 {
    if diff_period == 0 || era_epoch <= diff_period {
        0
    } else if era_epoch % diff_period == 0 {
        era_epoch - diff_period
    } else {
        (era_epoch / diff_period) * diff_period
    }
}

fn required_reward_start_epoch(era_epoch: u64) -> u64 {
    if era_epoch >= REWARD_EPOCH_COUNT {
        era_epoch - REWARD_EPOCH_COUNT + 1
    } else {
        1
    }
}

fn compute_checkpoint_commitment(
    version: u32, true_genesis_hash: H256, era_epoch_count: u64,
    era_epoch: u64, era_pivot_hash: H256, era_genesis_start_block_number: u64,
    stable_epoch: u64, stable_hash: H256, stable_state_root: Option<H256>,
    trusted_blame_block: Option<H256>, stable_header_rlp: &[u8],
    stable_status: u8, executed_epoch_sets: &BTreeMap<u64, Vec<H256>>,
    boundary_statuses: &BTreeMap<H256, u8>,
) -> H256 {
    const DOMAIN: &[u8] = b"cfx-era-checkpoint-commitment-v1";
    let mut buf = Vec::with_capacity(
        DOMAIN.len()
            + 4
            + 32
            + 8
            + 8
            + 32
            + 8
            + 8
            + 32
            + 33
            + 33
            + 32
            + 1
            + 8
            + executed_epoch_sets.len() * 48
            + 8
            + boundary_statuses.len() * 33,
    );
    buf.extend_from_slice(DOMAIN);
    buf.extend_from_slice(&version.to_be_bytes());
    buf.extend_from_slice(true_genesis_hash.as_bytes());
    buf.extend_from_slice(&era_epoch_count.to_be_bytes());
    buf.extend_from_slice(&era_epoch.to_be_bytes());
    buf.extend_from_slice(era_pivot_hash.as_bytes());
    buf.extend_from_slice(&era_genesis_start_block_number.to_be_bytes());
    buf.extend_from_slice(&stable_epoch.to_be_bytes());
    buf.extend_from_slice(stable_hash.as_bytes());
    match stable_state_root {
        Some(root) => {
            buf.push(1);
            buf.extend_from_slice(root.as_bytes());
        }
        None => buf.push(0),
    }
    match trusted_blame_block {
        Some(blame) => {
            buf.push(1);
            buf.extend_from_slice(blame.as_bytes());
        }
        None => buf.push(0),
    }
    buf.extend_from_slice(keccak(stable_header_rlp).as_bytes());
    buf.push(stable_status);
    buf.extend_from_slice(&(executed_epoch_sets.len() as u64).to_be_bytes());
    for (epoch, hashes) in executed_epoch_sets {
        buf.extend_from_slice(&epoch.to_be_bytes());
        buf.extend_from_slice(&(hashes.len() as u64).to_be_bytes());
        for h in hashes {
            buf.extend_from_slice(h.as_bytes());
        }
    }
    buf.extend_from_slice(&(boundary_statuses.len() as u64).to_be_bytes());
    for (hash, status) in boundary_statuses {
        buf.extend_from_slice(hash.as_bytes());
        buf.push(*status);
    }
    keccak(buf)
}

fn validate_era_start_block_number(
    start_block_number: u64, era_epoch: u64,
    executed_epoch_sets: &BTreeMap<u64, Vec<H256>>,
) -> Result<(), String> {
    let era_epoch_size = executed_epoch_sets
        .get(&era_epoch)
        .map(Vec::len)
        .ok_or_else(|| {
            format!(
                "executed_epoch_sets is missing era_epoch {}",
                era_epoch
            )
        })?;
    if era_epoch_size == 0 {
        return Err("era epoch set must be non-empty".into());
    }
    let min_epoch = *executed_epoch_sets
        .keys()
        .next()
        .ok_or_else(|| "executed_epoch_sets must be non-empty".to_string())?;
    if min_epoch == 0 || min_epoch > era_epoch {
        return Err(format!(
            "executed_epoch_sets min_epoch ({}) must be in 1..={}",
            min_epoch, era_epoch
        ));
    }

    let mut supplied_pre_era_blocks: u64 = 0;
    for (&epoch, hashes) in executed_epoch_sets.range(..era_epoch) {
        if hashes.is_empty() {
            return Err(format!(
                "executed_epoch_sets for epoch {} must be non-empty",
                epoch
            ));
        }
        supplied_pre_era_blocks = supplied_pre_era_blocks
            .checked_add(hashes.len() as u64)
            .ok_or_else(|| {
                "sum of pre-era executed epoch set sizes overflows u64"
                    .to_string()
            })?;
    }

    if min_epoch == 1 {
        // Epoch 0 is true genesis (1 block), so when all epochs 1..era_epoch
        // are supplied, `start_block_number` is uniquely determined.
        let expected = 1u64.checked_add(supplied_pre_era_blocks).ok_or_else(
            || {
                "expected era_genesis_start_block_number overflows u64"
                    .to_string()
            },
        )?;
        if start_block_number != expected {
            return Err(format!(
                "era_genesis_start_block_number ({}) must equal 1 + supplied pre-era blocks ({}) when min_epoch == 1",
                start_block_number, expected
            ));
        }
    } else {
        let missing_prefix = min_epoch - 1;
        let min_start = 1u64
            .checked_add(missing_prefix)
            .and_then(|v| v.checked_add(supplied_pre_era_blocks))
            .ok_or_else(|| {
                "minimum era_genesis_start_block_number overflows u64"
                    .to_string()
            })?;
        let max_prefix = missing_prefix
            .checked_mul(EPOCH_EXECUTED_BLOCK_BOUND as u64)
            .unwrap_or(u64::MAX);
        let max_start = 1u64
            .saturating_add(max_prefix)
            .saturating_add(supplied_pre_era_blocks);
        if start_block_number < min_start || start_block_number > max_start {
            return Err(format!(
                "era_genesis_start_block_number ({}) is outside valid range [{}, {}] for min_epoch={} and {} supplied pre-era blocks",
                start_block_number, min_start, max_start, min_epoch, supplied_pre_era_blocks
            ));
        }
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
        let max_hex_chars = super::MAX_CHECKPOINT_HEADER_RLP_BYTES * 2;
        if stripped.len() > max_hex_chars {
            return Err(D::Error::custom(format!(
                "checkpoint header hex length ({}) exceeds maximum ({} chars / {} bytes)",
                stripped.len(),
                max_hex_chars,
                super::MAX_CHECKPOINT_HEADER_RLP_BYTES
            )));
        }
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

/// Returns `Ok(true)` if `data_man` represents a fresh database that has not
/// yet been anchored to an era checkpoint, has no persisted terminals, and has
/// no incomplete checkpoint-bootstrap journal pending recovery. DB scan errors
/// are propagated as `Err`.
pub fn is_fresh_for_checkpoint_sync(
    data_man: &BlockDataManager,
) -> Result<bool, String> {
    if data_man.db_manager.try_checkpoint_hashes_from_db()?.is_some()
        || data_man.get_cur_consensus_era_genesis_hash()
            != data_man.true_genesis.hash()
        || data_man.db_manager.try_has_terminals_in_db()?
        || data_man.has_incomplete_checkpoint_bootstrap()?
    {
        return Ok(false);
    }
    Ok(!data_man.has_any_non_genesis_bootstrap_state()?)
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
    pub checkpoint_commitment: Option<H256>,
}

impl CheckpointStatus {
    pub fn unavailable(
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
        Self {
            version: CHECKPOINT_BUNDLE_VERSION,
            ready: false,
            true_genesis_hash,
            era_epoch_count,
            era_epoch,
            era_pivot_hash,
            stable_epoch,
            stable_hash,
            stable_state_root,
            checkpoint_commitment: None,
        }
    }

    pub fn from_bundle(bundle: &EraCheckpointBundle) -> Self {
        Self {
            version: bundle.version,
            ready: true,
            true_genesis_hash: bundle.true_genesis_hash,
            era_epoch_count: bundle.era_epoch_count,
            era_epoch: bundle.era_epoch,
            era_pivot_hash: bundle.era_pivot_hash,
            stable_epoch: bundle.stable_epoch,
            stable_hash: bundle.stable_hash,
            stable_state_root: bundle.stable_state_root,
            checkpoint_commitment: Some(bundle.checkpoint_commitment),
        }
    }

    pub fn from_data_manager(
        data_man: &BlockDataManager, era_epoch_count: u64,
        pow_config: &ProofOfWorkConfig, min_pivot_epoch: Option<u64>,
    ) -> Self {
        for _ in 0..4 {
            match Self::from_data_manager_for_era(
                data_man,
                era_epoch_count,
                pow_config,
                min_pivot_epoch,
                None,
            ) {
                Ok(status) => return status,
                Err(ExtractCheckpointError::EraChanged) => continue,
                Err(ExtractCheckpointError::Cancelled)
                | Err(ExtractCheckpointError::Failed(_)) => {
                    return Self::unavailable(data_man, era_epoch_count);
                }
            }
        }
        Self::unavailable(data_man, era_epoch_count)
    }

    pub fn from_data_manager_for_era(
        data_man: &BlockDataManager, era_epoch_count: u64,
        pow_config: &ProofOfWorkConfig, min_pivot_epoch: Option<u64>,
        expected_era_pivot_hash: Option<H256>,
    ) -> Result<Self, ExtractCheckpointError> {
        let true_genesis_hash = data_man.true_genesis.hash();
        let era_pivot_hash = data_man.get_cur_consensus_era_genesis_hash();
        if let Some(expected) = expected_era_pivot_hash {
            if era_pivot_hash != expected {
                return Err(ExtractCheckpointError::EraChanged);
            }
        }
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
        let has_non_genesis_era =
            era_pivot_hash != true_genesis_hash && era_epoch > 0;
        if has_non_genesis_era {
            let bundle = EraCheckpointBundle::extract_from_data_manager_for_era(
                data_man,
                era_epoch_count,
                pow_config,
                None,
                min_pivot_epoch,
                Some(era_pivot_hash),
            );
            match bundle {
                Ok(bundle) => {
                    if let Some(expected) = expected_era_pivot_hash {
                        if data_man.get_cur_consensus_era_genesis_hash()
                            != expected
                        {
                            return Err(ExtractCheckpointError::EraChanged);
                        }
                    }
                    return Ok(Self::from_bundle(&bundle));
                }
                Err(ExtractCheckpointError::EraChanged) => {
                    return Err(ExtractCheckpointError::EraChanged);
                }
                Err(ExtractCheckpointError::Cancelled) => {
                    return Err(ExtractCheckpointError::Cancelled);
                }
                Err(ExtractCheckpointError::Failed(_)) => {}
            }
        }
        if let Some(expected) = expected_era_pivot_hash {
            if data_man.get_cur_consensus_era_genesis_hash() != expected {
                return Err(ExtractCheckpointError::EraChanged);
            }
        }
        Ok(Self {
            version: CHECKPOINT_BUNDLE_VERSION,
            ready: false,
            true_genesis_hash,
            era_epoch_count,
            era_epoch,
            era_pivot_hash,
            stable_epoch,
            stable_hash,
            stable_state_root,
            checkpoint_commitment: None,
        })
    }
}

fn encode_checked_checkpoint_header(
    header: &BlockHeader, label: &str, total_header_bytes: &mut usize,
) -> Result<Vec<u8>, String> {
    let bytes = rlp::encode(header).to_vec();
    if bytes.len() > MAX_CHECKPOINT_HEADER_RLP_BYTES {
        return Err(format!(
            "{} exceeds maximum encoded header size: {} > {} bytes",
            label,
            bytes.len(),
            MAX_CHECKPOINT_HEADER_RLP_BYTES
        ));
    }
    *total_header_bytes = total_header_bytes.saturating_add(bytes.len());
    if *total_header_bytes > MAX_CHECKPOINT_BUNDLE_HEADER_BYTES {
        return Err(format!(
            "checkpoint bundle total header bytes ({}) exceed maximum ({} bytes)",
            *total_header_bytes, MAX_CHECKPOINT_BUNDLE_HEADER_BYTES
        ));
    }
    Ok(bytes)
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
    pub checkpoint_commitment: H256,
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
    /// Compute the canonical commitment hash covering `version`,
    /// `true_genesis_hash`, `era_epoch_count`, `era_epoch`, `era_pivot_hash`,
    /// `era_genesis_start_block_number`, the exact ordered
    /// `executed_epoch_sets`, and every boundary header's local status in
    /// canonical hash order.
    ///
    /// Rejects duplicate `executed_epoch_sets` epochs or duplicate
    /// `boundary_headers` hashes instead of silently overwriting entries.
    pub fn checkpoint_commitment_hash(&self) -> Result<H256, String> {
        let mut map: BTreeMap<u64, Vec<H256>> = BTreeMap::new();
        for (epoch, hashes) in &self.executed_epoch_sets {
            if map.insert(*epoch, hashes.clone()).is_some() {
                return Err(format!(
                    "duplicate epoch {} in executed_epoch_sets",
                    epoch
                ));
            }
        }
        let mut boundary_statuses: BTreeMap<H256, u8> = BTreeMap::new();
        for entry in &self.boundary_headers {
            if boundary_statuses
                .insert(entry.hash, entry.local_info.status)
                .is_some()
            {
                return Err(format!(
                    "duplicate boundary header hash {:?}",
                    entry.hash
                ));
            }
        }
        Ok(compute_checkpoint_commitment(
            self.version,
            self.true_genesis_hash,
            self.era_epoch_count,
            self.era_epoch,
            self.era_pivot_hash,
            self.era_genesis_start_block_number,
            self.stable_epoch,
            self.stable_hash,
            self.stable_state_root,
            self.trusted_blame_block,
            &self.stable_header_rlp,
            self.stable_local_info.status,
            &map,
            &boundary_statuses,
        ))
    }

    /// Extract the current era checkpoint bundle from a synced node's database.
    ///
    /// When `min_pivot_epoch` is provided (e.g. the PoW height of
    /// `era_genesis.pos_reference()`'s pivot decision), the extracted parent
    /// pivot chain and `executed_epoch_sets` are extended back to at least
    /// that epoch (bounded by [`MAX_PRE_CHECKPOINT_PIVOT_DEPTH`]).
    pub fn extract_from_data_manager(
        data_man: &BlockDataManager, era_epoch_count: u64,
        pow_config: &ProofOfWorkConfig, trusted_blame_block: Option<H256>,
        min_pivot_epoch: Option<u64>,
    ) -> Result<Self, String> {
        Self::extract_from_data_manager_for_era(
            data_man,
            era_epoch_count,
            pow_config,
            trusted_blame_block,
            min_pivot_epoch,
            None,
        )
        .map_err(|e| e.to_string())
    }

    /// Same as [`Self::extract_from_data_manager`], returning
    /// [`ExtractCheckpointError::EraChanged`] if the current consensus era
    /// differs from `expected_era_pivot_hash`.
    pub fn extract_from_data_manager_for_era(
        data_man: &BlockDataManager, era_epoch_count: u64,
        pow_config: &ProofOfWorkConfig, trusted_blame_block: Option<H256>,
        min_pivot_epoch: Option<u64>, expected_era_pivot_hash: Option<H256>,
    ) -> Result<Self, ExtractCheckpointError> {
        Self::extract_from_data_manager_for_era_with_cancel(
            data_man,
            era_epoch_count,
            pow_config,
            trusted_blame_block,
            min_pivot_epoch,
            expected_era_pivot_hash,
            None,
        )
    }

    /// Same as [`Self::extract_from_data_manager_for_era`], cooperatively
    /// aborting with [`ExtractCheckpointError::Cancelled`] when `cancel` is
    /// observed as `true`.
    pub fn extract_from_data_manager_for_era_with_cancel(
        data_man: &BlockDataManager, era_epoch_count: u64,
        pow_config: &ProofOfWorkConfig, trusted_blame_block: Option<H256>,
        min_pivot_epoch: Option<u64>, expected_era_pivot_hash: Option<H256>,
        cancel: Option<&AtomicBool>,
    ) -> Result<Self, ExtractCheckpointError> {
        if is_cancelled(cancel) {
            return Err(ExtractCheckpointError::Cancelled);
        }
        if era_epoch_count == 0 {
            return Err("era_epoch_count must be > 0".to_string().into());
        }
        let true_genesis_hash = data_man.true_genesis.hash();
        let era_pivot_hash = data_man.get_cur_consensus_era_genesis_hash();
        if let Some(expected) = expected_era_pivot_hash {
            if era_pivot_hash != expected {
                return Err(ExtractCheckpointError::EraChanged);
            }
        }
        if era_pivot_hash == true_genesis_hash {
            return Err(
                "No non-zero era checkpoint is available yet"
                    .to_string()
                    .into(),
            );
        }
        let stable_hash = data_man.get_cur_consensus_era_stable_hash();
        let inner_res = (|| -> Result<Self, String> {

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
        if era_genesis_local_info.get_status() != BlockStatus::Valid {
            return Err(format!(
                "era_genesis local_info status must be Valid (got {})",
                era_genesis_local_info.get_status().to_db_status()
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
        if stable_local_info.get_status() != BlockStatus::Valid {
            return Err(format!(
                "stable local_info status must be Valid (got {})",
                stable_local_info.get_status().to_db_status()
            ));
        }

        let stable_state_root = data_man
            .get_epoch_execution_commitment_with_db(&stable_hash)
            .map(|c| {
                c.state_root_with_aux_info
                    .state_root
                    .compute_state_root_hash()
            });

        let required_reward_start = required_reward_start_epoch(era_epoch);
        let diff_period =
            pow_config.difficulty_adjustment_epoch_period(era_epoch);
        let diff_period_start =
            required_difficulty_period_start(era_epoch, diff_period);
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
        let mut required_epoch_set_start = required_reward_start
            .min(diff_period_start.saturating_add(1).max(1));
        if let Some(f) = min_pivot_epoch {
            if f > 0 && f < era_epoch {
                required_epoch_set_start = required_epoch_set_start.min(f);
            }
        }
        if required_epoch_set_start < min_supported_pivot {
            return Err(format!(
                "required pre-checkpoint epoch set start {} exceeds MAX_PRE_CHECKPOINT_PIVOT_DEPTH ({}) before era_epoch {}",
                required_epoch_set_start, MAX_PRE_CHECKPOINT_PIVOT_DEPTH, era_epoch
            ));
        }
        let required_pre_window_pivot =
            required_epoch_set_start.saturating_sub(1).max(1);
        let required_pivot_header_start =
            required_pre_window_pivot.min(diff_period_start.max(1));
        let pivot_floor = required_pivot_header_start.min(boundary_start);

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

        let mut total_header_bytes = 0usize;
        let era_genesis_header_rlp = encode_checked_checkpoint_header(
            era_genesis_header.as_ref(),
            "era_genesis_header_rlp",
            &mut total_header_bytes,
        )?;
        let stable_header_rlp = encode_checked_checkpoint_header(
            stable_header.as_ref(),
            "stable_header_rlp",
            &mut total_header_bytes,
        )?;

        let mut boundary_headers = Vec::new();
        let mut bfs_queue = VecDeque::new();
        bfs_queue.push_back(era_genesis_header.clone());

        if era_epoch > 1 {
            let mut cur_hash = *era_genesis_header.parent_hash();
            let mut expected_height = era_epoch - 1;
            while expected_height >= pivot_floor && cur_hash != true_genesis_hash
            {
                check_cancelled_str(cancel)?;
                let header = data_man
                    .block_header_by_hash(&cur_hash)
                    .ok_or_else(|| {
                        format!(
                            "missing required pre-checkpoint pivot header {:?} at height {}",
                            cur_hash, expected_height
                        )
                    })?;
                if header.height() != expected_height {
                    return Err(format!(
                        "pre-checkpoint pivot header {:?} height mismatch: expected {}, got {}",
                        cur_hash, expected_height, header.height()
                    ));
                }
                let local_info = data_man
                    .local_block_info_by_hash(&cur_hash)
                    .ok_or_else(|| {
                        format!(
                            "missing required pre-checkpoint pivot local_block_info {:?} at height {}",
                            cur_hash, expected_height
                        )
                    })?;
                if local_info.get_status() != BlockStatus::Valid {
                    return Err(format!(
                        "pre-checkpoint pivot header {:?} at height {} must be Valid (got status {})",
                        cur_hash,
                        expected_height,
                        local_info.get_status().to_db_status()
                    ));
                }
                if local_info.get_seq_num() >= era_seq_num {
                    return Err(format!(
                        "pre-checkpoint pivot header {:?} at height {} has seq_num {} >= era_genesis seq_num {}",
                        cur_hash, expected_height, local_info.get_seq_num(), era_seq_num
                    ));
                }

                parent_pivot_chain.insert(expected_height, cur_hash);
                if seen_hashes.insert(cur_hash) {
                    let header_rlp = encode_checked_checkpoint_header(
                        header.as_ref(),
                        "boundary_headers.header_rlp",
                        &mut total_header_bytes,
                    )?;
                    boundary_headers.push(CheckpointBoundaryHeader {
                        hash: cur_hash,
                        header_rlp,
                        local_info: CheckpointLocalBlockInfo::from(local_info),
                    });
                    if expected_height >= boundary_start || expected_height == 1
                    {
                        bfs_queue.push_back(header.clone());
                    }
                }
                if expected_height == 1 {
                    break;
                }
                cur_hash = *header.parent_hash();
                expected_height -= 1;
            }
            if expected_height >= pivot_floor && cur_hash == true_genesis_hash {
                return Err(format!(
                    "pre-checkpoint pivot chain terminated at genesis prematurely before height {}",
                    pivot_floor
                ));
            }
        }

        // Collect required executed_epoch_sets strictly for
        // `required_epoch_set_start..=era_epoch` (never post-era epochs).
        let mut epoch_sets_map: BTreeMap<u64, Vec<H256>> = BTreeMap::new();
        for epoch in required_epoch_set_start..=era_epoch {
            check_cancelled_str(cancel)?;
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
        validate_era_start_block_number(
            era_genesis_start_block_number,
            era_epoch,
            &epoch_sets_map,
        )?;

        // Ensure every member of `executed_epoch_sets` (and any intermediate
        // DAG connectors needed to reach it from its epoch pivot without
        // stepping into earlier epochs) is included in `boundary_headers`.
        let mut past_of_prev: HashSet<H256> = HashSet::new();
        past_of_prev.insert(true_genesis_hash);
        if required_epoch_set_start > 1 {
            if let Some(prev_pivot) =
                parent_pivot_chain.get(&(required_epoch_set_start - 1))
            {
                past_of_prev.insert(*prev_pivot);
            }
        }
        for (epoch, hashes) in &epoch_sets_map {
            check_cancelled_str(cancel)?;
            let pivot_hash = parent_pivot_chain[epoch];
            let pivot_hdr = data_man
                .block_header_by_hash(&pivot_hash)
                .ok_or_else(|| {
                    format!(
                        "missing pivot header {:?} for epoch {}",
                        pivot_hash, epoch
                    )
                })?;

            // Validate every target exists and is eligible before traversal.
            let mut remaining: HashSet<H256> = HashSet::new();
            for h in hashes {
                if *h == pivot_hash {
                    continue;
                }
                let (Some(_), Some(local_info)) = (
                    data_man.block_header_by_hash(h),
                    data_man.local_block_info_by_hash(h),
                ) else {
                    return Err(format!(
                        "missing header/local_info for epoch {} member {:?}",
                        epoch, h
                    ));
                };
                if !matches!(
                    local_info.get_status(),
                    BlockStatus::Valid | BlockStatus::PartialInvalid
                ) {
                    return Err(format!(
                        "epoch {} member {:?} has disallowed status {}",
                        epoch,
                        h,
                        local_info.get_status().to_db_status()
                    ));
                }
                if local_info.get_seq_num() >= era_seq_num {
                    return Err(format!(
                        "epoch {} member {:?} seq_num {} >= era_genesis seq_num {}",
                        epoch,
                        h,
                        local_info.get_seq_num(),
                        era_seq_num
                    ));
                }
                remaining.insert(*h);
            }

            if !remaining.is_empty() {
                let prev_pivot = if *epoch > 1 {
                    parent_pivot_chain.get(&(*epoch - 1)).copied()
                } else {
                    None
                };
                let mut visited: HashSet<H256> = HashSet::new();
                visited.insert(pivot_hash);
                let mut parent_map: HashMap<H256, H256> = HashMap::new();
                let mut search_q: VecDeque<(H256, Arc<BlockHeader>)> =
                    VecDeque::new();
                search_q.push_back((pivot_hash, pivot_hdr.clone()));

                while let Some((cur_h, cur_hdr)) = search_q.pop_front() {
                    check_cancelled_str(cancel)?;
                    if remaining.is_empty() {
                        break;
                    }
                    for next_h in std::iter::once(*cur_hdr.parent_hash())
                        .chain(cur_hdr.referee_hashes().iter().copied())
                    {
                        if next_h == true_genesis_hash
                            || Some(next_h) == prev_pivot
                            || past_of_prev.contains(&next_h)
                            || visited.contains(&next_h)
                        {
                            continue;
                        }
                        if visited.len() >= MAX_BOUNDARY_HEADERS {
                            return Err(format!(
                                "DAG traversal for epoch {} exceeded MAX_BOUNDARY_HEADERS ({})",
                                epoch, MAX_BOUNDARY_HEADERS
                            ));
                        }
                        // Mark candidates visited before DB/epoch lookups so
                        // rejected older parents/referees are not re-decoded
                        // via multiple side blocks and count toward the bound.
                        visited.insert(next_h);
                        let (Some(next_hdr), Some(next_info)) = (
                            data_man.block_header_by_hash(&next_h),
                            data_man.local_block_info_by_hash(&next_h),
                        ) else {
                            continue;
                        };
                        if !matches!(
                            next_info.get_status(),
                            BlockStatus::Valid | BlockStatus::PartialInvalid
                        ) || next_info.get_seq_num() >= era_seq_num
                        {
                            continue;
                        }
                        if !remaining.contains(&next_h) {
                            if let Some(ep) = data_man.block_epoch_number(&next_h)
                            {
                                if ep < *epoch {
                                    continue;
                                }
                            }
                        }
                        parent_map.insert(next_h, cur_h);
                        remaining.remove(&next_h);
                        search_q.push_back((next_h, next_hdr));
                    }
                }

                if !remaining.is_empty() {
                    return Err(format!(
                        "could not reach {} member(s) of executed_epoch_sets for epoch {} from pivot {:?}",
                        remaining.len(),
                        epoch,
                        pivot_hash
                    ));
                }

                // Materialize every target and its connecting path into
                // `boundary_headers`.
                for h in hashes {
                    check_cancelled_str(cancel)?;
                    if *h == pivot_hash {
                        continue;
                    }
                    let mut cur = *h;
                    while cur != pivot_hash {
                        if seen_hashes.insert(cur) {
                            if boundary_headers.len() >= MAX_BOUNDARY_HEADERS {
                                return Err(format!(
                                    "boundary_headers exceeded MAX_BOUNDARY_HEADERS ({}) while capturing executed_epoch_sets",
                                    MAX_BOUNDARY_HEADERS
                                ));
                            }
                            let c_hdr = data_man
                                .block_header_by_hash(&cur)
                                .ok_or_else(|| {
                                    format!(
                                        "missing connector header {:?} for epoch {}",
                                        cur, epoch
                                    )
                                })?;
                            let c_info = data_man
                                .local_block_info_by_hash(&cur)
                                .ok_or_else(|| {
                                    format!(
                                        "missing connector local_info {:?} for epoch {}",
                                        cur, epoch
                                    )
                                })?;
                            let header_rlp = encode_checked_checkpoint_header(
                                c_hdr.as_ref(),
                                "boundary_headers.header_rlp",
                                &mut total_header_bytes,
                            )?;
                            boundary_headers.push(CheckpointBoundaryHeader {
                                hash: cur,
                                header_rlp,
                                local_info: CheckpointLocalBlockInfo::from(
                                    c_info,
                                ),
                            });
                            if c_hdr.height() >= boundary_start
                                || c_hdr.height() == 1
                            {
                                bfs_queue.push_back(c_hdr);
                            }
                        }
                        if !past_of_prev.insert(cur) {
                            break;
                        }
                        let Some(next) = parent_map.get(&cur).copied() else {
                            break;
                        };
                        cur = next;
                    }
                }
            }
            past_of_prev.insert(pivot_hash);
        }

        // Explicitly include the direct parent header of every executed
        // reward-window member (regardless of its height relative to
        // `boundary_start`) because `get_blocks_needing_bodies` fetches every
        // reward-window member and catch-up body verification requires its
        // parent header.
        for (epoch, hashes) in &epoch_sets_map {
            if *epoch < required_reward_start {
                continue;
            }
            check_cancelled_str(cancel)?;
            for h in hashes {
                let hdr = if *h == era_pivot_hash {
                    era_genesis_header.clone()
                } else {
                    data_man.block_header_by_hash(h).ok_or_else(|| {
                        format!(
                            "missing header {:?} for reward-window epoch {}",
                            h, epoch
                        )
                    })?
                };
                let parent_hash = *hdr.parent_hash();
                if parent_hash == true_genesis_hash
                    || !seen_hashes.insert(parent_hash)
                {
                    continue;
                }
                if boundary_headers.len() >= MAX_BOUNDARY_HEADERS {
                    return Err(format!(
                        "boundary_headers exceeded MAX_BOUNDARY_HEADERS ({}) while capturing reward-window parent headers",
                        MAX_BOUNDARY_HEADERS
                    ));
                }
                let p_hdr = data_man
                    .block_header_by_hash(&parent_hash)
                    .ok_or_else(|| {
                        format!(
                            "missing parent header {:?} for reward-window epoch {} member {:?}",
                            parent_hash, epoch, h
                        )
                    })?;
                let p_info = data_man
                    .local_block_info_by_hash(&parent_hash)
                    .ok_or_else(|| {
                        format!(
                            "missing parent local_info {:?} for reward-window epoch {} member {:?}",
                            parent_hash, epoch, h
                        )
                    })?;
                if !matches!(
                    p_info.get_status(),
                    BlockStatus::Valid | BlockStatus::PartialInvalid
                ) || p_info.get_seq_num() >= era_seq_num
                {
                    return Err(format!(
                        "parent header {:?} for reward-window epoch {} member {:?} is ineligible (status={}, seq_num={}, era_seq_num={})",
                        parent_hash,
                        epoch,
                        h,
                        p_info.get_status().to_db_status(),
                        p_info.get_seq_num(),
                        era_seq_num
                    ));
                }
                let header_rlp = encode_checked_checkpoint_header(
                    p_hdr.as_ref(),
                    "boundary_headers.header_rlp",
                    &mut total_header_bytes,
                )?;
                boundary_headers.push(CheckpointBoundaryHeader {
                    hash: parent_hash,
                    header_rlp,
                    local_info: CheckpointLocalBlockInfo::from(p_info),
                });
                if p_hdr.height() >= boundary_start || p_hdr.height() == 1 {
                    bfs_queue.push_back(p_hdr);
                }
            }
        }

        // Collect additional referee/DAG boundary headers strictly reachable in
        // `Past(era_genesis)` within `boundary_start..=era_epoch`.
        // Parent edges within `(boundary_start, era_epoch]` (and all
        // non-genesis referees when `boundary_start <= 1` or at height 1) are
        // required by the verifier, so fail loudly instead of silently
        // omitting them.
        let drain_bfs = |bfs_queue: &mut VecDeque<Arc<BlockHeader>>,
                             seen_hashes: &mut HashSet<H256>,
                             boundary_headers: &mut Vec<CheckpointBoundaryHeader>,
                             total_header_bytes: &mut usize|
         -> Result<(), String> {
            while let Some(hdr) = bfs_queue.pop_front() {
                check_cancelled_str(cancel)?;
                let parent_hash = *hdr.parent_hash();
                let parent_required = hdr.height() > boundary_start
                    && parent_hash != true_genesis_hash;
                if parent_hash != true_genesis_hash
                    && !seen_hashes.contains(&parent_hash)
                {
                    match (
                        data_man.block_header_by_hash(&parent_hash),
                        data_man.local_block_info_by_hash(&parent_hash),
                    ) {
                        (Some(child_hdr), Some(local_info)) => {
                            if child_hdr.height() < boundary_start
                                || !matches!(
                                    local_info.get_status(),
                                    BlockStatus::Valid
                                        | BlockStatus::PartialInvalid
                                )
                                || local_info.get_seq_num() >= era_seq_num
                            {
                                if parent_required {
                                    return Err(format!(
                                        "required parent header {:?} for boundary header {:?} (height {}) cannot be included in boundary window",
                                        parent_hash,
                                        hdr.hash(),
                                        hdr.height()
                                    ));
                                }
                            } else {
                                if boundary_headers.len()
                                    >= MAX_BOUNDARY_HEADERS
                                {
                                    return Err(format!(
                                        "boundary_headers exceeded MAX_BOUNDARY_HEADERS ({}) during DAG traversal",
                                        MAX_BOUNDARY_HEADERS
                                    ));
                                }
                                seen_hashes.insert(parent_hash);
                                let header_rlp =
                                    encode_checked_checkpoint_header(
                                        child_hdr.as_ref(),
                                        "boundary_headers.header_rlp",
                                        total_header_bytes,
                                    )?;
                                boundary_headers.push(
                                    CheckpointBoundaryHeader {
                                        hash: parent_hash,
                                        header_rlp,
                                        local_info:
                                            CheckpointLocalBlockInfo::from(
                                                local_info,
                                            ),
                                    },
                                );
                                bfs_queue.push_back(child_hdr);
                            }
                        }
                        _ => {
                            if parent_required {
                                return Err(format!(
                                    "missing required parent header/local_info {:?} for boundary header {:?} at height {}",
                                    parent_hash,
                                    hdr.hash(),
                                    hdr.height()
                                ));
                            }
                            // Parent is optional at boundary_start; fall
                            // through so all in-window referees of `hdr` are
                            // still traversed.
                        }
                    }
                }

                let referee_required = hdr.height() == 1 || boundary_start <= 1;
                for h in hdr.referee_hashes().iter().copied() {
                    if h == true_genesis_hash || seen_hashes.contains(&h) {
                        continue;
                    }
                    let (Some(child_hdr), Some(local_info)) = (
                        data_man.block_header_by_hash(&h),
                        data_man.local_block_info_by_hash(&h),
                    ) else {
                        if referee_required {
                            return Err(format!(
                                "missing required referee header/local_info {:?} for boundary header {:?} at height {}",
                                h,
                                hdr.hash(),
                                hdr.height()
                            ));
                        }
                        continue;
                    };
                    let height_ok =
                        child_hdr.height() >= boundary_start || referee_required;
                    let status_ok = matches!(
                        local_info.get_status(),
                        BlockStatus::Valid | BlockStatus::PartialInvalid
                    );
                    let seq_ok = local_info.get_seq_num() < era_seq_num;
                    if !height_ok || !status_ok || !seq_ok {
                        if referee_required {
                            return Err(format!(
                                "required referee header {:?} for boundary header {:?} (height {}) cannot be included in boundary window",
                                h,
                                hdr.hash(),
                                hdr.height()
                            ));
                        }
                        continue;
                    }
                    if boundary_headers.len() >= MAX_BOUNDARY_HEADERS {
                        return Err(format!(
                            "boundary_headers exceeded MAX_BOUNDARY_HEADERS ({}) during DAG traversal",
                            MAX_BOUNDARY_HEADERS
                        ));
                    }
                    seen_hashes.insert(h);
                    let header_rlp = encode_checked_checkpoint_header(
                        child_hdr.as_ref(),
                        "boundary_headers.header_rlp",
                        total_header_bytes,
                    )?;
                    boundary_headers.push(CheckpointBoundaryHeader {
                        hash: h,
                        header_rlp,
                        local_info: CheckpointLocalBlockInfo::from(local_info),
                    });
                    bfs_queue.push_back(child_hdr);
                }
            }
            Ok(())
        };

        drain_bfs(
            &mut bfs_queue,
            &mut seen_hashes,
            &mut boundary_headers,
            &mut total_header_bytes,
        )?;

        // Preserve witness paths from `pre_window_pivot` to any already
        // included header that executed before the window (and is therefore
        // not in `epoch_sets_map`) but was previously only reachable from
        // `pre_window_pivot` through connectors below `boundary_start`.
        // Without that witness path, the verifier cannot add the header to
        // `past_of_prev_pivot` and falsely treats it as newly executed when a
        // later in-window block references it.
        if required_epoch_set_start > 1 {
            if let Some(pre_window_pivot) =
                parent_pivot_chain.get(&(required_epoch_set_start - 1)).copied()
            {
                let in_window_epoch_members: HashSet<H256> = epoch_sets_map
                    .values()
                    .flat_map(|hs| hs.iter().copied())
                    .collect();
                let skipped_scan_epochs: Vec<u64> =
                    epoch_sets_map.keys().copied().collect();
                let mut skipped_scan_idx = 0usize;
                let mut in_window_skipped_members: HashSet<H256> =
                    HashSet::new();
                for _iter in 0..4 {
                    check_cancelled_str(cancel)?;
                    let mut reachable_from_pre: HashSet<H256> = HashSet::new();
                    if seen_hashes.contains(&pre_window_pivot) {
                        let mut q = VecDeque::new();
                        reachable_from_pre.insert(pre_window_pivot);
                        q.push_back(pre_window_pivot);
                        while let Some(cur_h) = q.pop_front() {
                            let Some(cur_hdr) =
                                data_man.block_header_by_hash(&cur_h)
                            else {
                                continue;
                            };
                            for next_h in std::iter::once(*cur_hdr.parent_hash())
                                .chain(cur_hdr.referee_hashes().iter().copied())
                            {
                                if next_h != true_genesis_hash
                                    && seen_hashes.contains(&next_h)
                                    && reachable_from_pre.insert(next_h)
                                {
                                    q.push_back(next_h);
                                }
                            }
                        }
                    }

                    let mut needed_targets: HashSet<H256> = boundary_headers
                        .iter()
                        .map(|e| e.hash)
                        .filter(|h| {
                            !reachable_from_pre.contains(h)
                                && !in_window_epoch_members.contains(h)
                                && !in_window_skipped_members.contains(h)
                        })
                        .collect();
                    if needed_targets.is_empty()
                        || reachable_from_pre.is_empty()
                    {
                        break;
                    }
                    // Lazily scan skipped epoch sets only when candidate
                    // witness targets remain, honoring cancellation and
                    // stopping as soon as all candidates are excluded.
                    while !needed_targets.is_empty()
                        && skipped_scan_idx < skipped_scan_epochs.len()
                    {
                        check_cancelled_str(cancel)?;
                        let epoch = skipped_scan_epochs[skipped_scan_idx];
                        skipped_scan_idx += 1;
                        if let Some(skipped) =
                            data_man.skipped_epoch_set_hashes_from_db(epoch)
                        {
                            for h in skipped {
                                if needed_targets.remove(&h) {
                                    in_window_skipped_members.insert(h);
                                }
                            }
                        }
                    }
                    if needed_targets.is_empty() {
                        break;
                    }

                    let mut visited: HashSet<H256> =
                        reachable_from_pre.clone();
                    let mut parent_edge: HashMap<H256, H256> = HashMap::new();
                    let mut found_targets: Vec<H256> = Vec::new();
                    let mut sorted_seeds: Vec<H256> =
                        reachable_from_pre.iter().copied().collect();
                    sorted_seeds.sort_unstable();
                    let mut q: VecDeque<H256> = VecDeque::from(sorted_seeds);
                    let max_visit = MAX_BOUNDARY_HEADERS.saturating_mul(4);
                    let mut budget_exhausted = false;
                    while let Some(cur_h) = q.pop_front() {
                        check_cancelled_str(cancel)?;
                        if visited.len() > max_visit {
                            budget_exhausted = true;
                            break;
                        }
                        let Some(cur_hdr) =
                            data_man.block_header_by_hash(&cur_h)
                        else {
                            continue;
                        };
                        for next_h in std::iter::once(*cur_hdr.parent_hash())
                            .chain(cur_hdr.referee_hashes().iter().copied())
                        {
                            if next_h == true_genesis_hash
                                || !visited.insert(next_h)
                            {
                                continue;
                            }
                            if visited.len() > max_visit {
                                budget_exhausted = true;
                                q.clear();
                                break;
                            }
                            let (Some(_), Some(local_info)) = (
                                data_man.block_header_by_hash(&next_h),
                                data_man.local_block_info_by_hash(&next_h),
                            ) else {
                                continue;
                            };
                            if !matches!(
                                local_info.get_status(),
                                BlockStatus::Valid | BlockStatus::PartialInvalid
                            ) || local_info.get_seq_num() >= era_seq_num
                            {
                                continue;
                            }
                            parent_edge.insert(next_h, cur_h);
                            if needed_targets.contains(&next_h) {
                                found_targets.push(next_h);
                                if found_targets.len() == needed_targets.len() {
                                    q.clear();
                                    break;
                                }
                            }
                            q.push_back(next_h);
                        }
                    }
                    if budget_exhausted
                        && found_targets.len() < needed_targets.len()
                    {
                        return Err(format!(
                            "pre-window witness search exhausted visit budget ({}) with {} unresolved target(s)",
                            max_visit,
                            needed_targets.len() - found_targets.len()
                        ));
                    }

                    found_targets.sort_unstable();
                    let mut added_any = false;
                    for target in found_targets {
                        let mut cur = target;
                        while !reachable_from_pre.contains(&cur) {
                            check_cancelled_str(cancel)?;
                            reachable_from_pre.insert(cur);
                            if seen_hashes.insert(cur) {
                                if boundary_headers.len()
                                    >= MAX_BOUNDARY_HEADERS
                                {
                                    return Err(format!(
                                        "boundary_headers exceeded MAX_BOUNDARY_HEADERS ({}) while capturing pre-window connector headers",
                                        MAX_BOUNDARY_HEADERS
                                    ));
                                }
                                let c_hdr = data_man
                                    .block_header_by_hash(&cur)
                                    .ok_or_else(|| {
                                        format!(
                                            "missing pre-window connector header {:?}",
                                            cur
                                        )
                                    })?;
                                let c_info = data_man
                                    .local_block_info_by_hash(&cur)
                                    .ok_or_else(|| {
                                        format!(
                                            "missing pre-window connector local_info {:?}",
                                            cur
                                        )
                                    })?;
                                let header_rlp =
                                    encode_checked_checkpoint_header(
                                        c_hdr.as_ref(),
                                        "boundary_headers.header_rlp",
                                        &mut total_header_bytes,
                                    )?;
                                boundary_headers.push(
                                    CheckpointBoundaryHeader {
                                        hash: cur,
                                        header_rlp,
                                        local_info:
                                            CheckpointLocalBlockInfo::from(
                                                c_info,
                                            ),
                                    },
                                );
                                if c_hdr.height() >= boundary_start
                                    || c_hdr.height() == 1
                                {
                                    bfs_queue.push_back(c_hdr);
                                }
                                added_any = true;
                            }
                            let Some(prev) = parent_edge.get(&cur).copied()
                            else {
                                break;
                            };
                            cur = prev;
                        }
                    }
                    if !added_any {
                        break;
                    }
                    drain_bfs(
                        &mut bfs_queue,
                        &mut seen_hashes,
                        &mut boundary_headers,
                        &mut total_header_bytes,
                    )?;
                }
            }
        }

        // Defense-in-depth: ensure every included boundary header and era
        // genesis has its required parent and required referees present in
        // `boundary_headers`.
        let is_in_boundary = |h: &H256| {
            seen_hashes.contains(h)
                && *h != true_genesis_hash
                && *h != era_pivot_hash
                && *h != stable_hash
        };
        if era_genesis_header.height() > boundary_start
            && *era_genesis_header.parent_hash() != true_genesis_hash
            && !is_in_boundary(era_genesis_header.parent_hash())
        {
            return Err(format!(
                "era genesis {:?} at height {} omits required parent {:?} inside boundary window (start {})",
                era_pivot_hash,
                era_genesis_header.height(),
                era_genesis_header.parent_hash(),
                boundary_start
            ));
        }
        if era_genesis_header.height() == 1 || boundary_start <= 1 {
            for ref_hash in era_genesis_header.referee_hashes() {
                if *ref_hash != true_genesis_hash && !is_in_boundary(ref_hash) {
                    return Err(format!(
                        "era genesis {:?} at height {} omits required non-genesis referee {:?}",
                        era_pivot_hash,
                        era_genesis_header.height(),
                        ref_hash
                    ));
                }
            }
        }
        for entry in &boundary_headers {
            check_cancelled_str(cancel)?;
            let hdr = data_man
                .block_header_by_hash(&entry.hash)
                .ok_or_else(|| {
                    format!(
                        "missing boundary header {:?} during completeness check",
                        entry.hash
                    )
                })?;
            if hdr.height() > boundary_start
                && *hdr.parent_hash() != true_genesis_hash
                && !is_in_boundary(hdr.parent_hash())
            {
                return Err(format!(
                    "boundary header {:?} at height {} omits required parent {:?} inside boundary window (start {})",
                    entry.hash,
                    hdr.height(),
                    hdr.parent_hash(),
                    boundary_start
                ));
            }
            if hdr.height() == 1 || boundary_start <= 1 {
                for ref_hash in hdr.referee_hashes() {
                    if *ref_hash != true_genesis_hash
                        && !is_in_boundary(ref_hash)
                    {
                        return Err(format!(
                            "boundary header {:?} at height {} omits required non-genesis referee {:?}",
                            entry.hash,
                            hdr.height(),
                            ref_hash
                        ));
                    }
                }
            }
        }

        let stable_local_info =
            CheckpointLocalBlockInfo::from(stable_local_info);
        let boundary_statuses: BTreeMap<H256, u8> = boundary_headers
            .iter()
            .map(|entry| (entry.hash, entry.local_info.status))
            .collect();
        let checkpoint_commitment = compute_checkpoint_commitment(
            CHECKPOINT_BUNDLE_VERSION,
            true_genesis_hash,
            era_epoch_count,
            era_epoch,
            era_pivot_hash,
            era_genesis_start_block_number,
            stable_epoch,
            stable_hash,
            stable_state_root,
            trusted_blame_block,
            &stable_header_rlp,
            stable_local_info.status,
            &epoch_sets_map,
            &boundary_statuses,
        );
        let executed_epoch_sets: Vec<(u64, Vec<H256>)> =
            epoch_sets_map.into_iter().collect();

        Ok(Self {
            version: CHECKPOINT_BUNDLE_VERSION,
            true_genesis_hash,
            era_epoch_count,
            era_epoch,
            era_pivot_hash,
            checkpoint_commitment,
            stable_epoch,
            stable_hash,
            trusted_blame_block,
            era_genesis_header_rlp,
            era_genesis_local_info: CheckpointLocalBlockInfo::from(
                era_genesis_local_info,
            ),
            era_genesis_start_block_number,
            stable_header_rlp,
            stable_local_info,
            stable_state_root,
            executed_epoch_sets,
            boundary_headers,
        })
        })();

        if is_cancelled(cancel) {
            return Err(ExtractCheckpointError::Cancelled);
        }
        if let Some(expected) = expected_era_pivot_hash {
            if data_man.get_cur_consensus_era_genesis_hash() != expected
                || data_man.get_cur_consensus_era_stable_hash() != stable_hash
            {
                return Err(ExtractCheckpointError::EraChanged);
            }
        }
        let bundle = inner_res.map_err(ExtractCheckpointError::Failed)?;
        // Re-verify all mutable markers read across independent DB lookups so
        // concurrent updates cannot produce an inconsistent bundle.
        if is_cancelled(cancel) {
            return Err(ExtractCheckpointError::Cancelled);
        }
        if data_man.get_cur_consensus_era_genesis_hash()
            != bundle.era_pivot_hash
            || data_man.get_cur_consensus_era_stable_hash()
                != bundle.stable_hash
            || data_man
                .local_block_info_by_hash(&bundle.era_pivot_hash)
                .map(CheckpointLocalBlockInfo::from)
                .as_ref()
                != Some(&bundle.era_genesis_local_info)
            || data_man
                .get_epoch_execution_context(&bundle.era_pivot_hash)
                .map(|c| c.start_block_number)
                != Some(bundle.era_genesis_start_block_number)
            || data_man
                .local_block_info_by_hash(&bundle.stable_hash)
                .map(CheckpointLocalBlockInfo::from)
                .as_ref()
                != Some(&bundle.stable_local_info)
            || data_man
                .get_epoch_execution_commitment_with_db(&bundle.stable_hash)
                .map(|c| {
                    c.state_root_with_aux_info
                        .state_root
                        .compute_state_root_hash()
                })
                != bundle.stable_state_root
        {
            return Err(ExtractCheckpointError::EraChanged);
        }
        for (ep, hashes) in &bundle.executed_epoch_sets {
            if is_cancelled(cancel) {
                return Err(ExtractCheckpointError::Cancelled);
            }
            if data_man.executed_epoch_set_hashes_from_db(*ep).as_ref()
                != Some(hashes)
            {
                return Err(ExtractCheckpointError::EraChanged);
            }
        }
        if is_cancelled(cancel) {
            return Err(ExtractCheckpointError::Cancelled);
        }
        if data_man.get_cur_consensus_era_genesis_hash()
            != bundle.era_pivot_hash
            || data_man.get_cur_consensus_era_stable_hash()
                != bundle.stable_hash
        {
            return Err(ExtractCheckpointError::EraChanged);
        }
        Ok(bundle)
    }

    /// Validate all structural, chain-parameter, trusted-commitment,
    /// PoW/header, difficulty-window, exact epoch-set ordering/membership, and
    /// RLP header hash invariants of this bundle before applying it to a fresh
    /// DB.
    pub fn validate_and_verify(
        &self, expected_true_genesis: H256, expected_era_epoch_count: u64,
        expected_trusted_hash: H256, verification_config: &VerificationConfig,
        pow_config: &ProofOfWorkConfig, pow: &PowComputer, is_consortium: bool,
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
        if expected_trusted_hash.is_zero() {
            return Err("expected_trusted_hash must be non-zero".into());
        }
        // Validate collection bounds before allocating/cloning inside
        // `checkpoint_commitment_hash()`.
        let max_epoch_sets = (MAX_PRE_CHECKPOINT_PIVOT_DEPTH as usize) + 1;
        if self.executed_epoch_sets.is_empty()
            || self.executed_epoch_sets.len() > max_epoch_sets
        {
            return Err(format!(
                "executed_epoch_sets length ({}) must be in 1..={}",
                self.executed_epoch_sets.len(),
                max_epoch_sets
            ));
        }
        for (epoch, hashes) in &self.executed_epoch_sets {
            if hashes.is_empty() || hashes.len() > EPOCH_EXECUTED_BLOCK_BOUND {
                return Err(format!(
                    "executed_epoch_sets for epoch {} has {} blocks (must be in 1..={})",
                    epoch,
                    hashes.len(),
                    EPOCH_EXECUTED_BLOCK_BOUND
                ));
            }
        }
        if self.boundary_headers.len() > MAX_BOUNDARY_HEADERS {
            return Err(format!(
                "bundle contains too many boundary_headers: {} (max {})",
                self.boundary_headers.len(),
                MAX_BOUNDARY_HEADERS
            ));
        }
        // Bound per-header encoded RLP sizes and total bundle header bytes
        // using the same explicit wire-size limit as extraction and JSON
        // deserialization, leaving custom-data length validation to
        // `verify_header_params`.
        let mut total_header_bytes = 0usize;
        for (label, bytes) in [
            ("era_genesis_header_rlp", self.era_genesis_header_rlp.as_slice()),
            ("stable_header_rlp", self.stable_header_rlp.as_slice()),
        ] {
            if bytes.len() > MAX_CHECKPOINT_HEADER_RLP_BYTES {
                return Err(format!(
                    "{} exceeds maximum encoded header size: {} > {} bytes",
                    label,
                    bytes.len(),
                    MAX_CHECKPOINT_HEADER_RLP_BYTES
                ));
            }
            total_header_bytes = total_header_bytes.saturating_add(bytes.len());
        }
        for (idx, entry) in self.boundary_headers.iter().enumerate() {
            let len = entry.header_rlp.len();
            if len > MAX_CHECKPOINT_HEADER_RLP_BYTES {
                return Err(format!(
                    "boundary_headers[{}].header_rlp ({:?}) exceeds maximum encoded header size: {} > {} bytes",
                    idx, entry.hash, len, MAX_CHECKPOINT_HEADER_RLP_BYTES
                ));
            }
            total_header_bytes = total_header_bytes.saturating_add(len);
            if total_header_bytes > MAX_CHECKPOINT_BUNDLE_HEADER_BYTES {
                return Err(format!(
                    "checkpoint bundle total header bytes ({}) exceed maximum ({} bytes)",
                    total_header_bytes, MAX_CHECKPOINT_BUNDLE_HEADER_BYTES
                ));
            }
        }
        if total_header_bytes > MAX_CHECKPOINT_BUNDLE_HEADER_BYTES {
            return Err(format!(
                "checkpoint bundle total header bytes ({}) exceed maximum ({} bytes)",
                total_header_bytes, MAX_CHECKPOINT_BUNDLE_HEADER_BYTES
            ));
        }
        let computed_commitment = self.checkpoint_commitment_hash()?;
        if self.checkpoint_commitment != computed_commitment {
            return Err(format!(
                "checkpoint_commitment mismatch: bundle claims {:?}, computed {:?}",
                self.checkpoint_commitment, computed_commitment
            ));
        }
        if computed_commitment != expected_trusted_hash {
            return Err(format!(
                "checkpoint trusted commitment mismatch: expected {:?}, got {:?}",
                expected_trusted_hash, computed_commitment
            ));
        }

        let verify_header_basic = |label: &str,
                                   header: &mut BlockHeader|
         -> Result<(), String> {
            if header.height() == 0 {
                return Err(format!("{} header height must be > 0", label));
            }
            if !is_consortium {
                verification_config
                    .verify_header_params(pow, header)
                    .map_err(|e| {
                        format!(
                            "{} header {:?} failed parameter/PoW verification: {}",
                            label,
                            header.hash(),
                            e
                        )
                    })?;
            } else {
                if header.referee_hashes().len()
                    > verification_config.referee_bound
                {
                    return Err(format!(
                        "{} header {:?} has too many referees: {} (max {})",
                        label,
                        header.hash(),
                        header.referee_hashes().len(),
                        verification_config.referee_bound
                    ));
                }
                let mut seen_refs = HashSet::with_capacity(
                    1 + header.referee_hashes().len(),
                );
                seen_refs.insert(*header.parent_hash());
                for r in header.referee_hashes() {
                    if !seen_refs.insert(*r) {
                        return Err(format!(
                            "{} header {:?} has duplicate parent/referee hash {:?}",
                            label,
                            header.hash(),
                            r
                        ));
                    }
                }
            }
            Ok(())
        };

        let mut era_genesis_header: BlockHeader =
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

        let mut stable_header: BlockHeader =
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

        verify_header_basic("era_genesis", &mut era_genesis_header)?;
        verify_header_basic("stable", &mut stable_header)?;

        let era_genesis_local_info = self
            .era_genesis_local_info
            .try_into_local_block_info(None)?;
        if era_genesis_local_info.get_status() != BlockStatus::Valid {
            return Err(format!(
                "era_genesis local_info status must be Valid (got {})",
                era_genesis_local_info.get_status().to_db_status()
            ));
        }
        let stable_local_info =
            self.stable_local_info.try_into_local_block_info(Some(0))?;
        if stable_local_info.get_status() != BlockStatus::Valid {
            return Err(format!(
                "stable local_info status must be Valid (got {})",
                stable_local_info.get_status().to_db_status()
            ));
        }

        if self.boundary_headers.len() > MAX_BOUNDARY_HEADERS {
            return Err(format!(
                "too many boundary_headers: {} (max {})",
                self.boundary_headers.len(),
                MAX_BOUNDARY_HEADERS
            ));
        }

        let era_seq_num = era_genesis_local_info.get_seq_num();
        let mut decoded_boundary: HashMap<H256, usize> =
            HashMap::with_capacity(self.boundary_headers.len());
        let mut boundary_headers: Vec<(H256, BlockHeader, LocalBlockInfo)> =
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
            let mut header: BlockHeader =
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
            verify_header_basic("boundary", &mut header)?;
            let local_info =
                entry.local_info.try_into_local_block_info(Some(0))?;
            if !matches!(
                local_info.get_status(),
                BlockStatus::Valid | BlockStatus::PartialInvalid
            ) {
                return Err(format!(
                    "boundary header {:?} status must be Valid or PartialInvalid (got {})",
                    entry.hash,
                    local_info.get_status().to_db_status()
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
            boundary_headers.push((entry.hash, header, local_info));
            decoded_boundary.insert(entry.hash, idx);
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
                if let Some(&idx) = decoded_boundary.get(&h) {
                    let (_, b_hdr, _) = &boundary_headers[idx];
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

        // Compute required epoch windows before structural validation so we
        // can reject omitted parents and referees inside the guaranteed
        // full-BFS boundary window.
        let required_reward_start = required_reward_start_epoch(self.era_epoch);
        let diff_period =
            pow_config.difficulty_adjustment_epoch_period(self.era_epoch);
        let diff_period_start =
            required_difficulty_period_start(self.era_epoch, diff_period);
        let required_epoch_set_start = required_reward_start
            .min(diff_period_start.saturating_add(1).max(1));
        let required_pivot_header_start =
            required_epoch_set_start.min(diff_period_start.max(1));
        let boundary_floor = self
            .era_epoch
            .saturating_sub(DEFAULT_BOUNDARY_HEADER_WINDOW)
            .max(1);

        // Enforce graph-ready structural rules (height, parent timestamp,
        // gas limit bounds, and seq_num ordering) across era_genesis and all
        // boundary headers whose parent/referees are present.
        let params = verification_config.common_params();
        let gas_limit_divisor = params.gas_limit_bound_divisor;
        let min_gas_limit = params.min_gas_limit;
        let validate_structural = |hash: H256,
                                   hdr: &BlockHeader,
                                   local_info: &LocalBlockInfo,
                                   is_boundary: bool|
         -> Result<(), String> {
            if hdr.height() == 0 {
                return Err(format!("header {:?} height must be > 0", hash));
            }
            if is_boundary
                && (hdr.parent_hash() == &self.era_pivot_hash
                    || hdr.referee_hashes().contains(&self.era_pivot_hash))
            {
                return Err(format!(
                    "boundary header {:?} must not reference era_pivot_hash",
                    hash
                ));
            }
            if hdr.parent_hash() == &expected_true_genesis {
                if hdr.height() != 1 {
                    return Err(format!(
                        "header {:?} has true_genesis parent but height {} != 1",
                        hash,
                        hdr.height()
                    ));
                }
                if !is_consortium {
                    let (min_diff, max_diff) = pow_config
                        .child_difficulty_bounds(
                            0,
                            pow_config.initial_difficulty.into(),
                        );
                    let my_diff = *hdr.difficulty();
                    if my_diff < min_diff || my_diff > max_diff {
                        return Err(format!(
                            "header {:?} difficulty {} outside [{}, {}]",
                            hash, my_diff, min_diff, max_diff
                        ));
                    }
                }
                let genesis_gas_limit =
                    cfx_types::U256::from(cfx_parameters::consensus::GENESIS_GAS_LIMIT);
                let parent_gas_limit = if hdr.height()
                    == params.transition_heights.cip1559
                {
                    genesis_gas_limit
                        .checked_mul(ELASTICITY_MULTIPLIER.into())
                        .ok_or_else(|| {
                            format!(
                                "parent gas_limit overflow for header {:?}",
                                hash
                            )
                        })?
                } else {
                    genesis_gas_limit
                };
                let delta = parent_gas_limit / gas_limit_divisor;
                let gas_upper =
                    parent_gas_limit.saturating_add(delta).saturating_sub(1.into());
                let gas_lower = std::cmp::max(
                    parent_gas_limit.saturating_sub(delta).saturating_add(1.into()),
                    min_gas_limit,
                );
                if *hdr.gas_limit() < gas_lower || *hdr.gas_limit() > gas_upper {
                    return Err(format!(
                        "header {:?} gas_limit {} outside [{}, {}]",
                        hash,
                        hdr.gas_limit(),
                        gas_lower,
                        gas_upper
                    ));
                }
            } else if let Some(&parent_idx) =
                decoded_boundary.get(hdr.parent_hash())
            {
                let (_, parent_hdr, parent_info) =
                    &boundary_headers[parent_idx];
                if parent_hdr.height().checked_add(1) != Some(hdr.height()) {
                    return Err(format!(
                        "header {:?} height {} does not match parent {:?} height {} + 1",
                        hash,
                        hdr.height(),
                        hdr.parent_hash(),
                        parent_hdr.height()
                    ));
                }
                if !is_consortium {
                    let (min_diff, max_diff) = pow_config
                        .child_difficulty_bounds(
                            parent_hdr.height(),
                            *parent_hdr.difficulty(),
                        );
                    let my_diff = *hdr.difficulty();
                    if my_diff < min_diff || my_diff > max_diff {
                        return Err(format!(
                            "header {:?} difficulty {} outside [{}, {}]",
                            hash, my_diff, min_diff, max_diff
                        ));
                    }
                }
                if hdr.timestamp() < parent_hdr.timestamp() {
                    return Err(format!(
                        "header {:?} timestamp {} < parent {:?} timestamp {}",
                        hash,
                        hdr.timestamp(),
                        hdr.parent_hash(),
                        parent_hdr.timestamp()
                    ));
                }
                if parent_info.get_seq_num() >= local_info.get_seq_num() {
                    return Err(format!(
                        "header {:?} seq_num {} must be > parent {:?} seq_num {}",
                        hash,
                        local_info.get_seq_num(),
                        hdr.parent_hash(),
                        parent_info.get_seq_num()
                    ));
                }
                let parent_gas_limit = if hdr.height()
                    == params.transition_heights.cip1559
                {
                    parent_hdr
                        .gas_limit()
                        .checked_mul(ELASTICITY_MULTIPLIER.into())
                        .ok_or_else(|| {
                            format!(
                                "parent gas_limit overflow for header {:?}",
                                hash
                            )
                        })?
                } else {
                    *parent_hdr.gas_limit()
                };
                let delta = parent_gas_limit / gas_limit_divisor;
                let gas_upper =
                    parent_gas_limit.saturating_add(delta).saturating_sub(1.into());
                let gas_lower = std::cmp::max(
                    parent_gas_limit.saturating_sub(delta).saturating_add(1.into()),
                    min_gas_limit,
                );
                if *hdr.gas_limit() < gas_lower || *hdr.gas_limit() > gas_upper {
                    return Err(format!(
                        "header {:?} gas_limit {} outside [{}, {}]",
                        hash,
                        hdr.gas_limit(),
                        gas_lower,
                        gas_upper
                    ));
                }
            } else if hdr.height() == 1 {
                return Err(format!(
                    "header {:?} at height 1 must have true_genesis {:?} as parent (got {:?})",
                    hash,
                    expected_true_genesis,
                    hdr.parent_hash()
                ));
            } else if !is_boundary || hdr.height() > boundary_floor {
                return Err(format!(
                    "header {:?} at height {} omits parent {:?} inside required boundary window (floor {})",
                    hash,
                    hdr.height(),
                    hdr.parent_hash(),
                    boundary_floor
                ));
            }
            for ref_hash in hdr.referee_hashes() {
                if ref_hash == &expected_true_genesis {
                    continue;
                }
                if let Some(&ref_idx) = decoded_boundary.get(ref_hash) {
                    let (_, _, ref_info) = &boundary_headers[ref_idx];
                    if ref_info.get_seq_num() >= local_info.get_seq_num() {
                        return Err(format!(
                            "header {:?} seq_num {} must be > referee {:?} seq_num {}",
                            hash,
                            local_info.get_seq_num(),
                            ref_hash,
                            ref_info.get_seq_num()
                        ));
                    }
                } else if hdr.height() == 1 || boundary_floor <= 1 {
                    // When `boundary_floor > 1`, referees may legitimately
                    // point below the finite BFS boundary window; all
                    // executed epoch-set members in the required window are
                    // separately validated against `decoded_boundary`.
                    return Err(format!(
                        "header {:?} at height {} omits non-genesis referee {:?}",
                        hash,
                        hdr.height(),
                        ref_hash
                    ));
                }
            }
            Ok(())
        };

        validate_structural(
            self.era_pivot_hash,
            &era_genesis_header,
            &era_genesis_local_info,
            false,
        )?;
        for (hash, hdr, info) in &boundary_headers {
            validate_structural(*hash, hdr, info, true)?;
        }

        // Reconstruct the cryptographically linked parent pivot chain back
        // through `decoded_boundary`.
        let mut parent_pivot_chain: BTreeMap<u64, H256> = BTreeMap::new();
        parent_pivot_chain.insert(self.era_epoch, self.era_pivot_hash);
        if self.era_epoch > 1 {
            let mut cur_hash = *era_genesis_header.parent_hash();
            let mut expected_height = self.era_epoch - 1;
            while expected_height >= 1 && cur_hash != expected_true_genesis {
                let Some(&idx) = decoded_boundary.get(&cur_hash) else {
                    break;
                };
                let (_, hdr, _) = &boundary_headers[idx];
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

        // Every pre-checkpoint pivot in `parent_pivot_chain` must be `Valid`
        // (only non-pivot side blocks may be `PartialInvalid`).
        for (height, pivot_hash) in &parent_pivot_chain {
            if *pivot_hash == self.era_pivot_hash {
                continue;
            }
            let status = decoded_boundary
                .get(pivot_hash)
                .ok_or_else(|| {
                    format!(
                        "missing pre-checkpoint pivot header {:?} at height {}",
                        pivot_hash, height
                    )
                })
                .map(|&idx| boundary_headers[idx].2.get_status())?;
            if status != BlockStatus::Valid {
                return Err(format!(
                    "pre-checkpoint pivot header {:?} at height {} must be Valid (got status {})",
                    pivot_hash,
                    height,
                    status.to_db_status()
                ));
            }
        }

        // Validate every entry in `executed_epoch_sets` and collect into a
        // deduplicated map before persisting anything.
        for h in required_pivot_header_start..=self.era_epoch {
            if !parent_pivot_chain.contains_key(&h) {
                return Err(format!(
                    "missing required pre-checkpoint pivot header at height {} (required window {}..={})",
                    h, required_pivot_header_start, self.era_epoch
                ));
            }
        }
        if diff_period_start == 0 {
            if let Some(h1) = parent_pivot_chain.get(&1) {
                let h1_header = if *h1 == self.era_pivot_hash {
                    &era_genesis_header
                } else {
                    match decoded_boundary.get(h1) {
                        Some(&idx) => &boundary_headers[idx].1,
                        None => {
                            return Err(format!(
                                "missing pivot header {:?} at height 1 in boundary headers",
                                h1
                            ));
                        }
                    }
                };
                if h1_header.parent_hash() != &expected_true_genesis {
                    return Err(format!(
                        "pivot header {:?} at height 1 must have true_genesis {:?} as parent",
                        h1, expected_true_genesis
                    ));
                }
            }
        }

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
            if hashes.len() > EPOCH_EXECUTED_BLOCK_BOUND {
                return Err(format!(
                    "executed_epoch_sets for epoch {} has {} blocks (max EPOCH_EXECUTED_BLOCK_BOUND={})",
                    epoch,
                    hashes.len(),
                    EPOCH_EXECUTED_BLOCK_BOUND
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

        let min_epoch = *validated_epoch_sets
            .keys()
            .next()
            .ok_or_else(|| "executed_epoch_sets must be non-empty".to_string())?;
        if min_epoch > required_epoch_set_start {
            return Err(format!(
                "executed_epoch_sets must start at or before required epoch {} (got {})",
                required_epoch_set_start, min_epoch
            ));
        }
        let expected_epoch_count = (self.era_epoch - min_epoch + 1) as usize;
        if validated_epoch_sets.len() != expected_epoch_count {
            return Err(format!(
                "executed_epoch_sets must be contiguous over {}..={} (expected {} entries, got {})",
                min_epoch,
                self.era_epoch,
                expected_epoch_count,
                validated_epoch_sets.len()
            ));
        }
        for epoch in min_epoch..=self.era_epoch {
            if !validated_epoch_sets.contains_key(&epoch) {
                return Err(format!(
                    "executed_epoch_sets missing epoch {} in contiguous window {}..={}",
                    epoch, min_epoch, self.era_epoch
                ));
            }
        }

        // Verify every member of every epoch set is cryptographically in
        // `Past(P_epoch) \ Past(P_{epoch-1})` within the verified headers,
        // matches consensus topological order, belongs to the pivot's era, and
        // omits no provably same-era block when below the execution bound.
        // (`PartialInvalid` non-pivot members are permitted and preserved.)
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum EraRelation {
            SameEra,
            DifferentEra,
            Unknown,
        }
        let mut cached_pivot_era_height: Option<u64> = None;
        let mut era_memo: HashMap<H256, EraRelation> = HashMap::new();
        let get_header = |h: &H256| -> Option<&BlockHeader> {
            if *h == self.era_pivot_hash {
                Some(&era_genesis_header)
            } else {
                decoded_boundary.get(h).map(|&idx| &boundary_headers[idx].1)
            }
        };

        let mut past_of_prev_pivot: HashSet<H256> = HashSet::new();
        past_of_prev_pivot.insert(expected_true_genesis);
        let min_pivot_hash = parent_pivot_chain[&min_epoch];
        let min_pivot_hdr = get_header(&min_pivot_hash).ok_or_else(|| {
            format!("missing min pivot header {:?}", min_pivot_hash)
        })?;
        let pre_parent = *min_pivot_hdr.parent_hash();
        if decoded_boundary.contains_key(&pre_parent)
            && past_of_prev_pivot.insert(pre_parent)
        {
            let mut pre_q: VecDeque<H256> = VecDeque::new();
            pre_q.push_back(pre_parent);
            while let Some(cur_h) = pre_q.pop_front() {
                if let Some(&idx) = decoded_boundary.get(&cur_h) {
                    let (_, cur_hdr, _) = &boundary_headers[idx];
                    for next_h in std::iter::once(*cur_hdr.parent_hash())
                        .chain(cur_hdr.referee_hashes().iter().copied())
                    {
                        if decoded_boundary.contains_key(&next_h)
                            && past_of_prev_pivot.insert(next_h)
                        {
                            pre_q.push_back(next_h);
                        }
                    }
                }
            }
        }

        for epoch in min_epoch..=self.era_epoch {
            let pivot_hash = parent_pivot_chain[&epoch];
            let mut epoch_new_past: HashSet<H256> = HashSet::new();
            let mut q: VecDeque<H256> = VecDeque::new();
            if !past_of_prev_pivot.contains(&pivot_hash) {
                epoch_new_past.insert(pivot_hash);
                q.push_back(pivot_hash);
            }
            while let Some(cur_h) = q.pop_front() {
                let Some(cur_hdr) = get_header(&cur_h) else {
                    continue;
                };
                for next_h in std::iter::once(*cur_hdr.parent_hash())
                    .chain(cur_hdr.referee_hashes().iter().copied())
                {
                    if past_of_prev_pivot.contains(&next_h)
                        || epoch_new_past.contains(&next_h)
                    {
                        continue;
                    }
                    if get_header(&next_h).is_some() {
                        epoch_new_past.insert(next_h);
                        q.push_back(next_h);
                    }
                }
            }

            let supplied = &validated_epoch_sets[&epoch];
            let non_pivot = &supplied[..supplied.len() - 1];
            let non_pivot_set: HashSet<H256> =
                non_pivot.iter().copied().collect();

            for h in supplied {
                if !epoch_new_past.contains(h) {
                    return Err(format!(
                        "executed_epoch_sets for epoch {} contains hash {:?} not in verified Past(P_{}) \\ Past(P_{})",
                        epoch,
                        h,
                        epoch,
                        epoch.saturating_sub(1)
                    ));
                }
            }
            if epoch >= required_reward_start {
                for h in supplied {
                    let hdr = get_header(h).ok_or_else(|| {
                        format!(
                            "missing header {:?} for reward-window epoch {}",
                            h, epoch
                        )
                    })?;
                    let parent_hash = *hdr.parent_hash();
                    if parent_hash != expected_true_genesis
                        && get_header(&parent_hash).is_none()
                    {
                        return Err(format!(
                            "reward-window epoch {} member {:?} at height {} omits parent header {:?} required for catch-up body verification",
                            epoch,
                            h,
                            hdr.height(),
                            parent_hash
                        ));
                    }
                }
            }

            // Verify exact topological order matching
            // `ConsensusGraphInner::compute_blockset_in_own_view_of_epoch`
            // (predecessors = referees + parent, tie-break by block hash).
            let expected_order: Vec<H256> = dag::topological_sort(
                non_pivot_set.clone(),
                |h| {
                    let Some(hdr) = get_header(&h) else {
                        return Vec::new();
                    };
                    let mut preds = hdr.referee_hashes().to_vec();
                    preds.push(*hdr.parent_hash());
                    preds
                },
                |h| h,
            );
            if expected_order.as_slice() != non_pivot {
                return Err(format!(
                    "executed_epoch_sets for epoch {} is not in canonical consensus topological order",
                    epoch
                ));
            }

            // Classify era membership relative to the pivot's era using
            // `parent_pivot_chain` and a memo shared across epochs in the same
            // era (O(|decoded_boundary|) total). Never pre-seed `non_pivot`.
            let pivot_era_height =
                ((epoch - 1) / self.era_epoch_count) * self.era_epoch_count;
            if cached_pivot_era_height != Some(pivot_era_height) {
                era_memo.clear();
                cached_pivot_era_height = Some(pivot_era_height);
            }
            let pivot_era_hash = if pivot_era_height == 0 {
                Some(expected_true_genesis)
            } else {
                parent_pivot_chain.get(&pivot_era_height).copied()
            };
            let classify_era = |start: H256,
                                memo: &mut HashMap<H256, EraRelation>|
             -> EraRelation {
                let mut cur = start;
                let mut path = Vec::new();
                let res = loop {
                    if let Some(&known) = memo.get(&cur) {
                        break known;
                    }
                    if cur == expected_true_genesis {
                        break if pivot_era_height == 0 {
                            EraRelation::SameEra
                        } else {
                            EraRelation::DifferentEra
                        };
                    }
                    let Some(hdr) = get_header(&cur) else {
                        break EraRelation::Unknown;
                    };
                    let h = hdr.height();
                    if h == 0
                        || ((h - 1) / self.era_epoch_count)
                            * self.era_epoch_count
                            != pivot_era_height
                    {
                        break EraRelation::DifferentEra;
                    }
                    if parent_pivot_chain.get(&h) == Some(&cur) {
                        break EraRelation::SameEra;
                    }
                    path.push(cur);
                    let parent = *hdr.parent_hash();
                    if h - 1 == pivot_era_height {
                        break match pivot_era_hash {
                            Some(era_hash) if parent == era_hash => {
                                EraRelation::SameEra
                            }
                            Some(_) => EraRelation::DifferentEra,
                            None => EraRelation::Unknown,
                        };
                    }
                    if parent_pivot_chain.get(&(h - 1)) == Some(&parent) {
                        break EraRelation::SameEra;
                    }
                    cur = parent;
                };
                for node in path {
                    memo.insert(node, res);
                }
                res
            };

            // Unconditionally reject supplied non-pivot members that belong to
            // a different era (e.g. a late referee from the previous era).
            for h in non_pivot {
                if classify_era(*h, &mut era_memo) == EraRelation::DifferentEra {
                    return Err(format!(
                        "executed_epoch_sets for epoch {} contains block {:?} from a different era",
                        epoch, h
                    ));
                }
            }

            // Collect provably same-era candidates in
            // `Past(P_epoch) \ Past(P_{epoch-1})` that were not included in
            // `supplied`.
            let mut extra_same_era: Vec<H256> = Vec::new();
            for candidate in &epoch_new_past {
                if *candidate == pivot_hash
                    || non_pivot_set.contains(candidate)
                {
                    continue;
                }
                if classify_era(*candidate, &mut era_memo)
                    == EraRelation::SameEra
                {
                    extra_same_era.push(*candidate);
                }
            }

            if supplied.len() < EPOCH_EXECUTED_BLOCK_BOUND {
                // Below `EPOCH_EXECUTED_BLOCK_BOUND`, no provably same-era
                // block may be omitted (even if `pivot_era_hash` lies outside
                // the window).
                if let Some(candidate) = extra_same_era.first() {
                    return Err(format!(
                        "executed_epoch_sets for epoch {} is missing same-era block {:?} from verified Past(P_{}) \\ Past(P_{})",
                        epoch,
                        candidate,
                        epoch,
                        epoch.saturating_sub(1)
                    ));
                }
            } else if !extra_same_era.is_empty() {
                // At `EPOCH_EXECUTED_BLOCK_BOUND`, verify that consensus
                // truncation (sort all same-era non-pivot candidates, append
                // pivot, keep the final `EPOCH_EXECUTED_BLOCK_BOUND` entries)
                // produces the exact supplied epoch set.
                let mut full_set = non_pivot_set.clone();
                full_set.extend(extra_same_era.iter().copied());
                let mut full_order: Vec<H256> = dag::topological_sort(
                    full_set,
                    |h| {
                        let Some(hdr) = get_header(&h) else {
                            return Vec::new();
                        };
                        let mut preds = hdr.referee_hashes().to_vec();
                        preds.push(*hdr.parent_hash());
                        preds
                    },
                    |h| h,
                );
                full_order.push(pivot_hash);
                let cut_off = full_order
                    .len()
                    .saturating_sub(EPOCH_EXECUTED_BLOCK_BOUND);
                if &full_order[cut_off..] != supplied.as_slice() {
                    return Err(format!(
                        "executed_epoch_sets for epoch {} does not match canonical EPOCH_EXECUTED_BLOCK_BOUND ({}) truncation",
                        epoch, EPOCH_EXECUTED_BLOCK_BOUND
                    ));
                }
            }

            past_of_prev_pivot.extend(epoch_new_past);
        }

        validate_era_start_block_number(
            self.era_genesis_start_block_number,
            self.era_epoch,
            &validated_epoch_sets,
        )?;

        // Rebase all boundary + era sequence numbers to compact local ranks
        // `1..=K` preserving strict ordering so `set_initial_sequence_number`
        // (`era_seq_num + 1`) and subsequent insertions can never overflow.
        let mut distinct_seqs: BTreeSet<u64> = BTreeSet::new();
        for (_, _, info) in &boundary_headers {
            distinct_seqs.insert(info.get_seq_num());
        }
        distinct_seqs.insert(era_genesis_local_info.get_seq_num());
        let seq_map: HashMap<u64, u64> = distinct_seqs
            .into_iter()
            .enumerate()
            .map(|(idx, old_seq)| (old_seq, (idx as u64) + 1))
            .collect();
        let rebased_era_local_info = LocalBlockInfo::new(
            era_genesis_local_info.get_status(),
            seq_map[&era_genesis_local_info.get_seq_num()],
            era_genesis_local_info.get_instance_id(),
        );
        let rebased_stable_local_info = if self.stable_hash == self.era_pivot_hash
        {
            LocalBlockInfo::new(
                stable_local_info.get_status(),
                rebased_era_local_info.get_seq_num(),
                stable_local_info.get_instance_id(),
            )
        } else {
            stable_local_info
        };
        let rebased_boundary_headers: Vec<(H256, BlockHeader, LocalBlockInfo)> =
            boundary_headers
                .into_iter()
                .map(|(h, hdr, info)| {
                    let rebased_info = LocalBlockInfo::new(
                        info.get_status(),
                        seq_map[&info.get_seq_num()],
                        info.get_instance_id(),
                    );
                    (h, hdr, rebased_info)
                })
                .collect();

        Ok(VerifiedCheckpointBundle {
            era_genesis_header,
            era_genesis_local_info: rebased_era_local_info,
            stable_header,
            stable_local_info: rebased_stable_local_info,
            boundary_headers: rebased_boundary_headers,
            executed_epoch_sets: validated_epoch_sets,
        })
    }

    /// Verify and atomically apply this bundle to a fresh database. Returns
    /// `Ok(true)` if applied, or `Ok(false)` if the DB is already anchored or
    /// contains terminals (idempotent restart).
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
        expected_trusted_hash: H256, verification_config: &VerificationConfig,
        pow_config: &ProofOfWorkConfig, pow: &PowComputer, is_consortium: bool,
    ) -> Result<bool, String> {
        data_man.recover_incomplete_checkpoint_bootstrap()?;
        if !is_fresh_for_checkpoint_sync(data_man)? {
            return Ok(false);
        }

        let verified = self.validate_and_verify(
            data_man.true_genesis.hash(),
            era_epoch_count,
            expected_trusted_hash,
            verification_config,
            pow_config,
            pow,
            is_consortium,
        )?;

        let era_local_info = LocalBlockInfo::new(
            verified.era_genesis_local_info.get_status(),
            verified.era_genesis_local_info.get_seq_num(),
            data_man.get_instance_id(),
        );
        // Initial stable hash starts at era_pivot_hash until ancestry is
        // verified and consensus advances cur_era_stable_height.
        data_man.commit_checkpoint_bootstrap(
            &verified.boundary_headers,
            self.era_pivot_hash,
            self.era_pivot_hash,
            verified.era_genesis_header,
            era_local_info,
            EpochExecutionContext {
                start_block_number: self.era_genesis_start_block_number,
            },
            &verified.executed_epoch_sets,
        )?;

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
    use cfx_types::{address_util::AddressUtil, U256};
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

    fn make_pow() -> Arc<PowComputer> { Arc::new(PowComputer::new(false)) }

    fn make_pow_config() -> ProofOfWorkConfig {
        ProofOfWorkConfig::new(
            true,
            false,
            "disable",
            Some(10),
            String::new(),
            0,
            None,
            1,
            0,
        )
    }

    fn make_verification_config() -> VerificationConfig {
        let mut params = cfx_executor::spec::CommonParams::default();
        params.transition_heights.cip40 = u64::MAX;
        params.transition_heights.cip94h = u64::MAX;
        params.transition_heights.cip112 = u64::MAX;
        params.transition_heights.cip1559 = u64::MAX;
        let machine = Arc::new(cfx_executor::machine::Machine::new_with_builtin(
            params,
            VmFactory::new(1024 * 32),
        ));
        VerificationConfig::new(
            true,
            cfx_parameters::block::REFEREE_DEFAULT_BOUND,
            cfx_parameters::block::MAX_BLOCK_SIZE_IN_BYTES,
            cfx_parameters::consensus::TRANSACTION_DEFAULT_EPOCH_BOUND,
            cfx_parameters::tx_pool::TXPOOL_DEFAULT_NONCE_BITS,
            u64::MAX,
            10,
            machine,
        )
    }

    fn mine_simple_block(
        pow: &PowComputer, vc: &VerificationConfig, parent_hash: H256,
        ref_hashes: Vec<H256>, height: u64, start_nonce: u64, diff: U256,
    ) -> (H256, primitives::Block) {
        let custom = vc.common_params().custom_prefix(height).unwrap_or_default();
        if !custom.is_empty() {
            primitives::block_header::CIP112_TRANSITION_HEIGHT
                .get_or_init(|| vc.common_params().transition_heights.cip112);
        }
        let mut author = cfx_types::Address::zero();
        author.set_user_account_type_bits();
        let mut nonce = start_nonce;
        loop {
            let mut header = primitives::BlockHeaderBuilder::new()
                .with_parent_hash(parent_hash)
                .with_height(height)
                .with_referee_hashes(ref_hashes.clone())
                .with_gas_limit(
                    cfx_parameters::consensus::GENESIS_GAS_LIMIT.into(),
                )
                .with_nonce(U256::from(nonce))
                .with_difficulty(diff)
                .with_adaptive(false)
                .with_author(author)
                .with_custom(custom.clone())
                .build();
            header.compute_hash();
            header.pow_hash = None;
            if vc.verify_pow(pow, &mut header).is_ok() {
                let block = primitives::Block::new(header, vec![]);
                return (block.hash(), block);
            }
            nonce += 1;
        }
    }

    fn make_data_man(dir: &std::path::Path) -> Arc<BlockDataManager> {
        initialize_data_manager(
            dir.to_str().unwrap(),
            DbType::Rocksdb,
            make_pow(),
            VmFactory::new(1024 * 32),
        )
        .0
    }

    pub(crate) fn build_sample_checkpoint_source(
        dir: &std::path::Path, era_epoch_count: u64,
    ) -> (Arc<BlockDataManager>, EraCheckpointBundle) {
        let pow = make_pow();
        let vc = make_verification_config();
        let data_man = make_data_man(dir);
        let genesis_hash = data_man.true_genesis.hash();

        let mut parent = genesis_hash;
        for height in 1..era_epoch_count {
            let (hash, block) = mine_simple_block(
                &pow,
                &vc,
                parent,
                vec![],
                height,
                height * 1000,
                U256::from(10),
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

        let (era_hash, era_block) = mine_simple_block(
            &pow,
            &vc,
            parent,
            vec![],
            era_epoch_count,
            era_epoch_count * 1000,
            U256::from(10),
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
                start_block_number: era_epoch_count,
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
            let (hash, block) = mine_simple_block(
                &pow,
                &vc,
                stable_parent,
                vec![],
                height,
                height * 1000,
                U256::from(10),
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
        let (stable_hash, stable_block) = mine_simple_block(
            &pow,
            &vc,
            stable_parent,
            vec![],
            stable_epoch,
            stable_epoch * 1000,
            U256::from(10),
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
            &make_pow_config(),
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
        let pow_cfg = make_pow_config();

        let status =
            CheckpointStatus::from_data_manager(&data_man, 20, &pow_cfg, None);
        assert!(!status.ready);
        assert_eq!(status.version, CHECKPOINT_BUNDLE_VERSION);
        assert_eq!(status.era_epoch, 0);
        assert_eq!(status.era_pivot_hash, data_man.true_genesis.hash());
        assert_eq!(status.checkpoint_commitment, None);

        assert!(EraCheckpointBundle::extract_from_data_manager(
            &data_man, 20, &pow_cfg, None, None
        )
        .is_err());
    }

    #[test]
    fn test_checkpoint_bundle_roundtrip_and_graph_init() {
        for era_epoch_count in [20u64, 40u64] {
            let src_dir = TempDir::new();
            let dst_dir = TempDir::new();

            let (src_data_man, bundle) =
                build_sample_checkpoint_source(src_dir.path(), era_epoch_count);
            let pow_cfg = make_pow_config();

            let status = CheckpointStatus::from_data_manager(
                &src_data_man,
                era_epoch_count,
                &pow_cfg,
                None,
            );
            assert!(status.ready);
            assert_eq!(status.era_epoch, era_epoch_count);
            assert_eq!(status.stable_epoch, era_epoch_count * 2);
            assert_eq!(
                status.checkpoint_commitment,
                Some(bundle.checkpoint_commitment)
            );
            assert_eq!(
                bundle.checkpoint_commitment,
                bundle.checkpoint_commitment_hash().unwrap()
            );

            // JSON serialization roundtrip.
            let json = serde_json::to_string(&bundle).expect("serialize bundle");
            let decoded: EraCheckpointBundle =
                serde_json::from_str(&json).expect("deserialize bundle");
            assert_eq!(decoded, bundle);

            let dst_data_man = make_data_man(dst_dir.path());
            let pow = make_pow();
            let vc = make_verification_config();
            assert!(is_fresh_for_checkpoint_sync(&dst_data_man).unwrap());
            assert!(decoded
                .apply_to_fresh_db(
                    &dst_data_man,
                    era_epoch_count,
                    bundle.checkpoint_commitment,
                    &vc,
                    &pow_cfg,
                    &pow,
                    false,
                )
                .expect("apply bundle"));
            assert!(!is_fresh_for_checkpoint_sync(&dst_data_man).unwrap());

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
            // strictly less than era_genesis (rebased to compact ranks).
            assert_eq!(
                decoded.boundary_headers.len(),
                (era_epoch_count - 1) as usize
            );
            let b_hash = decoded.boundary_headers[0].hash;
            let b_info = dst_data_man
                .local_block_info_by_hash(&b_hash)
                .expect("boundary local info");
            let era_info = dst_data_man
                .local_block_info_by_hash(&bundle.era_pivot_hash)
                .expect("era local info");
            assert_eq!(b_info.get_instance_id(), 0);
            assert!(b_info.get_seq_num() < era_info.get_seq_num());
            assert!(
                era_info.get_seq_num()
                    <= (decoded.boundary_headers.len() as u64) + 1
            );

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
                    make_pow(),
                    VmFactory::new(1024 * 32),
                );
            sync.recover_graph_from_db();
            assert_eq!(consensus.best_epoch_number(), era_epoch_count);
            // Must not panic when collecting bodies across the reward window.
            let _ = consensus.get_blocks_needing_bodies();

            // Difficulty adjustment across the era boundary must succeed
            // without panicking on NULL arena parent, and the immediate child
            // must activate through consensus.
            let expected_diff = consensus
                .try_expected_difficulty(&bundle.era_pivot_hash)
                .expect("expected difficulty available");
            let initial_best_num = consensus.inner.read().best_block_number();
            let (child_hash, mut child_block) = mine_simple_block(
                &pow,
                &vc,
                bundle.era_pivot_hash,
                vec![],
                era_epoch_count + 1,
                555_000,
                expected_diff,
            );
            let (c_res, _) = sync.insert_block_header(
                &mut child_block.block_header,
                false,
                true,
                true,
                true,
            );
            assert!(matches!(
                c_res,
                crate::sync::synchronization_graph::BlockHeaderInsertionResult::NewValid
            ));
            consensus.on_new_block(&child_hash);
            assert_eq!(consensus.best_epoch_number(), era_epoch_count + 1);
            assert_eq!(consensus.best_block_hash(), child_hash);
            assert_eq!(
                consensus.inner.read().best_block_number(),
                initial_best_num + 1
            );

            // Inserting the distinct stable header on a fresh DB (instance_id == 0)
            // must be treated as NewValid, NOT AlreadyProcessedInConsensus.
            let mut stable_header: BlockHeader =
                rlp::decode(&bundle.stable_header_rlp).expect("decode stable");
            let (res, _) = sync.insert_block_header(
                &mut stable_header,
                false,
                true,
                true,
                true,
            );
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
    }

    #[test]
    fn test_checkpoint_bundle_validation_failures() {
        let src_dir = TempDir::new();
        let era_epoch_count = 20;
        let (src_data_man, bundle) =
            build_sample_checkpoint_source(src_dir.path(), era_epoch_count);
        let true_genesis = src_data_man.true_genesis.hash();
        let trusted = bundle.checkpoint_commitment;
        let pow = make_pow();
        let pow_cfg = make_pow_config();
        let vc = make_verification_config();

        // Wrong version.
        let mut bad = bundle.clone();
        bad.version = CHECKPOINT_BUNDLE_VERSION + 1;
        assert!(bad
            .validate_and_verify(
                true_genesis,
                era_epoch_count,
                trusted,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .is_err());

        // Zero trusted hash rejected.
        assert!(bundle
            .validate_and_verify(
                true_genesis,
                era_epoch_count,
                H256::zero(),
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .is_err());

        // Raw era_pivot_hash (not checkpoint_commitment) rejected.
        assert!(bundle
            .validate_and_verify(
                true_genesis,
                era_epoch_count,
                bundle.era_pivot_hash,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .is_err());

        // Tampering era_genesis_start_block_number (+1) fails commitment check.
        let mut bad = bundle.clone();
        bad.era_genesis_start_block_number += 1;
        assert!(bad
            .validate_and_verify(
                true_genesis,
                era_epoch_count,
                trusted,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .is_err());

        // Wrong true_genesis_hash.
        assert!(bundle
            .validate_and_verify(
                H256::from_low_u64_be(0xdead),
                era_epoch_count,
                trusted,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .is_err());

        // Wrong era_epoch_count.
        assert!(bundle
            .validate_and_verify(
                true_genesis,
                era_epoch_count + 1,
                trusted,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .is_err());

        // Misaligned era_epoch.
        let mut bad = bundle.clone();
        bad.era_epoch = era_epoch_count + 1;
        assert!(bad
            .validate_and_verify(
                true_genesis,
                era_epoch_count,
                trusted,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .is_err());

        // Tampered header RLP.
        let mut bad = bundle.clone();
        let last = bad.era_genesis_header_rlp.len() - 1;
        bad.era_genesis_header_rlp[last] ^= 0xff;
        assert!(bad
            .validate_and_verify(
                true_genesis,
                era_epoch_count,
                trusted,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .is_err());

        // Wrong trusted hash.
        assert!(bundle
            .validate_and_verify(
                true_genesis,
                era_epoch_count,
                H256::from_low_u64_be(0xbeef),
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .is_err());

        // Missing era_epoch in executed_epoch_sets.
        let mut bad = bundle.clone();
        bad.executed_epoch_sets
            .retain(|(epoch, _)| *epoch != bundle.era_epoch);
        bad.checkpoint_commitment = bad.checkpoint_commitment_hash().unwrap();
        let bad_trusted = bad.checkpoint_commitment;
        assert!(bad
            .validate_and_verify(
                true_genesis,
                era_epoch_count,
                bad_trusted,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .is_err());

        // Duplicate epoch entry in executed_epoch_sets.
        let mut bad = bundle.clone();
        bad.executed_epoch_sets.push((bundle.era_epoch, vec![]));
        assert!(bad
            .validate_and_verify(
                true_genesis,
                era_epoch_count,
                trusted,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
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
        bad.checkpoint_commitment = bad.checkpoint_commitment_hash().unwrap();
        let bad_trusted = bad.checkpoint_commitment;
        assert!(bad
            .validate_and_verify(
                true_genesis,
                era_epoch_count,
                bad_trusted,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .is_err());

        // Fabricated/nonexistent hash injected BEFORE pivot in executed_epoch_sets.
        let mut bad = bundle.clone();
        if let Some((_, hashes)) = bad
            .executed_epoch_sets
            .iter_mut()
            .find(|(e, _)| *e == bundle.era_epoch)
        {
            hashes.insert(0, H256::from_low_u64_be(0xbad1));
        }
        bad.checkpoint_commitment = bad.checkpoint_commitment_hash().unwrap();
        let bad_trusted = bad.checkpoint_commitment;
        assert!(bad
            .validate_and_verify(
                true_genesis,
                era_epoch_count,
                bad_trusted,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .is_err());

        // Earlier-epoch boundary header injected into later epoch's executed_epoch_sets.
        let mut bad = bundle.clone();
        let earlier_hash = bundle
            .executed_epoch_sets
            .iter()
            .find(|(e, _)| *e == bundle.era_epoch - 1)
            .unwrap()
            .1[0];
        if let Some((_, hashes)) = bad
            .executed_epoch_sets
            .iter_mut()
            .find(|(e, _)| *e == bundle.era_epoch)
        {
            hashes.insert(0, earlier_hash);
        }
        bad.checkpoint_commitment = bad.checkpoint_commitment_hash().unwrap();
        let bad_trusted = bad.checkpoint_commitment;
        assert!(bad
            .validate_and_verify(
                true_genesis,
                era_epoch_count,
                bad_trusted,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .is_err());

        // Pre-checkpoint pivot cannot be marked PartialInvalid (even with a
        // recomputed commitment), and tampering with its status under the
        // original commitment must fail.
        let mut pi_bundle = bundle.clone();
        let prev_epoch = bundle.era_epoch - 1;
        let prev_pivot = pi_bundle
            .executed_epoch_sets
            .iter()
            .find(|(e, _)| *e == prev_epoch)
            .unwrap()
            .1[0];
        pi_bundle
            .boundary_headers
            .iter_mut()
            .find(|b| b.hash == prev_pivot)
            .unwrap()
            .local_info
            .status = BlockStatus::PartialInvalid.to_db_status();
        assert!(pi_bundle
            .validate_and_verify(
                true_genesis,
                era_epoch_count,
                trusted,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .is_err());
        pi_bundle.checkpoint_commitment =
            pi_bundle.checkpoint_commitment_hash().unwrap();
        let pi_trusted = pi_bundle.checkpoint_commitment;
        assert!(pi_bundle
            .validate_and_verify(
                true_genesis,
                era_epoch_count,
                pi_trusted,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .is_err());

        // Gap in executed_epoch_sets rejected.
        let mut bad = bundle.clone();
        let mid_epoch = required_reward_start_epoch(bundle.era_epoch) + 1;
        bad.executed_epoch_sets
            .retain(|(epoch, _)| *epoch != mid_epoch);
        bad.checkpoint_commitment = bad.checkpoint_commitment_hash().unwrap();
        let bad_trusted = bad.checkpoint_commitment;
        assert!(bad
            .validate_and_verify(
                true_genesis,
                era_epoch_count,
                bad_trusted,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .is_err());

        // Out-of-window / post-era epoch in executed_epoch_sets.
        let mut bad = bundle.clone();
        bad.executed_epoch_sets
            .push((bundle.era_epoch + 1, vec![H256::from_low_u64_be(0x5678)]));
        bad.checkpoint_commitment = bad.checkpoint_commitment_hash().unwrap();
        let bad_trusted = bad.checkpoint_commitment;
        assert!(bad
            .validate_and_verify(
                true_genesis,
                era_epoch_count,
                bad_trusted,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .is_err());

        // Missing required pre-era epoch in executed_epoch_sets (both reward
        // and difficulty adjustment window).
        let mut bad = bundle.clone();
        let missing_epoch = 1u64;
        bad.executed_epoch_sets
            .retain(|(epoch, _)| *epoch != missing_epoch);
        bad.checkpoint_commitment = bad.checkpoint_commitment_hash().unwrap();
        let bad_trusted = bad.checkpoint_commitment;
        assert!(bad
            .validate_and_verify(
                true_genesis,
                era_epoch_count,
                bad_trusted,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .is_err());

        // Unreachable / post-checkpoint block injected into boundary_headers.
        let mut bad = bundle.clone();
        let (orphan_hash, orphan_block) = mine_simple_block(
            &pow,
            &vc,
            bundle.era_pivot_hash,
            vec![],
            bundle.era_epoch + 1,
            999_000,
            U256::from(10),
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
        bad.checkpoint_commitment = bad.checkpoint_commitment_hash().unwrap();
        let bad_trusted = bad.checkpoint_commitment;
        let reach_err = match bad.validate_and_verify(
            true_genesis,
            era_epoch_count,
            bad_trusted,
            &vc,
            &pow_cfg,
            &pow,
            false,
        ) {
            Ok(_) => panic!("unreachable boundary header must be rejected"),
            Err(err) => err,
        };
        assert!(
            reach_err.contains("not reachable"),
            "unexpected error: {}",
            reach_err
        );

        // Boundary header with seq_num >= era_genesis seq_num.
        let mut bad = bundle.clone();
        bad.boundary_headers[0].local_info.seq_num =
            bad.era_genesis_local_info.seq_num;
        assert!(bad
            .validate_and_verify(
                true_genesis,
                era_epoch_count,
                trusted,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .is_err());

        // Invalid era_genesis_start_block_number (< era_epoch and overflow).
        let mut bad = bundle.clone();
        bad.era_genesis_start_block_number = 0;
        bad.checkpoint_commitment = bad.checkpoint_commitment_hash().unwrap();
        let bad_trusted = bad.checkpoint_commitment;
        assert!(bad
            .validate_and_verify(
                true_genesis,
                era_epoch_count,
                bad_trusted,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .is_err());

        let mut bad = bundle.clone();
        bad.era_genesis_start_block_number = u64::MAX;
        bad.checkpoint_commitment = bad.checkpoint_commitment_hash().unwrap();
        let bad_trusted = bad.checkpoint_commitment;
        assert!(bad
            .validate_and_verify(
                true_genesis,
                era_epoch_count,
                bad_trusted,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .is_err());

        // Invalid block status.
        let mut bad = bundle.clone();
        bad.era_genesis_local_info.status = BlockStatus::Invalid.to_db_status();
        assert!(bad
            .validate_and_verify(
                true_genesis,
                era_epoch_count,
                trusted,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .is_err());

        let mut bad = bundle;
        bad.boundary_headers[0].local_info.status =
            BlockStatus::Invalid.to_db_status();
        assert!(bad
            .validate_and_verify(
                true_genesis,
                era_epoch_count,
                trusted,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .is_err());
    }

    #[test]
    fn test_boundary_header_pow_and_structural_validation() {
        let pow = make_pow();
        let vc = make_verification_config();
        let era_epoch_count = 20u64;

        let dir = TempDir::new();
        let dm = make_data_man(dir.path());
        let genesis_hash = dm.true_genesis.hash();

        let make_chain = |bad_kind: &str| -> (EraCheckpointBundle, H256) {
            let mut parent = genesis_hash;
            let mut headers: Vec<(H256, BlockHeader, u64)> = Vec::new();
            let mut epoch_sets: Vec<(u64, Vec<H256>)> = Vec::new();
            let mut seq = 1u64;

            for height in 1..era_epoch_count {
                let mut refs = vec![];
                let mut diff = U256::from(10);
                let mut b_height = height;
                let mut ts = height * 10;

                if height == 1 && bad_kind == "invalid_pow" {
                    diff = U256::from(1_000_000_000);
                }
                if height == 2 && bad_kind == "dup_ref" {
                    refs.push(parent);
                }
                if height == 2 && bad_kind == "bad_height" {
                    b_height = height + 1;
                }
                if height == 2 && bad_kind == "bad_ts" {
                    ts = 0;
                }

                let (hash, block) = if bad_kind == "invalid_pow" && height == 1
                {
                    create_simple_block_impl(
                        parent,
                        refs,
                        b_height,
                        U256::from(1),
                        diff,
                        1,
                        false,
                    )
                } else {
                    let mut nonce = height * 10_000;
                    loop {
                        let mut b = primitives::BlockHeaderBuilder::new();
                        let mut author = cfx_types::Address::zero();
                        author.set_user_account_type_bits();
                        let mut hdr = b
                            .with_parent_hash(parent)
                            .with_height(b_height)
                            .with_referee_hashes(refs.clone())
                            .with_gas_limit(
                                cfx_parameters::consensus::GENESIS_GAS_LIMIT
                                    .into(),
                            )
                            .with_nonce(U256::from(nonce))
                            .with_difficulty(diff)
                            .with_timestamp(ts)
                            .with_author(author)
                            .build();
                        hdr.compute_hash();
                        if bad_kind == "dup_ref" && height == 2 {
                            break (hdr.hash(), primitives::Block::new(hdr, vec![]));
                        }
                        if vc.verify_pow(&pow, &mut hdr).is_ok() {
                            break (hdr.hash(), primitives::Block::new(hdr, vec![]));
                        }
                        nonce += 1;
                    }
                };
                headers.push((hash, block.block_header, seq));
                epoch_sets.push((height, vec![hash]));
                parent = hash;
                seq += 1;
            }

            let mut era_nonce = era_epoch_count * 10_000;
            let (era_hash, era_hdr) = loop {
                let mut b = primitives::BlockHeaderBuilder::new();
                let mut author = cfx_types::Address::zero();
                author.set_user_account_type_bits();
                let mut hdr = b
                    .with_parent_hash(parent)
                    .with_height(era_epoch_count)
                    .with_gas_limit(
                        cfx_parameters::consensus::GENESIS_GAS_LIMIT.into(),
                    )
                    .with_nonce(U256::from(era_nonce))
                    .with_difficulty(U256::from(10))
                    .with_timestamp(era_epoch_count * 10)
                    .with_author(author)
                    .build();
                hdr.compute_hash();
                if vc.verify_pow(&pow, &mut hdr).is_ok() {
                    break (hdr.hash(), hdr);
                }
                era_nonce += 1;
            };
            epoch_sets.push((era_epoch_count, vec![era_hash]));

            let boundary_headers: Vec<CheckpointBoundaryHeader> = headers
                .into_iter()
                .map(|(hash, hdr, s)| CheckpointBoundaryHeader {
                    hash,
                    header_rlp: rlp::encode(&hdr).to_vec(),
                    local_info: CheckpointLocalBlockInfo {
                        status: BlockStatus::Valid.to_db_status(),
                        seq_num: s,
                        instance_id: 0,
                    },
                })
                .collect();

            let epoch_sets_map: BTreeMap<u64, Vec<H256>> =
                epoch_sets.iter().cloned().collect();
            let boundary_statuses: BTreeMap<H256, u8> = boundary_headers
                .iter()
                .map(|b| (b.hash, b.local_info.status))
                .collect();
            let era_hdr_rlp = rlp::encode(&era_hdr).to_vec();
            let checkpoint_commitment = compute_checkpoint_commitment(
                CHECKPOINT_BUNDLE_VERSION,
                genesis_hash,
                era_epoch_count,
                era_epoch_count,
                era_hash,
                era_epoch_count,
                era_epoch_count,
                era_hash,
                None,
                None,
                &era_hdr_rlp,
                BlockStatus::Valid.to_db_status(),
                &epoch_sets_map,
                &boundary_statuses,
            );
            let bundle = EraCheckpointBundle {
                version: CHECKPOINT_BUNDLE_VERSION,
                true_genesis_hash: genesis_hash,
                era_epoch_count,
                era_epoch: era_epoch_count,
                era_pivot_hash: era_hash,
                checkpoint_commitment,
                stable_epoch: era_epoch_count,
                stable_hash: era_hash,
                trusted_blame_block: None,
                era_genesis_header_rlp: rlp::encode(&era_hdr).to_vec(),
                era_genesis_local_info: CheckpointLocalBlockInfo {
                    status: BlockStatus::Valid.to_db_status(),
                    seq_num: seq,
                    instance_id: 0,
                },
                era_genesis_start_block_number: era_epoch_count,
                stable_header_rlp: rlp::encode(&era_hdr).to_vec(),
                stable_local_info: CheckpointLocalBlockInfo {
                    status: BlockStatus::Valid.to_db_status(),
                    seq_num: seq,
                    instance_id: 0,
                },
                stable_state_root: None,
                executed_epoch_sets: epoch_sets,
                boundary_headers,
            };
            (bundle, checkpoint_commitment)
        };

        let pow_cfg = make_pow_config();
        let (valid_bundle, valid_trusted) = make_chain("valid");
        assert!(
            valid_bundle
                .validate_and_verify(
                    genesis_hash,
                    era_epoch_count,
                    valid_trusted,
                    &vc,
                    &pow_cfg,
                    &pow,
                    false,
                )
                .is_ok(),
            "expected valid baseline chain to pass verification"
        );
        for kind in ["invalid_pow", "dup_ref", "bad_height", "bad_ts"] {
            let (bundle, trusted) = make_chain(kind);
            let res = bundle.validate_and_verify(
                genesis_hash,
                era_epoch_count,
                trusted,
                &vc,
                &pow_cfg,
                &pow,
                false,
            );
            assert!(res.is_err(), "expected failure for kind={}", kind);
        }
    }

    #[test]
    fn test_referee_block_in_executed_epoch_set_roundtrip() {
        let pow = make_pow();
        let pow_cfg = make_pow_config();
        let vc = make_verification_config();
        let era_epoch_count = 20u64;

        let src_dir = TempDir::new();
        let src_dm = make_data_man(src_dir.path());
        let genesis_hash = src_dm.true_genesis.hash();

        let mut parent = genesis_hash;
        let mut prev_parent = genesis_hash;
        for height in 1..era_epoch_count {
            let (hash, block) = mine_simple_block(
                &pow,
                &vc,
                parent,
                vec![],
                height,
                height * 1000,
                U256::from(10),
            );
            src_dm.insert_block_header(
                hash,
                Arc::new(block.block_header.clone()),
                true,
            );
            src_dm.insert_local_block_info(
                &hash,
                LocalBlockInfo::new(
                    BlockStatus::Valid,
                    height * 2,
                    src_dm.get_instance_id(),
                ),
            );
            src_dm.insert_executed_epoch_set_hashes_to_db(height, &vec![hash]);
            prev_parent = parent;
            parent = hash;
        }

        // Create two independent side-chain referee blocks referenced by
        // era_genesis (one PartialInvalid) to verify ordering and preservation.
        let (ref1_hash, ref1_block) = mine_simple_block(
            &pow,
            &vc,
            prev_parent,
            vec![],
            era_epoch_count - 1,
            900_000,
            U256::from(10),
        );
        let (ref2_hash, ref2_block) = mine_simple_block(
            &pow,
            &vc,
            prev_parent,
            vec![],
            era_epoch_count - 1,
            950_000,
            U256::from(10),
        );
        let (ref_lo, ref_hi) = if ref1_hash < ref2_hash {
            (ref1_hash, ref2_hash)
        } else {
            (ref2_hash, ref1_hash)
        };
        src_dm.insert_block_header(
            ref1_hash,
            Arc::new(ref1_block.block_header.clone()),
            true,
        );
        src_dm.insert_local_block_info(
            &ref1_hash,
            LocalBlockInfo::new(
                BlockStatus::PartialInvalid,
                era_epoch_count * 2 - 2,
                src_dm.get_instance_id(),
            ),
        );
        src_dm.insert_block_header(
            ref2_hash,
            Arc::new(ref2_block.block_header.clone()),
            true,
        );
        src_dm.insert_local_block_info(
            &ref2_hash,
            LocalBlockInfo::new(
                BlockStatus::Valid,
                era_epoch_count * 2 - 1,
                src_dm.get_instance_id(),
            ),
        );

        let (era_hash, era_block) = mine_simple_block(
            &pow,
            &vc,
            parent,
            vec![ref_lo, ref_hi],
            era_epoch_count,
            era_epoch_count * 1000,
            U256::from(10),
        );
        src_dm.insert_block_header(
            era_hash,
            Arc::new(era_block.block_header.clone()),
            true,
        );
        src_dm.insert_local_block_info(
            &era_hash,
            LocalBlockInfo::new(
                BlockStatus::Valid,
                era_epoch_count * 2,
                src_dm.get_instance_id(),
            ),
        );
        src_dm.insert_epoch_execution_context(
            era_hash,
            EpochExecutionContext {
                start_block_number: era_epoch_count,
            },
            true,
        );
        let expected_epoch_set = vec![ref_lo, ref_hi, era_hash];
        src_dm.insert_executed_epoch_set_hashes_to_db(
            era_epoch_count,
            &expected_epoch_set,
        );
        src_dm.set_cur_consensus_era_genesis_hash(&era_hash, &era_hash);

        let bundle = EraCheckpointBundle::extract_from_data_manager(
            &src_dm,
            era_epoch_count,
            &pow_cfg,
            None,
            None,
        )
        .expect("extract bundle with referees including PartialInvalid");
        assert!(bundle.boundary_headers.iter().any(|b| b.hash == ref1_hash));
        assert!(bundle.boundary_headers.iter().any(|b| b.hash == ref2_hash));

        // Omitting a same-era referee fails even with a recomputed commitment.
        let mut omitted = bundle.clone();
        if let Some((_, hashes)) = omitted
            .executed_epoch_sets
            .iter_mut()
            .find(|(e, _)| *e == era_epoch_count)
        {
            *hashes = vec![era_hash];
        }
        omitted.checkpoint_commitment = omitted.checkpoint_commitment_hash().unwrap();
        assert!(omitted
            .validate_and_verify(
                genesis_hash,
                era_epoch_count,
                omitted.checkpoint_commitment,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .is_err());

        // Reordering non-pivot blocks fails even with a recomputed commitment.
        let mut reordered = bundle.clone();
        if let Some((_, hashes)) = reordered
            .executed_epoch_sets
            .iter_mut()
            .find(|(e, _)| *e == era_epoch_count)
        {
            *hashes = vec![ref_hi, ref_lo, era_hash];
        }
        reordered.checkpoint_commitment =
            reordered.checkpoint_commitment_hash().unwrap();
        assert!(reordered
            .validate_and_verify(
                genesis_hash,
                era_epoch_count,
                reordered.checkpoint_commitment,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .is_err());

        // Tampering with a non-pivot boundary header's status under the
        // original commitment must fail.
        let mut tampered_status = bundle.clone();
        tampered_status
            .boundary_headers
            .iter_mut()
            .find(|b| b.hash == ref1_hash)
            .unwrap()
            .local_info
            .status = BlockStatus::Valid.to_db_status();
        assert!(tampered_status
            .validate_and_verify(
                genesis_hash,
                era_epoch_count,
                bundle.checkpoint_commitment,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .is_err());

        // Valid bundle preserves PartialInvalid status and exact order.
        let dst_dir = TempDir::new();
        let dst_dm = make_data_man(dst_dir.path());
        assert!(bundle
            .apply_to_fresh_db(
                &dst_dm,
                era_epoch_count,
                bundle.checkpoint_commitment,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .expect("apply bundle with referees"));
        assert_eq!(
            dst_dm.executed_epoch_set_hashes_from_db(era_epoch_count),
            Some(expected_epoch_set)
        );
        assert_eq!(
            dst_dm
                .local_block_info_by_hash(&ref1_hash)
                .expect("ref1 info")
                .get_status()
                .to_db_status(),
            BlockStatus::PartialInvalid.to_db_status()
        );

        // `era_genesis` seq_num == u64::MAX must rebase to compact local ranks
        // and recover cleanly in ConsensusGraph without overflow.
        let mut max_seq_bundle = bundle;
        max_seq_bundle.era_genesis_local_info.seq_num = u64::MAX;
        max_seq_bundle.stable_local_info.seq_num = u64::MAX;
        let max_dir = TempDir::new();
        let max_dm = make_data_man(max_dir.path());
        assert!(max_seq_bundle
            .apply_to_fresh_db(
                &max_dm,
                era_epoch_count,
                max_seq_bundle.checkpoint_commitment,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .expect("apply bundle with u64::MAX seq_num"));
        let rebased_era_seq = max_dm
            .local_block_info_by_hash(&era_hash)
            .unwrap()
            .get_seq_num();
        assert!(rebased_era_seq < u64::MAX / 2);
        let (max_sync, _) = initialize_synchronization_graph_with_data_manager(
            max_dm,
            50,
            20000,
            500,
            50,
            era_epoch_count,
            make_pow(),
            VmFactory::new(1024 * 32),
        );
        max_sync.recover_graph_from_db();
    }

    #[test]
    fn test_sqlite_bootstrap_and_db_init_journal_recovery_preserves_skipped() {
        let pow = make_pow();
        let pow_cfg = make_pow_config();
        let vc = make_verification_config();
        let era_epoch_count = 20u64;

        let src_dir = TempDir::new();
        let (_, bundle) =
            build_sample_checkpoint_source(src_dir.path(), era_epoch_count);

        // End-to-end SQLite transaction commit inside its own isolated TempDir.
        {
            let ok_dir = TempDir::new();
            let ok_dm = initialize_data_manager(
                ok_dir.path().to_str().unwrap(),
                DbType::Sqlite,
                make_pow(),
                VmFactory::new(1024 * 32),
            )
            .0;
            assert!(ok_dir.path().join("sqlite_db").exists());
            assert!(bundle
                .apply_to_fresh_db(
                    &ok_dm,
                    era_epoch_count,
                    bundle.checkpoint_commitment,
                    &vc,
                    &pow_cfg,
                    &pow,
                    false,
                )
                .expect("sqlite bootstrap apply"));
            assert!(!ok_dm.has_incomplete_checkpoint_bootstrap().unwrap());
            assert_eq!(
                ok_dm.get_cur_consensus_era_genesis_hash(),
                bundle.era_pivot_hash
            );
        }

        // Simulate a crashed SQLite bootstrap followed by a normal restart
        // (no checkpoint_sync_url) inside a separate isolated TempDir.
        // `BlockDataManager::new` must recover the journal automatically while
        // leaving `skipped_epoch_set_hashes` intact.
        let crash_dir = TempDir::new();
        let partial_hash = bundle.boundary_headers[0].hash;
        let skipped_sentinel = vec![H256::from_low_u64_be(0xcafe)];
        {
            let crash_dm = initialize_data_manager(
                crash_dir.path().to_str().unwrap(),
                DbType::Sqlite,
                make_pow(),
                VmFactory::new(1024 * 32),
            )
            .0;
            let partial_hdr: BlockHeader =
                rlp::decode(&bundle.boundary_headers[0].header_rlp).unwrap();
            // Record pre-bootstrap gc_progress = 7 before simulating a partial
            // crash that also wrote checkpoint, gc_progress = 20, and
            // checkpoint_bootstrap_range.
            crash_dm.db_manager.insert_gc_progress_to_db(7);
            let prev_gc_progress = rlp::encode(&7u64).to_vec();
            crash_dm.insert_block_header(
                partial_hash,
                Arc::new(partial_hdr),
                true,
            );
            crash_dm.insert_local_block_info(
                &partial_hash,
                LocalBlockInfo::new(BlockStatus::Valid, 1, 0),
            );
            crash_dm.insert_executed_epoch_set_hashes_to_db(
                era_epoch_count,
                &vec![bundle.era_pivot_hash],
            );
            crash_dm.insert_skipped_epoch_set_hashes_to_db(
                era_epoch_count,
                &skipped_sentinel,
            );
            crash_dm.set_cur_consensus_era_genesis_hash(
                &bundle.era_pivot_hash,
                &bundle.era_pivot_hash,
            );
            crash_dm.db_manager.insert_gc_progress_to_db(era_epoch_count);
            let mut range_rlp = rlp::RlpStream::new_list(2);
            range_rlp.append(&era_epoch_count).append(&era_epoch_count);
            crash_dm
                .db_manager
                .insert_raw_checkpoint_bootstrap_range_for_test(
                    range_rlp.out().to_vec(),
                );
            let journal_json = serde_json::json!({
                "era_pivot_hash": bundle.era_pivot_hash,
                "boundary_hashes": [partial_hash],
                "epochs": [era_epoch_count],
                "prev_gc_progress": prev_gc_progress,
            });
            crash_dm
                .db_manager
                .insert_checkpoint_sync_in_progress_to_db(
                    serde_json::to_vec(&journal_json).unwrap(),
                )
                .unwrap();
        }

        let reopened_dm = initialize_data_manager(
            crash_dir.path().to_str().unwrap(),
            DbType::Sqlite,
            make_pow(),
            VmFactory::new(1024 * 32),
        )
        .0;
        assert!(!reopened_dm.has_incomplete_checkpoint_bootstrap().unwrap());
        assert!(reopened_dm.db_manager.checkpoint_hashes_from_db().is_none());
        assert_eq!(
            reopened_dm.db_manager.checkpoint_bootstrap_range_from_db(),
            Ok(None)
        );
        assert_eq!(reopened_dm.db_manager.gc_progress_from_db(), Some(7));
        assert_eq!(reopened_dm.gc_next_to_process(), 7);
        assert!(reopened_dm.block_header_by_hash(&partial_hash).is_none());
        assert!(reopened_dm.local_block_info_by_hash(&partial_hash).is_none());
        assert!(reopened_dm
            .executed_epoch_set_hashes_from_db(era_epoch_count)
            .is_none());
        assert_eq!(
            reopened_dm.skipped_epoch_set_hashes_from_db(era_epoch_count),
            Some(skipped_sentinel)
        );
    }

    #[test]
    fn test_incomplete_checkpoint_journal_recovery() {
        let pow = make_pow();
        let pow_cfg = make_pow_config();
        let vc = make_verification_config();
        let era_epoch_count = 20u64;

        let src_dir = TempDir::new();
        let (_, bundle) =
            build_sample_checkpoint_source(src_dir.path(), era_epoch_count);

        let dst_dir = TempDir::new();
        let dst_dm = make_data_man(dst_dir.path());

        // Simulate a crashed non-transactional bootstrap: partial writes +
        // durable `checkpoint_sync_in_progress` marker, no checkpoint marker.
        let partial_hash = bundle.boundary_headers[0].hash;
        let partial_hdr: BlockHeader =
            rlp::decode(&bundle.boundary_headers[0].header_rlp).unwrap();
        dst_dm.insert_block_header(partial_hash, Arc::new(partial_hdr), true);
        dst_dm.insert_local_block_info(
            &partial_hash,
            LocalBlockInfo::new(BlockStatus::Valid, 1, 0),
        );
        dst_dm.insert_executed_epoch_set_hashes_to_db(
            era_epoch_count,
            &vec![bundle.era_pivot_hash],
        );
        let journal_json = serde_json::json!({
            "era_pivot_hash": bundle.era_pivot_hash,
            "boundary_hashes": [partial_hash],
            "epochs": [era_epoch_count],
        });
        dst_dm
            .db_manager
            .insert_checkpoint_sync_in_progress_to_db(
                serde_json::to_vec(&journal_json).unwrap(),
            )
            .unwrap();

        assert!(dst_dm.has_incomplete_checkpoint_bootstrap().unwrap());
        assert!(!is_fresh_for_checkpoint_sync(&dst_dm).unwrap());

        // Applying recovers the partial state first and then commits atomically.
        assert!(bundle
            .apply_to_fresh_db(
                &dst_dm,
                era_epoch_count,
                bundle.checkpoint_commitment,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .expect("recover and apply"));
        assert!(!dst_dm.has_incomplete_checkpoint_bootstrap().unwrap());
        assert_eq!(
            dst_dm.get_cur_consensus_era_genesis_hash(),
            bundle.era_pivot_hash
        );
    }

    #[test]
    fn test_extract_requires_reward_sets_and_honors_min_pivot_epoch() {
        let dir = TempDir::new();
        let era_epoch_count = 40u64;
        let pow_cfg = make_pow_config();
        let (src_dm, _) =
            build_sample_checkpoint_source(dir.path(), era_epoch_count);

        // With era_epoch_count = 40 and diff_period = 20, the baseline window
        // starts at epoch 21 and does not include epoch 3.
        let baseline = EraCheckpointBundle::extract_from_data_manager(
            &src_dm,
            era_epoch_count,
            &pow_cfg,
            None,
            None,
        )
        .expect("extract baseline without min_pivot_epoch");
        assert_eq!(
            baseline.executed_epoch_sets.first().map(|(e, _)| *e),
            Some(21)
        );
        assert!(!baseline.executed_epoch_sets.iter().any(|(e, _)| *e == 3));

        // Asking for min_pivot_epoch earlier than the baseline window extends
        // executed_epoch_sets back to min_pivot_epoch.
        let bundle = EraCheckpointBundle::extract_from_data_manager(
            &src_dm,
            era_epoch_count,
            &pow_cfg,
            None,
            Some(3),
        )
        .expect("extract with min_pivot_epoch=3");
        assert_eq!(
            bundle.executed_epoch_sets.first().map(|(e, _)| *e),
            Some(3)
        );
        assert!(bundle.executed_epoch_sets.iter().any(|(e, _)| *e == 3));
        assert!(bundle
            .executed_epoch_sets
            .iter()
            .all(|(e, _)| *e >= 1 && *e <= era_epoch_count));

        // Corrupting/removing a required reward epoch set causes extraction to fail.
        let reward_epoch = required_reward_start_epoch(era_epoch_count);
        src_dm.insert_executed_epoch_set_hashes_to_db(reward_epoch, &vec![]);
        assert!(EraCheckpointBundle::extract_from_data_manager(
            &src_dm,
            era_epoch_count,
            &pow_cfg,
            None,
            None,
        )
        .is_err());
    }

    #[test]
    fn test_checkpoint_bundle_idempotent_guards() {
        let pow = make_pow();
        let pow_cfg = make_pow_config();
        let vc = make_verification_config();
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
            .apply_to_fresh_db(
                &anchored_dm,
                era_epoch_count,
                bundle.checkpoint_commitment,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .unwrap());
        assert_eq!(
            anchored_dm.get_cur_consensus_era_genesis_hash(),
            existing_era
        );

        // DB with persisted terminals returns Ok(false) without mutating.
        let term_dir = TempDir::new();
        let term_dm = make_data_man(term_dir.path());
        term_dm.insert_terminals_to_db(vec![H256::from_low_u64_be(0x9999)]);
        assert!(!is_fresh_for_checkpoint_sync(&term_dm).unwrap());
        assert!(!bundle
            .apply_to_fresh_db(
                &term_dm,
                era_epoch_count,
                bundle.checkpoint_commitment,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .unwrap());
        assert_eq!(
            term_dm.get_cur_consensus_era_genesis_hash(),
            term_dm.true_genesis.hash()
        );

        // DB with corrupt persisted terminals returns Ok(false) without panicking.
        let corrupt_term_dir = TempDir::new();
        let corrupt_term_dm = make_data_man(corrupt_term_dir.path());
        corrupt_term_dm
            .db_manager
            .insert_raw_terminals_for_test(vec![0xff, 0x01]);
        assert!(!is_fresh_for_checkpoint_sync(&corrupt_term_dm).unwrap());
    }

    #[test]
    fn test_era_epoch_one_validation() {
        let pow = make_pow();
        let pow_cfg = make_pow_config();
        let vc = make_verification_config();
        let era_epoch_count = 1u64;

        let src_dir = TempDir::new();
        let src_dm = make_data_man(src_dir.path());
        let true_genesis = src_dm.true_genesis.hash();

        // Valid era_epoch == 1 bundle (parent is true_genesis, no boundary headers).
        let (era_hash, era_block) = mine_simple_block(
            &pow,
            &vc,
            true_genesis,
            vec![],
            1,
            1000,
            U256::from(10),
        );
        let era_local_info = CheckpointLocalBlockInfo::from(LocalBlockInfo::new(
            BlockStatus::Valid,
            1,
            0,
        ));
        let era_header_rlp = rlp::encode(&era_block.block_header).to_vec();
        let executed_epoch_sets = vec![(1u64, vec![era_hash])];
        let epoch_sets_map: BTreeMap<u64, Vec<H256>> =
            executed_epoch_sets.iter().cloned().collect();
        let valid_commitment = compute_checkpoint_commitment(
            CHECKPOINT_BUNDLE_VERSION,
            true_genesis,
            era_epoch_count,
            1,
            era_hash,
            1,
            1,
            era_hash,
            None,
            None,
            &era_header_rlp,
            era_local_info.status,
            &epoch_sets_map,
            &BTreeMap::new(),
        );
        let valid_bundle = EraCheckpointBundle {
            version: CHECKPOINT_BUNDLE_VERSION,
            true_genesis_hash: true_genesis,
            era_epoch_count,
            era_epoch: 1,
            era_pivot_hash: era_hash,
            checkpoint_commitment: valid_commitment,
            stable_epoch: 1,
            stable_hash: era_hash,
            trusted_blame_block: None,
            era_genesis_header_rlp: era_header_rlp.clone(),
            era_genesis_local_info: era_local_info.clone(),
            era_genesis_start_block_number: 1,
            stable_header_rlp: era_header_rlp,
            stable_local_info: era_local_info.clone(),
            stable_state_root: None,
            executed_epoch_sets,
            boundary_headers: vec![],
        };
        assert!(valid_bundle
            .validate_and_verify(
                true_genesis,
                era_epoch_count,
                valid_commitment,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .is_ok());

        // Invalid era_epoch == 1 bundle (parent != true_genesis) must return
        // Err instead of panicking on `decoded_boundary[h1]`.
        let fake_parent = H256::repeat_byte(0x99);
        let (bad_era_hash, bad_era_block) = mine_simple_block(
            &pow,
            &vc,
            fake_parent,
            vec![],
            1,
            2000,
            U256::from(10),
        );
        let bad_header_rlp = rlp::encode(&bad_era_block.block_header).to_vec();
        let bad_exec_sets = vec![(1u64, vec![bad_era_hash])];
        let bad_epoch_sets_map: BTreeMap<u64, Vec<H256>> =
            bad_exec_sets.iter().cloned().collect();
        let bad_commitment = compute_checkpoint_commitment(
            CHECKPOINT_BUNDLE_VERSION,
            true_genesis,
            era_epoch_count,
            1,
            bad_era_hash,
            1,
            1,
            bad_era_hash,
            None,
            None,
            &bad_header_rlp,
            era_local_info.status,
            &bad_epoch_sets_map,
            &BTreeMap::new(),
        );
        let bad_bundle = EraCheckpointBundle {
            version: CHECKPOINT_BUNDLE_VERSION,
            true_genesis_hash: true_genesis,
            era_epoch_count,
            era_epoch: 1,
            era_pivot_hash: bad_era_hash,
            checkpoint_commitment: bad_commitment,
            stable_epoch: 1,
            stable_hash: bad_era_hash,
            trusted_blame_block: None,
            era_genesis_header_rlp: bad_header_rlp.clone(),
            era_genesis_local_info: era_local_info.clone(),
            era_genesis_start_block_number: 1,
            stable_header_rlp: bad_header_rlp,
            stable_local_info: era_local_info,
            stable_state_root: None,
            executed_epoch_sets: bad_exec_sets,
            boundary_headers: vec![],
        };
        let err = match bad_bundle.validate_and_verify(
            true_genesis,
            era_epoch_count,
            bad_commitment,
            &vc,
            &pow_cfg,
            &pow,
            false,
        ) {
            Ok(_) => panic!("bad era_epoch=1 parent must be rejected"),
            Err(e) => e,
        };
        assert!(
            err.contains("must have true_genesis"),
            "unexpected error: {}",
            err
        );
    }

    #[test]
    fn test_corrupt_journal_aborts_db_try_new() {
        use crate::block_data_manager::DataManagerConfiguration;
        use crate::cache_config::CacheConfig;
        use crate::genesis_block::{genesis_block, GenesisPosState};
        use cfx_storage::{StorageConfiguration, StorageManager};
        use cfx_types::AddressSpaceUtil;
        use parking_lot::Mutex;
        use std::collections::HashMap;
        use std::str::FromStr;
        use std::time::Duration;
        use threadpool::ThreadPool;

        let dir = TempDir::new();
        {
            let dm = make_data_man(dir.path());
            dm.db_manager
                .insert_checkpoint_sync_in_progress_to_db(
                    b"{not-valid-json".to_vec(),
                )
                .expect("write corrupt journal");
        }

        // Reopen the exact same RocksDB directory via BlockDataManager::try_new.
        let db_dir = dir.path().to_str().unwrap();
        let ledger_db = db::open_database(
            db_dir,
            &db::db_config(
                dir.path(),
                Some(128),
                db::DatabaseCompactionProfile::default(),
                crate::db::NUM_COLUMNS,
                false,
            ),
        )
        .expect("reopen ledger db");
        let storage_manager = Arc::new(
            StorageManager::new(StorageConfiguration::new_default(
                db_dir,
                cfx_parameters::consensus::SNAPSHOT_EPOCHS_CAPACITY,
                cfx_parameters::consensus::ERA_DEFAULT_EPOCH_COUNT,
            ))
            .expect("storage manager"),
        );
        let mut genesis_accounts = HashMap::new();
        let addr =
            cfx_types::Address::from_str("1000000000000000000000000000000000000008")
                .unwrap();
        genesis_accounts.insert(addr.with_native_space(), U256::from(0));
        let machine = Arc::new(cfx_executor::machine::Machine::new_with_builtin(
            Default::default(),
            VmFactory::new(1024 * 32),
        ));
        let genesis = Arc::new(genesis_block(
            &storage_manager,
            genesis_accounts,
            addr,
            U256::from(10),
            machine,
            false,
            None,
            &Some(GenesisPosState {
                initial_nodes: vec![],
                initial_committee: vec![],
                initial_seed: Default::default(),
            }),
        ));
        let err = match BlockDataManager::try_new(
            CacheConfig::default(),
            genesis,
            ledger_db.clone(),
            storage_manager,
            Arc::new(Mutex::new(ThreadPool::with_name("Tx Recover".into(), 1))),
            DataManagerConfiguration::new(
                false,
                false,
                Duration::from_millis(300_000),
                DbType::Rocksdb,
            ),
            make_pow(),
        ) {
            Ok(_) => panic!("try_new must fail on corrupt journal"),
            Err(e) => e,
        };
        assert!(
            err.contains("failed to decode checkpoint bootstrap journal"),
            "unexpected error: {}",
            err
        );

        // Journal marker must still be intact in DB.
        let marker = ledger_db
            .key_value()
            .get(crate::db::COL_MISC, b"checkpoint_sync_in_progress")
            .expect("read marker");
        assert_eq!(marker.as_deref(), Some(&b"{not-valid-json"[..]));
    }

    fn make_dummy_pos_verifier() -> Arc<crate::consensus::pos_handler::PosVerifier>
    {
        use diem_crypto::Uniform;
        use rand_08::SeedableRng;
        let mut rng = rand_08::rngs::StdRng::from_seed([0u8; 32]);
        Arc::new(crate::consensus::pos_handler::PosVerifier::new(
            None,
            crate::consensus::pos_handler::PosConfiguration {
                bls_key: diem_config::keys::ConfigKey::new(
                    diem_types::validator_config::ConsensusPrivateKey::generate(
                        &mut rng,
                    ),
                ),
                vrf_key: diem_config::keys::ConfigKey::new(
                    diem_types::validator_config::ConsensusVRFPrivateKey::generate(
                        &mut rng,
                    ),
                ),
                diem_conf_path: Default::default(),
                protocol_conf: Default::default(),
                pos_initial_nodes_path: String::new(),
                vrf_proposal_threshold: Default::default(),
                pos_state_config: Default::default(),
            },
            u64::MAX,
        ))
    }

    #[test]
    fn test_with_era_genesis_errors_when_difficulty_history_missing() {
        let pow = make_pow();
        let vc = make_verification_config();
        let era_epoch = 20u64;
        let dir = TempDir::new();
        let dm = make_data_man(dir.path());
        let (era_hash, era_block) = mine_simple_block(
            &pow,
            &vc,
            dm.true_genesis.hash(),
            vec![],
            era_epoch,
            1000,
            U256::from(10),
        );
        dm.insert_block_header(
            era_hash,
            Arc::new(era_block.block_header.clone()),
            true,
        );
        dm.insert_local_block_info(
            &era_hash,
            LocalBlockInfo::new(
                BlockStatus::Valid,
                era_epoch,
                dm.get_instance_id(),
            ),
        );
        dm.insert_epoch_execution_context(
            era_hash,
            EpochExecutionContext {
                start_block_number: era_epoch,
            },
            true,
        );
        dm.insert_executed_epoch_set_hashes_to_db(era_epoch, &vec![era_hash]);
        dm.set_cur_consensus_era_genesis_hash(&era_hash, &era_hash);

        let pos_verifier = make_dummy_pos_verifier();
        let inner = crate::consensus::ConsensusGraphInner::try_with_era_genesis(
            make_pow_config(),
            pow,
            pos_verifier,
            dm,
            crate::consensus::ConsensusInnerConfig {
                adaptive_weight_beta: 1,
                heavy_block_difficulty_ratio: 1000,
                timer_chain_block_difficulty_ratio: 20,
                timer_chain_beta: 180,
                era_epoch_count: era_epoch,
                enable_optimistic_execution: false,
                enable_state_expose: false,
                pos_pivot_decision_defer_epoch_count: 50,
                cip113_pivot_decision_defer_epoch_count: 50,
                cip113_transition_height: u64::MAX,
                debug_dump_dir_invalid_state_root: None,
                debug_invalid_state_root_epoch: None,
                force_recompute_height_during_construct_pivot: None,
                recovery_latest_mpt_snapshot: false,
                use_isolated_db_for_mpt_table: false,
            },
            &era_hash,
            &era_hash,
        )
        .expect("should initialize with deferred difficulty when history missing");
        assert!(inner.has_deferred_difficulty());
        assert_eq!(inner.current_difficulty, *era_block.block_header.difficulty());
    }

    #[test]
    fn test_different_era_late_referee_rejected() {
        let pow = make_pow();
        let pow_cfg = make_pow_config();
        let vc = make_verification_config();
        let era_epoch_count = 20u64;
        let era_epoch = 40u64;

        let dir = TempDir::new();
        let dm = make_data_man(dir.path());
        let genesis_hash = dm.true_genesis.hash();

        let mut parent = genesis_hash;
        let mut p19 = genesis_hash;
        for height in 1..era_epoch {
            let (hash, block) = mine_simple_block(
                &pow,
                &vc,
                parent,
                vec![],
                height,
                height * 1000,
                U256::from(10),
            );
            dm.insert_block_header(
                hash,
                Arc::new(block.block_header.clone()),
                true,
            );
            dm.insert_local_block_info(
                &hash,
                LocalBlockInfo::new(
                    BlockStatus::Valid,
                    height,
                    dm.get_instance_id(),
                ),
            );
            dm.insert_executed_epoch_set_hashes_to_db(height, &vec![hash]);
            if height == 19 {
                p19 = hash;
            }
            parent = hash;
        }

        // Side block at height 20 with parent P_19 belongs to era 0, NOT era 20.
        let (late_ref_era0, late_ref_block) = mine_simple_block(
            &pow,
            &vc,
            p19,
            vec![],
            20,
            999_000,
            U256::from(10),
        );
        dm.insert_block_header(
            late_ref_era0,
            Arc::new(late_ref_block.block_header.clone()),
            true,
        );
        dm.insert_local_block_info(
            &late_ref_era0,
            LocalBlockInfo::new(
                BlockStatus::Valid,
                era_epoch + 1,
                dm.get_instance_id(),
            ),
        );

        let (era_hash, era_block) = mine_simple_block(
            &pow,
            &vc,
            parent,
            vec![late_ref_era0],
            era_epoch,
            era_epoch * 1000,
            U256::from(10),
        );
        dm.insert_block_header(
            era_hash,
            Arc::new(era_block.block_header.clone()),
            true,
        );
        dm.insert_local_block_info(
            &era_hash,
            LocalBlockInfo::new(
                BlockStatus::Valid,
                era_epoch + 2,
                dm.get_instance_id(),
            ),
        );
        dm.insert_epoch_execution_context(
            era_hash,
            EpochExecutionContext {
                start_block_number: era_epoch,
            },
            true,
        );
        dm.insert_executed_epoch_set_hashes_to_db(era_epoch, &vec![era_hash]);
        dm.set_cur_consensus_era_genesis_hash(&era_hash, &era_hash);

        let bundle = EraCheckpointBundle::extract_from_data_manager(
            &dm,
            era_epoch_count,
            &pow_cfg,
            None,
            None,
        )
        .expect("extract bundle with cross-era late referee");
        assert!(bundle
            .validate_and_verify(
                genesis_hash,
                era_epoch_count,
                bundle.checkpoint_commitment,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .is_ok());

        // Including the era-0 late referee in epoch 40's executed set must fail
        // even with a recomputed commitment.
        let mut bad = bundle;
        if let Some((_, hashes)) = bad
            .executed_epoch_sets
            .iter_mut()
            .find(|(e, _)| *e == era_epoch)
        {
            *hashes = vec![late_ref_era0, era_hash];
        }
        bad.checkpoint_commitment = bad.checkpoint_commitment_hash().unwrap();
        let err = match bad.validate_and_verify(
            genesis_hash,
            era_epoch_count,
            bad.checkpoint_commitment,
            &vc,
            &pow_cfg,
            &pow,
            false,
        ) {
            Ok(_) => panic!("different-era late referee must be rejected"),
            Err(e) => e,
        };
        assert!(
            err.contains("different era"),
            "unexpected error: {}",
            err
        );
    }

    #[test]
    fn test_omission_check_without_pivot_era_hash_in_window() {
        let pow = make_pow();
        let pow_cfg = make_pow_config();
        let vc = make_verification_config();
        // diff_period = 20 => for era_epoch = 160, diff_period_start = 140,
        // boundary_start = 160 - 64 = 96.
        // With era_epoch_count = 80, pivot_era_height = 80 is strictly outside
        // 96..=160.
        let era_epoch_count = 80u64;
        let era_epoch = 160u64;

        let dir = TempDir::new();
        let dm = make_data_man(dir.path());
        let genesis_hash = dm.true_genesis.hash();

        let mut parent = genesis_hash;
        for height in 1..era_epoch {
            let (hash, block) = mine_simple_block(
                &pow,
                &vc,
                parent,
                vec![],
                height,
                height * 1000,
                U256::from(10),
            );
            dm.insert_block_header(
                hash,
                Arc::new(block.block_header.clone()),
                true,
            );
            dm.insert_local_block_info(
                &hash,
                LocalBlockInfo::new(
                    BlockStatus::Valid,
                    height,
                    dm.get_instance_id(),
                ),
            );
            dm.insert_executed_epoch_set_hashes_to_db(height, &vec![hash]);
            parent = hash;
        }

        // Same-era referee sharing parent P_59 (provably in era 30 via
        // shared pivot ancestry even when pivot P_30 is removed from window).
        let (same_era_ref, ref_block) = mine_simple_block(
            &pow,
            &vc,
            parent,
            vec![],
            era_epoch,
            888_000,
            U256::from(10),
        );
        dm.insert_block_header(
            same_era_ref,
            Arc::new(ref_block.block_header.clone()),
            true,
        );
        dm.insert_local_block_info(
            &same_era_ref,
            LocalBlockInfo::new(
                BlockStatus::Valid,
                era_epoch + 1,
                dm.get_instance_id(),
            ),
        );

        let (era_hash, era_block) = mine_simple_block(
            &pow,
            &vc,
            parent,
            vec![same_era_ref],
            era_epoch,
            era_epoch * 1000,
            U256::from(10),
        );
        dm.insert_block_header(
            era_hash,
            Arc::new(era_block.block_header.clone()),
            true,
        );
        dm.insert_local_block_info(
            &era_hash,
            LocalBlockInfo::new(
                BlockStatus::Valid,
                era_epoch + 2,
                dm.get_instance_id(),
            ),
        );
        dm.insert_epoch_execution_context(
            era_hash,
            EpochExecutionContext {
                start_block_number: era_epoch,
            },
            true,
        );
        dm.insert_executed_epoch_set_hashes_to_db(
            era_epoch,
            &vec![same_era_ref, era_hash],
        );
        dm.set_cur_consensus_era_genesis_hash(&era_hash, &era_hash);

        let mut bundle = EraCheckpointBundle::extract_from_data_manager(
            &dm,
            era_epoch_count,
            &pow_cfg,
            None,
            None,
        )
        .expect("extract bundle");
        // Drop boundary headers strictly below boundary_start (96) so P_80 is
        // absent from `parent_pivot_chain` while the full 96..=160 window
        // remains intact.
        bundle.boundary_headers.retain(|entry| {
            let hdr: BlockHeader = rlp::decode(&entry.header_rlp).unwrap();
            hdr.height() >= 96
        });
        bundle.checkpoint_commitment = bundle.checkpoint_commitment_hash().unwrap();
        assert!(bundle
            .validate_and_verify(
                genesis_hash,
                era_epoch_count,
                bundle.checkpoint_commitment,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .is_ok());

        // Now omit `same_era_ref` from epoch 60: must STILL be rejected even
        // though P_30 is not present in `boundary_headers`.
        let mut omitted = bundle;
        if let Some((_, hashes)) = omitted
            .executed_epoch_sets
            .iter_mut()
            .find(|(e, _)| *e == era_epoch)
        {
            *hashes = vec![era_hash];
        }
        omitted.checkpoint_commitment = omitted.checkpoint_commitment_hash().unwrap();
        let err = match omitted.validate_and_verify(
            genesis_hash,
            era_epoch_count,
            omitted.checkpoint_commitment,
            &vc,
            &pow_cfg,
            &pow,
            false,
        ) {
            Ok(_) => panic!("omitted same-era referee must be rejected"),
            Err(e) => e,
        };
        assert!(
            err.contains("missing same-era block"),
            "unexpected error: {}",
            err
        );
    }

    #[test]
    fn test_pre_existing_overlapping_header_rejected_before_journal() {
        let pow = make_pow();
        let pow_cfg = make_pow_config();
        let vc = make_verification_config();
        let era_epoch_count = 20u64;

        let src_dir = TempDir::new();
        let (_, bundle) =
            build_sample_checkpoint_source(src_dir.path(), era_epoch_count);

        let dst_dir = TempDir::new();
        let dst_dm = initialize_data_manager(
            dst_dir.path().to_str().unwrap(),
            DbType::Sqlite,
            make_pow(),
            VmFactory::new(1024 * 32),
        )
        .0;
        let overlap = &bundle.boundary_headers[0];
        let overlap_hdr: BlockHeader =
            rlp::decode(&overlap.header_rlp).unwrap();
        dst_dm.insert_block_header(overlap.hash, Arc::new(overlap_hdr), true);

        // High-level API treats a DB with pre-existing non-genesis headers as
        // non-fresh and refuses to mix bootstrap state into it.
        assert!(!is_fresh_for_checkpoint_sync(&dst_dm).unwrap());
        assert!(!bundle
            .apply_to_fresh_db(
                &dst_dm,
                era_epoch_count,
                bundle.checkpoint_commitment,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .expect("returns Ok(false) on non-fresh DB"));

        // Direct commit must also reject before writing any journal or rows.
        let verified = bundle
            .validate_and_verify(
                dst_dm.true_genesis.hash(),
                era_epoch_count,
                bundle.checkpoint_commitment,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .expect("validate bundle");
        let err = dst_dm
            .commit_checkpoint_bootstrap(
                &verified.boundary_headers,
                bundle.era_pivot_hash,
                bundle.era_pivot_hash,
                verified.era_genesis_header,
                LocalBlockInfo::new(
                    verified.era_genesis_local_info.get_status(),
                    verified.era_genesis_local_info.get_seq_num(),
                    dst_dm.get_instance_id(),
                ),
                EpochExecutionContext {
                    start_block_number: bundle.era_genesis_start_block_number,
                },
                &verified.executed_epoch_sets,
            )
            .expect_err("overlapping pre-existing header must be rejected");
        assert!(
            err.contains("non-genesis state") || err.contains("pre-existing"),
            "unexpected error: {}",
            err
        );
        assert!(!dst_dm.has_incomplete_checkpoint_bootstrap().unwrap());
        assert!(dst_dm.block_header_by_hash(&overlap.hash).is_some());
    }

    #[test]
    fn test_checkpoint_status_not_ready_when_epoch_set_missing() {
        let dir = TempDir::new();
        let era_epoch_count = 20u64;
        let pow_cfg = make_pow_config();
        let (src_dm, _) =
            build_sample_checkpoint_source(dir.path(), era_epoch_count);

        let ok_status = CheckpointStatus::from_data_manager(
            &src_dm,
            era_epoch_count,
            &pow_cfg,
            None,
        );
        assert!(ok_status.ready);
        assert!(ok_status.checkpoint_commitment.is_some());

        // Clearing a required epoch set makes extraction fail and `/status`
        // must report ready=false with no commitment.
        src_dm.insert_executed_epoch_set_hashes_to_db(era_epoch_count, &vec![]);
        let bad_status = CheckpointStatus::from_data_manager(
            &src_dm,
            era_epoch_count,
            &pow_cfg,
            None,
        );
        assert!(!bad_status.ready);
        assert_eq!(bad_status.checkpoint_commitment, None);
    }

    #[test]
    fn test_epoch_set_truncation_at_executed_block_bound() {
        let pow = make_pow();
        let pow_cfg = make_pow_config();
        let vc = make_verification_config();
        let era_epoch_count = 20u64;
        let src_dir = TempDir::new();
        let src_dm = make_data_man(src_dir.path());
        let genesis_hash = src_dm.true_genesis.hash();

        let mut parent = genesis_hash;
        let mut seq = 1u64;
        for height in 1..era_epoch_count {
            let (hash, block) = mine_simple_block(
                &pow,
                &vc,
                parent,
                vec![],
                height,
                height * 1000,
                U256::from(10),
            );
            src_dm.insert_block_header(
                hash,
                Arc::new(block.block_header.clone()),
                true,
            );
            src_dm.insert_local_block_info(
                &hash,
                LocalBlockInfo::new(
                    BlockStatus::Valid,
                    seq,
                    src_dm.get_instance_id(),
                ),
            );
            seq += 1;
            src_dm.insert_executed_epoch_set_hashes_to_db(height, &vec![hash]);
            parent = hash;
        }

        // Build 200 same-era side blocks at era_epoch: 198 independent leaves
        // + 2 collectors referencing 99 leaves each. Combined with era_pivot,
        // the epoch has 201 same-era blocks (> EPOCH_EXECUTED_BLOCK_BOUND = 200).
        let mut leaves = Vec::new();
        for i in 0..198u64 {
            let (hash, block) = mine_simple_block(
                &pow,
                &vc,
                parent,
                vec![],
                era_epoch_count,
                100_000 + i * 100,
                U256::from(10),
            );
            src_dm.insert_block_header(
                hash,
                Arc::new(block.block_header.clone()),
                true,
            );
            src_dm.insert_local_block_info(
                &hash,
                LocalBlockInfo::new(
                    BlockStatus::Valid,
                    seq,
                    src_dm.get_instance_id(),
                ),
            );
            seq += 1;
            leaves.push(hash);
        }
        let mut non_pivot_set: HashSet<H256> =
            leaves.iter().copied().collect();
        let mut collectors = Vec::new();
        for (idx, chunk) in leaves.chunks(99).enumerate() {
            let (hash, block) = mine_simple_block(
                &pow,
                &vc,
                parent,
                chunk.to_vec(),
                era_epoch_count,
                200_000 + (idx as u64) * 100,
                U256::from(10),
            );
            src_dm.insert_block_header(
                hash,
                Arc::new(block.block_header.clone()),
                true,
            );
            src_dm.insert_local_block_info(
                &hash,
                LocalBlockInfo::new(
                    BlockStatus::Valid,
                    seq,
                    src_dm.get_instance_id(),
                ),
            );
            seq += 1;
            non_pivot_set.insert(hash);
            collectors.push(hash);
        }

        let (era_hash, era_block) = mine_simple_block(
            &pow,
            &vc,
            parent,
            collectors,
            era_epoch_count,
            300_000,
            U256::from(10),
        );
        src_dm.insert_block_header(
            era_hash,
            Arc::new(era_block.block_header.clone()),
            true,
        );
        src_dm.insert_local_block_info(
            &era_hash,
            LocalBlockInfo::new(
                BlockStatus::Valid,
                seq,
                src_dm.get_instance_id(),
            ),
        );
        src_dm.insert_epoch_execution_context(
            era_hash,
            EpochExecutionContext {
                start_block_number: era_epoch_count,
            },
            true,
        );

        let mut full_order: Vec<H256> = dag::topological_sort(
            non_pivot_set,
            |h| {
                let hdr = src_dm.block_header_by_hash(&h).unwrap();
                let mut preds = hdr.referee_hashes().to_vec();
                preds.push(*hdr.parent_hash());
                preds
            },
            |h| h,
        );
        full_order.push(era_hash);
        assert_eq!(full_order.len(), EPOCH_EXECUTED_BLOCK_BOUND + 1);

        let cut_off = full_order.len() - EPOCH_EXECUTED_BLOCK_BOUND;
        let canonical = full_order[cut_off..].to_vec();
        src_dm.insert_executed_epoch_set_hashes_to_db(
            era_epoch_count,
            &canonical,
        );
        src_dm.set_cur_consensus_era_genesis_hash(&era_hash, &era_hash);

        let canonical_bundle = EraCheckpointBundle::extract_from_data_manager(
            &src_dm,
            era_epoch_count,
            &pow_cfg,
            None,
            None,
        )
        .expect("extract canonical truncated bundle");

        let dst_ok = TempDir::new();
        let dst_ok_dm = make_data_man(dst_ok.path());
        assert!(canonical_bundle
            .apply_to_fresh_db(
                &dst_ok_dm,
                era_epoch_count,
                canonical_bundle.checkpoint_commitment,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .expect("canonical truncated bundle must verify"));

        // Replace the second-lowest-hash independent leaf with the dropped
        // lowest-hash leaf so the tampered set still has length 200 and stays
        // in valid topological order, yet violates consensus truncation.
        let mut tampered = canonical_bundle.clone();
        let mut tampered_set = canonical.clone();
        tampered_set[0] = full_order[0];
        let epoch_entry = tampered
            .executed_epoch_sets
            .iter_mut()
            .find(|(e, _)| *e == era_epoch_count)
            .unwrap();
        epoch_entry.1 = tampered_set;
        tampered.checkpoint_commitment = tampered.checkpoint_commitment_hash().unwrap();

        let dst_bad = TempDir::new();
        let dst_bad_dm = make_data_man(dst_bad.path());
        let err = tampered
            .apply_to_fresh_db(
                &dst_bad_dm,
                era_epoch_count,
                tampered.checkpoint_commitment,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .expect_err("wrong truncation subset must be rejected");
        assert!(
            err.contains("EPOCH_EXECUTED_BLOCK_BOUND"),
            "unexpected error: {}",
            err
        );
    }

    #[test]
    fn test_bundle_rejects_invalid_parent_child_difficulty() {
        let pow = make_pow();
        let pow_cfg = make_pow_config();
        let vc = make_verification_config();
        let era_epoch_count = 40u64;

        let build_with_diffs = |diffs: &BTreeMap<u64, U256>| {
            let dir = TempDir::new();
            let dm = make_data_man(dir.path());
            let mut parent = dm.true_genesis.hash();
            for height in 1..=era_epoch_count {
                let diff = diffs.get(&height).copied().unwrap_or(U256::from(10));
                let (hash, block) = mine_simple_block(
                    &pow,
                    &vc,
                    parent,
                    vec![],
                    height,
                    height * 1000,
                    diff,
                );
                dm.insert_block_header(
                    hash,
                    Arc::new(block.block_header.clone()),
                    true,
                );
                dm.insert_local_block_info(
                    &hash,
                    LocalBlockInfo::new(
                        BlockStatus::Valid,
                        height,
                        dm.get_instance_id(),
                    ),
                );
                dm.insert_executed_epoch_set_hashes_to_db(height, &vec![hash]);
                if height == era_epoch_count {
                    dm.insert_epoch_execution_context(
                        hash,
                        EpochExecutionContext {
                            start_block_number: era_epoch_count,
                        },
                        true,
                    );
                    dm.set_cur_consensus_era_genesis_hash(&hash, &hash);
                }
                parent = hash;
            }
            EraCheckpointBundle::extract_from_data_manager(
                &dm,
                era_epoch_count,
                &pow_cfg,
                None,
                None,
            )
            .expect("extract bundle")
        };

        // 1. Out-of-bounds adjustment at period boundary (parent_height = 20,
        //    bounds for diff 10 are [10, 15]).
        let mut boundary_diffs = BTreeMap::new();
        for h in 21..=era_epoch_count {
            boundary_diffs.insert(h, U256::from(100));
        }
        let boundary_bundle = build_with_diffs(&boundary_diffs);
        let dst1 = TempDir::new();
        let dst1_dm = make_data_man(dst1.path());
        let err1 = boundary_bundle
            .apply_to_fresh_db(
                &dst1_dm,
                era_epoch_count,
                boundary_bundle.checkpoint_commitment,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .expect_err("out-of-bounds boundary difficulty must be rejected");
        assert!(err1.contains("difficulty"), "unexpected error: {}", err1);

        // 2. Mid-period difficulty change (height 21 validly adjusts to 12,
        //    height 22 changes mid-period to 13 != 12).
        let mut mid_diffs = BTreeMap::new();
        mid_diffs.insert(21, U256::from(12));
        for h in 22..=era_epoch_count {
            mid_diffs.insert(h, U256::from(13));
        }
        let mid_bundle = build_with_diffs(&mid_diffs);
        let dst2 = TempDir::new();
        let dst2_dm = make_data_man(dst2.path());
        let err2 = mid_bundle
            .apply_to_fresh_db(
                &dst2_dm,
                era_epoch_count,
                mid_bundle.checkpoint_commitment,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .expect_err("mid-period difficulty change must be rejected");
        assert!(err2.contains("difficulty"), "unexpected error: {}", err2);
    }

    #[test]
    fn test_with_era_genesis_errors_when_distinct_stable_missing_difficulty_history(
    ) {
        let pow = make_pow();
        let vc = make_verification_config();
        let era_epoch = 20u64;
        let stable_epoch = 40u64;
        let dir = TempDir::new();
        let dm = make_data_man(dir.path());
        let (era_hash, era_block) = mine_simple_block(
            &pow,
            &vc,
            dm.true_genesis.hash(),
            vec![],
            era_epoch,
            1000,
            U256::from(10),
        );
        let (stable_hash, stable_block) = mine_simple_block(
            &pow,
            &vc,
            era_hash,
            vec![],
            stable_epoch,
            2000,
            U256::from(10),
        );
        dm.insert_block_header(
            era_hash,
            Arc::new(era_block.block_header.clone()),
            true,
        );
        dm.insert_local_block_info(
            &era_hash,
            LocalBlockInfo::new(
                BlockStatus::Valid,
                era_epoch,
                dm.get_instance_id(),
            ),
        );
        dm.insert_epoch_execution_context(
            era_hash,
            EpochExecutionContext {
                start_block_number: era_epoch,
            },
            true,
        );
        dm.insert_block_header(
            stable_hash,
            Arc::new(stable_block.block_header.clone()),
            true,
        );
        dm.insert_executed_epoch_set_hashes_to_db(era_epoch, &vec![era_hash]);
        dm.set_cur_consensus_era_genesis_hash(&era_hash, &stable_hash);
        assert_ne!(era_hash, stable_hash);

        let pos_verifier = make_dummy_pos_verifier();
        let inner = crate::consensus::ConsensusGraphInner::try_with_era_genesis(
            make_pow_config(),
            pow,
            pos_verifier,
            dm,
            crate::consensus::ConsensusInnerConfig {
                adaptive_weight_beta: 1,
                heavy_block_difficulty_ratio: 1000,
                timer_chain_block_difficulty_ratio: 20,
                timer_chain_beta: 180,
                era_epoch_count: era_epoch,
                enable_optimistic_execution: false,
                enable_state_expose: false,
                pos_pivot_decision_defer_epoch_count: 50,
                cip113_pivot_decision_defer_epoch_count: 50,
                cip113_transition_height: u64::MAX,
                debug_dump_dir_invalid_state_root: None,
                debug_invalid_state_root_epoch: None,
                force_recompute_height_during_construct_pivot: None,
                recovery_latest_mpt_snapshot: false,
                use_isolated_db_for_mpt_table: false,
            },
            &era_hash,
            &stable_hash,
        )
        .expect("should initialize with deferred difficulty when history missing");
        assert!(inner.has_deferred_difficulty());
        assert_eq!(inner.current_difficulty, *era_block.block_header.difficulty());
    }

    #[test]
    fn test_multi_block_checkpoint_epoch_survives_five_children_and_restart() {
        let pow = make_pow();
        let pow_cfg = make_pow_config();
        let vc = make_verification_config();
        let era_epoch_count = 20u64;
        let src_dir = TempDir::new();
        let src_dm = make_data_man(src_dir.path());
        let mut parent = src_dm.true_genesis.hash();
        let mut seq = 1u64;
        for height in 1..era_epoch_count {
            let (hash, block) = mine_simple_block(
                &pow,
                &vc,
                parent,
                vec![],
                height,
                height * 1000,
                U256::from(10),
            );
            src_dm.insert_block_header(
                hash,
                Arc::new(block.block_header.clone()),
                true,
            );
            src_dm.insert_local_block_info(
                &hash,
                LocalBlockInfo::new(
                    BlockStatus::Valid,
                    seq,
                    src_dm.get_instance_id(),
                ),
            );
            seq += 1;
            src_dm.insert_executed_epoch_set_hashes_to_db(height, &vec![hash]);
            parent = hash;
        }
        let (side_hash, side_block) = mine_simple_block(
            &pow,
            &vc,
            parent,
            vec![],
            era_epoch_count,
            50_000,
            U256::from(10),
        );
        src_dm.insert_block_header(
            side_hash,
            Arc::new(side_block.block_header.clone()),
            true,
        );
        src_dm.insert_local_block_info(
            &side_hash,
            LocalBlockInfo::new(
                BlockStatus::Valid,
                seq,
                src_dm.get_instance_id(),
            ),
        );
        seq += 1;
        let (era_hash, era_block) = mine_simple_block(
            &pow,
            &vc,
            parent,
            vec![side_hash],
            era_epoch_count,
            60_000,
            U256::from(10),
        );
        src_dm.insert_block_header(
            era_hash,
            Arc::new(era_block.block_header.clone()),
            true,
        );
        src_dm.insert_local_block_info(
            &era_hash,
            LocalBlockInfo::new(
                BlockStatus::Valid,
                seq,
                src_dm.get_instance_id(),
            ),
        );
        src_dm.insert_epoch_execution_context(
            era_hash,
            EpochExecutionContext {
                start_block_number: era_epoch_count,
            },
            true,
        );
        let expected_era_set = vec![side_hash, era_hash];
        src_dm.insert_executed_epoch_set_hashes_to_db(
            era_epoch_count,
            &expected_era_set,
        );
        src_dm.set_cur_consensus_era_genesis_hash(&era_hash, &era_hash);

        let bundle = EraCheckpointBundle::extract_from_data_manager(
            &src_dm,
            era_epoch_count,
            &pow_cfg,
            None,
            None,
        )
        .expect("extract multi-block bundle");

        let dst_dir = TempDir::new();
        let (child_hashes, prev, expected_era_set) = {
            let dst_dm = make_data_man(dst_dir.path());
            assert!(bundle
                .apply_to_fresh_db(
                    &dst_dm,
                    era_epoch_count,
                    bundle.checkpoint_commitment,
                    &vc,
                    &pow_cfg,
                    &pow,
                    false,
                )
                .expect("apply bundle"));

            let (_sync, consensus) =
                initialize_synchronization_graph_with_data_manager(
                    dst_dm.clone(),
                    50,
                    20000,
                    500,
                    50,
                    era_epoch_count,
                    make_pow(),
                    VmFactory::new(1024 * 32),
                );
            _sync.recover_graph_from_db();
            let mut prev = era_hash;
            let mut child_hashes = Vec::new();
            for step in 1..=6u64 {
                let expected_diff = consensus
                    .try_expected_difficulty(&prev)
                    .expect("expected difficulty available");
                let (child_hash, mut child_block) = mine_simple_block(
                    &pow,
                    &_sync.verification_config,
                    prev,
                    vec![],
                    era_epoch_count + step,
                    70_000 + step * 1000,
                    expected_diff,
                );
                let (res, _) = _sync.insert_block_header(
                    &mut child_block.block_header,
                    true,
                    true,
                    true,
                    true,
                );
                assert!(matches!(
                    res,
                    crate::sync::synchronization_graph::BlockHeaderInsertionResult::NewValid
                ));
                consensus.on_new_block(&child_hash);
                child_hashes.push(child_hash);
                prev = child_hash;
            }
            assert_eq!(
                dst_dm.executed_epoch_set_hashes_from_db(era_epoch_count),
                Some(expected_era_set.clone()),
                "delayed persistence must not overwrite multi-block checkpoint epoch set"
            );
            dst_dm.insert_terminals_to_db(vec![prev]);
            (child_hashes, prev, expected_era_set)
        };

        // Fully reopen the persisted DB directory and run graph recovery.
        let dst_dm2 = make_data_man(dst_dir.path());
        let (sync2, consensus2) =
            initialize_synchronization_graph_with_data_manager(
                dst_dm2.clone(),
                50,
                20000,
                500,
                50,
                era_epoch_count,
                make_pow(),
                VmFactory::new(1024 * 32),
            );
        sync2.recover_graph_from_db();
        for (i, h) in child_hashes.iter().enumerate() {
            assert!(
                sync2.contains_block_header(h),
                "recovered sync graph missing child[{}] header {:?}",
                i,
                h
            );
            consensus2.on_new_block(h);
        }
        assert_eq!(consensus2.best_block_hash(), prev);
        assert!(consensus2
            .inner
            .read()
            .try_expected_difficulty(&era_hash)
            .is_some());
        assert_eq!(
            dst_dm2.executed_epoch_set_hashes_from_db(era_epoch_count),
            Some(expected_era_set)
        );
    }

    #[test]
    fn test_complete_filling_block_bodies_reset_preserves_genesis_seq_cutoff() {
        let pow = make_pow();
        let pow_cfg = make_pow_config();
        let vc = make_verification_config();
        let era_epoch_count = 20u64;
        let src_dir = TempDir::new();
        let (_, bundle) =
            build_sample_checkpoint_source(src_dir.path(), era_epoch_count);
        let era_hash = bundle.era_pivot_hash;

        let dst_dir = TempDir::new();
        let dst_dm = make_data_man(dst_dir.path());
        assert!(bundle
            .apply_to_fresh_db(
                &dst_dm,
                era_epoch_count,
                bundle.checkpoint_commitment,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .expect("apply bundle"));
        let original_era_seq_num = dst_dm
            .local_block_info_by_hash(&era_hash)
            .expect("era local info")
            .get_seq_num();
        assert!(original_era_seq_num > 1);
        let imported_boundary_hashes: Vec<H256> = bundle
            .boundary_headers
            .iter()
            .map(|h| h.hash)
            .filter(|h| *h != dst_dm.true_genesis.hash() && *h != era_hash)
            .collect();
        assert!(!imported_boundary_hashes.is_empty());

        let (sync, consensus) =
            initialize_synchronization_graph_with_data_manager(
                dst_dm.clone(),
                50,
                20000,
                500,
                50,
                era_epoch_count,
                make_pow(),
                VmFactory::new(1024 * 32),
            );
        let expected_diff = consensus
            .try_expected_difficulty(&era_hash)
            .expect("expected difficulty available");
        let (child_hash, mut child_block) = mine_simple_block(
            &pow,
            &vc,
            era_hash,
            vec![],
            era_epoch_count + 1,
            90_000,
            expected_diff,
        );
        dst_dm.insert_block(Arc::new(child_block.clone()), true);
        let (res, _) = sync.insert_block_header(
            &mut child_block.block_header,
            false,
            true,
            true,
            true,
        );
        assert!(matches!(
            res,
            crate::sync::synchronization_graph::BlockHeaderInsertionResult::NewValid
        ));
        sync.inner.write().needs_consensus_reset = true;
        // Returns Ok(false) because checkpoint bootstrap intentionally omits
        // historical block bodies in the pre-checkpoint reward window.
        let completed = sync
            .complete_filling_block_bodies()
            .expect("complete_filling_block_bodies after reset");
        assert!(!completed);

        assert_eq!(
            dst_dm
                .local_block_info_by_hash(&era_hash)
                .unwrap()
                .get_seq_num(),
            original_era_seq_num,
            "reset replay must not overwrite persisted era genesis sequence cutoff"
        );
        for h in imported_boundary_hashes {
            let seq = dst_dm
                .local_block_info_by_hash(&h)
                .expect("boundary local info")
                .get_seq_num();
            assert!(
                seq < original_era_seq_num,
                "boundary header {:?} seq {} must stay < genesis seq {}",
                h,
                seq,
                original_era_seq_num
            );
        }
        assert_eq!(consensus.best_block_hash(), child_hash);
    }

    #[test]
    fn test_catchup_body_fill_completes_for_imported_header_only_checkpoint() {
        let pow = make_pow();
        let pow_cfg = make_pow_config();
        let vc = make_verification_config();
        let era_epoch_count = 20u64;
        let src_dir = TempDir::new();
        let (_, bundle) =
            build_sample_checkpoint_source(src_dir.path(), era_epoch_count);
        let era_hash = bundle.era_pivot_hash;

        let dst_dir = TempDir::new();
        let dst_dm = make_data_man(dst_dir.path());
        assert!(bundle
            .apply_to_fresh_db(
                &dst_dm,
                era_epoch_count,
                bundle.checkpoint_commitment,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .expect("apply bundle"));

        let (sync, consensus) =
            initialize_synchronization_graph_with_data_manager(
                dst_dm.clone(),
                50,
                20000,
                500,
                50,
                era_epoch_count,
                make_pow(),
                VmFactory::new(1024 * 32),
            );

        let needed = consensus.get_blocks_needing_bodies();
        assert!(
            needed.contains(&era_hash),
            "header-only era pivot must be requested"
        );
        assert!(
            needed.len() > 1,
            "pre-era reward window boundary headers must be requested"
        );
        {
            let mut inner = sync.inner.write();
            inner.locked_for_catchup = true;
            inner.block_to_fill_set = needed.clone();
        }
        *dst_dm.state_availability_boundary.write() =
            cfx_internal_common::StateAvailabilityBoundary::new(
                era_hash,
                era_epoch_count,
                dst_dm.storage_manager.config().full_state_start_height(),
                dst_dm.storage_manager.config().single_mpt_space,
            );
        dst_dm.insert_epoch_execution_commitment(
            era_hash,
            cfx_internal_common::StateRootWithAuxInfo::genesis(&era_hash),
            *dst_dm
                .block_header_by_hash(&era_hash)
                .unwrap()
                .deferred_receipts_root(),
            *dst_dm
                .block_header_by_hash(&era_hash)
                .unwrap()
                .deferred_logs_bloom_hash(),
        );

        // Rejecting a bad body returns RequestAgain without clearing
        // `block_to_fill_set` or marking the imported header invalid.
        let era_header = dst_dm.block_header_by_hash(&era_hash).unwrap();
        let kp = cfxkey::Generator::generate(&mut cfxkey::Random).unwrap();
        let raw_tx: primitives::Transaction =
            primitives::transaction::native_transaction::NativeTransaction {
                nonce: U256::zero(),
                gas_price: U256::one(),
                gas: U256::from(21_000),
                action: primitives::Action::Call(cfx_types::Address::zero()),
                value: U256::zero(),
                storage_limit: 0,
                epoch_height: era_epoch_count,
                chain_id: 0,
                data: vec![],
            }
            .into();
        let mismatch_block = primitives::Block::new(
            (*era_header).clone(),
            vec![Arc::new(raw_tx.sign(kp.secret()))],
        );
        assert!(matches!(
            sync.insert_catchup_imported_block_body(
                mismatch_block,
                true,
                true,
            ),
            crate::sync::synchronization_graph::BlockInsertionResult::RequestAgain
        ));
        assert!(sync.inner.read().block_to_fill_set.contains(&era_hash));
        assert!(!dst_dm.verified_invalid(&era_hash).0);

        // Serving valid bodies for the era pivot (already `block_ready` in
        // sync arena) and all reward-window boundary headers (absent from sync
        // arena) clears `block_to_fill_set` and allows body catch-up to finish.
        for hash in &needed {
            let header = match sync.catchup_body_fill_header(hash) {
                crate::sync::synchronization_graph::CatchupBodyFillHeader::Header(h) => h,
                other => panic!(
                    "imported header must be returned for body fill, got {:?}",
                    match other {
                        crate::sync::synchronization_graph::CatchupBodyFillHeader::NotApplicable => "NotApplicable",
                        crate::sync::synchronization_graph::CatchupBodyFillHeader::MissingLocalHeader => "MissingLocalHeader",
                        crate::sync::synchronization_graph::CatchupBodyFillHeader::Header(_) => unreachable!(),
                    }
                ),
            };
            let full_block = primitives::Block::new(header, vec![]);
            let res = sync.insert_catchup_imported_block_body(
                full_block, true, true,
            );
            assert!(res.is_valid());
            assert!(!res.should_relay());
            assert!(dst_dm.block_by_hash(hash, false).is_some());
        }

        assert!(sync.is_fill_block_completed());
        assert!(consensus.get_blocks_needing_bodies().is_empty());
        assert_eq!(sync.complete_filling_block_bodies(), Ok(true));
    }

    #[test]
    fn test_reset_with_empty_replay_refreshes_best_info() {
        let pow = make_pow();
        let pow_cfg = make_pow_config();
        let vc = make_verification_config();
        let era_epoch_count = 20u64;
        let src_dir = TempDir::new();
        let (_, bundle) =
            build_sample_checkpoint_source(src_dir.path(), era_epoch_count);
        let era_hash = bundle.era_pivot_hash;

        let dst_dir = TempDir::new();
        let dst_dm = make_data_man(dst_dir.path());
        assert!(bundle
            .apply_to_fresh_db(
                &dst_dm,
                era_epoch_count,
                bundle.checkpoint_commitment,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .expect("apply bundle"));
        // Populate reward window bodies so complete_filling_block_bodies can
        // return Ok(true) after resetting.
        for entry in &bundle.boundary_headers {
            if entry.hash == dst_dm.true_genesis.hash() {
                continue;
            }
            if let Some(hdr) = dst_dm.block_header_by_hash(&entry.hash) {
                dst_dm.insert_block(
                    Arc::new(primitives::Block::new((*hdr).clone(), vec![])),
                    true,
                );
            }
        }
        if let Some(hdr) = dst_dm.block_header_by_hash(&era_hash) {
            dst_dm.insert_block(
                Arc::new(primitives::Block::new((*hdr).clone(), vec![])),
                true,
            );
        }

        let (sync, consensus) =
            initialize_synchronization_graph_with_data_manager(
                dst_dm.clone(),
                50,
                20000,
                500,
                50,
                era_epoch_count,
                make_pow(),
                VmFactory::new(1024 * 32),
            );
        let expected_diff = consensus
            .try_expected_difficulty(&era_hash)
            .expect("expected difficulty available");
        // Build a child whose gas_limit fails `verify_graph_ready_block` so
        // `complete_filling_block_bodies` invalidates it and resets consensus
        // with empty replay.
        let mut bad_child_header = primitives::BlockHeaderBuilder::new()
            .with_parent_hash(era_hash)
            .with_height(era_epoch_count + 1)
            .with_gas_limit(1.into())
            .with_difficulty(expected_diff)
            .with_timestamp(90_000)
            .build();
        let bad_child_hash = bad_child_header.hash();
        let (res, _) = sync.insert_block_header(
            &mut bad_child_header,
            false,
            true,
            false,
            true,
        );
        assert!(matches!(
            res,
            crate::sync::synchronization_graph::BlockHeaderInsertionResult::NewValid
        ));
        let kp = cfxkey::Generator::generate(&mut cfxkey::Random).unwrap();
        let raw_tx: primitives::Transaction =
            primitives::transaction::native_transaction::NativeTransaction {
                nonce: U256::zero(),
                gas_price: U256::one(),
                gas: U256::from(21_000),
                action: primitives::Action::Call(cfx_types::Address::zero()),
                value: U256::zero(),
                storage_limit: 0,
                epoch_height: era_epoch_count + 1,
                chain_id: 0,
                data: vec![],
            }
            .into();
        let bad_child_tx = Arc::new(raw_tx.sign(kp.secret()));
        let bad_child_block = Arc::new(primitives::Block::new(
            bad_child_header,
            vec![bad_child_tx],
        ));
        dst_dm.insert_block(bad_child_block, true);
        {
            let mut inner = sync.inner.write();
            let idx = *inner.hash_to_arena_indices.get(&bad_child_hash).unwrap();
            inner.arena[idx].block_ready = true;
            inner.arena[idx].graph_status =
                crate::sync::synchronization_graph::BLOCK_HEADER_GRAPH_READY;
        }
        // Seed best_info with the child hash to verify reset refreshes it.
        *dst_dm.state_availability_boundary.write() =
            cfx_internal_common::StateAvailabilityBoundary::new(
                era_hash,
                era_epoch_count,
                dst_dm.storage_manager.config().full_state_start_height(),
                dst_dm.storage_manager.config().single_mpt_space,
            );
        dst_dm.insert_epoch_execution_commitment(
            era_hash,
            cfx_internal_common::StateRootWithAuxInfo::genesis(&era_hash),
            *dst_dm
                .block_header_by_hash(&era_hash)
                .unwrap()
                .deferred_receipts_root(),
            *dst_dm
                .block_header_by_hash(&era_hash)
                .unwrap()
                .deferred_logs_bloom_hash(),
        );
        consensus.on_new_block(&bad_child_hash);
        let _ = consensus.best_info();

        assert_eq!(sync.complete_filling_block_bodies(), Ok(true));
        assert_eq!(consensus.best_block_hash(), era_hash);
        assert_eq!(consensus.best_epoch_number(), era_epoch_count);
    }

    #[test]
    fn test_get_parent_epochs_for_stops_at_checkpoint_era_genesis() {
        let pow = make_pow();
        let pow_cfg = make_pow_config();
        let vc = make_verification_config();
        let era_epoch_count = 40u64;
        let src_dir = TempDir::new();
        let (_, bundle) =
            build_sample_checkpoint_source(src_dir.path(), era_epoch_count);

        let dst_dir = TempDir::new();
        let dst_dm = make_data_man(dst_dir.path());
        assert!(bundle
            .apply_to_fresh_db(
                &dst_dm,
                era_epoch_count,
                bundle.checkpoint_commitment,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .expect("apply bundle"));

        let (parent, parts) =
            dst_dm.get_parent_epochs_for(bundle.era_pivot_hash, 2000);
        assert_eq!(parent, primitives::NULL_EPOCH);
        assert_eq!(parts, vec![bundle.era_pivot_hash]);
    }

    #[test]
    fn test_commitment_covers_stable_fields() {
        let era_epoch_count = 40u64;
        let src_dir = TempDir::new();
        let (_, base) =
            build_sample_checkpoint_source(src_dir.path(), era_epoch_count);
        let base_hash = base.checkpoint_commitment_hash().unwrap();

        let mut b_state = base.clone();
        b_state.stable_state_root = Some(H256::repeat_byte(0xab));
        assert_ne!(b_state.checkpoint_commitment_hash().unwrap(), base_hash);

        let mut b_blame = base.clone();
        b_blame.trusted_blame_block = Some(H256::repeat_byte(0xcd));
        assert_ne!(b_blame.checkpoint_commitment_hash().unwrap(), base_hash);

        let mut b_hdr = base.clone();
        b_hdr.stable_header_rlp.push(0x01);
        assert_ne!(b_hdr.checkpoint_commitment_hash().unwrap(), base_hash);

        let mut b_status = base.clone();
        b_status.stable_local_info.status = BlockStatus::Pending.to_db_status();
        assert_ne!(b_status.checkpoint_commitment_hash().unwrap(), base_hash);
    }

    #[test]
    fn test_validate_structural_rejects_omitted_in_window_parent_and_referee() {
        let pow = make_pow();
        let pow_cfg = make_pow_config();
        let vc = make_verification_config();
        let era_epoch_count = 40u64;
        let src_dir = TempDir::new();
        let (src_dm, base) =
            build_sample_checkpoint_source(src_dir.path(), era_epoch_count);
        let true_genesis = src_dm.true_genesis.hash();

        // Find a side block inside the boundary window (height > 1) and remove
        // a non-pivot parent header if present, or craft an extra child block
        // whose parent is omitted from `boundary_headers`.
        let pivot_hdr: BlockHeader =
            rlp::decode(&base.era_genesis_header_rlp).unwrap();
        let parent_of_pivot = *pivot_hdr.parent_hash();
        let (omitted_ref_hash, _) = mine_simple_block(
            &pow,
            &vc,
            parent_of_pivot,
            vec![],
            era_epoch_count,
            9999,
            U256::from(10),
        );
        let (child_hash, child_block) = mine_simple_block(
            &pow,
            &vc,
            parent_of_pivot,
            vec![omitted_ref_hash],
            era_epoch_count,
            10000,
            U256::from(10),
        );
        // Replace era_genesis with child_block that references omitted_ref_hash
        // while keeping `boundary_headers` unchanged (so omitted_ref_hash is
        // NOT included).
        let mut forged = base.clone();
        forged.era_pivot_hash = child_hash;
        forged.stable_epoch = era_epoch_count;
        forged.stable_hash = child_hash;
        forged.era_genesis_header_rlp =
            rlp::encode(&child_block.block_header).to_vec();
        forged.stable_header_rlp = forged.era_genesis_header_rlp.clone();
        forged
            .executed_epoch_sets
            .last_mut()
            .unwrap()
            .1
            .pop();
        forged
            .executed_epoch_sets
            .last_mut()
            .unwrap()
            .1
            .push(child_hash);
        forged.checkpoint_commitment = forged.checkpoint_commitment_hash().unwrap();
        let err = match forged.validate_and_verify(
            true_genesis,
            era_epoch_count,
            forged.checkpoint_commitment,
            &vc,
            &pow_cfg,
            &pow,
            false,
        ) {
            Ok(_) => panic!("expected omitted referee rejection"),
            Err(e) => e,
        };
        assert!(
            err.contains("omits non-genesis referee"),
            "unexpected error: {}",
            err
        );

        // Now omit the parent of a non-pivot boundary block at height > 1.
        let (missing_parent_hash, _) = mine_simple_block(
            &pow,
            &vc,
            true_genesis,
            vec![],
            1,
            8888,
            U256::from(10),
        );
        let (orphan_child_hash, orphan_child_block) = mine_simple_block(
            &pow,
            &vc,
            missing_parent_hash,
            vec![],
            2,
            8889,
            U256::from(10),
        );
        let (new_era_hash, new_era_block) = mine_simple_block(
            &pow,
            &vc,
            parent_of_pivot,
            vec![orphan_child_hash],
            era_epoch_count,
            10001,
            U256::from(10),
        );
        let mut forged_parent = base;
        forged_parent.boundary_headers.push(CheckpointBoundaryHeader {
            hash: orphan_child_hash,
            header_rlp: rlp::encode(&orphan_child_block.block_header).to_vec(),
            local_info: CheckpointLocalBlockInfo {
                status: BlockStatus::Valid.to_db_status(),
                seq_num: 1,
                instance_id: 0,
            },
        });
        forged_parent.era_pivot_hash = new_era_hash;
        forged_parent.stable_epoch = era_epoch_count;
        forged_parent.stable_hash = new_era_hash;
        forged_parent.era_genesis_header_rlp =
            rlp::encode(&new_era_block.block_header).to_vec();
        forged_parent.stable_header_rlp =
            forged_parent.era_genesis_header_rlp.clone();
        forged_parent
            .executed_epoch_sets
            .last_mut()
            .unwrap()
            .1
            .pop();
        forged_parent
            .executed_epoch_sets
            .last_mut()
            .unwrap()
            .1
            .push(new_era_hash);
        forged_parent.checkpoint_commitment =
            forged_parent.checkpoint_commitment_hash().unwrap();
        let err = match forged_parent.validate_and_verify(
            true_genesis,
            era_epoch_count,
            forged_parent.checkpoint_commitment,
            &vc,
            &pow_cfg,
            &pow,
            false,
        ) {
            Ok(_) => panic!("expected omitted parent rejection"),
            Err(e) => e,
        };
        assert!(
            err.contains("omits parent"),
            "unexpected error: {}",
            err
        );
    }

    #[test]
    fn test_non_genesis_db_state_rejected_as_not_fresh() {
        let pow = make_pow();
        let pow_cfg = make_pow_config();
        let vc = make_verification_config();
        let era_epoch_count = 40u64;
        let src_dir = TempDir::new();
        let (_, bundle) =
            build_sample_checkpoint_source(src_dir.path(), era_epoch_count);

        let dst_dir = TempDir::new();
        let dst_dm = make_data_man(dst_dir.path());
        assert!(is_fresh_for_checkpoint_sync(&dst_dm).unwrap());

        // Insert a stray non-genesis header with no checkpoint hashes or terminals.
        let (_, stray_block) = mine_simple_block(
            &pow,
            &vc,
            dst_dm.true_genesis.hash(),
            vec![],
            1,
            1234,
            U256::from(10),
        );
        dst_dm.insert_block_header(
            stray_block.block_header.hash(),
            Arc::new(stray_block.block_header),
            true,
        );

        assert!(!is_fresh_for_checkpoint_sync(&dst_dm).unwrap());
        assert!(!bundle
            .apply_to_fresh_db(
                &dst_dm,
                era_epoch_count,
                bundle.checkpoint_commitment,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .expect("returns Ok(false) on non-fresh DB"));
    }

    #[test]
    fn test_extraction_fails_for_missing_pivot_in_boundary_window() {
        let pow = make_pow();
        let pow_cfg = make_pow_config();
        let vc = make_verification_config();
        let era_epoch_count = 20u64;
        let era_epoch = 80u64;
        // boundary_start = 80 - 64 = 16, whereas required_pivot_header_start
        // for a small pow_cfg difficulty period is > 16. Deleting height 20
        // ensures pivot walk fails loudly instead of silently breaking.
        let src_dir = TempDir::new();
        let src_dm = make_data_man(src_dir.path());
        let mut parent = src_dm.true_genesis.hash();
        let mut seq = 1u64;
        let mut pivot_at_20 = H256::zero();
        for height in 1..era_epoch {
            let (hash, block) = mine_simple_block(
                &pow,
                &vc,
                parent,
                vec![],
                height,
                height * 1000,
                U256::from(10),
            );
            src_dm.insert_block_header(
                hash,
                Arc::new(block.block_header.clone()),
                true,
            );
            src_dm.insert_local_block_info(
                &hash,
                LocalBlockInfo::new(
                    BlockStatus::Valid,
                    seq,
                    src_dm.get_instance_id(),
                ),
            );
            src_dm.insert_executed_epoch_set_hashes_to_db(height, &vec![hash]);
            if height == 20 {
                pivot_at_20 = hash;
            }
            parent = hash;
            seq += 1;
        }
        let (era_hash, era_block) = mine_simple_block(
            &pow,
            &vc,
            parent,
            vec![],
            era_epoch,
            era_epoch * 1000,
            U256::from(10),
        );
        src_dm.insert_block_header(
            era_hash,
            Arc::new(era_block.block_header.clone()),
            true,
        );
        src_dm.insert_local_block_info(
            &era_hash,
            LocalBlockInfo::new(
                BlockStatus::Valid,
                seq,
                src_dm.get_instance_id(),
            ),
        );
        src_dm.insert_epoch_execution_context(
            era_hash,
            EpochExecutionContext {
                start_block_number: era_epoch,
            },
            true,
        );
        src_dm.insert_executed_epoch_set_hashes_to_db(era_epoch, &vec![era_hash]);
        src_dm.set_cur_consensus_era_genesis_hash(&era_hash, &era_hash);

        src_dm.remove_block_header(&pivot_at_20, true);

        let err = EraCheckpointBundle::extract_from_data_manager(
            &src_dm,
            era_epoch_count,
            &pow_cfg,
            None,
            None,
        )
        .expect_err("missing pivot inside pivot_floor must fail extraction");
        assert!(
            err.contains("missing required pre-checkpoint pivot header"),
            "unexpected error: {}",
            err
        );
    }

    #[test]
    fn test_consensus_reset_retains_state_when_difficulty_history_missing() {
        let pow = make_pow();
        let vc = make_verification_config();
        let era_epoch = 20u64;
        let dir = TempDir::new();
        let dm = make_data_man(dir.path());
        let genesis_hash = dm.true_genesis.hash();
        dm.insert_executed_epoch_set_hashes_to_db(0, &vec![genesis_hash]);
        dm.insert_epoch_execution_context(
            genesis_hash,
            EpochExecutionContext {
                start_block_number: 0,
            },
            true,
        );
        let (_sync, consensus) = initialize_synchronization_graph_with_data_manager(
            dm.clone(),
            50,
            20000,
            500,
            50,
            era_epoch,
            pow.clone(),
            VmFactory::new(1024 * 32),
        );
        let original_genesis_height =
            consensus.inner.read().cur_era_genesis_height();
        assert_eq!(original_genesis_height, 0);

        let (era_hash, era_block) = mine_simple_block(
            &pow,
            &vc,
            genesis_hash,
            vec![],
            era_epoch,
            1000,
            U256::from(10),
        );
        dm.insert_block_header(
            era_hash,
            Arc::new(era_block.block_header.clone()),
            true,
        );
        dm.insert_local_block_info(
            &era_hash,
            LocalBlockInfo::new(
                BlockStatus::Valid,
                era_epoch,
                dm.get_instance_id(),
            ),
        );
        dm.insert_epoch_execution_context(
            era_hash,
            EpochExecutionContext {
                start_block_number: era_epoch,
            },
            true,
        );
        // Intentionally omit executed_epoch_set_hashes_from_db(era_epoch) so
        // reset() fails loudly and retains the previous consensus inner state.
        dm.set_cur_consensus_era_genesis_hash(&era_hash, &era_hash);

        // Must fail loudly, not panic, and retain the previous consensus inner state.
        assert!(consensus.reset().is_err());
        assert_eq!(
            consensus.inner.read().cur_era_genesis_height(),
            original_genesis_height
        );
    }

    #[test]
    fn test_nonzero_era_genesis_recovers_deferred_difficulty_when_history_arrives()
    {
        let pow = make_pow();
        let pow_cfg = make_pow_config();
        let vc = make_verification_config();
        let era_epoch = 20u64;
        let dir = TempDir::new();
        let dm = make_data_man(dir.path());
        let genesis_hash = dm.true_genesis.hash();

        let mut chain = Vec::new();
        let mut parent = genesis_hash;
        for h in 1..=era_epoch {
            let (hash, block) = mine_simple_block(
                &pow,
                &vc,
                parent,
                vec![],
                h,
                1000 + h * 100,
                U256::from(10),
            );
            chain.push((h, hash, block));
            parent = hash;
        }
        let (_, era_hash, era_block) = chain.pop().unwrap();
        dm.insert_block_header(
            era_hash,
            Arc::new(era_block.block_header.clone()),
            true,
        );
        dm.insert_local_block_info(
            &era_hash,
            LocalBlockInfo::new(
                BlockStatus::Valid,
                era_epoch,
                dm.get_instance_id(),
            ),
        );
        dm.insert_epoch_execution_context(
            era_hash,
            EpochExecutionContext {
                start_block_number: era_epoch,
            },
            true,
        );
        dm.insert_executed_epoch_set_hashes_to_db(era_epoch, &vec![era_hash]);
        dm.set_cur_consensus_era_genesis_hash(&era_hash, &era_hash);

        let pos_verifier = make_dummy_pos_verifier();
        let mut inner =
            crate::consensus::ConsensusGraphInner::try_with_era_genesis(
                pow_cfg,
                pow,
                pos_verifier,
                dm.clone(),
                crate::consensus::ConsensusInnerConfig {
                    adaptive_weight_beta: 1,
                    heavy_block_difficulty_ratio: 1000,
                    timer_chain_block_difficulty_ratio: 20,
                    timer_chain_beta: 180,
                    era_epoch_count: era_epoch,
                    enable_optimistic_execution: false,
                    enable_state_expose: false,
                    pos_pivot_decision_defer_epoch_count: 50,
                    cip113_pivot_decision_defer_epoch_count: 50,
                    cip113_transition_height: u64::MAX,
                    debug_dump_dir_invalid_state_root: None,
                    debug_invalid_state_root_epoch: None,
                    force_recompute_height_during_construct_pivot: None,
                    recovery_latest_mpt_snapshot: false,
                    use_isolated_db_for_mpt_table: false,
                },
                &era_hash,
                &era_hash,
            )
            .expect("should initialize with deferred difficulty");
        assert!(inner.has_deferred_difficulty());
        assert_eq!(
            inner.current_difficulty,
            *era_block.block_header.difficulty()
        );
        assert!(!inner.try_refresh_deferred_difficulty());
        assert!(inner.has_deferred_difficulty());

        assert!(inner.try_expected_difficulty(&era_hash).is_none());

        // Populate the missing difficulty adjustment history window in DB.
        for (h, hash, block) in chain {
            dm.insert_block_header(
                hash,
                Arc::new(block.block_header),
                true,
            );
            dm.insert_executed_epoch_set_hashes_to_db(h, &vec![hash]);
        }

        assert!(inner.try_refresh_deferred_difficulty());
        assert!(!inner.has_deferred_difficulty());
        assert_eq!(
            inner.current_difficulty,
            inner.try_expected_difficulty(&era_hash).unwrap()
        );
    }

    #[test]
    fn test_deferred_preactivation_retries_and_activates_descendant() {
        let pow = make_pow();
        let vc = make_verification_config();
        let era_epoch = 20u64;
        let dir = TempDir::new();
        let dm = make_data_man(dir.path());
        let genesis_hash = dm.true_genesis.hash();
        dm.insert_executed_epoch_set_hashes_to_db(0, &vec![genesis_hash]);
        dm.insert_epoch_execution_context(
            genesis_hash,
            EpochExecutionContext {
                start_block_number: 0,
            },
            true,
        );

        let (sync, consensus) = initialize_synchronization_graph_with_data_manager(
            dm.clone(),
            50,
            20000,
            500,
            50,
            era_epoch,
            pow.clone(),
            VmFactory::new(1024 * 32),
        );

        let (b1_hash, b1) = mine_simple_block(
            &pow,
            &vc,
            genesis_hash,
            vec![],
            1,
            1000,
            U256::from(10),
        );
        let (b2_hash, b2) = mine_simple_block(
            &pow,
            &vc,
            b1_hash,
            vec![],
            2,
            2000,
            U256::from(10),
        );
        let (b3_hash, b3) = mine_simple_block(
            &pow,
            &vc,
            b2_hash,
            vec![],
            3,
            3000,
            U256::from(10),
        );
        dm.insert_block(Arc::new(b1.clone()), true);
        dm.insert_block(Arc::new(b2.clone()), true);
        dm.insert_block(Arc::new(b3.clone()), true);
        let _ = (sync, b3_hash);

        consensus.on_new_block(&b1_hash);
        consensus.on_new_block(&b2_hash);
        let best_before = consensus.best_block_hash();
        let idx_b3 = consensus.test_enqueue_deferred_preactivation(&b3.block_header);
        assert!(!consensus.inner.read().test_is_activated(idx_b3));
        consensus.retry_deferred_preactivations();
        {
            let inner = consensus.inner.read();
            assert!(inner.test_is_activated(idx_b3));
            assert_eq!(inner.test_deferred_preactivation_len(), 0);
        }
        assert_eq!(consensus.best_block_hash(), b3_hash);
        assert_ne!(best_before, b3_hash);
    }

    #[test]
    fn test_deferred_side_branch_unblocks_as_pending_when_stable_advances() {
        let pow = make_pow();
        let vc = make_verification_config();
        let era_epoch = 20u64;
        let dir = TempDir::new();
        let dm = make_data_man(dir.path());
        let genesis_hash = dm.true_genesis.hash();
        dm.insert_executed_epoch_set_hashes_to_db(0, &vec![genesis_hash]);
        dm.insert_epoch_execution_context(
            genesis_hash,
            EpochExecutionContext {
                start_block_number: 0,
            },
            true,
        );

        let (_sync, consensus) =
            initialize_synchronization_graph_with_data_manager(
                dm.clone(),
                50,
                20000,
                500,
                50,
                era_epoch,
                pow.clone(),
                VmFactory::new(1024 * 32),
            );

        let (b1_hash, b1) = mine_simple_block(
            &pow,
            &vc,
            genesis_hash,
            vec![],
            1,
            1000,
            U256::from(10),
        );
        // Side block whose parent `b1` is at height 1 (< new stable height 5).
        let (side_hash, side) = mine_simple_block(
            &pow,
            &vc,
            b1_hash,
            vec![],
            2,
            2000,
            U256::from(10),
        );
        dm.insert_block(Arc::new(b1.clone()), true);
        dm.insert_block(Arc::new(side.clone()), true);
        consensus.on_new_block(&b1_hash);

        let idx_side =
            consensus.test_enqueue_deferred_preactivation(&side.block_header);
        // Remove b1's epoch execution context? Even easier: advance stable
        // height past b1's last_pivot_in_past so `side` activates as Pending
        // without calling `try_expected_difficulty`.
        consensus
            .inner
            .write()
            .test_advance_stable_height_for_deferred_retry(5);
        let _ = side_hash;
        consensus.retry_deferred_preactivations();
        let inner = consensus.inner.read();
        assert!(inner.test_is_activated(idx_side));
        assert!(inner.test_is_pending(idx_side));
        assert_eq!(inner.test_deferred_preactivation_len(), 0);
    }

    #[test]
    fn test_validate_and_verify_rejects_oversized_collections_before_commitment()
    {
        let pow = make_pow();
        let pow_cfg = make_pow_config();
        let vc = make_verification_config();
        let era_epoch = 20u64;
        let dir = TempDir::new();
        let (dm, bundle) =
            build_sample_checkpoint_source(dir.path(), era_epoch);
        let true_genesis = dm.true_genesis.hash();

        // Empty executed_epoch_sets fails before commitment check.
        let mut bad = bundle.clone();
        bad.executed_epoch_sets.clear();
        let err = bad
            .validate_and_verify(
                true_genesis,
                era_epoch,
                bundle.checkpoint_commitment,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .err()
            .expect("expected validation error");
        assert!(
            err.contains("executed_epoch_sets length"),
            "unexpected error: {}",
            err
        );

        // Oversized per-epoch executed set fails before commitment check.
        let mut bad = bundle.clone();
        bad.executed_epoch_sets[0].1 =
            vec![H256::random(); EPOCH_EXECUTED_BLOCK_BOUND + 1];
        let err = bad
            .validate_and_verify(
                true_genesis,
                era_epoch,
                bundle.checkpoint_commitment,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .err()
            .expect("expected validation error");
        assert!(
            err.contains("blocks (must be in 1..="),
            "unexpected error: {}",
            err
        );

        // Oversized boundary_headers fails before commitment check.
        let mut bad = bundle.clone();
        let template = bad.boundary_headers[0].clone();
        bad.boundary_headers = vec![template; MAX_BOUNDARY_HEADERS + 1];
        let err = bad
            .validate_and_verify(
                true_genesis,
                era_epoch,
                bundle.checkpoint_commitment,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .err()
            .expect("expected validation error");
        assert!(
            err.contains("too many boundary_headers"),
            "unexpected error: {}",
            err
        );

        // Oversized per-header RLP fails before commitment or RLP decode.
        for field in ["era_genesis_header_rlp", "stable_header_rlp", "boundary"]
        {
            let mut bad = bundle.clone();
            let oversized = vec![0xaa; MAX_CHECKPOINT_HEADER_RLP_BYTES + 1];
            match field {
                "era_genesis_header_rlp" => {
                    bad.era_genesis_header_rlp = oversized
                }
                "stable_header_rlp" => bad.stable_header_rlp = oversized,
                _ => bad.boundary_headers[0].header_rlp = oversized,
            }
            let err = bad
                .validate_and_verify(
                    true_genesis,
                    era_epoch,
                    bundle.checkpoint_commitment,
                    &vc,
                    &pow_cfg,
                    &pow,
                    false,
                )
                .err()
                .expect("expected oversized header error");
            assert!(
                err.contains("exceeds maximum encoded header size"),
                "unexpected error for {}: {}",
                field,
                err
            );
        }

        // Aggregate bundle header bytes exceeding MAX_CHECKPOINT_BUNDLE_HEADER_BYTES
        // fail before commitment or RLP decode even when each header is within cap.
        let mut bad = bundle.clone();
        let entry_size = 8 * 1024;
        let count = (MAX_CHECKPOINT_BUNDLE_HEADER_BYTES / entry_size) + 2;
        let mut template = bad.boundary_headers[0].clone();
        template.header_rlp = vec![0xbb; entry_size];
        bad.boundary_headers = vec![template; count];
        let err = bad
            .validate_and_verify(
                true_genesis,
                era_epoch,
                bundle.checkpoint_commitment,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .err()
            .expect("expected total bundle header bytes error");
        assert!(
            err.contains("total header bytes"),
            "unexpected error: {}",
            err
        );

        // Oversized hex header is rejected during JSON deserialization before hex/RLP decode.
        let mut json_val = serde_json::to_value(&bundle).unwrap();
        let huge_hex = format!(
            "0x{}",
            "aa".repeat(MAX_CHECKPOINT_HEADER_RLP_BYTES + 1)
        );
        json_val["era_genesis_header_rlp"] = serde_json::Value::String(huge_hex);
        let deser_err =
            serde_json::from_value::<EraCheckpointBundle>(json_val)
                .err()
                .expect("expected hex size limit error");
        assert!(
            deser_err.to_string().contains("exceeds maximum"),
            "unexpected deser error: {}",
            deser_err
        );
    }

    #[test]
    fn test_validate_era_start_block_number_checks_pre_era_epoch_sums() {
        // min_epoch == 1 requires exact equality `1 + sum(pre-era sizes)`.
        let mut sets = BTreeMap::new();
        sets.insert(1, vec![H256::random()]);
        sets.insert(2, vec![H256::random(), H256::random()]);
        sets.insert(3, vec![H256::random()]);
        assert!(validate_era_start_block_number(4, 3, &sets).is_ok());
        assert!(validate_era_start_block_number(3, 3, &sets).is_err());
        assert!(validate_era_start_block_number(5, 3, &sets).is_err());

        // min_epoch > 1 enforces [1 + missing_prefix + supplied,
        // 1 + missing_prefix * EPOCH_EXECUTED_BLOCK_BOUND + supplied].
        let mut sets = BTreeMap::new();
        sets.insert(4, vec![H256::random(), H256::random()]);
        sets.insert(5, vec![H256::random()]);
        // missing_prefix = 3 (epochs 1..=3), supplied_pre_era_blocks = 2.
        let min_start = 1 + 3 + 2;
        let max_start = 1 + 3 * (EPOCH_EXECUTED_BLOCK_BOUND as u64) + 2;
        assert!(validate_era_start_block_number(min_start - 1, 5, &sets).is_err());
        assert!(validate_era_start_block_number(min_start, 5, &sets).is_ok());
        assert!(validate_era_start_block_number(max_start, 5, &sets).is_ok());
        assert!(validate_era_start_block_number(max_start + 1, 5, &sets).is_err());
    }

    #[test]
    fn test_heartbeat_retries_deferred_linear_chain() {
        let pow = make_pow();
        let vc = make_verification_config();
        let era_epoch = 20u64;
        let dir = TempDir::new();
        let dm = make_data_man(dir.path());
        let genesis_hash = dm.true_genesis.hash();
        dm.insert_executed_epoch_set_hashes_to_db(0, &vec![genesis_hash]);
        dm.insert_epoch_execution_context(
            genesis_hash,
            EpochExecutionContext {
                start_block_number: 0,
            },
            true,
        );

        let (_sync, consensus) =
            initialize_synchronization_graph_with_data_manager(
                dm.clone(),
                50,
                20000,
                500,
                50,
                era_epoch,
                pow.clone(),
                VmFactory::new(1024 * 32),
            );

        let (b1_hash, b1) = mine_simple_block(
            &pow,
            &vc,
            genesis_hash,
            vec![],
            1,
            1000,
            U256::from(10),
        );
        let (b2_hash, b2) = mine_simple_block(
            &pow,
            &vc,
            b1_hash,
            vec![],
            2,
            2000,
            U256::from(10),
        );
        dm.insert_block(Arc::new(b1.clone()), true);
        dm.insert_block(Arc::new(b2.clone()), true);

        consensus.on_new_block(&b1_hash);
        let idx_b2 = consensus.test_enqueue_deferred_preactivation(&b2.block_header);
        assert!(!consensus.inner.read().test_is_activated(idx_b2));

        // Heartbeat retries deferred blocks even when no new blocks arrive.
        consensus.update_total_weight_delta_heartbeat();
        let inner = consensus.inner.read();
        assert!(inner.test_is_activated(idx_b2));
        assert_eq!(inner.test_deferred_preactivation_len(), 0);
        assert_eq!(consensus.best_block_hash(), b2_hash);
    }

    #[test]
    fn test_height_one_gas_limit_out_of_bounds_rejected() {
        let pow = make_pow();
        let pow_cfg = make_pow_config();
        let vc = make_verification_config();
        let dir = TempDir::new();
        let dm = make_data_man(dir.path());
        let true_genesis = dm.true_genesis.hash();

        // Build an era_epoch = 1 bundle whose height-1 header has true_genesis
        // as parent and a gas_limit far above GENESIS_GAS_LIMIT bounds.
        let invalid_gas =
            U256::from(cfx_parameters::consensus::GENESIS_GAS_LIMIT) * 2;
        let mut nonce = 0u64;
        let bad_hdr = loop {
            let mut h = primitives::BlockHeaderBuilder::new()
                .with_parent_hash(true_genesis)
                .with_height(1)
                .with_timestamp(1000)
                .with_difficulty(U256::from(10))
                .with_gas_limit(invalid_gas)
                .with_nonce(nonce.into())
                .build();
            h.pow_hash = None;
            if vc.verify_pow(&pow, &mut h).is_ok() {
                h.compute_hash();
                break h;
            }
            nonce += 1;
        };
        let bad_hash = bad_hdr.hash();
        let era_rlp = rlp::encode(&bad_hdr).to_vec();
        let mut bundle = EraCheckpointBundle {
            version: CHECKPOINT_BUNDLE_VERSION,
            true_genesis_hash: true_genesis,
            era_epoch_count: 1,
            era_epoch: 1,
            era_pivot_hash: bad_hash,
            era_genesis_start_block_number: 1,
            era_genesis_header_rlp: era_rlp.clone(),
            era_genesis_local_info: CheckpointLocalBlockInfo {
                status: BlockStatus::Valid.to_db_status(),
                seq_num: 1,
                instance_id: 0,
            },
            stable_epoch: 1,
            stable_hash: bad_hash,
            stable_header_rlp: era_rlp,
            stable_local_info: CheckpointLocalBlockInfo {
                status: BlockStatus::Valid.to_db_status(),
                seq_num: 1,
                instance_id: 0,
            },
            stable_state_root: None,
            trusted_blame_block: None,
            executed_epoch_sets: vec![(1, vec![bad_hash])],
            boundary_headers: vec![],
            checkpoint_commitment: H256::zero(),
        };
        bundle.checkpoint_commitment = bundle.checkpoint_commitment_hash().unwrap();

        let err = bundle
            .validate_and_verify(
                true_genesis,
                1,
                bundle.checkpoint_commitment,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .err()
            .expect("height-1 bad gas_limit must be rejected");
        assert!(err.contains("gas_limit"), "unexpected error: {}", err);
    }

    #[test]
    fn test_extraction_rejects_missing_required_parent_in_boundary_window() {
        let pow = make_pow();
        let pow_cfg = make_pow_config();
        let vc = make_verification_config();
        let era_epoch = 20u64;
        let dir = TempDir::new();
        let (dm, _bundle) =
            build_sample_checkpoint_source(dir.path(), era_epoch);
        let era_hash = dm.get_cur_consensus_era_genesis_hash();
        let era_hdr = dm.block_header_by_hash(&era_hash).unwrap();
        let era_parent = *era_hdr.parent_hash();

        // Insert a side-branch block referenced by a new era-epoch header whose
        // own parent is NOT present in DB (yet height > boundary_start = 1).
        let missing_parent = H256::repeat_byte(0xaa);
        let (orphan_side_hash, orphan_side) = mine_simple_block(
            &pow,
            &vc,
            missing_parent,
            vec![],
            era_epoch - 1,
            500_000,
            U256::from(10),
        );
        dm.insert_block_header(
            orphan_side_hash,
            Arc::new(orphan_side.block_header.clone()),
            true,
        );
        dm.insert_local_block_info(
            &orphan_side_hash,
            LocalBlockInfo::new(BlockStatus::Valid, 1, dm.get_instance_id()),
        );

        let (new_era_hash, new_era_block) = mine_simple_block(
            &pow,
            &vc,
            era_parent,
            vec![orphan_side_hash],
            era_epoch,
            600_000,
            U256::from(10),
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
                era_epoch + 10,
                dm.get_instance_id(),
            ),
        );
        dm.insert_epoch_execution_context(
            new_era_hash,
            EpochExecutionContext {
                start_block_number: era_epoch,
            },
            true,
        );
        dm.insert_executed_epoch_set_hashes_to_db(
            era_epoch,
            &vec![new_era_hash],
        );
        dm.set_cur_consensus_era_genesis_hash(&new_era_hash, &new_era_hash);

        let err = EraCheckpointBundle::extract_from_data_manager(
            &dm,
            era_epoch,
            &pow_cfg,
            None,
            None,
        )
        .unwrap_err();
        assert!(
            err.contains("missing required parent"),
            "unexpected error: {}",
            err
        );
    }

    #[test]
    fn test_boundary_start_header_with_missing_parent_still_traverses_referees() {
        let dir = TempDir::new();
        let pow_cfg = make_pow_config();
        let pow = make_pow();
        let vc = make_verification_config();
        let era_epoch = 80u64;
        let boundary_start = era_epoch - DEFAULT_BOUNDARY_HEADER_WINDOW; // 16
        let (dm, _bundle) =
            build_sample_checkpoint_source(dir.path(), era_epoch);
        let era_hash = dm.get_cur_consensus_era_genesis_hash();
        let era_hdr = dm.block_header_by_hash(&era_hash).unwrap();
        let era_parent = *era_hdr.parent_hash();

        // Attach a referee block at height `boundary_start` reachable only
        // from a side block at height `boundary_start` whose parent header is
        // missing (simulating pruning below boundary_start).
        let (ref_hash, ref_block) = mine_simple_block(
            &pow,
            &vc,
            dm.true_genesis.hash(),
            vec![],
            boundary_start,
            600_000,
            U256::from(10),
        );
        dm.insert_block_header(
            ref_hash,
            Arc::new(ref_block.block_header.clone()),
            true,
        );
        dm.insert_local_block_info(
            &ref_hash,
            LocalBlockInfo::new(
                BlockStatus::Valid,
                boundary_start,
                dm.get_instance_id(),
            ),
        );

        let missing_parent_hash = H256::from_low_u64_be(0xdead_beef);
        let (side_at_floor_hash, side_at_floor) = mine_simple_block(
            &pow,
            &vc,
            missing_parent_hash,
            vec![ref_hash],
            boundary_start,
            600_000,
            U256::from(10),
        );
        dm.insert_block_header(
            side_at_floor_hash,
            Arc::new(side_at_floor.block_header.clone()),
            true,
        );
        dm.insert_local_block_info(
            &side_at_floor_hash,
            LocalBlockInfo::new(
                BlockStatus::Valid,
                boundary_start + 1,
                dm.get_instance_id(),
            ),
        );

        let (new_era_hash, new_era_block) = mine_simple_block(
            &pow,
            &vc,
            era_parent,
            vec![side_at_floor_hash],
            era_epoch,
            600_000,
            U256::from(10),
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
                era_epoch + 10,
                dm.get_instance_id(),
            ),
        );
        dm.insert_epoch_execution_context(
            new_era_hash,
            EpochExecutionContext {
                start_block_number: era_epoch,
            },
            true,
        );
        dm.insert_executed_epoch_set_hashes_to_db(
            era_epoch,
            &vec![new_era_hash],
        );
        dm.set_cur_consensus_era_genesis_hash(&new_era_hash, &new_era_hash);

        let bundle = EraCheckpointBundle::extract_from_data_manager(
            &dm,
            era_epoch,
            &pow_cfg,
            None,
            None,
        )
        .expect("extraction should succeed when optional parent at boundary_start is missing");
        assert!(
            bundle.boundary_headers.iter().any(|h| h.hash == ref_hash),
            "in-window referee must still be included when boundary_start parent is missing"
        );
    }

    #[test]
    fn test_extraction_rejects_missing_required_referee_when_boundary_starts_at_one() {
        let dir = TempDir::new();
        let pow_cfg = make_pow_config();
        let pow = make_pow();
        let vc = make_verification_config();
        let era_epoch = 40u64; // boundary_start == 1
        let (dm, _bundle) =
            build_sample_checkpoint_source(dir.path(), era_epoch);
        let era_hash = dm.get_cur_consensus_era_genesis_hash();
        let era_hdr = dm.block_header_by_hash(&era_hash).unwrap();
        let era_parent = *era_hdr.parent_hash();

        let missing_ref = H256::from_low_u64_be(0xfeed_face);
        let (new_era_hash, new_era_block) = mine_simple_block(
            &pow,
            &vc,
            era_parent,
            vec![missing_ref],
            era_epoch,
            600_000,
            U256::from(10),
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
                era_epoch + 10,
                dm.get_instance_id(),
            ),
        );
        dm.insert_epoch_execution_context(
            new_era_hash,
            EpochExecutionContext {
                start_block_number: era_epoch,
            },
            true,
        );
        dm.insert_executed_epoch_set_hashes_to_db(
            era_epoch,
            &vec![new_era_hash],
        );
        dm.set_cur_consensus_era_genesis_hash(&new_era_hash, &new_era_hash);

        let err = EraCheckpointBundle::extract_from_data_manager(
            &dm,
            era_epoch,
            &pow_cfg,
            None,
            None,
        )
        .unwrap_err();
        assert!(
            err.contains("missing required referee"),
            "unexpected error: {}",
            err
        );
    }

    #[test]
    fn test_extraction_respects_cancellation_flag() {
        let dir = TempDir::new();
        let pow_cfg = make_pow_config();
        let era_epoch = 40u64;
        let dm = make_data_man(dir.path());
        let cancel = AtomicBool::new(true);

        let res = EraCheckpointBundle::extract_from_data_manager_for_era_with_cancel(
            &dm,
            era_epoch,
            &pow_cfg,
            None,
            None,
            None,
            Some(&cancel),
        );
        assert_eq!(res.unwrap_err(), ExtractCheckpointError::Cancelled);
    }

    #[test]
    fn test_consensus_graph_inner_returns_err_on_missing_era_epoch_set() {
        let dir = TempDir::new();
        let pow_cfg = make_pow_config();
        let era_epoch = 40u64;
        let dm = make_data_man(dir.path());
        let pow = make_pow();
        let vc = make_verification_config();
        let (era_hash, era_block) = mine_simple_block(
            &pow,
            &vc,
            dm.true_genesis.hash(),
            vec![],
            era_epoch,
            600_000,
            U256::from(10),
        );
        dm.insert_block_header(
            era_hash,
            Arc::new(era_block.block_header.clone()),
            true,
        );
        dm.insert_epoch_execution_context(
            era_hash,
            EpochExecutionContext {
                start_block_number: era_epoch,
            },
            true,
        );
        dm.set_cur_consensus_era_genesis_hash(&era_hash, &era_hash);

        let pos_verifier = make_dummy_pos_verifier();
        let res = crate::consensus::ConsensusGraphInner::try_with_era_genesis(
            pow_cfg,
            pow,
            pos_verifier,
            dm,
            crate::consensus::ConsensusInnerConfig {
                adaptive_weight_beta: 1,
                heavy_block_difficulty_ratio: 1000,
                timer_chain_block_difficulty_ratio: 20,
                timer_chain_beta: 180,
                era_epoch_count: era_epoch,
                enable_optimistic_execution: false,
                enable_state_expose: false,
                pos_pivot_decision_defer_epoch_count: 50,
                cip113_pivot_decision_defer_epoch_count: 50,
                cip113_transition_height: u64::MAX,
                debug_dump_dir_invalid_state_root: None,
                debug_invalid_state_root_epoch: None,
                force_recompute_height_during_construct_pivot: None,
                recovery_latest_mpt_snapshot: false,
                use_isolated_db_for_mpt_table: false,
            },
            &era_hash,
            &era_hash,
        );
        match res {
            Ok(_) => panic!("expected Err when executed epoch set is missing"),
            Err(err) => assert!(
                err.contains("missing executed epoch set"),
                "unexpected error: {}",
                err
            ),
        }
    }

    #[test]
    fn test_consensus_graph_inner_try_with_era_genesis_uses_explicit_genesis() {
        let dir = TempDir::new();
        let pow_cfg = make_pow_config();
        let era_epoch = 40u64;
        let dm = make_data_man(dir.path());
        let pow = make_pow();
        let vc = make_verification_config();
        let (era_hash, era_block) = mine_simple_block(
            &pow,
            &vc,
            dm.true_genesis.hash(),
            vec![],
            era_epoch,
            600_000,
            U256::from(10),
        );
        let (other_era_hash, other_era_block) = mine_simple_block(
            &pow,
            &vc,
            era_hash,
            vec![],
            era_epoch * 2,
            600_100,
            U256::from(10),
        );
        dm.insert_block_header(
            era_hash,
            Arc::new(era_block.block_header.clone()),
            true,
        );
        dm.insert_epoch_execution_context(
            era_hash,
            EpochExecutionContext {
                start_block_number: era_epoch,
            },
            true,
        );
        dm.db_manager
            .insert_executed_epoch_set_hashes_to_db(era_epoch, &vec![era_hash]);
        dm.insert_block_header(
            other_era_hash,
            Arc::new(other_era_block.block_header.clone()),
            true,
        );
        // Simulate a concurrent checkpoint advancing `data_man`'s live era
        // genesis away from the `(era_hash, era_hash)` passed to
        // `try_with_era_genesis`.
        dm.set_cur_consensus_era_genesis_hash(&other_era_hash, &other_era_hash);

        let pos_verifier = make_dummy_pos_verifier();
        let inner = crate::consensus::ConsensusGraphInner::try_with_era_genesis(
            pow_cfg,
            pow,
            pos_verifier,
            dm,
            crate::consensus::ConsensusInnerConfig {
                adaptive_weight_beta: 1,
                heavy_block_difficulty_ratio: 1000,
                timer_chain_block_difficulty_ratio: 20,
                timer_chain_beta: 180,
                era_epoch_count: era_epoch,
                enable_optimistic_execution: false,
                enable_state_expose: false,
                pos_pivot_decision_defer_epoch_count: 50,
                cip113_pivot_decision_defer_epoch_count: 50,
                cip113_transition_height: u64::MAX,
                debug_dump_dir_invalid_state_root: None,
                debug_invalid_state_root_epoch: None,
                force_recompute_height_during_construct_pivot: None,
                recovery_latest_mpt_snapshot: false,
                use_isolated_db_for_mpt_table: false,
            },
            &era_hash,
            &era_hash,
        )
        .expect("try_with_era_genesis must not read live era genesis hash");
        assert_eq!(inner.best_block_hash(), era_hash);
        assert_eq!(inner.cur_era_genesis_height(), era_epoch);
    }

    #[test]
    fn test_catchup_imported_body_rejects_ready_block_and_permanent_basic_failures()
    {
        let pow = make_pow();
        let pow_cfg = make_pow_config();
        let vc = make_verification_config();
        let era_epoch_count = 20u64;
        let src_dir = TempDir::new();
        let (_, bundle) =
            build_sample_checkpoint_source(src_dir.path(), era_epoch_count);
        let era_hash = bundle.era_pivot_hash;

        // Case 1: ready-block failure (packed tx gas > gas_limit) is fatal and
        // never persisted even though transactions_root matches.
        let dst_dir = TempDir::new();
        let dst_dm = make_data_man(dst_dir.path());
        assert!(bundle
            .apply_to_fresh_db(
                &dst_dm,
                era_epoch_count,
                bundle.checkpoint_commitment,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .expect("apply bundle"));
        let (sync, consensus) =
            initialize_synchronization_graph_with_data_manager(
                dst_dm.clone(),
                50,
                20000,
                500,
                50,
                era_epoch_count,
                make_pow(),
                VmFactory::new(1024 * 32),
            );
        let chain_id = consensus.best_chain_id().in_native_space();
        let target_hash = bundle.boundary_headers[0].hash;
        let target_header = dst_dm.block_header_by_hash(&target_hash).unwrap();
        let kp = cfxkey::Generator::generate(&mut cfxkey::Random).unwrap();
        // Use two individually valid 21,000-gas transactions with a 30,000-gas
        // block limit so basic verification passes and ready-block verification
        // rejects with `InvalidPackedGasLimit`.
        let make_tx = |nonce: u64, data: Vec<u8>| {
            let raw_tx: primitives::Transaction =
                primitives::transaction::native_transaction::NativeTransaction {
                    nonce: U256::from(nonce),
                    gas_price: U256::one(),
                    gas: 21_000.into(),
                    value: U256::zero(),
                    action: primitives::Action::Call(cfx_types::Address::zero()),
                    storage_limit: 0,
                    epoch_height: target_header.height(),
                    chain_id,
                    data,
                }
                .into();
            Arc::new(raw_tx.sign(kp.secret()))
        };
        let txs = vec![make_tx(0, vec![]), make_tx(1, vec![])];
        let tx_root = crate::verification::compute_transaction_root(&txs);
        let mut bad_header = primitives::BlockHeaderBuilder::new()
            .with_parent_hash(*target_header.parent_hash())
            .with_height(target_header.height())
            .with_timestamp(target_header.timestamp())
            .with_difficulty(*target_header.difficulty())
            .with_gas_limit(30_000.into())
            .with_transactions_root(tx_root)
            .build();
        bad_header.compute_hash();
        let bad_hash = bad_header.hash();
        dst_dm.insert_block_header(
            bad_hash,
            Arc::new(bad_header.clone()),
            true,
        );
        let bad_block = primitives::Block::new(bad_header, txs);

        {
            let mut inner = sync.inner.write();
            inner.locked_for_catchup = true;
            inner.block_to_fill_set.insert(bad_hash);
        }
        let res = sync.insert_catchup_imported_block_body(bad_block, true, true);
        assert!(res.is_invalid());
        assert!(dst_dm.block_by_hash(&bad_hash, false).is_none());
        let err1 = sync.catchup_fatal_error().expect("fatal error set");
        assert!(
            err1.contains("ready-block verification failed")
                && err1.contains("InvalidPackedGasLimit"),
            "unexpected error for case 1: {}",
            err1
        );
        assert!(sync.complete_filling_block_bodies().is_err());

        // Case 2: permanent basic verification failure (InvalidBlockSize with
        // matching transactions_root) returns Invalid and sets fatal error.
        let dst_dir2 = TempDir::new();
        let dst_dm2 = make_data_man(dst_dir2.path());
        assert!(bundle
            .apply_to_fresh_db(
                &dst_dm2,
                era_epoch_count,
                bundle.checkpoint_commitment,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .expect("apply bundle"));
        let (sync2, consensus2) =
            crate::sync::utils::initialize_synchronization_graph_with_data_manager_and_block_size(
                dst_dm2.clone(),
                50,
                20000,
                500,
                50,
                era_epoch_count,
                make_pow(),
                VmFactory::new(1024 * 32),
                1, // max_block_size_in_bytes = 1 to trigger InvalidBlockSize
            );
        let era_hdr = dst_dm2.block_header_by_hash(&era_hash).unwrap();
        let kp2 = cfxkey::Generator::generate(&mut cfxkey::Random).unwrap();
        let raw_tx2: primitives::Transaction =
            primitives::transaction::native_transaction::NativeTransaction {
                nonce: U256::zero(),
                gas_price: U256::one(),
                gas: 25_000.into(),
                value: U256::zero(),
                action: primitives::Action::Call(cfx_types::Address::zero()),
                storage_limit: 0,
                epoch_height: era_hdr.height(),
                chain_id: consensus2.best_chain_id().in_native_space(),
                data: vec![0u8; 64],
            }
            .into();
        let txs2 = vec![Arc::new(raw_tx2.sign(kp2.secret()))];
        let tx_root2 = crate::verification::compute_transaction_root(&txs2);
        let mut oversized_hdr = primitives::BlockHeaderBuilder::new()
            .with_parent_hash(*era_hdr.parent_hash())
            .with_height(era_hdr.height())
            .with_timestamp(era_hdr.timestamp())
            .with_difficulty(*era_hdr.difficulty())
            .with_gas_limit(*era_hdr.gas_limit())
            .with_transactions_root(tx_root2)
            .build();
        oversized_hdr.compute_hash();
        let oversized_hash = oversized_hdr.hash();
        dst_dm2.insert_block_header(
            oversized_hash,
            Arc::new(oversized_hdr.clone()),
            true,
        );
        let oversized_block = primitives::Block::new(oversized_hdr, txs2);
        {
            let mut inner = sync2.inner.write();
            inner.locked_for_catchup = true;
            inner.block_to_fill_set.insert(oversized_hash);
        }
        let res2 = sync2.insert_catchup_imported_block_body(
            oversized_block,
            true,
            true,
        );
        assert!(res2.is_invalid());
        let err2 = sync2.catchup_fatal_error().expect("fatal error set");
        assert!(
            err2.contains("permanent basic verification failure")
                && err2.contains("InvalidBlockSize"),
            "unexpected error for case 2: {}",
            err2
        );
        assert!(dst_dm2.block_by_hash(&oversized_hash, false).is_none());

        // Case 3: missing parent header records a fatal catch-up error without
        // overwriting the child's persisted `LocalBlockInfo` as Invalid.
        let dst_dir3 = TempDir::new();
        let dst_dm3 = make_data_man(dst_dir3.path());
        assert!(bundle
            .apply_to_fresh_db(
                &dst_dm3,
                era_epoch_count,
                bundle.checkpoint_commitment,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .expect("apply bundle"));
        let (sync3, _consensus3) =
            initialize_synchronization_graph_with_data_manager(
                dst_dm3.clone(),
                50,
                20000,
                500,
                50,
                era_epoch_count,
                make_pow(),
                VmFactory::new(1024 * 32),
            );
        let missing_parent_hash = H256::from_low_u64_be(0xdead_beef);
        let mut orphan_hdr = primitives::BlockHeaderBuilder::new()
            .with_parent_hash(missing_parent_hash)
            .with_height(era_hdr.height())
            .with_timestamp(era_hdr.timestamp())
            .with_difficulty(*era_hdr.difficulty())
            .with_gas_limit(*era_hdr.gas_limit())
            .with_transactions_root(primitives::MERKLE_NULL_NODE)
            .build();
        orphan_hdr.compute_hash();
        let orphan_hash = orphan_hdr.hash();
        dst_dm3.insert_block_header(
            orphan_hash,
            Arc::new(orphan_hdr.clone()),
            true,
        );
        dst_dm3.insert_local_block_info(
            &orphan_hash,
            LocalBlockInfo::new(
                BlockStatus::Valid,
                42,
                dst_dm3.get_instance_id(),
            ),
        );
        let orphan_block = primitives::Block::new(orphan_hdr, vec![]);
        {
            let mut inner = sync3.inner.write();
            inner.locked_for_catchup = true;
            inner.block_to_fill_set.insert(orphan_hash);
        }
        let res3 = sync3.insert_catchup_imported_block_body(
            orphan_block,
            true,
            true,
        );
        assert!(res3.is_invalid());
        let err3 = sync3.catchup_fatal_error().expect("fatal error set");
        assert!(
            err3.contains("missing parent header"),
            "unexpected error for case 3: {}",
            err3
        );
        assert!(dst_dm3.block_by_hash(&orphan_hash, false).is_none());
        let preserved = dst_dm3
            .local_block_info_by_hash(&orphan_hash)
            .expect("child local_block_info preserved");
        assert_eq!(
            preserved.get_status().to_db_status(),
            BlockStatus::Valid.to_db_status()
        );
        assert_eq!(preserved.get_seq_num(), 42);
    }

    #[test]
    fn test_encode_checked_checkpoint_header_allows_large_valid_custom_items_and_caps_wire_size()
    {
        let cip112_height = *primitives::block_header::CIP112_TRANSITION_HEIGHT
            .get_or_init(|| u64::MAX);
        let mut total = 0usize;
        // CIP-112 counts only custom item payloads, not empty item prefixes.
        let empty_custom: Vec<Vec<u8>> = vec![vec![]; 10_000];
        let mut hdr = primitives::BlockHeaderBuilder::new()
            .with_height(cip112_height)
            .with_custom(empty_custom)
            .build();
        hdr.compute_hash();
        let encoded = encode_checked_checkpoint_header(
            &hdr,
            "test_header_rlp",
            &mut total,
        )
        .expect("RLP with >9504 empty custom items within 32 KiB wire cap must pass");
        assert!(encoded.len() > 9504);
        assert!(encoded.len() <= MAX_CHECKPOINT_HEADER_RLP_BYTES);

        let too_many_custom: Vec<Vec<u8>> =
            vec![vec![]; MAX_CHECKPOINT_HEADER_RLP_BYTES + 1];
        let mut oversized_hdr = primitives::BlockHeaderBuilder::new()
            .with_height(cip112_height)
            .with_custom(too_many_custom)
            .build();
        oversized_hdr.compute_hash();
        let mut total2 = 0usize;
        let err = encode_checked_checkpoint_header(
            &oversized_hdr,
            "test_header_rlp",
            &mut total2,
        )
        .unwrap_err();
        assert!(err.contains("exceeds maximum encoded header size"));
    }

    #[test]
    fn test_deferred_difficulty_skips_same_tip_and_refreshes_confirmation_risks()
    {
        let pow = make_pow();
        let pow_cfg = make_pow_config();
        let dir = TempDir::new();
        let dm = make_data_man(dir.path());
        let genesis_hash = dm.true_genesis.hash();
        let pos_verifier = make_dummy_pos_verifier();
        let inner_conf = crate::consensus::ConsensusInnerConfig {
            adaptive_weight_beta: 1,
            heavy_block_difficulty_ratio: 1000,
            timer_chain_block_difficulty_ratio: 20,
            timer_chain_beta: 180,
            era_epoch_count: 20,
            enable_optimistic_execution: false,
            enable_state_expose: false,
            pos_pivot_decision_defer_epoch_count: 50,
            cip113_pivot_decision_defer_epoch_count: 50,
            cip113_transition_height: u64::MAX,
            debug_dump_dir_invalid_state_root: None,
            debug_invalid_state_root_epoch: None,
            force_recompute_height_during_construct_pivot: None,
            recovery_latest_mpt_snapshot: false,
            use_isolated_db_for_mpt_table: false,
        };
        let mut inner = crate::consensus::ConsensusGraphInner::try_with_era_genesis(
            pow_cfg,
            pow,
            pos_verifier,
            dm,
            inner_conf,
            &genesis_hash,
            &genesis_hash,
        )
        .expect("init consensus inner at true genesis");
        let best_hash = inner.best_block_hash();
        inner.deferred_difficulty_tip = Some(best_hash);
        assert!(inner.has_deferred_difficulty());

        let meter = crate::consensus::consensus_inner::confirmation_meter::ConfirmationMeter::new();
        // Calling update_confirmation_risks while difficulty is deferred is a
        // no-op and must not panic or publish a confirmed epoch.
        meter.update_confirmation_risks(&inner);
        assert_eq!(meter.get_confirmed_epoch_num(), 0);

        // adjust_difficulty returns early without changing state for the same
        // deferred tip hash.
        let prev_diff = inner.current_difficulty;
        inner.test_adjust_difficulty_for_best();
        assert_eq!(inner.deferred_difficulty_tip, Some(best_hash));
        assert_eq!(inner.current_difficulty, prev_diff);

        // Refreshing clears deferred_difficulty_tip when history is available.
        assert!(inner.try_refresh_deferred_difficulty());
        assert!(!inner.has_deferred_difficulty());
    }

    #[test]
    fn test_reward_window_low_height_member_includes_and_requires_parent_header()
    {
        let pow = make_pow();
        let pow_cfg = make_pow_config();
        let vc = make_verification_config();
        let era_epoch = 80u64; // > DEFAULT_BOUNDARY_HEADER_WINDOW (64)
        let dir = TempDir::new();
        let dm = make_data_man(dir.path());
        let genesis_hash = dm.true_genesis.hash();

        let mut pivots: HashMap<u64, H256> = HashMap::new();
        pivots.insert(0, genesis_hash);
        let mut parent = genesis_hash;
        let mut seq = 1u64;
        let mut late_parent_hash = H256::zero();
        let mut late_child_hash = H256::zero();

        for height in 1..=era_epoch * 2 {
            let mut refs = vec![];
            if height == 59 {
                let (lp_hash, lp_block) = mine_simple_block(
                    &pow,
                    &vc,
                    pivots[&9],
                    vec![],
                    10,
                    900_010,
                    U256::from(10),
                );
                late_parent_hash = lp_hash;
                dm.insert_block_header(
                    lp_hash,
                    Arc::new(lp_block.block_header.clone()),
                    true,
                );
                dm.insert_local_block_info(
                    &lp_hash,
                    LocalBlockInfo::new(
                        BlockStatus::Valid,
                        seq,
                        dm.get_instance_id(),
                    ),
                );
                seq += 1;
                refs.push(lp_hash);
            } else if height == 75 {
                let (lc_hash, lc_block) = mine_simple_block(
                    &pow,
                    &vc,
                    late_parent_hash,
                    vec![],
                    11,
                    900_011,
                    U256::from(10),
                );
                late_child_hash = lc_hash;
                dm.insert_block_header(
                    lc_hash,
                    Arc::new(lc_block.block_header.clone()),
                    true,
                );
                dm.insert_local_block_info(
                    &lc_hash,
                    LocalBlockInfo::new(
                        BlockStatus::Valid,
                        seq,
                        dm.get_instance_id(),
                    ),
                );
                seq += 1;
                refs.push(lc_hash);
            }

            let (hash, block) = mine_simple_block(
                &pow,
                &vc,
                parent,
                refs,
                height,
                height * 1000,
                U256::from(10),
            );
            dm.insert_block_header(
                hash,
                Arc::new(block.block_header.clone()),
                true,
            );
            dm.insert_local_block_info(
                &hash,
                LocalBlockInfo::new(
                    BlockStatus::Valid,
                    seq,
                    dm.get_instance_id(),
                ),
            );
            seq += 1;
            let epoch_set = if height == 59 {
                vec![late_parent_hash, hash]
            } else if height == 75 {
                vec![late_child_hash, hash]
            } else {
                vec![hash]
            };
            dm.insert_executed_epoch_set_hashes_to_db(height, &epoch_set);
            if height == era_epoch {
                dm.insert_epoch_execution_context(
                    hash,
                    EpochExecutionContext {
                        start_block_number: era_epoch + 2,
                    },
                    true,
                );
            }
            pivots.insert(height, hash);
            parent = hash;
        }

        let era_hash = pivots[&era_epoch];
        let stable_hash = pivots[&(era_epoch * 2)];
        dm.set_cur_consensus_era_genesis_hash(&era_hash, &stable_hash);

        let bundle = EraCheckpointBundle::extract_from_data_manager(
            &dm,
            era_epoch,
            &pow_cfg,
            None,
            None,
        )
        .expect("extract bundle with low-height reward-window member");

        assert!(
            bundle
                .boundary_headers
                .iter()
                .any(|h| h.hash == late_child_hash),
            "expected late_child in boundary_headers"
        );
        assert!(
            bundle
                .boundary_headers
                .iter()
                .any(|h| h.hash == late_parent_hash),
            "expected direct parent of low-height reward-window member in boundary_headers"
        );
        bundle
            .validate_and_verify(
                genesis_hash,
                era_epoch,
                bundle.checkpoint_commitment,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .expect("bundle with reward-window parent must verify");

        // Removing the direct parent must fail verification even though
        // `late_child.height() <= boundary_floor`.
        let mut bad = bundle.clone();
        bad.boundary_headers
            .retain(|h| h.hash != late_parent_hash);
        bad.checkpoint_commitment = bad.checkpoint_commitment_hash().unwrap();
        let err = bad
            .validate_and_verify(
                genesis_hash,
                era_epoch,
                bad.checkpoint_commitment,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .err()
            .expect("missing reward-window parent must fail verification");
        assert!(
            err.contains("omits parent header"),
            "unexpected error: {}",
            err
        );
    }

    #[test]
    fn test_retry_deferred_preactivations_activates_pending_sibling_despite_failed_sibling()
    {
        let pow = make_pow();
        let pow_cfg = make_pow_config();
        let vc = make_verification_config();
        let era_epoch = 20u64;
        let src_dir = TempDir::new();
        let (_, bundle) =
            build_sample_checkpoint_source(src_dir.path(), era_epoch);
        let era_hash = bundle.era_pivot_hash;

        let dst_dir = TempDir::new();
        let dst_dm = make_data_man(dst_dir.path());
        assert!(bundle
            .apply_to_fresh_db(
                &dst_dm,
                era_epoch,
                bundle.checkpoint_commitment,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .expect("apply bundle"));

        let (_sync, consensus) =
            initialize_synchronization_graph_with_data_manager(
                dst_dm.clone(),
                50,
                20000,
                500,
                50,
                era_epoch,
                pow.clone(),
                VmFactory::new(1024 * 32),
            );

        // Extend pivot chain to height 45 so a non-pivot height-40 sibling
        // (`side40`) never has its target difficulty cached by
        // `target_difficulty_manager`, and a child referencing height 45 stays
        // non-pending when stable height advances to 45.
        let mut prev = era_hash;
        let mut b30_hash = H256::zero();
        let mut b39_hash = H256::zero();
        for height in (era_epoch + 1)..=45 {
            let (hash, block) = mine_simple_block(
                &pow,
                &vc,
                prev,
                vec![],
                height,
                height * 1000,
                U256::from(10),
            );
            dst_dm.insert_block(Arc::new(block), true);
            consensus.on_new_block(&hash);
            if height == 30 {
                b30_hash = hash;
            } else if height == 39 {
                b39_hash = hash;
            }
            prev = hash;
        }
        let b45_hash = prev;

        let (side40_hash, side40) = mine_simple_block(
            &pow,
            &vc,
            b39_hash,
            vec![],
            40,
            40_999,
            U256::from(10),
        );
        dst_dm.insert_block(Arc::new(side40), true);
        consensus.on_new_block(&side40_hash);

        // Remove an earlier header from the adjustment period so
        // `try_expected_difficulty(&side40_hash)` fails.
        dst_dm.remove_block_header(&b30_hash, true);
        assert!(consensus.try_expected_difficulty(&side40_hash).is_none());

        // Enqueue non-pending sibling first (smaller sequence_number at height
        // 41), then pending sibling sharing the same parent `side40_hash`.
        let (sib_non_pending_hash, sib_non_pending) = mine_simple_block(
            &pow,
            &vc,
            side40_hash,
            vec![b45_hash],
            41,
            41_001,
            U256::from(10),
        );
        let (sib_pending_hash, sib_pending) = mine_simple_block(
            &pow,
            &vc,
            side40_hash,
            vec![],
            41,
            41_002,
            U256::from(10),
        );
        dst_dm.insert_block(Arc::new(sib_non_pending.clone()), true);
        dst_dm.insert_block(Arc::new(sib_pending.clone()), true);
        let idx_non_pending = consensus
            .test_enqueue_deferred_preactivation(&sib_non_pending.block_header);
        let idx_pending = consensus
            .test_enqueue_deferred_preactivation(&sib_pending.block_header);
        let _ = (sib_non_pending_hash, sib_pending_hash);

        consensus
            .inner
            .write()
            .test_advance_stable_height_for_deferred_retry(45);
        consensus.retry_deferred_preactivations();

        let inner = consensus.inner.read();
        assert!(
            !inner.test_is_activated(idx_non_pending),
            "non-pending sibling must remain deferred while difficulty history is missing"
        );
        assert!(
            inner.test_is_activated(idx_pending),
            "pending sibling must activate even though an earlier sibling failed difficulty lookup"
        );
        assert!(inner.test_is_pending(idx_pending));
    }

    #[test]
    fn test_checkpoint_commitment_hash_rejects_duplicates() {
        let mut bundle = EraCheckpointBundle {
            version: CHECKPOINT_BUNDLE_VERSION,
            true_genesis_hash: H256::from_low_u64_be(1),
            era_epoch_count: 10,
            era_epoch: 10,
            era_pivot_hash: H256::from_low_u64_be(10),
            checkpoint_commitment: H256::zero(),
            stable_epoch: 10,
            stable_hash: H256::from_low_u64_be(10),
            trusted_blame_block: None,
            era_genesis_header_rlp: vec![],
            era_genesis_local_info: CheckpointLocalBlockInfo {
                status: 0,
                seq_num: 1,
                instance_id: 0,
            },
            era_genesis_start_block_number: 1,
            stable_header_rlp: vec![],
            stable_local_info: CheckpointLocalBlockInfo {
                status: 0,
                seq_num: 1,
                instance_id: 0,
            },
            stable_state_root: None,
            executed_epoch_sets: vec![
                (10, vec![H256::from_low_u64_be(10)]),
                (10, vec![H256::from_low_u64_be(11)]),
            ],
            boundary_headers: vec![],
        };
        assert!(bundle
            .checkpoint_commitment_hash()
            .unwrap_err()
            .contains("duplicate epoch"));

        bundle.executed_epoch_sets =
            vec![(10, vec![H256::from_low_u64_be(10)])];
        let entry = CheckpointBoundaryHeader {
            hash: H256::from_low_u64_be(5),
            header_rlp: vec![],
            local_info: CheckpointLocalBlockInfo {
                status: 0,
                seq_num: 1,
                instance_id: 0,
            },
        };
        bundle.boundary_headers = vec![entry.clone(), entry];
        assert!(bundle
            .checkpoint_commitment_hash()
            .unwrap_err()
            .contains("duplicate boundary header"));
    }

    #[test]
    fn test_indirect_pre_window_connector_preserved_in_round_trip() {
        let pow = make_pow();
        let pow_cfg = make_pow_config();
        let vc = make_verification_config();
        let era_epoch = 80u64; // > DEFAULT_BOUNDARY_HEADER_WINDOW (64)
        let dir = TempDir::new();
        let dm = make_data_man(dir.path());
        let genesis_hash = dm.true_genesis.hash();

        let mut pivots: HashMap<u64, H256> = HashMap::new();
        pivots.insert(0, genesis_hash);
        let mut parent = genesis_hash;
        let mut seq = 1u64;
        let mut side_s_hash = H256::zero();
        let mut conn_c15_hash = H256::zero();
        let mut child_hash = H256::zero();

        // Build 80-epoch chain where:
        // - S extends P16 (in-window height 16+)
        // - C15 (height 15, below boundary floor 16) references S
        // - P59 (pre-window pivot) references C15 (so S executed at epoch 59)
        // - Child extends S (height 18) and is referenced by P75
        // Extraction must preserve C15 so the verifier proves S was already in
        // Past(P59) rather than falsely requiring S at epoch 75.
        for height in 1..=era_epoch * 2 {
            let mut refs = vec![];
            if height == 59 {
                let (s_hash, s_block) = mine_simple_block(
                    &pow,
                    &vc,
                    pivots[&16],
                    vec![],
                    17,
                    900_017,
                    U256::from(10),
                );
                side_s_hash = s_hash;
                dm.insert_block_header(
                    s_hash,
                    Arc::new(s_block.block_header.clone()),
                    true,
                );
                dm.insert_local_block_info(
                    &s_hash,
                    LocalBlockInfo::new(
                        BlockStatus::Valid,
                        seq,
                        dm.get_instance_id(),
                    ),
                );
                seq += 1;

                let (c15_hash, c15_block) = mine_simple_block(
                    &pow,
                    &vc,
                    pivots[&14],
                    vec![s_hash],
                    15,
                    900_015,
                    U256::from(10),
                );
                conn_c15_hash = c15_hash;
                dm.insert_block_header(
                    c15_hash,
                    Arc::new(c15_block.block_header.clone()),
                    true,
                );
                dm.insert_local_block_info(
                    &c15_hash,
                    LocalBlockInfo::new(
                        BlockStatus::Valid,
                        seq,
                        dm.get_instance_id(),
                    ),
                );
                seq += 1;

                refs.push(c15_hash);
            } else if height == 75 {
                let (ch_hash, ch_block) = mine_simple_block(
                    &pow,
                    &vc,
                    side_s_hash,
                    vec![],
                    18,
                    900_018,
                    U256::from(10),
                );
                child_hash = ch_hash;
                dm.insert_block_header(
                    ch_hash,
                    Arc::new(ch_block.block_header.clone()),
                    true,
                );
                dm.insert_local_block_info(
                    &ch_hash,
                    LocalBlockInfo::new(
                        BlockStatus::Valid,
                        seq,
                        dm.get_instance_id(),
                    ),
                );
                seq += 1;

                refs.push(ch_hash);
            }

            let (hash, block) = mine_simple_block(
                &pow,
                &vc,
                parent,
                refs,
                height,
                height * 1000,
                U256::from(10),
            );
            dm.insert_block_header(
                hash,
                Arc::new(block.block_header.clone()),
                true,
            );
            dm.insert_local_block_info(
                &hash,
                LocalBlockInfo::new(
                    BlockStatus::Valid,
                    seq,
                    dm.get_instance_id(),
                ),
            );
            seq += 1;
            let epoch_set = if height == 59 {
                vec![side_s_hash, conn_c15_hash, hash]
            } else if height == 75 {
                vec![child_hash, hash]
            } else {
                vec![hash]
            };
            dm.insert_executed_epoch_set_hashes_to_db(height, &epoch_set);
            if height == era_epoch {
                dm.insert_epoch_execution_context(
                    hash,
                    EpochExecutionContext {
                        start_block_number: era_epoch + 3,
                    },
                    true,
                );
            }
            pivots.insert(height, hash);
            parent = hash;
        }

        let era_hash = pivots[&era_epoch];
        let stable_hash = pivots[&(era_epoch * 2)];
        dm.set_cur_consensus_era_genesis_hash(&era_hash, &stable_hash);

        let bundle = EraCheckpointBundle::extract_from_data_manager(
            &dm,
            era_epoch,
            &pow_cfg,
            None,
            None,
        )
        .expect("extract bundle with indirect pre-window connector");

        assert!(
            bundle
                .boundary_headers
                .iter()
                .any(|h| h.hash == conn_c15_hash),
            "expected pre-window connector C15 to be preserved in boundary_headers"
        );
        bundle
            .validate_and_verify(
                genesis_hash,
                era_epoch,
                bundle.checkpoint_commitment,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .expect("bundle with preserved indirect pre-window connector must verify");

        // Dropping C15 must cause the verifier to falsely see S as newly
        // executed at epoch 75 and reject the bundle.
        let mut bad = bundle.clone();
        bad.boundary_headers
            .retain(|h| h.hash != conn_c15_hash);
        bad.checkpoint_commitment = bad.checkpoint_commitment_hash().unwrap();
        let err = bad
            .validate_and_verify(
                genesis_hash,
                era_epoch,
                bad.checkpoint_commitment,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .err()
            .expect("dropping indirect pre-window connector must fail verification");
        assert!(
            err.contains("missing same-era block"),
            "unexpected error: {}",
            err
        );
    }

    #[test]
    fn test_witness_search_is_deterministic_across_equal_distance_connectors() {
        let pow = make_pow();
        let pow_cfg = make_pow_config();
        let vc = make_verification_config();
        let era_epoch = 80u64;
        let dir = TempDir::new();
        let dm = make_data_man(dir.path());
        let genesis_hash = dm.true_genesis.hash();

        let mut pivots: HashMap<u64, H256> = HashMap::new();
        pivots.insert(0, genesis_hash);
        let mut parent = genesis_hash;
        let mut seq = 1u64;
        let mut side_s_hash = H256::zero();
        let mut conn_a_hash = H256::zero();
        let mut conn_b_hash = H256::zero();
        let mut child_hash = H256::zero();

        for height in 1..=era_epoch * 2 {
            let mut refs = vec![];
            if height == 58 || height == 59 {
                if height == 58 {
                    let (s_hash, s_block) = mine_simple_block(
                        &pow,
                        &vc,
                        pivots[&16],
                        vec![],
                        17,
                        910_017,
                        U256::from(10),
                    );
                    side_s_hash = s_hash;
                    dm.insert_block_header(
                        s_hash,
                        Arc::new(s_block.block_header.clone()),
                        true,
                    );
                    dm.insert_local_block_info(
                        &s_hash,
                        LocalBlockInfo::new(
                            BlockStatus::Valid,
                            seq,
                            dm.get_instance_id(),
                        ),
                    );
                    seq += 1;

                    let (ca_hash, ca_block) = mine_simple_block(
                        &pow,
                        &vc,
                        pivots[&14],
                        vec![s_hash],
                        15,
                        910_015,
                        U256::from(10),
                    );
                    conn_a_hash = ca_hash;
                    dm.insert_block_header(
                        ca_hash,
                        Arc::new(ca_block.block_header.clone()),
                        true,
                    );
                    dm.insert_local_block_info(
                        &ca_hash,
                        LocalBlockInfo::new(
                            BlockStatus::Valid,
                            seq,
                            dm.get_instance_id(),
                        ),
                    );
                    seq += 1;
                    refs.push(ca_hash);
                } else {
                    let (cb_hash, cb_block) = mine_simple_block(
                        &pow,
                        &vc,
                        pivots[&14],
                        vec![side_s_hash],
                        15,
                        911_015,
                        U256::from(10),
                    );
                    conn_b_hash = cb_hash;
                    dm.insert_block_header(
                        cb_hash,
                        Arc::new(cb_block.block_header.clone()),
                        true,
                    );
                    dm.insert_local_block_info(
                        &cb_hash,
                        LocalBlockInfo::new(
                            BlockStatus::Valid,
                            seq,
                            dm.get_instance_id(),
                        ),
                    );
                    seq += 1;
                    refs.push(cb_hash);
                }
            } else if height == 75 {
                let (ch_hash, ch_block) = mine_simple_block(
                    &pow,
                    &vc,
                    side_s_hash,
                    vec![],
                    18,
                    910_018,
                    U256::from(10),
                );
                child_hash = ch_hash;
                dm.insert_block_header(
                    ch_hash,
                    Arc::new(ch_block.block_header.clone()),
                    true,
                );
                dm.insert_local_block_info(
                    &ch_hash,
                    LocalBlockInfo::new(
                        BlockStatus::Valid,
                        seq,
                        dm.get_instance_id(),
                    ),
                );
                seq += 1;
                refs.push(ch_hash);
            }

            let (hash, block) = mine_simple_block(
                &pow,
                &vc,
                parent,
                refs,
                height,
                height * 1000,
                U256::from(10),
            );
            dm.insert_block_header(
                hash,
                Arc::new(block.block_header.clone()),
                true,
            );
            dm.insert_local_block_info(
                &hash,
                LocalBlockInfo::new(
                    BlockStatus::Valid,
                    seq,
                    dm.get_instance_id(),
                ),
            );
            seq += 1;
            let epoch_set = if height == 58 {
                vec![side_s_hash, conn_a_hash, hash]
            } else if height == 59 {
                vec![conn_b_hash, hash]
            } else if height == 75 {
                vec![child_hash, hash]
            } else {
                vec![hash]
            };
            dm.insert_executed_epoch_set_hashes_to_db(height, &epoch_set);
            if height == era_epoch {
                dm.insert_epoch_execution_context(
                    hash,
                    EpochExecutionContext {
                        start_block_number: era_epoch + 4,
                    },
                    true,
                );
            }
            pivots.insert(height, hash);
            parent = hash;
        }

        let era_hash = pivots[&era_epoch];
        let stable_hash = pivots[&(era_epoch * 2)];
        dm.set_cur_consensus_era_genesis_hash(&era_hash, &stable_hash);

        let first = EraCheckpointBundle::extract_from_data_manager(
            &dm,
            era_epoch,
            &pow_cfg,
            None,
            None,
        )
        .expect("initial deterministic extraction");
        first
            .validate_and_verify(
                genesis_hash,
                era_epoch,
                first.checkpoint_commitment,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .expect("initial bundle must verify");
        let first_boundary: Vec<H256> =
            first.boundary_headers.iter().map(|h| h.hash).collect();
        for _ in 0..9 {
            let next = EraCheckpointBundle::extract_from_data_manager(
                &dm,
                era_epoch,
                &pow_cfg,
                None,
                None,
            )
            .expect("repeated deterministic extraction");
            let next_boundary: Vec<H256> =
                next.boundary_headers.iter().map(|h| h.hash).collect();
            assert_eq!(next_boundary, first_boundary);
            assert_eq!(next.checkpoint_commitment, first.checkpoint_commitment);
        }
    }

    #[test]
    fn test_indirect_pre_window_connector_with_extended_pos_window() {
        let pow = make_pow();
        let pow_cfg = make_pow_config();
        let vc = make_verification_config();
        let era_epoch = 80u64;
        let dir = TempDir::new();
        let dm = make_data_man(dir.path());
        let genesis_hash = dm.true_genesis.hash();

        let mut pivots: HashMap<u64, H256> = HashMap::new();
        pivots.insert(0, genesis_hash);
        let mut parent = genesis_hash;
        let mut seq = 1u64;
        let mut side_s_hash = H256::zero();
        let mut conn_c5_hash = H256::zero();
        let mut child_hash = H256::zero();

        // With `min_pivot_epoch = Some(10)` (below boundary_start = 16 and
        // difficulty window), P9 must be included in `parent_pivot_chain` so
        // the witness search can preserve P9 -> C5 -> S and prove S executed
        // before epoch 10 rather than at epoch 75.
        for height in 1..=era_epoch * 2 {
            let mut refs = vec![];
            if height == 9 {
                let (s_hash, s_block) = mine_simple_block(
                    &pow,
                    &vc,
                    pivots[&6],
                    vec![],
                    7,
                    920_007,
                    U256::from(10),
                );
                side_s_hash = s_hash;
                dm.insert_block_header(
                    s_hash,
                    Arc::new(s_block.block_header.clone()),
                    true,
                );
                dm.insert_local_block_info(
                    &s_hash,
                    LocalBlockInfo::new(
                        BlockStatus::Valid,
                        seq,
                        dm.get_instance_id(),
                    ),
                );
                seq += 1;

                let (c5_hash, c5_block) = mine_simple_block(
                    &pow,
                    &vc,
                    pivots[&4],
                    vec![s_hash],
                    5,
                    920_005,
                    U256::from(10),
                );
                conn_c5_hash = c5_hash;
                dm.insert_block_header(
                    c5_hash,
                    Arc::new(c5_block.block_header.clone()),
                    true,
                );
                dm.insert_local_block_info(
                    &c5_hash,
                    LocalBlockInfo::new(
                        BlockStatus::Valid,
                        seq,
                        dm.get_instance_id(),
                    ),
                );
                seq += 1;
                refs.push(c5_hash);
            } else if height == 75 {
                let (ch_hash, ch_block) = mine_simple_block(
                    &pow,
                    &vc,
                    side_s_hash,
                    vec![],
                    8,
                    920_008,
                    U256::from(10),
                );
                child_hash = ch_hash;
                dm.insert_block_header(
                    ch_hash,
                    Arc::new(ch_block.block_header.clone()),
                    true,
                );
                dm.insert_local_block_info(
                    &ch_hash,
                    LocalBlockInfo::new(
                        BlockStatus::Valid,
                        seq,
                        dm.get_instance_id(),
                    ),
                );
                seq += 1;
                refs.push(ch_hash);
            }

            let (hash, block) = mine_simple_block(
                &pow,
                &vc,
                parent,
                refs,
                height,
                height * 1000,
                U256::from(10),
            );
            dm.insert_block_header(
                hash,
                Arc::new(block.block_header.clone()),
                true,
            );
            dm.insert_local_block_info(
                &hash,
                LocalBlockInfo::new(
                    BlockStatus::Valid,
                    seq,
                    dm.get_instance_id(),
                ),
            );
            seq += 1;
            let epoch_set = if height == 9 {
                vec![side_s_hash, conn_c5_hash, hash]
            } else if height == 75 {
                vec![child_hash, hash]
            } else {
                vec![hash]
            };
            dm.insert_executed_epoch_set_hashes_to_db(height, &epoch_set);
            if height == era_epoch {
                dm.insert_epoch_execution_context(
                    hash,
                    EpochExecutionContext {
                        start_block_number: era_epoch + 3,
                    },
                    true,
                );
            }
            pivots.insert(height, hash);
            parent = hash;
        }

        let era_hash = pivots[&era_epoch];
        let stable_hash = pivots[&(era_epoch * 2)];
        dm.set_cur_consensus_era_genesis_hash(&era_hash, &stable_hash);

        let bundle = EraCheckpointBundle::extract_from_data_manager(
            &dm,
            era_epoch,
            &pow_cfg,
            None,
            Some(10),
        )
        .expect("extract bundle with extended PoS window and indirect connector");

        assert!(bundle.boundary_headers.iter().any(|h| h.hash == pivots[&9]));
        assert!(bundle
            .boundary_headers
            .iter()
            .any(|h| h.hash == conn_c5_hash));
        bundle
            .validate_and_verify(
                genesis_hash,
                era_epoch,
                bundle.checkpoint_commitment,
                &vc,
                &pow_cfg,
                &pow,
                false,
            )
            .expect("extended PoS window bundle must verify");
    }

    #[test]
    fn test_in_window_skipped_blocks_excluded_from_pre_window_witness_targets() {
        let pow = make_pow();
        let pow_cfg = make_pow_config();
        let vc = make_verification_config();
        let era_epoch = 80u64;
        let dir = TempDir::new();
        let dm = make_data_man(dir.path());
        let genesis_hash = dm.true_genesis.hash();

        let mut pivots: HashMap<u64, H256> = HashMap::new();
        pivots.insert(0, genesis_hash);
        let mut parent = genesis_hash;
        let mut seq = 1u64;
        let mut skipped_hash = H256::zero();

        for height in 1..=era_epoch * 2 {
            let mut refs = vec![];
            if height == 75 {
                let (sk_hash, sk_block) = mine_simple_block(
                    &pow,
                    &vc,
                    pivots[&70],
                    vec![],
                    71,
                    930_071,
                    U256::from(10),
                );
                skipped_hash = sk_hash;
                dm.insert_block_header(
                    sk_hash,
                    Arc::new(sk_block.block_header.clone()),
                    true,
                );
                dm.insert_local_block_info(
                    &sk_hash,
                    LocalBlockInfo::new(
                        BlockStatus::Valid,
                        seq,
                        dm.get_instance_id(),
                    ),
                );
                seq += 1;
                refs.push(sk_hash);
            }

            let (hash, block) = mine_simple_block(
                &pow,
                &vc,
                parent,
                refs,
                height,
                height * 1000,
                U256::from(10),
            );
            dm.insert_block_header(
                hash,
                Arc::new(block.block_header.clone()),
                true,
            );
            dm.insert_local_block_info(
                &hash,
                LocalBlockInfo::new(
                    BlockStatus::Valid,
                    seq,
                    dm.get_instance_id(),
                ),
            );
            seq += 1;
            dm.insert_executed_epoch_set_hashes_to_db(height, &vec![hash]);
            if height == 75 {
                dm.insert_skipped_epoch_set_hashes_to_db(
                    height,
                    &vec![skipped_hash],
                );
            }
            if height == era_epoch {
                dm.insert_epoch_execution_context(
                    hash,
                    EpochExecutionContext {
                        start_block_number: era_epoch + 1,
                    },
                    true,
                );
            }
            pivots.insert(height, hash);
            parent = hash;
        }

        let era_hash = pivots[&era_epoch];
        let stable_hash = pivots[&(era_epoch * 2)];
        dm.set_cur_consensus_era_genesis_hash(&era_hash, &stable_hash);

        let bundle = EraCheckpointBundle::extract_from_data_manager(
            &dm,
            era_epoch,
            &pow_cfg,
            None,
            None,
        )
        .expect("extract bundle with in-window skipped block");
        assert!(bundle
            .boundary_headers
            .iter()
            .any(|h| h.hash == skipped_hash));
    }
}
