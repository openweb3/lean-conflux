// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::block_data_manager::{
    BlockDataManager, BlockStatus, EpochExecutionContext, LocalBlockInfo,
};
use cfx_types::H256;
use malloc_size_of_derive::MallocSizeOf as DeriveMallocSizeOf;
use primitives::BlockHeader;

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        block_data_manager::DbType,
        pow::PowComputer,
        sync::utils::initialize_data_manager,
    };
    use cfx_executor::machine::VmFactory;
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

    fn make_data_man(dir: &std::path::Path) -> Arc<BlockDataManager> {
        initialize_data_manager(
            dir.to_str().unwrap(),
            DbType::Rocksdb,
            Arc::new(PowComputer::new(true)),
            VmFactory::new(1024 * 32),
        )
        .0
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
}
