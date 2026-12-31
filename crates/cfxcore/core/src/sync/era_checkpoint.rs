// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::block_data_manager::BlockDataManager;
use cfx_types::H256;
use malloc_size_of_derive::MallocSizeOf as DeriveMallocSizeOf;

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
    /// checkpoint was applied (or a partially applied matching anchor was
    /// recovered), or `Ok(false)` if the DB already has an anchored checkpoint
    /// (idempotent safety guard).
    pub fn apply_to_fresh_db(
        &self, data_man: &BlockDataManager, era_epoch_count: u64,
    ) -> Result<bool, String> {
        self.validate(era_epoch_count)?;

        let validate_stored_pivot_height = || -> Result<(), String> {
            if let Some(pivot_header) =
                data_man.block_header_by_hash(&self.era_pivot_hash)
            {
                if pivot_header.height() != self.era_epoch {
                    return Err(format!(
                        "weak_subjectivity_era_epoch ({}) does not match stored checkpoint pivot header height ({}) for {:?}",
                        self.era_epoch,
                        pivot_header.height(),
                        self.era_pivot_hash
                    ));
                }
            }
            Ok(())
        };

        if let Some((prev, cur)) = data_man.db_manager.checkpoint_hashes_from_db()
        {
            if (prev, cur) == (self.era_pivot_hash, self.stable_hash) {
                validate_stored_pivot_height()?;
                if data_man.db_manager.gc_progress_state_from_db().is_none() {
                    data_man.recover_era_checkpoint(self.era_epoch);
                    return Ok(true);
                }
            }
            return Ok(false);
        }
        if data_man.get_cur_consensus_era_genesis_hash()
            != data_man.true_genesis.hash()
        {
            return Ok(false);
        }

        validate_stored_pivot_height()?;
        data_man.apply_era_checkpoint(
            self.era_epoch,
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
            data_man.db_manager.checkpoint_hashes_from_db(),
            Some((ckpt1.era_pivot_hash, ckpt1.stable_hash))
        );
        // Anchor metadata is not synced yet, so in-memory hashes must stay on
        // true genesis to match the already-constructed graph arenas.
        assert_eq!(
            data_man.get_cur_consensus_era_genesis_hash(),
            data_man.true_genesis.hash()
        );
        assert_eq!(
            data_man.get_cur_consensus_era_stable_hash(),
            data_man.true_genesis.hash()
        );
        assert_eq!(data_man.db_manager.gc_progress_from_db(), Some(40_000));
        assert_eq!(
            data_man.db_manager.gc_progress_state_from_db(),
            Some((40_000, 40_000, 0, 0, None))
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
            data_man.db_manager.checkpoint_hashes_from_db(),
            Some((ckpt1.era_pivot_hash, ckpt1.stable_hash))
        );
        assert_eq!(
            data_man.get_cur_consensus_era_genesis_hash(),
            data_man.true_genesis.hash()
        );
    }

    #[test]
    fn test_era_checkpoint_does_not_skip_nonempty_history() {
        let dir = TempDir::new();
        let data_man = make_data_man(dir.path());
        data_man
            .db_manager
            .insert_executed_epoch_set_hashes_to_db(
                1,
                &vec![H256::from_low_u64_be(0xabc)],
            );

        let ckpt = EraCheckpointConfig {
            era_epoch: 40_000,
            era_pivot_hash: H256::from_low_u64_be(0x1111),
            stable_hash: H256::from_low_u64_be(0x2222),
            trusted_blame_block: None,
        };
        assert!(ckpt.apply_to_fresh_db(&data_man, 20_000).unwrap());
        assert_eq!(data_man.db_manager.gc_progress_from_db(), Some(0));
        assert_eq!(
            data_man.db_manager.gc_progress_state_from_db(),
            Some((0, 40_000, 0, 0, Some((40_000, 40_000))))
        );
    }

    #[test]
    fn test_era_checkpoint_recovers_partial_anchor_without_gc_state() {
        use crate::sync::utils::initialize_synchronization_graph_with_data_manager;
        let dir = TempDir::new();
        let ckpt = EraCheckpointConfig {
            era_epoch: 40_000,
            era_pivot_hash: H256::from_low_u64_be(0x4444),
            stable_hash: H256::from_low_u64_be(0x5555),
            trusted_blame_block: None,
        };
        {
            let data_man = make_data_man(dir.path());
            data_man
                .db_manager
                .insert_executed_epoch_set_hashes_to_db(
                    1,
                    &vec![H256::from_low_u64_be(0xdef)],
                );
            // Simulate crash between persisting checkpoint hashes and GC state.
            data_man
                .db_manager
                .insert_checkpoint_hashes_to_db(
                    &ckpt.era_pivot_hash,
                    &ckpt.stable_hash,
                );
            assert!(data_man.db_manager.gc_progress_state_from_db().is_none());
            assert!(data_man.db_manager.gc_progress_from_db().is_none());
        }

        // Reopening against the same DB must not panic on the incomplete anchor
        // and must keep the in-memory graph anchored on true genesis until the
        // checkpoint metadata exists.
        {
            let reopened = make_data_man(dir.path());
            assert_eq!(
                reopened.get_cur_consensus_era_genesis_hash(),
                reopened.true_genesis.hash()
            );
            let (sync_graph, consensus) =
                initialize_synchronization_graph_with_data_manager(
                    reopened.clone(),
                    1,
                    1,
                    1,
                    1,
                    20_000,
                    Arc::new(PowComputer::new(true)),
                    VmFactory::new(1024 * 32),
                );
            assert!(ckpt.apply_to_fresh_db(&reopened, 20_000).unwrap());
            assert_eq!(
                reopened.get_cur_consensus_era_genesis_hash(),
                reopened.true_genesis.hash()
            );
            assert_eq!(
                reopened.get_cur_consensus_era_stable_hash(),
                reopened.true_genesis.hash()
            );
            assert_eq!(
                sync_graph.get_genesis_hash_and_height_in_current_era(),
                (reopened.true_genesis.hash(), 0)
            );
            assert_eq!(
                sync_graph.inner.read().get_stable_hash_and_height_in_current_era(),
                (reopened.true_genesis.hash(), 0)
            );
            sync_graph.recover_graph_from_db();
            assert_eq!(reopened.db_manager.gc_progress_from_db(), Some(0));
            assert_eq!(
                reopened.db_manager.gc_progress_state_from_db(),
                Some((0, 40_000, 0, 0, Some((40_000, 40_000))))
            );
            // Subsequent call with persisted GC state is idempotent.
            assert!(!ckpt.apply_to_fresh_db(&reopened, 20_000).unwrap());
            drop(sync_graph);
            drop(consensus);
            drop(reopened);
        }

        // Reopening a second time with full GC state but still unsynced anchor
        // header/context must also succeed without panicking in recovery or
        // era-genesis lookups.
        {
            let reopened2 = make_data_man(dir.path());
            let (sync_graph, consensus) =
                initialize_synchronization_graph_with_data_manager(
                    reopened2.clone(),
                    1,
                    1,
                    1,
                    1,
                    20_000,
                    Arc::new(PowComputer::new(true)),
                    VmFactory::new(1024 * 32),
                );
            assert!(!ckpt.apply_to_fresh_db(&reopened2, 20_000).unwrap());
            assert_eq!(
                reopened2.get_cur_consensus_era_genesis_hash(),
                reopened2.true_genesis.hash()
            );
            assert_eq!(
                reopened2.get_cur_consensus_era_stable_hash(),
                reopened2.true_genesis.hash()
            );
            assert_eq!(
                sync_graph.get_genesis_hash_and_height_in_current_era(),
                (reopened2.true_genesis.hash(), 0)
            );
            assert_eq!(
                sync_graph.inner.read().get_stable_hash_and_height_in_current_era(),
                (reopened2.true_genesis.hash(), 0)
            );
            sync_graph.recover_graph_from_db();
            drop(sync_graph);
            drop(consensus);
            drop(reopened2);
        }
    }

    #[test]
    fn test_era_checkpoint_recovers_missing_gc_state_preserving_legacy_cursor() {
        let dir = TempDir::new();
        let ckpt = EraCheckpointConfig {
            era_epoch: 40_000,
            era_pivot_hash: H256::from_low_u64_be(0x6666),
            stable_hash: H256::from_low_u64_be(0x7777),
            trusted_blame_block: None,
        };
        {
            let data_man = make_data_man(dir.path());
            data_man
                .db_manager
                .insert_executed_epoch_set_hashes_to_db(
                    1,
                    &vec![H256::from_low_u64_be(0x123)],
                );
            // Simulate SQLite crash after writing checkpoint and legacy cursor,
            // before writing full GC_PROGRESS_STATE_KEY.
            data_man
                .db_manager
                .insert_checkpoint_hashes_to_db(
                    &ckpt.era_pivot_hash,
                    &ckpt.stable_hash,
                );
            data_man.db_manager.insert_gc_progress_to_db(123);
            assert!(data_man.db_manager.gc_progress_state_from_db().is_none());
            assert_eq!(data_man.db_manager.gc_progress_from_db(), Some(123));
        }

        let reopened = make_data_man(dir.path());
        assert!(ckpt.apply_to_fresh_db(&reopened, 20_000).unwrap());
        assert_eq!(
            reopened.db_manager.checkpoint_hashes_from_db(),
            Some((ckpt.era_pivot_hash, ckpt.stable_hash))
        );
        assert_eq!(
            reopened.get_cur_consensus_era_genesis_hash(),
            reopened.true_genesis.hash()
        );
        assert_eq!(reopened.db_manager.gc_progress_from_db(), Some(123));
        assert_eq!(
            reopened.db_manager.gc_progress_state_from_db(),
            Some((123, 40_000, 0, 0, Some((40_000, 40_000))))
        );
    }

    #[test]
    fn test_era_checkpoint_rejects_mismatched_stored_pivot_height_and_incomplete_stable_header()
    {
        use crate::block_data_manager::{
            BlockStatus, EpochExecutionContext, LocalBlockInfo,
        };
        use primitives::BlockHeaderBuilder;

        let dir = TempDir::new();
        let pivot_header =
            Arc::new(BlockHeaderBuilder::new().with_height(20_000).build());
        let pivot_hash = pivot_header.hash();
        let stable_header =
            Arc::new(BlockHeaderBuilder::new().with_height(19_000).build());
        let stable_hash = stable_header.hash();

        // Case A: pivot header + execution context + local_block_info exist,
        // but stable header is missing -> startup must fall back to true genesis.
        {
            let data_man = make_data_man(dir.path());
            data_man.insert_block_header(pivot_hash, pivot_header.clone(), true);
            data_man.insert_epoch_execution_context(
                pivot_hash,
                EpochExecutionContext {
                    start_block_number: 20_000,
                },
                true,
            );
            data_man.db_manager.insert_local_block_info_to_db(
                &pivot_hash,
                &LocalBlockInfo::new(
                    BlockStatus::Valid,
                    1,
                    data_man.get_instance_id(),
                ),
            );
            data_man
                .db_manager
                .insert_checkpoint_hashes_to_db(&pivot_hash, &stable_hash);
            data_man.db_manager.insert_gc_progress_to_db(100);
        }
        {
            let reopened = make_data_man(dir.path());
            assert_eq!(
                reopened.get_cur_consensus_era_genesis_hash(),
                reopened.true_genesis.hash()
            );
            assert_eq!(
                reopened.get_cur_consensus_era_stable_hash(),
                reopened.true_genesis.hash()
            );
            // Complete the anchor by persisting the stable header.
            reopened.insert_block_header(
                stable_hash,
                stable_header.clone(),
                true,
            );
        }

        // Case B: complete legacy checkpoint with mismatched configured
        // `era_epoch` must return Err without writing GC state; matching
        // `era_epoch` must succeed and preserve legacy cursor 100.
        let reopened = make_data_man(dir.path());
        assert_eq!(reopened.get_cur_consensus_era_genesis_hash(), pivot_hash);
        assert_eq!(reopened.get_cur_consensus_era_stable_hash(), stable_hash);

        let wrong_ckpt = EraCheckpointConfig {
            era_epoch: 40_000,
            era_pivot_hash: pivot_hash,
            stable_hash,
            trusted_blame_block: None,
        };
        assert!(wrong_ckpt.apply_to_fresh_db(&reopened, 20_000).is_err());
        assert!(reopened.db_manager.gc_progress_state_from_db().is_none());

        let right_ckpt = EraCheckpointConfig {
            era_epoch: 20_000,
            era_pivot_hash: pivot_hash,
            stable_hash,
            trusted_blame_block: None,
        };
        assert!(right_ckpt.apply_to_fresh_db(&reopened, 20_000).unwrap());
        assert_eq!(
            reopened.db_manager.gc_progress_state_from_db(),
            Some((100, 20_000, 0, 0, Some((20_000, 20_000))))
        );
    }
}
