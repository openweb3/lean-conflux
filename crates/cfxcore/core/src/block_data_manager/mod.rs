// Copyright 2019 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{
    cache_config::CacheConfig,
    cache_manager::{CacheId, CacheManager, CacheSize},
    consensus::consensus_inner::consensus_executor::RewardExecutionInfo,
    pow::{PowComputer, TargetDifficultyManager},
};
use cfx_executor::internal_contract::make_staking_events;
use cfx_storage::{
    state_manager::StateIndex, utils::guarded_value::*, StorageManager,
    StorageManagerTrait,
};
use cfx_types::{Bloom, Space, H256};
pub use cfxcore_types::block_data_manager::block_data_types;
use db::SystemDB;
use malloc_size_of::{new_malloc_size_ops, MallocSizeOf, MallocSizeOfOps};
use malloc_size_of_derive::MallocSizeOf as DeriveMallocSizeOf;
use parking_lot::{Mutex, RwLock, RwLockReadGuard, RwLockUpgradableReadGuard};
use primitives::{
    block::CompactBlock,
    receipt::{BlockReceipts, TransactionStatus},
    Block, BlockHeader, EpochId, Receipt, SignedTransaction, TransactionIndex,
    TransactionWithSignature, NULL_EPOCH,
};
use rlp::DecoderError;
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};
use threadpool::ThreadPool;
pub mod db_gc_manager;
pub mod db_manager;
pub mod static_files;
pub mod tx_data_manager;
use crate::{
    block_data_manager::{
        db_manager::{DBManager, EpochDbBatch, GcDbBatch},
        static_files::{FreezeStats, StaticFileKind, StaticFileStore},
        tx_data_manager::TransactionDataManager,
    },
    consensus::pos_handler::PosVerifier,
};
pub use block_data_types::*;
use cfx_execute_helper::{
    exec_tracer::{BlockExecTraces, TransactionExecTraces},
    phantom_tx::build_bloom_and_recover_phantom,
};
use cfx_internal_common::{
    DatabaseDecodable, EpochExecutionCommitment, StateAvailabilityBoundary,
    StateRootWithAuxInfo,
};
use db_gc_manager::GCProgress;
use metrics::{register_meter_with_group, Meter, MeterTimer};
use primitives::pos::PosBlockId;
use std::{
    hash::Hash,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, AtomicU8, Ordering},
        OnceLock,
    },
    time::Duration,
};
use cfx_internal_common::ChainIdParams;
use parking_lot::Condvar;
use crate::db::{COL_BLOCKS, COL_BLOCK_TRACES, COL_EPOCH_NUMBER, COL_TX_INDEX};

lazy_static! {
    static ref TX_POOL_RECOVER_TIMER: Arc<dyn Meter> =
        register_meter_with_group("timer", "tx_pool::recover_public");
}

pub const NULLU64: u64 = !0;

const GC_WRITE_BATCH_MAX_OPS: usize = 4_096;
const GC_MANUAL_COMPACTION_ERA_INTERVAL: u64 = 10;
const COMPACT_COL_BLOCKS: u8 = 1 << 0;
const COMPACT_COL_TX_INDEX: u8 = 1 << 1;
const COMPACT_COL_EPOCH_NUMBER: u8 = 1 << 2;
const COMPACT_COL_BLOCK_TRACES: u8 = 1 << 3;

fn should_trigger_manual_compaction(
    start: u64, effective_end: u64, era_len: u64,
) -> bool {
    if era_len == 0 {
        return false;
    }
    era_len
        .checked_mul(GC_MANUAL_COMPACTION_ERA_INTERVAL)
        .is_some_and(|window| effective_end / window > start / window)
}

#[derive(Default)]
struct GcCacheInvalidations {
    bodies: Vec<H256>,
    results: Vec<H256>,
    contexts: Vec<H256>,
    commitments: Vec<H256>,
    local_block_infos: Vec<H256>,
    headers: Vec<H256>,
}

impl GcCacheInvalidations {
    fn is_empty(&self) -> bool {
        self.bodies.is_empty()
            && self.results.is_empty()
            && self.contexts.is_empty()
            && self.commitments.is_empty()
            && self.local_block_infos.is_empty()
            && self.headers.is_empty()
    }
}

#[derive(DeriveMallocSizeOf)]
pub struct InvalidBlockSet {
    capacity: usize,
    invalid_block_hashes: HashSet<H256>,
}

impl InvalidBlockSet {
    pub fn new(capacity: usize) -> Self {
        InvalidBlockSet {
            capacity,
            invalid_block_hashes: HashSet::new(),
        }
    }

    pub fn insert(&mut self, value: H256) {
        if !self.invalid_block_hashes.contains(&value) {
            if self.invalid_block_hashes.len() < self.capacity {
                self.invalid_block_hashes.insert(value);
                return;
            }

            let mut iter = self.invalid_block_hashes.iter();
            let the_evicted = iter.next().map(|e| e.clone());
            if let Some(evicted) = the_evicted {
                self.invalid_block_hashes.remove(&evicted);
            }
            self.invalid_block_hashes.insert(value);
        }
    }

    pub fn contains(&self, value: &H256) -> bool {
        self.invalid_block_hashes.contains(value)
    }
}

#[derive(Default)]
struct FreezeWorkerState {
    running: bool,
    pending_target_era: Option<u64>,
}

#[derive(DeriveMallocSizeOf)]
pub struct BlockDataManager {
    block_headers: RwLock<HashMap<H256, Arc<BlockHeader>>>,
    blocks: RwLock<HashMap<H256, Arc<Block>>>,
    compact_blocks: RwLock<HashMap<H256, CompactBlock>>,
    block_receipts: RwLock<HashMap<H256, BlockReceiptsInfo>>,
    block_rewards: RwLock<HashMap<H256, BlockRewardsInfo>>,
    block_traces: RwLock<HashMap<H256, BlockTracesInfo>>,
    transaction_indices: RwLock<HashMap<H256, TransactionIndex>>,
    hash_by_block_number: RwLock<HashMap<u64, H256>>,
    local_block_info: RwLock<HashMap<H256, LocalBlockInfo>>,
    blamed_header_verified_roots:
        RwLock<HashMap<u64, BlamedHeaderVerifiedRoots>>,
    /// Caching for receipts_root and logs_bloom for epochs after
    /// cur_era_genesis. It is not deferred, i.e., indexed by the hash of
    /// the pivot block that produces the result when executed.
    /// It is also used for checking whether an epoch has been executed.
    /// It can be updated, i.e., adding new items, in the following cases:
    /// 1) When a new epoch gets executed in normal execution;
    /// 2) After syncing snapshot, we need to update execution commitment for
    ///    pivot blocks around snapshot block based on blaming information;
    /// 3) After recovering block graph from db, update execution commitment
    ///    from db;
    /// 4) In BlockDataManager::new(), update execution commitment of
    ///    true_genesis_block.
    epoch_execution_commitments:
        RwLock<HashMap<H256, EpochExecutionCommitment>>,
    epoch_execution_contexts: RwLock<HashMap<H256, EpochExecutionContext>>,

    invalid_block_set: RwLock<InvalidBlockSet>,
    cur_consensus_era_genesis_hash: RwLock<H256>,
    cur_consensus_era_stable_hash: RwLock<H256>,
    #[ignore_malloc_size_of = "small fixed option"]
    protected_pos_pivot_decision: RwLock<Option<(H256, u64)>>,
    #[ignore_malloc_size_of = "small fixed option"]
    pos_genesis_pivot_hash: OnceLock<H256>,
    #[ignore_malloc_size_of = "small fixed option"]
    pos_genesis_pivot_decision: RwLock<Option<(H256, u64)>>,
    instance_id: Mutex<u64>,

    config: DataManagerConfiguration,

    tx_data_manager: TransactionDataManager,
    pub db_manager: DBManager,

    // TODO Add MallocSizeOf.
    #[ignore_malloc_size_of = "Add later"]
    pub pow: Arc<PowComputer>,

    /// This is the original genesis block.
    pub true_genesis: Arc<Block>,
    pub storage_manager: Arc<StorageManager>,
    cache_man: Arc<Mutex<CacheManager<CacheId>>>,
    pub target_difficulty_manager: TargetDifficultyManager,
    gc_progress: Arc<Mutex<GCProgress>>,
    #[ignore_malloc_size_of = "small mutex"]
    pruned_metadata_epoch_end: Mutex<u64>,
    #[ignore_malloc_size_of = "atomic bitmask"]
    pending_compaction_cols: AtomicU8,
    #[ignore_malloc_size_of = "condvar"]
    freeze_state: (Mutex<FreezeWorkerState>, Condvar),
    #[ignore_malloc_size_of = "atomic counter"]
    tx_index_gen: AtomicU64,
    #[ignore_malloc_size_of = "atomic counter"]
    block_number_gen: AtomicU64,
    #[ignore_malloc_size_of = "chain id params"]
    chain_id_params: OnceLock<ChainIdParams>,

    /// This maintains the boundary height of available state and commitments
    /// (executed but not deleted or in `ExecutionTaskQueue`).
    /// The upper bound always equal to latest executed epoch height.
    /// As for the lower bound:
    ///   1. For archive node, it always equals `cur_era_stable_height`.
    ///   2. For full node, it equals the height of remotely synchronized state
    ///      at start, and equals `cur_era_stable_height` after making a new
    ///      checkpoint.
    ///
    /// The lower boundary height will be updated when:
    ///   1. New checkpoint
    ///   2. Full Node snapshot syncing
    ///   3. New Snapshot
    ///
    /// The upper boundary height will be updated when:
    ///   1. Pivot chain switch
    ///   2. Execution of new epoch
    ///
    /// The state of an epoch is valid if and only if the height of the epoch
    /// is inside the boundary.
    pub state_availability_boundary: RwLock<StateAvailabilityBoundary>,
}

impl BlockDataManager {
    pub fn new(
        cache_conf: CacheConfig, true_genesis: Arc<Block>, db: Arc<SystemDB>,
        storage_manager: Arc<StorageManager>,
        worker_pool: Arc<Mutex<ThreadPool>>, config: DataManagerConfiguration,
        pow: Arc<PowComputer>,
    ) -> Result<Self, String> {
        let mb = 1024 * 1024;
        let max_cache_size = cache_conf.ledger_mb() * mb;
        let pref_cache_size = max_cache_size * 3 / 4;
        let cache_man = Arc::new(Mutex::new(CacheManager::new(
            pref_cache_size,
            max_cache_size,
            3 * mb,
        )));
        let tx_data_manager = TransactionDataManager::new(
            config.tx_cache_index_maintain_timeout,
            worker_pool,
        );
        let mut db_manager = match config.db_type {
            DbType::Rocksdb => DBManager::new_from_rocksdb(db, pow.clone()),
            DbType::Sqlite => DBManager::new_from_sqlite(
                Path::new("./sqlite_db"),
                pow.clone(),
            ),
        };
        if config.enable_static_files {
            let sf_dir = config
                .static_files_dir
                .clone()
                .unwrap_or_else(|| PathBuf::from("./static_files"));
            // Frozen eras may already be pruned from the block database, so
            // running without the store would make that history look missing
            // and silently stop freezing and GC.
            let store = StaticFileStore::open(&sf_dir).map_err(|e| {
                format!(
                    "Failed to open static files store at {:?}: {}",
                    sf_dir, e
                )
            })?;
            // A missing directory opens as an empty store, so compare its
            // progress with the one recorded in the block database.
            let store_next_era = store.next_era_to_freeze();
            let recorded_next_era =
                db_manager.static_files_next_era_from_db().unwrap_or(0);
            if store_next_era < recorded_next_era {
                return Err(format!(
                    "Static files store at {:?} is missing archived data: it \
                     has {} archived eras, but the block database records {}. \
                     Archived eras are deleted from the database, so restore \
                     the original directory, or resync from an empty data \
                     directory.",
                    sf_dir, store_next_era, recorded_next_era
                ));
            }
            if store_next_era > recorded_next_era {
                // First start with this check, or a crash right after an era
                // was frozen.
                db_manager.insert_static_files_next_era_to_db(store_next_era);
            }
            db_manager.set_static_files(Arc::new(store));
        }
        let previous_db_progress =
            db_manager.gc_progress_from_db().unwrap_or(0);
        let previous_pruned_metadata_epoch_end = db_manager
            .pruned_old_era_metadata_epoch_end_from_db()
            .unwrap_or(0);
        let protected_pos_pivot_decision =
            db_manager.protected_pos_pivot_decision_from_db();
        let pos_genesis_pivot_decision = db_manager.pos_genesis_pivot_from_db();

        let data_man = Self {
            block_headers: RwLock::new(HashMap::new()),
            blocks: RwLock::new(HashMap::new()),
            compact_blocks: Default::default(),
            block_receipts: Default::default(),
            block_rewards: Default::default(),
            block_traces: Default::default(),
            transaction_indices: Default::default(),
            hash_by_block_number: Default::default(),
            local_block_info: Default::default(),
            blamed_header_verified_roots: Default::default(),
            epoch_execution_commitments: Default::default(),
            epoch_execution_contexts: Default::default(),
            invalid_block_set: RwLock::new(InvalidBlockSet::new(
                cache_conf.invalid_block_hashes_cache_size_in_count,
            )),
            true_genesis: true_genesis.clone(),
            storage_manager,
            cache_man,
            instance_id: Mutex::new(0),
            config,
            target_difficulty_manager: TargetDifficultyManager::new(
                cache_conf.target_difficulties_cache_size_in_count,
            ),
            cur_consensus_era_genesis_hash: RwLock::new(true_genesis.hash()),
            cur_consensus_era_stable_hash: RwLock::new(true_genesis.hash()),
            protected_pos_pivot_decision: RwLock::new(
                protected_pos_pivot_decision,
            ),
            pos_genesis_pivot_hash: OnceLock::new(),
            pos_genesis_pivot_decision: RwLock::new(pos_genesis_pivot_decision),
            tx_data_manager,
            db_manager,
            pow,
            state_availability_boundary: RwLock::new(
                StateAvailabilityBoundary::new(
                    true_genesis.hash(),
                    0,
                    None,
                    None,
                ),
            ),
            gc_progress: Arc::new(Mutex::new(GCProgress::new(
                previous_db_progress,
            ))),
            pruned_metadata_epoch_end: Mutex::new(
                previous_pruned_metadata_epoch_end,
            ),
            pending_compaction_cols: AtomicU8::new(0),
            freeze_state: (Mutex::new(FreezeWorkerState::default()), Condvar::new()),
            tx_index_gen: AtomicU64::new(0),
            block_number_gen: AtomicU64::new(0),
            chain_id_params: OnceLock::new(),
        };

        data_man.initialize_instance_id();

        let cur_era_genesis_hash =
            match data_man.db_manager.checkpoint_hashes_from_db() {
                None => true_genesis.hash(),
                Some((checkpoint_hash, stable_hash)) => {
                    *data_man.cur_consensus_era_genesis_hash.write() =
                        checkpoint_hash;
                    *data_man.cur_consensus_era_stable_hash.write() =
                        stable_hash;
                    checkpoint_hash
                }
            };

        if let Some((diff_era_hash, target_diff)) =
            data_man.db_manager.checkpoint_target_difficulty_from_db()
        {
            if diff_era_hash == cur_era_genesis_hash && !target_diff.is_zero() {
                data_man
                    .target_difficulty_manager
                    .set(diff_era_hash, target_diff);
            }
        }

        debug!(
            "BlockDataManager::new() cur_era_genesis_hash: {:?}",
            &cur_era_genesis_hash
        );

        if cur_era_genesis_hash == data_man.true_genesis.hash() {
            // Only insert block body for true genesis
            data_man.insert_block(
                data_man.true_genesis.clone(),
                true, /* persistent */
            );
            for (index, tx) in
                data_man.true_genesis.transactions.iter().enumerate()
            {
                data_man.insert_transaction_index(
                    &tx.hash,
                    &TransactionIndex {
                        block_hash: cur_era_genesis_hash,
                        real_index: index,
                        is_phantom: false,
                        // FIXME(thegaram): do we allow EVM txs in genesis?
                        rpc_index: Some(index),
                    },
                );
            }
            // Initialize ExecutionContext for true genesis
            data_man.insert_epoch_execution_context(
                cur_era_genesis_hash,
                EpochExecutionContext {
                    start_block_number: 0,
                },
                true,
            );
            // persist local_block_info for true genesis
            data_man.db_manager.insert_local_block_info_to_db(
                &data_man.true_genesis.hash(),
                &LocalBlockInfo::new(
                    BlockStatus::Valid,
                    0,
                    data_man.get_instance_id(),
                ),
            );
            data_man.insert_epoch_execution_commitment(
                data_man.true_genesis.hash(),
                data_man.true_genesis_state_root(),
                *data_man.true_genesis.block_header.deferred_receipts_root(),
                *data_man
                    .true_genesis
                    .block_header
                    .deferred_logs_bloom_hash(),
            );
        } else {
            // Recover ExecutionContext for cur_era_genesis from db
            data_man.insert_epoch_execution_context(
                cur_era_genesis_hash,
                data_man
                    .get_epoch_execution_context(&cur_era_genesis_hash)
                    .expect("ExecutionContext exists for cur_era_genesis"),
                false, /* Not persistent because it's already in db */
            );
            // for other era genesis, we need to change the instance_id
            if let Some(mut local_block_info) = data_man
                .db_manager
                .local_block_info_from_db(&cur_era_genesis_hash)
            {
                local_block_info.instance_id = data_man.get_instance_id();
                data_man.db_manager.insert_local_block_info_to_db(
                    &cur_era_genesis_hash,
                    &local_block_info,
                );
            }
            // The commitments of cur_era_genesis will be recovered in
            // `construct_pivot_state` with other epochs
        }

        Ok(data_man)
    }

    pub fn get_instance_id(&self) -> u64 { *self.instance_id.lock() }

    pub fn initialize_instance_id(&self) {
        let mut my_instance_id = self.instance_id.lock();
        if *my_instance_id == 0 {
            // load last instance id
            let instance_id = self.db_manager.instance_id_from_db();

            // set new instance id
            if let Some(instance_id) = instance_id {
                *my_instance_id = instance_id + 1;
            }
        } else {
            // This case will only happen when full node begins to sync block
            // bodies. And we should change the instance_id of genesis block to
            // current one.
            *my_instance_id += 1;
            if let Some(mut local_block_info) =
                self.db_manager.local_block_info_from_db(
                    &self.get_cur_consensus_era_genesis_hash(),
                )
            {
                local_block_info.instance_id = *my_instance_id;
                self.db_manager.insert_local_block_info_to_db(
                    &self.get_cur_consensus_era_genesis_hash(),
                    &local_block_info,
                );
            }
        }

        // persist new instance id
        self.db_manager.insert_instance_id_to_db(*my_instance_id);
    }

    /// This will return the state root of true genesis block.
    pub fn true_genesis_state_root(&self) -> StateRootWithAuxInfo {
        let true_genesis_hash = self.true_genesis.hash();
        self.storage_manager
            .get_state_no_commit(
                StateIndex::new_for_readonly(
                    &true_genesis_hash,
                    &StateRootWithAuxInfo::genesis(&true_genesis_hash),
                ),
                /* try_open = */ false,
                None,
            )
            .unwrap()
            .unwrap()
            .get_state_root()
            .unwrap()
    }

    pub fn transaction_by_hash(
        &self, hash: &H256,
    ) -> Option<Arc<SignedTransaction>> {
        let tx_index = self
            .transaction_index_by_hash(hash, false /* update_cache */)?;
        let block = self.block_by_hash(
            &tx_index.block_hash,
            false, /* update_cache */
        )?;
        assert!(tx_index.real_index < block.transactions.len());
        Some(block.transactions[tx_index.real_index].clone())
    }

    /// insert block body in memory cache and db
    pub fn insert_block_body(
        &self, hash: H256, block: Arc<Block>, persistent: bool,
    ) {
        if persistent {
            self.db_manager.insert_block_body_to_db(block.as_ref());
        }
        let mut blocks = self.blocks.write();
        blocks.insert(hash, block);
        self.cache_man.lock().note_used(CacheId::Block(hash));
    }

    pub fn insert_block_body_encoded(
        &self, hash: H256, block: Arc<Block>, encoded_body: Option<Vec<u8>>,
    ) {
        if let Some(bytes) = encoded_body {
            self.db_manager.insert_block_body_bytes_to_db(&hash, bytes);
        }
        let mut blocks = self.blocks.write();
        blocks.insert(hash, block);
        self.cache_man.lock().note_used(CacheId::Block(hash));
    }

    /// remove block body in memory cache and db
    pub fn remove_block_body(&self, hash: &H256, remove_db: bool) {
        if remove_db {
            self.db_manager.remove_block_body_from_db(hash);
        }
        let mut blocks = self.blocks.write();
        blocks.remove(hash);
        self.cache_man.lock().note_removed(&CacheId::Block(*hash));
    }

    /// TODO Also set block header
    pub fn block_by_hash(
        &self, hash: &H256, update_cache: bool,
    ) -> Option<Arc<Block>> {
        self.get(
            hash,
            &self.blocks,
            |key| self.db_manager.block_from_db(key).map(Arc::new),
            if update_cache {
                Some(CacheId::Block(*hash))
            } else {
                None
            },
        )
    }

    /// This function returns the block from db without wrapping it in `Arc`.
    pub fn block_from_db(&self, hash: &H256) -> Option<Block> {
        self.db_manager.block_from_db(hash)
    }

    pub fn blocks_by_hash_list(
        &self, hashes: &Vec<H256>, update_cache: bool,
    ) -> Option<Vec<Arc<Block>>> {
        let mut blocks = Vec::new();
        for h in hashes {
            blocks.push(self.block_by_hash(h, update_cache)?);
        }
        Some(blocks)
    }

    /// insert block/header into memory cache, block/header into db
    pub fn insert_block(&self, block: Arc<Block>, persistent: bool) {
        let hash = block.hash();
        self.insert_block_header(
            hash,
            Arc::new(block.block_header.clone()),
            persistent,
        );
        self.insert_block_body(hash, block, persistent);
    }

    /// Remove block body and block header in memory cache and db.
    /// This is used to delete invalid blocks or dangling blocks never connected
    /// to the pivot chain.
    pub fn remove_useless_block(&self, hash: &H256, remove_db: bool) {
        // If a block has entered consensus before, it is a part of the
        // blockchain and we should not remove it here.
        if self
            .local_block_info_by_hash(hash)
            .map(|info| info.get_status() == BlockStatus::Invalid)
            .unwrap_or(true)
        {
            self.remove_block_header(hash, remove_db);
            self.remove_block_body(hash, remove_db);
        }
    }

    /// Get the traces for a single block without checking the assumed pivot
    /// block
    /// Return `BlockTracesWithEpoch`.
    pub fn block_traces_by_hash(
        &self, hash: &H256,
    ) -> Option<BlockTracesWithEpoch> {
        let maybe_traces_in_mem = self
            .block_traces
            .read()
            .get(hash)
            .and_then(|traces_info| traces_info.get_current_data());
        // Make sure the ReadLock of `block_traces` is dropped here.
        let maybe_traces = maybe_traces_in_mem.or_else(|| {
            self.db_manager.block_traces_from_db(hash).map(
                |traces_with_epoch| {
                    self.block_traces
                        .write()
                        .entry(*hash)
                        .or_insert(BlockTracesInfo::default())
                        .insert_data(
                            &traces_with_epoch.0,
                            traces_with_epoch.1.clone(),
                        );
                    traces_with_epoch
                },
            )
        });
        if maybe_traces.is_some() {
            self.cache_man.lock().note_used(CacheId::BlockTraces(*hash));
        }
        maybe_traces
    }

    /// Return `(pivot_hash, tx_traces)`.
    pub fn block_tx_traces_by_hash(
        &self, hash: &H256,
    ) -> Option<(H256, Vec<TransactionExecTraces>)> {
        self.block_traces_by_hash(hash).map(
            |DataVersionTuple(pivot_hash, block_trace)| {
                (pivot_hash, block_trace.into())
            },
        )
    }

    pub fn block_traces_by_hash_with_epoch(
        &self, hash: &H256, assumed_epoch: &H256,
        update_pivot_assumption: bool, update_cache: bool,
    ) -> Option<BlockExecTraces> {
        self.get_version(
            hash,
            assumed_epoch,
            &self.block_traces,
            update_pivot_assumption,
            match update_cache {
                true => Some(CacheId::BlockTraces(*hash)),
                false => None,
            },
            |key| self.db_manager.block_traces_from_db(key),
            |key, result| {
                self.db_manager.insert_block_traces_to_db(key, result);
            },
        )
    }

    pub fn insert_block_traces(
        &self, hash: H256, trace: BlockExecTraces, pivot_hash: H256,
        persistent: bool,
    ) {
        trace! {"insert_block_traces start pivot={:?}", pivot_hash};
        self.insert_version(
            hash,
            &pivot_hash,
            trace,
            |key, result| {
                self.db_manager.insert_block_traces_to_db(key, result);
            },
            &self.block_traces,
            CacheId::BlockTraces(hash),
            persistent,
        );
        trace! {"insert_block_traces ends pivot={:?}", pivot_hash};
    }

    pub fn insert_block_traces_batched(
        &self, hash: H256, trace: BlockExecTraces, pivot_hash: H256,
        persistent: bool, batch: &mut EpochDbBatch,
    ) {
        let result = DataVersionTuple(pivot_hash, trace);
        if persistent {
            self.db_manager
                .batch_insert_block_traces(batch, &hash, &result);
        }
        self.block_traces
            .write()
            .entry(hash)
            .or_insert(BlockDataWithMultiVersion::default())
            .insert_current_data(&pivot_hash, result.1);
        self.cache_man.lock().note_used(CacheId::BlockTraces(hash));
    }

    /// remove block traces in memory cache and db
    pub fn remove_block_traces(&self, hash: &H256, remove_db: bool) {
        if remove_db {
            self.db_manager.remove_block_trace_from_db(hash);
        }
        let mut traces = self.block_traces.write();
        traces.remove(hash);
        self.cache_man
            .lock()
            .note_removed(&CacheId::BlockTraces(*hash));
    }

    pub fn block_header_by_hash(
        &self, hash: &H256,
    ) -> Option<Arc<BlockHeader>> {
        self.get(
            hash,
            &self.block_headers,
            |key| self.db_manager.block_header_from_db(key).map(Arc::new),
            Some(CacheId::BlockHeader(*hash)),
        )
    }

    pub fn insert_block_header(
        &self, hash: H256, header: Arc<BlockHeader>, persistent: bool,
    ) {
        let height = header.height();
        self.insert(
            hash,
            header,
            &self.block_headers,
            |_, value| {
                self.db_manager.insert_block_header_to_db(value.as_ref())
            },
            Some(CacheId::BlockHeader(hash)),
            persistent,
        );
        if persistent && self.is_configured_pos_genesis_pivot(&hash) {
            self.record_pos_genesis_pivot_decision(hash, height);
        }
    }

    /// remove block header in memory cache and db
    pub fn remove_block_header(&self, hash: &H256, remove_db: bool) {
        if remove_db {
            self.db_manager.remove_block_header_from_db(hash);
        }
        let mut headers = self.block_headers.write();
        headers.remove(hash);
        self.cache_man
            .lock()
            .note_removed(&CacheId::BlockHeader(*hash));
    }

    pub fn block_height_by_hash(&self, hash: &H256) -> Option<u64> {
        let result = self.block_header_by_hash(hash)?;
        Some(result.height())
    }

    /// Return `None` if the header does not exist.
    /// Return `Some(None)` if the header exist but it does not have a PoS
    /// reference field.
    pub fn pos_reference_by_hash(
        &self, hash: &H256,
    ) -> Option<Option<PosBlockId>> {
        self.block_header_by_hash(hash)
            .map(|header| header.pos_reference().clone())
    }

    pub fn compact_block_by_hash(&self, hash: &H256) -> Option<CompactBlock> {
        self.compact_blocks.read().get(hash).map(|b| {
            self.cache_man
                .lock()
                .note_used(CacheId::CompactBlock(b.hash()));
            b.clone()
        })
    }

    pub fn insert_compact_block(&self, cb: CompactBlock) {
        let hash = cb.hash();
        self.compact_blocks.write().insert(hash, cb);
        self.cache_man.lock().note_used(CacheId::CompactBlock(hash));
    }

    pub fn contains_compact_block(&self, hash: &H256) -> bool {
        self.compact_blocks.read().contains_key(hash)
    }

    /// Return None if receipts for corresponding epoch is not computed before
    /// or has been overwritten by another new pivot chain in db.
    /// If `update_pivot_assumption` is true and we have execution results of
    /// `assumed_epoch` in memory, we will also ensure `assumed_epoch`
    /// is persisted as the pivot hash in db.
    ///
    /// This function will require lock of block_receipts.
    pub fn block_execution_result_by_hash_with_epoch(
        &self, hash: &H256, assumed_epoch: &H256,
        update_pivot_assumption: bool, update_cache: bool,
    ) -> Option<BlockExecutionResult> {
        self.get_version(
            hash,
            assumed_epoch,
            &self.block_receipts,
            update_pivot_assumption,
            match update_cache {
                true => Some(CacheId::BlockReceipts(*hash)),
                false => None,
            },
            |key| self.db_manager.block_execution_result_from_db(key),
            |key, result| {
                self.db_manager
                    .insert_block_execution_result_to_db(key, result);
            },
        )
    }

    pub fn block_execution_result_by_hash_from_db(
        &self, hash: &H256,
    ) -> Option<BlockExecutionResultWithEpoch> {
        self.db_manager.block_execution_result_from_db(hash)
    }

    pub fn block_epoch_number(&self, hash: &H256) -> Option<u64> {
        if hash == &self.true_genesis.hash() {
            // True genesis is not executed and does not have an execution
            // result, so we need to process it specially.
            return Some(0);
        }
        self.block_execution_result_by_hash_from_db(&hash)
            .map(|execution_result| execution_result.0)
            .and_then(|pivot| self.block_header_by_hash(&pivot))
            .map(|header| header.height())
    }

    pub fn insert_block_execution_result(
        &self, hash: H256, epoch: H256, block_receipts: Arc<BlockReceipts>,
        persistent: bool,
    ) {
        trace! {"insert_block_traces start pivot={:?}", epoch};
        let bloom =
            block_receipts
                .receipts
                .iter()
                .fold(Bloom::zero(), |mut b, r| {
                    b.accrue_bloom(&r.log_bloom);
                    b
                });
        self.insert_version(
            hash,
            &epoch,
            BlockExecutionResult {
                block_receipts,
                bloom,
            },
            |key, result| {
                self.db_manager
                    .insert_block_execution_result_to_db(key, result);
            },
            &self.block_receipts,
            CacheId::BlockReceipts(hash),
            persistent,
        );
        trace! {"insert_block_traces end pivot={:?}", epoch};
    }

    pub fn insert_block_execution_result_batched(
        &self, hash: H256, epoch: H256, block_receipts: Arc<BlockReceipts>,
        persistent: bool, batch: &mut EpochDbBatch,
    ) {
        let bloom =
            block_receipts
                .receipts
                .iter()
                .fold(Bloom::zero(), |mut b, r| {
                    b.accrue_bloom(&r.log_bloom);
                    b
                });
        let result = DataVersionTuple(
            epoch,
            BlockExecutionResult {
                block_receipts,
                bloom,
            },
        );
        if persistent {
            self.db_manager
                .batch_insert_block_execution_result(batch, &hash, &result);
        }
        self.block_receipts
            .write()
            .entry(hash)
            .or_insert(BlockDataWithMultiVersion::default())
            .insert_current_data(&epoch, result.1);
        self.cache_man.lock().note_used(CacheId::BlockReceipts(hash));
    }

    pub fn insert_block_reward_result(
        &self, hash: H256, epoch: &H256, block_reward: BlockRewardResult,
        persistent: bool,
    ) {
        self.insert_version(
            hash,
            epoch,
            block_reward,
            |key, result| {
                self.db_manager
                    .insert_block_reward_result_to_db(key, &result);
            },
            &self.block_rewards,
            CacheId::BlockRewards(hash),
            persistent,
        );
    }

    pub fn insert_block_reward_result_batched(
        &self, hash: H256, epoch: &H256, block_reward: BlockRewardResult,
        persistent: bool, batch: &mut EpochDbBatch,
    ) {
        let result = DataVersionTuple(*epoch, block_reward);
        if persistent {
            self.db_manager
                .batch_insert_block_reward_result(batch, &hash, &result);
        }
        self.block_rewards
            .write()
            .entry(hash)
            .or_insert(BlockDataWithMultiVersion::default())
            .insert_current_data(epoch, result.1);
        self.cache_man.lock().note_used(CacheId::BlockRewards(hash));
    }

    pub fn block_reward_result_by_hash_with_epoch(
        &self, hash: &H256, assumed_epoch_later: &H256,
        update_pivot_assumption: bool, update_cache: bool,
    ) -> Option<BlockRewardResult> {
        self.get_version(
            hash,
            assumed_epoch_later,
            &self.block_rewards,
            update_pivot_assumption,
            match update_cache {
                true => Some(CacheId::BlockRewards(*hash)),
                false => None,
            },
            |key| self.db_manager.block_reward_result_from_db(key),
            |key, result| {
                self.db_manager
                    .insert_block_reward_result_to_db(key, result)
            },
        )
    }

    pub fn remove_block_result(&self, hash: &H256, remove_db: bool) {
        {
            let mut receipts = self.block_receipts.write();
            let mut rewards = self.block_rewards.write();
            receipts.remove(hash);
            rewards.remove(hash);
            let mut cache_man = self.cache_man.lock();
            cache_man.note_removed(&CacheId::BlockReceipts(*hash));
            cache_man.note_removed(&CacheId::BlockRewards(*hash));
        }
        if remove_db {
            self.db_manager.remove_block_execution_result_from_db(hash);
            self.db_manager.remove_block_reward_result_from_db(hash);
        }
    }

    pub fn set_chain_id_params(&self, params: ChainIdParams) {
        let _ = self.chain_id_params.set(params);
    }

    pub fn wait_for_freeze_idle(&self) {
        let (lock, cv) = &self.freeze_state;
        let mut state = lock.lock();
        while state.running {
            cv.wait(&mut state);
        }
    }

    pub fn transaction_index_by_hash(
        &self, hash: &H256, update_cache: bool,
    ) -> Option<TransactionIndex> {
        if self.config.persist_tx_index {
            self.get_with_gen(
                hash,
                &self.transaction_indices,
                &self.tx_index_gen,
                |key| self.db_manager.transaction_index_from_db(key),
                if update_cache {
                    Some(CacheId::TransactionAddress(*hash))
                } else {
                    None
                },
            )
        } else {
            self.transaction_indices.read().get(hash).map(|v| v.clone())
        }
    }

    pub fn insert_transaction_index(
        &self, hash: &H256, tx_index: &TransactionIndex,
    ) {
        if self.config.persist_tx_index {
            self.db_manager
                .insert_transaction_index_to_db(hash, tx_index);
            let mut cache = self.transaction_indices.write();
            self.tx_index_gen.fetch_add(1, Ordering::AcqRel);
            cache.entry(*hash).and_modify(|v| {
                *v = tx_index.clone();
                self.cache_man
                    .lock()
                    .note_used(CacheId::TransactionAddress(*hash));
            });
        } else {
            // If not persisted, we will just hold it temporarily in memory
            self.transaction_indices
                .write()
                .insert(hash.clone(), tx_index.clone());
            self.cache_man
                .lock()
                .note_used(CacheId::TransactionAddress(*hash));
        }
    }

    pub fn hash_by_block_number(
        &self, block_number: u64, update_cache: bool,
    ) -> Option<H256> {
        if self.config.persist_block_number_index {
            self.get_with_gen(
                &block_number,
                &self.hash_by_block_number,
                &self.block_number_gen,
                |key| self.db_manager.hash_by_block_number_from_db(key),
                if update_cache {
                    Some(CacheId::HashByBlockNumber(block_number))
                } else {
                    None
                },
            )
        } else {
            self.hash_by_block_number
                .read()
                .get(&block_number)
                .map(|v| v.clone())
        }
    }

    pub fn insert_transaction_index_batched(
        &self, hash: &H256, tx_index: &TransactionIndex,
        batch: &mut EpochDbBatch,
    ) {
        if self.config.persist_tx_index {
            // Defer live cache update until after DB batch flush completes.
            self.db_manager
                .batch_insert_transaction_index(batch, hash, tx_index);
        } else {
            self.transaction_indices
                .write()
                .insert(hash.clone(), tx_index.clone());
            self.cache_man
                .lock()
                .note_used(CacheId::TransactionAddress(*hash));
        }
    }

    pub fn insert_hash_by_block_number(
        &self, block_number: u64, block_hash: &H256,
    ) {
        if self.config.persist_block_number_index {
            self.db_manager
                .insert_hash_by_block_number_to_db(block_number, block_hash);
            let mut cache = self.hash_by_block_number.write();
            self.block_number_gen.fetch_add(1, Ordering::AcqRel);
            cache.entry(block_number).and_modify(|v| {
                *v = block_hash.clone();
                self.cache_man
                    .lock()
                    .note_used(CacheId::HashByBlockNumber(block_number));
            });
        } else {
            // If not persisted, we will just hold it temporarily in memory
            self.hash_by_block_number
                .write()
                .insert(block_number, *block_hash);
            self.cache_man
                .lock()
                .note_used(CacheId::HashByBlockNumber(block_number));
        }
    }

    pub fn insert_hash_by_block_number_batched(
        &self, block_number: u64, block_hash: &H256, batch: &mut EpochDbBatch,
    ) {
        if self.config.persist_block_number_index {
            // Defer live cache update until after DB batch flush completes.
            self.db_manager
                .batch_insert_hash_by_block_number(batch, block_number, block_hash);
        } else {
            self.hash_by_block_number
                .write()
                .insert(block_number, *block_hash);
            self.cache_man
                .lock()
                .note_used(CacheId::HashByBlockNumber(block_number));
        }
    }

    pub fn insert_local_block_info(&self, hash: &H256, info: LocalBlockInfo) {
        self.insert(
            *hash,
            info,
            &self.local_block_info,
            |key, value| {
                self.db_manager.insert_local_block_info_to_db(key, value)
            },
            Some(CacheId::LocalBlockInfo(*hash)),
            true,
        )
    }

    pub fn local_block_info_by_hash(
        &self, hash: &H256,
    ) -> Option<LocalBlockInfo> {
        self.get(
            hash,
            &self.local_block_info,
            |key| self.db_manager.local_block_info_from_db(key),
            Some(CacheId::LocalBlockInfo(*hash)),
        )
    }

    pub fn remove_local_block_info(&self, hash: &H256, remove_db: bool) {
        {
            let mut local_block_info = self.local_block_info.write();
            local_block_info.remove(hash);
            self.cache_man
                .lock()
                .note_removed(&CacheId::LocalBlockInfo(*hash));
        }
        if remove_db {
            self.db_manager.remove_local_block_info_from_db(hash);
        }
    }

    pub fn insert_blamed_header_verified_roots(
        &self, height: u64, roots: BlamedHeaderVerifiedRoots,
    ) {
        self.insert(
            height,
            roots,
            &self.blamed_header_verified_roots,
            |key, value| {
                self.db_manager
                    .insert_blamed_header_verified_roots_to_db(*key, value)
            },
            Some(CacheId::BlamedHeaderVerifiedRoots(height)),
            true,
        )
    }

    /// Get correct roots of blamed headers from db.
    /// These are maintained on light nodes only.
    pub fn verified_blamed_roots_by_height(
        &self, height: u64,
    ) -> Option<BlamedHeaderVerifiedRoots> {
        self.get(
            &height,
            &self.blamed_header_verified_roots,
            |key| self.db_manager.blamed_header_verified_roots_from_db(*key),
            Some(CacheId::BlamedHeaderVerifiedRoots(height)),
        )
    }

    pub fn remove_blamed_header_verified_roots(&self, height: u64) {
        {
            let mut roots = self.blamed_header_verified_roots.write();
            roots.remove(&height);
            self.cache_man
                .lock()
                .note_removed(&CacheId::BlamedHeaderVerifiedRoots(height));
        }
        self.db_manager
            .remove_blamed_header_verified_roots_from_db(height);
    }

    fn insert<K, V, InsertF>(
        &self, key: K, value: V, in_mem: &RwLock<HashMap<K, V>>,
        insert_f: InsertF, maybe_cache_id: Option<CacheId>, persistent: bool,
    ) where
        K: Clone + Eq + Hash,
        InsertF: Fn(&K, &V),
    {
        if persistent {
            insert_f(&key, &value);
        }
        in_mem.write().insert(key.clone(), value);
        if let Some(cache_id) = maybe_cache_id {
            self.cache_man.lock().note_used(cache_id);
        }
    }

    fn get_with_gen<K, V, LoadF>(
        &self, key: &K, in_mem: &RwLock<HashMap<K, V>>, r#gen: &AtomicU64,
        load_f: LoadF, maybe_cache_id: Option<CacheId>,
    ) -> Option<V>
    where
        K: Clone + Eq + Hash,
        V: Clone,
        LoadF: Fn(&K) -> Option<V>,
    {
        if let Some(value) = in_mem.read().get(key) {
            return Some(value.clone());
        }
        let observed_gen = r#gen.load(Ordering::Acquire);
        load_f(key).map(|value| {
            if let Some(cache_id) = maybe_cache_id {
                let mut write = in_mem.write();
                if r#gen.load(Ordering::Acquire) == observed_gen {
                    write.insert(key.clone(), value.clone());
                    self.cache_man.lock().note_used(cache_id);
                }
            }
            value
        })
    }

    fn get<K, V, LoadF>(
        &self, key: &K, in_mem: &RwLock<HashMap<K, V>>, load_f: LoadF,
        maybe_cache_id: Option<CacheId>,
    ) -> Option<V>
    where
        K: Clone + Eq + Hash,
        V: Clone,
        LoadF: Fn(&K) -> Option<V>,
    {
        if let Some(value) = in_mem.read().get(key) {
            return Some(value.clone());
        }
        load_f(key).map(|value| {
            if let Some(cache_id) = maybe_cache_id {
                let mut write = in_mem.write();
                write.insert(key.clone(), value.clone());
                self.cache_man.lock().note_used(cache_id);
            }
            value
        })
    }

    fn insert_version<K, Ver, V, InsertF>(
        &self, key: K, version: &Ver, value: V, insert_f: InsertF,
        in_mem: &RwLock<HashMap<K, BlockDataWithMultiVersion<Ver, V>>>,
        cache_id: CacheId, persistent: bool,
    ) where
        K: Eq + Hash,
        Ver: Clone + Eq + PartialEq + Copy,
        V: Clone,
        InsertF: Fn(&K, &DataVersionTuple<Ver, V>),
    {
        let result = DataVersionTuple(version.clone(), value);
        if persistent {
            insert_f(&key, &result);
        }
        in_mem
            .write()
            .entry(key)
            .or_insert(BlockDataWithMultiVersion::default())
            .insert_current_data(version, result.1);
        self.cache_man.lock().note_used(cache_id);
    }

    fn get_version<K, Ver, V, LoadF, InsertF>(
        &self, key: &K, version: &Ver,
        in_mem: &RwLock<HashMap<K, BlockDataWithMultiVersion<Ver, V>>>,
        update_current_version: bool, maybe_cache_id: Option<CacheId>,
        load_f: LoadF, insert_f: InsertF,
    ) -> Option<V>
    where
        K: Eq + Hash + Clone,
        Ver: Eq + Copy + PartialEq + std::fmt::Display,
        V: Clone,
        LoadF: Fn(&K) -> Option<DataVersionTuple<Ver, V>>,
        InsertF: Fn(&K, &DataVersionTuple<Ver, V>),
    {
        if let Some(versions) = in_mem.write().get_mut(key) {
            if let Some((value, is_current_version)) =
                versions.get_data_at_version(version)
            {
                if update_current_version && !is_current_version {
                    versions.set_current_version(*version);
                    insert_f(key, &DataVersionTuple(*version, value.clone()));
                }
                if let Some(cache_id) = maybe_cache_id {
                    self.cache_man.lock().note_used(cache_id);
                }
                return Some(value);
            }
        }
        let DataVersionTuple(version_in_db, res) = load_f(key)?;
        if version_in_db != *version {
            debug!(
                "Version from db {} does not match required {}",
                version_in_db, version
            );
            return None;
        }
        if let Some(cache_id) = maybe_cache_id {
            in_mem
                .write()
                .entry(key.clone())
                .or_insert(BlockDataWithMultiVersion::default())
                .insert_data(version, res.clone());
            self.cache_man.lock().note_used(cache_id);
        }
        Some(res)
    }

    pub fn insert_terminals_to_db(&self, terminals: Vec<H256>) {
        self.db_manager.insert_terminals_to_db(&terminals)
    }

    pub fn terminals_from_db(&self) -> Option<Vec<H256>> {
        self.db_manager.terminals_from_db()
    }

    pub fn insert_executed_epoch_set_hashes_to_db(
        &self, epoch_number: u64, epoch_set: &Vec<H256>,
    ) {
        self.db_manager
            .insert_executed_epoch_set_hashes_to_db(epoch_number, epoch_set);
    }

    pub fn insert_skipped_epoch_set_hashes_to_db(
        &self, epoch_number: u64, skipped_set: &Vec<H256>,
    ) {
        self.db_manager
            .insert_skipped_epoch_set_hashes_to_db(epoch_number, skipped_set);
    }

    pub fn executed_epoch_set_hashes_from_db(
        &self, epoch_number: u64,
    ) -> Option<Vec<H256>> {
        if epoch_number != 0 {
            self.db_manager
                .executed_epoch_set_hashes_from_db(epoch_number)
        } else {
            Some(vec![self.true_genesis.hash()])
        }
    }

    pub fn skipped_epoch_set_hashes_from_db(
        &self, epoch_number: u64,
    ) -> Option<Vec<H256>> {
        if epoch_number != 0 {
            self.db_manager
                .skipped_epoch_set_hashes_from_db(epoch_number)
        } else {
            Some(vec![])
        }
    }

    pub fn all_epoch_set_hashes_from_db(
        &self, epoch_number: u64,
    ) -> Option<Vec<H256>> {
        if epoch_number != 0 {
            let mut res = self
                .db_manager
                .skipped_epoch_set_hashes_from_db(epoch_number)?;
            res.append(
                &mut self
                    .db_manager
                    .executed_epoch_set_hashes_from_db(epoch_number)?,
            );
            Some(res)
        } else {
            Some(vec![self.true_genesis.hash()])
        }
    }

    /// Return `false` if there is no executed results for given `block_hash`
    pub fn receipts_retain_epoch(
        &self, block_hash: &H256, epoch: &H256,
    ) -> bool {
        match self.block_receipts.write().get_mut(block_hash) {
            Some(r) => {
                r.retain_version(epoch);
                true
            }
            None => false,
        }
    }

    pub fn insert_epoch_execution_context(
        &self, hash: H256, ctx: EpochExecutionContext, persistent: bool,
    ) {
        self.insert(
            hash,
            ctx,
            &self.epoch_execution_contexts,
            |key, value| {
                self.db_manager.insert_execution_context_to_db(key, value)
            },
            None,
            persistent,
        );
    }

    /// The in-memory state will not be updated because it's only garbage
    /// collected explicitly when we make checkpoints.
    pub fn get_epoch_execution_context(
        &self, hash: &H256,
    ) -> Option<EpochExecutionContext> {
        self.get(
            hash,
            &self.epoch_execution_contexts,
            |key| self.db_manager.execution_context_from_db(key),
            None,
        )
    }

    /// TODO We can avoid persisting execution_commitments for blocks
    /// not on the pivot chain after a checkpoint
    pub fn insert_epoch_execution_commitment(
        &self, block_hash: H256,
        state_root_with_aux_info: StateRootWithAuxInfo, receipts_root: H256,
        logs_bloom_hash: H256,
    ) {
        let commitment = EpochExecutionCommitment {
            state_root_with_aux_info,
            receipts_root,
            logs_bloom_hash,
        };
        self.insert(
            block_hash,
            commitment,
            &self.epoch_execution_commitments,
            |key, value| {
                self.db_manager
                    .insert_epoch_execution_commitment_to_db(key, value)
            },
            None,
            true,
        );
    }

    /// Get in-mem execution commitment.
    pub fn get_epoch_execution_commitment(
        &self, block_hash: &H256,
    ) -> GuardedValue<
        RwLockReadGuard<'_, HashMap<H256, EpochExecutionCommitment>>,
        NonCopy<Option<&'_ EpochExecutionCommitment>>,
    > {
        let read_lock = self.epoch_execution_commitments.read();
        let (read_lock, derefed) = GuardedValue::new_derefed(read_lock).into();
        GuardedValue::new(read_lock, NonCopy(derefed.0.get(block_hash)))
    }

    /// Load commitment from db.
    /// The caller should ensure that the loaded commitment is after
    /// cur_era_genesis and can be garbage-collected by checkpoint.
    pub fn load_epoch_execution_commitment_from_db(
        &self, block_hash: &H256,
    ) -> Option<EpochExecutionCommitment> {
        let commitment = self
            .db_manager
            .epoch_execution_commitment_from_db(block_hash)?;
        self.epoch_execution_commitments
            .write()
            .insert(*block_hash, commitment.clone());
        Some(commitment)
    }

    /// Get persisted execution commitment.
    /// It will check db if it's missing in db.
    pub fn get_epoch_execution_commitment_with_db(
        &self, block_hash: &H256,
    ) -> Option<EpochExecutionCommitment> {
        self.get_epoch_execution_commitment(block_hash).map_or_else(
            || {
                self.db_manager
                    .epoch_execution_commitment_from_db(block_hash)
            },
            |maybe_ref| Some(maybe_ref.clone()),
        )
    }

    pub fn insert_pos_reward(
        &self, pos_epoch: u64, pos_reward: &PosRewardInfo,
    ) {
        self.db_manager.insert_pos_reward(pos_epoch, pos_reward)
    }

    pub fn insert_pos_reward_batched(
        &self, pos_epoch: u64, pos_reward: &PosRewardInfo,
        batch: &mut EpochDbBatch,
    ) {
        self.db_manager
            .batch_insert_pos_reward(batch, pos_epoch, pos_reward);
    }

    pub fn pos_reward_by_pos_epoch(
        &self, pos_epoch: u64,
    ) -> Option<PosRewardInfo> {
        self.db_manager.pos_reward_by_pos_epoch(pos_epoch)
    }

    pub fn remove_epoch_execution_commitment(&self, block_hash: &H256) {
        self.epoch_execution_commitments.write().remove(block_hash);
    }

    pub fn remove_epoch_execution_commitment_from_db(&self, block_hash: &H256) {
        self.db_manager
            .remove_epoch_execution_commitment_from_db(block_hash);
    }

    pub fn remove_epoch_execution_context(&self, block_hash: &H256) {
        self.epoch_execution_contexts.write().remove(block_hash);
    }

    pub fn remove_epoch_execution_context_from_db(&self, block_hash: &H256) {
        self.db_manager
            .remove_epoch_execution_context_from_db(block_hash);
    }

    pub fn epoch_executed(&self, epoch_hash: &H256) -> bool {
        // `block_receipts_root` is not computed when recovering from db
        self.get_epoch_execution_commitment(epoch_hash).is_some()
    }

    /// Check if all executed results of an epoch exist
    pub fn epoch_executed_and_recovered(
        &self, epoch_hash: &H256, epoch_block_hashes: &Vec<H256>,
        on_local_pivot: bool, update_trace: bool,
        reward_execution_info: &Option<RewardExecutionInfo>,
        pos_verifier: &PosVerifier, evm_chain_id: u32,
    ) -> bool {
        if !self.epoch_executed(epoch_hash) {
            return false;
        }

        if !on_local_pivot {
            return true;
        }
        // Check if all blocks receipts and traces are from this epoch
        let mut epoch_receipts = Vec::new();
        let mut epoch_staking_events = Vec::new();
        for h in epoch_block_hashes {
            if let Some(r) = self.block_execution_result_by_hash_with_epoch(
                h, epoch_hash, true, /* update_pivot_assumption */
                true, /* update_cache */
            ) {
                epoch_receipts.push(r.block_receipts);
            } else {
                return false;
            }
            if update_trace {
                // Update block traces in db if needed.
                if self
                    .block_traces_by_hash_with_epoch(
                        h, epoch_hash, true, /* update_pivot_assumption */
                        true, /* update_cache */
                    )
                    .is_none()
                {
                    return false;
                }
            }
        }

        let mut evm_tx_index = 0;

        // Recover tx address if we will skip pivot chain execution
        for (block_idx, block_hash) in epoch_block_hashes.iter().enumerate() {
            let mut cfx_tx_index = 0;

            let block = self
                .block_by_hash(block_hash, true /* update_cache */)
                .expect("block exists");

            for (tx_idx, tx) in block.transactions.iter().enumerate() {
                let Receipt {
                    outcome_status,
                    logs,
                    ..
                } = epoch_receipts[block_idx].receipts.get(tx_idx).unwrap();

                let rpc_index = match tx.space() {
                    Space::Native => {
                        let rpc_index = cfx_tx_index;
                        cfx_tx_index += 1;
                        rpc_index
                    }
                    Space::Ethereum
                        if *outcome_status != TransactionStatus::Skipped =>
                    {
                        let rpc_index = evm_tx_index;
                        evm_tx_index += 1;
                        rpc_index
                    }
                    _ => usize::MAX, // this will not be used
                };

                let (phantom_txs, _) =
                    build_bloom_and_recover_phantom(logs, tx.hash());

                match outcome_status {
                    TransactionStatus::Success | TransactionStatus::Failure => {
                        self.insert_transaction_index(
                            &tx.hash,
                            &TransactionIndex {
                                block_hash: *block_hash,
                                real_index: tx_idx,
                                is_phantom: false,
                                rpc_index: Some(rpc_index),
                            },
                        );

                        for ptx in phantom_txs {
                            self.insert_transaction_index(
                                &ptx.into_eip155(evm_chain_id).hash(),
                                &TransactionIndex {
                                    block_hash: *block_hash,
                                    real_index: tx_idx,
                                    is_phantom: true,
                                    rpc_index: Some(evm_tx_index),
                                },
                            );

                            evm_tx_index += 1;
                        }

                        epoch_staking_events.extend(make_staking_events(logs));
                    }
                    _ => {}
                }
            }
        }
        if let Some(reward_execution_info) = reward_execution_info {
            for block in &reward_execution_info.epoch_blocks {
                let h = block.as_ref().hash();
                if self
                    .block_reward_result_by_hash_with_epoch(
                        &h, epoch_hash, true, true,
                    )
                    .is_none()
                {
                    return false;
                }
            }
        }
        let me_height = self.block_height_by_hash(epoch_hash).unwrap();
        if pos_verifier.pos_option().is_some() && me_height != 0 {
            // Check if stored pos reward is on pivot.
            let pivot_block_header = self
                .block_header_by_hash(epoch_hash)
                .expect("header exists");
            let maybe_parent_pos_ref = self
                .block_header_by_hash(&pivot_block_header.parent_hash()) // `None` only for genesis.
                .and_then(|parent| parent.pos_reference().clone());
            if pos_verifier.is_enabled_at_height(me_height)
                && maybe_parent_pos_ref.is_some()
                && maybe_parent_pos_ref != *pivot_block_header.pos_reference()
            {
                if let Some((pos_epoch, _)) = pos_verifier
                    .get_reward_distribution_event(
                        pivot_block_header.pos_reference().as_ref().unwrap(),
                        maybe_parent_pos_ref.as_ref().unwrap(),
                    )
                    .as_ref()
                    .and_then(|x| x.first())
                {
                    if let Some(pos_reward) =
                        self.pos_reward_by_pos_epoch(*pos_epoch)
                    {
                        if pos_reward.execution_epoch_hash != *epoch_hash {
                            // The stored pos reward is executed in another
                            // epoch, so we need to
                            // reexecute this epoch to restore the pos reward of
                            // the current pivot.
                            return false;
                        }
                    }
                }
            }

            trace!(
                "staking events update: height={}, new={}",
                me_height,
                epoch_hash,
            );
            if let Err(e) = pos_verifier.consensus_db().put_staking_events(
                me_height,
                *epoch_hash,
                epoch_staking_events,
            ) {
                error!("epoch_executed err={:?}", e);
                return false;
            }
        }

        true
    }

    pub fn invalidate_block(&self, block_hash: H256) {
        // This block will never enter consensus graph, so
        // assign it a NULL sequence number.
        let block_info =
            LocalBlockInfo::new(BlockStatus::Invalid, NULLU64, NULLU64);
        self.db_manager
            .insert_local_block_info_to_db(&block_hash, &block_info);
        self.invalid_block_set.write().insert(block_hash);
    }

    /// Separate cached invalid hashes without consulting disk. A cache miss
    /// leaves validity unknown until full header validation.
    pub(crate) fn take_cached_invalid_hashes(
        &self, hashes: &mut Vec<H256>,
    ) -> Vec<H256> {
        let mut invalid = self.invalid_block_set.read();
        if invalid.invalid_block_hashes.is_empty() {
            return Vec::new();
        }
        hashes
            .extract_if(.., |hash| {
                // Let a waiting writer through even during a long scan.
                RwLockReadGuard::bump(&mut invalid);
                invalid.contains(hash)
            })
            .collect()
    }

    /// Check if a block is already marked as invalid.
    pub fn verified_invalid(
        &self, block_hash: &H256,
    ) -> (bool, Option<LocalBlockInfo>) {
        let invalid_block_set = self.invalid_block_set.upgradable_read();
        if invalid_block_set.contains(block_hash) {
            return (true, None);
        } else {
            if let Some(block_info) =
                self.db_manager.local_block_info_from_db(block_hash)
            {
                match block_info.get_status() {
                    BlockStatus::Invalid => {
                        RwLockUpgradableReadGuard::upgrade(invalid_block_set)
                            .insert(*block_hash);
                        return (true, Some(block_info));
                    }
                    _ => return (false, Some(block_info)),
                }
            } else {
                // No status on disk, so the block is not marked invalid before
                return (false, None);
            }
        }
    }

    pub fn cached_block_count(&self) -> usize { self.blocks.read().len() }

    /// Get current cache size.
    pub fn cache_size(&self) -> CacheSize {
        let malloc_ops = &mut new_malloc_size_ops();
        let block_headers = self.block_headers.read().size_of(malloc_ops);
        let blocks = self.blocks.read().size_of(malloc_ops);
        let compact_blocks = self.compact_blocks.read().size_of(malloc_ops);
        let block_receipts = self.block_receipts.read().size_of(malloc_ops);
        let block_rewards = self.block_rewards.read().size_of(malloc_ops);
        let block_traces = self.block_traces.read().size_of(malloc_ops);
        let transaction_indices =
            self.transaction_indices.read().size_of(malloc_ops);
        let hash_by_block_number =
            self.hash_by_block_number.read().size_of(malloc_ops);
        let local_block_infos =
            self.local_block_info.read().size_of(malloc_ops);
        let blamed_header_verified_roots =
            self.blamed_header_verified_roots.read().size_of(malloc_ops);
        let cache_manager =
            self.cache_man.lock().shallow_tracking_size(malloc_ops);

        CacheSize {
            block_headers,
            blocks,
            block_receipts,
            block_rewards,
            block_traces,
            transaction_indices,
            compact_blocks,
            local_block_infos,
            hash_by_block_number,
            blamed_header_verified_roots,
            cache_manager,
        }
    }

    fn block_cache_gc(&self) {
        // Reclaim empty over-allocated tracking buckets before measuring size
        // so stale bucket capacity does not trigger unnecessary evictions.
        self.cache_man.lock().shrink_to_fit();
        let current_size = self.cache_size().total();
        let mut block_headers = self.block_headers.write();
        let mut blocks = self.blocks.write();
        let mut compact_blocks = self.compact_blocks.write();
        let mut executed_results = self.block_receipts.write();
        let mut reward_results = self.block_rewards.write();
        let mut block_traces = self.block_traces.write();
        let mut tx_indices = self.transaction_indices.write();
        let mut local_block_info = self.local_block_info.write();
        let mut blamed_header_verified_roots =
            self.blamed_header_verified_roots.write();
        let mut hash_by_block_number = self.hash_by_block_number.write();
        let mut cache_man = self.cache_man.lock();

        debug!(
            "Before gc cache_size={} {} {} {} {} {} {} {} {} {} {}",
            current_size,
            block_headers.len(),
            blocks.len(),
            compact_blocks.len(),
            executed_results.len(),
            reward_results.len(),
            block_traces.len(),
            tx_indices.len(),
            local_block_info.len(),
            blamed_header_verified_roots.len(),
            hash_by_block_number.len(),
        );

        cache_man.collect_garbage(current_size, |ids| {
            for id in &ids {
                match id {
                    CacheId::Block(h) => {
                        blocks.remove(h);
                    }
                    CacheId::BlockHeader(h) => {
                        block_headers.remove(h);
                    }
                    CacheId::CompactBlock(h) => {
                        compact_blocks.remove(h);
                    }
                    CacheId::BlockReceipts(h) => {
                        executed_results.remove(h);
                    }
                    CacheId::BlockRewards(h) => {
                        reward_results.remove(h);
                    }
                    CacheId::BlockTraces(h) => {
                        block_traces.remove(h);
                    }
                    CacheId::TransactionAddress(h) => {
                        tx_indices.remove(h);
                    }
                    CacheId::LocalBlockInfo(h) => {
                        local_block_info.remove(h);
                    }
                    CacheId::BlamedHeaderVerifiedRoots(h) => {
                        blamed_header_verified_roots.remove(h);
                    }
                    &CacheId::HashByBlockNumber(block_number) => {
                        hash_by_block_number.remove(&block_number);
                    }
                }
            }

            let malloc_ops = &mut new_malloc_size_ops();
            block_headers.size_of(malloc_ops)
                + blocks.size_of(malloc_ops)
                + executed_results.size_of(malloc_ops)
                + reward_results.size_of(malloc_ops)
                + block_traces.size_of(malloc_ops)
                + tx_indices.size_of(malloc_ops)
                + compact_blocks.size_of(malloc_ops)
                + local_block_info.size_of(malloc_ops)
                + blamed_header_verified_roots.size_of(malloc_ops)
                + hash_by_block_number.size_of(malloc_ops)
        });

        block_headers.shrink_to_fit();
        blocks.shrink_to_fit();
        executed_results.shrink_to_fit();
        reward_results.shrink_to_fit();
        block_traces.shrink_to_fit();
        tx_indices.shrink_to_fit();
        compact_blocks.shrink_to_fit();
        local_block_info.shrink_to_fit();
        blamed_header_verified_roots.shrink_to_fit();
        hash_by_block_number.shrink_to_fit();
        cache_man.shrink_to_fit();
    }

    pub fn cache_gc(&self) { self.block_cache_gc(); }

    pub fn set_cur_consensus_era_genesis_hash(
        &self, cur_era_hash: &H256, next_era_hash: &H256,
    ) {
        self.db_manager
            .insert_checkpoint_hashes_to_db(cur_era_hash, next_era_hash);

        self.set_cur_consensus_era_genesis_hash_in_memory(
            cur_era_hash,
            next_era_hash,
        );
    }

    pub fn set_cur_consensus_era_genesis_hash_in_memory(
        &self, cur_era_hash: &H256, next_era_hash: &H256,
    ) {
        let mut era_hash = self.cur_consensus_era_genesis_hash.write();
        let mut stable_hash = self.cur_consensus_era_stable_hash.write();
        *era_hash = cur_era_hash.clone();
        *stable_hash = next_era_hash.clone();
    }

    pub fn set_gc_progress_in_memory(&self, next_to_process: u64) {
        self.gc_progress.lock().next_to_process = next_to_process;
    }

    pub fn get_cur_consensus_era_genesis_hash(&self) -> H256 {
        self.cur_consensus_era_genesis_hash.read().clone()
    }

    pub fn get_cur_consensus_era_stable_hash(&self) -> H256 {
        self.cur_consensus_era_stable_hash.read().clone()
    }

    pub fn recover_unsigned_tx(
        &self, transactions: &Vec<TransactionWithSignature>,
    ) -> Result<Vec<Arc<SignedTransaction>>, DecoderError> {
        let _timer = MeterTimer::time_func(TX_POOL_RECOVER_TIMER.as_ref());
        // Return all transactions without checking if it's cached.
        self.tx_data_manager
            .recover_unsigned_tx_with_order(transactions)
    }

    pub fn insert_epoch_execution_commitment_batched(
        &self, block_hash: H256,
        state_root_with_aux_info: StateRootWithAuxInfo, receipts_root: H256,
        logs_bloom_hash: H256, batch: &mut EpochDbBatch,
    ) {
        let commitment = EpochExecutionCommitment {
            state_root_with_aux_info,
            receipts_root,
            logs_bloom_hash,
        };
        self.db_manager.batch_insert_epoch_execution_commitment(
            batch,
            &block_hash,
            &commitment,
        );
        batch.push_pending_commitment(block_hash, commitment);
    }

    pub fn flush_epoch_db_batch(&self, mut batch: EpochDbBatch) {
        let pending_tx_indices = batch.take_pending_tx_indices();
        let pending_block_nums = batch.take_pending_hash_by_block_number();
        let pending_commitments = batch.take_pending_commitments();
        self.db_manager.flush_epoch_batch(batch);
        if !pending_commitments.is_empty() {
            let mut cache = self.epoch_execution_commitments.write();
            for (block_hash, commitment) in pending_commitments {
                cache.insert(block_hash, commitment);
            }
        }
        if !pending_tx_indices.is_empty() {
            let mut cache = self.transaction_indices.write();
            self.tx_index_gen.fetch_add(1, Ordering::AcqRel);
            for (hash, tx_index) in pending_tx_indices {
                cache.entry(hash).and_modify(|v| {
                    *v = tx_index;
                    self.cache_man
                        .lock()
                        .note_used(CacheId::TransactionAddress(hash));
                });
            }
        }
        if !pending_block_nums.is_empty() {
            let mut cache = self.hash_by_block_number.write();
            self.block_number_gen.fetch_add(1, Ordering::AcqRel);
            for (block_number, block_hash) in pending_block_nums {
                cache.entry(block_number).and_modify(|v| {
                    *v = block_hash;
                    self.cache_man
                        .lock()
                        .note_used(CacheId::HashByBlockNumber(block_number));
                });
            }
        }
    }

    pub fn recover_block(&self, block: &mut Block) -> Result<(), DecoderError> {
        self.tx_data_manager.recover_block(block)
    }

    pub fn recover_blocks_batch(
        &self, blocks: &mut [Block],
    ) -> Vec<Result<(), DecoderError>> {
        self.tx_data_manager.recover_blocks_batch(blocks)
    }

    pub fn recover_unsigned_tx_with_order(
        &self, transactions: &Vec<TransactionWithSignature>,
    ) -> Result<Vec<Arc<SignedTransaction>>, DecoderError> {
        self.tx_data_manager
            .recover_unsigned_tx_with_order(transactions)
    }

    pub fn find_missing_tx_indices_encoded(
        &self, compact_block: &mut CompactBlock,
    ) -> Vec<usize> {
        self.tx_data_manager
            .find_missing_tx_indices_encoded(compact_block)
    }

    /// Caller should make sure the state exists.
    pub fn get_state_readonly_index(
        &self, block_hash: &EpochId,
    ) -> Option<StateIndex> {
        let maybe_commitment =
            self.get_epoch_execution_commitment_with_db(block_hash);
        let maybe_state_index = match maybe_commitment {
            None => None,
            Some(execution_commitment) => Some(StateIndex::new_for_readonly(
                block_hash,
                &execution_commitment.state_root_with_aux_info,
            )),
        };
        maybe_state_index
    }

    // TODO: There could be io error when getting block by hash.
    pub fn get_parent_epochs_for(
        &self, mut block: EpochId, mut count: u64,
    ) -> (EpochId, Vec<EpochId>) {
        let mut epochs_reverse_order = vec![];
        while count > 0 {
            debug!("getting parent for block {:?}", block);
            epochs_reverse_order.push(block);
            block = *self.block_header_by_hash(&block).unwrap().parent_hash();
            if block == NULL_EPOCH
                || block == *self.cur_consensus_era_genesis_hash.read()
            {
                break;
            }
            count -= 1;
        }

        debug!("get_parent_epochs stopped at block {:?}", block);
        epochs_reverse_order.reverse();
        (block, epochs_reverse_order)
    }

    pub fn get_snapshot_epoch_count(&self) -> u32 {
        self.storage_manager
            .get_storage_manager()
            .get_snapshot_epoch_count()
    }

    pub fn get_snapshot_blame_plus_depth(&self) -> usize {
        // We need the extra + 1 to get a state root that points to the
        // snapshot we want.
        self.storage_manager
            .get_storage_manager()
            .get_snapshot_epoch_count() as usize
            + 1
    }

    pub fn get_executed_state_root(&self, block_hash: &H256) -> Option<H256> {
        let maybe_commitment =
            self.get_epoch_execution_commitment(block_hash).take();
        if let Some(commitment) = maybe_commitment {
            Some(commitment.state_root_with_aux_info.aux_info.state_root_hash)
        } else {
            None
        }
    }

    pub fn maybe_update_protected_pos_pivot_decision(
        &self, hash: H256, height: u64,
    ) {
        if let Some((_, cur_height)) = *self.protected_pos_pivot_decision.read()
        {
            if height <= cur_height {
                return;
            }
        }
        let mut guard = self.protected_pos_pivot_decision.write();
        if guard.map_or(true, |(_, cur_height)| height > cur_height) {
            self.db_manager
                .insert_protected_pos_pivot_decision_to_db(&hash, height);
            *guard = Some((hash, height));
        }
    }

    pub fn get_protected_pos_pivot_decision_hash(&self) -> Option<H256> {
        self.protected_pos_pivot_decision.read().map(|(h, _)| h)
    }

    pub fn set_pos_genesis_pivot_decision_hash(&self, hash: H256) {
        let _ = self.pos_genesis_pivot_hash.set(hash);
        if hash != self.true_genesis.hash() {
            if let Some(height) = self.block_height_by_hash(&hash) {
                self.record_pos_genesis_pivot_decision(hash, height);
            }
        }
    }

    fn is_configured_pos_genesis_pivot(&self, hash: &H256) -> bool {
        self.pos_genesis_pivot_hash.get() == Some(hash)
    }

    pub fn record_pos_genesis_pivot_decision(&self, hash: H256, height: u64) {
        if hash == self.true_genesis.hash() {
            return;
        }
        if let Some(configured) = self.pos_genesis_pivot_hash.get() {
            if *configured != hash {
                return;
            }
        }
        let mut guard = self.pos_genesis_pivot_decision.write();
        if *guard == Some((hash, height)) {
            return;
        }
        if self.pos_genesis_pivot_hash.get().is_none()
            && guard.as_ref().is_some_and(|(h, _)| *h != hash)
        {
            return;
        }
        self.db_manager.insert_pos_genesis_pivot_to_db(&hash, height);
        *guard = Some((hash, height));
    }

    pub fn get_pos_genesis_pivot_decision_hash(&self) -> Option<H256> {
        self.pos_genesis_pivot_hash
            .get()
            .copied()
            .or_else(|| self.pos_genesis_pivot_decision.read().map(|(h, _)| h))
    }

    /// Resolve the real PoW height of a PoS pivot decision.
    ///
    /// PoS genesis stores `height == 0` even when `pivot_hash` is at a non-zero
    /// PoW height. Never substitute sentinel `0` when the height is unknown,
    /// and never accept an unvalidated positive height when metadata conflicts
    /// or the epoch has not been pruned.
    pub fn resolve_pos_pivot_decision_height(
        &self, pivot_hash: &H256, pos_pivot_height: u64,
    ) -> Option<u64> {
        if let Some(height) = self.block_height_by_hash(pivot_hash) {
            if pos_pivot_height > 0 && height != pos_pivot_height {
                return None;
            }
            if pos_pivot_height == 0
                && self.is_configured_pos_genesis_pivot(pivot_hash)
            {
                self.record_pos_genesis_pivot_decision(*pivot_hash, height);
            }
            return Some(height);
        }
        if pos_pivot_height > 0 {
            if self
                .local_block_info_by_hash(pivot_hash)
                .is_some_and(|info| info.get_status() == BlockStatus::Invalid)
            {
                return None;
            }
            if self
                .executed_epoch_set_hashes_from_db(pos_pivot_height)
                .is_some_and(|hashes| hashes.last() != Some(pivot_hash))
            {
                return None;
            }
            if !self.is_old_era_metadata_pruned(pos_pivot_height) {
                return None;
            }
            return Some(pos_pivot_height);
        }
        if *pivot_hash == self.true_genesis.hash() {
            return Some(0);
        }
        self.pos_genesis_pivot_decision
            .read()
            .filter(|(h, _)| h == pivot_hash)
            .map(|(_, height)| height)
    }

    /// Return whether old-era metadata (headers, `local_block_info`, epoch sets)
    /// for `height` may have been pruned by DB GC (`prune_old_era_metadata`).
    pub fn is_old_era_metadata_pruned(&self, height: u64) -> bool {
        if height == 0 {
            return false;
        }
        let cur_era_genesis_height = self
            .block_height_by_hash(&self.get_cur_consensus_era_genesis_hash())
            .unwrap_or(0);
        if height >= cur_era_genesis_height {
            return false;
        }
        if height < *self.pruned_metadata_epoch_end.lock() {
            return true;
        }
        // Backward-compatible fallback for DBs already pruned before
        // `PRUNED_OLD_ERA_METADATA_EPOCH_END_KEY` existed.
        if !self.config.prune_old_era_metadata {
            return false;
        }
        let era_len = self.config.static_files_era_epoch_count;
        if era_len == 0 {
            return false;
        }
        let Some(threshold) = era_len.checked_mul(2) else {
            return false;
        };
        let next_to_process = self.gc_progress.lock().next_to_process;
        height < next_to_process.saturating_sub(threshold)
    }

    /// Return whether a committed PoS pivot decision `(pivot_hash, pivot_height)`
    /// is strictly behind the current consensus era and within the window whose
    /// metadata may have been pruned by DB GC.
    ///
    /// Rejects retained `local_block_info`, header-height mismatches, retained
    /// epoch sets with a different canonical pivot hash, and unresolved
    /// non-genesis decisions.
    pub fn is_pruned_pos_pivot_decision(
        &self, pivot_hash: &H256, pivot_height: u64, pos_enable_height: u64,
    ) -> bool {
        if *pivot_hash == self.true_genesis.hash() {
            return false;
        }
        // `gc_base_epoch` always deletes `local_block_info` when pruning a
        // block (in both minimal and full profiles), so its presence proves
        // this block's metadata was not pruned.
        if self.local_block_info_by_hash(pivot_hash).is_some() {
            return false;
        }
        if pivot_height > 0
            && self
                .block_height_by_hash(pivot_hash)
                .is_some_and(|h| h != pivot_height)
        {
            return false;
        }
        match self.resolve_pos_pivot_decision_height(pivot_hash, pivot_height) {
            Some(height) => {
                if self
                    .executed_epoch_set_hashes_from_db(height)
                    .is_some_and(|hashes| hashes.last() != Some(pivot_hash))
                {
                    return false;
                }
                self.is_old_era_metadata_pruned(height)
            }
            // Only fall back to `pos_enable_height` for the configured PoS
            // genesis pivot when its header was already pruned before its real
            // height could be persisted.
            None if pivot_height == 0
                && self.is_configured_pos_genesis_pivot(pivot_hash) =>
            {
                self.is_old_era_metadata_pruned(pos_enable_height)
            }
            None => false,
        }
    }

    pub fn earliest_epoch_with_block_body(&self) -> u64 {
        match self.config.additional_maintained_block_body_epoch_count {
            Some(defer) => self.gc_progress.lock().gc_end.saturating_sub(defer as u64),
            None => 0,
        }
    }

    pub fn earliest_epoch_with_execution_result(&self) -> u64 {
        match self
            .config
            .additional_maintained_execution_result_epoch_count
        {
            Some(defer) => self.gc_progress.lock().gc_end.saturating_sub(defer as u64),
            None => 0,
        }
    }

    pub fn earliest_epoch_with_trace(&self) -> u64 {
        match self.config.additional_maintained_trace_epoch_count {
            Some(defer) => self.gc_progress.lock().gc_end.saturating_sub(defer as u64),
            None => 0,
        }
    }

    pub fn new_checkpoint(
        &self, new_checkpoint_height: u64, best_epoch_number: u64,
    ) {
        let mut gc_progress = self.gc_progress.lock();
        gc_progress.gc_end = new_checkpoint_height;
        gc_progress.last_consensus_best_epoch = best_epoch_number;
        gc_progress.expected_end_consensus_best_epoch = best_epoch_number
            + self.config.checkpoint_gc_time_in_epoch_count as u64;
    }

    /// Spawn a background worker to freeze completed eras into cold
    /// `StaticFiles` segments without stalling consensus block handling.
    pub fn schedule_freeze_completed_eras(
        self: &Arc<Self>, new_checkpoint_height: u64,
    ) {
        let era_len = self.config.static_files_era_epoch_count;
        if self.db_manager.static_files().is_none()
            || era_len == 0
            || new_checkpoint_height < 2 * era_len
        {
            return;
        }
        let target_era = (new_checkpoint_height / era_len).saturating_sub(2);
        let Some(store) = self.db_manager.static_files() else {
            return;
        };
        if store.next_era_to_freeze() > target_era {
            return;
        }
        {
            let mut state = self.freeze_state.0.lock();
            if state.running {
                state.pending_target_era = Some(
                    state
                        .pending_target_era
                        .map_or(target_era, |prev| prev.max(target_era)),
                );
                return;
            }
            state.running = true;
            state.pending_target_era = Some(target_era);
        }
        let weak = Arc::downgrade(self);
        let spawned = std::thread::Builder::new()
            .name("static-file-freezer".into())
            .spawn(move || {
                struct FreezeGuard<'a> {
                    dm: &'a BlockDataManager,
                    active: bool,
                }
                impl Drop for FreezeGuard<'_> {
                    fn drop(&mut self) {
                        if self.active {
                            let (lock, cv) = &self.dm.freeze_state;
                            let mut state = lock.lock();
                            state.running = false;
                            cv.notify_all();
                        }
                    }
                }
                let mut froze_any = false;
                loop {
                    let Some(dm) = weak.upgrade() else {
                        break;
                    };
                    if Arc::strong_count(&dm) == 1 {
                        let (lock, cv) = &dm.freeze_state;
                        let mut state = lock.lock();
                        state.running = false;
                        cv.notify_all();
                        break;
                    }
                    let next_target = {
                        let (lock, cv) = &dm.freeze_state;
                        let mut state = lock.lock();
                        match state.pending_target_era.take() {
                            Some(target) => target,
                            None => {
                                if froze_any && dm.config.gc_manual_compaction {
                                    drop(state);
                                    dm.db_manager.compact_pruned_tables();
                                    let mut state = lock.lock();
                                    if let Some(target) =
                                        state.pending_target_era.take()
                                    {
                                        froze_any = false;
                                        target
                                    } else {
                                        state.running = false;
                                        cv.notify_all();
                                        break;
                                    }
                                } else {
                                    state.running = false;
                                    cv.notify_all();
                                    break;
                                }
                            }
                        }
                    };
                    let mut guard = FreezeGuard {
                        dm: &dm,
                        active: true,
                    };
                    match dm.run_freeze_next_era_up_to(next_target) {
                        Ok(Some(next_era)) => {
                            froze_any = true;
                            if next_era <= next_target {
                                let mut state = dm.freeze_state.0.lock();
                                state.pending_target_era = Some(
                                    state
                                        .pending_target_era
                                        .map_or(next_target, |prev| {
                                            prev.max(next_target)
                                        }),
                                );
                            }
                        }
                        Ok(None) => {}
                        Err(_) => {
                            // Error already logged in run_freeze_next_era_up_to;
                            // stop processing this backlog to avoid spinning.
                        }
                    }
                    guard.active = false;
                    // Drop `dm` before the next iteration so shutdown is not
                    // blocked by holding an Arc across the entire backlog.
                }
            });
        if let Err(e) = spawned {
            error!("Failed to spawn static-file freezer thread: {:?}", e);
            let (lock, cv) = &self.freeze_state;
            let mut state = lock.lock();
            state.running = false;
            state.pending_target_era = None;
            cv.notify_all();
        }
    }

    /// Freeze immutable era data in `[start_epoch, end_epoch)` into cold
    /// `StaticFiles` segments (one kind at a time, streaming payloads lazily
    /// to keep peak RAM bounded) and optionally prune those entries from the
    /// hot DB.
    pub fn freeze_epoch_range(
        &self, era_id: u64, start_epoch: u64, end_epoch: u64,
        prune_hot_db: bool,
    ) -> std::io::Result<FreezeStats> {
        let Some(store) = self.db_manager.static_files() else {
            return Ok(FreezeStats {
                era_id,
                ..Default::default()
            });
        };

        let mut epoch_blocks: Vec<(u64, H256)> = Vec::new();
        for ep in start_epoch..end_epoch {
            if let Some(hashes) = self.all_epoch_set_hashes_from_db(ep) {
                for hash in hashes {
                    epoch_blocks.push((ep, hash));
                }
            }
        }
        let block_keys: Vec<[u8; 32]> =
            epoch_blocks.iter().map(|&(_, h)| h.0).collect();

        // 1. Headers
        let headers_written = store.write_era_segment_lazy(
            StaticFileKind::Headers,
            era_id,
            block_keys.clone(),
            |k| {
                self.db_manager
                    .raw_block_header_from_db(&H256(*k))
                    .map(|raw| raw.into_vec())
            },
        )?;

        // 2. Bodies
        let bodies_written = store.write_era_segment_lazy(
            StaticFileKind::Bodies,
            era_id,
            block_keys.clone(),
            |k| {
                self.db_manager
                    .raw_block_body_from_db(&H256(*k))
                    .map(|raw| raw.into_vec())
            },
        )?;

        // 3. Receipts
        let receipts_written = store.write_era_segment_lazy(
            StaticFileKind::Receipts,
            era_id,
            block_keys.clone(),
            |k| {
                self.db_manager
                    .raw_block_execution_result_from_db(&H256(*k))
                    .map(|raw| raw.into_vec())
            },
        )?;

        // 4. Traces
        let traces_written = store.write_era_segment_lazy(
            StaticFileKind::Traces,
            era_id,
            block_keys,
            |k| {
                self.db_manager
                    .raw_block_traces_from_db(&H256(*k))
                    .map(|raw| raw.into_vec())
            },
        )?;

        // 5. TxIndices (including phantom txs recovered from receipts), verifying
        //    tx_index.block_hash == block_hash once inside the lazy writer.
        let mut candidate_owners: HashMap<[u8; 32], Vec<H256>> = HashMap::new();
        let chain_id_params = self.chain_id_params.get();
        for &(ep, block_hash) in &epoch_blocks {
            let Some(body_raw) = self.db_manager.raw_block_body_from_db(&block_hash) else {
                continue;
            };
            let Ok(txs) =
                Block::decode_body_with_tx_public(&rlp::Rlp::new(&body_raw))
            else {
                continue;
            };
            let receipts_opt = self
                .db_manager
                .block_execution_result_from_db(&block_hash)
                .map(|r| r.1.block_receipts);
            let evm_chain_id = chain_id_params
                .map(|p| p.read().get_chain_id(ep).in_evm_space());

            for (tx_idx, tx) in txs.iter().enumerate() {
                let tx_hash = tx.hash();
                candidate_owners
                    .entry(tx_hash.0)
                    .or_default()
                    .push(block_hash);
                if let (Some(br), Some(chain_id)) = (&receipts_opt, evm_chain_id) {
                    if let Some(receipt) = br.receipts.get(tx_idx) {
                        let phantom_txs =
                            cfx_execute_helper::phantom_tx::recover_phantom(
                                &receipt.logs,
                                tx_hash,
                            );
                        for ptx in phantom_txs {
                            let phash = ptx.into_eip155(chain_id).hash();
                            candidate_owners
                                .entry(phash.0)
                                .or_default()
                                .push(block_hash);
                        }
                    }
                }
            }
        }
        let tx_keys: Vec<[u8; 32]> = candidate_owners.keys().copied().collect();
        let mut emitted_tx_hashes = Vec::new();
        let tx_indices_written = store.write_era_segment_lazy(
            StaticFileKind::TxIndices,
            era_id,
            tx_keys,
            |k| {
                let tx_hash = H256(*k);
                let tx_raw =
                    self.db_manager.raw_transaction_index_from_db(&tx_hash)?;
                let idx = TransactionIndex::db_decode(&tx_raw).ok()?;
                let owned = candidate_owners
                    .get(k)
                    .map(|owners| owners.contains(&idx.block_hash))
                    .unwrap_or(false);
                if owned {
                    emitted_tx_hashes.push(tx_hash);
                    Some(tx_raw.into_vec())
                } else {
                    None
                }
            },
        )?;

        store.mark_era_frozen(era_id)?;
        // Record the progress after the store has persisted it and before
        // pruning. A crash in between leaves the store ahead of the record,
        // which startup accepts, and never the other way round.
        self.db_manager
            .insert_static_files_next_era_to_db(store.next_era_to_freeze());

        if prune_hot_db {
            // Remove tx indices before block bodies, matching `gc_base_epoch`.
            for tx_hash in emitted_tx_hashes {
                self.db_manager.remove_transaction_index_from_db(&tx_hash);
            }
            for &(_, hash) in &epoch_blocks {
                self.db_manager.remove_block_body_from_db(&hash);
                self.db_manager.remove_block_execution_result_from_db(&hash);
                self.db_manager.remove_block_trace_from_db(&hash);
                self.db_manager.remove_block_header_from_db(&hash);
            }
        }

        Ok(FreezeStats {
            era_id,
            headers: headers_written,
            bodies: bodies_written,
            receipts: receipts_written,
            traces: traces_written,
            tx_indices: tx_indices_written,
        })
    }

    fn run_freeze_next_era_up_to(&self, target_era: u64) -> std::io::Result<Option<u64>> {
        let Some(store) = self.db_manager.static_files() else {
            return Ok(None);
        };
        let era_id = store.next_era_to_freeze();
        if era_id > target_era {
            return Ok(None);
        }
        let era_len = self.config.static_files_era_epoch_count;
        let start_epoch = era_id * era_len;
        let end_epoch = start_epoch + era_len;
        match self.freeze_epoch_range(era_id, start_epoch, end_epoch, true) {
            Ok(stats) => {
                info!("Frozen era {} into static files: {:?}", era_id, stats);
                Ok(Some(era_id + 1))
            }
            Err(e) => {
                error!("Failed to freeze era {} into static files: {:?}", era_id, e);
                Err(e)
            }
        }
    }

    fn flush_gc_batch_and_invalidate(
        &self, gc_batch: &mut GcDbBatch,
        invalidations: &mut GcCacheInvalidations,
    ) {
        self.db_manager
            .flush_gc_batch(gc_batch, &self.pruned_metadata_epoch_end);
        if invalidations.is_empty() {
            return;
        }
        // Evict in-memory caches only after the DB delete batch has committed
        // so concurrent RPC reads cannot reload pre-delete rows back into cache.
        for h in invalidations.bodies.drain(..) {
            self.remove_block_body(&h, false /* remove_db */);
        }
        for h in invalidations.results.drain(..) {
            self.remove_block_result(&h, false /* remove_db */);
        }
        for h in invalidations.contexts.drain(..) {
            self.remove_epoch_execution_context(&h);
        }
        for h in invalidations.commitments.drain(..) {
            self.remove_epoch_execution_commitment(&h);
        }
        for h in invalidations.local_block_infos.drain(..) {
            self.remove_local_block_info(&h, false /* remove_db */);
        }
        for h in invalidations.headers.drain(..) {
            self.remove_block_header(&h, false /* remove_db */);
        }
    }

    fn ensure_gc_batch_capacity(
        &self, gc_batch: &mut GcDbBatch,
        invalidations: &mut GcCacheInvalidations, max_ops: usize,
        incoming_ops: usize,
    ) {
        if !gc_batch.is_empty()
            && gc_batch.op_count().saturating_add(incoming_ops) > max_ops
        {
            self.flush_gc_batch_and_invalidate(gc_batch, invalidations);
        }
    }

    pub fn database_gc(&self, best_epoch: u64) {
        let maybe_range = self.gc_progress.lock().get_gc_base_range(best_epoch);
        debug!("Start database GC, range={:?}", maybe_range);
        if let Some((start, end)) = maybe_range {
            let era_len = self.config.static_files_era_epoch_count;
            let effective_end = if self.config.enable_static_files {
                let frozen_end = self
                    .db_manager
                    .static_files()
                    .map(|s| s.next_era_to_freeze().saturating_mul(era_len))
                    .unwrap_or(0);
                end.min(frozen_end)
            } else {
                end
            };
            if effective_end <= start {
                debug!(
                    "Delay database GC waiting for static-file freeze: start={} end={} effective_end={}",
                    start, end, effective_end
                );
                return;
            }
            let mut deleted_blocks = false;
            let mut deleted_tx_idx = false;
            let mut deleted_epoch_num = false;
            let mut deleted_traces = false;
            let mut gc_batch = GcDbBatch::new();
            let mut invalidations = GcCacheInvalidations::default();
            for base_epoch in start..effective_end {
                let (db, dt, de, dr) = self.gc_base_epoch_batched(
                    base_epoch,
                    &mut gc_batch,
                    &mut invalidations,
                    GC_WRITE_BATCH_MAX_OPS,
                );
                deleted_blocks |= db;
                deleted_tx_idx |= dt;
                deleted_epoch_num |= de;
                deleted_traces |= dr;
            }
            // Commit all remaining deletes and invalidate caches BEFORE taking
            // `gc_progress` lock so SQLite deletes or large RocksDB flushes do
            // not stall `new_checkpoint` or RPC retention queries.
            self.flush_gc_batch_and_invalidate(
                &mut gc_batch,
                &mut invalidations,
            );
            let mut gc_progress = self.gc_progress.lock();
            gc_progress.last_consensus_best_epoch = best_epoch;
            gc_progress.next_to_process = effective_end;
            self.db_manager.insert_gc_progress_to_db(effective_end);
            debug!("Database GC progress: {:?}", gc_progress);
            drop(gc_progress);

            let mut mask = 0u8;
            if deleted_blocks {
                mask |= COMPACT_COL_BLOCKS;
            }
            if deleted_tx_idx {
                mask |= COMPACT_COL_TX_INDEX;
            }
            if deleted_epoch_num {
                mask |= COMPACT_COL_EPOCH_NUMBER;
            }
            if deleted_traces {
                mask |= COMPACT_COL_BLOCK_TRACES;
            }
            if mask != 0 {
                self.pending_compaction_cols
                    .fetch_or(mask, Ordering::Relaxed);
            }

            // When disabled, the dirty columns simply stay pending.
            if self.config.gc_manual_compaction
                && !self.config.enable_static_files
                && should_trigger_manual_compaction(
                    start,
                    effective_end,
                    era_len,
                )
            {
                let pending =
                    self.pending_compaction_cols.swap(0, Ordering::AcqRel);
                let mut cols = Vec::new();
                if pending & COMPACT_COL_BLOCKS != 0 {
                    cols.push(COL_BLOCKS);
                }
                if pending & COMPACT_COL_TX_INDEX != 0 {
                    cols.push(COL_TX_INDEX);
                }
                if pending & COMPACT_COL_EPOCH_NUMBER != 0 {
                    cols.push(COL_EPOCH_NUMBER);
                }
                if pending & COMPACT_COL_BLOCK_TRACES != 0 {
                    cols.push(COL_BLOCK_TRACES);
                }
                self.db_manager.compact_columns(&cols);
            }
        }
    }

    /// Garbage collect different types of data in the corresponding epoch based
    /// on `base_epoch` and the `additional_maintained*` parameters of these
    /// data types.
    /// Returns `(deleted_blocks, deleted_tx_idx, deleted_epoch_num, deleted_traces)`.
    #[cfg(test)]
    fn gc_base_epoch(&self, base_epoch: u64) -> (bool, bool, bool, bool) {
        let mut gc_batch = GcDbBatch::new();
        let mut invalidations = GcCacheInvalidations::default();
        let res = self.gc_base_epoch_batched(
            base_epoch,
            &mut gc_batch,
            &mut invalidations,
            GC_WRITE_BATCH_MAX_OPS,
        );
        self.flush_gc_batch_and_invalidate(&mut gc_batch, &mut invalidations);
        res
    }

    fn gc_base_epoch_batched(
        &self, base_epoch: u64, gc_batch: &mut GcDbBatch,
        invalidations: &mut GcCacheInvalidations, max_ops: usize,
    ) -> (bool, bool, bool, bool) {
        let mut deleted_blocks = false;
        let mut deleted_tx_idx = false;
        let mut deleted_epoch_num = false;
        let mut deleted_traces = false;

        // When static files are enabled, gate ALL archivable/metadata GC on
        // the era having been durably frozen. Without a store `frozen_end` is
        // 0, so nothing is dropped.
        let era_len = self.config.static_files_era_epoch_count;
        if self.config.enable_static_files {
            let frozen_end = self
                .db_manager
                .static_files()
                .map(|s| s.next_era_to_freeze().saturating_mul(era_len))
                .unwrap_or(0);
            if base_epoch >= frozen_end {
                return (false, false, false, false);
            }
        }

        // We must GC tx index before block body, otherwise we may be unable to
        // get the transactions in this epoch.

        let mut gc_tx_index = || {
            let defer_epochs = match self
                .config
                .additional_maintained_transaction_index_epoch_count
            {
                Some(x) => x,
                None => return,
            };
            if base_epoch <= defer_epochs as u64 {
                return;
            }
            let epoch_to_remove = base_epoch - defer_epochs as u64;
            let epoch_blocks =
                match self.all_epoch_set_hashes_from_db(epoch_to_remove) {
                    None => {
                        warn!(
                            "GC epoch set is missing! epoch_to_remove: {}",
                            epoch_to_remove
                        );
                        return;
                    }
                    Some(epoch_blocks) => epoch_blocks,
                };
            // Store all packed transactions in a set first to
            // deduplicate transactions for database operations.
            let mut transaction_set = HashSet::new();
            for transactions in epoch_blocks
                .iter()
                .filter_map(|b| self.db_manager.block_body_from_db(&b))
            {
                transaction_set.extend(transactions.iter().map(|tx| tx.hash()));
            }
            let epoch_block_set: HashSet<H256> =
                epoch_blocks.into_iter().collect();

            let should_remove = |tx_hash| {
                if self.config.strict_tx_index_gc {
                    // Check if this tx is actually executed in the
                    // processed epoch.
                    if let Some(tx_index) =
                        self.db_manager.transaction_index_from_db(&tx_hash)
                    {
                        epoch_block_set.contains(&tx_index.block_hash)
                    } else {
                        false
                    }
                } else {
                    true
                }
            };
            for tx in transaction_set {
                if should_remove(tx) {
                    self.ensure_gc_batch_capacity(
                        gc_batch,
                        invalidations,
                        max_ops,
                        1,
                    );
                    self.db_manager
                        .batch_remove_transaction_index(gc_batch, &tx);
                    deleted_tx_idx = true;
                }
            }
        };

        gc_tx_index();

        self.gc_epoch_with_defer(
            base_epoch,
            self.config.additional_maintained_block_body_epoch_count,
            |h| {
                self.ensure_gc_batch_capacity(
                    gc_batch,
                    invalidations,
                    max_ops,
                    1,
                );
                self.db_manager.batch_remove_block_body(gc_batch, h);
                invalidations.bodies.push(*h);
                deleted_blocks = true;
            },
        );
        self.gc_epoch_with_defer(
            base_epoch,
            self.config
                .additional_maintained_execution_result_epoch_count,
            |h| {
                self.ensure_gc_batch_capacity(
                    gc_batch,
                    invalidations,
                    max_ops,
                    2,
                );
                self.db_manager
                    .batch_remove_block_execution_result(gc_batch, h);
                self.db_manager
                    .batch_remove_block_reward_result(gc_batch, h);
                invalidations.results.push(*h);
                deleted_blocks = true;
            },
        );
        self.gc_epoch_with_defer(
            base_epoch,
            self.config.additional_maintained_reward_epoch_count,
            |h| {
                self.ensure_gc_batch_capacity(
                    gc_batch,
                    invalidations,
                    max_ops,
                    1,
                );
                self.db_manager
                    .batch_remove_block_reward_result(gc_batch, h);
                deleted_blocks = true;
            },
        );
        self.gc_epoch_with_defer(
            base_epoch,
            self.config.additional_maintained_trace_epoch_count,
            |h| {
                self.ensure_gc_batch_capacity(
                    gc_batch,
                    invalidations,
                    max_ops,
                    1,
                );
                self.db_manager.batch_remove_block_trace(gc_batch, h);
                deleted_traces = true;
            },
        );

        if self.config.prune_old_era_metadata {
            if let Some(threshold) = era_len.checked_mul(2) {
                if era_len > 0 && base_epoch > threshold {
                    let epoch_to_prune = base_epoch - threshold;
                    // Only drop the epoch set index when EVERY retention setting is
                    // finite (`Some(defer)`) and within `threshold`.
                    let safe_to_remove_epoch_set = [
                        self.config.additional_maintained_block_body_epoch_count,
                        self.config
                            .additional_maintained_execution_result_epoch_count,
                        self.config.additional_maintained_reward_epoch_count,
                        self.config.additional_maintained_trace_epoch_count,
                        self.config
                            .additional_maintained_transaction_index_epoch_count,
                    ]
                    .into_iter()
                    .all(|opt| {
                        matches!(opt, Some(defer) if (defer as u64) <= threshold)
                    });

                    if let Some(epoch_blocks) =
                        self.all_epoch_set_hashes_from_db(epoch_to_prune)
                    {
                        let epoch_pivot_hash = self
                            .executed_epoch_set_hashes_from_db(epoch_to_prune)
                            .and_then(|hashes| hashes.last().copied());
                        let true_genesis = self.true_genesis.hash();
                        let cur_era_genesis =
                            self.get_cur_consensus_era_genesis_hash();
                        let cur_era_stable =
                            self.get_cur_consensus_era_stable_hash();
                        let protected_pos_pivot =
                            self.get_protected_pos_pivot_decision_hash();
                        let pos_genesis_pivot =
                            self.get_pos_genesis_pivot_decision_hash();
                        let mut has_protected = false;
                        for h in epoch_blocks {
                            if h == true_genesis
                                || h == cur_era_genesis
                                || h == cur_era_stable
                                || Some(h) == protected_pos_pivot
                                || Some(h) == pos_genesis_pivot
                            {
                                has_protected = true;
                                continue;
                            }
                            let incoming_ops = 3
                                + usize::from(self.config.prune_old_era_headers)
                                + usize::from(
                                    Some(h) == epoch_pivot_hash
                                        && !gc_batch
                                            .has_pending_pruned_epoch_end(),
                                );
                            self.ensure_gc_batch_capacity(
                                gc_batch,
                                invalidations,
                                max_ops,
                                incoming_ops,
                            );
                            if Some(h) == epoch_pivot_hash {
                                self.db_manager
                                    .batch_set_pruned_old_era_metadata_epoch_end(
                                        gc_batch,
                                        epoch_to_prune.saturating_add(1),
                                    );
                            }
                            self.db_manager
                                .batch_remove_epoch_execution_context(
                                    gc_batch, &h,
                                );
                            invalidations.contexts.push(h);
                            self.db_manager
                                .batch_remove_epoch_execution_commitment(
                                    gc_batch, &h,
                                );
                            invalidations.commitments.push(h);
                            self.db_manager
                                .batch_remove_local_block_info(gc_batch, &h);
                            invalidations.local_block_infos.push(h);
                            if self.config.prune_old_era_headers {
                                self.db_manager
                                    .batch_remove_block_header(gc_batch, &h);
                                invalidations.headers.push(h);
                            }
                            deleted_blocks = true;
                        }
                        if !has_protected && safe_to_remove_epoch_set {
                            // Keep executed and skipped epoch-set deletes in
                            // the same batch.
                            self.ensure_gc_batch_capacity(
                                gc_batch,
                                invalidations,
                                max_ops,
                                2,
                            );
                            self.db_manager.batch_remove_all_epoch_set_hashes(
                                gc_batch,
                                epoch_to_prune,
                            );
                            deleted_epoch_num = true;
                        }
                    }
                }
            }
        }

        (deleted_blocks, deleted_tx_idx, deleted_epoch_num, deleted_traces)
    }

    fn gc_epoch_with_defer<F>(
        &self, epoch_number: u64, maybe_defer_epochs: Option<usize>,
        mut gc_func: F,
    ) where F: FnMut(&H256) -> () {
        if let Some(defer_epochs) = maybe_defer_epochs {
            if epoch_number > defer_epochs as u64 {
                let epoch_to_remove = epoch_number - defer_epochs as u64;
                match self.all_epoch_set_hashes_from_db(epoch_to_remove) {
                    None => warn!(
                        "GC epoch set is missing! epoch_to_remove: {}",
                        epoch_to_remove
                    ),
                    Some(epoch_set) => {
                        for b in epoch_set {
                            gc_func(&b);
                        }
                    }
                }
            }
        }
    }
}

#[derive(Copy, Clone)]
pub enum DbType {
    Rocksdb,
    Sqlite,
}

pub struct DataManagerConfiguration {
    pub persist_tx_index: bool,
    pub persist_block_number_index: bool,
    pub tx_cache_index_maintain_timeout: Duration,
    pub db_type: DbType,
    pub additional_maintained_block_body_epoch_count: Option<usize>,
    pub additional_maintained_execution_result_epoch_count: Option<usize>,
    pub additional_maintained_reward_epoch_count: Option<usize>,
    pub additional_maintained_trace_epoch_count: Option<usize>,
    pub additional_maintained_transaction_index_epoch_count: Option<usize>,
    pub checkpoint_gc_time_in_epoch_count: usize,
    pub strict_tx_index_gc: bool,
    pub enable_static_files: bool,
    pub static_files_dir: Option<PathBuf>,
    pub static_files_era_epoch_count: u64,
    pub prune_old_era_metadata: bool,
    pub prune_old_era_headers: bool,
    /// Compact the pruned columns manually after GC or freezing. When `false`,
    /// space is only reclaimed by RocksDB's automatic compactions.
    pub gc_manual_compaction: bool,
}

impl MallocSizeOf for DataManagerConfiguration {
    fn size_of(&self, _ops: &mut MallocSizeOfOps) -> usize { 0 }
}

impl DataManagerConfiguration {
    pub fn new(
        persist_tx_index: bool, persist_block_number_index: bool,
        tx_cache_index_maintain_timeout: Duration, db_type: DbType,
    ) -> Self {
        Self {
            persist_tx_index,
            persist_block_number_index,
            tx_cache_index_maintain_timeout,
            db_type,
            additional_maintained_block_body_epoch_count: None,
            additional_maintained_execution_result_epoch_count: None,
            additional_maintained_reward_epoch_count: None,
            additional_maintained_trace_epoch_count: None,
            additional_maintained_transaction_index_epoch_count: None,
            checkpoint_gc_time_in_epoch_count: 1,
            strict_tx_index_gc: true,
            enable_static_files: false,
            static_files_dir: None,
            static_files_era_epoch_count: 20_000,
            prune_old_era_metadata: false,
            prune_old_era_headers: false,
            gc_manual_compaction: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_data_manager::BlockStatus;
    use cfx_storage::StorageConfiguration;
    use primitives::BlockHeaderBuilder;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "{}_{}_{}",
                prefix,
                std::process::id(),
                nanos
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn test_gc_base_epoch_prunes_old_era_metadata_and_headers() {
        let dir = TempDir::new("cfx_prune_old_era_meta");
        let db_dir = dir.0.join("block_db");
        let storage_dir = dir.0.join("storage");
        std::fs::create_dir_all(&db_dir).unwrap();
        std::fs::create_dir_all(&storage_dir).unwrap();

        let ledger_db = db::open_database(
            db_dir.to_str().unwrap(),
            &db::db_config(
                &db_dir,
                Some(32),
                db::DatabaseCompactionProfile::default(),
                crate::db::NUM_COLUMNS,
                false,
            ),
        )
        .unwrap();
        let storage_manager = Arc::new(
            StorageManager::new(StorageConfiguration::new_default(
                storage_dir.to_str().unwrap(),
                10,
                4,
            ))
            .unwrap(),
        );
        let worker_pool = Arc::new(Mutex::new(ThreadPool::with_name(
            "gc_test".into(),
            1,
        )));

        let machine = Arc::new(cfx_executor::machine::Machine::new_with_builtin(
            Default::default(),
            cfx_executor::machine::VmFactory::default(),
        ));
        let genesis = Arc::new(crate::genesis_block::genesis_block(
            &storage_manager,
            Default::default(),
            cfx_types::Address::zero(),
            cfx_types::U256::from(10),
            machine,
            false,
            None,
            &Some(crate::genesis_block::GenesisPosState {
                initial_nodes: vec![],
                initial_committee: vec![],
                initial_seed: Default::default(),
            }),
        ));
        let mut config = DataManagerConfiguration::new(
            false,
            false,
            Duration::from_secs(60),
            DbType::Rocksdb,
        );
        config.additional_maintained_block_body_epoch_count = Some(0);
        config.additional_maintained_execution_result_epoch_count = Some(0);
        config.additional_maintained_reward_epoch_count = Some(0);
        config.additional_maintained_trace_epoch_count = Some(0);
        config.additional_maintained_transaction_index_epoch_count = Some(0);
        config.static_files_era_epoch_count = 4;
        config.prune_old_era_metadata = true;
        config.prune_old_era_headers = true;

        let dm = BlockDataManager::new(
            CacheConfig::default(),
            genesis.clone(),
            ledger_db,
            storage_manager,
            worker_pool,
            config,
            Arc::new(PowComputer::new(true)),
        )
        .unwrap();

        let populate_epoch = |ep: u64| -> H256 {
            let header = BlockHeaderBuilder::new().with_height(ep).build();
            let hash = header.hash();
            dm.insert_block_header(hash, Arc::new(header), true);
            dm.insert_local_block_info(
                &hash,
                LocalBlockInfo::new(BlockStatus::Valid, ep, dm.get_instance_id()),
            );
            dm.insert_epoch_execution_context(
                hash,
                EpochExecutionContext {
                    start_block_number: ep,
                },
                true,
            );
            dm.insert_epoch_execution_commitment(
                hash,
                StateRootWithAuxInfo::genesis(&hash),
                H256::from_low_u64_be(ep),
                H256::from_low_u64_be(ep + 100),
            );
            dm.db_manager
                .insert_executed_epoch_set_hashes_to_db(ep, &vec![hash]);
            dm.db_manager
                .insert_skipped_epoch_set_hashes_to_db(ep, &vec![]);
            hash
        };

        // era_len = 4 => threshold = 2 * era_len = 8.
        // With base_epoch = 10, epoch_to_prune = 2.
        // Also test protected era checkpoint hashes at epoch 3 (base_epoch = 11)
        // and recent epoch 5 remains untouched.
        let h2 = populate_epoch(2);
        let h3_era_genesis = populate_epoch(3);
        let h4_era_stable = populate_epoch(4);
        let h5_recent = populate_epoch(5);

        dm.set_cur_consensus_era_genesis_hash(&h3_era_genesis, &h4_era_stable);

        // Pruning epoch 2 (normal old-era epoch) removes header + metadata + epoch set.
        let cache_len_before = dm.cache_man.lock().len();
        dm.gc_base_epoch(10);
        let cache_len_after = dm.cache_man.lock().len();
        assert!(
            cache_len_after + 2 <= cache_len_before,
            "expected cache_man to drop removed header and local_block_info (before={}, after={})",
            cache_len_before,
            cache_len_after
        );
        assert!(dm.block_header_by_hash(&h2).is_none());
        assert!(dm.db_manager.block_header_from_db(&h2).is_none());
        assert!(dm.local_block_info_by_hash(&h2).is_none());
        assert!(dm.db_manager.local_block_info_from_db(&h2).is_none());
        assert!(dm.get_epoch_execution_context(&h2).is_none());
        assert!(dm.db_manager.execution_context_from_db(&h2).is_none());
        assert!(dm.get_epoch_execution_commitment(&h2).is_none());
        assert!(dm.db_manager.epoch_execution_commitment_from_db(&h2).is_none());
        assert!(dm.all_epoch_set_hashes_from_db(2).is_none());

        // Pruning epoch 3 (cur_era_genesis) and epoch 4 (cur_era_stable) preserves them.
        dm.gc_base_epoch(11);
        assert!(dm.db_manager.block_header_from_db(&h3_era_genesis).is_some());
        assert!(dm.db_manager.local_block_info_from_db(&h3_era_genesis).is_some());
        assert!(dm.all_epoch_set_hashes_from_db(3).is_some());

        dm.gc_base_epoch(12);
        assert!(dm.db_manager.block_header_from_db(&h4_era_stable).is_some());
        assert!(dm.db_manager.local_block_info_from_db(&h4_era_stable).is_some());
        assert!(dm.all_epoch_set_hashes_from_db(4).is_some());

        // Recent epoch 5 (> 12 - 8) and true genesis remain untouched.
        assert!(dm.db_manager.block_header_from_db(&h5_recent).is_some());
        assert!(dm.db_manager.local_block_info_from_db(&h5_recent).is_some());
        assert!(dm.all_epoch_set_hashes_from_db(5).is_some());
        assert!(dm
            .db_manager
            .block_header_from_db(&genesis.hash())
            .is_some());
    }

    #[test]
    fn test_gc_protects_active_pos_pivot_decision_and_pruned_lookup() {
        let make_dm_with_era_len =
            |name: &str, prune_old_era_metadata: bool, era_len: u64| {
                let dir = TempDir::new(name);
                let db_dir = dir.0.join("block_db");
                let storage_dir = dir.0.join("storage");
                std::fs::create_dir_all(&db_dir).unwrap();
                std::fs::create_dir_all(&storage_dir).unwrap();

                let ledger_db = db::open_database(
                    db_dir.to_str().unwrap(),
                    &db::db_config(
                        &db_dir,
                        Some(32),
                        db::DatabaseCompactionProfile::default(),
                        crate::db::NUM_COLUMNS,
                        false,
                    ),
                )
                .unwrap();
                let storage_manager = Arc::new(
                    StorageManager::new(StorageConfiguration::new_default(
                        storage_dir.to_str().unwrap(),
                        10,
                        4,
                    ))
                    .unwrap(),
                );
                let worker_pool = Arc::new(Mutex::new(ThreadPool::with_name(
                    "gc_pos_pivot_test".into(),
                    1,
                )));
                let machine =
                    Arc::new(cfx_executor::machine::Machine::new_with_builtin(
                        Default::default(),
                        cfx_executor::machine::VmFactory::default(),
                    ));
                let genesis = Arc::new(crate::genesis_block::genesis_block(
                    &storage_manager,
                    Default::default(),
                    cfx_types::Address::zero(),
                    cfx_types::U256::from(10),
                    machine,
                    false,
                    None,
                    &Some(crate::genesis_block::GenesisPosState {
                        initial_nodes: vec![],
                        initial_committee: vec![],
                        initial_seed: Default::default(),
                    }),
                ));
                let make_config = || {
                    let mut config = DataManagerConfiguration::new(
                        false,
                        false,
                        Duration::from_secs(60),
                        DbType::Rocksdb,
                    );
                    config.additional_maintained_block_body_epoch_count =
                        Some(0);
                    config.additional_maintained_execution_result_epoch_count =
                        Some(0);
                    config.additional_maintained_reward_epoch_count = Some(0);
                    config.additional_maintained_trace_epoch_count = Some(0);
                    config.additional_maintained_transaction_index_epoch_count =
                        Some(0);
                    config.static_files_era_epoch_count = era_len;
                    config.prune_old_era_metadata = prune_old_era_metadata;
                    config.prune_old_era_headers = prune_old_era_metadata;
                    config
                };

                let dm = BlockDataManager::new(
                    CacheConfig::default(),
                    genesis.clone(),
                    ledger_db.clone(),
                    storage_manager.clone(),
                    worker_pool.clone(),
                    make_config(),
                    Arc::new(PowComputer::new(true)),
                )
                .unwrap();
                (
                    dir,
                    genesis,
                    ledger_db,
                    storage_manager,
                    worker_pool,
                    make_config(),
                    dm,
                )
            };

        let populate_epoch = |dm: &BlockDataManager, ep: u64| -> H256 {
            let header = BlockHeaderBuilder::new().with_height(ep).build();
            let hash = header.hash();
            dm.insert_block_header(hash, Arc::new(header), true);
            dm.insert_local_block_info(
                &hash,
                LocalBlockInfo::new(BlockStatus::Valid, ep, dm.get_instance_id()),
            );
            dm.insert_epoch_execution_context(
                hash,
                EpochExecutionContext {
                    start_block_number: ep,
                },
                true,
            );
            dm.db_manager
                .insert_executed_epoch_set_hashes_to_db(ep, &vec![hash]);
            dm.db_manager
                .insert_skipped_epoch_set_hashes_to_db(ep, &vec![]);
            hash
        };

        // Case 1: pruning enabled.
        let (
            _dir,
            genesis,
            ledger_db,
            storage_manager,
            worker_pool,
            config,
            dm,
        ) = make_dm_with_era_len("cfx_gc_pos_pivot_pruned", true, 4);
        let h2_unprotected = populate_epoch(&dm, 2);
        let h3_pos_pivot = populate_epoch(&dm, 3);
        let h12_era_genesis = populate_epoch(&dm, 12);
        let h13_era_stable = populate_epoch(&dm, 13);
        dm.set_cur_consensus_era_genesis_hash(&h12_era_genesis, &h13_era_stable);

        // Register protected PoS pivot decision and verify monotonicity.
        dm.maybe_update_protected_pos_pivot_decision(h3_pos_pivot, 3);
        assert_eq!(
            dm.get_protected_pos_pivot_decision_hash(),
            Some(h3_pos_pivot)
        );
        dm.maybe_update_protected_pos_pivot_decision(h2_unprotected, 2);
        assert_eq!(
            dm.get_protected_pos_pivot_decision_hash(),
            Some(h3_pos_pivot)
        );

        // Scheduled `gc_end` alone must NOT report metadata as pruned before deletion.
        dm.gc_progress.lock().gc_end = 15;
        assert!(!dm.is_old_era_metadata_pruned(0));
        assert!(!dm.is_old_era_metadata_pruned(2));
        assert!(!dm.is_old_era_metadata_pruned(5));
        assert!(!dm.is_old_era_metadata_pruned(6));
        dm.gc_progress.lock().gc_end = 0;

        // era_len = 4 => threshold = 8.
        // Pruning epoch 2 (base_epoch = 10) removes unprotected epoch 2 and advances
        // actual pruned base epoch end to 11 (11 - 8 = 3).
        dm.gc_base_epoch(10);
        assert!(dm.db_manager.block_header_from_db(&h2_unprotected).is_none());
        assert!(dm
            .db_manager
            .local_block_info_from_db(&h2_unprotected)
            .is_none());
        assert!(dm.all_epoch_set_hashes_from_db(2).is_none());
        assert!(dm.is_old_era_metadata_pruned(2));
        assert!(!dm.is_old_era_metadata_pruned(3));

        // Reopen BlockDataManager on the same DB to verify protected decision survives restart.
        drop(dm);
        let dm_reopened = BlockDataManager::new(
            CacheConfig::default(),
            genesis.clone(),
            ledger_db,
            storage_manager,
            worker_pool,
            config,
            Arc::new(PowComputer::new(true)),
        )
        .unwrap();
        assert_eq!(
            dm_reopened.get_protected_pos_pivot_decision_hash(),
            Some(h3_pos_pivot)
        );
        // Before running GC again, the resumable cursor is still 0, while the
        // persisted may-have-pruned boundary remembers deleted epoch 2.
        assert_eq!(dm_reopened.gc_progress.lock().next_to_process, 0);
        assert!(dm_reopened.is_old_era_metadata_pruned(2));
        assert!(!dm_reopened.is_old_era_metadata_pruned(3));

        // Pruning epoch 3 (base_epoch = 11) preserves protected PoS pivot decision.
        dm_reopened.gc_base_epoch(11);
        assert!(dm_reopened
            .db_manager
            .block_header_from_db(&h3_pos_pivot)
            .is_some());
        assert!(dm_reopened
            .db_manager
            .local_block_info_from_db(&h3_pos_pivot)
            .is_some());
        assert!(dm_reopened.all_epoch_set_hashes_from_db(3).is_some());

        // Epoch 3 contained only the protected block, so it was not pruned.
        assert!(!dm_reopened.is_old_era_metadata_pruned(3));
        assert!(!dm_reopened.is_old_era_metadata_pruned(4)); // exact boundary
        assert!(!dm_reopened.is_old_era_metadata_pruned(5)); // recent unpruned
        assert!(!dm_reopened.is_old_era_metadata_pruned(12)); // current era genesis
        assert!(!dm_reopened.is_old_era_metadata_pruned(20)); // future

        // Scheduled `gc_end = 15` must NOT move the watermark ahead of completed `next_to_process`.
        dm_reopened.gc_progress.lock().gc_end = 15;
        assert!(!dm_reopened.is_old_era_metadata_pruned(6));
        // Once completed `next_to_process` reaches 15 => watermark - threshold = 7.
        dm_reopened.gc_progress.lock().next_to_process = 15;
        assert!(dm_reopened.is_old_era_metadata_pruned(6));
        assert!(!dm_reopened.is_old_era_metadata_pruned(7));

        // PoS pivot decision helpers.
        let fake_hash = H256::from_low_u64_be(0xdeadbeef);
        assert!(!dm_reopened.is_pruned_pos_pivot_decision(&genesis.hash(), 0, 1));
        assert!(dm_reopened.is_pruned_pos_pivot_decision(&fake_hash, 2, 1));
        assert!(!dm_reopened.is_pruned_pos_pivot_decision(&fake_hash, 7, 1));
        assert!(!dm_reopened.is_pruned_pos_pivot_decision(&fake_hash, 12, 1));
        // Unresolved non-genesis pivot with sentinel height 0 must NOT fall back
        // to pos_enable_height or sentinel 0.
        assert_eq!(
            dm_reopened.resolve_pos_pivot_decision_height(&fake_hash, 0),
            None
        );
        assert_eq!(
            dm_reopened.resolve_pos_pivot_decision_height(&genesis.hash(), 0),
            Some(0)
        );
        assert!(!dm_reopened.is_pruned_pos_pivot_decision(&fake_hash, 0, 7));
        assert!(!dm_reopened.is_pruned_pos_pivot_decision(&fake_hash, 0, 6));
        // Configured PoS genesis pivot missing its header still falls back to
        // pos_enable_height only for that configured hash.
        dm_reopened.set_pos_genesis_pivot_decision_hash(fake_hash);
        assert!(!dm_reopened.is_pruned_pos_pivot_decision(&fake_hash, 0, 7));
        assert!(dm_reopened.is_pruned_pos_pivot_decision(&fake_hash, 0, 6));
        let other_fake_hash = H256::from_low_u64_be(0xfeedface);
        assert!(!dm_reopened
            .is_pruned_pos_pivot_decision(&other_fake_hash, 0, 6));

        // Positive height with missing header is rejected when unpruned or when
        // retained epoch set disagrees.
        assert_eq!(
            dm_reopened.resolve_pos_pivot_decision_height(&other_fake_hash, 2),
            Some(2)
        );
        assert_eq!(
            dm_reopened.resolve_pos_pivot_decision_height(&other_fake_hash, 7),
            None
        );
        assert_eq!(
            dm_reopened.resolve_pos_pivot_decision_height(&other_fake_hash, 3),
            None
        );
        // Header height mismatch must be rejected by both helpers.
        assert_eq!(
            dm_reopened.resolve_pos_pivot_decision_height(&h3_pos_pivot, 2),
            None
        );
        assert!(!dm_reopened.is_pruned_pos_pivot_decision(&other_fake_hash, 3, 1));
        assert!(!dm_reopened.is_pruned_pos_pivot_decision(&h3_pos_pivot, 2, 1));
        // Any retained local_block_info (valid or invalid) proves metadata was not pruned.
        let invalid_hash = H256::from_low_u64_be(0xbadc0de);
        dm_reopened.insert_local_block_info(
            &invalid_hash,
            LocalBlockInfo::new(
                BlockStatus::Invalid,
                2,
                dm_reopened.get_instance_id(),
            ),
        );
        assert!(!dm_reopened.is_pruned_pos_pivot_decision(&invalid_hash, 2, 1));
        let retained_valid_hash = H256::from_low_u64_be(0xc0ffee);
        dm_reopened.insert_local_block_info(
            &retained_valid_hash,
            LocalBlockInfo::new(
                BlockStatus::Valid,
                2,
                dm_reopened.get_instance_id(),
            ),
        );
        assert!(!dm_reopened
            .is_pruned_pos_pivot_decision(&retained_valid_hash, 2, 1));

        // Case 2: pruning disabled => never advances pruned boundary or reports pruned.
        let (
            _dir2,
            genesis2,
            ledger_db2,
            storage_manager2,
            worker_pool2,
            config2,
            dm_no_prune,
        ) = make_dm_with_era_len("cfx_gc_pos_pivot_no_prune", false, 4);
        let h12_no_prune = populate_epoch(&dm_no_prune, 12);
        dm_no_prune
            .set_cur_consensus_era_genesis_hash(&h12_no_prune, &h12_no_prune);
        dm_no_prune.gc_progress.lock().gc_end = 100;
        dm_no_prune.database_gc(100);
        assert_eq!(*dm_no_prune.pruned_metadata_epoch_end.lock(), 0);
        assert!(!dm_no_prune.is_old_era_metadata_pruned(1));
        assert!(!dm_no_prune.is_pruned_pos_pivot_decision(&fake_hash, 1, 1));
        drop(dm_no_prune);
        let dm_no_prune_reopened = BlockDataManager::new(
            CacheConfig::default(),
            genesis2,
            ledger_db2,
            storage_manager2,
            worker_pool2,
            config2,
            Arc::new(PowComputer::new(true)),
        )
        .unwrap();
        assert_eq!(*dm_no_prune_reopened.pruned_metadata_epoch_end.lock(), 0);
        assert!(!dm_no_prune_reopened.is_old_era_metadata_pruned(1));

        // Case 3: switching prune_old_era_metadata true -> false still honors
        // persisted pruned epoch boundary, without advancing on later non-pruning GC.
        let (
            _dir_toggle,
            genesis_toggle,
            ledger_db_toggle,
            storage_manager_toggle,
            worker_pool_toggle,
            config_toggle_on,
            dm_toggle,
        ) = make_dm_with_era_len("cfx_gc_pos_pivot_toggle", true, 4);
        let h2_toggle = populate_epoch(&dm_toggle, 2);
        // Set configured PoS genesis hash BEFORE its header arrives, then insert
        // the header via insert_block_header to verify deferred persistence.
        let h3_header = BlockHeaderBuilder::new().with_height(3).build();
        let h3_pos_genesis = h3_header.hash();
        let h3_referee_header = BlockHeaderBuilder::new()
            .with_height(2)
            .with_nonce(99.into())
            .build();
        let h3_referee = h3_referee_header.hash();
        dm_toggle.set_pos_genesis_pivot_decision_hash(h3_pos_genesis);
        dm_toggle.insert_block_header(
            h3_pos_genesis,
            Arc::new(h3_header),
            true,
        );
        dm_toggle.insert_local_block_info(
            &h3_pos_genesis,
            LocalBlockInfo::new(
                BlockStatus::Valid,
                3,
                dm_toggle.get_instance_id(),
            ),
        );
        dm_toggle.insert_epoch_execution_context(
            h3_pos_genesis,
            EpochExecutionContext {
                start_block_number: 3,
            },
            true,
        );
        dm_toggle.insert_block_header(
            h3_referee,
            Arc::new(h3_referee_header),
            true,
        );
        dm_toggle.insert_local_block_info(
            &h3_referee,
            LocalBlockInfo::new(
                BlockStatus::Valid,
                2,
                dm_toggle.get_instance_id(),
            ),
        );
        dm_toggle.db_manager.insert_executed_epoch_set_hashes_to_db(
            3,
            &vec![h3_referee, h3_pos_genesis],
        );
        dm_toggle
            .db_manager
            .insert_skipped_epoch_set_hashes_to_db(3, &vec![]);
        let h4_unpruned = populate_epoch(&dm_toggle, 4);
        let h12_toggle = populate_epoch(&dm_toggle, 12);
        dm_toggle.set_cur_consensus_era_genesis_hash(&h12_toggle, &h12_toggle);
        // Unrelated non-genesis pivot with height 0 must NOT overwrite configured
        // PoS genesis mapping.
        let spoof_header = BlockHeaderBuilder::new().with_height(4).build();
        let spoof_hash = spoof_header.hash();
        dm_toggle.insert_block_header(spoof_hash, Arc::new(spoof_header), true);
        assert_eq!(
            dm_toggle.resolve_pos_pivot_decision_height(&spoof_hash, 0),
            Some(4)
        );
        assert_eq!(
            dm_toggle.db_manager.pos_genesis_pivot_from_db(),
            Some((h3_pos_genesis, 3))
        );
        // Pruning epoch 2 removes h2_toggle and records pruned_metadata_epoch_end = 3.
        dm_toggle.gc_base_epoch(10);
        assert!(dm_toggle.db_manager.block_header_from_db(&h2_toggle).is_none());
        assert_eq!(*dm_toggle.pruned_metadata_epoch_end.lock(), 3);
        // Pruning epoch 3 removes unprotected referee h3_referee, preserves
        // protected PoS genesis pivot h3_pos_genesis, and does NOT advance
        // pruned_metadata_epoch_end past epoch 3.
        dm_toggle.gc_base_epoch(11);
        assert!(dm_toggle.db_manager.block_header_from_db(&h3_referee).is_none());
        assert!(dm_toggle
            .db_manager
            .block_header_from_db(&h3_pos_genesis)
            .is_some());
        assert_eq!(*dm_toggle.pruned_metadata_epoch_end.lock(), 3);
        drop(dm_toggle);
        let mut config_toggle_off = config_toggle_on;
        config_toggle_off.prune_old_era_metadata = false;
        config_toggle_off.prune_old_era_headers = false;
        let dm_toggle_off = BlockDataManager::new(
            CacheConfig::default(),
            genesis_toggle,
            ledger_db_toggle,
            storage_manager_toggle,
            worker_pool_toggle,
            config_toggle_off,
            Arc::new(PowComputer::new(true)),
        )
        .unwrap();
        assert!(dm_toggle_off.is_old_era_metadata_pruned(2));
        assert!(!dm_toggle_off.is_old_era_metadata_pruned(3));
        assert!(!dm_toggle_off.is_old_era_metadata_pruned(4));
        // Recorded PoS genesis height survives reopen even if header is absent.
        dm_toggle_off.remove_block_header(&h3_pos_genesis, true);
        assert_eq!(
            dm_toggle_off.resolve_pos_pivot_decision_height(&h3_pos_genesis, 0),
            Some(3)
        );
        // Subsequent non-pruning GC must NOT advance pruned_metadata_epoch_end.
        dm_toggle_off.gc_base_epoch(12);
        assert!(dm_toggle_off
            .db_manager
            .block_header_from_db(&h4_unpruned)
            .is_some());
        assert_eq!(*dm_toggle_off.pruned_metadata_epoch_end.lock(), 3);
        assert!(!dm_toggle_off.is_old_era_metadata_pruned(4));

        // Case 4: huge static_files_era_epoch_count (> u64::MAX / 2) does not overflow.
        let (_dir3, _genesis3, _, _, _, _, dm_huge_era) = make_dm_with_era_len(
            "cfx_gc_pos_pivot_huge_era",
            true,
            u64::MAX / 2 + 1,
        );
        let h12_huge = populate_epoch(&dm_huge_era, 12);
        dm_huge_era.set_cur_consensus_era_genesis_hash(&h12_huge, &h12_huge);
        dm_huge_era.gc_progress.lock().next_to_process = 100;
        assert!(!dm_huge_era.is_old_era_metadata_pruned(1));
        dm_huge_era.gc_base_epoch(100);
    }

    #[test]
    fn test_earliest_epoch_with_saturates_at_zero() {
        let dir = TempDir::new("cfx_bdm_earliest_sat_test");
        let db_dir = dir.0.join("block_db");
        let storage_dir = dir.0.join("storage");
        std::fs::create_dir_all(&db_dir).unwrap();
        std::fs::create_dir_all(&storage_dir).unwrap();

        let ledger_db = db::open_database(
            db_dir.to_str().unwrap(),
            &db::db_config(
                &db_dir,
                Some(32),
                db::DatabaseCompactionProfile::default(),
                crate::db::NUM_COLUMNS,
                false,
            ),
        )
        .unwrap();
        let storage_manager = Arc::new(
            StorageManager::new(StorageConfiguration::new_default(
                storage_dir.to_str().unwrap(),
                10,
                4,
            ))
            .unwrap(),
        );
        let worker_pool = Arc::new(Mutex::new(ThreadPool::with_name(
            "test-bdm-sat".into(),
            1,
        )));
        let machine = Arc::new(cfx_executor::machine::Machine::new_with_builtin(
            Default::default(),
            cfx_executor::machine::VmFactory::default(),
        ));
        let genesis = Arc::new(crate::genesis_block::genesis_block(
            &storage_manager,
            Default::default(),
            cfx_types::Address::zero(),
            cfx_types::U256::from(10),
            machine,
            false,
            None,
            &Some(crate::genesis_block::GenesisPosState {
                initial_nodes: vec![],
                initial_committee: vec![],
                initial_seed: Default::default(),
            }),
        ));
        let mut config = DataManagerConfiguration::new(
            false,
            false,
            Duration::from_secs(60),
            DbType::Rocksdb,
        );
        config.additional_maintained_block_body_epoch_count = Some(10);
        config.additional_maintained_execution_result_epoch_count = Some(10);
        config.additional_maintained_trace_epoch_count = Some(10);

        let dm = BlockDataManager::new(
            CacheConfig::default(),
            genesis,
            ledger_db,
            storage_manager,
            worker_pool,
            config,
            Arc::new(PowComputer::new(true)),
        )
        .unwrap();
        dm.gc_progress.lock().gc_end = 0;
        assert_eq!(dm.earliest_epoch_with_block_body(), 0);
        assert_eq!(dm.earliest_epoch_with_execution_result(), 0);
        assert_eq!(dm.earliest_epoch_with_trace(), 0);

        dm.gc_progress.lock().gc_end = 5;
        assert_eq!(dm.earliest_epoch_with_block_body(), 0);
        assert_eq!(dm.earliest_epoch_with_execution_result(), 0);
        assert_eq!(dm.earliest_epoch_with_trace(), 0);

        dm.gc_progress.lock().gc_end = 15;
        assert_eq!(dm.earliest_epoch_with_block_body(), 5);
        assert_eq!(dm.earliest_epoch_with_execution_result(), 5);
        assert_eq!(dm.earliest_epoch_with_trace(), 5);
    }

    #[test]
    fn test_database_gc_batch_deletes_and_compaction_throttle() {
        assert!(!should_trigger_manual_compaction(0, 100, 0));
        assert!(!should_trigger_manual_compaction(0, 100, u64::MAX / 2));
        // era_len = 4 => compaction window = 40.
        assert!(!should_trigger_manual_compaction(0, 39, 4));
        assert!(should_trigger_manual_compaction(35, 40, 4));
        assert!(!should_trigger_manual_compaction(40, 79, 4));
        assert!(should_trigger_manual_compaction(70, 80, 4));

        let dir = TempDir::new("cfx_gc_batch_test");
        let db_dir = dir.0.join("block_db");
        let storage_dir = dir.0.join("storage");
        std::fs::create_dir_all(&db_dir).unwrap();
        std::fs::create_dir_all(&storage_dir).unwrap();

        let ledger_db = db::open_database(
            db_dir.to_str().unwrap(),
            &db::db_config(
                &db_dir,
                Some(32),
                db::DatabaseCompactionProfile::default(),
                crate::db::NUM_COLUMNS,
                false,
            ),
        )
        .unwrap();
        let storage_manager = Arc::new(
            StorageManager::new(StorageConfiguration::new_default(
                storage_dir.to_str().unwrap(),
                10,
                4,
            ))
            .unwrap(),
        );
        let worker_pool = Arc::new(Mutex::new(ThreadPool::with_name(
            "test-gc-batch".into(),
            1,
        )));
        let machine = Arc::new(cfx_executor::machine::Machine::new_with_builtin(
            Default::default(),
            cfx_executor::machine::VmFactory::default(),
        ));
        let genesis = Arc::new(crate::genesis_block::genesis_block(
            &storage_manager,
            Default::default(),
            cfx_types::Address::zero(),
            cfx_types::U256::from(10),
            machine,
            false,
            None,
            &Some(crate::genesis_block::GenesisPosState {
                initial_nodes: vec![],
                initial_committee: vec![],
                initial_seed: Default::default(),
            }),
        ));
        let mut config = DataManagerConfiguration::new(
            false,
            false,
            Duration::from_secs(60),
            DbType::Rocksdb,
        );
        config.additional_maintained_block_body_epoch_count = Some(4);
        config.additional_maintained_execution_result_epoch_count = Some(4);
        config.additional_maintained_reward_epoch_count = Some(4);
        config.additional_maintained_trace_epoch_count = Some(4);
        config.additional_maintained_transaction_index_epoch_count = Some(4);
        config.static_files_era_epoch_count = 4;
        config.prune_old_era_metadata = true;
        config.prune_old_era_headers = true;
        let mut dm = BlockDataManager::new(
            CacheConfig::default(),
            genesis,
            ledger_db,
            storage_manager,
            worker_pool,
            config,
            Arc::new(PowComputer::new(true)),
        )
        .unwrap();

        let mut hashes = Vec::new();
        for epoch in 1..=12u64 {
            let h = BlockHeaderBuilder::new().with_height(epoch).build();
            let hash = h.hash();
            dm.insert_block_header(hash, Arc::new(h), true);
            dm.insert_local_block_info(
                &hash,
                LocalBlockInfo::new(
                    BlockStatus::Valid,
                    epoch,
                    dm.get_instance_id(),
                ),
            );
            dm.insert_epoch_execution_context(
                hash,
                EpochExecutionContext {
                    start_block_number: epoch,
                },
                true,
            );
            dm.db_manager
                .insert_executed_epoch_set_hashes_to_db(epoch, &vec![hash]);
            dm.db_manager
                .insert_skipped_epoch_set_hashes_to_db(epoch, &vec![]);
            hashes.push((epoch, hash));
        }
        let protected = hashes.iter().find(|(e, _)| *e == 3).unwrap().1;
        dm.maybe_update_protected_pos_pivot_decision(protected, 3);
        let era_g = hashes.iter().find(|(e, _)| *e == 12).unwrap().1;
        dm.set_cur_consensus_era_genesis_hash(&era_g, &era_g);

        // Run GC for base_epoch 0..12 (< compaction window 40):
        // deletes are committed atomically with gc_progress and
        // pruned_old_era_metadata_epoch_end, while pending_compaction_cols
        // accumulates without triggering manual compaction yet.
        dm.gc_progress.lock().gc_end = 12;
        dm.database_gc(12);
        assert_eq!(dm.db_manager.gc_progress_from_db(), Some(12));
        assert_eq!(
            dm.db_manager.pruned_old_era_metadata_epoch_end_from_db(),
            Some(3)
        );
        for epoch in 1..=2u64 {
            let h = hashes.iter().find(|(e, _)| *e == epoch).unwrap().1;
            assert!(dm.db_manager.block_header_from_db(&h).is_none());
            assert!(dm.db_manager.local_block_info_from_db(&h).is_none());
            assert!(dm.all_epoch_set_hashes_from_db(epoch).is_none());
        }
        assert!(dm.db_manager.block_header_from_db(&protected).is_some());
        assert!(dm.db_manager.local_block_info_from_db(&protected).is_some());
        assert!(dm.pending_compaction_cols.load(Ordering::Acquire) != 0);

        // With manual compaction disabled, crossing a 10-era boundary (40)
        // still prunes but leaves the dirty columns pending.
        dm.config.gc_manual_compaction = false;
        dm.gc_progress.lock().gc_end = 40;
        dm.database_gc(40);
        assert_eq!(dm.db_manager.gc_progress_from_db(), Some(40));
        assert!(dm.pending_compaction_cols.load(Ordering::Acquire) != 0);

        // Once enabled, the next boundary (80) drains them.
        dm.config.gc_manual_compaction = true;
        dm.gc_progress.lock().gc_end = 80;
        dm.database_gc(80);
        assert_eq!(dm.db_manager.gc_progress_from_db(), Some(80));
        assert_eq!(dm.pending_compaction_cols.load(Ordering::Acquire), 0);

        // Verify mid-epoch capacity flushing (including pending watermark put)
        // and disk-before-cache invalidation ordering with a small max_ops.
        let h_cap = BlockHeaderBuilder::new().with_height(13).build();
        let h_cap_hash = h_cap.hash();
        dm.insert_block_header(h_cap_hash, Arc::new(h_cap), true);
        dm.insert_local_block_info(
            &h_cap_hash,
            LocalBlockInfo::new(BlockStatus::Valid, 13, dm.get_instance_id()),
        );
        dm.insert_epoch_execution_context(
            h_cap_hash,
            EpochExecutionContext {
                start_block_number: 13,
            },
            true,
        );
        dm.db_manager
            .insert_executed_epoch_set_hashes_to_db(13, &vec![h_cap_hash]);
        dm.db_manager
            .insert_skipped_epoch_set_hashes_to_db(13, &vec![]);

        let mut small_batch = GcDbBatch::new();
        let mut small_inv = GcCacheInvalidations::default();
        // Queueing epoch 13 metadata (5 ops: watermark + 3 metadata + header)
        // plus 2 epoch-set deletes exceeds max_ops = 6, so the batch must flush
        // before queueing the epoch-set pair.
        dm.gc_base_epoch_batched(21, &mut small_batch, &mut small_inv, 6);
        assert_eq!(small_batch.op_count(), 2);
        assert!(dm.block_headers.read().contains_key(&h_cap_hash) == false);
        assert!(dm.db_manager.block_header_from_db(&h_cap_hash).is_none());
        assert!(dm.all_epoch_set_hashes_from_db(13).is_some());
        dm.flush_gc_batch_and_invalidate(&mut small_batch, &mut small_inv);
        assert!(dm.all_epoch_set_hashes_from_db(13).is_none());

        // Verify disk-before-cache ordering while batch is still buffered.
        let h_ord = BlockHeaderBuilder::new().with_height(14).build();
        let h_ord_hash = h_ord.hash();
        dm.insert_block_header(h_ord_hash, Arc::new(h_ord), true);
        dm.insert_local_block_info(
            &h_ord_hash,
            LocalBlockInfo::new(BlockStatus::Valid, 14, dm.get_instance_id()),
        );
        dm.insert_epoch_execution_context(
            h_ord_hash,
            EpochExecutionContext {
                start_block_number: 14,
            },
            true,
        );
        dm.db_manager
            .insert_executed_epoch_set_hashes_to_db(14, &vec![h_ord_hash]);
        dm.db_manager
            .insert_skipped_epoch_set_hashes_to_db(14, &vec![]);
        let mut buffered_batch = GcDbBatch::new();
        let mut buffered_inv = GcCacheInvalidations::default();
        dm.gc_base_epoch_batched(
            22,
            &mut buffered_batch,
            &mut buffered_inv,
            GC_WRITE_BATCH_MAX_OPS,
        );
        assert!(dm.block_headers.read().contains_key(&h_ord_hash));
        assert!(dm.db_manager.block_header_from_db(&h_ord_hash).is_some());
        assert_eq!(*dm.pruned_metadata_epoch_end.lock(), 14);
        assert_eq!(
            dm.db_manager.pruned_old_era_metadata_epoch_end_from_db(),
            Some(14)
        );
        // Simulate an overlapping GC pass committing a higher watermark before
        // `buffered_batch` (carrying stale candidate 15) flushes.
        let mut newer_batch = GcDbBatch::new();
        let mut newer_inv = GcCacheInvalidations::default();
        dm.db_manager
            .batch_set_pruned_old_era_metadata_epoch_end(&mut newer_batch, 20);
        dm.flush_gc_batch_and_invalidate(&mut newer_batch, &mut newer_inv);
        assert_eq!(*dm.pruned_metadata_epoch_end.lock(), 20);
        assert_eq!(
            dm.db_manager.pruned_old_era_metadata_epoch_end_from_db(),
            Some(20)
        );
        dm.flush_gc_batch_and_invalidate(
            &mut buffered_batch,
            &mut buffered_inv,
        );
        assert!(!dm.block_headers.read().contains_key(&h_ord_hash));
        assert!(dm.db_manager.block_header_from_db(&h_ord_hash).is_none());
        assert_eq!(*dm.pruned_metadata_epoch_end.lock(), 20);
        assert_eq!(
            dm.db_manager.pruned_old_era_metadata_epoch_end_from_db(),
            Some(20)
        );
    }

    /// Returns a function that opens a `BlockDataManager` on the databases in
    /// `dir`, with static files in `dir/static_files` enabled or disabled.
    fn static_files_opener(
        dir: &TempDir,
    ) -> impl Fn(bool) -> Result<BlockDataManager, String> {
        let db_dir = dir.0.join("block_db");
        let storage_dir = dir.0.join("storage");
        let static_files_dir = dir.0.join("static_files");
        for d in [&db_dir, &storage_dir, &static_files_dir] {
            std::fs::create_dir_all(d).unwrap();
        }

        let ledger_db = db::open_database(
            db_dir.to_str().unwrap(),
            &db::db_config(
                &db_dir,
                Some(32),
                db::DatabaseCompactionProfile::default(),
                crate::db::NUM_COLUMNS,
                false,
            ),
        )
        .unwrap();
        let storage_manager = Arc::new(
            StorageManager::new(StorageConfiguration::new_default(
                storage_dir.to_str().unwrap(),
                10,
                4,
            ))
            .unwrap(),
        );
        let machine = Arc::new(cfx_executor::machine::Machine::new_with_builtin(
            Default::default(),
            cfx_executor::machine::VmFactory::default(),
        ));
        let genesis = Arc::new(crate::genesis_block::genesis_block(
            &storage_manager,
            Default::default(),
            cfx_types::Address::zero(),
            cfx_types::U256::from(10),
            machine,
            false,
            None,
            &Some(crate::genesis_block::GenesisPosState {
                initial_nodes: vec![],
                initial_committee: vec![],
                initial_seed: Default::default(),
            }),
        ));
        let worker_pool = Arc::new(Mutex::new(ThreadPool::with_name(
            "test-static-files-open".into(),
            1,
        )));
        move |enable_static_files| {
            let mut config = DataManagerConfiguration::new(
                false,
                false,
                Duration::from_secs(60),
                DbType::Rocksdb,
            );
            config.enable_static_files = enable_static_files;
            config.static_files_dir = Some(static_files_dir.clone());
            config.static_files_era_epoch_count = 4;
            BlockDataManager::new(
                CacheConfig::default(),
                genesis.clone(),
                ledger_db.clone(),
                storage_manager.clone(),
                worker_pool.clone(),
                config,
                Arc::new(PowComputer::new(true)),
            )
        }
    }

    #[test]
    fn test_new_fails_when_static_files_cannot_be_opened() {
        let dir = TempDir::new("cfx_static_files_open_failure");
        let open = static_files_opener(&dir);

        let meta = dir.0.join("static_files").join("frozen_era.meta");
        std::fs::write(&meta, b"bad").unwrap();
        let err = open(true).err().expect("corrupt store must be rejected");
        assert!(
            err.contains("static_files") && err.contains("frozen_era.meta"),
            "{}",
            err
        );
        // The store is not touched when static files are disabled.
        assert!(open(false).unwrap().db_manager.static_files().is_none());

        std::fs::write(&meta, 0u64.to_be_bytes()).unwrap();
        assert!(open(true).unwrap().db_manager.static_files().is_some());
    }

    #[test]
    fn test_new_fails_when_static_files_are_behind_the_database() {
        let dir = TempDir::new("cfx_static_files_behind");
        let open = static_files_opener(&dir);
        let static_files_dir = dir.0.join("static_files");
        let backup_dir = dir.0.join("backup");

        // Archive era 0, which removes its block from the database.
        let dm = open(true).unwrap();
        assert_eq!(dm.db_manager.static_files_next_era_from_db(), None);
        let header = BlockHeaderBuilder::new().with_height(1).build();
        let hash = header.hash();
        dm.insert_block_header(hash, Arc::new(header), true);
        dm.db_manager
            .insert_executed_epoch_set_hashes_to_db(1, &vec![hash]);
        dm.db_manager
            .insert_skipped_epoch_set_hashes_to_db(1, &vec![]);
        let stats = dm.freeze_epoch_range(0, 0, 4, true).unwrap();
        assert_eq!(stats.headers, 2); // genesis and the block above
        assert_eq!(dm.db_manager.static_files_next_era_from_db(), Some(1));
        drop(dm);
        let header_found = |dm: BlockDataManager| {
            dm.db_manager.block_header_from_db(&hash).is_some()
        };
        assert!(header_found(open(true).unwrap()));
        assert!(!header_found(open(false).unwrap()));

        // The directory is lost. Retrying must not get past the check.
        std::fs::rename(&static_files_dir, &backup_dir).unwrap();
        for _ in 0..2 {
            let err = open(true).err().expect("lost store must be rejected");
            assert!(err.contains("missing archived data"), "{}", err);
        }

        // Restoring it is enough to start again.
        std::fs::remove_dir(&static_files_dir).unwrap();
        std::fs::rename(&backup_dir, &static_files_dir).unwrap();
        assert!(header_found(open(true).unwrap()));
    }

    #[test]
    fn test_new_records_progress_of_existing_static_files() {
        let dir = TempDir::new("cfx_static_files_backfill");
        let open = static_files_opener(&dir);
        let meta = dir.0.join("static_files").join("frozen_era.meta");

        // Archived before the progress was recorded in the database.
        std::fs::write(&meta, 3u64.to_be_bytes()).unwrap();
        let dm = open(true).unwrap();
        assert_eq!(dm.db_manager.static_files_next_era_from_db(), Some(3));
        drop(dm);

        std::fs::write(&meta, 2u64.to_be_bytes()).unwrap();
        assert!(open(true).is_err());
    }
}
