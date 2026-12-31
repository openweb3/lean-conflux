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
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::Arc,
};
use threadpool::ThreadPool;
pub mod db_gc_manager;
pub mod db_manager;
pub mod static_files;
pub mod tx_data_manager;
use crate::{
    block_data_manager::{
        db_manager::{DBManager, EpochDbBatch},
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
    EpochExecutionCommitment, StateAvailabilityBoundary, StateRootWithAuxInfo,
};
use db_gc_manager::GCProgress;
use metrics::{register_meter_with_group, Meter, MeterTimer};
use primitives::pos::PosBlockId;
use std::{
    hash::Hash,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

lazy_static! {
    static ref TX_POOL_RECOVER_TIMER: Arc<dyn Meter> =
        register_meter_with_group("timer", "tx_pool::recover_public");
}

pub const NULLU64: u64 = !0;
const MAX_METADATA_PRUNE_EPOCHS_PER_TICK: u64 = 1_000;
const MAX_EXTRA_BOOTSTRAP_HASHES_PER_TICK: usize = 256;

enum EpochSetGcLookup {
    Complete(Vec<H256>),
    Absent,
    Incomplete,
}

#[derive(Serialize, Deserialize)]
struct CheckpointBootstrapJournal {
    era_pivot_hash: H256,
    boundary_hashes: Vec<H256>,
    epochs: Vec<u64>,
    #[serde(default)]
    prev_gc_progress: Option<Vec<u8>>,
    #[serde(default)]
    prev_metadata_gc_progress: Option<Vec<u8>>,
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
    checkpoint_bootstrap_range: RwLock<Option<(u64, u64)>>,
    #[ignore_malloc_size_of = "atomic flag"]
    freeze_in_progress: AtomicBool,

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
    ) -> Self {
        Self::try_new(
            cache_conf,
            true_genesis,
            db,
            storage_manager,
            worker_pool,
            config,
            pow,
        )
        .unwrap_or_else(|err| {
            panic!("Failed to initialize BlockDataManager: {}", err)
        })
    }

    pub fn try_new(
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
            DbType::Sqlite => {
                let sqlite_path = config
                    .sqlite_db_path
                    .as_deref()
                    .unwrap_or_else(|| Path::new("./sqlite_db"));
                if let Some(legacy_path) =
                    config.legacy_sqlite_db_path.as_deref()
                {
                    let same_path = match (
                        std::fs::canonicalize(legacy_path),
                        std::fs::canonicalize(sqlite_path),
                    ) {
                        (Ok(a), Ok(b)) => a == b,
                        _ => legacy_path == sqlite_path,
                    };
                    if !same_path
                        && !DBManager::has_any_sqlite_table_file(sqlite_path)?
                        && DBManager::has_any_sqlite_table_file(legacy_path)?
                    {
                        return Err(format!(
                            "Detected legacy SQLite block database at {:?} while configured default path {:?} is empty. Move {:?} to {:?} (or set `block_db_dir = \"{}\"` in your configuration) to preserve existing block history.",
                            legacy_path,
                            sqlite_path,
                            legacy_path,
                            sqlite_path,
                            legacy_path.display()
                        ));
                    }
                }
                DBManager::try_new_from_sqlite(sqlite_path, pow.clone())?
            }
        };
        if config.enable_static_files {
            let sf_dir = config
                .static_files_dir
                .clone()
                .unwrap_or_else(|| PathBuf::from("./static_files"));
            match StaticFileStore::open(&sf_dir) {
                Ok(store) => {
                    db_manager.set_static_files(Arc::new(store));
                }
                Err(e) => {
                    return Err(format!(
                        "Failed to open static files store at {:?}: {:?}",
                        sf_dir, e
                    ));
                }
            }
        }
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
            gc_progress: Arc::new(Mutex::new(GCProgress::new(0))),
            checkpoint_bootstrap_range: RwLock::new(None),
            freeze_in_progress: AtomicBool::new(false),
        };

        // Recover any interrupted SQLite checkpoint bootstrap before reading
        // any metadata or writing into overlapping keys/epochs, regardless of
        // whether `checkpoint_sync_url` is configured on this restart. Abort
        // initialization if recovery fails so partial state cannot be consumed
        // or extended.
        data_man.recover_incomplete_checkpoint_bootstrap()?;

        let next_to_process =
            data_man.db_manager.try_gc_progress_from_db()?.unwrap_or(0);
        let bootstrap_range =
            data_man.db_manager.checkpoint_bootstrap_range_from_db()?;
        let meta_from_db =
            data_man.db_manager.try_metadata_gc_progress_from_db()?;
        let next_metadata_prune_epoch = match meta_from_db {
            Some(ep) => ep,
            None => {
                let era_len = data_man.config.static_files_era_epoch_count;
                let threshold = (2 * era_len)
                    .max(data_man.config.min_difficulty_history_epoch_count);
                let bootstrap_first =
                    bootstrap_range.map(|(first, _)| first).unwrap_or(0);
                next_to_process
                    .saturating_sub(threshold)
                    .max(bootstrap_first)
                    .max(1)
            }
        };
        {
            let mut gc_progress = data_man.gc_progress.lock();
            gc_progress.next_to_process = next_to_process;
            gc_progress.next_metadata_prune_epoch = next_metadata_prune_epoch;
            gc_progress.metadata_gc_progress_persisted = meta_from_db.is_some();
        }
        *data_man.checkpoint_bootstrap_range.write() = bootstrap_range;

        data_man.try_initialize_instance_id()?;

        let cur_era_genesis_hash =
            match data_man.db_manager.try_checkpoint_hashes_from_db()? {
                None => true_genesis.hash(),
                Some((checkpoint_hash, stable_hash)) => {
                    *data_man.cur_consensus_era_genesis_hash.write() =
                        checkpoint_hash;
                    *data_man.cur_consensus_era_stable_hash.write() =
                        stable_hash;
                    checkpoint_hash
                }
            };

        debug!(
            "BlockDataManager::new() cur_era_genesis_hash: {:?}",
            &cur_era_genesis_hash
        );

        if cur_era_genesis_hash == data_man.true_genesis.hash() {
            let genesis_exec_ctx = EpochExecutionContext {
                start_block_number: 0,
            };
            let genesis_local_info = LocalBlockInfo::new(
                BlockStatus::Valid,
                0,
                data_man.get_instance_id(),
            );
            let genesis_commitment = EpochExecutionCommitment {
                state_root_with_aux_info: data_man.true_genesis_state_root(),
                receipts_root: *data_man
                    .true_genesis
                    .block_header
                    .deferred_receipts_root(),
                logs_bloom_hash: *data_man
                    .true_genesis
                    .block_header
                    .deferred_logs_bloom_hash(),
            };

            let mut batch = EpochDbBatch::new();
            data_man
                .db_manager
                .batch_insert_block_header(&mut batch, &data_man.true_genesis.block_header);
            data_man
                .db_manager
                .batch_insert_block_body(&mut batch, &data_man.true_genesis);
            if data_man.config.persist_tx_index {
                for (index, tx) in
                    data_man.true_genesis.transactions.iter().enumerate()
                {
                    data_man.db_manager.batch_insert_transaction_index(
                        &mut batch,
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
            }
            data_man.db_manager.batch_insert_execution_context(
                &mut batch,
                &cur_era_genesis_hash,
                &genesis_exec_ctx,
            );
            data_man.db_manager.batch_insert_local_block_info(
                &mut batch,
                &cur_era_genesis_hash,
                &genesis_local_info,
            );
            data_man.db_manager.batch_insert_epoch_execution_commitment(
                &mut batch,
                &cur_era_genesis_hash,
                &genesis_commitment,
            );
            data_man.db_manager.try_flush_epoch_batch(batch)?;

            // Populate in-memory caches only after the DB writes succeed.
            data_man.insert_block(
                data_man.true_genesis.clone(),
                false, /* already persisted via try_flush_epoch_batch */
            );
            if !data_man.config.persist_tx_index {
                for (index, tx) in
                    data_man.true_genesis.transactions.iter().enumerate()
                {
                    data_man.insert_transaction_index(
                        &tx.hash,
                        &TransactionIndex {
                            block_hash: cur_era_genesis_hash,
                            real_index: index,
                            is_phantom: false,
                            rpc_index: Some(index),
                        },
                    );
                }
            }
            data_man.insert_epoch_execution_context(
                cur_era_genesis_hash,
                genesis_exec_ctx,
                false,
            );
            data_man
                .epoch_execution_commitments
                .write()
                .insert(cur_era_genesis_hash, genesis_commitment);
        } else {
            // Recover ExecutionContext for cur_era_genesis from db
            let exec_ctx = data_man
                .db_manager
                .try_execution_context_from_db(&cur_era_genesis_hash)?
                .ok_or_else(|| {
                    format!(
                        "missing ExecutionContext for cur_era_genesis {:?}",
                        cur_era_genesis_hash
                    )
                })?;
            data_man.insert_epoch_execution_context(
                cur_era_genesis_hash,
                exec_ctx,
                false, /* Not persistent because it's already in db */
            );
            // for other era genesis, we need to change the instance_id
            if let Some(mut local_block_info) = data_man
                .db_manager
                .try_local_block_info_from_db(&cur_era_genesis_hash)?
            {
                local_block_info.instance_id = data_man.get_instance_id();
                data_man.db_manager.try_insert_local_block_info_to_db(
                    &cur_era_genesis_hash,
                    &local_block_info,
                )?;
            }
            // The commitments of cur_era_genesis will be recovered in
            // `construct_pivot_state` with other epochs
        }

        Ok(data_man)
    }

    pub fn get_instance_id(&self) -> u64 { *self.instance_id.lock() }

    pub fn initialize_instance_id(&self) {
        self.try_initialize_instance_id()
            .expect("Failed to initialize instance_id");
    }

    pub fn try_initialize_instance_id(&self) -> Result<(), String> {
        let mut my_instance_id = self.instance_id.lock();
        if *my_instance_id == 0 {
            // load last instance id
            let instance_id = self.db_manager.try_instance_id_from_db()?;

            // set new instance id
            if let Some(instance_id) = instance_id {
                *my_instance_id = instance_id + 1;
            }
        } else {
            // This case will only happen when full node begins to sync block
            // bodies. And we should change the instance_id of genesis block to
            // current one.
            *my_instance_id += 1;
            let era_genesis_hash = self.get_cur_consensus_era_genesis_hash();
            if let Some(mut local_block_info) = self
                .db_manager
                .try_local_block_info_from_db(&era_genesis_hash)?
            {
                local_block_info.instance_id = *my_instance_id;
                self.db_manager.try_insert_local_block_info_to_db(
                    &era_genesis_hash,
                    &local_block_info,
                )?;
            }
        }

        // persist new instance id
        self.db_manager
            .try_insert_instance_id_to_db(*my_instance_id)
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
        self.cache_man.lock().note_used(CacheId::Block(hash));
        self.blocks.write().insert(hash, block);
    }

    pub fn insert_block_body_encoded(
        &self, hash: H256, block: Arc<Block>, encoded_body: Option<Vec<u8>>,
    ) {
        if let Some(bytes) = encoded_body {
            self.db_manager.insert_block_body_bytes_to_db(&hash, bytes);
        }
        self.cache_man.lock().note_used(CacheId::Block(hash));
        self.blocks.write().insert(hash, block);
    }

    /// remove block body in memory cache and db
    pub fn remove_block_body(&self, hash: &H256, remove_db: bool) {
        if remove_db {
            self.db_manager.remove_block_body_from_db(hash);
        }
        self.blocks.write().remove(hash);
    }

    /// Check whether a block body exists in memory cache, RocksDB/SQLite, or
    /// static files without loading or decoding the header.
    pub fn has_block_body(&self, hash: &H256) -> bool {
        self.blocks.read().contains_key(hash)
            || self.db_manager.has_block_body_in_db(hash)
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
        self.block_traces.write().remove(hash);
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
        self.insert(
            hash,
            header,
            &self.block_headers,
            |_, value| {
                self.db_manager.insert_block_header_to_db(value.as_ref())
            },
            Some(CacheId::BlockHeader(hash)),
            persistent,
        )
    }

    /// remove block header in memory cache and db
    pub fn remove_block_header(&self, hash: &H256, remove_db: bool) {
        if remove_db {
            self.db_manager.remove_block_header_from_db(hash);
        }
        self.block_headers.write().remove(hash);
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
        self.block_receipts.write().remove(hash);
        self.block_rewards.write().remove(hash);
        if remove_db {
            self.db_manager.remove_block_execution_result_from_db(hash);
            self.db_manager.remove_block_reward_result_from_db(hash);
        }
    }

    pub fn transaction_index_by_hash(
        &self, hash: &H256, update_cache: bool,
    ) -> Option<TransactionIndex> {
        if self.config.persist_tx_index {
            self.get(
                hash,
                &self.transaction_indices,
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
            // transaction_indices will not be updated if it's not inserted
            // before
            self.transaction_indices
                .write()
                .entry(*hash)
                .and_modify(|v| {
                    *v = tx_index.clone();
                    self.cache_man
                        .lock()
                        .note_used(CacheId::TransactionAddress(*hash));
                });
            self.db_manager
                .insert_transaction_index_to_db(hash, tx_index);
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
            self.get(
                &block_number,
                &self.hash_by_block_number,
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
            self.transaction_indices
                .write()
                .entry(*hash)
                .and_modify(|v| {
                    *v = tx_index.clone();
                    self.cache_man
                        .lock()
                        .note_used(CacheId::TransactionAddress(*hash));
                });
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
            self.hash_by_block_number
                .write()
                .entry(block_number)
                .and_modify(|v| {
                    *v = block_hash.clone();
                    self.cache_man
                        .lock()
                        .note_used(CacheId::HashByBlockNumber(block_number));
                });
            self.db_manager
                .insert_hash_by_block_number_to_db(block_number, block_hash);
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
            self.hash_by_block_number
                .write()
                .entry(block_number)
                .and_modify(|v| {
                    *v = block_hash.clone();
                    self.cache_man
                        .lock()
                        .note_used(CacheId::HashByBlockNumber(block_number));
                });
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
        self.local_block_info.write().remove(hash);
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
        self.blamed_header_verified_roots.write().remove(&height);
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

    pub fn insert_deferred_terminals_to_db(&self, terminals: Vec<H256>) {
        self.db_manager.insert_deferred_terminals_to_db(&terminals)
    }

    pub fn has_legacy_deferred_terminals_key(&self) -> bool {
        self.db_manager.has_legacy_deferred_terminals_key()
    }

    pub fn apply_deferred_terminal_delta_to_db(
        &self, adds: &[H256], removes: &[H256], clear_legacy_key: bool,
    ) {
        self.db_manager
            .apply_deferred_terminal_delta_to_db(adds, removes, clear_legacy_key)
    }

    pub fn remove_deferred_terminal_from_db(&self, hash: &H256) {
        self.db_manager.remove_deferred_terminal_from_db(hash)
    }

    pub fn deferred_terminals_from_db(&self) -> Option<Vec<H256>> {
        self.db_manager.deferred_terminals_from_db()
    }

    pub fn remove_deferred_terminals_from_db(&self) {
        self.db_manager.remove_deferred_terminals_from_db()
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
        self.db_manager
            .remove_deferred_terminal_from_db(&block_hash);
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
        }
    }

    fn block_cache_gc(&self) {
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
        });

        block_headers.shrink_to_fit();
        blocks.shrink_to_fit();
        executed_results.shrink_to_fit();
        reward_results.shrink_to_fit();
        block_traces.shrink_to_fit();
        tx_indices.shrink_to_fit();
        compact_blocks.shrink_to_fit();
        local_block_info.shrink_to_fit();
    }

    pub fn cache_gc(&self) { self.block_cache_gc(); }

    pub fn set_cur_consensus_era_genesis_hash(
        &self, cur_era_hash: &H256, next_era_hash: &H256,
    ) {
        self.db_manager
            .insert_checkpoint_hashes_to_db(cur_era_hash, next_era_hash);

        let mut era_hash = self.cur_consensus_era_genesis_hash.write();
        let mut stable_hash = self.cur_consensus_era_stable_hash.write();
        *era_hash = cur_era_hash.clone();
        *stable_hash = next_era_hash.clone();
    }

    pub fn get_cur_consensus_era_genesis_hash(&self) -> H256 {
        self.cur_consensus_era_genesis_hash.read().clone()
    }

    pub fn get_cur_consensus_era_stable_hash(&self) -> H256 {
        self.cur_consensus_era_stable_hash.read().clone()
    }

    pub fn has_any_non_genesis_bootstrap_state(&self) -> Result<bool, String> {
        self.db_manager
            .has_any_non_genesis_bootstrap_state(&self.true_genesis)
    }

    pub fn has_incomplete_checkpoint_bootstrap(&self) -> Result<bool, String> {
        self.db_manager
            .try_checkpoint_sync_in_progress_from_db()
            .map(|v| v.is_some())
    }

    /// Recover a database left with a durable checkpoint-bootstrap in-progress
    /// journal (e.g. after a crash on non-transactional SQLite storage).
    ///
    /// Returns `Ok(true)` if partial keys were cleaned up, or `Ok(false)` if
    /// no recovery was needed (or only a stale marker remained after commit).
    pub fn recover_incomplete_checkpoint_bootstrap(
        &self,
    ) -> Result<bool, String> {
        let true_genesis_hash = self.true_genesis.hash();
        let Some((filtered_boundary, era_opt)) = self
            .db_manager
            .recover_incomplete_checkpoint_bootstrap_exclusive(
                true_genesis_hash,
                |raw| {
                    let journal: CheckpointBootstrapJournal =
                        serde_json::from_slice(raw).map_err(|e| {
                            format!(
                                "failed to decode checkpoint bootstrap journal: {}",
                                e
                            )
                        })?;
                    if let Some(ref raw_gc) = journal.prev_gc_progress {
                        <u64 as cfx_internal_common::DatabaseDecodable>::db_decode(raw_gc)
                            .map_err(|e| {
                                format!(
                                    "invalid prev_gc_progress in checkpoint bootstrap journal: {:?}",
                                    e
                                )
                            })?;
                    }
                    if let Some(ref raw_meta_gc) =
                        journal.prev_metadata_gc_progress
                    {
                        <u64 as cfx_internal_common::DatabaseDecodable>::db_decode(raw_meta_gc)
                            .map_err(|e| {
                                format!(
                                    "invalid prev_metadata_gc_progress in checkpoint bootstrap journal: {:?}",
                                    e
                                )
                            })?;
                    }
                    if journal.era_pivot_hash == true_genesis_hash
                        || journal.era_pivot_hash == H256::zero()
                    {
                        return Err(
                            "invalid checkpoint bootstrap journal: era_pivot_hash must not be true genesis or zero"
                                .to_string(),
                        );
                    }
                    if journal.epochs.is_empty()
                        || journal.epochs.len() > 100_000
                    {
                        return Err(
                            "invalid checkpoint bootstrap journal: epochs length out of bounds"
                                .to_string(),
                        );
                    }
                    let first_epoch = journal.epochs[0];
                    if first_epoch == 0 {
                        return Err(
                            "invalid checkpoint bootstrap journal: epoch 0 is not allowed"
                                .to_string(),
                        );
                    }
                    for (offset, &epoch) in journal.epochs.iter().enumerate() {
                        let expected = first_epoch.checked_add(offset as u64).ok_or_else(|| {
                            "invalid checkpoint bootstrap journal: epoch range overflow"
                                .to_string()
                        })?;
                        if epoch != expected {
                            return Err(format!(
                                "invalid checkpoint bootstrap journal: epochs must be strictly contiguous (expected {}, got {})",
                                expected, epoch
                            ));
                        }
                    }
                    if journal.boundary_hashes.len() > 100_000 {
                        return Err(
                            "invalid checkpoint bootstrap journal: too many boundary hashes"
                                .to_string(),
                        );
                    }
                    let mut seen_boundary =
                        HashSet::with_capacity(journal.boundary_hashes.len());
                    for hash in &journal.boundary_hashes {
                        if *hash == true_genesis_hash || *hash == H256::zero() {
                            return Err(
                                "invalid checkpoint bootstrap journal: boundary_hashes contains true genesis or zero"
                                    .to_string(),
                            );
                        }
                        if !seen_boundary.insert(*hash) {
                            return Err(format!(
                                "invalid checkpoint bootstrap journal: duplicate boundary hash {:?}",
                                hash
                            ));
                        }
                    }
                    Ok((
                        journal.era_pivot_hash,
                        journal.boundary_hashes,
                        journal.epochs,
                        journal.prev_gc_progress,
                        journal.prev_metadata_gc_progress,
                    ))
                },
            )?
        else {
            return Ok(false);
        };

        {
            let mut headers = self.block_headers.write();
            let mut local_infos = self.local_block_info.write();
            for hash in &filtered_boundary {
                headers.remove(hash);
                local_infos.remove(hash);
            }
            if let Some(era_hash) = era_opt {
                headers.remove(&era_hash);
                local_infos.remove(&era_hash);
                self.epoch_execution_contexts.write().remove(&era_hash);
                let mut cur_era = self.cur_consensus_era_genesis_hash.write();
                let mut cur_stable = self.cur_consensus_era_stable_hash.write();
                if *cur_era == era_hash {
                    *cur_era = true_genesis_hash;
                }
                if *cur_stable == era_hash {
                    *cur_stable = true_genesis_hash;
                }
            }
        }
        *self.checkpoint_bootstrap_range.write() = None;
        {
            let next_to_process =
                self.db_manager.try_gc_progress_from_db()?.unwrap_or(0);
            let meta_from_db =
                self.db_manager.try_metadata_gc_progress_from_db()?;
            let mut gc_progress = self.gc_progress.lock();
            gc_progress.next_to_process = next_to_process;
            gc_progress.next_metadata_prune_epoch = meta_from_db.unwrap_or(1);
            gc_progress.metadata_gc_progress_persisted = meta_from_db.is_some();
        }
        Ok(true)
    }

    /// Persist a validated checkpoint bootstrap and update in-memory caches
    /// only after the DB commit succeeds.
    ///
    /// On RocksDB, all column-family writes commit atomically in a single
    /// WAL-enabled `WriteBatch`. On SQLite, each table lives in a separate
    /// database file (not cross-table atomic in SQLite); crash-recovery
    /// atomicity is provided by the `checkpoint_sync_in_progress` rollback
    /// journal, exclusive `bootstrap_write_lock`, ordered per-table commits
    /// with `Misc` last (clearing the marker in the same `Misc` transaction),
    /// and startup recovery before any state is read.
    pub fn commit_checkpoint_bootstrap(
        &self, boundary_headers: &[(H256, BlockHeader, LocalBlockInfo)],
        era_pivot_hash: H256, cur_era_stable_hash: H256,
        era_genesis_header: BlockHeader, era_local_info: LocalBlockInfo,
        era_exec_ctx: EpochExecutionContext,
        executed_epoch_sets: &BTreeMap<u64, Vec<H256>>,
    ) -> Result<(), String> {
        let computed_era_hash = era_genesis_header.hash();
        if era_pivot_hash != computed_era_hash {
            return Err(format!(
                "refusing checkpoint bootstrap: era_pivot_hash {:?} does not match era_genesis_header hash {:?}",
                era_pivot_hash, computed_era_hash
            ));
        }
        for (hash, header, _) in boundary_headers {
            let computed_hash = header.hash();
            if *hash != computed_hash {
                return Err(format!(
                    "refusing checkpoint bootstrap: boundary header key {:?} does not match header hash {:?}",
                    hash, computed_hash
                ));
            }
        }

        let era_epoch = era_genesis_header.height();
        if era_epoch == 0 {
            return Err(
                "refusing checkpoint bootstrap: era_genesis_header height must be > 0"
                    .into(),
            );
        }
        if executed_epoch_sets.is_empty() {
            return Err(
                "refusing checkpoint bootstrap: executed_epoch_sets must not be empty"
                    .into(),
            );
        }
        let true_genesis_hash = self.true_genesis.hash();
        let mut supplied_headers =
            HashSet::with_capacity(boundary_headers.len() + 2);
        supplied_headers.insert(true_genesis_hash);
        supplied_headers.insert(era_pivot_hash);
        for (hash, _, _) in boundary_headers {
            supplied_headers.insert(*hash);
        }

        let first_imported_epoch = executed_epoch_sets
            .keys()
            .next()
            .copied()
            .expect("validated non-empty executed_epoch_sets");
        for (&epoch, hashes) in executed_epoch_sets {
            if epoch == 0 || epoch > era_epoch {
                return Err(format!(
                    "refusing checkpoint bootstrap: executed epoch {} is outside valid range 1..={}",
                    epoch, era_epoch
                ));
            }
            if hashes.is_empty() {
                return Err(format!(
                    "refusing checkpoint bootstrap: executed epoch {} has empty block hash list",
                    epoch
                ));
            }
            for hash in hashes {
                if !supplied_headers.contains(hash) {
                    return Err(format!(
                        "refusing checkpoint bootstrap: executed epoch {} references block {:?} without a supplied header",
                        epoch, hash
                    ));
                }
            }
        }
        if executed_epoch_sets.len() as u64
            != era_epoch - first_imported_epoch + 1
            || !executed_epoch_sets.contains_key(&era_epoch)
        {
            return Err(format!(
                "refusing checkpoint bootstrap: executed_epoch_sets must be contiguous over {}..={} (got {} epochs)",
                first_imported_epoch,
                era_epoch,
                executed_epoch_sets.len()
            ));
        }
        if executed_epoch_sets
            .get(&era_epoch)
            .and_then(|hashes| hashes.last())
            != Some(&era_pivot_hash)
        {
            return Err(format!(
                "refusing checkpoint bootstrap: executed_epoch_sets for era epoch {} must end with era_pivot_hash {:?}",
                era_epoch, era_pivot_hash
            ));
        }

        let mut batch = EpochDbBatch::new();
        let mut boundary_hashes = Vec::with_capacity(boundary_headers.len());

        for (hash, header, local_info) in boundary_headers {
            if *hash == true_genesis_hash {
                continue;
            }
            boundary_hashes.push(*hash);
            self.db_manager.batch_insert_block_header(&mut batch, header);
            self.db_manager
                .batch_insert_local_block_info(&mut batch, hash, local_info);
        }

        self.db_manager
            .batch_insert_block_header(&mut batch, &era_genesis_header);
        self.db_manager.batch_insert_local_block_info(
            &mut batch,
            &era_pivot_hash,
            &era_local_info,
        );
        self.db_manager.batch_insert_execution_context(
            &mut batch,
            &era_pivot_hash,
            &era_exec_ctx,
        );
        for (epoch, hashes) in executed_epoch_sets {
            self.db_manager.batch_insert_executed_epoch_set_hashes(
                &mut batch, *epoch, hashes,
            );
        }
        let first_imported_epoch = executed_epoch_sets
            .keys()
            .next()
            .copied()
            .expect("validated non-empty executed_epoch_sets");
        self.db_manager.batch_insert_checkpoint_hashes(
            &mut batch,
            &era_pivot_hash,
            &cur_era_stable_hash,
        );
        self.db_manager
            .batch_insert_gc_progress(&mut batch, first_imported_epoch);
        self.db_manager.batch_insert_metadata_gc_progress(
            &mut batch,
            first_imported_epoch,
        );
        self.db_manager.batch_insert_checkpoint_bootstrap_range(
            &mut batch,
            first_imported_epoch,
            era_epoch,
        );

        let has_atomic = self.db_manager.has_atomic_batch();
        if has_atomic {
            // Re-include true genesis records and local instance ID inside the
            // same WAL-enabled durable RocksDB batch so a crash after commit
            // cannot lose initial WAL-disabled genesis writes.
            let instance_id = self.get_instance_id();
            self.db_manager
                .batch_insert_block_header(&mut batch, &self.true_genesis.block_header);
            self.db_manager
                .batch_insert_block_body(&mut batch, &self.true_genesis);
            if self.config.persist_tx_index {
                for (index, tx) in
                    self.true_genesis.transactions.iter().enumerate()
                {
                    self.db_manager.batch_insert_transaction_index(
                        &mut batch,
                        &tx.hash,
                        &TransactionIndex {
                            block_hash: true_genesis_hash,
                            real_index: index,
                            is_phantom: false,
                            rpc_index: Some(index),
                        },
                    );
                }
            }
            self.db_manager.batch_insert_execution_context(
                &mut batch,
                &true_genesis_hash,
                &EpochExecutionContext {
                    start_block_number: 0,
                },
            );
            self.db_manager.batch_insert_local_block_info(
                &mut batch,
                &true_genesis_hash,
                &LocalBlockInfo::new(BlockStatus::Valid, 0, instance_id),
            );
            self.db_manager.batch_insert_epoch_execution_commitment(
                &mut batch,
                &true_genesis_hash,
                &EpochExecutionCommitment {
                    state_root_with_aux_info: self.true_genesis_state_root(),
                    receipts_root: *self
                        .true_genesis
                        .block_header
                        .deferred_receipts_root(),
                    logs_bloom_hash: *self
                        .true_genesis
                        .block_header
                        .deferred_logs_bloom_hash(),
                },
            );
            self.db_manager
                .batch_insert_instance_id(&mut batch, instance_id);
        }

        let executed_hashes: HashSet<H256> = executed_epoch_sets
            .values()
            .flat_map(|hs| hs.iter().copied())
            .collect();
        let mut extra_boundary_hashes: Vec<H256> = boundary_hashes
            .iter()
            .copied()
            .filter(|h| {
                *h != true_genesis_hash
                    && *h != era_pivot_hash
                    && !executed_hashes.contains(h)
            })
            .collect();
        extra_boundary_hashes.sort_unstable();
        extra_boundary_hashes.dedup();
        if !extra_boundary_hashes.is_empty() {
            self.db_manager.batch_insert_checkpoint_bootstrap_extra_hashes(
                &mut batch,
                &extra_boundary_hashes,
            );
        }

        let epochs: Vec<u64> = executed_epoch_sets.keys().copied().collect();
        let boundary_for_journal = boundary_hashes.clone();
        let epochs_for_journal = epochs.clone();
        let build_journal = (!has_atomic).then(move || {
            move |prev_gc_progress: Option<Vec<u8>>,
                  prev_metadata_gc_progress: Option<Vec<u8>>| {
                let journal = CheckpointBootstrapJournal {
                    era_pivot_hash,
                    boundary_hashes: boundary_for_journal,
                    epochs: epochs_for_journal,
                    prev_gc_progress,
                    prev_metadata_gc_progress,
                };
                serde_json::to_vec(&journal).map_err(|e| {
                    format!("failed to encode checkpoint bootstrap journal: {}", e)
                })
            }
        });

        self.db_manager.commit_checkpoint_bootstrap_exclusive(
            &self.true_genesis,
            &boundary_hashes,
            era_pivot_hash,
            &epochs,
            batch,
            build_journal,
        )?;

        // Only populate in-memory caches after the durable DB commit succeeds.
        for (hash, header, local_info) in boundary_headers {
            if *hash == true_genesis_hash {
                continue;
            }
            self.insert_block_header(*hash, Arc::new(header.clone()), false);
            self.local_block_info
                .write()
                .insert(*hash, local_info.clone());
            self.cache_man
                .lock()
                .note_used(CacheId::LocalBlockInfo(*hash));
        }
        self.insert_block_header(
            era_pivot_hash,
            Arc::new(era_genesis_header),
            false,
        );
        self.local_block_info
            .write()
            .insert(era_pivot_hash, era_local_info);
        self.cache_man
            .lock()
            .note_used(CacheId::LocalBlockInfo(era_pivot_hash));
        self.epoch_execution_contexts
            .write()
            .insert(era_pivot_hash, era_exec_ctx);

        let mut era_hash = self.cur_consensus_era_genesis_hash.write();
        let mut stable_hash = self.cur_consensus_era_stable_hash.write();
        *era_hash = era_pivot_hash;
        *stable_hash = cur_era_stable_hash;
        drop(stable_hash);
        drop(era_hash);
        {
            let mut gc_progress = self.gc_progress.lock();
            gc_progress.next_to_process = first_imported_epoch;
            gc_progress.next_metadata_prune_epoch = first_imported_epoch;
            gc_progress.metadata_gc_progress_persisted = true;
        }
        *self.checkpoint_bootstrap_range.write() =
            Some((first_imported_epoch, era_epoch));
        Ok(())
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
        self.db_manager
            .batch_insert_epoch_execution_commitment(batch, &block_hash, &commitment);
        self.epoch_execution_commitments
            .write()
            .insert(block_hash, commitment);
    }

    pub fn flush_epoch_db_batch(&self, batch: EpochDbBatch) {
        self.db_manager.flush_epoch_batch(batch);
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
        let era_genesis = *self.cur_consensus_era_genesis_hash.read();
        let mut epochs_reverse_order = vec![];
        while count > 0 {
            if block == NULL_EPOCH {
                break;
            }
            debug!("getting parent for block {:?}", block);
            let Some(header) = self.block_header_by_hash(&block) else {
                warn!(
                    "get_parent_epochs_for stopped early at missing header {:?}",
                    block
                );
                block = NULL_EPOCH;
                break;
            };
            epochs_reverse_order.push(block);
            if block == era_genesis {
                block = NULL_EPOCH;
                break;
            }
            block = *header.parent_hash();
            if block == NULL_EPOCH || block == era_genesis {
                break;
            }
            count -= 1;
        }

        debug!("get_parent_epochs stopped at block {:?}", block);
        epochs_reverse_order.reverse();
        (block, epochs_reverse_order)
    }

    pub fn gc_next_to_process(&self) -> u64 {
        self.gc_progress.lock().next_to_process
    }

    pub fn checkpoint_bootstrap_range(&self) -> Option<(u64, u64)> {
        *self.checkpoint_bootstrap_range.read()
    }

    fn is_before_checkpoint_bootstrap(&self, epoch_number: u64) -> bool {
        self.checkpoint_bootstrap_range
            .read()
            .is_some_and(|(boot_start, _)| epoch_number < boot_start)
    }

    /// Return all epoch block hashes for GC/pruning. For epochs imported by
    /// checkpoint bootstrap (which store executed sets without skipped sets),
    /// fall back to `executed_epoch_set_hashes_from_db` without treating
    /// missing skipped sets as empty for normal epochs.
    fn epoch_set_hashes_for_gc(&self, epoch_number: u64) -> EpochSetGcLookup {
        if epoch_number == 0 {
            return EpochSetGcLookup::Complete(vec![self.true_genesis.hash()]);
        }
        let in_bootstrap_range = self
            .checkpoint_bootstrap_range
            .read()
            .is_some_and(|(boot_start, boot_end)| {
                epoch_number >= boot_start && epoch_number <= boot_end
            });
        match (
            self.db_manager
                .executed_epoch_set_hashes_from_db(epoch_number),
            self.db_manager
                .skipped_epoch_set_hashes_from_db(epoch_number),
        ) {
            (Some(exec), Some(mut skip)) => {
                skip.extend(exec);
                EpochSetGcLookup::Complete(skip)
            }
            (Some(exec), None) if in_bootstrap_range => {
                EpochSetGcLookup::Complete(exec)
            }
            (Some(_), None) | (None, Some(_)) => EpochSetGcLookup::Incomplete,
            (None, None) => EpochSetGcLookup::Absent,
        }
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

    fn checkpoint_bootstrap_data_floor(&self) -> u64 {
        self.checkpoint_bootstrap_range
            .read()
            .map(|(_, era_epoch)| era_epoch.saturating_add(1))
            .unwrap_or(0)
    }

    fn gc_boundary_for_retention(&self) -> u64 {
        let gc = self.gc_progress.lock();
        gc.gc_end.max(gc.next_to_process)
    }

    pub fn earliest_epoch_with_block_body(&self) -> u64 {
        let floor = self.checkpoint_bootstrap_data_floor();
        match self.config.additional_maintained_block_body_epoch_count {
            Some(defer) => self
                .gc_boundary_for_retention()
                .saturating_sub(defer as u64)
                .max(floor),
            None => floor,
        }
    }

    pub fn earliest_epoch_with_execution_result(&self) -> u64 {
        let floor = self.checkpoint_bootstrap_data_floor();
        match self
            .config
            .additional_maintained_execution_result_epoch_count
        {
            Some(defer) => self
                .gc_boundary_for_retention()
                .saturating_sub(defer as u64)
                .max(floor),
            None => floor,
        }
    }

    pub fn earliest_epoch_with_trace(&self) -> u64 {
        let floor = self.checkpoint_bootstrap_data_floor();
        match self.config.additional_maintained_trace_epoch_count {
            Some(defer) => self
                .gc_boundary_for_retention()
                .saturating_sub(defer as u64)
                .max(floor),
            None => floor,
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
        drop(gc_progress);

        let era_len = self.config.static_files_era_epoch_count;
        if self.db_manager.static_files().is_some()
            && era_len > 0
            && new_checkpoint_height >= 2 * era_len
        {
            let target_era = (new_checkpoint_height / era_len).saturating_sub(2);
            self.freeze_completed_eras_up_to(target_era);
        }
    }

    /// Freeze immutable era data in `[start_epoch, end_epoch)` into cold
    /// `StaticFiles` segments and optionally prune those entries from the hot DB.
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

        let mut headers = Vec::new();
        let mut bodies = Vec::new();
        let mut receipts = Vec::new();
        let mut traces = Vec::new();
        let mut tx_indices = Vec::new();
        let mut block_hashes = Vec::new();
        let mut tx_hashes = Vec::new();

        for ep in start_epoch..end_epoch {
            let EpochSetGcLookup::Complete(hashes) =
                self.epoch_set_hashes_for_gc(ep)
            else {
                continue;
            };
            for hash in hashes {
                block_hashes.push(hash);
                if let Some(raw) = self.db_manager.raw_block_header_from_db(&hash) {
                    headers.push((hash.0, raw.to_vec()));
                }
                if let Some(raw) = self.db_manager.raw_block_body_from_db(&hash) {
                    if let Ok(txs) = Block::decode_body_with_tx_public(&rlp::Rlp::new(&raw)) {
                        for tx in txs {
                            let tx_hash = tx.hash();
                            if let Some(tx_raw) =
                                self.db_manager.raw_transaction_index_from_db(&tx_hash)
                            {
                                tx_indices.push((tx_hash.0, tx_raw.to_vec()));
                                tx_hashes.push(tx_hash);
                            }
                        }
                    }
                    bodies.push((hash.0, raw.to_vec()));
                }
                if let Some(raw) =
                    self.db_manager.raw_block_execution_result_from_db(&hash)
                {
                    receipts.push((hash.0, raw.to_vec()));
                }
                if let Some(raw) = self.db_manager.raw_block_traces_from_db(&hash) {
                    traces.push((hash.0, raw.to_vec()));
                }
            }
        }

        let stats = self.db_manager.with_mutation_lock(
            || -> std::io::Result<FreezeStats> {
                let stats = FreezeStats {
                    era_id,
                    headers: store.write_era_segment(
                        StaticFileKind::Headers,
                        era_id,
                        headers,
                    )?,
                    bodies: store.write_era_segment(
                        StaticFileKind::Bodies,
                        era_id,
                        bodies,
                    )?,
                    receipts: store.write_era_segment(
                        StaticFileKind::Receipts,
                        era_id,
                        receipts,
                    )?,
                    traces: store.write_era_segment(
                        StaticFileKind::Traces,
                        era_id,
                        traces,
                    )?,
                    tx_indices: store.write_era_segment(
                        StaticFileKind::TxIndices,
                        era_id,
                        tx_indices,
                    )?,
                };
                store.mark_era_frozen(era_id)?;
                Ok(stats)
            },
        )?;

        if prune_hot_db {
            // Remove tx indices before block bodies, matching `gc_base_epoch`.
            for tx_hash in tx_hashes {
                self.db_manager.remove_transaction_index_from_db(&tx_hash);
            }
            for hash in block_hashes {
                self.db_manager.remove_block_body_from_db(&hash);
                self.db_manager.remove_block_execution_result_from_db(&hash);
                self.db_manager.remove_block_trace_from_db(&hash);
                self.db_manager.remove_block_header_from_db(&hash);
            }
        }

        Ok(stats)
    }

    fn freeze_completed_eras_up_to(&self, target_era: u64) {
        let Some(store) = self.db_manager.static_files() else {
            return;
        };
        let era_len = self.config.static_files_era_epoch_count;
        if era_len == 0 {
            return;
        }
        let bootstrap_first_epoch = self
            .checkpoint_bootstrap_range()
            .map(|(first, _)| first)
            .unwrap_or(0);
        let bootstrap_start_era = bootstrap_first_epoch / era_len;
        let next_era = store.next_era_to_freeze().max(bootstrap_start_era);
        if next_era > target_era {
            return;
        }
        if self
            .freeze_in_progress
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let mut froze_any = false;
        for era_id in next_era..=target_era {
            let start_epoch = (era_id * era_len).max(bootstrap_first_epoch);
            let end_epoch = (era_id + 1) * era_len;
            match self.freeze_epoch_range(era_id, start_epoch, end_epoch, true) {
                Ok(stats) => {
                    froze_any = true;
                    info!("Frozen era {} into static files: {:?}", era_id, stats);
                }
                Err(e) => {
                    error!("Failed to freeze era {} into static files: {:?}", era_id, e);
                    break;
                }
            }
        }
        if froze_any {
            self.db_manager.compact_pruned_tables();
        }
        self.freeze_in_progress.store(false, Ordering::Release);
    }

    pub fn database_gc(&self, best_epoch: u64) {
        let maybe_range = self.gc_progress.lock().get_gc_base_range(best_epoch);
        debug!("Start database GC, range={:?}", maybe_range);
        let gc_end = if let Some((start, end)) = maybe_range {
            for base_epoch in start..end {
                self.gc_base_epoch(base_epoch);
            }
            let mut gc_progress = self.gc_progress.lock();
            gc_progress.last_consensus_best_epoch = best_epoch;
            gc_progress.next_to_process = end;
            // Persist the initial metadata GC cursor before advancing base GC
            // so a restart during the first eligible metadata pass never skips
            // unfinished epochs via the migration fallback.
            if !gc_progress.metadata_gc_progress_persisted {
                let initial_meta = gc_progress.next_metadata_prune_epoch;
                self.db_manager
                    .insert_metadata_gc_progress_to_db(initial_meta);
                gc_progress.metadata_gc_progress_persisted = true;
            }
            self.db_manager.insert_gc_progress_to_db(end);
            debug!("Database GC progress: {:?}", gc_progress);
            drop(gc_progress);

            let era_len = self.config.static_files_era_epoch_count;
            if era_len > 0 && end / era_len > start / era_len {
                self.db_manager.compact_pruned_tables();
            }
            end
        } else {
            self.gc_progress.lock().next_to_process
        };
        // Revisit old-era metadata candidates whenever `database_gc` runs so
        // epochs previously protected for difficulty history are pruned once
        // `cur_era_genesis` advances.
        self.gc_old_era_metadata_up_to(gc_end);
    }

    /// Garbage collect different types of data in the corresponding epoch based
    /// on `base_epoch` and the `additional_maintained*` parameters of these
    /// data types.
    fn gc_base_epoch(&self, base_epoch: u64) {
        // We must GC tx index before block body, otherwise we may be unable to
        // get the transactions in this epoch.

        let gc_tx_index = || {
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
            if self.is_before_checkpoint_bootstrap(epoch_to_remove) {
                return;
            }
            let epoch_blocks =
                match self.epoch_set_hashes_for_gc(epoch_to_remove) {
                    EpochSetGcLookup::Absent | EpochSetGcLookup::Incomplete => {
                        warn!(
                            "GC epoch set is missing! epoch_to_remove: {}",
                            epoch_to_remove
                        );
                        return;
                    }
                    EpochSetGcLookup::Complete(epoch_blocks) => epoch_blocks,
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
                    self.db_manager.remove_transaction_index_from_db(&tx);
                }
            }
        };

        gc_tx_index();

        self.gc_epoch_with_defer(
            base_epoch,
            self.config.additional_maintained_block_body_epoch_count,
            |h| self.remove_block_body(h, true /* remove_db */),
        );
        self.gc_epoch_with_defer(
            base_epoch,
            self.config
                .additional_maintained_execution_result_epoch_count,
            |h| self.remove_block_result(h, true /* remove_db */),
        );
        self.gc_epoch_with_defer(
            base_epoch,
            self.config.additional_maintained_reward_epoch_count,
            |h| self.db_manager.remove_block_reward_result_from_db(h),
        );
        self.gc_epoch_with_defer(
            base_epoch,
            self.config.additional_maintained_trace_epoch_count,
            |h| self.db_manager.remove_block_trace_from_db(h),
        );
    }

    fn gc_old_era_metadata_up_to(&self, gc_end: u64) {
        if !self.config.prune_old_era_metadata {
            return;
        }
        let era_len = self.config.static_files_era_epoch_count;
        let threshold = (2 * era_len)
            .max(self.config.min_difficulty_history_epoch_count);
        if era_len == 0 || gc_end <= threshold {
            return;
        }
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
        .flatten()
        .all(|defer| (defer as u64) <= threshold);

        let cur_era_genesis = self.get_cur_consensus_era_genesis_hash();
        let cur_era_stable = self.get_cur_consensus_era_stable_hash();
        let true_genesis = self.true_genesis.hash();

        let by_base_epoch = gc_end.saturating_sub(threshold);
        let eligible_end = if self.config.min_difficulty_history_epoch_count > 0
        {
            let Some(cur_era_height) = self
                .block_header_by_hash(&cur_era_genesis)
                .map(|hdr| hdr.height())
            else {
                return;
            };
            let by_cur_era_difficulty = cur_era_height
                .saturating_sub(self.config.min_difficulty_history_epoch_count);
            by_base_epoch.min(by_cur_era_difficulty)
        } else {
            by_base_epoch
        };

        let prune_start = self.gc_progress.lock().next_metadata_prune_epoch;
        if prune_start >= eligible_end {
            self.prune_checkpoint_bootstrap_extra_hashes(
                prune_start,
                true_genesis,
                cur_era_genesis,
                cur_era_stable,
            );
            return;
        }
        let effective_start = self
            .checkpoint_bootstrap_range()
            .map(|(first, _)| prune_start.max(first))
            .unwrap_or(prune_start);
        if effective_start >= eligible_end {
            let mut gc_progress = self.gc_progress.lock();
            gc_progress.next_metadata_prune_epoch = eligible_end;
            gc_progress.metadata_gc_progress_persisted = true;
            self.db_manager
                .insert_metadata_gc_progress_to_db(eligible_end);
            drop(gc_progress);
            self.prune_checkpoint_bootstrap_extra_hashes(
                eligible_end,
                true_genesis,
                cur_era_genesis,
                cur_era_stable,
            );
            return;
        }
        let batch_end = eligible_end.min(
            effective_start.saturating_add(MAX_METADATA_PRUNE_EPOCHS_PER_TICK),
        );
        let mut next_cursor = effective_start;
        let mut blocked_cursor: Option<u64> = None;
        for epoch_to_prune in effective_start..batch_end {
            if self.is_before_checkpoint_bootstrap(epoch_to_prune) {
                next_cursor = epoch_to_prune.saturating_add(1);
                continue;
            }
            let epoch_blocks = match self.epoch_set_hashes_for_gc(epoch_to_prune)
            {
                EpochSetGcLookup::Complete(hashes) => hashes,
                EpochSetGcLookup::Absent => {
                    next_cursor = epoch_to_prune.saturating_add(1);
                    continue;
                }
                EpochSetGcLookup::Incomplete => {
                    // Hold the cursor at the first partially written epoch so
                    // it is revisited once both executed and skipped sets are
                    // persisted.
                    break;
                }
            };
            let mut has_protected = false;
            let mut has_era_protected = false;
            for h in epoch_blocks {
                if h == true_genesis
                    || h == cur_era_genesis
                    || h == cur_era_stable
                {
                    has_protected = true;
                    if h != true_genesis {
                        has_era_protected = true;
                    }
                    continue;
                }
                self.remove_epoch_execution_context(&h);
                self.remove_epoch_execution_context_from_db(&h);
                self.remove_epoch_execution_commitment(&h);
                self.remove_epoch_execution_commitment_from_db(&h);
                self.remove_local_block_info(&h, true /* remove_db */);
                if self.config.prune_old_era_headers {
                    self.remove_block_header(&h, true /* remove_db */);
                }
            }
            if has_era_protected {
                blocked_cursor = blocked_cursor.or(Some(epoch_to_prune));
            }
            if !has_protected && safe_to_remove_epoch_set {
                self.db_manager
                    .remove_all_epoch_set_hashes_from_db(epoch_to_prune);
            }
            next_cursor = epoch_to_prune.saturating_add(1);
        }
        let next_cursor = blocked_cursor.unwrap_or(next_cursor);
        let final_cursor = if next_cursor > prune_start {
            let mut gc_progress = self.gc_progress.lock();
            gc_progress.next_metadata_prune_epoch = next_cursor;
            gc_progress.metadata_gc_progress_persisted = true;
            self.db_manager
                .insert_metadata_gc_progress_to_db(next_cursor);
            next_cursor
        } else {
            prune_start
        };
        self.prune_checkpoint_bootstrap_extra_hashes(
            final_cursor,
            true_genesis,
            cur_era_genesis,
            cur_era_stable,
        );
    }

    fn prune_checkpoint_bootstrap_extra_hashes(
        &self, cur_metadata_cursor: u64, true_genesis: H256,
        cur_era_genesis: H256, cur_era_stable: H256,
    ) {
        let Some((_, boot_end)) = self.checkpoint_bootstrap_range() else {
            return;
        };
        if cur_metadata_cursor <= boot_end {
            return;
        }
        let extra_hashes = match self
            .db_manager
            .checkpoint_bootstrap_extra_hashes_from_db()
        {
            Ok(Some(hashes)) => hashes,
            Ok(None) => return,
            Err(err) => {
                warn!(
                    "Failed to load checkpoint bootstrap extra boundary hashes during metadata GC: {}",
                    err
                );
                return;
            }
        };
        let chunk_end = extra_hashes.len().min(MAX_EXTRA_BOOTSTRAP_HASHES_PER_TICK);
        let mut to_delete = Vec::with_capacity(chunk_end);
        let mut remaining = Vec::with_capacity(
            extra_hashes.len().saturating_sub(chunk_end),
        );
        for h in &extra_hashes[..chunk_end] {
            if *h == true_genesis {
                continue;
            }
            if *h == cur_era_genesis || *h == cur_era_stable {
                remaining.push(*h);
                continue;
            }
            to_delete.push(*h);
        }
        remaining.extend_from_slice(&extra_hashes[chunk_end..]);
        if !to_delete.is_empty() {
            for h in &to_delete {
                self.remove_epoch_execution_context(h);
                self.remove_epoch_execution_commitment(h);
                self.remove_local_block_info(h, false /* remove_db */);
                if self.config.prune_old_era_headers {
                    self.remove_block_header(h, false /* remove_db */);
                }
            }
            self.db_manager.remove_pruned_block_metadata_batch(
                &to_delete,
                self.config.prune_old_era_headers,
            );
        }
        if remaining.is_empty() {
            self.db_manager
                .remove_checkpoint_bootstrap_extra_hashes_from_db();
        } else if remaining.len() < extra_hashes.len() {
            self.db_manager
                .insert_checkpoint_bootstrap_extra_hashes_to_db(&remaining);
        }
    }

    fn gc_epoch_with_defer<F>(
        &self, epoch_number: u64, maybe_defer_epochs: Option<usize>, gc_func: F,
    ) where F: Fn(&H256) -> () {
        if let Some(defer_epochs) = maybe_defer_epochs {
            if epoch_number > defer_epochs as u64 {
                let epoch_to_remove = epoch_number - defer_epochs as u64;
                if self.is_before_checkpoint_bootstrap(epoch_to_remove) {
                    return;
                }
                match self.epoch_set_hashes_for_gc(epoch_to_remove) {
                    EpochSetGcLookup::Absent | EpochSetGcLookup::Incomplete => {
                        warn!(
                            "GC epoch set is missing! epoch_to_remove: {}",
                            epoch_to_remove
                        )
                    }
                    EpochSetGcLookup::Complete(epoch_set) => {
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
    pub sqlite_db_path: Option<PathBuf>,
    pub legacy_sqlite_db_path: Option<PathBuf>,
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
    pub min_difficulty_history_epoch_count: u64,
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
            sqlite_db_path: None,
            legacy_sqlite_db_path: None,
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
            min_difficulty_history_epoch_count: 2
                * cfx_parameters::pow::DIFFICULTY_ADJUSTMENT_EPOCH_PERIOD
                    .max(
                        cfx_parameters::pow::DIFFICULTY_ADJUSTMENT_EPOCH_PERIOD_CIP,
                    ),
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
        config.min_difficulty_history_epoch_count = 0;

        let dm = BlockDataManager::new(
            CacheConfig::default(),
            genesis.clone(),
            ledger_db,
            storage_manager,
            worker_pool,
            config,
            Arc::new(PowComputer::new(true)),
        );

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
        dm.gc_old_era_metadata_up_to(11);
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
        dm.gc_old_era_metadata_up_to(12);
        assert!(dm.db_manager.block_header_from_db(&h3_era_genesis).is_some());
        assert!(dm.db_manager.local_block_info_from_db(&h3_era_genesis).is_some());
        assert!(dm.all_epoch_set_hashes_from_db(3).is_some());

        dm.gc_old_era_metadata_up_to(13);
        assert!(dm.db_manager.block_header_from_db(&h4_era_stable).is_some());
        assert!(dm.db_manager.local_block_info_from_db(&h4_era_stable).is_some());
        assert!(dm.all_epoch_set_hashes_from_db(4).is_some());
        // Cursor must stay pinned at the first protected era epoch (3) instead
        // of advancing past it to eligible_end (5).
        assert_eq!(dm.gc_progress.lock().next_metadata_prune_epoch, 3);
        assert_eq!(
            dm.db_manager.try_metadata_gc_progress_from_db().unwrap(),
            Some(3)
        );

        // Recent epoch 5 (> 12 - 8) and true genesis remain untouched.
        assert!(dm.db_manager.block_header_from_db(&h5_recent).is_some());
        assert!(dm.db_manager.local_block_info_from_db(&h5_recent).is_some());
        assert!(dm.all_epoch_set_hashes_from_db(5).is_some());
        assert!(dm
            .db_manager
            .block_header_from_db(&genesis.hash())
            .is_some());

        // Once era/stable advance to epoch 5, the previously pinned epochs 3
        // and 4 must be revisited and pruned even without advancing gc_end.
        dm.set_cur_consensus_era_genesis_hash(&h5_recent, &h5_recent);
        dm.gc_old_era_metadata_up_to(13);
        assert!(dm.db_manager.block_header_from_db(&h3_era_genesis).is_none());
        assert!(dm.all_epoch_set_hashes_from_db(3).is_none());
        assert!(dm.db_manager.block_header_from_db(&h4_era_stable).is_none());
        assert!(dm.all_epoch_set_hashes_from_db(4).is_none());
        assert_eq!(dm.gc_progress.lock().next_metadata_prune_epoch, 5);
        assert_eq!(
            dm.db_manager.try_metadata_gc_progress_from_db().unwrap(),
            Some(5)
        );
    }

    #[test]
    fn test_checkpoint_bootstrap_gc_cursor_and_pruning() {
        let dir = TempDir::new("cfx_gc_bootstrap");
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
            "test_gc_bootstrap".into(),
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
        config.additional_maintained_block_body_epoch_count = Some(5);
        config.static_files_era_epoch_count = 10;
        config.prune_old_era_metadata = true;
        config.prune_old_era_headers = true;
        config.checkpoint_gc_time_in_epoch_count = 1;
        config.min_difficulty_history_epoch_count = 0;

        let dm = BlockDataManager::new(
            CacheConfig::default(),
            genesis.clone(),
            ledger_db,
            storage_manager,
            worker_pool,
            config,
            Arc::new(PowComputer::new(true)),
        );

        // Bootstrap at era_epoch = 40 with imported epochs 21..=40 (no skipped sets).
        let mut boundary_headers = Vec::new();
        let mut executed_epoch_sets = BTreeMap::new();
        let mut h21 = H256::zero();
        let mut era_header = BlockHeaderBuilder::new().with_height(40).build();
        for ep in 21u64..=40u64 {
            let hdr = BlockHeaderBuilder::new().with_height(ep).build();
            let h = hdr.hash();
            executed_epoch_sets.insert(ep, vec![h]);
            if ep == 21 {
                h21 = h;
            }
            if ep == 40 {
                era_header = hdr;
            } else {
                boundary_headers.push((
                    h,
                    hdr,
                    LocalBlockInfo::new(BlockStatus::Valid, ep, 0),
                ));
            }
        }
        let era_hash = era_header.hash();
        dm.commit_checkpoint_bootstrap(
            &boundary_headers,
            era_hash,
            era_hash,
            era_header,
            LocalBlockInfo::new(BlockStatus::Valid, 40, 0),
            EpochExecutionContext {
                start_block_number: 100,
            },
            &executed_epoch_sets,
        )
        .expect("commit checkpoint bootstrap");

        assert_eq!(dm.gc_next_to_process(), 21);
        assert_eq!(dm.checkpoint_bootstrap_range(), Some((21, 40)));
        assert_eq!(dm.db_manager.gc_progress_from_db(), Some(21));
        assert_eq!(
            dm.db_manager.checkpoint_bootstrap_range_from_db(),
            Ok(Some((21, 40)))
        );

        // Insert a dummy body on imported epoch 21 to verify body GC works
        // without a skipped set.
        let dummy_block = Block::new(
            dm.block_header_by_hash(&h21).unwrap().as_ref().clone(),
            vec![],
        );
        dm.insert_block(Arc::new(dummy_block), true);
        assert!(dm.db_manager.block_body_from_db(&h21).is_some());

        // Insert a post-bootstrap normal epoch 41 with ONLY an executed set and
        // NO skipped set: it must NOT be treated as complete or pruned.
        let h41_hdr = BlockHeaderBuilder::new().with_height(41).build();
        let h41 = h41_hdr.hash();
        dm.insert_block_header(h41, Arc::new(h41_hdr), true);
        dm.insert_local_block_info(
            &h41,
            LocalBlockInfo::new(BlockStatus::Valid, 41, dm.get_instance_id()),
        );
        dm.db_manager
            .insert_executed_epoch_set_hashes_to_db(41, &vec![h41]);
        assert!(dm.all_epoch_set_hashes_from_db(41).is_none());
        assert!(matches!(
            dm.epoch_set_hashes_for_gc(41),
            EpochSetGcLookup::Incomplete
        ));

        // Advance checkpoint & GC past 41 + 2 * 10 = 61 (also prunes 21).
        dm.new_checkpoint(62, 62);
        dm.database_gc(63);
        assert_eq!(dm.gc_next_to_process(), 62);

        // Imported epoch 21 was pruned despite having no skipped set.
        assert!(dm.db_manager.block_body_from_db(&h21).is_none());
        assert!(dm.db_manager.block_header_from_db(&h21).is_none());
        assert!(dm.db_manager.local_block_info_from_db(&h21).is_none());
        assert!(dm.db_manager.executed_epoch_set_hashes_from_db(21).is_none());

        // Normal epoch 41 with missing skipped set was NOT pruned.
        assert!(dm.db_manager.block_header_from_db(&h41).is_some());
        assert!(dm.db_manager.local_block_info_from_db(&h41).is_some());
        assert!(dm.db_manager.executed_epoch_set_hashes_from_db(41).is_some());
    }

    #[test]
    fn test_prune_old_era_metadata_preserves_difficulty_history_window() {
        let dir = TempDir::new("cfx_gc_diff_window");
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
            "test_gc_diff_window".into(),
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
        assert!(
            config.min_difficulty_history_epoch_count
                >= 2 * cfx_parameters::pow::DIFFICULTY_ADJUSTMENT_EPOCH_PERIOD
                    .max(
                        cfx_parameters::pow::DIFFICULTY_ADJUSTMENT_EPOCH_PERIOD_CIP,
                    )
        );
        config.additional_maintained_block_body_epoch_count = Some(0);
        config.additional_maintained_execution_result_epoch_count = Some(0);
        config.additional_maintained_reward_epoch_count = Some(0);
        config.additional_maintained_trace_epoch_count = Some(0);
        config.additional_maintained_transaction_index_epoch_count = Some(0);
        config.static_files_era_epoch_count = 4;
        config.prune_old_era_metadata = true;
        config.prune_old_era_headers = true;
        config.min_difficulty_history_epoch_count = 10;

        let dm = BlockDataManager::new(
            CacheConfig::default(),
            genesis,
            ledger_db,
            storage_manager,
            worker_pool,
            config,
            Arc::new(PowComputer::new(true)),
        );

        let populate_epoch = |ep: u64| -> H256 {
            let hdr = BlockHeaderBuilder::new().with_height(ep).build();
            let h = hdr.hash();
            dm.insert_block_header(h, Arc::new(hdr), true);
            dm.insert_local_block_info(
                &h,
                LocalBlockInfo::new(BlockStatus::Valid, ep, dm.get_instance_id()),
            );
            dm.db_manager
                .insert_executed_epoch_set_hashes_to_db(ep, &vec![h]);
            dm.db_manager
                .insert_skipped_epoch_set_hashes_to_db(ep, &vec![]);
            h
        };

        let h4 = populate_epoch(4);
        let h5 = populate_epoch(5);
        let h15_era = populate_epoch(15);
        dm.set_cur_consensus_era_genesis_hash(&h15_era, &h15_era);

        // threshold = max(2*4, 10) = 10.
        // gc_end = 15 => eligible up to 5 (< 15 - 10 = 5) => epoch 4 pruned, epoch 5 protected.
        dm.gc_old_era_metadata_up_to(15);
        assert!(dm.db_manager.block_header_from_db(&h4).is_none());
        assert!(dm.all_epoch_set_hashes_from_db(4).is_none());

        dm.gc_old_era_metadata_up_to(16);
        assert!(dm.db_manager.block_header_from_db(&h5).is_some());
        assert!(dm.all_epoch_set_hashes_from_db(5).is_some());

        // Once cur_era_genesis advances past epoch 5 + 10, the previously
        // skipped epoch 5 is revisited and pruned without advancing gc_end.
        let h16_era = populate_epoch(16);
        dm.set_cur_consensus_era_genesis_hash(&h16_era, &h16_era);
        dm.gc_old_era_metadata_up_to(16);
        assert!(dm.db_manager.block_header_from_db(&h5).is_none());
        assert!(dm.all_epoch_set_hashes_from_db(5).is_none());
    }

    #[test]
    fn test_has_any_non_genesis_bootstrap_state_rocksdb_and_sqlite() {
        for use_sqlite in [false, true] {
            let dir = TempDir::new(if use_sqlite {
                "cfx_fresh_scan_sqlite"
            } else {
                "cfx_fresh_scan_rocksdb"
            });
            let db_dir = dir.0.join("block_db");
            let sqlite_dir = dir.0.join("sqlite_db");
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
                "test_fresh_scan".into(),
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
            let mut config = DataManagerConfiguration::new(
                false,
                false,
                Duration::from_secs(60),
                if use_sqlite {
                    DbType::Sqlite
                } else {
                    DbType::Rocksdb
                },
            );
            if use_sqlite {
                config.sqlite_db_path = Some(sqlite_dir);
            }
            let dm = BlockDataManager::new(
                CacheConfig::default(),
                genesis,
                ledger_db,
                storage_manager,
                worker_pool,
                config,
                Arc::new(PowComputer::new(true)),
            );

            assert!(!dm.has_any_non_genesis_bootstrap_state().unwrap());

            // Legitimate lifecycle metadata (`gc_progress`) keeps a
            // genesis-only DB fresh while invalidating the cached generation.
            dm.db_manager.insert_gc_progress_to_db(0);
            assert!(!dm.has_any_non_genesis_bootstrap_state().unwrap());

            let extra_hdr = BlockHeaderBuilder::new().with_height(1).build();
            let extra_hash = extra_hdr.hash();
            dm.insert_block_header(extra_hash, Arc::new(extra_hdr), true);
            assert!(dm.has_any_non_genesis_bootstrap_state().unwrap());
        }
    }

    #[test]
    fn test_try_flush_epoch_batch_durable_persists_with_disable_wal() {
        let dir = TempDir::new("cfx_durable_batch_test");
        let db_dir = dir.0.join("db");
        let storage_dir = dir.0.join("storage");
        std::fs::create_dir_all(&db_dir).unwrap();
        std::fs::create_dir_all(&storage_dir).unwrap();

        let hdr = BlockHeaderBuilder::new().with_height(10).build();
        let hdr_hash = hdr.hash();
        let cp_hash = hdr_hash;

        {
            let ledger_db = db::open_database(
                db_dir.to_str().unwrap(),
                &db::db_config(
                    &db_dir,
                    Some(32),
                    db::DatabaseCompactionProfile::default(),
                    crate::db::NUM_COLUMNS,
                    true, /* disable_wal */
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
                "test_durable_batch".into(),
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
            let config = DataManagerConfiguration::new(
                false,
                false,
                Duration::from_secs(60),
                DbType::Rocksdb,
            );
            let dm = BlockDataManager::new(
                CacheConfig::default(),
                genesis,
                ledger_db,
                storage_manager,
                worker_pool,
                config,
                Arc::new(PowComputer::new(true)),
            );

            let mut executed_epoch_sets = BTreeMap::new();
            executed_epoch_sets.insert(10, vec![cp_hash]);
            dm.commit_checkpoint_bootstrap(
                &[],
                cp_hash,
                cp_hash,
                hdr.clone(),
                LocalBlockInfo::new(BlockStatus::Valid, 1, dm.get_instance_id()),
                EpochExecutionContext {
                    start_block_number: 10,
                },
                &executed_epoch_sets,
            )
            .unwrap();
        }

        // Reopen with WAL enabled and verify both checkpoint records and true
        // genesis records were durably persisted.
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
            "test_durable_batch_reopen".into(),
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
        let genesis_hash = genesis.hash();
        let config = DataManagerConfiguration::new(
            false,
            false,
            Duration::from_secs(60),
            DbType::Rocksdb,
        );
        let dm = BlockDataManager::new(
            CacheConfig::default(),
            genesis,
            ledger_db,
            storage_manager,
            worker_pool,
            config,
            Arc::new(PowComputer::new(true)),
        );
        assert_eq!(
            dm.db_manager.block_header_from_db(&hdr_hash).map(|h| h.hash()),
            Some(hdr_hash)
        );
        let hashes = dm.db_manager.checkpoint_hashes_from_db().unwrap();
        assert_eq!(hashes.0, cp_hash);
        assert_eq!(hashes.1, cp_hash);
        assert!(dm.block_by_hash(&genesis_hash, false).is_some());
        assert!(dm.db_manager.block_header_from_db(&genesis_hash).is_some());
        assert!(dm.get_epoch_execution_context(&genesis_hash).is_some());
        assert!(dm
            .get_epoch_execution_commitment_with_db(&genesis_hash)
            .is_some());
        assert!(dm.db_manager.local_block_info_from_db(&genesis_hash).is_some());
    }

    #[test]
    fn test_freeze_completed_eras_skips_pre_bootstrap_eras() {
        let dir = TempDir::new("cfx_freeze_skip_test");
        let db_dir = dir.0.join("db");
        let storage_dir = dir.0.join("storage");
        let static_dir = dir.0.join("static_files");
        std::fs::create_dir_all(&db_dir).unwrap();
        std::fs::create_dir_all(&storage_dir).unwrap();
        std::fs::create_dir_all(&static_dir).unwrap();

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
            "test_freeze_skip".into(),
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
        let mut config = DataManagerConfiguration::new(
            false,
            false,
            Duration::from_secs(60),
            DbType::Rocksdb,
        );
        config.enable_static_files = true;
        config.static_files_dir = Some(static_dir.clone());
        config.static_files_era_epoch_count = 10;
        let dm = BlockDataManager::new(
            CacheConfig::default(),
            genesis,
            ledger_db,
            storage_manager,
            worker_pool,
            config,
            Arc::new(PowComputer::new(true)),
        );

        let store = dm.db_manager.static_files().expect("static files enabled");
        assert_eq!(store.next_era_to_freeze(), 0);

        // Simulate checkpoint bootstrap importing [105, 120] (no skipped
        // epoch sets are persisted by checkpoint bootstrap).
        *dm.checkpoint_bootstrap_range.write() = Some((105, 120));
        let hdr_106 = BlockHeaderBuilder::new().with_height(106).build();
        let hash_106 = hdr_106.hash();
        dm.insert_block_header(hash_106, Arc::new(hdr_106), true);
        dm.insert_executed_epoch_set_hashes_to_db(106, &vec![hash_106]);
        let hdr_100 = BlockHeaderBuilder::new().with_height(100).build();
        let hash_100 = hdr_100.hash();
        dm.insert_block_header(hash_100, Arc::new(hdr_100), true);
        dm.insert_executed_epoch_set_hashes_to_db(100, &vec![hash_100]);

        // target_era = 130/10 - 2 = 11 => should freeze eras 10 and 11 only.
        dm.new_checkpoint(130, 140);
        assert_eq!(store.next_era_to_freeze(), 12);
        // Era 10 started at bootstrap_first_epoch = 105, so epoch 100 was not
        // frozen into static files while epoch 106 was.
        assert!(store.get(StaticFileKind::Headers, &hash_100).is_none());
        assert!(store.get(StaticFileKind::Headers, &hash_106).is_some());
        // Calling freeze again after cursor moved is a no-op.
        dm.new_checkpoint(130, 140);
        assert_eq!(store.next_era_to_freeze(), 12);

        // Reopen static file store and confirm cursor persists at 12.
        let reopened = static_files::StaticFileStore::open(&static_dir).unwrap();
        assert_eq!(reopened.next_era_to_freeze(), 12);
    }

    #[test]
    fn test_freshness_check_rejects_nonempty_static_files() {
        let dir = TempDir::new("cfx_static_freshness_test");
        let db_dir = dir.0.join("db");
        let storage_dir = dir.0.join("storage");
        let static_dir = dir.0.join("static_files");
        std::fs::create_dir_all(&db_dir).unwrap();
        std::fs::create_dir_all(&storage_dir).unwrap();
        std::fs::create_dir_all(&static_dir).unwrap();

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
            "test_static_freshness".into(),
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
        let mut config = DataManagerConfiguration::new(
            false,
            false,
            Duration::from_secs(60),
            DbType::Rocksdb,
        );
        config.enable_static_files = true;
        config.static_files_dir = Some(static_dir.clone());
        let dm = BlockDataManager::new(
            CacheConfig::default(),
            genesis.clone(),
            ledger_db,
            storage_manager,
            worker_pool,
            config,
            Arc::new(PowComputer::new(true)),
        );

        assert!(!dm
            .db_manager
            .has_any_non_genesis_bootstrap_state(&genesis)
            .unwrap());

        let store = dm.db_manager.static_files().unwrap();
        store.mark_era_frozen(0).unwrap();
        assert!(dm
            .db_manager
            .has_any_non_genesis_bootstrap_state(&genesis)
            .unwrap());
        let err = dm
            .db_manager
            .commit_checkpoint_bootstrap_exclusive(
                &genesis,
                &[],
                H256::from_low_u64_be(99),
                &[1],
                EpochDbBatch::new(),
                None::<
                    fn(Option<Vec<u8>>, Option<Vec<u8>>) -> Result<Vec<u8>, String>,
                >,
            )
            .unwrap_err();
        assert!(
            err.contains("non-genesis state"),
            "unexpected error: {}",
            err
        );

        // Also check a segment file on disk with cursor reset.
        let seg_dir = dir.0.join("static_files_seg");
        let seg_store = static_files::StaticFileStore::open(&seg_dir).unwrap();
        assert!(!seg_store.has_any_state().unwrap());
        seg_store
            .write_era_segment(
                StaticFileKind::Headers,
                0,
                vec![([1u8; 32], b"hdr".to_vec())],
            )
            .unwrap();
        assert!(seg_store.has_any_state().unwrap());
    }

    #[test]
    fn test_checkpoint_bootstrap_respects_persist_tx_index_false() {
        let dir = TempDir::new("cfx_ckpt_no_tx_index_test");
        let db_dir = dir.0.join("db");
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
            "test_ckpt_no_tx_index".into(),
            1,
        )));
        let machine =
            Arc::new(cfx_executor::machine::Machine::new_with_builtin(
                Default::default(),
                cfx_executor::machine::VmFactory::default(),
            ));
        let mut genesis_block = crate::genesis_block::genesis_block(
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
        );
        // Attach a dummy signed transaction so genesis has a tx index entry to
        // guard against persisting.
        use crate::keylib::{Generator, Random};
        use primitives::transaction::native_transaction::NativeTransaction;
        let dummy_kp = Random.generate().unwrap();
        let dummy_tx =
            primitives::Transaction::from(NativeTransaction::default())
                .sign(dummy_kp.secret());
        let dummy_tx_hash = dummy_tx.hash();
        genesis_block.transactions.push(Arc::new(dummy_tx));
        let genesis = Arc::new(genesis_block);

        let config = DataManagerConfiguration::new(
            false,
            false,
            Duration::from_secs(60),
            DbType::Rocksdb,
        );
        let dm = BlockDataManager::new(
            CacheConfig::default(),
            genesis,
            ledger_db,
            storage_manager,
            worker_pool,
            config,
            Arc::new(PowComputer::new(true)),
        );
        assert!(dm
            .db_manager
            .transaction_index_from_db(&dummy_tx_hash)
            .is_none());

        let era_header = BlockHeaderBuilder::new()
            .with_parent_hash(dm.true_genesis.hash())
            .with_height(1)
            .build();
        let era_hash = era_header.hash();
        let mut executed = std::collections::BTreeMap::new();
        executed.insert(1, vec![era_hash]);
        dm.commit_checkpoint_bootstrap(
            &[],
            era_hash,
            era_hash,
            era_header,
            LocalBlockInfo::new(BlockStatus::Valid, 1, dm.get_instance_id()),
            EpochExecutionContext {
                start_block_number: 1,
            },
            &executed,
        )
        .unwrap();

        assert!(dm
            .db_manager
            .transaction_index_from_db(&dummy_tx_hash)
            .is_none());
    }

    #[test]
    fn test_try_new_fails_when_static_files_store_cannot_open() {
        let dir = TempDir::new("cfx_sf_open_fail");
        let db_dir = dir.0.join("block_db");
        let storage_dir = dir.0.join("storage");
        let bad_static_path = dir.0.join("not_a_dir");
        std::fs::create_dir_all(&db_dir).unwrap();
        std::fs::create_dir_all(&storage_dir).unwrap();
        std::fs::write(&bad_static_path, b"regular file").unwrap();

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
            "test_sf_fail".into(),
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
        let mut config = DataManagerConfiguration::new(
            false,
            false,
            Duration::from_secs(60),
            DbType::Rocksdb,
        );
        config.enable_static_files = true;
        config.static_files_dir = Some(bad_static_path);

        let err = match BlockDataManager::try_new(
            CacheConfig::default(),
            genesis,
            ledger_db,
            storage_manager,
            worker_pool,
            config,
            Arc::new(PowComputer::new(true)),
        ) {
            Ok(_) => panic!("expected try_new to fail on unreadable static files path"),
            Err(e) => e,
        };
        assert!(
            err.contains("Failed to open static files store"),
            "unexpected error: {}",
            err
        );
    }

    #[test]
    fn test_malformed_checkpoint_bootstrap_range_returns_err() {
        let dir = TempDir::new("cfx_bad_boot_range");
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
            "test_bad_boot".into(),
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
        let make_cfg = || {
            DataManagerConfiguration::new(
                false,
                false,
                Duration::from_secs(60),
                DbType::Rocksdb,
            )
        };
        let dm = BlockDataManager::new(
            CacheConfig::default(),
            genesis.clone(),
            ledger_db.clone(),
            storage_manager.clone(),
            worker_pool.clone(),
            make_cfg(),
            Arc::new(PowComputer::new(true)),
        );
        assert_eq!(dm.db_manager.checkpoint_bootstrap_range_from_db(), Ok(None));

        let mut list_1 = rlp::RlpStream::new_list(1);
        list_1.append(&10u64);
        let mut list_3 = rlp::RlpStream::new_list(3);
        list_3.append(&10u64).append(&20u64).append(&30u64);
        let mut zero_start = rlp::RlpStream::new_list(2);
        zero_start.append(&0u64).append(&20u64);
        let mut inverted = rlp::RlpStream::new_list(2);
        inverted.append(&30u64).append(&20u64);

        for bad in [
            b"\x01".to_vec(),
            list_1.out().to_vec(),
            list_3.out().to_vec(),
            zero_start.out().to_vec(),
            inverted.out().to_vec(),
        ] {
            dm.db_manager
                .insert_raw_checkpoint_bootstrap_range_for_test(bad);
            assert!(dm.db_manager.checkpoint_bootstrap_range_from_db().is_err());
        }

        // Reopening with persisted invalid range must fail try_new.
        let err = match BlockDataManager::try_new(
            CacheConfig::default(),
            genesis,
            ledger_db,
            storage_manager,
            worker_pool,
            make_cfg(),
            Arc::new(PowComputer::new(true)),
        ) {
            Ok(_) => panic!("expected try_new to fail on inverted range"),
            Err(e) => e,
        };
        assert!(
            err.contains("invalid checkpoint_bootstrap_range"),
            "unexpected error: {}",
            err
        );
    }

    #[test]
    fn test_earliest_epoch_respects_checkpoint_bootstrap_floor() {
        let dir = TempDir::new("cfx_boot_data_floor");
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
            "test_boot_floor".into(),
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
        let make_cfg = || {
            let mut config = DataManagerConfiguration::new(
                false,
                false,
                Duration::from_secs(60),
                DbType::Rocksdb,
            );
            config.additional_maintained_block_body_epoch_count = Some(5);
            config.additional_maintained_execution_result_epoch_count = Some(5);
            config.additional_maintained_trace_epoch_count = Some(5);
            config
        };

        let dm = BlockDataManager::new(
            CacheConfig::default(),
            genesis.clone(),
            ledger_db.clone(),
            storage_manager.clone(),
            worker_pool.clone(),
            make_cfg(),
            Arc::new(PowComputer::new(true)),
        );
        let era_epoch = 40u64;
        let era_header = BlockHeaderBuilder::new()
            .with_parent_hash(dm.true_genesis.hash())
            .with_height(era_epoch)
            .build();
        let era_hash = era_header.hash();
        let mut executed = std::collections::BTreeMap::new();
        executed.insert(era_epoch, vec![era_hash]);
        dm.commit_checkpoint_bootstrap(
            &[],
            era_hash,
            era_hash,
            era_header,
            LocalBlockInfo::new(
                BlockStatus::Valid,
                era_epoch,
                dm.get_instance_id(),
            ),
            EpochExecutionContext {
                start_block_number: 100,
            },
            &executed,
        )
        .unwrap();

        assert_eq!(dm.earliest_epoch_with_block_body(), era_epoch + 1);
        assert_eq!(dm.earliest_epoch_with_execution_result(), era_epoch + 1);
        assert_eq!(dm.earliest_epoch_with_trace(), era_epoch + 1);

        // Reopen with gc_end == 0: must still clamp to era_epoch + 1 without underflow.
        let reopened = BlockDataManager::try_new(
            CacheConfig::default(),
            genesis.clone(),
            ledger_db.clone(),
            storage_manager.clone(),
            worker_pool.clone(),
            make_cfg(),
            Arc::new(PowComputer::new(true)),
        )
        .unwrap();
        assert_eq!(reopened.earliest_epoch_with_block_body(), era_epoch + 1);
        assert_eq!(
            reopened.earliest_epoch_with_execution_result(),
            era_epoch + 1
        );
        assert_eq!(reopened.earliest_epoch_with_trace(), era_epoch + 1);

        // Even with None maintenance limits (archive mode), floor stays era_epoch + 1.
        let archive_cfg = DataManagerConfiguration::new(
            false,
            false,
            Duration::from_secs(60),
            DbType::Rocksdb,
        );
        let reopened_archive = BlockDataManager::try_new(
            CacheConfig::default(),
            genesis.clone(),
            ledger_db.clone(),
            storage_manager.clone(),
            worker_pool.clone(),
            archive_cfg,
            Arc::new(PowComputer::new(true)),
        )
        .unwrap();
        assert_eq!(
            reopened_archive.earliest_epoch_with_block_body(),
            era_epoch + 1
        );
        assert_eq!(
            reopened_archive.earliest_epoch_with_execution_result(),
            era_epoch + 1
        );
        assert_eq!(reopened_archive.earliest_epoch_with_trace(), era_epoch + 1);

        // Once GC cursor advances past the bootstrap floor (even before the
        // next checkpoint updates `gc_end`), retention getters use max(gc_end,
        // next_to_process) - defer.
        reopened_archive.db_manager.insert_gc_progress_to_db(100);
        drop(reopened_archive);
        let reopened_gc = BlockDataManager::try_new(
            CacheConfig::default(),
            genesis,
            ledger_db,
            storage_manager,
            worker_pool,
            make_cfg(),
            Arc::new(PowComputer::new(true)),
        )
        .unwrap();
        assert_eq!(reopened_gc.earliest_epoch_with_block_body(), 95);
        assert_eq!(reopened_gc.earliest_epoch_with_execution_result(), 95);
        assert_eq!(reopened_gc.earliest_epoch_with_trace(), 95);
    }

    #[test]
    fn test_try_new_fails_when_sqlite_path_is_file() {
        let dir = TempDir::new("cfx_sqlite_open_fail");
        let db_dir = dir.0.join("block_db");
        let storage_dir = dir.0.join("storage");
        let bad_sqlite_path = dir.0.join("not_a_dir");
        std::fs::create_dir_all(&db_dir).unwrap();
        std::fs::create_dir_all(&storage_dir).unwrap();
        std::fs::write(&bad_sqlite_path, b"regular file").unwrap();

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
            "test_sqlite_fail".into(),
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
        let mut config = DataManagerConfiguration::new(
            false,
            false,
            Duration::from_secs(60),
            DbType::Sqlite,
        );
        config.sqlite_db_path = Some(bad_sqlite_path);

        let err = match BlockDataManager::try_new(
            CacheConfig::default(),
            genesis,
            ledger_db,
            storage_manager,
            worker_pool,
            config,
            Arc::new(PowComputer::new(true)),
        ) {
            Ok(_) => panic!("expected try_new to fail when sqlite path is a file"),
            Err(e) => e,
        };
        assert!(
            err.contains("sqlite"),
            "unexpected error: {}",
            err
        );
    }

    #[test]
    fn test_recover_incomplete_checkpoint_bootstrap_rejects_corrupt_prev_gc_progress(
    ) {
        let dir = TempDir::new("cfx_corrupt_prev_gc");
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
            "test_corrupt_prev_gc".into(),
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
        let config = DataManagerConfiguration::new(
            false,
            false,
            Duration::from_secs(60),
            DbType::Rocksdb,
        );
        let dm = BlockDataManager::new(
            CacheConfig::default(),
            genesis,
            ledger_db,
            storage_manager,
            worker_pool,
            config,
            Arc::new(PowComputer::new(true)),
        );
        dm.db_manager.insert_gc_progress_to_db(21);
        assert_eq!(dm.db_manager.gc_progress_from_db(), Some(21));

        let journal = CheckpointBootstrapJournal {
            era_pivot_hash: H256::from_low_u64_be(0x1234),
            boundary_hashes: vec![],
            epochs: vec![],
            prev_gc_progress: Some(vec![]),
            prev_metadata_gc_progress: None,
        };
        dm.db_manager
            .insert_checkpoint_sync_in_progress_to_db(
                serde_json::to_vec(&journal).unwrap(),
            )
            .unwrap();

        let err = dm.recover_incomplete_checkpoint_bootstrap().unwrap_err();
        assert!(
            err.contains("prev_gc_progress"),
            "unexpected error: {}",
            err
        );
        assert!(dm.has_incomplete_checkpoint_bootstrap().unwrap());
        assert_eq!(dm.db_manager.gc_progress_from_db(), Some(21));
    }

    #[test]
    fn test_try_new_returns_err_on_missing_sqlite_misc_table() {
        let dir = TempDir::new("bdm_missing_sqlite_table");
        let db_dir = dir.0.join("block_db");
        let storage_dir = dir.0.join("storage");
        let sqlite_dir = dir.0.join("sqlite_db");
        std::fs::create_dir_all(&db_dir).unwrap();
        std::fs::create_dir_all(&storage_dir).unwrap();
        std::fs::create_dir_all(&sqlite_dir).unwrap();
        // Create an empty 0-byte SQLite file for `misc` without the `misc`
        // table, simulating an interrupted startup before table creation.
        std::fs::write(sqlite_dir.join("misc"), b"").unwrap();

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
            "test_missing_sqlite_table".into(),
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
            DbType::Sqlite,
        );
        config.sqlite_db_path = Some(sqlite_dir);
        let res = BlockDataManager::try_new(
            CacheConfig::default(),
            genesis,
            ledger_db,
            storage_manager,
            worker_pool,
            config,
            Arc::new(PowComputer::new(true)),
        );
        assert!(
            res.is_err(),
            "expected try_new to return Err instead of panicking on missing misc table"
        );
    }

    #[test]
    fn test_try_new_returns_err_on_corrupt_gc_progress_and_checkpoint() {
        let dir = TempDir::new("bdm_corrupt_meta");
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
            "test_corrupt_meta".into(),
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
        let dm = BlockDataManager::new(
            CacheConfig::default(),
            genesis.clone(),
            ledger_db.clone(),
            storage_manager.clone(),
            worker_pool.clone(),
            DataManagerConfiguration::new(
                false,
                false,
                Duration::from_secs(60),
                DbType::Rocksdb,
            ),
            Arc::new(PowComputer::new(true)),
        );
        // Write invalid RLP bytes to `gc_progress` and verify `try_new` fails
        // cleanly instead of panicking.
        let mut tx = ledger_db.key_value().transaction();
        tx.put(crate::db::COL_MISC, b"gc_progress", &[0xff]);
        ledger_db.key_value().write(tx).unwrap();
        drop(dm);

        let err = BlockDataManager::try_new(
            CacheConfig::default(),
            genesis.clone(),
            ledger_db.clone(),
            storage_manager.clone(),
            worker_pool.clone(),
            DataManagerConfiguration::new(
                false,
                false,
                Duration::from_secs(60),
                DbType::Rocksdb,
            ),
            Arc::new(PowComputer::new(true)),
        )
        .err()
        .expect("expected corrupt gc_progress to fail try_new");
        assert!(err.contains("gc_progress"), "unexpected error: {}", err);

        // Fix `gc_progress`, corrupt `checkpoint`, and verify `try_new` fails cleanly.
        let mut tx = ledger_db.key_value().transaction();
        tx.delete(crate::db::COL_MISC, b"gc_progress");
        tx.put(crate::db::COL_MISC, b"checkpoint", &[0xff]);
        ledger_db.key_value().write(tx).unwrap();

        let err = BlockDataManager::try_new(
            CacheConfig::default(),
            genesis,
            ledger_db,
            storage_manager,
            worker_pool,
            DataManagerConfiguration::new(
                false,
                false,
                Duration::from_secs(60),
                DbType::Rocksdb,
            ),
            Arc::new(PowComputer::new(true)),
        )
        .err()
        .expect("expected corrupt checkpoint metadata to fail try_new");
        assert!(err.contains("checkpoint"), "unexpected error: {}", err);
    }

    #[test]
    fn test_freshness_scan_falls_back_when_mutation_in_flight() {
        let dir = TempDir::new("bdm_fresh_inflight");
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
            "test_fresh_inflight".into(),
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
        let dm = Arc::new(BlockDataManager::new(
            CacheConfig::default(),
            genesis.clone(),
            ledger_db,
            storage_manager,
            worker_pool,
            DataManagerConfiguration::new(
                false,
                false,
                Duration::from_secs(60),
                DbType::Rocksdb,
            ),
            Arc::new(PowComputer::new(true)),
        ));

        // Prime fresh cache on clean DB.
        assert!(!dm
            .db_manager
            .has_any_non_genesis_bootstrap_state(&genesis)
            .unwrap());

        // Insert a non-genesis key and ensure mutation invalidates the cache.
        dm.db_manager.insert_gc_progress_to_db(1);
        dm.db_manager.insert_executed_epoch_set_hashes_to_db(
            1,
            &vec![H256::from_low_u64_be(9)],
        );
        assert!(dm
            .db_manager
            .has_any_non_genesis_bootstrap_state(&genesis)
            .unwrap());
    }

    #[test]
    fn test_commit_checkpoint_bootstrap_rejects_mismatched_hashes() {
        let dir = TempDir::new("cfx_ckpt_hash_mismatch");
        let db_dir = dir.0.join("db");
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
            "test_ckpt_hash_mismatch".into(),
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
        let dm = BlockDataManager::new(
            CacheConfig::default(),
            genesis.clone(),
            ledger_db,
            storage_manager,
            worker_pool,
            DataManagerConfiguration::new(
                false,
                false,
                Duration::from_secs(60),
                DbType::Rocksdb,
            ),
            Arc::new(PowComputer::new(true)),
        );

        let mut era_header = primitives::BlockHeaderBuilder::new()
            .with_parent_hash(genesis.hash())
            .with_height(10)
            .build();
        era_header.compute_hash();
        let era_hash = era_header.hash();
        let wrong_hash = H256::from_low_u64_be(0xdeadbeef);
        let info = LocalBlockInfo::new(BlockStatus::Valid, 0, 0);
        let ctx = EpochExecutionContext {
            start_block_number: 10,
        };
        let mut executed = BTreeMap::new();
        executed.insert(10, vec![era_hash]);

        let err = dm
            .commit_checkpoint_bootstrap(
                &[],
                wrong_hash,
                era_hash,
                era_header.clone(),
                info.clone(),
                ctx.clone(),
                &executed,
            )
            .unwrap_err();
        assert!(err.contains("era_pivot_hash"), "unexpected error: {}", err);

        let mut boundary_header = primitives::BlockHeaderBuilder::new()
            .with_parent_hash(genesis.hash())
            .with_height(9)
            .build();
        boundary_header.compute_hash();
        let err = dm
            .commit_checkpoint_bootstrap(
                &[(wrong_hash, boundary_header, info.clone())],
                era_hash,
                era_hash,
                era_header,
                info,
                ctx,
                &executed,
            )
            .unwrap_err();
        assert!(err.contains("boundary header"), "unexpected error: {}", err);
        assert!(!dm
            .db_manager
            .has_any_non_genesis_bootstrap_state(&genesis)
            .unwrap());
    }

    #[test]
    fn test_try_new_returns_err_on_corrupt_instance_id() {
        let dir = TempDir::new("cfx_corrupt_instance_id");
        let db_dir = dir.0.join("db");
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
        ledger_db
            .write_puts(vec![(
                crate::db::COL_MISC,
                b"instance".to_vec(),
                vec![0xff, 0x01, 0x02],
            )])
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
            "test_corrupt_instance_id".into(),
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
        let err = match BlockDataManager::try_new(
            CacheConfig::default(),
            genesis,
            ledger_db,
            storage_manager,
            worker_pool,
            DataManagerConfiguration::new(
                false,
                false,
                Duration::from_secs(60),
                DbType::Rocksdb,
            ),
            Arc::new(PowComputer::new(true)),
        ) {
            Ok(_) => panic!("corrupt instance id must fail try_new"),
            Err(err) => err,
        };
        assert!(err.contains("instance id"), "unexpected error: {}", err);
    }

    #[test]
    fn test_rocksdb_rollback_checkpoint_bootstrap_keys_atomic() {
        let dir = TempDir::new("cfx_rocksdb_rollback_atomic");
        let db_dir = dir.0.join("db");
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
            "test_rocksdb_rollback_atomic".into(),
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
        let dm = BlockDataManager::new(
            CacheConfig::default(),
            genesis.clone(),
            ledger_db,
            storage_manager,
            worker_pool,
            DataManagerConfiguration::new(
                false,
                false,
                Duration::from_secs(60),
                DbType::Rocksdb,
            ),
            Arc::new(PowComputer::new(true)),
        );

        let mut era_header = primitives::BlockHeaderBuilder::new()
            .with_parent_hash(genesis.hash())
            .with_height(10)
            .build();
        era_header.compute_hash();
        let era_hash = era_header.hash();
        let mut boundary_header = primitives::BlockHeaderBuilder::new()
            .with_parent_hash(genesis.hash())
            .with_height(9)
            .build();
        boundary_header.compute_hash();
        let boundary_hash = boundary_header.hash();
        let prev_gc_encoded =
            cfx_internal_common::DatabaseEncodable::db_encode(&7u64);

        dm.db_manager.insert_block_header_to_db(&era_header);
        dm.db_manager.insert_block_header_to_db(&boundary_header);
        dm.db_manager.insert_local_block_info_to_db(
            &era_hash,
            &LocalBlockInfo::new(BlockStatus::Valid, 0, 0),
        );
        dm.db_manager.insert_local_block_info_to_db(
            &boundary_hash,
            &LocalBlockInfo::new(BlockStatus::Valid, 0, 0),
        );
        dm.db_manager.insert_execution_context_to_db(
            &era_hash,
            &EpochExecutionContext {
                start_block_number: 10,
            },
        );
        dm.db_manager
            .insert_executed_epoch_set_hashes_to_db(10, &vec![era_hash]);
        dm.db_manager
            .insert_checkpoint_hashes_to_db(&era_hash, &era_hash);
        dm.db_manager.insert_gc_progress_to_db(10);
        dm.db_manager.insert_metadata_gc_progress_to_db(9);
        let prev_meta_gc_encoded =
            cfx_internal_common::DatabaseEncodable::db_encode(&5u64);

        dm.db_manager
            .try_rollback_checkpoint_bootstrap_keys(
                &[boundary_hash],
                Some(era_hash),
                &[10],
                Some(&prev_gc_encoded),
                Some(&prev_meta_gc_encoded),
            )
            .unwrap();

        assert!(dm.db_manager.block_header_from_db(&era_hash).is_none());
        assert!(dm.db_manager.block_header_from_db(&boundary_hash).is_none());
        assert!(dm.db_manager.local_block_info_from_db(&era_hash).is_none());
        assert!(dm
            .db_manager
            .local_block_info_from_db(&boundary_hash)
            .is_none());
        assert!(dm.db_manager.execution_context_from_db(&era_hash).is_none());
        assert!(dm
            .db_manager
            .executed_epoch_set_hashes_from_db(10)
            .is_none());
        assert!(dm.db_manager.checkpoint_hashes_from_db().is_none());
        assert_eq!(dm.db_manager.gc_progress_from_db(), Some(7));
        assert_eq!(
            dm.db_manager.try_metadata_gc_progress_from_db().unwrap(),
            Some(5)
        );
    }

    #[test]
    fn test_freeze_epoch_range_invalidates_freshness_cache() {
        let dir = TempDir::new("cfx_freeze_invalidates_freshness");
        let db_dir = dir.0.join("db");
        let storage_dir = dir.0.join("storage");
        let sf_dir = dir.0.join("static_files");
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
            "test_freeze_invalidates_freshness".into(),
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
        let mut dm_conf = DataManagerConfiguration::new(
            false,
            false,
            Duration::from_secs(60),
            DbType::Rocksdb,
        );
        dm_conf.enable_static_files = true;
        dm_conf.static_files_dir = Some(sf_dir);
        let dm = BlockDataManager::new(
            CacheConfig::default(),
            genesis.clone(),
            ledger_db,
            storage_manager,
            worker_pool,
            dm_conf,
            Arc::new(PowComputer::new(true)),
        );

        assert!(!dm
            .db_manager
            .has_any_non_genesis_bootstrap_state(&genesis)
            .unwrap());
        dm.freeze_epoch_range(0, 0, 1, false).unwrap();
        assert!(dm
            .db_manager
            .has_any_non_genesis_bootstrap_state(&genesis)
            .unwrap());
    }

    #[test]
    fn test_commit_checkpoint_bootstrap_validates_executed_epoch_sets() {
        let dir = TempDir::new("cfx_ckpt_validate_epoch_sets");
        let db_dir = dir.0.join("db");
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
            "test_ckpt_validate_epoch_sets".into(),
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
        let dm = BlockDataManager::new(
            CacheConfig::default(),
            genesis.clone(),
            ledger_db,
            storage_manager,
            worker_pool,
            DataManagerConfiguration::new(
                false,
                false,
                Duration::from_secs(60),
                DbType::Rocksdb,
            ),
            Arc::new(PowComputer::new(true)),
        );

        let mut era_header = primitives::BlockHeaderBuilder::new()
            .with_parent_hash(genesis.hash())
            .with_height(10)
            .build();
        era_header.compute_hash();
        let era_hash = era_header.hash();
        let info = LocalBlockInfo::new(BlockStatus::Valid, 0, 0);
        let ctx = EpochExecutionContext {
            start_block_number: 10,
        };

        // Empty map.
        let err = dm
            .commit_checkpoint_bootstrap(
                &[],
                era_hash,
                era_hash,
                era_header.clone(),
                info.clone(),
                ctx.clone(),
                &BTreeMap::new(),
            )
            .unwrap_err();
        assert!(err.contains("empty"), "unexpected error: {}", err);

        // Epoch 0.
        let mut bad_zero = BTreeMap::new();
        bad_zero.insert(0, vec![era_hash]);
        let err = dm
            .commit_checkpoint_bootstrap(
                &[],
                era_hash,
                era_hash,
                era_header.clone(),
                info.clone(),
                ctx.clone(),
                &bad_zero,
            )
            .unwrap_err();
        assert!(err.contains("outside valid range"), "unexpected error: {}", err);

        // Epoch > era_epoch (would invert checkpoint_bootstrap_range).
        let mut bad_gt = BTreeMap::new();
        bad_gt.insert(11, vec![era_hash]);
        let err = dm
            .commit_checkpoint_bootstrap(
                &[],
                era_hash,
                era_hash,
                era_header.clone(),
                info.clone(),
                ctx.clone(),
                &bad_gt,
            )
            .unwrap_err();
        assert!(err.contains("outside valid range"), "unexpected error: {}", err);

        // Empty hash list for an epoch.
        let mut bad_empty_hashes = BTreeMap::new();
        bad_empty_hashes.insert(10, vec![]);
        let err = dm
            .commit_checkpoint_bootstrap(
                &[],
                era_hash,
                era_hash,
                era_header.clone(),
                info.clone(),
                ctx.clone(),
                &bad_empty_hashes,
            )
            .unwrap_err();
        assert!(err.contains("empty block hash list"), "unexpected error: {}", err);

        // Era epoch missing era_pivot_hash / referencing unsupplied header.
        let mut bad_missing_header = BTreeMap::new();
        bad_missing_header.insert(10, vec![H256::from_low_u64_be(0x123)]);
        let err = dm
            .commit_checkpoint_bootstrap(
                &[],
                era_hash,
                era_hash,
                era_header.clone(),
                info.clone(),
                ctx.clone(),
                &bad_missing_header,
            )
            .unwrap_err();
        assert!(
            err.contains("without a supplied header"),
            "unexpected error: {}",
            err
        );

        // Era epoch contains era_pivot_hash but not as last element.
        let mut other_hdr = primitives::BlockHeaderBuilder::new()
            .with_parent_hash(genesis.hash())
            .with_height(10)
            .with_nonce(cfx_types::U256::from(1))
            .build();
        other_hdr.compute_hash();
        let other_hash = other_hdr.hash();
        let mut bad_pivot_order = BTreeMap::new();
        bad_pivot_order.insert(10, vec![era_hash, other_hash]);
        let err = dm
            .commit_checkpoint_bootstrap(
                &[(other_hash, other_hdr.clone(), info.clone())],
                era_hash,
                era_hash,
                era_header.clone(),
                info.clone(),
                ctx.clone(),
                &bad_pivot_order,
            )
            .unwrap_err();
        assert!(
            err.contains("must end with era_pivot_hash"),
            "unexpected error: {}",
            err
        );

        // Non-contiguous epoch sets (8 and 10, missing 9).
        let mut ep8_hdr = primitives::BlockHeaderBuilder::new()
            .with_parent_hash(genesis.hash())
            .with_height(8)
            .build();
        ep8_hdr.compute_hash();
        let ep8_hash = ep8_hdr.hash();
        let mut bad_non_contiguous = BTreeMap::new();
        bad_non_contiguous.insert(8, vec![ep8_hash]);
        bad_non_contiguous.insert(10, vec![era_hash]);
        let err = dm
            .commit_checkpoint_bootstrap(
                &[(ep8_hash, ep8_hdr, info.clone())],
                era_hash,
                era_hash,
                era_header,
                info,
                ctx,
                &bad_non_contiguous,
            )
            .unwrap_err();
        assert!(
            err.contains("contiguous"),
            "unexpected error: {}",
            err
        );

        assert!(!dm
            .db_manager
            .has_any_non_genesis_bootstrap_state(&genesis)
            .unwrap());
    }

    #[test]
    fn test_try_new_returns_err_on_empty_sqlite_blocks_file() {
        let dir = TempDir::new("cfx_empty_sqlite_blocks");
        let db_dir = dir.0.join("db");
        let sqlite_dir = dir.0.join("sqlite");
        let storage_dir = dir.0.join("storage");
        std::fs::create_dir_all(&db_dir).unwrap();
        std::fs::create_dir_all(&sqlite_dir).unwrap();
        std::fs::create_dir_all(&storage_dir).unwrap();
        // Simulate an interrupted `open_or_create` leaving an empty `blocks` file
        // with no table schema.
        std::fs::File::create(sqlite_dir.join("blocks")).unwrap();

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
            "test_empty_sqlite_blocks".into(),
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
        let mut dm_conf = DataManagerConfiguration::new(
            false,
            false,
            Duration::from_secs(60),
            DbType::Sqlite,
        );
        dm_conf.sqlite_db_path = Some(sqlite_dir);
        let err = match BlockDataManager::try_new(
            CacheConfig::default(),
            genesis,
            ledger_db,
            storage_manager,
            worker_pool,
            dm_conf,
            Arc::new(PowComputer::new(true)),
        ) {
            Ok(_) => panic!("empty sqlite blocks file must fail try_new"),
            Err(err) => err,
        };
        assert!(!err.is_empty());
    }

    #[test]
    fn test_try_new_returns_err_on_missing_checkpoint_execution_context() {
        let dir = TempDir::new("cfx_missing_cp_exec_ctx");
        let db_dir = dir.0.join("db");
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
        let cp_hash = H256::from_low_u64_be(0xabcdef);
        let cp_encoded =
            cfx_internal_common::DatabaseEncodable::db_encode(
                &CheckpointHashes::new(cp_hash, cp_hash),
            );
        ledger_db
            .write_puts(vec![(
                crate::db::COL_MISC,
                b"checkpoint".to_vec(),
                cp_encoded,
            )])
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
            "test_missing_cp_exec_ctx".into(),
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
        let err = match BlockDataManager::try_new(
            CacheConfig::default(),
            genesis,
            ledger_db,
            storage_manager,
            worker_pool,
            DataManagerConfiguration::new(
                false,
                false,
                Duration::from_secs(60),
                DbType::Rocksdb,
            ),
            Arc::new(PowComputer::new(true)),
        ) {
            Ok(_) => panic!("missing checkpoint execution context must fail try_new"),
            Err(err) => err,
        };
        assert!(
            err.contains("ExecutionContext"),
            "unexpected error: {}",
            err
        );
    }

    #[test]
    fn test_try_new_refuses_legacy_sqlite_switch_without_creating_tables() {
        let dir = TempDir::new("cfx_legacy_sqlite");
        let legacy_dir = dir.0.join("sqlite_db");
        let new_dir = dir.0.join("blockchain_db");
        std::fs::create_dir_all(&legacy_dir).unwrap();
        // Simulate an existing legacy SQLite table file.
        std::fs::write(legacy_dir.join("blocks"), b"legacy-sqlite-data")
            .unwrap();

        let storage_dir = dir.0.join("storage");
        std::fs::create_dir_all(&storage_dir).unwrap();
        let ledger_db = db::open_database(
            dir.0.join("unused_rocks").to_str().unwrap(),
            &db::db_config(
                &dir.0.join("unused_rocks"),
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
            "test_legacy_sqlite".into(),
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
        let mut dm_conf = DataManagerConfiguration::new(
            false,
            false,
            Duration::from_secs(60),
            DbType::Sqlite,
        );
        dm_conf.sqlite_db_path = Some(new_dir.clone());
        dm_conf.legacy_sqlite_db_path = Some(legacy_dir.clone());
        let err = match BlockDataManager::try_new(
            CacheConfig::default(),
            genesis,
            ledger_db,
            storage_manager,
            worker_pool,
            dm_conf,
            Arc::new(PowComputer::new(true)),
        ) {
            Ok(_) => panic!("legacy sqlite detection must fail try_new"),
            Err(e) => e,
        };
        assert!(err.contains("legacy SQLite"), "unexpected error: {}", err);
        assert!(
            !DBManager::has_any_sqlite_table_file(&new_dir).unwrap(),
            "must not create empty tables at new path"
        );
    }

    #[test]
    fn test_try_new_populates_genesis_tx_index_when_not_persisted() {
        let dir = TempDir::new("cfx_genesis_tx_mem_index");
        let db_dir = dir.0.join("db");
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
            "test_genesis_tx_mem_index".into(),
            1,
        )));
        let machine = Arc::new(cfx_executor::machine::Machine::new_with_builtin(
            Default::default(),
            cfx_executor::machine::VmFactory::default(),
        ));
        let mut genesis = crate::genesis_block::genesis_block(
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
        );
        let dummy_tx = Arc::new(
            primitives::transaction::NativeTransaction::default().fake_sign(
                cfx_types::AddressSpaceUtil::with_native_space(
                    cfx_types::Address::from_low_u64_be(1),
                ),
            ),
        );
        let tx_hash = dummy_tx.hash();
        let expected_index = genesis.transactions.len();
        genesis.transactions.push(dummy_tx);
        let dm = BlockDataManager::try_new(
            CacheConfig::default(),
            Arc::new(genesis),
            ledger_db,
            storage_manager,
            worker_pool,
            DataManagerConfiguration::new(
                false,
                false,
                Duration::from_secs(60),
                DbType::Rocksdb,
            ),
            Arc::new(PowComputer::new(true)),
        )
        .expect("try_new");
        let idx = dm
            .transaction_index_by_hash(&tx_hash, false)
            .expect("genesis tx index must be populated in memory");
        assert_eq!(idx.real_index, expected_index);
        assert!(dm.db_manager.transaction_index_from_db(&tx_hash).is_none());
    }

    #[test]
    fn test_recover_incomplete_checkpoint_bootstrap_rejects_invalid_journals()
    {
        let dir = TempDir::new("cfx_invalid_journal");
        let db_dir = dir.0.join("db");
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
            "test_invalid_journal".into(),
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
        let dm = BlockDataManager::new(
            CacheConfig::default(),
            genesis.clone(),
            ledger_db,
            storage_manager,
            worker_pool,
            DataManagerConfiguration::new(
                false,
                false,
                Duration::from_secs(60),
                DbType::Rocksdb,
            ),
            Arc::new(PowComputer::new(true)),
        );

        let victim_header = BlockHeaderBuilder::new().with_height(7).build();
        let victim_hash = victim_header.hash();
        dm.db_manager.insert_block_header_to_db(&victim_header);

        let bad_journals = vec![
            CheckpointBootstrapJournal {
                era_pivot_hash: genesis.hash(),
                boundary_hashes: vec![victim_hash],
                epochs: vec![1, 2],
                prev_gc_progress: None,
                prev_metadata_gc_progress: None,
            },
            CheckpointBootstrapJournal {
                era_pivot_hash: H256::from_low_u64_be(0xabc),
                boundary_hashes: vec![victim_hash],
                epochs: vec![0, 1],
                prev_gc_progress: None,
                prev_metadata_gc_progress: None,
            },
            CheckpointBootstrapJournal {
                era_pivot_hash: H256::from_low_u64_be(0xabc),
                boundary_hashes: vec![victim_hash],
                epochs: vec![1, 3],
                prev_gc_progress: None,
                prev_metadata_gc_progress: None,
            },
        ];
        for bad in bad_journals {
            dm.db_manager
                .insert_checkpoint_sync_in_progress_to_db(
                    serde_json::to_vec(&bad).unwrap(),
                )
                .unwrap();
            assert!(
                dm.recover_incomplete_checkpoint_bootstrap().is_err(),
                "invalid journal must be rejected"
            );
            assert!(
                dm.db_manager.block_header_from_db(&victim_hash).is_some(),
                "rejected journal must not delete existing header"
            );
        }

        // Also reject when a referenced block already has a persisted body.
        let mut body_block = Block::new(victim_header.clone(), vec![]);
        body_block.block_header.compute_hash();
        dm.db_manager.insert_block_body_to_db(&body_block);
        let body_journal = CheckpointBootstrapJournal {
            era_pivot_hash: H256::from_low_u64_be(0xabc),
            boundary_hashes: vec![victim_hash],
            epochs: vec![5, 6],
            prev_gc_progress: None,
            prev_metadata_gc_progress: None,
        };
        dm.db_manager
            .insert_checkpoint_sync_in_progress_to_db(
                serde_json::to_vec(&body_journal).unwrap(),
            )
            .unwrap();
        assert!(dm.recover_incomplete_checkpoint_bootstrap().is_err());
        assert!(dm.db_manager.block_header_from_db(&victim_hash).is_some());
    }

    #[test]
    fn test_recover_incomplete_bootstrap_restores_and_validates_metadata_gc_progress()
    {
        let dir = TempDir::new("bdm_recover_metadata_gc_progress");
        let db_dir = dir.0.join("block_db");
        let storage_dir = dir.0.join("storage");
        let sqlite_dir = dir.0.join("sqlite_db");
        std::fs::create_dir_all(&db_dir).unwrap();
        std::fs::create_dir_all(&storage_dir).unwrap();
        std::fs::create_dir_all(&sqlite_dir).unwrap();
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
        let worker_pool = Arc::new(Mutex::new(ThreadPool::with_name(
            "bdm_recover_meta_gc_test".into(),
            1,
        )));
        let storage_manager = Arc::new(
            StorageManager::new(StorageConfiguration::new_default(
                storage_dir.to_str().unwrap(),
                5000,
                5000,
            ))
            .unwrap(),
        );
        let mut config = DataManagerConfiguration::new(
            false,
            false,
            Duration::from_secs(60),
            DbType::Sqlite,
        );
        config.sqlite_db_path = Some(sqlite_dir);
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
        let dm = BlockDataManager::try_new(
            CacheConfig::default(),
            genesis,
            ledger_db,
            storage_manager,
            worker_pool,
            config,
            Arc::new(PowComputer::new(true)),
        )
        .unwrap();

        dm.db_manager.insert_gc_progress_to_db(12);
        dm.db_manager.insert_metadata_gc_progress_to_db(9);

        let corrupt_journal = CheckpointBootstrapJournal {
            era_pivot_hash: H256::from_low_u64_be(0x1234),
            boundary_hashes: vec![],
            epochs: vec![10],
            prev_gc_progress: None,
            prev_metadata_gc_progress: Some(vec![]),
        };
        dm.db_manager
            .insert_checkpoint_sync_in_progress_to_db(
                serde_json::to_vec(&corrupt_journal).unwrap(),
            )
            .unwrap();
        let err = dm.recover_incomplete_checkpoint_bootstrap().unwrap_err();
        assert!(
            err.contains("prev_metadata_gc_progress"),
            "unexpected error: {}",
            err
        );
        assert_eq!(
            dm.db_manager.try_metadata_gc_progress_from_db().unwrap(),
            Some(9)
        );

        let prev_gc = cfx_internal_common::DatabaseEncodable::db_encode(&7u64);
        let prev_meta_gc =
            cfx_internal_common::DatabaseEncodable::db_encode(&5u64);
        let valid_journal = CheckpointBootstrapJournal {
            era_pivot_hash: H256::from_low_u64_be(0x1234),
            boundary_hashes: vec![],
            epochs: vec![10],
            prev_gc_progress: Some(prev_gc),
            prev_metadata_gc_progress: Some(prev_meta_gc),
        };
        dm.db_manager
            .insert_checkpoint_sync_in_progress_to_db(
                serde_json::to_vec(&valid_journal).unwrap(),
            )
            .unwrap();
        assert!(dm.recover_incomplete_checkpoint_bootstrap().unwrap());
        assert_eq!(dm.db_manager.gc_progress_from_db(), Some(7));
        assert_eq!(
            dm.db_manager.try_metadata_gc_progress_from_db().unwrap(),
            Some(5)
        );
        assert_eq!(dm.gc_progress.lock().next_metadata_prune_epoch, 5);
    }

    #[test]
    fn test_try_new_returns_err_on_empty_sqlite_epoch_numbers_file() {
        let dir = TempDir::new("bdm_empty_sqlite_epoch_numbers");
        let db_dir = dir.0.join("block_db");
        let storage_dir = dir.0.join("storage");
        let sqlite_dir = dir.0.join("sqlite_db");
        std::fs::create_dir_all(&db_dir).unwrap();
        std::fs::create_dir_all(&storage_dir).unwrap();
        std::fs::create_dir_all(&sqlite_dir).unwrap();
        std::fs::write(sqlite_dir.join("epoch_numbers"), b"").unwrap();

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
        let worker_pool = Arc::new(Mutex::new(ThreadPool::with_name(
            "bdm_empty_epoch_numbers_test".into(),
            1,
        )));
        let storage_manager = Arc::new(
            StorageManager::new(StorageConfiguration::new_default(
                storage_dir.to_str().unwrap(),
                5000,
                5000,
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
        let mut config = DataManagerConfiguration::new(
            false,
            false,
            Duration::from_secs(60),
            DbType::Sqlite,
        );
        config.sqlite_db_path = Some(sqlite_dir);

        let err = match BlockDataManager::try_new(
            CacheConfig::default(),
            genesis,
            ledger_db,
            storage_manager,
            worker_pool,
            config,
            Arc::new(PowComputer::new(true)),
        ) {
            Ok(_) => panic!("expected try_new to fail on empty epoch_numbers file"),
            Err(e) => e,
        };
        assert!(
            err.contains("epoch_numbers"),
            "unexpected error: {}",
            err
        );
    }

    #[test]
    fn test_recover_incomplete_bootstrap_handles_malformed_body_rlp_without_panicking(
    ) {
        let dir = TempDir::new("bdm_malformed_body_rlp");
        let db_dir = dir.0.join("block_db");
        let storage_dir = dir.0.join("storage");
        let sqlite_dir = dir.0.join("sqlite_db");
        std::fs::create_dir_all(&db_dir).unwrap();
        std::fs::create_dir_all(&storage_dir).unwrap();
        std::fs::create_dir_all(&sqlite_dir).unwrap();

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
        let worker_pool = Arc::new(Mutex::new(ThreadPool::with_name(
            "bdm_malformed_body_rlp_test".into(),
            1,
        )));
        let storage_manager = Arc::new(
            StorageManager::new(StorageConfiguration::new_default(
                storage_dir.to_str().unwrap(),
                5000,
                5000,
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
        let mut config = DataManagerConfiguration::new(
            false,
            false,
            Duration::from_secs(60),
            DbType::Sqlite,
        );
        config.sqlite_db_path = Some(sqlite_dir);
        let dm = BlockDataManager::try_new(
            CacheConfig::default(),
            genesis,
            ledger_db,
            storage_manager,
            worker_pool,
            config,
            Arc::new(PowComputer::new(true)),
        )
        .unwrap();

        let victim_header = BlockHeaderBuilder::new().with_height(7).build();
        let victim_hash = victim_header.hash();
        dm.db_manager.insert_block_header_to_db(&victim_header);
        dm.db_manager
            .insert_block_body_bytes_to_db(&victim_hash, vec![0xff, 0x01, 0x02]);

        let journal = CheckpointBootstrapJournal {
            era_pivot_hash: H256::from_low_u64_be(0xabcd),
            boundary_hashes: vec![victim_hash],
            epochs: vec![7],
            prev_gc_progress: None,
            prev_metadata_gc_progress: None,
        };
        dm.db_manager
            .insert_checkpoint_sync_in_progress_to_db(
                serde_json::to_vec(&journal).unwrap(),
            )
            .unwrap();

        let err = dm.recover_incomplete_checkpoint_bootstrap().unwrap_err();
        assert!(
            err.contains("already has a persisted block body"),
            "unexpected error: {}",
            err
        );
        assert!(dm.db_manager.block_header_from_db(&victim_hash).is_some());
    }

    #[test]
    fn test_gc_old_era_metadata_caps_batch_per_tick_and_persists_initial_cursor_before_base_gc(
    ) {
        let dir = TempDir::new("bdm_meta_gc_batch_cap");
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
        let worker_pool = Arc::new(Mutex::new(ThreadPool::with_name(
            "bdm_meta_gc_batch_cap_test".into(),
            1,
        )));
        let storage_manager = Arc::new(
            StorageManager::new(StorageConfiguration::new_default(
                storage_dir.to_str().unwrap(),
                5000,
                5000,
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
        let mut config = DataManagerConfiguration::new(
            false,
            false,
            Duration::from_secs(60),
            DbType::Rocksdb,
        );
        config.prune_old_era_metadata = true;
        config.static_files_era_epoch_count = 4;
        config.min_difficulty_history_epoch_count = 0;

        let dm = BlockDataManager::try_new(
            CacheConfig::default(),
            genesis,
            ledger_db,
            storage_manager,
            worker_pool,
            config,
            Arc::new(PowComputer::new(true)),
        )
        .unwrap();

        // Initially no metadata GC cursor is persisted on a fresh non-bootstrap DB.
        assert_eq!(
            dm.db_manager.try_metadata_gc_progress_from_db().unwrap(),
            None
        );
        // Advancing base GC must persist the initial metadata cursor before
        // advancing gc_progress (here initial is 1, while best_epoch=5000).
        {
            let mut gp = dm.gc_progress.lock();
            gp.gc_end = 100;
            gp.expected_end_consensus_best_epoch = 100;
        }
        dm.database_gc(100);
        assert_eq!(
            dm.db_manager.try_metadata_gc_progress_from_db().unwrap(),
            Some(92)
        );
        assert!(dm.gc_progress.lock().metadata_gc_progress_persisted);

        // When eligible_end - prune_start exceeds MAX_METADATA_PRUNE_EPOCHS_PER_TICK,
        // each tick advances by at most MAX_METADATA_PRUNE_EPOCHS_PER_TICK.
        dm.gc_progress.lock().next_metadata_prune_epoch = 1;
        dm.db_manager.insert_metadata_gc_progress_to_db(1);
        let eligible_gc_end = 1 + MAX_METADATA_PRUNE_EPOCHS_PER_TICK + 500 + 8;
        dm.gc_old_era_metadata_up_to(eligible_gc_end);
        assert_eq!(
            dm.gc_progress.lock().next_metadata_prune_epoch,
            1 + MAX_METADATA_PRUNE_EPOCHS_PER_TICK
        );
        assert_eq!(
            dm.db_manager.try_metadata_gc_progress_from_db().unwrap(),
            Some(1 + MAX_METADATA_PRUNE_EPOCHS_PER_TICK)
        );

        dm.gc_old_era_metadata_up_to(eligible_gc_end);
        assert_eq!(
            dm.gc_progress.lock().next_metadata_prune_epoch,
            eligible_gc_end - 8
        );
    }

    #[test]
    fn test_try_new_rejects_partial_sqlite_restore_missing_misc() {
        let dir = TempDir::new("cfx_partial_sqlite_missing_misc");
        let sqlite_dir = dir.0.join("sqlite_db");
        let unused_rocks = dir.0.join("unused_rocks");
        let storage_dir = dir.0.join("storage");
        std::fs::create_dir_all(&unused_rocks).unwrap();
        std::fs::create_dir_all(&storage_dir).unwrap();
        let ledger_db = db::open_database(
            unused_rocks.to_str().unwrap(),
            &db::db_config(
                &unused_rocks,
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
                20,
            ))
            .unwrap(),
        );
        let worker_pool =
            Arc::new(Mutex::new(ThreadPool::with_name("test".into(), 1)));
        let machine = Arc::new(cfx_executor::machine::Machine::new_with_builtin(
            Default::default(),
            cfx_executor::machine::VmFactory::new(1024 * 32),
        ));
        let genesis = Arc::new(crate::genesis_block::genesis_block(
            &storage_manager,
            HashMap::new(),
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
                DbType::Sqlite,
            );
            config.sqlite_db_path = Some(sqlite_dir.clone());
            config
        };
        let dm = BlockDataManager::try_new(
            CacheConfig::default(),
            genesis.clone(),
            ledger_db.clone(),
            storage_manager.clone(),
            worker_pool.clone(),
            make_config(),
            Arc::new(PowComputer::new(true)),
        )
        .unwrap();
        drop(dm);

        let misc_file = sqlite_dir.join("misc");
        assert!(misc_file.is_file());
        let saved_misc = std::fs::read(&misc_file).unwrap();
        std::fs::remove_file(&misc_file).unwrap();

        let err = BlockDataManager::try_new(
            CacheConfig::default(),
            genesis.clone(),
            ledger_db.clone(),
            storage_manager.clone(),
            worker_pool.clone(),
            make_config(),
            Arc::new(PowComputer::new(true)),
        )
        .err()
        .expect("partial SQLite restore missing misc must fail");
        assert!(
            err.contains("missing required table(s)") && err.contains("misc"),
            "unexpected error: {}",
            err
        );
        assert!(
            !misc_file.exists(),
            "refusing partial SQLite restore must not silently create misc"
        );

        // Restore `misc` and remove `transactions` to verify optional index
        // tables are also required before opening SQLite.
        std::fs::write(&misc_file, saved_misc).unwrap();
        let tx_file = sqlite_dir.join("transactions");
        assert!(tx_file.is_file());
        std::fs::remove_file(&tx_file).unwrap();
        let tx_err = BlockDataManager::try_new(
            CacheConfig::default(),
            genesis,
            ledger_db,
            storage_manager,
            worker_pool,
            make_config(),
            Arc::new(PowComputer::new(true)),
        )
        .err()
        .expect("partial SQLite restore missing transactions must fail");
        assert!(
            tx_err.contains("missing required table(s)")
                && tx_err.contains("transactions"),
            "unexpected error: {}",
            tx_err
        );
        assert!(
            !tx_file.exists(),
            "refusing partial SQLite restore must not silently create transactions"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_has_any_sqlite_table_file_propagates_permission_error() {
        use std::os::unix::fs::PermissionsExt;

        // Skip if running as root since chmod 000 does not block root traversal.
        let is_root = std::process::Command::new("id")
            .arg("-u")
            .output()
            .ok()
            .and_then(|out| String::from_utf8(out.stdout).ok())
            .is_some_and(|s| s.trim() == "0");
        if is_root {
            return;
        }

        let dir = TempDir::new("cfx_sqlite_perm_err");
        let restricted = dir.0.join("restricted");
        std::fs::create_dir_all(&restricted).unwrap();
        std::fs::set_permissions(
            &restricted,
            std::fs::Permissions::from_mode(0o000),
        )
        .unwrap();
        let res = DBManager::has_any_sqlite_table_file(&restricted);
        std::fs::set_permissions(
            &restricted,
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        assert!(
            res.is_err(),
            "permission error must propagate instead of returning false"
        );
    }

    #[test]
    fn test_gc_old_era_metadata_prunes_extra_bootstrap_boundary_hashes() {
        let dir = TempDir::new("cfx_gc_extra_bootstrap_hashes");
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
                20,
            ))
            .unwrap(),
        );
        let worker_pool =
            Arc::new(Mutex::new(ThreadPool::with_name("test".into(), 1)));
        let machine = Arc::new(cfx_executor::machine::Machine::new_with_builtin(
            Default::default(),
            cfx_executor::machine::VmFactory::new(1024 * 32),
        ));
        let genesis = Arc::new(crate::genesis_block::genesis_block(
            &storage_manager,
            HashMap::new(),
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
        config.static_files_era_epoch_count = 4;
        config.prune_old_era_metadata = true;
        config.prune_old_era_headers = true;
        config.min_difficulty_history_epoch_count = 0;

        let dm = BlockDataManager::new(
            CacheConfig::default(),
            genesis,
            ledger_db,
            storage_manager,
            worker_pool,
            config,
            Arc::new(PowComputer::new(true)),
        );

        let mut boundary_headers = Vec::new();
        let mut executed_epoch_sets = BTreeMap::new();
        let mut era_header = BlockHeaderBuilder::new().with_height(20).build();
        for ep in 11u64..=20u64 {
            let hdr = BlockHeaderBuilder::new().with_height(ep).build();
            let h = hdr.hash();
            executed_epoch_sets.insert(ep, vec![h]);
            if ep == 20 {
                era_header = hdr;
            } else {
                boundary_headers.push((
                    h,
                    hdr,
                    LocalBlockInfo::new(BlockStatus::Valid, ep, 0),
                ));
            }
        }
        // Extra skipped/connector boundary header not listed in any executed set.
        let extra_hdr = BlockHeaderBuilder::new()
            .with_height(9)
            .with_nonce(999.into())
            .build();
        let extra_hash = extra_hdr.hash();
        boundary_headers.push((
            extra_hash,
            extra_hdr,
            LocalBlockInfo::new(BlockStatus::Valid, 9, 0),
        ));

        let era_hash = era_header.hash();
        dm.commit_checkpoint_bootstrap(
            &boundary_headers,
            era_hash,
            era_hash,
            era_header,
            LocalBlockInfo::new(BlockStatus::Valid, 20, 0),
            EpochExecutionContext {
                start_block_number: 50,
            },
            &executed_epoch_sets,
        )
        .expect("commit checkpoint bootstrap");

        assert_eq!(
            dm.db_manager.checkpoint_bootstrap_extra_hashes_from_db(),
            Ok(Some(vec![extra_hash]))
        );

        // Before metadata GC cursor passes boot_end (20), extra hash is retained.
        dm.gc_old_era_metadata_up_to(25);
        assert!(dm.db_manager.block_header_from_db(&extra_hash).is_some());
        assert!(dm.db_manager.local_block_info_from_db(&extra_hash).is_some());

        // While the current era checkpoint is still at boot_end (20), the
        // metadata cursor stops at 20 and extra hashes remain retained.
        dm.gc_old_era_metadata_up_to(30);
        assert!(dm.db_manager.block_header_from_db(&extra_hash).is_some());
        assert!(dm.db_manager.local_block_info_from_db(&extra_hash).is_some());

        // Once the era checkpoint moves past boot_end and metadata GC cursor
        // passes boot_end (20), extra hash is pruned and the index key is
        // removed.
        let next_era_hash = H256::from_low_u64_be(2400);
        dm.set_cur_consensus_era_genesis_hash(&next_era_hash, &next_era_hash);
        dm.gc_old_era_metadata_up_to(30);
        assert!(dm.db_manager.block_header_from_db(&extra_hash).is_none());
        assert!(dm.db_manager.local_block_info_from_db(&extra_hash).is_none());
        assert_eq!(
            dm.db_manager.checkpoint_bootstrap_extra_hashes_from_db(),
            Ok(None)
        );
    }

    #[test]
    fn test_gc_old_era_metadata_holds_cursor_on_incomplete_epoch_set() {
        let dir = TempDir::new("cfx_gc_incomplete_epoch_set");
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
                20,
            ))
            .unwrap(),
        );
        let worker_pool =
            Arc::new(Mutex::new(ThreadPool::with_name("test".into(), 1)));
        let machine = Arc::new(cfx_executor::machine::Machine::new_with_builtin(
            Default::default(),
            cfx_executor::machine::VmFactory::new(1024 * 32),
        ));
        let genesis = Arc::new(crate::genesis_block::genesis_block(
            &storage_manager,
            HashMap::new(),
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
        config.static_files_era_epoch_count = 4;
        config.prune_old_era_metadata = true;
        config.prune_old_era_headers = true;
        config.min_difficulty_history_epoch_count = 0;

        let dm = BlockDataManager::new(
            CacheConfig::default(),
            genesis,
            ledger_db,
            storage_manager,
            worker_pool,
            config,
            Arc::new(PowComputer::new(true)),
        );

        let ep2_hdr = BlockHeaderBuilder::new().with_height(2).build();
        let ep2_hash = ep2_hdr.hash();
        dm.insert_block_header(ep2_hash, Arc::new(ep2_hdr), true);
        dm.insert_local_block_info(
            &ep2_hash,
            LocalBlockInfo::new(BlockStatus::Valid, 2, 0),
        );
        // Only executed set exists for epoch 2 (skipped not yet written).
        dm.insert_executed_epoch_set_hashes_to_db(2, &vec![ep2_hash]);

        dm.gc_old_era_metadata_up_to(20);
        assert_eq!(
            dm.gc_progress.lock().next_metadata_prune_epoch,
            2,
            "cursor must stop at incomplete epoch 2 instead of skipping it"
        );
        assert!(dm.db_manager.block_header_from_db(&ep2_hash).is_some());

        // Once the skipped set lands, metadata GC prunes epoch 2 and advances.
        let ep2_skip_hdr = BlockHeaderBuilder::new()
            .with_height(2)
            .with_nonce(42.into())
            .build();
        let ep2_skip_hash = ep2_skip_hdr.hash();
        dm.insert_block_header(ep2_skip_hash, Arc::new(ep2_skip_hdr), true);
        dm.insert_local_block_info(
            &ep2_skip_hash,
            LocalBlockInfo::new(BlockStatus::Valid, 2, 0),
        );
        dm.insert_skipped_epoch_set_hashes_to_db(2, &vec![ep2_skip_hash]);

        dm.gc_old_era_metadata_up_to(20);
        assert_eq!(dm.gc_progress.lock().next_metadata_prune_epoch, 12);
        assert!(dm.db_manager.block_header_from_db(&ep2_hash).is_none());
        assert!(dm.db_manager.block_header_from_db(&ep2_skip_hash).is_none());
    }

    #[test]
    fn test_prune_extra_bootstrap_hashes_is_bounded_per_tick() {
        let dir = TempDir::new("cfx_gc_extra_bootstrap_bounded");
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
                20,
            ))
            .unwrap(),
        );
        let worker_pool =
            Arc::new(Mutex::new(ThreadPool::with_name("test".into(), 1)));
        let machine = Arc::new(cfx_executor::machine::Machine::new_with_builtin(
            Default::default(),
            cfx_executor::machine::VmFactory::new(1024 * 32),
        ));
        let genesis = Arc::new(crate::genesis_block::genesis_block(
            &storage_manager,
            HashMap::new(),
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
        config.static_files_era_epoch_count = 4;
        config.prune_old_era_metadata = true;
        config.prune_old_era_headers = true;
        config.min_difficulty_history_epoch_count = 0;

        let dm = BlockDataManager::new(
            CacheConfig::default(),
            genesis.clone(),
            ledger_db,
            storage_manager,
            worker_pool,
            config,
            Arc::new(PowComputer::new(true)),
        );
        *dm.checkpoint_bootstrap_range.write() = Some((1, 20));
        let total = MAX_EXTRA_BOOTSTRAP_HASHES_PER_TICK + 10;
        let mut extras = Vec::with_capacity(total);
        for i in 0..total {
            let hdr = BlockHeaderBuilder::new()
                .with_height(10)
                .with_nonce((i as u64).into())
                .build();
            let h = hdr.hash();
            dm.insert_block_header(h, Arc::new(hdr), true);
            dm.insert_local_block_info(
                &h,
                LocalBlockInfo::new(BlockStatus::Valid, 10, 0),
            );
            extras.push(h);
        }
        dm.db_manager
            .insert_checkpoint_bootstrap_extra_hashes_to_db(&extras);

        let next_era_hash = H256::from_low_u64_be(9999);
        dm.prune_checkpoint_bootstrap_extra_hashes(
            21,
            genesis.hash(),
            next_era_hash,
            next_era_hash,
        );
        let remaining = dm
            .db_manager
            .checkpoint_bootstrap_extra_hashes_from_db()
            .unwrap()
            .expect("10 extra hashes should remain after first tick");
        assert_eq!(remaining.len(), 10);
        assert!(dm
            .db_manager
            .block_header_from_db(&extras[0])
            .is_none());
        assert!(dm
            .db_manager
            .block_header_from_db(&extras[MAX_EXTRA_BOOTSTRAP_HASHES_PER_TICK])
            .is_some());

        dm.prune_checkpoint_bootstrap_extra_hashes(
            21,
            genesis.hash(),
            next_era_hash,
            next_era_hash,
        );
        assert_eq!(
            dm.db_manager.checkpoint_bootstrap_extra_hashes_from_db(),
            Ok(None)
        );
        assert!(dm
            .db_manager
            .block_header_from_db(&extras[MAX_EXTRA_BOOTSTRAP_HASHES_PER_TICK])
            .is_none());
    }
}
