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
    collections::{BTreeSet, HashMap, HashSet},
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
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::Duration,
};

lazy_static! {
    static ref TX_POOL_RECOVER_TIMER: Arc<dyn Meter> =
        register_meter_with_group("timer", "tx_pool::recover_public");
}

pub const NULLU64: u64 = !0;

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

const PRUNE_GENERATION_SHARDS: usize = 64;
const MAX_CACHE_FILL_RETRIES: usize = 2;

struct PruneGenerations {
    block_body: [AtomicU64; PRUNE_GENERATION_SHARDS],
    block_header: [AtomicU64; PRUNE_GENERATION_SHARDS],
    block_receipts: [AtomicU64; PRUNE_GENERATION_SHARDS],
    block_rewards: [AtomicU64; PRUNE_GENERATION_SHARDS],
    block_traces: [AtomicU64; PRUNE_GENERATION_SHARDS],
    local_block_info: [AtomicU64; PRUNE_GENERATION_SHARDS],
    blamed_roots: [AtomicU64; PRUNE_GENERATION_SHARDS],
    tx_index: [AtomicU64; PRUNE_GENERATION_SHARDS],
    commitment: [AtomicU64; PRUNE_GENERATION_SHARDS],
}

impl PruneGenerations {
    fn new() -> Self {
        let make_shards = || std::array::from_fn(|_| AtomicU64::new(0));
        Self {
            block_body: make_shards(),
            block_header: make_shards(),
            block_receipts: make_shards(),
            block_rewards: make_shards(),
            block_traces: make_shards(),
            local_block_info: make_shards(),
            blamed_roots: make_shards(),
            tx_index: make_shards(),
            commitment: make_shards(),
        }
    }

    #[inline]
    fn shard_for_hash(hash: &H256) -> usize {
        (hash.as_bytes()[0] as usize) & (PRUNE_GENERATION_SHARDS - 1)
    }

    #[inline]
    fn shard_for_u64(value: u64) -> usize {
        (value as usize) & (PRUNE_GENERATION_SHARDS - 1)
    }

    #[inline]
    fn block_body(&self, hash: &H256) -> &AtomicU64 {
        &self.block_body[Self::shard_for_hash(hash)]
    }

    #[inline]
    fn block_header(&self, hash: &H256) -> &AtomicU64 {
        &self.block_header[Self::shard_for_hash(hash)]
    }

    #[inline]
    fn block_receipts(&self, hash: &H256) -> &AtomicU64 {
        &self.block_receipts[Self::shard_for_hash(hash)]
    }

    #[inline]
    fn block_rewards(&self, hash: &H256) -> &AtomicU64 {
        &self.block_rewards[Self::shard_for_hash(hash)]
    }

    #[inline]
    fn block_traces(&self, hash: &H256) -> &AtomicU64 {
        &self.block_traces[Self::shard_for_hash(hash)]
    }

    #[inline]
    fn local_block_info(&self, hash: &H256) -> &AtomicU64 {
        &self.local_block_info[Self::shard_for_hash(hash)]
    }

    #[inline]
    fn blamed_roots(&self, height: u64) -> &AtomicU64 {
        &self.blamed_roots[Self::shard_for_u64(height)]
    }

    #[inline]
    fn tx_index(&self, hash: &H256) -> &AtomicU64 {
        &self.tx_index[Self::shard_for_hash(hash)]
    }

    #[inline]
    fn commitment(&self, hash: &H256) -> &AtomicU64 {
        &self.commitment[Self::shard_for_hash(hash)]
    }

    #[inline]
    fn bump_block_body(&self, hash: &H256) {
        self.block_body(hash).fetch_add(1, Ordering::AcqRel);
    }

    #[inline]
    fn bump_block_header(&self, hash: &H256) {
        self.block_header(hash).fetch_add(1, Ordering::AcqRel);
    }

    #[inline]
    fn bump_block_receipts(&self, hash: &H256) {
        self.block_receipts(hash).fetch_add(1, Ordering::AcqRel);
    }

    #[inline]
    fn bump_block_rewards(&self, hash: &H256) {
        self.block_rewards(hash).fetch_add(1, Ordering::AcqRel);
    }

    #[inline]
    fn bump_block_traces(&self, hash: &H256) {
        self.block_traces(hash).fetch_add(1, Ordering::AcqRel);
    }

    #[inline]
    fn bump_local_block_info(&self, hash: &H256) {
        self.local_block_info(hash).fetch_add(1, Ordering::AcqRel);
    }

    #[inline]
    fn bump_blamed_roots(&self, height: u64) {
        self.blamed_roots(height).fetch_add(1, Ordering::AcqRel);
    }

    #[inline]
    fn bump_tx_index(&self, hash: &H256) {
        self.tx_index(hash).fetch_add(1, Ordering::AcqRel);
    }

    #[inline]
    fn bump_commitment(&self, hash: &H256) {
        self.commitment(hash).fetch_add(1, Ordering::AcqRel);
    }

    fn hash_shard_mask(hashes: &[H256]) -> u64 {
        let mut mask = 0u64;
        for h in hashes {
            mask |= 1u64 << Self::shard_for_hash(h);
        }
        mask
    }

    fn bump_mask(shards: &[AtomicU64; PRUNE_GENERATION_SHARDS], mut mask: u64) {
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            shards[idx].fetch_add(1, Ordering::AcqRel);
            mask &= mask - 1;
        }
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
    #[ignore_malloc_size_of = "atomic flag"]
    freeze_in_progress: AtomicBool,
    #[ignore_malloc_size_of = "small deferred epoch set"]
    deferred_prune_epochs: Mutex<BTreeSet<u64>>,
    #[ignore_malloc_size_of = "small deferred epoch bucket index"]
    deferred_prune_active_buckets: Mutex<BTreeSet<u64>>,
    #[ignore_malloc_size_of = "atomic flag"]
    deferred_prune_needs_migration: AtomicBool,
    #[ignore_malloc_size_of = "atomic cursor"]
    deferred_prune_cursor: AtomicU64,
    #[ignore_malloc_size_of = "database gc mutex"]
    database_gc_lock: Mutex<()>,
    #[ignore_malloc_size_of = "sharded atomic counters"]
    prune_generations: PruneGenerations,
    #[ignore_malloc_size_of = "commitment prune lock"]
    commitment_prune_lock: RwLock<()>,
    #[ignore_malloc_size_of = "atomic flag"]
    pending_pruned_compaction: AtomicBool,
    #[ignore_malloc_size_of = "atomic flag"]
    pruned_since_compaction: AtomicBool,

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
            match StaticFileStore::open(&sf_dir) {
                Ok(store) => {
                    db_manager.set_static_files(Arc::new(store));
                }
                Err(e) => {
                    error!(
                        "Failed to open static files store at {:?}: {:?}",
                        sf_dir, e
                    );
                }
            }
        }
        let initial_gc_progress = match db_manager.gc_progress_state_from_db() {
            Some((
                next_to_process,
                gc_end,
                last_consensus_best_epoch,
                expected_end_consensus_best_epoch,
                pending_gc_target,
            )) => GCProgress {
                next_to_process,
                gc_end,
                last_consensus_best_epoch,
                expected_end_consensus_best_epoch,
                pending_gc_target,
            },
            None => {
                GCProgress::new(db_manager.gc_progress_from_db().unwrap_or(0))
            }
        };
        let has_deferred_buckets = db_manager.has_deferred_prune_buckets_in_db();
        let initial_deferred_prune_epochs: BTreeSet<u64> = db_manager
            .deferred_prune_epochs_from_db()
            .unwrap_or_default()
            .into_iter()
            .collect();
        let initial_deferred_buckets: BTreeSet<u64> =
            initial_deferred_prune_epochs
                .iter()
                .map(|ep| ep / db_manager::DEFERRED_PRUNE_BUCKET_SIZE)
                .collect();
        let deferred_prune_needs_migration =
            !initial_deferred_prune_epochs.is_empty() && !has_deferred_buckets;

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
            gc_progress: Arc::new(Mutex::new(initial_gc_progress)),
            freeze_in_progress: AtomicBool::new(false),
            deferred_prune_epochs: Mutex::new(initial_deferred_prune_epochs),
            deferred_prune_active_buckets: Mutex::new(initial_deferred_buckets),
            deferred_prune_needs_migration: AtomicBool::new(
                deferred_prune_needs_migration,
            ),
            deferred_prune_cursor: AtomicU64::new(0),
            database_gc_lock: Mutex::new(()),
            prune_generations: PruneGenerations::new(),
            commitment_prune_lock: RwLock::new(()),
            pending_pruned_compaction: AtomicBool::new(false),
            pruned_since_compaction: AtomicBool::new(false),
        };

        data_man.initialize_instance_id();

        let cur_era_genesis_hash =
            match data_man.db_manager.checkpoint_hashes_from_db() {
                None => true_genesis.hash(),
                Some((checkpoint_hash, stable_hash)) => {
                    if !data_man.has_complete_era_checkpoint_metadata(
                        &checkpoint_hash,
                        &stable_hash,
                    ) {
                        warn!(
                            "Incomplete era checkpoint anchor ({:?}, {:?}) in DB (missing header, stable header, execution context, or local block info); falling back to true genesis during startup",
                            checkpoint_hash, stable_hash
                        );
                        true_genesis.hash()
                    } else {
                        *data_man.cur_consensus_era_genesis_hash.write() =
                            checkpoint_hash;
                        *data_man.cur_consensus_era_stable_hash.write() =
                            stable_hash;
                        checkpoint_hash
                    }
                }
            };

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

        data_man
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
            self.prune_generations.bump_block_body(hash);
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
            Some(self.prune_generations.block_body(hash)),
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
        let prune_gen = self.prune_generations.block_traces(hash);
        for attempt in 0..=MAX_CACHE_FILL_RETRIES {
            let maybe_traces_in_mem = {
                let traces = self.block_traces.read();
                traces.get(hash).and_then(|traces_info| {
                    let data = traces_info.get_current_data();
                    if data.is_some() {
                        self.cache_man
                            .lock()
                            .note_used(CacheId::BlockTraces(*hash));
                    }
                    data
                })
            };
            if let Some(traces_with_epoch) = maybe_traces_in_mem {
                return Some(traces_with_epoch);
            }
            let gen_before = prune_gen.load(Ordering::Acquire);
            let traces_with_epoch = self.db_manager.block_traces_from_db(hash)?;
            let mut traces = self.block_traces.write();
            if prune_gen.load(Ordering::Acquire) != gen_before {
                drop(traces);
                if attempt < MAX_CACHE_FILL_RETRIES {
                    continue;
                }
                return Some(traces_with_epoch);
            }
            traces
                .entry(*hash)
                .or_insert(BlockTracesInfo::default())
                .insert_data(&traces_with_epoch.0, traces_with_epoch.1.clone());
            self.cache_man.lock().note_used(CacheId::BlockTraces(*hash));
            return Some(traces_with_epoch);
        }
        None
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
            Some(self.prune_generations.block_traces(hash)),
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
        let mut block_traces = self.block_traces.write();
        block_traces
            .entry(hash)
            .or_insert(BlockDataWithMultiVersion::default())
            .insert_current_data(&pivot_hash, result.1);
        self.cache_man.lock().note_used(CacheId::BlockTraces(hash));
    }

    /// remove block traces in memory cache and db
    pub fn remove_block_traces(&self, hash: &H256, remove_db: bool) {
        if remove_db {
            self.db_manager.remove_block_trace_from_db(hash);
            self.prune_generations.bump_block_traces(hash);
        }
        let mut block_traces = self.block_traces.write();
        block_traces.remove(hash);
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
            Some(self.prune_generations.block_header(hash)),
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
            self.prune_generations.bump_block_header(hash);
        }
        let mut block_headers = self.block_headers.write();
        block_headers.remove(hash);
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
        let mut compact_blocks = self.compact_blocks.write();
        compact_blocks.insert(hash, cb);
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
            Some(self.prune_generations.block_receipts(hash)),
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
        let mut block_receipts = self.block_receipts.write();
        block_receipts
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
        let mut block_rewards = self.block_rewards.write();
        block_rewards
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
            Some(self.prune_generations.block_rewards(hash)),
            |key| self.db_manager.block_reward_result_from_db(key),
            |key, result| {
                self.db_manager
                    .insert_block_reward_result_to_db(key, result)
            },
        )
    }

    pub fn remove_block_reward_result(&self, hash: &H256, remove_db: bool) {
        if remove_db {
            self.db_manager.remove_block_reward_result_from_db(hash);
            self.prune_generations.bump_block_rewards(hash);
        }
        let mut block_rewards = self.block_rewards.write();
        block_rewards.remove(hash);
        self.cache_man
            .lock()
            .note_removed(&CacheId::BlockRewards(*hash));
    }

    pub fn remove_block_result(&self, hash: &H256, remove_db: bool) {
        if remove_db {
            self.db_manager.remove_block_execution_result_from_db(hash);
            self.prune_generations.bump_block_receipts(hash);
        }
        {
            let mut block_receipts = self.block_receipts.write();
            block_receipts.remove(hash);
            self.cache_man
                .lock()
                .note_removed(&CacheId::BlockReceipts(*hash));
        }
        self.remove_block_reward_result(hash, remove_db);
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
                Some(self.prune_generations.tx_index(hash)),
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
            let mut transaction_indices = self.transaction_indices.write();
            transaction_indices.insert(hash.clone(), tx_index.clone());
            self.cache_man
                .lock()
                .note_used(CacheId::TransactionAddress(*hash));
        }
    }

    pub fn remove_transaction_index(&self, hash: &H256, remove_db: bool) {
        if remove_db {
            self.db_manager.remove_transaction_index_from_db(hash);
            self.prune_generations.bump_tx_index(hash);
        }
        let mut transaction_indices = self.transaction_indices.write();
        transaction_indices.remove(hash);
        self.cache_man
            .lock()
            .note_removed(&CacheId::TransactionAddress(*hash));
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
                None,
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
            let mut transaction_indices = self.transaction_indices.write();
            transaction_indices.insert(hash.clone(), tx_index.clone());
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
            let mut hash_by_block_number = self.hash_by_block_number.write();
            hash_by_block_number.insert(block_number, *block_hash);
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
            let mut hash_by_block_number = self.hash_by_block_number.write();
            hash_by_block_number.insert(block_number, *block_hash);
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
            Some(self.prune_generations.local_block_info(hash)),
        )
    }

    pub fn remove_local_block_info(&self, hash: &H256, remove_db: bool) {
        if remove_db {
            self.db_manager.remove_local_block_info_from_db(hash);
            self.prune_generations.bump_local_block_info(hash);
        }
        let mut local_block_info = self.local_block_info.write();
        local_block_info.remove(hash);
        self.cache_man
            .lock()
            .note_removed(&CacheId::LocalBlockInfo(*hash));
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
            Some(self.prune_generations.blamed_roots(height)),
        )
    }

    pub fn remove_blamed_header_verified_roots(&self, height: u64) {
        self.db_manager
            .remove_blamed_header_verified_roots_from_db(height);
        self.prune_generations.bump_blamed_roots(height);
        let mut roots = self.blamed_header_verified_roots.write();
        roots.remove(&height);
        self.cache_man
            .lock()
            .note_removed(&CacheId::BlamedHeaderVerifiedRoots(height));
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
        let mut write = in_mem.write();
        write.insert(key.clone(), value);
        if let Some(cache_id) = maybe_cache_id {
            self.cache_man.lock().note_used(cache_id);
        }
    }

    fn get<K, V, LoadF>(
        &self, key: &K, in_mem: &RwLock<HashMap<K, V>>, load_f: LoadF,
        maybe_cache_id: Option<CacheId>, prune_gen: Option<&AtomicU64>,
    ) -> Option<V>
    where
        K: Clone + Eq + Hash,
        V: Clone,
        LoadF: Fn(&K) -> Option<V>,
    {
        for attempt in 0..=MAX_CACHE_FILL_RETRIES {
            if let Some(value) = in_mem.read().get(key) {
                return Some(value.clone());
            }
            let gen_before = prune_gen.map(|g| g.load(Ordering::Acquire));
            let value = load_f(key)?;
            if let Some(cache_id) = maybe_cache_id.clone() {
                let mut write = in_mem.write();
                if prune_gen.zip(gen_before).is_some_and(|(g, before)| {
                    g.load(Ordering::Acquire) != before
                }) {
                    drop(write);
                    if attempt < MAX_CACHE_FILL_RETRIES {
                        continue;
                    }
                    // Bounded retry hit: return the value loaded before the
                    // concurrent prune without repopulating the cache.
                    return Some(value);
                }
                write.insert(key.clone(), value.clone());
                self.cache_man.lock().note_used(cache_id);
            }
            return Some(value);
        }
        None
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
        let mut write = in_mem.write();
        write
            .entry(key)
            .or_insert(BlockDataWithMultiVersion::default())
            .insert_current_data(version, result.1);
        self.cache_man.lock().note_used(cache_id);
    }

    fn get_version<K, Ver, V, LoadF, InsertF>(
        &self, key: &K, version: &Ver,
        in_mem: &RwLock<HashMap<K, BlockDataWithMultiVersion<Ver, V>>>,
        update_current_version: bool, maybe_cache_id: Option<CacheId>,
        prune_gen: Option<&AtomicU64>, load_f: LoadF, insert_f: InsertF,
    ) -> Option<V>
    where
        K: Eq + Hash + Clone,
        Ver: Eq + Copy + PartialEq + std::fmt::Display,
        V: Clone,
        LoadF: Fn(&K) -> Option<DataVersionTuple<Ver, V>>,
        InsertF: Fn(&K, &DataVersionTuple<Ver, V>),
    {
        for attempt in 0..=MAX_CACHE_FILL_RETRIES {
            if let Some(versions) = in_mem.write().get_mut(key) {
                if let Some((value, is_current_version)) =
                    versions.get_data_at_version(version)
                {
                    if update_current_version && !is_current_version {
                        versions.set_current_version(*version);
                        insert_f(
                            key,
                            &DataVersionTuple(*version, value.clone()),
                        );
                    }
                    if let Some(cache_id) = maybe_cache_id {
                        self.cache_man.lock().note_used(cache_id);
                    }
                    return Some(value);
                }
            }
            let gen_before = prune_gen.map(|g| g.load(Ordering::Acquire));
            let DataVersionTuple(version_in_db, res) = load_f(key)?;
            if version_in_db != *version {
                debug!(
                    "Version from db {} does not match required {}",
                    version_in_db, version
                );
                return None;
            }
            if let Some(cache_id) = maybe_cache_id.clone() {
                let mut write = in_mem.write();
                if prune_gen.zip(gen_before).is_some_and(|(g, before)| {
                    g.load(Ordering::Acquire) != before
                }) {
                    drop(write);
                    if attempt < MAX_CACHE_FILL_RETRIES {
                        continue;
                    }
                    return Some(res);
                }
                write
                    .entry(key.clone())
                    .or_insert(BlockDataWithMultiVersion::default())
                    .insert_data(version, res.clone());
                self.cache_man.lock().note_used(cache_id);
            }
            return Some(res);
        }
        None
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
        let prune_gen = self.prune_generations.commitment(block_hash);
        for _ in 0..=MAX_CACHE_FILL_RETRIES {
            let gen_before = prune_gen.load(Ordering::Acquire);
            let commitment = self
                .db_manager
                .epoch_execution_commitment_from_db(block_hash)?;
            let mut commitments = self.epoch_execution_commitments.write();
            if prune_gen.load(Ordering::Acquire) != gen_before {
                drop(commitments);
                continue;
            }
            commitments.insert(*block_hash, commitment.clone());
            return Some(commitment);
        }
        // Synchronized fallback after repeated concurrent shard prunes.
        let _guard = self.commitment_prune_lock.read();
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
        self.prune_generations.bump_commitment(block_hash);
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
        let cache_manager = self.cache_man.lock().tracking_size(malloc_ops);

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

    pub fn earliest_epoch_with_block_body(&self) -> u64 {
        match self.config.additional_maintained_block_body_epoch_count {
            Some(defer) => self.gc_progress.lock().gc_end - defer as u64,
            None => 0,
        }
    }

    pub fn earliest_epoch_with_execution_result(&self) -> u64 {
        match self
            .config
            .additional_maintained_execution_result_epoch_count
        {
            Some(defer) => self.gc_progress.lock().gc_end - defer as u64,
            None => 0,
        }
    }

    pub fn earliest_epoch_with_trace(&self) -> u64 {
        match self.config.additional_maintained_trace_epoch_count {
            Some(defer) => self.gc_progress.lock().gc_end - defer as u64,
            None => 0,
        }
    }

    pub fn is_historical_prefix_empty(&self) -> bool {
        self.get_instance_id() == 0
            && self.db_manager.terminals_from_db().is_none()
            && self.db_manager.is_epoch_numbers_empty()
    }

    pub fn advance_gc_progress_for_fresh_checkpoint(&self, era_epoch: u64) {
        let empty_prefix = self.is_historical_prefix_empty();
        let mut gc_progress = self.gc_progress.lock();
        if Self::update_gc_progress_for_fresh_checkpoint(
            &mut gc_progress,
            era_epoch,
            empty_prefix,
        ) {
            self.db_manager.insert_gc_progress_state_to_db(
                gc_progress.next_to_process,
                gc_progress.gc_end,
                gc_progress.last_consensus_best_epoch,
                gc_progress.expected_end_consensus_best_epoch,
                gc_progress.pending_gc_target,
            );
        }
    }

    pub fn has_complete_era_checkpoint_metadata(
        &self, checkpoint_hash: &H256, stable_hash: &H256,
    ) -> bool {
        if *checkpoint_hash == self.true_genesis.hash() {
            return *stable_hash == self.true_genesis.hash()
                || self.block_header_by_hash(stable_hash).is_some();
        }
        self.get_epoch_execution_context(checkpoint_hash).is_some()
            && self.block_header_by_hash(checkpoint_hash).is_some()
            && self.block_header_by_hash(stable_hash).is_some()
            && self
                .db_manager
                .local_block_info_from_db(checkpoint_hash)
                .is_some()
    }

    pub fn recover_era_checkpoint(&self, era_epoch: u64) {
        let empty_prefix = self.is_historical_prefix_empty();
        let mut gc_progress = self.gc_progress.lock();
        if !Self::update_gc_progress_for_fresh_checkpoint(
            &mut gc_progress,
            era_epoch,
            empty_prefix,
        ) {
            gc_progress.gc_end =
                gc_progress.gc_end.max(gc_progress.next_to_process);
        }
        self.db_manager.insert_gc_progress_state_to_db(
            gc_progress.next_to_process,
            gc_progress.gc_end,
            gc_progress.last_consensus_best_epoch,
            gc_progress.expected_end_consensus_best_epoch,
            gc_progress.pending_gc_target,
        );
    }

    pub fn apply_era_checkpoint(
        &self, era_epoch: u64, cur_era_hash: &H256, next_era_hash: &H256,
    ) {
        let empty_prefix = self.is_historical_prefix_empty();
        let mut gc_progress = self.gc_progress.lock();
        Self::update_gc_progress_for_fresh_checkpoint(
            &mut gc_progress,
            era_epoch,
            empty_prefix,
        );
        self.db_manager
            .insert_checkpoint_hashes_and_gc_progress_state_to_db(
                cur_era_hash,
                next_era_hash,
                gc_progress.next_to_process,
                gc_progress.gc_end,
                gc_progress.last_consensus_best_epoch,
                gc_progress.expected_end_consensus_best_epoch,
                gc_progress.pending_gc_target,
            );
    }

    fn update_gc_progress_for_fresh_checkpoint(
        gc_progress: &mut GCProgress, era_epoch: u64, empty_prefix: bool,
    ) -> bool {
        if gc_progress.next_to_process >= era_epoch {
            return false;
        }
        if empty_prefix {
            gc_progress.next_to_process = era_epoch;
            gc_progress.gc_end = gc_progress.gc_end.max(era_epoch);
            gc_progress.pending_gc_target = None;
        } else {
            gc_progress.gc_end = gc_progress.gc_end.max(era_epoch);
            let target_best = gc_progress
                .last_consensus_best_epoch
                .saturating_add(1)
                .max(era_epoch);
            gc_progress.pending_gc_target =
                Some((gc_progress.gc_end, target_best));
        }
        true
    }

    pub fn new_checkpoint(
        &self, new_checkpoint_height: u64, best_epoch_number: u64,
    ) {
        let mut gc_progress = self.gc_progress.lock();
        gc_progress.gc_end = new_checkpoint_height;
        gc_progress.last_consensus_best_epoch = best_epoch_number;
        gc_progress.expected_end_consensus_best_epoch = best_epoch_number
            + self.config.checkpoint_gc_time_in_epoch_count as u64;
        // Preserve any unfinished target from an earlier capped GC tick,
        // bounded by the new `gc_end`.
        gc_progress.pending_gc_target = gc_progress.pending_gc_target.and_then(
            |(target_end, target_best)| {
                let bounded_end = target_end.min(new_checkpoint_height);
                if gc_progress.next_to_process < bounded_end {
                    Some((bounded_end, target_best.max(best_epoch_number)))
                } else {
                    None
                }
            },
        );
        self.db_manager.insert_gc_progress_state_to_db(
            gc_progress.next_to_process,
            gc_progress.gc_end,
            gc_progress.last_consensus_best_epoch,
            gc_progress.expected_end_consensus_best_epoch,
            gc_progress.pending_gc_target,
        );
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
            let Some(hashes) = self.all_epoch_set_hashes_from_db(ep) else {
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

        let stats = FreezeStats {
            era_id,
            headers: store.write_era_segment(StaticFileKind::Headers, era_id, headers)?,
            bodies: store.write_era_segment(StaticFileKind::Bodies, era_id, bodies)?,
            receipts: store.write_era_segment(StaticFileKind::Receipts, era_id, receipts)?,
            traces: store.write_era_segment(StaticFileKind::Traces, era_id, traces)?,
            tx_indices: store.write_era_segment(StaticFileKind::TxIndices, era_id, tx_indices)?,
        };
        store.mark_era_frozen(era_id)?;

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
        let next_era = store.next_era_to_freeze();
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
        let era_len = self.config.static_files_era_epoch_count;
        let mut froze_any = false;
        for era_id in next_era..=target_era {
            let start_epoch = era_id * era_len;
            let end_epoch = start_epoch + era_len;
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
        self.database_gc_with_protected(best_epoch, |_| false);
    }

    pub fn database_gc_with_protected<F>(
        &self, best_epoch: u64, is_protected: F,
    ) where F: Fn(&H256) -> bool {
        self.database_gc_with_batch_pruner(best_epoch, |candidates| {
            self.prune_old_era_metadata_candidates(candidates, &is_protected)
        });
    }

    fn persist_deferred_prune_delta(
        &self, completed: &[u64], newly_deferred: &[u64],
    ) {
        if completed.is_empty() && newly_deferred.is_empty() {
            return;
        }
        let migrate_legacy = self
            .deferred_prune_needs_migration
            .swap(false, Ordering::AcqRel);
        let bucket_size = db_manager::DEFERRED_PRUNE_BUCKET_SIZE;
        let (dirty_buckets, active_buckets_update) = {
            let mut deferred = self.deferred_prune_epochs.lock();
            let mut active_buckets = self.deferred_prune_active_buckets.lock();
            let mut dirty_ids = BTreeSet::new();
            if migrate_legacy {
                dirty_ids.extend(active_buckets.iter().copied());
            }
            for &ep in completed {
                if deferred.remove(&ep) {
                    dirty_ids.insert(ep / bucket_size);
                }
            }
            for &ep in newly_deferred {
                if deferred.insert(ep) {
                    dirty_ids.insert(ep / bucket_size);
                }
            }
            let mut dirty_buckets = Vec::with_capacity(dirty_ids.len());
            let mut buckets_changed = migrate_legacy;
            for bucket in dirty_ids {
                let start = bucket.saturating_mul(bucket_size);
                let end = start.saturating_add(bucket_size);
                let epochs: Vec<u64> =
                    deferred.range(start..end).copied().collect();
                if epochs.is_empty() {
                    if active_buckets.remove(&bucket) {
                        buckets_changed = true;
                    }
                } else if active_buckets.insert(bucket) {
                    buckets_changed = true;
                }
                dirty_buckets.push((bucket, epochs));
            }
            let active_buckets_update = if buckets_changed {
                Some(active_buckets.iter().copied().collect::<Vec<u64>>())
            } else {
                None
            };
            (dirty_buckets, active_buckets_update)
        };
        if !dirty_buckets.is_empty() || active_buckets_update.is_some() {
            self.db_manager.update_deferred_prune_epochs_in_db(
                &dirty_buckets,
                active_buckets_update.as_ref(),
                migrate_legacy,
            );
        }
    }

    pub fn database_gc_with_batch_pruner<F>(
        &self, best_epoch: u64, mut prune_batch: F,
    ) -> bool
    where F: FnMut(&[(u64, Vec<H256>)]) -> Vec<u64> {
        const MAX_DEFERRED_PRUNE_RETRIES_PER_TICK: usize = 64;
        const MAX_FRESH_GC_EPOCHS_PER_TICK: u64 = 256;
        const MAX_SCANNED_GC_EPOCHS_PER_TICK: u64 = 4096;
        const PRUNE_METADATA_BATCH_SIZE: usize = 32;

        let Some(_gc_guard) = self.database_gc_lock.try_lock() else {
            debug!("Skip overlapping database GC tick");
            return false;
        };

        let metadata_pruning_enabled = self.config.prune_old_era_metadata
            && self.config.static_files_era_epoch_count > 0;
        let mut completed = Vec::new();
        if metadata_pruning_enabled {
            let next_to_process = self.gc_progress.lock().next_to_process;
            let threshold = 2 * self.config.static_files_era_epoch_count;
            let eligible_end = next_to_process.saturating_sub(threshold);
            let pending_deferred: Vec<u64> = if eligible_end == 0 {
                Vec::new()
            } else {
                let deferred = self.deferred_prune_epochs.lock();
                if deferred.is_empty() {
                    Vec::new()
                } else {
                    let cursor =
                        self.deferred_prune_cursor.load(Ordering::Relaxed);
                    let start_cursor = if cursor < eligible_end {
                        cursor
                    } else {
                        0
                    };
                    let mut batch = Vec::with_capacity(
                        deferred.len().min(MAX_DEFERRED_PRUNE_RETRIES_PER_TICK),
                    );
                    for &ep in deferred.range(start_cursor..eligible_end) {
                        batch.push(ep);
                        if batch.len() >= MAX_DEFERRED_PRUNE_RETRIES_PER_TICK {
                            break;
                        }
                    }
                    if batch.len() < MAX_DEFERRED_PRUNE_RETRIES_PER_TICK {
                        for &ep in deferred.range(..start_cursor) {
                            batch.push(ep);
                            if batch.len()
                                >= MAX_DEFERRED_PRUNE_RETRIES_PER_TICK
                            {
                                break;
                            }
                        }
                    }
                    if let Some(last) = batch.last() {
                        self.deferred_prune_cursor
                            .store(last.saturating_add(1), Ordering::Relaxed);
                    }
                    batch
                }
            };
            for chunk in pending_deferred.chunks(PRUNE_METADATA_BATCH_SIZE) {
                let candidates =
                    self.load_old_era_metadata_prune_candidates(chunk);
                let deferred_in_chunk: HashSet<u64> = if candidates.is_empty() {
                    HashSet::new()
                } else {
                    prune_batch(&candidates).into_iter().collect()
                };
                for &ep in chunk {
                    if !deferred_in_chunk.contains(&ep) {
                        completed.push(ep);
                    }
                }
            }
        }

        let (maybe_range, target_best_epoch) = {
            let gc_progress = self.gc_progress.lock();
            if let Some((target_end, target_best)) =
                gc_progress.pending_gc_target
            {
                let bounded_end = target_end.min(gc_progress.gc_end);
                if gc_progress.next_to_process < bounded_end {
                    (
                        Some((gc_progress.next_to_process, bounded_end)),
                        target_best,
                    )
                } else {
                    (gc_progress.get_gc_base_range(best_epoch), best_epoch)
                }
            } else {
                (gc_progress.get_gc_base_range(best_epoch), best_epoch)
            }
        };
        debug!("Start database GC, range={:?}", maybe_range);
        let mut newly_deferred = Vec::new();
        if let Some((start, raw_end)) = maybe_range {
            let mut range_epochs_to_prune: Vec<(u64, Vec<H256>)> = Vec::new();
            let (end, capped) = if self.db_manager.is_epoch_numbers_empty() {
                (raw_end, false)
            } else {
                let mut epoch_cache = GcEpochLookupCache::default();
                let mut active_epochs = 0u64;
                let mut scanned_epochs = 0u64;
                let mut base_epoch = start;
                while base_epoch < raw_end
                    && active_epochs < MAX_FRESH_GC_EPOCHS_PER_TICK
                    && scanned_epochs < MAX_SCANNED_GC_EPOCHS_PER_TICK
                {
                    let had_work = self.gc_base_epoch_with_pruner(
                        base_epoch,
                        &mut epoch_cache,
                        &mut |ep, hashes| {
                            range_epochs_to_prune.push((ep, hashes));
                            false
                        },
                    );
                    if had_work {
                        active_epochs += 1;
                    }
                    scanned_epochs += 1;
                    base_epoch += 1;
                }
                epoch_cache.log_missing_summary(start, base_epoch);
                (base_epoch, base_epoch < raw_end)
            };
            for chunk in range_epochs_to_prune.chunks(PRUNE_METADATA_BATCH_SIZE)
            {
                newly_deferred.extend(prune_batch(chunk));
            }
            self.persist_deferred_prune_delta(&completed, &newly_deferred);
            let mut gc_progress = self.gc_progress.lock();
            gc_progress.next_to_process = gc_progress.next_to_process.max(end);
            if capped {
                let bounded_end = raw_end.min(gc_progress.gc_end);
                let existing = gc_progress.pending_gc_target;
                let (merged_end, merged_best) = match existing {
                    Some((ex_end, ex_best)) => (
                        ex_end.min(gc_progress.gc_end).max(bounded_end),
                        ex_best
                            .max(target_best_epoch)
                            .max(gc_progress.last_consensus_best_epoch),
                    ),
                    None => (
                        bounded_end,
                        target_best_epoch
                            .max(gc_progress.last_consensus_best_epoch),
                    ),
                };
                gc_progress.pending_gc_target =
                    if gc_progress.next_to_process < merged_end {
                        Some((merged_end, merged_best))
                    } else {
                        None
                    };
            } else {
                gc_progress.pending_gc_target =
                    gc_progress.pending_gc_target.and_then(|(ex_end, ex_best)| {
                        let bounded_end = ex_end.min(gc_progress.gc_end);
                        if gc_progress.next_to_process < bounded_end {
                            Some((bounded_end, ex_best))
                        } else {
                            None
                        }
                    });
                gc_progress.last_consensus_best_epoch =
                    target_best_epoch.max(gc_progress.last_consensus_best_epoch);
            }
            self.db_manager.insert_gc_progress_state_to_db(
                gc_progress.next_to_process,
                gc_progress.gc_end,
                gc_progress.last_consensus_best_epoch,
                gc_progress.expected_end_consensus_best_epoch,
                gc_progress.pending_gc_target,
            );
            let has_more_pending = gc_progress.pending_gc_target.is_some();
            debug!("Database GC progress: {:?}", gc_progress);
            drop(gc_progress);

            let era_len = self.config.static_files_era_epoch_count;
            if era_len > 0 && end / era_len > start / era_len {
                self.pending_pruned_compaction.store(true, Ordering::Release);
            }
            if !has_more_pending
                && self.pending_pruned_compaction.swap(false, Ordering::AcqRel)
                && self.pruned_since_compaction.swap(false, Ordering::AcqRel)
            {
                self.db_manager.compact_pruned_tables();
            }
            has_more_pending
        } else {
            if !completed.is_empty() {
                self.persist_deferred_prune_delta(&completed, &[]);
            }
            false
        }
    }

    /// Garbage collect different types of data in the corresponding epoch based
    /// on `base_epoch` and the `additional_maintained*` parameters of these
    /// data types.
    #[cfg(test)]
    fn gc_base_epoch(&self, base_epoch: u64) {
        self.gc_base_epoch_with_protected(base_epoch, |_| false);
    }

    #[cfg(test)]
    fn gc_base_epoch_with_protected<F>(&self, base_epoch: u64, is_protected: F)
    where F: Fn(&H256) -> bool {
        let mut epoch_cache = GcEpochLookupCache::default();
        self.gc_base_epoch_with_pruner(
            base_epoch,
            &mut epoch_cache,
            &mut |epoch_to_prune, epoch_blocks| {
                !self
                    .prune_old_era_metadata_candidates(
                        &[(epoch_to_prune, epoch_blocks)],
                        &is_protected,
                    )
                    .is_empty()
            },
        );
    }

    fn gc_base_epoch_with_pruner<F>(
        &self, base_epoch: u64, epoch_cache: &mut GcEpochLookupCache,
        prune_epoch: &mut F,
    ) -> bool
    where F: FnMut(u64, Vec<H256>) -> bool {
        // We must GC tx index before block body, otherwise we may be unable to
        // get the transactions in this epoch.
        let mut had_work = false;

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
            let epoch_blocks = match epoch_cache.get(self, epoch_to_remove) {
                None => return,
                Some(epoch_blocks) => epoch_blocks,
            };
            had_work = true;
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
                epoch_blocks.iter().copied().collect();

            if self.config.persist_tx_index {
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
                let mut removed_any = false;
                for tx in transaction_set {
                    if should_remove(tx) {
                        self.remove_transaction_index(
                            &tx, true, /* remove_db */
                        );
                        removed_any = true;
                    }
                }
                if removed_any {
                    self.pruned_since_compaction
                        .store(true, Ordering::Release);
                }
            } else {
                let mut transaction_indices = self.transaction_indices.write();
                for tx in transaction_set {
                    let should_remove = if self.config.strict_tx_index_gc {
                        transaction_indices.get(&tx).is_some_and(|tx_index| {
                            epoch_block_set.contains(&tx_index.block_hash)
                        })
                    } else {
                        transaction_indices.contains_key(&tx)
                    };
                    if should_remove {
                        transaction_indices.remove(&tx);
                        self.cache_man
                            .lock()
                            .note_removed(&CacheId::TransactionAddress(tx));
                    }
                }
            }
        };

        gc_tx_index();

        had_work |= self.gc_epoch_with_defer(
            base_epoch,
            self.config.additional_maintained_block_body_epoch_count,
            epoch_cache,
            |h| self.remove_block_body(h, true /* remove_db */),
        );
        had_work |= self.gc_epoch_with_defer(
            base_epoch,
            self.config
                .additional_maintained_execution_result_epoch_count,
            epoch_cache,
            |h| self.remove_block_result(h, true /* remove_db */),
        );
        had_work |= self.gc_epoch_with_defer(
            base_epoch,
            self.config.additional_maintained_reward_epoch_count,
            epoch_cache,
            |h| self.remove_block_reward_result(h, true /* remove_db */),
        );
        had_work |= self.gc_epoch_with_defer(
            base_epoch,
            self.config.additional_maintained_trace_epoch_count,
            epoch_cache,
            |h| self.remove_block_traces(h, true /* remove_db */),
        );

        if self.config.prune_old_era_metadata {
            let era_len = self.config.static_files_era_epoch_count;
            if era_len > 0 && base_epoch > 2 * era_len {
                let threshold = 2 * era_len;
                let epoch_to_prune = base_epoch - threshold;
                if epoch_cache.get(self, epoch_to_prune).is_some() {
                    let epoch_blocks = if self.safe_to_remove_epoch_set() {
                        epoch_cache.take(epoch_to_prune)
                    } else {
                        epoch_cache
                            .get(self, epoch_to_prune)
                            .map(|s| s.to_vec())
                    };
                    if let Some(epoch_blocks) = epoch_blocks {
                        had_work = true;
                        prune_epoch(epoch_to_prune, epoch_blocks);
                    }
                }
            }
        }
        had_work
    }

    pub fn load_old_era_metadata_prune_candidates(
        &self, epochs: &[u64],
    ) -> Vec<(u64, Vec<H256>)> {
        if !self.config.prune_old_era_metadata
            || self.config.static_files_era_epoch_count == 0
        {
            return Vec::new();
        }
        let mut candidates = Vec::new();
        for &epoch in epochs {
            if let Some(epoch_blocks) = self.all_epoch_set_hashes_from_db(epoch)
            {
                candidates.push((epoch, epoch_blocks));
            }
        }
        candidates
    }

    fn safe_to_remove_epoch_set(&self) -> bool {
        let threshold = 2 * self.config.static_files_era_epoch_count;
        [
            self.config.additional_maintained_block_body_epoch_count,
            self.config.additional_maintained_execution_result_epoch_count,
            self.config.additional_maintained_reward_epoch_count,
            self.config.additional_maintained_trace_epoch_count,
            self.config.additional_maintained_transaction_index_epoch_count,
        ]
        .into_iter()
        .flatten()
        .all(|defer| (defer as u64) <= threshold)
    }

    fn commit_old_era_metadata_deletes(
        &self, hashes_to_delete: &[H256], epoch_sets_to_remove: &[u64],
    ) {
        if hashes_to_delete.is_empty() && epoch_sets_to_remove.is_empty() {
            return;
        }
        // Hold `commitment_prune_lock` across DB delete, shard generation
        // bumps, and in-memory eviction so fallback readers stay serialized
        // against pruning while fast-path readers remain lock-free.
        let _commitment_guard = self.commitment_prune_lock.write();
        self.db_manager.batch_remove_old_era_metadata_from_db(
            hashes_to_delete,
            self.config.prune_old_era_headers,
            epoch_sets_to_remove,
        );
        let shard_mask = PruneGenerations::hash_shard_mask(hashes_to_delete);
        PruneGenerations::bump_mask(
            &self.prune_generations.commitment,
            shard_mask,
        );
        PruneGenerations::bump_mask(
            &self.prune_generations.local_block_info,
            shard_mask,
        );
        if self.config.prune_old_era_headers {
            PruneGenerations::bump_mask(
                &self.prune_generations.block_header,
                shard_mask,
            );
            PruneGenerations::bump_mask(
                &self.prune_generations.block_body,
                shard_mask,
            );
        }
        self.pruned_since_compaction.store(true, Ordering::Release);
        for h in hashes_to_delete {
            self.remove_epoch_execution_context(h);
            self.remove_epoch_execution_commitment(h);
            self.remove_local_block_info(h, false /* remove_db */);
            if self.config.prune_old_era_headers {
                self.remove_block_header(h, false /* remove_db */);
                self.remove_block_body(h, false /* remove_db */);
            }
        }
    }

    pub fn prepare_old_era_metadata_epoch_prune<F>(
        &self, epoch_blocks: &[H256], mut is_protected: F,
    ) -> Option<(Vec<H256>, bool)>
    where F: FnMut(&H256) -> bool {
        if !self.config.prune_old_era_metadata
            || self.config.static_files_era_epoch_count == 0
        {
            return None;
        }
        let true_genesis = self.true_genesis.hash();
        let cur_era_genesis = self.get_cur_consensus_era_genesis_hash();
        let cur_era_stable = self.get_cur_consensus_era_stable_hash();
        let mut has_true_genesis = false;
        let mut hashes_to_delete = Vec::with_capacity(epoch_blocks.len());
        for h in epoch_blocks {
            if *h == true_genesis {
                has_true_genesis = true;
                continue;
            }
            if *h == cur_era_genesis || *h == cur_era_stable || is_protected(h)
            {
                return None;
            }
            hashes_to_delete.push(*h);
        }
        Some((
            hashes_to_delete,
            !has_true_genesis && self.safe_to_remove_epoch_set(),
        ))
    }

    pub fn prune_old_era_metadata_hash_chunk<F>(
        &self, hash_chunk: &[H256], epoch_set_to_remove: Option<u64>,
        mut is_protected: F,
    ) -> bool
    where F: FnMut(&H256) -> bool {
        if !self.config.prune_old_era_metadata
            || self.config.static_files_era_epoch_count == 0
        {
            return false;
        }
        let true_genesis = self.true_genesis.hash();
        let cur_era_genesis = self.get_cur_consensus_era_genesis_hash();
        let cur_era_stable = self.get_cur_consensus_era_stable_hash();
        for h in hash_chunk {
            if *h == true_genesis {
                continue;
            }
            if *h == cur_era_genesis || *h == cur_era_stable || is_protected(h)
            {
                return true;
            }
        }
        let filtered: Vec<H256> = hash_chunk
            .iter()
            .copied()
            .filter(|h| *h != true_genesis)
            .collect();
        let epoch_sets = epoch_set_to_remove
            .map(|ep| vec![ep])
            .unwrap_or_default();
        self.commit_old_era_metadata_deletes(&filtered, &epoch_sets);
        false
    }

    pub fn prune_old_era_metadata_candidates<F>(
        &self, candidates: &[(u64, Vec<H256>)], mut is_protected: F,
    ) -> Vec<u64>
    where F: FnMut(&H256) -> bool {
        if !self.config.prune_old_era_metadata
            || self.config.static_files_era_epoch_count == 0
            || candidates.is_empty()
        {
            return Vec::new();
        }
        let safe_to_remove_epoch_set = self.safe_to_remove_epoch_set();
        let true_genesis = self.true_genesis.hash();
        let cur_era_genesis = self.get_cur_consensus_era_genesis_hash();
        let cur_era_stable = self.get_cur_consensus_era_stable_hash();
        let mut deferred = Vec::new();
        let mut hashes_to_delete = Vec::new();
        let mut epoch_sets_to_remove = Vec::new();

        for (epoch_to_prune, epoch_blocks) in candidates {
            let mut has_true_genesis = false;
            let mut is_epoch_deferred = false;
            // Check all hashes before staging any delete so a single protected
            // hash or movable era anchor defers the whole epoch without
            // repeatedly deleting siblings or losing track after era advance.
            for h in epoch_blocks {
                if *h == true_genesis {
                    has_true_genesis = true;
                    continue;
                }
                if *h == cur_era_genesis
                    || *h == cur_era_stable
                    || is_protected(h)
                {
                    is_epoch_deferred = true;
                    break;
                }
            }
            if is_epoch_deferred {
                deferred.push(*epoch_to_prune);
                continue;
            }
            for h in epoch_blocks {
                if *h != true_genesis {
                    hashes_to_delete.push(*h);
                }
            }
            if !has_true_genesis && safe_to_remove_epoch_set {
                epoch_sets_to_remove.push(*epoch_to_prune);
            }
        }

        self.commit_old_era_metadata_deletes(
            &hashes_to_delete,
            &epoch_sets_to_remove,
        );
        deferred
    }

    pub fn prune_old_era_metadata_for_epoch<F>(
        &self, epoch_to_prune: u64, is_protected: F,
    ) -> bool
    where F: FnMut(&H256) -> bool {
        let candidates =
            self.load_old_era_metadata_prune_candidates(&[epoch_to_prune]);
        !self
            .prune_old_era_metadata_candidates(&candidates, is_protected)
            .is_empty()
    }

    fn gc_epoch_with_defer<F>(
        &self, epoch_number: u64, maybe_defer_epochs: Option<usize>,
        epoch_cache: &mut GcEpochLookupCache, gc_func: F,
    ) -> bool
    where F: Fn(&H256) -> () {
        if let Some(defer_epochs) = maybe_defer_epochs {
            if epoch_number > defer_epochs as u64 {
                let epoch_to_remove = epoch_number - defer_epochs as u64;
                if let Some(epoch_set) = epoch_cache.get(self, epoch_to_remove)
                {
                    if !epoch_set.is_empty() {
                        self.pruned_since_compaction
                            .store(true, Ordering::Release);
                    }
                    for b in epoch_set {
                        gc_func(b);
                    }
                    return true;
                }
            }
        }
        false
    }
}

#[derive(Default)]
struct GcEpochLookupCache {
    epoch_sets: HashMap<u64, Vec<H256>>,
    missing_epochs: HashSet<u64>,
    missing_min: Option<u64>,
    missing_max: Option<u64>,
}

impl GcEpochLookupCache {
    fn get(&mut self, dm: &BlockDataManager, epoch: u64) -> Option<&[H256]> {
        if self.missing_epochs.contains(&epoch) {
            return None;
        }
        if !self.epoch_sets.contains_key(&epoch) {
            match dm.all_epoch_set_hashes_from_db(epoch) {
                Some(hashes) => {
                    self.epoch_sets.insert(epoch, hashes);
                }
                None => {
                    self.missing_epochs.insert(epoch);
                    self.missing_min =
                        Some(self.missing_min.map_or(epoch, |m| m.min(epoch)));
                    self.missing_max =
                        Some(self.missing_max.map_or(epoch, |m| m.max(epoch)));
                    return None;
                }
            }
        }
        self.epoch_sets.get(&epoch).map(|v| v.as_slice())
    }

    fn take(&mut self, epoch: u64) -> Option<Vec<H256>> {
        self.epoch_sets.remove(&epoch)
    }

    fn log_missing_summary(&self, start_base: u64, end_base: u64) {
        if !self.missing_epochs.is_empty() {
            warn!(
                "GC skipped {} missing epoch set(s) in range [{}..={}] (base_epochs {}..{})",
                self.missing_epochs.len(),
                self.missing_min.unwrap_or(0),
                self.missing_max.unwrap_or(0),
                start_base,
                end_base
            );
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

        // Epoch 1 protected via predicate keeps header, metadata, and epoch set.
        let h1_protected = populate_epoch(1);
        dm.gc_base_epoch_with_protected(9, |h| *h == h1_protected);
        assert!(dm.db_manager.block_header_from_db(&h1_protected).is_some());
        assert!(dm.db_manager.local_block_info_from_db(&h1_protected).is_some());
        assert!(dm.all_epoch_set_hashes_from_db(1).is_some());

        // database_gc_with_protected persists skipped epoch and retries it
        // once protection expires even without a new GC progress range.
        {
            let mut gc = dm.gc_progress.lock();
            gc.next_to_process = 9;
            gc.gc_end = 10;
            gc.last_consensus_best_epoch = 10;
            gc.expected_end_consensus_best_epoch = 11;
        }
        // Verify a single protected hash defers the whole epoch without
        // deleting its unprotected sibling.
        let h1_sibling_header = BlockHeaderBuilder::new()
            .with_height(1)
            .with_nonce(999.into())
            .build();
        let h1_sibling = h1_sibling_header.hash();
        dm.insert_block_header(h1_sibling, Arc::new(h1_sibling_header), true);
        dm.insert_local_block_info(
            &h1_sibling,
            LocalBlockInfo::new(BlockStatus::Valid, 1, dm.get_instance_id()),
        );
        dm.db_manager
            .insert_executed_epoch_set_hashes_to_db(1, &vec![h1_protected, h1_sibling]);

        dm.database_gc_with_protected(11, |h| *h == h1_protected);
        assert_eq!(dm.db_manager.gc_progress_from_db(), Some(10));
        assert_eq!(dm.db_manager.deferred_prune_epochs_from_db(), Some(vec![1]));
        assert!(dm.db_manager.local_block_info_from_db(&h1_protected).is_some());
        assert!(dm.db_manager.local_block_info_from_db(&h1_sibling).is_some());

        // Re-running with no new range retries epoch 1 and clears deferred list.
        dm.database_gc_with_protected(11, |_| false);
        assert_eq!(dm.db_manager.deferred_prune_epochs_from_db(), Some(vec![]));
        assert!(dm.db_manager.block_header_from_db(&h1_protected).is_none());
        assert!(dm.db_manager.local_block_info_from_db(&h1_protected).is_none());
        assert!(dm.db_manager.block_header_from_db(&h1_sibling).is_none());
        assert!(dm.db_manager.local_block_info_from_db(&h1_sibling).is_none());
        assert!(dm.all_epoch_set_hashes_from_db(1).is_none());

        // Pruning epoch 3 (cur_era_genesis) and epoch 4 (cur_era_stable)
        // preserves and defers them until consensus era advances.
        {
            let mut gc = dm.gc_progress.lock();
            gc.next_to_process = 11;
            gc.gc_end = 12;
            gc.last_consensus_best_epoch = 11;
            gc.expected_end_consensus_best_epoch = 12;
        }
        dm.database_gc_with_protected(12, |_| false);
        assert!(dm.db_manager.block_header_from_db(&h3_era_genesis).is_some());
        assert!(dm.db_manager.local_block_info_from_db(&h3_era_genesis).is_some());
        assert!(dm.all_epoch_set_hashes_from_db(3).is_some());
        assert!(dm
            .db_manager
            .deferred_prune_epochs_from_db()
            .unwrap_or_default()
            .contains(&3));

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

        // Once consensus era advances past epoch 3, the deferred epoch is
        // retried and cleaned up.
        dm.set_cur_consensus_era_genesis_hash(&h5_recent, &h5_recent);
        dm.database_gc_with_protected(12, |_| false);
        assert!(dm.db_manager.block_header_from_db(&h3_era_genesis).is_none());
        assert!(dm.db_manager.local_block_info_from_db(&h3_era_genesis).is_none());
        assert!(dm.all_epoch_set_hashes_from_db(3).is_none());
        assert!(!dm
            .db_manager
            .deferred_prune_epochs_from_db()
            .unwrap_or_default()
            .contains(&3));

        // Deferred prune retries are age-checked, bounded, and rotate across ticks.
        {
            let mut gc = dm.gc_progress.lock();
            gc.next_to_process = 200;
            gc.gc_end = 200;
        }
        {
            let mut deferred = dm.deferred_prune_epochs.lock();
            deferred.clear();
            for ep in 1..=100 {
                deferred.insert(ep);
                if dm.all_epoch_set_hashes_from_db(ep).is_none() {
                    dm.db_manager
                        .insert_executed_epoch_set_hashes_to_db(ep, &vec![]);
                    dm.db_manager
                        .insert_skipped_epoch_set_hashes_to_db(ep, &vec![]);
                }
            }
            // Too recent under current threshold (195 + 8 >= 200).
            deferred.insert(195);
        }
        dm.deferred_prune_cursor.store(0, Ordering::Relaxed);
        let mut seen1 = Vec::new();
        dm.database_gc_with_batch_pruner(12, |batch| {
            let eps: Vec<u64> = batch.iter().map(|(ep, _)| *ep).collect();
            seen1.extend_from_slice(&eps);
            eps
        });
        assert_eq!(seen1.len(), 64);
        assert_eq!(seen1[0], 1);
        assert_eq!(seen1[63], 64);
        assert!(!seen1.contains(&195));
        assert!(dm.deferred_prune_epochs.lock().contains(&195));

        let mut seen2 = Vec::new();
        dm.database_gc_with_batch_pruner(12, |batch| {
            let eps: Vec<u64> = batch.iter().map(|(ep, _)| *ep).collect();
            seen2.extend_from_slice(&eps);
            eps
        });
        assert_eq!(seen2.len(), 64);
        assert_eq!(seen2[0], 65);
        assert!(seen2.contains(&100));
        assert!(seen2.contains(&1));
        assert!(!seen2.contains(&195));

        // Overlapping GC ticks are skipped without calling the pruner.
        let mut called_while_locked = false;
        {
            let _guard = dm.database_gc_lock.lock();
            dm.database_gc_with_batch_pruner(12, |_| {
                called_while_locked = true;
                Vec::new()
            });
        }
        assert!(!called_while_locked);

        // Fresh GC range is capped at 256 active epochs per tick and preserves the
        // original proportional target across repeated ticks at an
        // intermediate consensus height (500 total, not 256 + 256 + 244 = 756).
        dm.deferred_prune_epochs.lock().clear();
        for ep in 0..500u64 {
            if dm.all_epoch_set_hashes_from_db(ep).is_none() {
                dm.db_manager
                    .insert_executed_epoch_set_hashes_to_db(ep, &vec![]);
                dm.db_manager
                    .insert_skipped_epoch_set_hashes_to_db(ep, &vec![]);
            }
        }
        {
            let mut gc = dm.gc_progress.lock();
            gc.next_to_process = 0;
            gc.gc_end = 1000;
            gc.last_consensus_best_epoch = 0;
            gc.expected_end_consensus_best_epoch = 1000;
            gc.pending_gc_target = None;
        }
        assert!(dm.database_gc_with_batch_pruner(500, |_| Vec::new()));
        {
            let gc = dm.gc_progress.lock();
            assert_eq!(gc.next_to_process, 257);
            assert_eq!(gc.last_consensus_best_epoch, 0);
            assert_eq!(gc.pending_gc_target, Some((500, 500)));
        }
        assert_eq!(
            dm.db_manager.gc_progress_state_from_db(),
            Some((257, 1000, 0, 1000, Some((500, 500))))
        );
        assert!(!dm.database_gc_with_batch_pruner(500, |_| Vec::new()));
        {
            let gc = dm.gc_progress.lock();
            assert_eq!(gc.next_to_process, 500);
            assert_eq!(gc.last_consensus_best_epoch, 500);
            assert_eq!(gc.pending_gc_target, None);
        }
        assert_eq!(
            dm.db_manager.gc_progress_state_from_db(),
            Some((500, 1000, 500, 1000, None))
        );
        assert!(!dm.database_gc_with_batch_pruner(500, |_| Vec::new()));
        {
            let gc = dm.gc_progress.lock();
            assert_eq!(gc.next_to_process, 500);
            assert_eq!(gc.last_consensus_best_epoch, 500);
            assert_eq!(gc.pending_gc_target, None);
        }

        // Fresh checkpoint fast-forwards next_to_process and gc_end past the
        // absent prefix only when history is empty; when historical data exists
        // it retains next_to_process and schedules the prefix for GC.
        {
            let mut gc = dm.gc_progress.lock();
            gc.next_to_process = 0;
            gc.gc_end = 0;
            gc.last_consensus_best_epoch = 0;
            gc.expected_end_consensus_best_epoch = 0;
            gc.pending_gc_target = None;
        }
        assert!(!dm.is_historical_prefix_empty());
        dm.advance_gc_progress_for_fresh_checkpoint(20_000);
        {
            let gc = dm.gc_progress.lock();
            assert_eq!(gc.next_to_process, 0);
            assert_eq!(gc.gc_end, 20_000);
            assert_eq!(gc.pending_gc_target, Some((20_000, 20_000)));
        }
        assert_eq!(
            dm.db_manager.gc_progress_state_from_db(),
            Some((0, 20_000, 0, 0, Some((20_000, 20_000))))
        );

        // Coalesced compaction flags stay pending across capped multi-era
        // slices and clear on drain without compacting empty scans.
        dm.pending_pruned_compaction.store(false, Ordering::Release);
        dm.pruned_since_compaction.store(false, Ordering::Release);
        {
            let mut gc = dm.gc_progress.lock();
            gc.next_to_process = 1000;
            gc.gc_end = 10_000;
            gc.last_consensus_best_epoch = 1000;
            gc.expected_end_consensus_best_epoch = 10_000;
            gc.pending_gc_target = None;
        }
        assert!(dm.database_gc_with_batch_pruner(10_000, |_| Vec::new()));
        assert!(dm.pending_pruned_compaction.load(Ordering::Acquire));
        assert!(!dm.pruned_since_compaction.load(Ordering::Acquire));
        assert!(dm.database_gc_with_batch_pruner(10_000, |_| Vec::new()));
        assert!(dm.pending_pruned_compaction.load(Ordering::Acquire));
        assert!(!dm.database_gc_with_batch_pruner(10_000, |_| Vec::new()));
        assert!(!dm.pending_pruned_compaction.load(Ordering::Acquire));

        // Oversized epoch chunked pruning defers whole epoch if any block is
        // protected, deletes in chunks when unprotected, and preserves the
        // epoch set if a later chunk becomes protected.
        let mut big_hashes = Vec::with_capacity(150);
        for i in 0..150u64 {
            let hdr = BlockHeaderBuilder::new()
                .with_height(20)
                .with_nonce((10_000 + i).into())
                .build();
            let h = hdr.hash();
            dm.insert_block_header(h, Arc::new(hdr), true);
            dm.insert_local_block_info(
                &h,
                LocalBlockInfo::new(
                    BlockStatus::Valid,
                    20,
                    dm.get_instance_id(),
                ),
            );
            big_hashes.push(h);
        }
        dm.db_manager
            .insert_executed_epoch_set_hashes_to_db(20, &big_hashes);
        dm.db_manager
            .insert_skipped_epoch_set_hashes_to_db(20, &vec![]);
        assert!(dm
            .prepare_old_era_metadata_epoch_prune(&big_hashes, |h| {
                *h == big_hashes[140]
            })
            .is_none());
        let (prepared, remove_ep) = dm
            .prepare_old_era_metadata_epoch_prune(&big_hashes, |_| false)
            .expect("unprotected oversized epoch should prepare");
        assert!(remove_ep);
        assert_eq!(prepared.len(), 150);
        // First chunk deletes 64 hashes and keeps epoch set.
        assert!(!dm.prune_old_era_metadata_hash_chunk(
            &prepared[..64],
            None,
            |_| false
        ));
        assert!(dm.all_epoch_set_hashes_from_db(20).is_some());
        assert!(dm.db_manager.block_header_from_db(&prepared[0]).is_none());
        assert!(dm.db_manager.block_header_from_db(&prepared[64]).is_some());
        // If chunk 2 hits a protected hash, it defers and leaves epoch set.
        assert!(dm.prune_old_era_metadata_hash_chunk(
            &prepared[64..128],
            None,
            |h| *h == prepared[100]
        ));
        assert!(dm.all_epoch_set_hashes_from_db(20).is_some());
        // Once unprotected, remaining chunks delete all hashes and epoch set.
        assert!(!dm.prune_old_era_metadata_hash_chunk(
            &prepared[64..128],
            None,
            |_| false
        ));
        assert!(!dm.prune_old_era_metadata_hash_chunk(
            &prepared[128..],
            Some(20),
            |_| false
        ));
        assert!(dm.all_epoch_set_hashes_from_db(20).is_none());
        assert!(dm.db_manager.block_header_from_db(&prepared[149]).is_none());

        // Sharded per-table prune generations prevent unrelated deletes from
        // restarting `get()`, and bounded retry caps restarts without caching
        // stale records.
        let hdr_race = BlockHeaderBuilder::new()
            .with_height(21)
            .with_nonce(55_555.into())
            .build();
        let h_race = hdr_race.hash();
        let h_race_arc = Arc::new(hdr_race);
        let hdr_gen_before = dm
            .prune_generations
            .block_header(&h_race)
            .load(Ordering::Acquire);
        let body_gen_before = dm
            .prune_generations
            .block_body(&h_race)
            .load(Ordering::Acquire);
        dm.insert_block_header(h_race, h_race_arc.clone(), true);
        dm.remove_block_header(&h_race, true);
        assert!(
            dm.prune_generations
                .block_header(&h_race)
                .load(Ordering::Acquire)
                > hdr_gen_before
        );
        assert_eq!(
            dm.prune_generations
                .block_body(&h_race)
                .load(Ordering::Acquire),
            body_gen_before
        );
        // Unrelated block-body prune must not restart a header cache miss.
        let unrelated_calls = std::sync::atomic::AtomicUsize::new(0);
        let unrelated_res = dm.get(
            &h_race,
            &dm.block_headers,
            |_| {
                unrelated_calls.fetch_add(1, Ordering::AcqRel);
                dm.prune_generations.bump_block_body(&h_race);
                Some(h_race_arc.clone())
            },
            Some(CacheId::BlockHeader(h_race)),
            Some(dm.prune_generations.block_header(&h_race)),
        );
        assert!(unrelated_res.is_some());
        assert_eq!(unrelated_calls.load(Ordering::Acquire), 1);
        dm.remove_block_header(&h_race, false);

        // Concurrent same-shard prune retries and sees None on attempt 2.
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let res = dm.get(
            &h_race,
            &dm.block_headers,
            |_| {
                if calls.fetch_add(1, Ordering::AcqRel) == 0 {
                    dm.prune_generations.bump_block_header(&h_race);
                    Some(h_race_arc.clone())
                } else {
                    None
                }
            },
            Some(CacheId::BlockHeader(h_race)),
            Some(dm.prune_generations.block_header(&h_race)),
        );
        assert!(res.is_none());
        assert_eq!(calls.load(Ordering::Acquire), 2);
        assert!(!dm.block_headers.read().contains_key(&h_race));

        // Continuous same-shard bumps terminate after MAX_CACHE_FILL_RETRIES + 1
        // attempts and do not repopulate the cache.
        let spam_calls = std::sync::atomic::AtomicUsize::new(0);
        let spam_res = dm.get(
            &h_race,
            &dm.block_headers,
            |_| {
                spam_calls.fetch_add(1, Ordering::AcqRel);
                dm.prune_generations.bump_block_header(&h_race);
                Some(h_race_arc.clone())
            },
            Some(CacheId::BlockHeader(h_race)),
            Some(dm.prune_generations.block_header(&h_race)),
        );
        assert!(spam_res.is_some());
        assert_eq!(
            spam_calls.load(Ordering::Acquire),
            MAX_CACHE_FILL_RETRIES + 1
        );
        assert!(!dm.block_headers.read().contains_key(&h_race));

        // `new_checkpoint` preserves an unfinished target from a capped GC
        // tick bounded by the new `gc_end`.
        {
            let mut gc = dm.gc_progress.lock();
            gc.next_to_process = 256;
            gc.gc_end = 1000;
            gc.last_consensus_best_epoch = 500;
            gc.expected_end_consensus_best_epoch = 2000;
            gc.pending_gc_target = Some((1000, 1000));
        }
        dm.new_checkpoint(800, 1200);
        {
            let gc = dm.gc_progress.lock();
            assert_eq!(gc.gc_end, 800);
            assert_eq!(gc.last_consensus_best_epoch, 1200);
            assert_eq!(gc.pending_gc_target, Some((800, 1200)));
        }
        assert!(!dm.database_gc_with_batch_pruner(1200, |_| Vec::new()));
        {
            let gc = dm.gc_progress.lock();
            assert_eq!(gc.next_to_process, 800);
            assert_eq!(gc.pending_gc_target, None);
        }

        // Candidate loading skips absent epochs and batched pruning removes
        // unprotected epochs together while deferring protected epochs without
        // deleting their siblings.
        let h610 = populate_epoch(610);
        let h611 = populate_epoch(611);
        let h611_sib_header = BlockHeaderBuilder::new()
            .with_height(611)
            .with_nonce(777.into())
            .build();
        let h611_sib = h611_sib_header.hash();
        dm.insert_block_header(h611_sib, Arc::new(h611_sib_header), true);
        dm.insert_local_block_info(
            &h611_sib,
            LocalBlockInfo::new(BlockStatus::Valid, 611, dm.get_instance_id()),
        );
        dm.db_manager
            .insert_executed_epoch_set_hashes_to_db(611, &vec![h611, h611_sib]);

        let candidates =
            dm.load_old_era_metadata_prune_candidates(&[609, 610, 611, 612]);
        assert_eq!(
            candidates.iter().map(|(ep, _)| *ep).collect::<Vec<_>>(),
            vec![610, 611]
        );
        let deferred_eps =
            dm.prune_old_era_metadata_candidates(&candidates, |h| *h == h611);
        assert_eq!(deferred_eps, vec![611]);
        assert!(dm.db_manager.block_header_from_db(&h610).is_none());
        assert!(dm.db_manager.local_block_info_from_db(&h610).is_none());
        assert!(dm.all_epoch_set_hashes_from_db(610).is_none());
        assert!(dm.db_manager.block_header_from_db(&h611).is_some());
        assert!(dm.db_manager.block_header_from_db(&h611_sib).is_some());
        assert!(dm.db_manager.local_block_info_from_db(&h611_sib).is_some());
        assert!(dm.all_epoch_set_hashes_from_db(611).is_some());

        // Chunked deferred_prune_epochs persistence round-trips across buckets.
        dm.deferred_prune_epochs.lock().clear();
        dm.deferred_prune_active_buckets.lock().clear();
        dm.persist_deferred_prune_delta(&[], &[5, 2050]);
        assert_eq!(
            dm.db_manager.deferred_prune_epochs_from_db(),
            Some(vec![5, 2050])
        );
        dm.persist_deferred_prune_delta(&[5], &[]);
        assert_eq!(
            dm.db_manager.deferred_prune_epochs_from_db(),
            Some(vec![2050])
        );
        dm.persist_deferred_prune_delta(&[2050], &[]);
        assert_eq!(
            dm.db_manager.deferred_prune_epochs_from_db(),
            Some(vec![])
        );
    }

    #[test]
    fn test_gc_evicts_cached_tx_index_and_full_block_on_header_prune() {
        let dir = TempDir::new("cfx_gc_cache_evict");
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
            "gc_evict_test".into(),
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
            true, /* persist_tx_index */
            false,
            Duration::from_secs(60),
            DbType::Rocksdb,
        );
        config.additional_maintained_block_body_epoch_count = Some(100);
        config.additional_maintained_execution_result_epoch_count = Some(0);
        config.additional_maintained_reward_epoch_count = Some(0);
        config.additional_maintained_trace_epoch_count = Some(0);
        config.additional_maintained_transaction_index_epoch_count = Some(0);
        config.strict_tx_index_gc = false;
        config.static_files_era_epoch_count = 4;
        config.prune_old_era_metadata = true;
        config.prune_old_era_headers = true;

        let dm = BlockDataManager::new(
            CacheConfig::default(),
            genesis,
            ledger_db,
            storage_manager,
            worker_pool,
            config,
            Arc::new(PowComputer::new(true)),
        );

        use cfxkey::KeyPairGenerator;
        use primitives::transaction::native_transaction::NativeTransaction;
        let keypair = cfxkey::Random.generate().unwrap();
        let tx = primitives::Transaction::from(NativeTransaction {
            nonce: 0.into(),
            gas_price: 1.into(),
            gas: 21000.into(),
            action: primitives::Action::Call(cfx_types::Address::zero()),
            value: 0.into(),
            storage_limit: 0,
            epoch_height: 1,
            chain_id: 1,
            data: vec![],
        })
        .sign(keypair.secret());
        let tx_hash = tx.hash();
        let header = BlockHeaderBuilder::new().with_height(1).build();
        let block = Arc::new(Block::new(header, vec![Arc::new(tx)]));
        let block_hash = block.hash();
        dm.insert_block(block, true);
        dm.insert_local_block_info(
            &block_hash,
            LocalBlockInfo::new(BlockStatus::Valid, 1, dm.get_instance_id()),
        );
        dm.db_manager
            .insert_executed_epoch_set_hashes_to_db(1, &vec![block_hash]);
        dm.db_manager
            .insert_skipped_epoch_set_hashes_to_db(1, &vec![]);
        dm.insert_transaction_index(
            &tx_hash,
            &TransactionIndex {
                block_hash,
                real_index: 0,
                is_phantom: false,
                rpc_index: Some(0),
            },
        );

        // Populate both caches before GC runs.
        assert!(dm.transaction_index_by_hash(&tx_hash, true).is_some());
        assert!(dm.block_by_hash(&block_hash, true).is_some());

        // GC at base_epoch = 10: tx index for epoch 1 is deleted and must be
        // evicted from memory; header for epoch 1 (10 - 8 = 2 >= 1) is pruned
        // on base_epoch = 9, which must evict the cached full block while
        // keeping its retained body on disk.
        dm.gc_base_epoch(1);
        dm.gc_base_epoch(9);
        assert!(dm.transaction_index_by_hash(&tx_hash, false).is_none());
        assert!(dm.db_manager.transaction_index_from_db(&tx_hash).is_none());
        assert!(dm.db_manager.block_header_from_db(&block_hash).is_none());
        assert!(dm.block_by_hash(&block_hash, false).is_none());
        assert!(dm.db_manager.block_body_from_db(&block_hash).is_some());
    }

    #[test]
    fn test_gc_evicts_memory_only_tx_index_strict() {
        let dir = TempDir::new("cfx_gc_mem_tx_index");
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
            "gc_mem_tx_test".into(),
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
            false, /* persist_tx_index */
            false,
            Duration::from_secs(60),
            DbType::Rocksdb,
        );
        config.additional_maintained_block_body_epoch_count = Some(100);
        config.additional_maintained_transaction_index_epoch_count = Some(0);
        config.strict_tx_index_gc = true;

        let dm = BlockDataManager::new(
            CacheConfig::default(),
            genesis,
            ledger_db,
            storage_manager,
            worker_pool,
            config,
            Arc::new(PowComputer::new(true)),
        );

        use cfxkey::KeyPairGenerator;
        use primitives::transaction::native_transaction::NativeTransaction;
        let make_tx = |nonce: u64| {
            let keypair = cfxkey::Random.generate().unwrap();
            Arc::new(
                primitives::Transaction::from(NativeTransaction {
                    nonce: nonce.into(),
                    gas_price: 1.into(),
                    gas: 21000.into(),
                    action: primitives::Action::Call(cfx_types::Address::zero()),
                    value: 0.into(),
                    storage_limit: 0,
                    epoch_height: 1,
                    chain_id: 1,
                    data: vec![],
                })
                .sign(keypair.secret()),
            )
        };
        let tx1 = make_tx(0);
        let tx_reexec = make_tx(1);
        let tx1_hash = tx1.hash();
        let tx_reexec_hash = tx_reexec.hash();

        let block1 = Arc::new(Block::new(
            BlockHeaderBuilder::new().with_height(1).build(),
            vec![tx1, tx_reexec.clone()],
        ));
        let block1_hash = block1.hash();
        let block2 = Arc::new(Block::new(
            BlockHeaderBuilder::new().with_height(2).build(),
            vec![tx_reexec],
        ));
        let block2_hash = block2.hash();

        dm.insert_block(block1, true);
        dm.insert_block(block2, true);
        dm.db_manager
            .insert_executed_epoch_set_hashes_to_db(1, &vec![block1_hash]);
        dm.db_manager
            .insert_skipped_epoch_set_hashes_to_db(1, &vec![]);
        dm.db_manager
            .insert_executed_epoch_set_hashes_to_db(2, &vec![block2_hash]);
        dm.db_manager
            .insert_skipped_epoch_set_hashes_to_db(2, &vec![]);

        // `tx1` is executed in epoch 1; `tx_reexec` is re-executed in epoch 2.
        dm.insert_transaction_index(
            &tx1_hash,
            &TransactionIndex {
                block_hash: block1_hash,
                real_index: 0,
                is_phantom: false,
                rpc_index: Some(0),
            },
        );
        dm.insert_transaction_index(
            &tx_reexec_hash,
            &TransactionIndex {
                block_hash: block2_hash,
                real_index: 0,
                is_phantom: false,
                rpc_index: Some(0),
            },
        );

        dm.pruned_since_compaction.store(false, Ordering::Release);
        dm.gc_base_epoch(1);

        assert!(dm.transaction_indices.read().get(&tx1_hash).is_none());
        assert!(dm.transaction_indices.read().get(&tx_reexec_hash).is_some());
        assert!(!dm.pruned_since_compaction.load(Ordering::Acquire));
    }

    #[test]
    fn test_gc_evicts_reward_and_trace_caches_and_bumps_generations() {
        let dir = TempDir::new("cfx_gc_reward_trace");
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
            "gc_reward_trace_test".into(),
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
        // Keep execution results longer so reward/trace GC runs independently.
        config.additional_maintained_execution_result_epoch_count = None;
        config.additional_maintained_reward_epoch_count = Some(1);
        config.additional_maintained_trace_epoch_count = Some(1);

        let dm = BlockDataManager::new(
            CacheConfig::default(),
            genesis,
            ledger_db,
            storage_manager,
            worker_pool,
            config,
            Arc::new(PowComputer::new(true)),
        );

        let block_hash = H256::from_low_u64_be(0x777);
        let pivot_hash = H256::from_low_u64_be(0x888);
        dm.db_manager
            .insert_executed_epoch_set_hashes_to_db(1, &vec![block_hash]);
        dm.db_manager
            .insert_skipped_epoch_set_hashes_to_db(1, &vec![]);

        let reward = BlockRewardResult {
            total_reward: 100.into(),
            base_reward: 80.into(),
            tx_fee: 20.into(),
        };
        dm.insert_block_reward_result(block_hash, &pivot_hash, reward, true);
        dm.insert_block_traces(
            block_hash,
            BlockExecTraces(vec![]),
            pivot_hash,
            true,
        );
        // Warm both caches.
        assert!(dm
            .block_reward_result_by_hash_with_epoch(
                &block_hash,
                &pivot_hash,
                false,
                true
            )
            .is_some());
        assert!(dm.block_traces_by_hash(&block_hash).is_some());

        let reward_gen_before = dm
            .prune_generations
            .block_rewards(&block_hash)
            .load(Ordering::Acquire);
        let trace_gen_before = dm
            .prune_generations
            .block_traces(&block_hash)
            .load(Ordering::Acquire);

        dm.gc_base_epoch(2);

        assert!(dm.block_rewards.read().get(&block_hash).is_none());
        assert!(dm.block_traces.read().get(&block_hash).is_none());
        assert!(dm
            .db_manager
            .block_reward_result_from_db(&block_hash)
            .is_none());
        assert!(dm.db_manager.block_traces_from_db(&block_hash).is_none());
        assert!(
            dm.prune_generations
                .block_rewards(&block_hash)
                .load(Ordering::Acquire)
                > reward_gen_before
        );
        assert!(
            dm.prune_generations
                .block_traces(&block_hash)
                .load(Ordering::Acquire)
                > trace_gen_before
        );
    }
}
