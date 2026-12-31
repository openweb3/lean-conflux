use crate::{
    block_data_manager::{
        db_decode_list, db_encode_list,
        static_files::{StaticFileKind, StaticFileStore},
        BlamedHeaderVerifiedRoots, BlockExecutionResultWithEpoch,
        BlockRewardResult, BlockTracesWithEpoch, CheckpointHashes,
        DataVersionTuple, EpochExecutionContext, LocalBlockInfo, PosRewardInfo,
    },
    db::{
        COL_BLAMED_HEADER_VERIFIED_ROOTS, COL_BLOCKS, COL_BLOCK_TRACES,
        COL_EPOCH_NUMBER, COL_HASH_BY_BLOCK_NUMBER, COL_MISC,
        COL_REWARD_BY_POS_EPOCH, COL_TX_INDEX,
    },
    pow::PowComputer,
    verification::VerificationConfig,
};
use byteorder::{ByteOrder, LittleEndian};
use cfx_internal_common::{
    DatabaseDecodable, DatabaseEncodable, EpochExecutionCommitment,
};
use cfx_storage::{
    storage_db::{
        KeyValueDbAsAnyTrait, KeyValueDbTrait, KeyValueDbTraitRead,
        KeyValueDbTraitSingleWriter, KeyValueDbTraitTransactional,
        KeyValueDbTransactionTrait,
    },
    KvdbRocksdb, KvdbSqlite, KvdbSqliteStatements,
};
use cfx_types::H256;
use db::SystemDB;
use malloc_size_of::{MallocSizeOf, MallocSizeOfOps};
use primitives::{Block, BlockHeader, SignedTransaction, TransactionIndex};
use rlp::Rlp;
use std::{
    collections::HashMap,
    fs,
    path::Path,
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc,
    },
};
use strum::IntoEnumIterator;
use strum_macros::EnumIter;

const LOCAL_BLOCK_INFO_SUFFIX_BYTE: u8 = 1;
const BLOCK_BODY_SUFFIX_BYTE: u8 = 2;
const BLOCK_EXECUTION_RESULT_SUFFIX_BYTE: u8 = 3;
const EPOCH_EXECUTION_CONTEXT_SUFFIX_BYTE: u8 = 4;
const EPOCH_CONSENSUS_EXECUTION_INFO_SUFFIX_BYTE: u8 = 5;
const EPOCH_EXECUTED_BLOCK_SET_SUFFIX_BYTE: u8 = 6;
const EPOCH_SKIPPED_BLOCK_SET_SUFFIX_BYTE: u8 = 7;
const BLOCK_REWARD_RESULT_SUFFIX_BYTE: u8 = 8;
const BLOCK_TERMINAL_KEY: &[u8] = b"block_terminals";
const DEFERRED_TERMINAL_KEY: &[u8] = b"deferred_block_terminals";
const DEFERRED_TERMINAL_ENTRY_PREFIX: &[u8] = b"deferred_block_terminal:";
const GC_PROGRESS_KEY: &[u8] = b"gc_progress";
const METADATA_GC_PROGRESS_KEY: &[u8] = b"metadata_gc_progress";
const CHECKPOINT_SYNC_IN_PROGRESS_KEY: &[u8] = b"checkpoint_sync_in_progress";
const CHECKPOINT_BOOTSTRAP_RANGE_KEY: &[u8] = b"checkpoint_bootstrap_range";
const CHECKPOINT_BOOTSTRAP_EXTRA_HASHES_KEY: &[u8] =
    b"checkpoint_bootstrap_extra_hashes";

#[derive(Clone, Copy, Hash, Ord, PartialOrd, Eq, PartialEq, EnumIter)]
enum DBTable {
    Misc,
    Blocks,
    Transactions,
    EpochNumbers,
    BlamedHeaderVerifiedRoots,
    BlockTraces,
    HashByBlockNumber,
    RewardByPosEpoch,
}

fn rocks_db_col(table: DBTable) -> u32 {
    match table {
        DBTable::Misc => COL_MISC,
        DBTable::Blocks => COL_BLOCKS,
        DBTable::Transactions => COL_TX_INDEX,
        DBTable::EpochNumbers => COL_EPOCH_NUMBER,
        DBTable::BlamedHeaderVerifiedRoots => COL_BLAMED_HEADER_VERIFIED_ROOTS,
        DBTable::BlockTraces => COL_BLOCK_TRACES,
        DBTable::HashByBlockNumber => COL_HASH_BY_BLOCK_NUMBER,
        DBTable::RewardByPosEpoch => COL_REWARD_BY_POS_EPOCH,
    }
}

fn sqlite_db_table(table: DBTable) -> String {
    match table {
        DBTable::Misc => "misc",
        DBTable::Blocks => "blocks",
        DBTable::Transactions => "transactions",
        DBTable::EpochNumbers => "epoch_numbers",
        DBTable::BlamedHeaderVerifiedRoots => "blamed_header_verified_roots",
        DBTable::BlockTraces => "block_traces",
        DBTable::HashByBlockNumber => "hash_by_block_number",
        DBTable::RewardByPosEpoch => "reward_by_pos_epoch",
    }
    .into()
}

/// Collects DB puts belonging to a single executed epoch so they can be
/// committed in one RocksDB `WriteBatch` instead of one synchronous write per
/// transaction / block / reward / commitment.
#[derive(Default)]
pub struct EpochDbBatch {
    ops: Vec<(DBTable, Vec<u8>, Vec<u8>)>,
}

impl EpochDbBatch {
    pub fn new() -> Self { Self { ops: Vec::new() } }

    pub fn is_empty(&self) -> bool { self.ops.is_empty() }

    fn push_raw(&mut self, table: DBTable, key: Vec<u8>, value: Vec<u8>) {
        self.ops.push((table, key, value));
    }

    fn push_encodable<V: DatabaseEncodable>(
        &mut self, table: DBTable, key: Vec<u8>, value: &V,
    ) {
        self.push_raw(table, key, value.db_encode());
    }
}

enum TableDb {
    Rocksdb(KvdbRocksdb),
    Sqlite(KvdbSqlite<Box<[u8]>>),
}

impl TableDb {
    fn get(&self, key: &[u8]) -> cfx_storage::Result<Option<Box<[u8]>>> {
        match self {
            TableDb::Rocksdb(db) => KeyValueDbTraitRead::get(db, key),
            TableDb::Sqlite(db) => KeyValueDbTraitRead::get(db, key),
        }
    }

    fn contains_key(&self, key: &[u8]) -> Result<bool, String> {
        match self {
            TableDb::Rocksdb(db) => db
                .kvdb
                .has_key(db.col, key)
                .map_err(|e| format!("rocksdb key-exists failure: {}", e)),
            TableDb::Sqlite(db) => db
                .contains_key(key)
                .map_err(|e| format!("sqlite key-exists failure: {:?}", e)),
        }
    }

    fn keys_with_prefix(&self, prefix: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        match self {
            TableDb::Rocksdb(db) => db
                .kvdb
                .keys_with_prefix(db.col, prefix)
                .map_err(|e| format!("rocksdb prefix scan failure: {}", e)),
            TableDb::Sqlite(db) => db
                .keys_with_prefix(prefix)
                .map_err(|e| format!("sqlite prefix scan failure: {:?}", e)),
        }
    }

    fn put(
        &self, key: &[u8], value: &[u8],
    ) -> cfx_storage::Result<Option<Option<Box<[u8]>>>> {
        match self {
            TableDb::Rocksdb(db) => KeyValueDbTrait::put(db, key, value),
            TableDb::Sqlite(db) => KeyValueDbTrait::put(db, key, value),
        }
    }

    fn delete(
        &self, key: &[u8],
    ) -> cfx_storage::Result<Option<Option<Box<[u8]>>>> {
        match self {
            TableDb::Rocksdb(db) => KeyValueDbTrait::delete(db, key),
            TableDb::Sqlite(db) => KeyValueDbTrait::delete(db, key),
        }
    }

    fn try_any_key<F>(&self, pred: F) -> Result<bool, String>
    where F: FnMut(&[u8]) -> bool {
        match self {
            TableDb::Rocksdb(db) => db
                .kvdb
                .any_key_matching(db.col, pred)
                .map_err(|e| format!("rocksdb scan failure: {}", e)),
            TableDb::Sqlite(db) => db
                .any_key_matching(pred)
                .map_err(|e| format!("sqlite scan failure: {}", e)),
        }
    }

    fn try_apply_batch_tx(
        &self, puts: &[(Vec<u8>, Vec<u8>)], deletes: &[Vec<u8>],
    ) -> Result<(), String> {
        if puts.is_empty() && deletes.is_empty() {
            return Ok(());
        }
        match self {
            TableDb::Rocksdb(db) => {
                let mut tx = db.kvdb.transaction();
                for (key, value) in puts {
                    tx.put(db.col, key, value);
                }
                for key in deletes {
                    tx.delete(db.col, key);
                }
                db.kvdb
                    .write_durable(tx)
                    .map_err(|e| format!("rocksdb batch commit failure: {}", e))
            }
            TableDb::Sqlite(db) => {
                let mut txn = db.start_transaction(true).map_err(|e| {
                    format!("failed to start sqlite transaction: {}", e)
                })?;
                for (key, value) in puts {
                    txn.put(key, value).map_err(|e| {
                        format!("sqlite batch insertion failure: {}", e)
                    })?;
                }
                for key in deletes {
                    txn.delete(key).map_err(|e| {
                        format!("sqlite batch removal failure: {}", e)
                    })?;
                }
                txn.commit(db.as_any()).map_err(|e| {
                    format!("sqlite batch commit failure: {}", e)
                })
            }
        }
    }

    fn try_put_batch_tx(
        &self, ops: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<(), String> {
        self.try_apply_batch_tx(ops, &[])
    }

    fn try_delete_batch_tx(&self, keys: &[Vec<u8>]) -> Result<(), String> {
        self.try_apply_batch_tx(&[], keys)
    }
}

impl MallocSizeOf for TableDb {
    fn size_of(&self, ops: &mut MallocSizeOfOps) -> usize {
        match self {
            TableDb::Rocksdb(db) => db.size_of(ops),
            TableDb::Sqlite(db) => db.size_of(ops),
        }
    }
}

pub struct DBManager {
    table_db: HashMap<DBTable, TableDb>,
    system_db: Option<Arc<SystemDB>>,
    static_files: Option<Arc<StaticFileStore>>,
    pow: Arc<PowComputer>,
    /// Shared lock held by normal DB writes/deletes; exclusive lock held by
    /// checkpoint bootstrap commit and recovery so preflight freshness scans
    /// cannot race with concurrent writes or a second bootstrap.
    bootstrap_write_lock: parking_lot::RwLock<()>,
    /// Monotonic generation bumped at the start and end of every DB mutation so
    /// cached freshness checks are invalidated without holding the exclusive
    /// lock during full scans.
    db_write_generation: AtomicU64,
    /// Number of DB mutations currently in progress under the shared lock.
    active_db_mutations: AtomicUsize,
    /// Last `db_write_generation` proven to contain no non-genesis ledger keys.
    verified_fresh_db_generation: AtomicU64,
}

struct DbMutationGuard<'a>(&'a DBManager);

impl<'a> DbMutationGuard<'a> {
    fn new(db: &'a DBManager) -> Self {
        db.active_db_mutations.fetch_add(1, Ordering::AcqRel);
        db.note_db_mutation();
        Self(db)
    }
}

impl Drop for DbMutationGuard<'_> {
    fn drop(&mut self) {
        self.0.note_db_mutation();
        self.0.active_db_mutations.fetch_sub(1, Ordering::AcqRel);
    }
}

impl DBManager {
    fn note_db_mutation(&self) {
        self.db_write_generation.fetch_add(1, Ordering::AcqRel);
        self.verified_fresh_db_generation
            .store(0, Ordering::Release);
    }

    pub fn new_from_rocksdb(db: Arc<SystemDB>, pow: Arc<PowComputer>) -> Self {
        let mut table_db = HashMap::new();

        for table in DBTable::iter() {
            table_db.insert(
                table,
                TableDb::Rocksdb(KvdbRocksdb {
                    kvdb: db.key_value().clone(),
                    col: rocks_db_col(table),
                }),
            );
        }
        Self {
            table_db,
            system_db: Some(db),
            static_files: None,
            pow,
            bootstrap_write_lock: parking_lot::RwLock::new(()),
            db_write_generation: AtomicU64::new(1),
            active_db_mutations: AtomicUsize::new(0),
            verified_fresh_db_generation: AtomicU64::new(0),
        }
    }

    pub fn set_static_files(&mut self, store: Arc<StaticFileStore>) {
        self.static_files = Some(store);
        self.note_db_mutation();
    }

    pub fn static_files(&self) -> Option<&Arc<StaticFileStore>> {
        self.static_files.as_ref()
    }

    /// Compact pruned block-data RocksDB column families to physically reclaim
    /// space from tombstones. No-op when backed by SQLite.
    pub fn compact_pruned_tables(&self) {
        if let Some(db) = &self.system_db {
            if let Err(e) = db.compact_columns(&[
                COL_BLOCKS,
                COL_TX_INDEX,
                COL_EPOCH_NUMBER,
                COL_BLOCK_TRACES,
                COL_HASH_BY_BLOCK_NUMBER,
            ]) {
                warn!("Failed to compact pruned block_db columns: {:?}", e);
            }
        }
    }
}

impl DBManager {
    pub fn has_any_sqlite_table_file(db_path: &Path) -> Result<bool, String> {
        for table in DBTable::iter() {
            let table_str = sqlite_db_table(table);
            let table_path = db_path.join(table_str.as_str());
            match fs::metadata(&table_path) {
                Ok(meta) if meta.is_file() => return Ok(true),
                Ok(_) => continue,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    return Err(format!(
                        "Failed to inspect SQLite database path {:?}: {}",
                        table_path, e
                    ));
                }
            }
        }
        Ok(false)
    }

    pub fn try_new_from_sqlite(
        db_path: &Path, pow: Arc<PowComputer>,
    ) -> Result<Self, String> {
        // Probe all table files before creating directories or opening any
        // SQLite database so a partial restore (e.g. missing `misc`) fails
        // fast instead of silently initializing an empty metadata database.
        let mut present_tables: Vec<DBTable> = Vec::new();
        for table in DBTable::iter() {
            let table_str = sqlite_db_table(table);
            let table_path = db_path.join(table_str.as_str());
            match fs::metadata(&table_path) {
                Ok(meta) if meta.is_file() => present_tables.push(table),
                Ok(_) => {
                    return Err(format!(
                        "SQLite database path {:?} exists but is not a regular file",
                        table_path
                    ));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(format!(
                        "Failed to inspect SQLite database path {:?}: {}",
                        table_path, e
                    ));
                }
            }
        }
        if !present_tables.is_empty() {
            let missing: Vec<String> = DBTable::iter()
                .filter(|t| !present_tables.contains(t))
                .map(sqlite_db_table)
                .collect();
            if !missing.is_empty() {
                let present_names: Vec<String> =
                    present_tables.iter().copied().map(sqlite_db_table).collect();
                return Err(format!(
                    "Incomplete SQLite block database at {:?}: found {:?} but missing required table(s) {:?}; refusing to silently initialize an empty database",
                    db_path, present_names, missing
                ));
            }
        }

        fs::create_dir_all(db_path).map_err(|e| {
            format!(
                "Error creating sqlite database directory {:?}: {}",
                db_path, e
            )
        })?;
        let mut table_db = HashMap::new();
        for table in DBTable::iter() {
            let table_str = sqlite_db_table(table);
            let table_path = db_path.join(table_str.as_str());
            let statements = KvdbSqliteStatements::make_statements(
                &[&"value"],
                &[&"BLOB"],
                table_str.as_str(),
                false,
            )
            .map_err(|e| {
                format!(
                    "Failed to build sqlite statements for table {:?} at {:?}: {:?}",
                    table_str, table_path, e
                )
            })?;
            let (_, mut sqlite_db) = KvdbSqlite::open_or_create(
                &table_path, /* Use separate database for different table */
                Arc::new(statements),
                false, /* unsafe_mode */
            )
            .map_err(|e| {
                format!(
                    "Failed to open sqlite database {:?}: {:?}",
                    table_path, e
                )
            })?;
            let exists = sqlite_db.table_exists().map_err(|e| {
                format!(
                    "Failed to verify sqlite schema for table {:?} at {:?}: {:?}",
                    table_str, table_path, e
                )
            })?;
            if !exists {
                return Err(format!(
                    "SQLite database {:?} is missing required table {:?}",
                    table_path, table_str
                ));
            }
            table_db.insert(table, TableDb::Sqlite(sqlite_db));
        }
        Ok(Self {
            table_db,
            system_db: None,
            static_files: None,
            pow,
            bootstrap_write_lock: parking_lot::RwLock::new(()),
            db_write_generation: AtomicU64::new(1),
            active_db_mutations: AtomicUsize::new(0),
            verified_fresh_db_generation: AtomicU64::new(0),
        })
    }

    pub fn new_from_sqlite(db_path: &Path, pow: Arc<PowComputer>) -> Self {
        Self::try_new_from_sqlite(db_path, pow).expect("Open sqlite failure")
    }
}

impl DBManager {
    pub fn insert_block_traces_to_db(
        &self, block_hash: &H256, block_traces: &BlockTracesWithEpoch,
    ) {
        self.insert_encodable_val(
            DBTable::BlockTraces,
            block_hash.as_bytes(),
            block_traces,
        );
    }

    pub fn block_traces_from_db(
        &self, block_hash: &H256,
    ) -> Option<BlockTracesWithEpoch> {
        self.load_decodable_val(DBTable::BlockTraces, block_hash.as_bytes())
            .or_else(|| {
                let raw = self
                    .static_files
                    .as_ref()?
                    .get(StaticFileKind::Traces, block_hash)?;
                BlockTracesWithEpoch::db_decode(&raw).ok()
            })
    }

    pub fn raw_block_header_from_db(&self, hash: &H256) -> Option<Box<[u8]>> {
        self.load_from_db(DBTable::Blocks, hash.as_bytes())
    }

    pub fn raw_block_body_from_db(&self, hash: &H256) -> Option<Box<[u8]>> {
        self.load_from_db(DBTable::Blocks, &block_body_key(hash))
    }

    pub fn raw_block_execution_result_from_db(
        &self, hash: &H256,
    ) -> Option<Box<[u8]>> {
        self.load_from_db(DBTable::Blocks, &block_execution_result_key(hash))
    }

    pub fn raw_block_traces_from_db(&self, hash: &H256) -> Option<Box<[u8]>> {
        self.load_from_db(DBTable::BlockTraces, hash.as_bytes())
    }

    pub fn raw_transaction_index_from_db(
        &self, hash: &H256,
    ) -> Option<Box<[u8]>> {
        self.load_from_db(DBTable::Transactions, hash.as_bytes())
    }

    /// TODO Use new_with_rlp_size
    pub fn block_from_db(&self, block_hash: &H256) -> Option<Block> {
        Some(Block::new(
            self.block_header_from_db(block_hash)?,
            self.block_body_from_db(block_hash)?,
        ))
    }

    pub fn insert_block_header_to_db(&self, header: &BlockHeader) {
        self.insert_encodable_val(
            DBTable::Blocks,
            header.hash().as_bytes(),
            header,
        );
    }

    pub fn block_header_from_db(&self, hash: &H256) -> Option<BlockHeader> {
        let mut block_header = self
            .load_decodable_val(DBTable::Blocks, hash.as_bytes())
            .or_else(|| {
                let raw = self
                    .static_files
                    .as_ref()?
                    .get(StaticFileKind::Headers, hash)?;
                BlockHeader::db_decode(&raw).ok()
            })?;
        VerificationConfig::get_or_fill_header_pow_quality(
            &self.pow,
            &mut block_header,
        );
        Some(block_header)
    }

    pub fn remove_block_header_from_db(&self, hash: &H256) {
        self.remove_from_db(DBTable::Blocks, hash.as_bytes());
    }

    pub fn insert_transaction_index_to_db(
        &self, hash: &H256, value: &TransactionIndex,
    ) {
        self.insert_encodable_val(DBTable::Transactions, hash.as_bytes(), value)
    }

    pub fn transaction_index_from_db(
        &self, hash: &H256,
    ) -> Option<TransactionIndex> {
        self.load_decodable_val(DBTable::Transactions, hash.as_bytes())
            .or_else(|| {
                let raw = self
                    .static_files
                    .as_ref()?
                    .get(StaticFileKind::TxIndices, hash)?;
                TransactionIndex::db_decode(&raw).ok()
            })
    }

    pub fn insert_hash_by_block_number_to_db(
        &self, block_number: u64, hash: &H256,
    ) {
        self.insert_encodable_val(
            DBTable::HashByBlockNumber,
            &block_number.to_be_bytes(),
            hash,
        )
    }

    pub fn hash_by_block_number_from_db(
        &self, block_number: &u64,
    ) -> Option<H256> {
        self.load_decodable_val(
            DBTable::HashByBlockNumber,
            &block_number.to_be_bytes(),
        )
    }

    pub fn remove_hash_by_block_number_from_db(&self, block_number: u64) {
        self.remove_from_db(
            DBTable::HashByBlockNumber,
            &block_number.to_be_bytes(),
        );
    }

    /// Store block info to db. Block info includes block status and
    /// the sequence number when the block enters consensus graph.
    /// The db key is the block hash plus one extra byte, so we can get better
    /// data locality if we get both a block and its info from db.
    /// The info is not a part of the block because the block is inserted
    /// before we know its info, and we do not want to insert a large chunk
    /// again. TODO Maybe we can use in-place modification (operator `merge`
    /// in rocksdb) to keep the info together with the block.
    pub fn insert_local_block_info_to_db(
        &self, block_hash: &H256, value: &LocalBlockInfo,
    ) {
        self.insert_encodable_val(
            DBTable::Blocks,
            &local_block_info_key(block_hash),
            value,
        );
    }

    /// Get block info from db.
    pub fn local_block_info_from_db(
        &self, block_hash: &H256,
    ) -> Option<LocalBlockInfo> {
        self.load_decodable_val(
            DBTable::Blocks,
            &local_block_info_key(block_hash),
        )
    }

    pub fn remove_local_block_info_from_db(&self, block_hash: &H256) {
        self.remove_from_db(DBTable::Blocks, &local_block_info_key(block_hash));
    }

    pub fn insert_blamed_header_verified_roots_to_db(
        &self, block_height: u64, value: &BlamedHeaderVerifiedRoots,
    ) {
        self.insert_encodable_val(
            DBTable::BlamedHeaderVerifiedRoots,
            &blamed_header_verified_roots_key(block_height),
            value,
        );
    }

    /// Get correct roots of blamed headers from db.
    /// These are maintained on light nodes only.
    pub fn blamed_header_verified_roots_from_db(
        &self, block_height: u64,
    ) -> Option<BlamedHeaderVerifiedRoots> {
        self.load_decodable_val(
            DBTable::BlamedHeaderVerifiedRoots,
            &blamed_header_verified_roots_key(block_height),
        )
    }

    pub fn remove_blamed_header_verified_roots_from_db(
        &self, block_height: u64,
    ) {
        self.remove_from_db(
            DBTable::BlamedHeaderVerifiedRoots,
            &blamed_header_verified_roots_key(block_height),
        )
    }

    pub fn insert_block_body_to_db(&self, block: &Block) {
        self.insert_to_db(
            DBTable::Blocks,
            &block_body_key(&block.hash()),
            block.encode_body_with_tx_public(),
        )
    }

    pub fn insert_block_body_bytes_to_db(
        &self, block_hash: &H256, encoded_body: Vec<u8>,
    ) {
        self.insert_to_db(
            DBTable::Blocks,
            &block_body_key(block_hash),
            encoded_body,
        )
    }

    pub fn try_has_block_body_in_db(&self, hash: &H256) -> Result<bool, String> {
        let in_hot = self
            .table_db
            .get(&DBTable::Blocks)
            .unwrap()
            .contains_key(&block_body_key(hash))?;
        if in_hot {
            return Ok(true);
        }
        Ok(self
            .static_files
            .as_ref()
            .is_some_and(|sf| sf.contains(StaticFileKind::Bodies, hash)))
    }

    pub fn has_block_body_in_db(&self, hash: &H256) -> bool {
        self.try_has_block_body_in_db(hash)
            .expect("DB read failure")
    }

    pub fn block_body_from_db(
        &self, hash: &H256,
    ) -> Option<Vec<Arc<SignedTransaction>>> {
        let encoded = self
            .load_from_db(DBTable::Blocks, &block_body_key(hash))
            .map(|b| b.to_vec())
            .or_else(|| {
                self.static_files
                    .as_ref()?
                    .get(StaticFileKind::Bodies, hash)
            })?;
        let rlp = Rlp::new(&encoded);
        Some(
            Block::decode_body_with_tx_public(&rlp)
                .expect("Wrong block rlp format!"),
        )
    }

    pub fn remove_block_body_from_db(&self, hash: &H256) {
        self.remove_from_db(DBTable::Blocks, &block_body_key(hash))
    }

    pub fn insert_block_execution_result_to_db(
        &self, hash: &H256, value: &BlockExecutionResultWithEpoch,
    ) {
        self.insert_encodable_val(
            DBTable::Blocks,
            &block_execution_result_key(hash),
            value,
        )
    }

    pub fn insert_block_reward_result_to_db(
        &self, hash: &H256, value: &DataVersionTuple<H256, BlockRewardResult>,
    ) {
        self.insert_encodable_val(
            DBTable::Blocks,
            &block_reward_result_key(hash),
            value,
        )
    }

    pub fn block_execution_result_from_db(
        &self, hash: &H256,
    ) -> Option<BlockExecutionResultWithEpoch> {
        self.load_decodable_val(
            DBTable::Blocks,
            &block_execution_result_key(hash),
        )
        .or_else(|| {
            let raw = self
                .static_files
                .as_ref()?
                .get(StaticFileKind::Receipts, hash)?;
            BlockExecutionResultWithEpoch::db_decode(&raw).ok()
        })
    }

    pub fn block_reward_result_from_db(
        &self, hash: &H256,
    ) -> Option<DataVersionTuple<H256, BlockRewardResult>> {
        self.load_might_decodable_val(
            DBTable::Blocks,
            &block_reward_result_key(hash),
        )
    }

    pub fn remove_block_execution_result_from_db(&self, hash: &H256) {
        self.remove_from_db(DBTable::Blocks, &block_execution_result_key(hash))
    }

    pub fn remove_block_reward_result_from_db(&self, hash: &H256) {
        self.remove_from_db(DBTable::Blocks, &block_reward_result_key(hash))
    }

    pub fn remove_block_trace_from_db(&self, hash: &H256) {
        self.remove_from_db(DBTable::BlockTraces, hash.as_bytes())
    }

    pub fn remove_transaction_index_from_db(&self, hash: &H256) {
        self.remove_from_db(DBTable::Transactions, hash.as_bytes())
    }

    /// Persist `(cur_era_genesis_hash, cur_era_stable_hash)` in the
    /// `b"checkpoint"` record (`CheckpointHashes` uses legacy field names
    /// `prev_hash`/`cur_hash` for those two values).
    pub fn insert_checkpoint_hashes_to_db(
        &self, cur_era_genesis_hash: &H256, cur_era_stable_hash: &H256,
    ) {
        self.insert_encodable_val(
            DBTable::Misc,
            b"checkpoint",
            &CheckpointHashes::new(*cur_era_genesis_hash, *cur_era_stable_hash),
        );
    }

    pub fn checkpoint_hashes_from_db(&self) -> Option<(H256, H256)> {
        let checkpoints: CheckpointHashes =
            self.load_decodable_val(DBTable::Misc, b"checkpoint")?;
        Some((checkpoints.prev_hash, checkpoints.cur_hash))
    }

    pub fn insert_executed_epoch_set_hashes_to_db(
        &self, epoch: u64, executed_hashes: &Vec<H256>,
    ) {
        self.insert_encodable_list(
            DBTable::EpochNumbers,
            &executed_epoch_set_key(epoch)[0..9],
            executed_hashes,
        );
    }

    pub fn insert_skipped_epoch_set_hashes_to_db(
        &self, epoch: u64, skipped_hashes: &Vec<H256>,
    ) {
        self.insert_encodable_list(
            DBTable::EpochNumbers,
            &skipped_epoch_set_key(epoch)[0..9],
            skipped_hashes,
        );
    }

    pub fn executed_epoch_set_hashes_from_db(
        &self, epoch: u64,
    ) -> Option<Vec<H256>> {
        self.load_decodable_list(
            DBTable::EpochNumbers,
            &executed_epoch_set_key(epoch)[0..9],
        )
    }

    pub fn skipped_epoch_set_hashes_from_db(
        &self, epoch: u64,
    ) -> Option<Vec<H256>> {
        self.load_decodable_list(
            DBTable::EpochNumbers,
            &skipped_epoch_set_key(epoch)[0..9],
        )
    }

    pub fn remove_all_epoch_set_hashes_from_db(&self, epoch: u64) {
        self.remove_from_db(
            DBTable::EpochNumbers,
            &executed_epoch_set_key(epoch)[0..9],
        );
        self.remove_from_db(
            DBTable::EpochNumbers,
            &skipped_epoch_set_key(epoch)[0..9],
        );
    }

    pub fn insert_terminals_to_db(&self, terminals: &Vec<H256>) {
        self.insert_encodable_list(
            DBTable::Misc,
            BLOCK_TERMINAL_KEY,
            terminals,
        );
    }

    pub fn terminals_from_db(&self) -> Option<Vec<H256>> {
        self.load_decodable_list(DBTable::Misc, BLOCK_TERMINAL_KEY)
    }

    pub fn remove_pruned_block_metadata_batch(
        &self, hashes: &[H256], prune_headers: bool,
    ) {
        if hashes.is_empty() {
            return;
        }
        let mut deletes =
            Vec::with_capacity(hashes.len() * if prune_headers { 4 } else { 3 });
        for h in hashes {
            deletes.push(epoch_execution_context_key(h));
            deletes.push(epoch_consensus_epoch_execution_commitment_key(h));
            deletes.push(local_block_info_key(h));
            if prune_headers {
                deletes.push(h.as_bytes().to_vec());
            }
        }
        let _guard = self.bootstrap_write_lock.read();
        let _mutation = DbMutationGuard::new(self);
        self.table_db
            .get(&DBTable::Blocks)
            .unwrap()
            .try_delete_batch_tx(&deletes)
            .expect("failed to batch-delete pruned block metadata");
    }

    pub fn has_legacy_deferred_terminals_key(&self) -> bool {
        self.table_db
            .get(&DBTable::Misc)
            .unwrap()
            .contains_key(DEFERRED_TERMINAL_KEY)
            .expect("DB read failure")
    }

    pub fn apply_deferred_terminal_delta_to_db(
        &self, adds: &[H256], removes: &[H256], clear_legacy_key: bool,
    ) {
        if adds.is_empty() && removes.is_empty() && !clear_legacy_key {
            return;
        }
        let puts: Vec<(Vec<u8>, Vec<u8>)> = adds
            .iter()
            .map(|h| (deferred_terminal_entry_key(h), Vec::new()))
            .collect();
        let mut deletes: Vec<Vec<u8>> =
            removes.iter().map(deferred_terminal_entry_key).collect();
        if clear_legacy_key {
            deletes.push(DEFERRED_TERMINAL_KEY.to_vec());
        }
        let _guard = self.bootstrap_write_lock.read();
        let _mutation = DbMutationGuard::new(self);
        self.table_db
            .get(&DBTable::Misc)
            .unwrap()
            .try_apply_batch_tx(&puts, &deletes)
            .expect("failed to apply deferred terminal delta batch");
    }

    pub fn remove_deferred_terminal_from_db(&self, hash: &H256) {
        self.remove_from_db(DBTable::Misc, &deferred_terminal_entry_key(hash));
    }

    pub fn insert_deferred_terminals_to_db(&self, terminals: &Vec<H256>) {
        let existing = self.deferred_terminals_from_db().unwrap_or_default();
        let desired: std::collections::HashSet<H256> =
            terminals.iter().copied().collect();
        let mut deletes: Vec<Vec<u8>> = existing
            .into_iter()
            .filter(|h| !desired.contains(h))
            .map(|h| deferred_terminal_entry_key(&h))
            .collect();
        deletes.push(DEFERRED_TERMINAL_KEY.to_vec());
        let puts: Vec<(Vec<u8>, Vec<u8>)> = desired
            .into_iter()
            .map(|h| (deferred_terminal_entry_key(&h), Vec::new()))
            .collect();
        let _guard = self.bootstrap_write_lock.read();
        let _mutation = DbMutationGuard::new(self);
        self.table_db
            .get(&DBTable::Misc)
            .unwrap()
            .try_apply_batch_tx(&puts, &deletes)
            .expect("failed to replace deferred terminals");
    }

    pub fn deferred_terminals_from_db(&self) -> Option<Vec<H256>> {
        let misc = self.table_db.get(&DBTable::Misc).unwrap();
        let mut terminals: std::collections::HashSet<H256> =
            std::collections::HashSet::new();
        for key in misc
            .keys_with_prefix(DEFERRED_TERMINAL_ENTRY_PREFIX)
            .expect("DB read failure")
        {
            if key.len() == DEFERRED_TERMINAL_ENTRY_PREFIX.len() + 32 {
                terminals.insert(H256::from_slice(
                    &key[DEFERRED_TERMINAL_ENTRY_PREFIX.len()..],
                ));
            }
        }
        if let Some(legacy) =
            self.load_decodable_list::<H256>(DBTable::Misc, DEFERRED_TERMINAL_KEY)
        {
            terminals.extend(legacy);
        }
        if terminals.is_empty() {
            None
        } else {
            let mut out: Vec<H256> = terminals.into_iter().collect();
            out.sort();
            Some(out)
        }
    }

    pub fn remove_deferred_terminals_from_db(&self) {
        let misc = self.table_db.get(&DBTable::Misc).unwrap();
        let mut deletes = misc
            .keys_with_prefix(DEFERRED_TERMINAL_ENTRY_PREFIX)
            .expect("DB read failure");
        deletes.push(DEFERRED_TERMINAL_KEY.to_vec());
        let _guard = self.bootstrap_write_lock.read();
        let _mutation = DbMutationGuard::new(self);
        misc.try_delete_batch_tx(&deletes)
            .expect("failed to clear deferred terminals");
    }

    pub fn try_has_terminals_in_db(&self) -> Result<bool, String> {
        let _guard = self.bootstrap_write_lock.read();
        self.table_db
            .get(&DBTable::Misc)
            .unwrap()
            .get(BLOCK_TERMINAL_KEY)
            .map(|v| v.is_some())
            .map_err(|e| format!("failed to read block terminals: {}", e))
    }

    #[cfg(test)]
    pub(crate) fn insert_raw_terminals_for_test(&self, raw: Vec<u8>) {
        self.insert_to_db(DBTable::Misc, BLOCK_TERMINAL_KEY, raw);
    }

    pub fn insert_epoch_execution_commitment_to_db(
        &self, hash: &H256, ctx: &EpochExecutionCommitment,
    ) {
        self.insert_encodable_val(
            DBTable::Blocks,
            &epoch_consensus_epoch_execution_commitment_key(hash),
            ctx,
        );
    }

    pub fn epoch_execution_commitment_from_db(
        &self, hash: &H256,
    ) -> Option<EpochExecutionCommitment> {
        self.load_decodable_val(
            DBTable::Blocks,
            &epoch_consensus_epoch_execution_commitment_key(hash),
        )
    }

    pub fn remove_epoch_execution_commitment_from_db(&self, hash: &H256) {
        self.remove_from_db(
            DBTable::Blocks,
            &epoch_consensus_epoch_execution_commitment_key(hash),
        );
    }

    pub fn with_mutation_lock<T, F: FnOnce() -> T>(&self, f: F) -> T {
        let _guard = self.bootstrap_write_lock.read();
        let _mutation = DbMutationGuard::new(self);
        f()
    }

    pub fn insert_instance_id_to_db(&self, instance_id: u64) {
        self.insert_encodable_val(DBTable::Misc, b"instance", &instance_id);
    }

    pub fn try_insert_instance_id_to_db(
        &self, instance_id: u64,
    ) -> Result<(), String> {
        let _guard = self.bootstrap_write_lock.read();
        let _mutation = DbMutationGuard::new(self);
        self.table_db
            .get(&DBTable::Misc)
            .ok_or_else(|| "missing Misc table in DBManager".to_string())?
            .put(b"instance", &instance_id.db_encode())
            .map(|_| ())
            .map_err(|e| format!("failed to write instance id to DB: {:?}", e))
    }

    pub fn instance_id_from_db(&self) -> Option<u64> {
        self.load_decodable_val(DBTable::Misc, b"instance")
    }

    pub fn try_instance_id_from_db(&self) -> Result<Option<u64>, String> {
        let _guard = self.bootstrap_write_lock.read();
        let Some(raw) = self
            .table_db
            .get(&DBTable::Misc)
            .ok_or_else(|| "missing Misc table in DBManager".to_string())?
            .get(b"instance")
            .map_err(|e| {
                format!("failed to read instance id from DB: {:?}", e)
            })?
        else {
            return Ok(None);
        };
        <u64 as DatabaseDecodable>::db_decode(&raw)
            .map(Some)
            .map_err(|e| format!("failed to decode instance id: {}", e))
    }

    pub fn try_local_block_info_from_db(
        &self, hash: &H256,
    ) -> Result<Option<LocalBlockInfo>, String> {
        let _guard = self.bootstrap_write_lock.read();
        let Some(raw) = self
            .table_db
            .get(&DBTable::Blocks)
            .ok_or_else(|| "missing Blocks table in DBManager".to_string())?
            .get(&local_block_info_key(hash))
            .map_err(|e| {
                format!(
                    "failed to read local_block_info for {:?} from DB: {:?}",
                    hash, e
                )
            })?
        else {
            return Ok(None);
        };
        LocalBlockInfo::db_decode(&raw).map(Some).map_err(|e| {
            format!("failed to decode local_block_info for {:?}: {}", hash, e)
        })
    }

    pub fn try_insert_local_block_info_to_db(
        &self, hash: &H256, value: &LocalBlockInfo,
    ) -> Result<(), String> {
        let _guard = self.bootstrap_write_lock.read();
        let _mutation = DbMutationGuard::new(self);
        self.table_db
            .get(&DBTable::Blocks)
            .ok_or_else(|| "missing Blocks table in DBManager".to_string())?
            .put(&local_block_info_key(hash), &value.db_encode())
            .map(|_| ())
            .map_err(|e| {
                format!(
                    "failed to write local_block_info for {:?} to DB: {:?}",
                    hash, e
                )
            })
    }

    pub fn insert_execution_context_to_db(
        &self, hash: &H256, ctx: &EpochExecutionContext,
    ) {
        self.insert_encodable_val(
            DBTable::Blocks,
            &epoch_execution_context_key(hash),
            ctx,
        )
    }

    pub fn execution_context_from_db(
        &self, hash: &H256,
    ) -> Option<EpochExecutionContext> {
        self.load_decodable_val(
            DBTable::Blocks,
            &epoch_execution_context_key(hash),
        )
    }

    pub fn try_execution_context_from_db(
        &self, hash: &H256,
    ) -> Result<Option<EpochExecutionContext>, String> {
        let _guard = self.bootstrap_write_lock.read();
        let Some(raw) = self
            .table_db
            .get(&DBTable::Blocks)
            .ok_or_else(|| "missing Blocks table in DBManager".to_string())?
            .get(&epoch_execution_context_key(hash))
            .map_err(|e| {
                format!(
                    "failed to read execution context for {:?} from DB: {:?}",
                    hash, e
                )
            })?
        else {
            return Ok(None);
        };
        EpochExecutionContext::db_decode(&raw)
            .map(Some)
            .map_err(|e| {
                format!(
                    "failed to decode execution context for {:?}: {}",
                    hash, e
                )
            })
    }

    pub fn remove_epoch_execution_context_from_db(&self, hash: &H256) {
        self.remove_from_db(DBTable::Blocks, &epoch_execution_context_key(hash))
    }

    pub fn insert_gc_progress_to_db(&self, next_to_process: u64) {
        self.insert_encodable_val(
            DBTable::Misc,
            GC_PROGRESS_KEY,
            &next_to_process,
        );
    }

    pub fn gc_progress_from_db(&self) -> Option<u64> {
        self.load_decodable_val(DBTable::Misc, GC_PROGRESS_KEY)
    }

    pub fn try_gc_progress_from_db(&self) -> Result<Option<u64>, String> {
        let _guard = self.bootstrap_write_lock.read();
        let Some(raw) = self.raw_gc_progress_locked()? else {
            return Ok(None);
        };
        <u64 as DatabaseDecodable>::db_decode(&raw)
            .map(Some)
            .map_err(|e| format!("failed to decode gc_progress: {}", e))
    }

    pub fn batch_insert_gc_progress(
        &self, batch: &mut EpochDbBatch, next_to_process: u64,
    ) {
        batch.push_encodable(
            DBTable::Misc,
            GC_PROGRESS_KEY.to_vec(),
            &next_to_process,
        );
    }

    pub fn insert_metadata_gc_progress_to_db(
        &self, next_metadata_prune_epoch: u64,
    ) {
        self.insert_encodable_val(
            DBTable::Misc,
            METADATA_GC_PROGRESS_KEY,
            &next_metadata_prune_epoch,
        );
    }

    pub fn try_metadata_gc_progress_from_db(
        &self,
    ) -> Result<Option<u64>, String> {
        let _guard = self.bootstrap_write_lock.read();
        let Some(raw) = self
            .table_db
            .get(&DBTable::Misc)
            .unwrap()
            .get(METADATA_GC_PROGRESS_KEY)
            .map_err(|e| format!("failed to read metadata_gc_progress: {}", e))?
        else {
            return Ok(None);
        };
        <u64 as DatabaseDecodable>::db_decode(&raw)
            .map(Some)
            .map_err(|e| format!("failed to decode metadata_gc_progress: {}", e))
    }

    pub fn batch_insert_metadata_gc_progress(
        &self, batch: &mut EpochDbBatch, next_metadata_prune_epoch: u64,
    ) {
        batch.push_encodable(
            DBTable::Misc,
            METADATA_GC_PROGRESS_KEY.to_vec(),
            &next_metadata_prune_epoch,
        );
    }

    pub fn batch_insert_checkpoint_bootstrap_range(
        &self, batch: &mut EpochDbBatch, start_epoch: u64, end_epoch: u64,
    ) {
        let mut s = rlp::RlpStream::new_list(2);
        s.append(&start_epoch).append(&end_epoch);
        batch.push_raw(
            DBTable::Misc,
            CHECKPOINT_BOOTSTRAP_RANGE_KEY.to_vec(),
            s.out().to_vec(),
        );
    }

    pub fn batch_insert_checkpoint_bootstrap_extra_hashes(
        &self, batch: &mut EpochDbBatch, hashes: &Vec<H256>,
    ) {
        batch.push_raw(
            DBTable::Misc,
            CHECKPOINT_BOOTSTRAP_EXTRA_HASHES_KEY.to_vec(),
            db_encode_list(hashes),
        );
    }

    pub fn insert_checkpoint_bootstrap_extra_hashes_to_db(
        &self, hashes: &Vec<H256>,
    ) {
        self.insert_encodable_list(
            DBTable::Misc,
            CHECKPOINT_BOOTSTRAP_EXTRA_HASHES_KEY,
            hashes,
        );
    }

    pub fn checkpoint_bootstrap_extra_hashes_from_db(
        &self,
    ) -> Result<Option<Vec<H256>>, String> {
        let maybe_bytes = self
            .table_db
            .get(&DBTable::Misc)
            .ok_or_else(|| "missing Misc table in DBManager".to_string())?
            .get(CHECKPOINT_BOOTSTRAP_EXTRA_HASHES_KEY)
            .map_err(|e| {
                format!(
                    "failed to read checkpoint_bootstrap_extra_hashes from DB: {:?}",
                    e
                )
            })?;
        let Some(bytes) = maybe_bytes else {
            return Ok(None);
        };
        db_decode_list(&bytes).map(Some).map_err(|e| {
            format!(
                "malformed checkpoint_bootstrap_extra_hashes in DB: {}",
                e
            )
        })
    }

    pub fn remove_checkpoint_bootstrap_extra_hashes_from_db(&self) {
        self.remove_from_db(
            DBTable::Misc,
            CHECKPOINT_BOOTSTRAP_EXTRA_HASHES_KEY,
        );
    }

    pub fn checkpoint_bootstrap_range_from_db(
        &self,
    ) -> Result<Option<(u64, u64)>, String> {
        let maybe_bytes = self
            .table_db
            .get(&DBTable::Misc)
            .ok_or_else(|| "missing Misc table in DBManager".to_string())?
            .get(CHECKPOINT_BOOTSTRAP_RANGE_KEY)
            .map_err(|e| {
                format!(
                    "failed to read checkpoint_bootstrap_range from DB: {:?}",
                    e
                )
            })?;
        let Some(bytes) = maybe_bytes else {
            return Ok(None);
        };
        let rlp = rlp::Rlp::new(&bytes);
        if !rlp.is_list() {
            return Err(
                "malformed checkpoint_bootstrap_range in DB: expected RLP list"
                    .into(),
            );
        }
        let item_count = rlp.item_count().map_err(|e| {
            format!("malformed checkpoint_bootstrap_range RLP count: {}", e)
        })?;
        if item_count != 2 {
            return Err(format!(
                "malformed checkpoint_bootstrap_range in DB: expected 2 items, got {}",
                item_count
            ));
        }
        let start_epoch: u64 = rlp.val_at(0).map_err(|e| {
            format!(
                "malformed checkpoint_bootstrap_range start_epoch in DB: {}",
                e
            )
        })?;
        let end_epoch: u64 = rlp.val_at(1).map_err(|e| {
            format!(
                "malformed checkpoint_bootstrap_range end_epoch in DB: {}",
                e
            )
        })?;
        if start_epoch == 0 || start_epoch > end_epoch {
            return Err(format!(
                "invalid checkpoint_bootstrap_range in DB: start_epoch={} end_epoch={}",
                start_epoch, end_epoch
            ));
        }
        Ok(Some((start_epoch, end_epoch)))
    }

    #[cfg(test)]
    pub(crate) fn insert_raw_checkpoint_bootstrap_range_for_test(
        &self, raw: Vec<u8>,
    ) {
        self.insert_to_db(DBTable::Misc, CHECKPOINT_BOOTSTRAP_RANGE_KEY, raw);
    }

    pub fn insert_pos_reward(
        &self, pos_epoch: u64, pos_reward: &PosRewardInfo,
    ) {
        self.insert_encodable_val(
            DBTable::RewardByPosEpoch,
            &pos_epoch.to_be_bytes(),
            pos_reward,
        );
    }

    pub fn pos_reward_by_pos_epoch(
        &self, pos_epoch: u64,
    ) -> Option<PosRewardInfo> {
        self.load_decodable_val(
            DBTable::RewardByPosEpoch,
            &pos_epoch.to_be_bytes(),
        )
    }

    pub fn batch_insert_hash_by_block_number(
        &self, batch: &mut EpochDbBatch, block_number: u64, hash: &H256,
    ) {
        batch.push_encodable(
            DBTable::HashByBlockNumber,
            block_number.to_be_bytes().to_vec(),
            hash,
        );
    }

    pub fn batch_insert_transaction_index(
        &self, batch: &mut EpochDbBatch, hash: &H256, value: &TransactionIndex,
    ) {
        batch.push_encodable(
            DBTable::Transactions,
            hash.as_bytes().to_vec(),
            value,
        );
    }

    pub fn batch_insert_block_traces(
        &self, batch: &mut EpochDbBatch, block_hash: &H256,
        block_traces: &BlockTracesWithEpoch,
    ) {
        batch.push_encodable(
            DBTable::BlockTraces,
            block_hash.as_bytes().to_vec(),
            block_traces,
        );
    }

    pub fn batch_insert_block_execution_result(
        &self, batch: &mut EpochDbBatch, hash: &H256,
        value: &BlockExecutionResultWithEpoch,
    ) {
        batch.push_encodable(
            DBTable::Blocks,
            block_execution_result_key(hash),
            value,
        );
    }

    pub fn batch_insert_block_reward_result(
        &self, batch: &mut EpochDbBatch, hash: &H256,
        value: &DataVersionTuple<H256, BlockRewardResult>,
    ) {
        batch.push_encodable(
            DBTable::Blocks,
            block_reward_result_key(hash),
            value,
        );
    }

    pub fn batch_insert_pos_reward(
        &self, batch: &mut EpochDbBatch, pos_epoch: u64,
        pos_reward: &PosRewardInfo,
    ) {
        batch.push_encodable(
            DBTable::RewardByPosEpoch,
            pos_epoch.to_be_bytes().to_vec(),
            pos_reward,
        );
    }

    pub fn batch_insert_epoch_execution_commitment(
        &self, batch: &mut EpochDbBatch, hash: &H256,
        ctx: &EpochExecutionCommitment,
    ) {
        batch.push_encodable(
            DBTable::Blocks,
            epoch_consensus_epoch_execution_commitment_key(hash),
            ctx,
        );
    }

    pub fn has_atomic_batch(&self) -> bool { self.system_db.is_some() }

    pub fn try_checkpoint_sync_in_progress_from_db(
        &self,
    ) -> Result<Option<Box<[u8]>>, String> {
        let _guard = self.bootstrap_write_lock.read();
        self.try_checkpoint_sync_in_progress_locked()
    }

    fn try_checkpoint_sync_in_progress_locked(
        &self,
    ) -> Result<Option<Box<[u8]>>, String> {
        self.table_db
            .get(&DBTable::Misc)
            .unwrap()
            .get(CHECKPOINT_SYNC_IN_PROGRESS_KEY)
            .map_err(|e| {
                format!(
                    "failed to read checkpoint sync in-progress marker: {}",
                    e
                )
            })
    }

    pub fn try_checkpoint_hashes_from_db(
        &self,
    ) -> Result<Option<(H256, H256)>, String> {
        let _guard = self.bootstrap_write_lock.read();
        self.try_checkpoint_hashes_locked()
    }

    fn raw_gc_progress_locked(&self) -> Result<Option<Vec<u8>>, String> {
        self.table_db
            .get(&DBTable::Misc)
            .unwrap()
            .get(GC_PROGRESS_KEY)
            .map(|opt| opt.map(|b| b.to_vec()))
            .map_err(|e| format!("failed to read gc_progress: {}", e))
    }

    fn raw_metadata_gc_progress_locked(
        &self,
    ) -> Result<Option<Vec<u8>>, String> {
        self.table_db
            .get(&DBTable::Misc)
            .unwrap()
            .get(METADATA_GC_PROGRESS_KEY)
            .map(|opt| opt.map(|b| b.to_vec()))
            .map_err(|e| format!("failed to read metadata_gc_progress: {}", e))
    }

    fn try_checkpoint_hashes_locked(
        &self,
    ) -> Result<Option<(H256, H256)>, String> {
        let Some(encoded) = self
            .table_db
            .get(&DBTable::Misc)
            .unwrap()
            .get(b"checkpoint")
            .map_err(|e| format!("failed to read checkpoint hashes: {}", e))?
        else {
            return Ok(None);
        };
        let hashes = CheckpointHashes::db_decode(&encoded)
            .map_err(|e| format!("failed to decode checkpoint hashes: {}", e))?;
        Ok(Some((hashes.prev_hash, hashes.cur_hash)))
    }

    pub fn insert_checkpoint_sync_in_progress_to_db(
        &self, data: Vec<u8>,
    ) -> Result<(), String> {
        let _guard = self.bootstrap_write_lock.read();
        self.insert_checkpoint_sync_in_progress_locked(data)
    }

    fn insert_checkpoint_sync_in_progress_locked(
        &self, data: Vec<u8>,
    ) -> Result<(), String> {
        let _mutation = DbMutationGuard::new(self);
        self.table_db
            .get(&DBTable::Misc)
            .unwrap()
            .put(CHECKPOINT_SYNC_IN_PROGRESS_KEY, &data)
            .map(|_| ())
            .map_err(|e| {
                format!(
                    "failed to persist checkpoint sync in-progress marker: {}",
                    e
                )
            })
    }

    pub fn try_remove_checkpoint_sync_in_progress_from_db(
        &self,
    ) -> Result<(), String> {
        let _guard = self.bootstrap_write_lock.read();
        self.try_remove_checkpoint_sync_in_progress_locked()
    }

    fn try_remove_checkpoint_sync_in_progress_locked(
        &self,
    ) -> Result<(), String> {
        let _mutation = DbMutationGuard::new(self);
        self.table_db
            .get(&DBTable::Misc)
            .unwrap()
            .delete(CHECKPOINT_SYNC_IN_PROGRESS_KEY)
            .map(|_| ())
            .map_err(|e| {
                format!(
                    "failed to remove checkpoint sync in-progress marker: {}",
                    e
                )
            })
    }

    /// Returns `true` if any ledger table contains state beyond the entries
    /// written for `true_genesis` and the local `instance` identifier by
    /// `BlockDataManager::new`.
    ///
    /// Retries if a concurrent mutation races with the shared-lock scan, and
    /// falls back to the exclusive `bootstrap_write_lock` so a non-atomic scan
    /// can never falsely report freshness.
    pub fn has_any_non_genesis_bootstrap_state(
        &self, true_genesis: &Block,
    ) -> Result<bool, String> {
        const MAX_SHARED_SCAN_ATTEMPTS: usize = 4;
        {
            let _guard = self.bootstrap_write_lock.read();
            for _ in 0..MAX_SHARED_SCAN_ATTEMPTS {
                if let Some(store) = &self.static_files {
                    if store.has_any_state()? {
                        return Ok(true);
                    }
                }
                if self.active_db_mutations.load(Ordering::Acquire) != 0 {
                    break;
                }
                let gen = self.db_write_generation.load(Ordering::Acquire);
                if self.verified_fresh_db_generation.load(Ordering::Acquire)
                    == gen
                    && self.active_db_mutations.load(Ordering::Acquire) == 0
                {
                    return Ok(false);
                }
                if self.scan_non_genesis_bootstrap_state_once(true_genesis)? {
                    return Ok(true);
                }
                if self.active_db_mutations.load(Ordering::Acquire) == 0
                    && self.db_write_generation.load(Ordering::Acquire) == gen
                {
                    self.verified_fresh_db_generation
                        .store(gen, Ordering::Release);
                    return Ok(false);
                }
            }
        }
        let _guard = self.bootstrap_write_lock.write();
        self.has_any_non_genesis_bootstrap_state_locked(true_genesis)
    }

    fn has_any_non_genesis_bootstrap_state_locked(
        &self, true_genesis: &Block,
    ) -> Result<bool, String> {
        if let Some(store) = &self.static_files {
            if store.has_any_state()? {
                return Ok(true);
            }
        }
        let gen = self.db_write_generation.load(Ordering::Acquire);
        if self.active_db_mutations.load(Ordering::Acquire) == 0
            && self.verified_fresh_db_generation.load(Ordering::Acquire) == gen
        {
            return Ok(false);
        }
        if self.scan_non_genesis_bootstrap_state_once(true_genesis)? {
            return Ok(true);
        }
        if self.active_db_mutations.load(Ordering::Acquire) == 0
            && self.db_write_generation.load(Ordering::Acquire) == gen
        {
            self.verified_fresh_db_generation
                .store(gen, Ordering::Release);
        }
        Ok(false)
    }

    fn scan_non_genesis_bootstrap_state_once(
        &self, true_genesis: &Block,
    ) -> Result<bool, String> {
        let genesis_hash = true_genesis.hash();
        let allowed_block_keys = [
            genesis_hash.as_bytes().to_vec(),
            local_block_info_key(&genesis_hash),
            block_body_key(&genesis_hash),
            block_execution_result_key(&genesis_hash),
            epoch_execution_context_key(&genesis_hash),
            epoch_consensus_epoch_execution_commitment_key(&genesis_hash),
            block_reward_result_key(&genesis_hash),
        ];
        let allowed_tx_keys: std::collections::HashSet<Vec<u8>> = true_genesis
            .transactions
            .iter()
            .map(|tx| tx.hash().as_bytes().to_vec())
            .collect();

        // Check smaller metadata/index tables before Blocks/Transactions so
        // non-fresh DBs fail fast.
        for table in [
            DBTable::Misc,
            DBTable::EpochNumbers,
            DBTable::BlamedHeaderVerifiedRoots,
            DBTable::BlockTraces,
            DBTable::HashByBlockNumber,
            DBTable::RewardByPosEpoch,
            DBTable::Blocks,
            DBTable::Transactions,
        ] {
            let db = self.table_db.get(&table).unwrap();
            let has_extra = match table {
                DBTable::Misc => db
                    .try_any_key(|k| {
                        k != b"instance"
                            && k != GC_PROGRESS_KEY
                            && k != METADATA_GC_PROGRESS_KEY
                    })?,
                DBTable::Blocks => db.try_any_key(|k| {
                    !allowed_block_keys.iter().any(|allowed| allowed == k)
                })?,
                DBTable::Transactions => {
                    db.try_any_key(|k| !allowed_tx_keys.contains(k))?
                }
                DBTable::EpochNumbers
                | DBTable::BlamedHeaderVerifiedRoots
                | DBTable::BlockTraces
                | DBTable::HashByBlockNumber
                | DBTable::RewardByPosEpoch => db.try_any_key(|_| true)?,
            };
            if has_extra {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Exclusively verify the destination database has no non-genesis state
    /// (and no genesis overlap), optionally persist the SQLite rollback
    /// journal (including the prior `gc_progress` value), and flush the
    /// checkpoint bootstrap batch durably.
    ///
    /// On RocksDB, all column-family writes commit atomically in a single
    /// WAL-enabled `WriteBatch`. On SQLite, each `DBTable` lives in its own
    /// database file, so cross-table writes are not a single SQLite
    /// transaction; instead crash-recovery atomicity is provided by the
    /// pre-written `checkpoint_sync_in_progress` rollback journal, exclusive
    /// `bootstrap_write_lock`, ordered per-table commits with `Misc` last
    /// (deleting `checkpoint_sync_in_progress` inside that `Misc`
    /// transaction), and startup recovery before any state is read.
    pub fn commit_checkpoint_bootstrap_exclusive<F>(
        &self, true_genesis: &Block, boundary_hashes: &[H256],
        era_pivot_hash: H256, epochs: &[u64], batch: EpochDbBatch,
        build_journal: Option<F>,
    ) -> Result<(), String>
    where
        F: FnOnce(Option<Vec<u8>>, Option<Vec<u8>>) -> Result<Vec<u8>, String>,
    {
        // Pre-check freshness under the shared lock so any full scan happens
        // without blocking normal DB writers; the write-locked re-check below
        // hits the generation cache in O(1) unless a concurrent write raced.
        if self.has_any_non_genesis_bootstrap_state(true_genesis)? {
            return Err(
                "cannot commit checkpoint bootstrap: database already contains non-genesis state"
                    .into(),
            );
        }
        let _guard = self.bootstrap_write_lock.write();
        if self.has_any_non_genesis_bootstrap_state_locked(true_genesis)? {
            return Err(
                "cannot commit checkpoint bootstrap: database already contains non-genesis state"
                    .into(),
            );
        }
        // The full table scan above already proved no non-genesis keys exist
        // in any table; only O(1) genesis-overlap checks are needed here.
        let true_genesis_hash = true_genesis.hash();
        if era_pivot_hash == true_genesis_hash {
            return Err(
                "refusing checkpoint bootstrap: era_pivot_hash equals true genesis hash"
                    .into(),
            );
        }
        if boundary_hashes.contains(&true_genesis_hash) {
            return Err(
                "refusing checkpoint bootstrap: boundary_hashes contains true genesis hash"
                    .into(),
            );
        }
        if epochs.contains(&0) {
            return Err(
                "refusing checkpoint bootstrap: executed_epoch_sets contains epoch 0"
                    .into(),
            );
        }

        let has_atomic = self.has_atomic_batch();
        let (prev_gc_progress, prev_metadata_gc_progress) = if !has_atomic {
            let prev = self.raw_gc_progress_locked()?;
            let prev_meta = self.raw_metadata_gc_progress_locked()?;
            let builder = build_journal.ok_or_else(|| {
                "missing checkpoint bootstrap journal builder for non-atomic DB"
                    .to_string()
            })?;
            let encoded = builder(prev.clone(), prev_meta.clone())?;
            self.insert_checkpoint_sync_in_progress_locked(encoded)?;
            (prev, prev_meta)
        } else {
            (None, None)
        };

        if let Err(err) =
            self.try_flush_epoch_batch_locked(batch, true, !has_atomic)
        {
            if !has_atomic {
                if let Err(cleanup_err) = self
                    .try_rollback_checkpoint_bootstrap_keys_locked(
                        boundary_hashes,
                        Some(era_pivot_hash),
                        epochs,
                        prev_gc_progress.as_deref(),
                        prev_metadata_gc_progress.as_deref(),
                    )
                {
                    return Err(format!(
                        "{}; rollback of incomplete checkpoint bootstrap also failed: {}",
                        err, cleanup_err
                    ));
                }
            }
            return Err(err);
        }

        Ok(())
    }

    /// Exclusively inspect and roll back an incomplete checkpoint bootstrap
    /// journal, returning `(filtered_boundary_hashes, era_pivot_opt)` if keys
    /// were deleted so the caller can evict matching in-memory caches.
    ///
    /// On SQLite, tables reside in separate database files, so the final
    /// `Misc` transaction writes all `Misc` metadata keys and deletes
    /// `checkpoint_sync_in_progress` together; any surviving marker means the
    /// bootstrap did not complete and every bootstrap-owned key (including
    /// `checkpoint`, `gc_progress`, and `checkpoint_bootstrap_range`) must be
    /// rolled back before startup reads them.
    pub fn recover_incomplete_checkpoint_bootstrap_exclusive<F>(
        &self, true_genesis_hash: H256, decode_journal: F,
    ) -> Result<Option<(Vec<H256>, Option<H256>)>, String>
    where
        F: FnOnce(
            &[u8],
        ) -> Result<
            (
                H256,
                Vec<H256>,
                Vec<u64>,
                Option<Vec<u8>>,
                Option<Vec<u8>>,
            ),
            String,
        >,
    {
        let _guard = self.bootstrap_write_lock.write();
        let Some(raw) = self.try_checkpoint_sync_in_progress_locked()? else {
            return Ok(None);
        };
        let (
            era_pivot_hash,
            boundary_hashes,
            epochs,
            prev_gc_progress,
            prev_metadata_gc_progress,
        ) = decode_journal(&raw)?;
        let first_epoch = *epochs.first().ok_or_else(|| {
            "refusing checkpoint bootstrap recovery: journal has empty epochs"
                .to_string()
        })?;
        let last_epoch = *epochs.last().expect("epochs non-empty");
        if let Some((db_era, _)) = self.try_checkpoint_hashes_locked()? {
            if db_era != true_genesis_hash && db_era != era_pivot_hash {
                return Err(format!(
                    "refusing checkpoint bootstrap recovery: persisted checkpoint era {:?} does not match journal era {:?}",
                    db_era, era_pivot_hash
                ));
            }
        }
        if let Some((db_first, db_last)) =
            self.checkpoint_bootstrap_range_from_db()?
        {
            if (db_first, db_last) != (first_epoch, last_epoch) {
                return Err(format!(
                    "refusing checkpoint bootstrap recovery: persisted bootstrap range ({}, {}) does not match journal range ({}, {})",
                    db_first, db_last, first_epoch, last_epoch
                ));
            }
        }
        let filtered_boundary: Vec<H256> = boundary_hashes
            .into_iter()
            .filter(|h| *h != true_genesis_hash)
            .collect();
        let era_opt = (era_pivot_hash != true_genesis_hash)
            .then_some(era_pivot_hash);
        for hash in era_opt.iter().chain(filtered_boundary.iter()) {
            if self.try_has_block_body_in_db(hash)? {
                return Err(format!(
                    "refusing checkpoint bootstrap recovery: block {:?} already has a persisted block body",
                    hash
                ));
            }
        }

        self.try_rollback_checkpoint_bootstrap_keys_locked(
            &filtered_boundary,
            era_opt,
            &epochs,
            prev_gc_progress.as_deref(),
            prev_metadata_gc_progress.as_deref(),
        )?;
        Ok(Some((filtered_boundary, era_opt)))
    }

    /// Delete keys owned by a checkpoint bootstrap (`header`,
    /// `local_block_info`, `epoch_execution_context`,
    /// `executed_epoch_set_hashes` — never `skipped_epoch_set_hashes` — and
    /// `Misc` metadata keys `checkpoint`, `checkpoint_bootstrap_range`,
    /// `checkpoint_sync_in_progress`, restoring `gc_progress` and
    /// `metadata_gc_progress` to their prior values if recorded).
    pub fn try_rollback_checkpoint_bootstrap_keys(
        &self, boundary_hashes: &[H256], era_pivot_hash: Option<H256>,
        epochs: &[u64], prev_gc_progress: Option<&[u8]>,
        prev_metadata_gc_progress: Option<&[u8]>,
    ) -> Result<(), String> {
        let _guard = self.bootstrap_write_lock.read();
        self.try_rollback_checkpoint_bootstrap_keys_locked(
            boundary_hashes,
            era_pivot_hash,
            epochs,
            prev_gc_progress,
            prev_metadata_gc_progress,
        )
    }

    fn try_rollback_checkpoint_bootstrap_keys_locked(
        &self, boundary_hashes: &[H256], era_pivot_hash: Option<H256>,
        epochs: &[u64], prev_gc_progress: Option<&[u8]>,
        prev_metadata_gc_progress: Option<&[u8]>,
    ) -> Result<(), String> {
        let _mutation = DbMutationGuard::new(self);
        let mut block_keys = Vec::with_capacity(
            boundary_hashes.len() * 2 + if era_pivot_hash.is_some() { 3 } else { 0 },
        );
        for hash in boundary_hashes {
            block_keys.push(hash.as_bytes().to_vec());
            block_keys.push(local_block_info_key(hash));
        }
        if let Some(era_hash) = era_pivot_hash {
            block_keys.push(era_hash.as_bytes().to_vec());
            block_keys.push(local_block_info_key(&era_hash));
            block_keys.push(epoch_execution_context_key(&era_hash));
        }
        let epoch_keys: Vec<Vec<u8>> = epochs
            .iter()
            .map(|epoch| executed_epoch_set_key(*epoch)[0..9].to_vec())
            .collect();

        let mut misc_puts = Vec::new();
        let mut misc_deletes = vec![
            b"checkpoint".to_vec(),
            CHECKPOINT_BOOTSTRAP_RANGE_KEY.to_vec(),
            CHECKPOINT_BOOTSTRAP_EXTRA_HASHES_KEY.to_vec(),
            CHECKPOINT_SYNC_IN_PROGRESS_KEY.to_vec(),
        ];
        if let Some(prev) = prev_gc_progress {
            misc_puts.push((GC_PROGRESS_KEY.to_vec(), prev.to_vec()));
        } else {
            misc_deletes.push(GC_PROGRESS_KEY.to_vec());
        }
        if let Some(prev) = prev_metadata_gc_progress {
            misc_puts.push((METADATA_GC_PROGRESS_KEY.to_vec(), prev.to_vec()));
        } else {
            misc_deletes.push(METADATA_GC_PROGRESS_KEY.to_vec());
        }

        if let Some(ref db) = self.system_db {
            let mut puts = Vec::with_capacity(misc_puts.len());
            for (k, v) in misc_puts {
                puts.push((rocks_db_col(DBTable::Misc), k, v));
            }
            let mut deletes = Vec::with_capacity(
                block_keys.len() + epoch_keys.len() + misc_deletes.len(),
            );
            for k in block_keys {
                deletes.push((rocks_db_col(DBTable::Blocks), k));
            }
            for k in epoch_keys {
                deletes.push((rocks_db_col(DBTable::EpochNumbers), k));
            }
            for k in misc_deletes {
                deletes.push((rocks_db_col(DBTable::Misc), k));
            }
            return db
                .write_batch_durable(puts, deletes)
                .map_err(|e| format!("failed to roll back atomic DB batch: {}", e));
        }

        self.table_db
            .get(&DBTable::Blocks)
            .unwrap()
            .try_delete_batch_tx(&block_keys)?;
        self.table_db
            .get(&DBTable::EpochNumbers)
            .unwrap()
            .try_delete_batch_tx(&epoch_keys)?;
        self.table_db
            .get(&DBTable::Misc)
            .unwrap()
            .try_apply_batch_tx(&misc_puts, &misc_deletes)?;
        Ok(())
    }

    pub fn batch_insert_block_header(
        &self, batch: &mut EpochDbBatch, header: &BlockHeader,
    ) {
        batch.push_encodable(
            DBTable::Blocks,
            header.hash().as_bytes().to_vec(),
            header,
        );
    }

    pub fn batch_insert_block_body(
        &self, batch: &mut EpochDbBatch, block: &Block,
    ) {
        batch.push_raw(
            DBTable::Blocks,
            block_body_key(&block.hash()),
            block.encode_body_with_tx_public(),
        );
    }

    pub fn batch_insert_instance_id(
        &self, batch: &mut EpochDbBatch, instance_id: u64,
    ) {
        batch.push_encodable(DBTable::Misc, b"instance".to_vec(), &instance_id);
    }

    pub fn batch_insert_local_block_info(
        &self, batch: &mut EpochDbBatch, block_hash: &H256,
        value: &LocalBlockInfo,
    ) {
        batch.push_encodable(
            DBTable::Blocks,
            local_block_info_key(block_hash),
            value,
        );
    }

    pub fn batch_insert_execution_context(
        &self, batch: &mut EpochDbBatch, hash: &H256,
        ctx: &EpochExecutionContext,
    ) {
        batch.push_encodable(
            DBTable::Blocks,
            epoch_execution_context_key(hash),
            ctx,
        );
    }

    pub fn batch_insert_executed_epoch_set_hashes(
        &self, batch: &mut EpochDbBatch, epoch: u64,
        executed_hashes: &Vec<H256>,
    ) {
        batch.push_raw(
            DBTable::EpochNumbers,
            executed_epoch_set_key(epoch)[0..9].to_vec(),
            db_encode_list(executed_hashes),
        );
    }

    /// Queue `(cur_era_genesis_hash, cur_era_stable_hash)` in the
    /// `b"checkpoint"` record (`CheckpointHashes` uses legacy field names
    /// `prev_hash`/`cur_hash` for those two values).
    pub fn batch_insert_checkpoint_hashes(
        &self, batch: &mut EpochDbBatch, cur_era_genesis_hash: &H256,
        cur_era_stable_hash: &H256,
    ) {
        batch.push_encodable(
            DBTable::Misc,
            b"checkpoint".to_vec(),
            &CheckpointHashes::new(*cur_era_genesis_hash, *cur_era_stable_hash),
        );
    }

    pub fn try_flush_epoch_batch(
        &self, batch: EpochDbBatch,
    ) -> Result<(), String> {
        let _guard = self.bootstrap_write_lock.read();
        self.try_flush_epoch_batch_locked(batch, false, false)
    }

    /// Flush an epoch DB batch using a WAL-enabled, fsynced atomic RocksDB
    /// `WriteBatch` when backed by RocksDB (even if `rocksdb_disable_wal=true`).
    pub fn try_flush_epoch_batch_durable(
        &self, batch: EpochDbBatch,
    ) -> Result<(), String> {
        let _guard = self.bootstrap_write_lock.read();
        self.try_flush_epoch_batch_locked(batch, true, false)
    }

    fn try_flush_epoch_batch_locked(
        &self, batch: EpochDbBatch, durable: bool,
        clear_in_progress_marker: bool,
    ) -> Result<(), String> {
        if batch.ops.is_empty() && !clear_in_progress_marker {
            return Ok(());
        }
        let _mutation = DbMutationGuard::new(self);
        if let Some(ref db) = self.system_db {
            let col_ops = batch
                .ops
                .into_iter()
                .map(|(table, key, value)| (rocks_db_col(table), key, value))
                .collect();
            let res = if durable {
                db.write_puts_durable(col_ops)
            } else {
                db.write_puts(col_ops)
            };
            res.map_err(|e| {
                format!("failed to commit atomic DB batch: {}", e)
            })
        } else {
            // SQLite uses separate database files per `DBTable`, so commits are
            // not atomic across tables. Flush data tables first and `Misc`
            // (carrying `checkpoint`, `gc_progress`, and
            // `checkpoint_bootstrap_range`) strictly last — deleting
            // `checkpoint_sync_in_progress` in that same `Misc` transaction.
            // A crash before `Misc` commits leaves the marker on disk so
            // startup recovery rolls back all earlier tables before any state
            // is read.
            let mut by_table: HashMap<DBTable, Vec<(Vec<u8>, Vec<u8>)>> =
                HashMap::new();
            for (table, key, value) in batch.ops {
                by_table.entry(table).or_default().push((key, value));
            }
            for table in [DBTable::Blocks, DBTable::EpochNumbers] {
                if let Some(ops) = by_table.remove(&table) {
                    self.table_db
                        .get(&table)
                        .unwrap()
                        .try_put_batch_tx(&ops)?;
                }
            }
            let misc_ops = by_table.remove(&DBTable::Misc).unwrap_or_default();
            for (table, ops) in by_table {
                self.table_db
                    .get(&table)
                    .unwrap()
                    .try_put_batch_tx(&ops)?;
            }
            let misc_deletes: &[Vec<u8>] = if clear_in_progress_marker {
                &[CHECKPOINT_SYNC_IN_PROGRESS_KEY.to_vec()]
            } else {
                &[]
            };
            self.table_db
                .get(&DBTable::Misc)
                .unwrap()
                .try_apply_batch_tx(&misc_ops, misc_deletes)?;
            Ok(())
        }
    }

    pub fn flush_epoch_batch(&self, batch: EpochDbBatch) {
        if batch.ops.is_empty() {
            return;
        }
        let _guard = self.bootstrap_write_lock.read();
        let _mutation = DbMutationGuard::new(self);
        if let Some(ref db) = self.system_db {
            let col_ops = batch
                .ops
                .into_iter()
                .map(|(table, key, value)| (rocks_db_col(table), key, value))
                .collect();
            db.write_puts(col_ops).expect("db batch insertion failure");
        } else {
            for (table, key, value) in batch.ops {
                self.table_db
                    .get(&table)
                    .unwrap()
                    .put(&key, &value)
                    .expect("db insertion failure");
            }
        }
    }

    /// The functions below are private utils used by the DBManager to access
    /// database
    fn insert_to_db(&self, table: DBTable, db_key: &[u8], value: Vec<u8>) {
        let _guard = self.bootstrap_write_lock.read();
        let _mutation = DbMutationGuard::new(self);
        self.table_db
            .get(&table)
            .unwrap()
            .put(db_key, &value)
            .expect("db insertion failure");
    }

    fn remove_from_db(&self, table: DBTable, db_key: &[u8]) {
        let _guard = self.bootstrap_write_lock.read();
        let _mutation = DbMutationGuard::new(self);
        self.table_db
            .get(&table)
            .unwrap()
            .delete(db_key)
            .expect("db removal failure");
    }

    fn load_from_db(&self, table: DBTable, db_key: &[u8]) -> Option<Box<[u8]>> {
        self.table_db
            .get(&table)
            .unwrap()
            .get(db_key)
            .expect("db read failure")
    }

    fn insert_encodable_val<V>(
        &self, table: DBTable, db_key: &[u8], value: &V,
    ) where V: DatabaseEncodable {
        self.insert_to_db(table, db_key, value.db_encode())
    }

    fn insert_encodable_list<V>(
        &self, table: DBTable, db_key: &[u8], value: &Vec<V>,
    ) where V: DatabaseEncodable {
        self.insert_to_db(table, db_key, db_encode_list(value))
    }

    fn load_decodable_val<V>(
        &self, table: DBTable, db_key: &[u8],
    ) -> Option<V>
    where V: DatabaseDecodable {
        let encoded = self.load_from_db(table, db_key)?;
        Some(V::db_decode(&encoded).expect("decode succeeds"))
    }

    fn load_might_decodable_val<V>(
        &self, table: DBTable, db_key: &[u8],
    ) -> Option<V>
    where V: DatabaseDecodable {
        let encoded = self.load_from_db(table, db_key)?;
        V::db_decode(&encoded).ok()
    }

    fn load_decodable_list<V>(
        &self, table: DBTable, db_key: &[u8],
    ) -> Option<Vec<V>>
    where V: DatabaseDecodable {
        let encoded = self.load_from_db(table, db_key)?;
        Some(db_decode_list(&encoded).expect("decode succeeds"))
    }
}

fn append_suffix(h: &H256, suffix: u8) -> Vec<u8> {
    let mut key = Vec::with_capacity(H256::len_bytes() + 1);
    key.extend_from_slice(h.as_bytes());
    key.push(suffix);
    key
}

fn deferred_terminal_entry_key(hash: &H256) -> Vec<u8> {
    let mut key =
        Vec::with_capacity(DEFERRED_TERMINAL_ENTRY_PREFIX.len() + 32);
    key.extend_from_slice(DEFERRED_TERMINAL_ENTRY_PREFIX);
    key.extend_from_slice(hash.as_bytes());
    key
}

fn local_block_info_key(block_hash: &H256) -> Vec<u8> {
    append_suffix(block_hash, LOCAL_BLOCK_INFO_SUFFIX_BYTE)
}

fn blamed_header_verified_roots_key(block_height: u64) -> [u8; 8] {
    let mut height_key = [0; 8];
    LittleEndian::write_u64(&mut height_key[0..8], block_height);
    height_key
}

fn block_body_key(block_hash: &H256) -> Vec<u8> {
    append_suffix(block_hash, BLOCK_BODY_SUFFIX_BYTE)
}

fn executed_epoch_set_key(epoch_number: u64) -> [u8; 9] {
    let mut epoch_key = [0; 9];
    LittleEndian::write_u64(&mut epoch_key[0..8], epoch_number);
    epoch_key[8] = EPOCH_EXECUTED_BLOCK_SET_SUFFIX_BYTE;
    epoch_key
}

fn skipped_epoch_set_key(epoch_number: u64) -> [u8; 9] {
    let mut epoch_key = [0; 9];
    LittleEndian::write_u64(&mut epoch_key[0..8], epoch_number);
    epoch_key[8] = EPOCH_SKIPPED_BLOCK_SET_SUFFIX_BYTE;
    epoch_key
}

fn block_execution_result_key(hash: &H256) -> Vec<u8> {
    append_suffix(hash, BLOCK_EXECUTION_RESULT_SUFFIX_BYTE)
}

fn block_reward_result_key(hash: &H256) -> Vec<u8> {
    append_suffix(hash, BLOCK_REWARD_RESULT_SUFFIX_BYTE)
}

fn epoch_execution_context_key(hash: &H256) -> Vec<u8> {
    append_suffix(hash, EPOCH_EXECUTION_CONTEXT_SUFFIX_BYTE)
}

fn epoch_consensus_epoch_execution_commitment_key(hash: &H256) -> Vec<u8> {
    append_suffix(hash, EPOCH_CONSENSUS_EXECUTION_INFO_SUFFIX_BYTE)
}

impl MallocSizeOf for DBManager {
    fn size_of(&self, ops: &mut MallocSizeOfOps) -> usize {
        // Here we only handle the case that all columns are stored within the
        // same rocksdb.
        self.table_db
            .get(&DBTable::Blocks)
            .expect("DBManager initialized")
            .size_of(ops)
    }
}
