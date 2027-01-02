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
    storage_db::KeyValueDbTrait, KvdbRocksdb, KvdbSqlite, KvdbSqliteStatements,
};
use cfx_types::{H256, U256};
use db::{DbBatchOp, SystemDB};
use malloc_size_of::{MallocSizeOf, MallocSizeOfOps};
use parking_lot::Mutex;
use primitives::{Block, BlockHeader, SignedTransaction, TransactionIndex};
use rlp::Rlp;
use std::{collections::HashMap, fs, path::Path, sync::Arc};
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
const GC_PROGRESS_KEY: &[u8] = b"gc_progress";
const PROTECTED_POS_PIVOT_KEY: &[u8] = b"protected_pos_pivot_decision";
const POS_GENESIS_PIVOT_KEY: &[u8] = b"pos_genesis_pivot_decision";
const PRUNED_OLD_ERA_METADATA_EPOCH_END_KEY: &[u8] =
    b"pruned_old_era_metadata_epoch_end";
const STATIC_FILES_NEXT_ERA_KEY: &[u8] = b"static_files_next_era";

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
    pending_tx_indices: Vec<(H256, TransactionIndex)>,
    pending_hash_by_block_number: Vec<(u64, H256)>,
    pending_commitments: Vec<(H256, EpochExecutionCommitment)>,
}

impl EpochDbBatch {
    pub fn new() -> Self {
        Self {
            ops: Vec::new(),
            pending_tx_indices: Vec::new(),
            pending_hash_by_block_number: Vec::new(),
            pending_commitments: Vec::new(),
        }
    }

    pub fn is_empty(&self) -> bool { self.ops.is_empty() }

    pub fn take_pending_tx_indices(&mut self) -> Vec<(H256, TransactionIndex)> {
        std::mem::take(&mut self.pending_tx_indices)
    }

    pub fn take_pending_hash_by_block_number(&mut self) -> Vec<(u64, H256)> {
        std::mem::take(&mut self.pending_hash_by_block_number)
    }

    pub fn push_pending_commitment(
        &mut self, block_hash: H256, commitment: EpochExecutionCommitment,
    ) {
        self.pending_commitments.push((block_hash, commitment));
    }

    pub fn take_pending_commitments(
        &mut self,
    ) -> Vec<(H256, EpochExecutionCommitment)> {
        std::mem::take(&mut self.pending_commitments)
    }

    fn push_raw(&mut self, table: DBTable, key: Vec<u8>, value: Vec<u8>) {
        self.ops.push((table, key, value));
    }

    fn push_encodable<V: DatabaseEncodable>(
        &mut self, table: DBTable, key: Vec<u8>, value: &V,
    ) {
        self.push_raw(table, key, value.db_encode());
    }
}

/// Collects GC deletes and metadata watermark updates so they can be committed
/// in chunked RocksDB `WriteBatch` calls instead of one synchronous write per
/// deleted key.
#[derive(Default)]
pub struct GcDbBatch {
    deletes: Vec<(DBTable, Vec<u8>)>,
    pending_pruned_epoch_end: Option<u64>,
}

impl GcDbBatch {
    pub fn new() -> Self { Self::default() }

    pub fn op_count(&self) -> usize {
        self.deletes.len() + usize::from(self.pending_pruned_epoch_end.is_some())
    }

    pub fn has_pending_pruned_epoch_end(&self) -> bool {
        self.pending_pruned_epoch_end.is_some()
    }

    pub fn is_empty(&self) -> bool {
        self.deletes.is_empty() && self.pending_pruned_epoch_end.is_none()
    }

    fn push_delete(&mut self, table: DBTable, key: Vec<u8>) {
        self.deletes.push((table, key));
    }
}

pub struct DBManager {
    table_db: HashMap<DBTable, Box<dyn KeyValueDbTrait<ValueType = Box<[u8]>>>>,
    system_db: Option<Arc<SystemDB>>,
    static_files: Option<Arc<StaticFileStore>>,
    pow: Arc<PowComputer>,
}

impl DBManager {
    pub fn new_from_rocksdb(db: Arc<SystemDB>, pow: Arc<PowComputer>) -> Self {
        let mut table_db = HashMap::new();

        for table in DBTable::iter() {
            table_db.insert(
                table,
                Box::new(KvdbRocksdb {
                    kvdb: db.key_value().clone(),
                    col: rocks_db_col(table),
                })
                    as Box<dyn KeyValueDbTrait<ValueType = Box<[u8]>>>,
            );
        }
        Self {
            table_db,
            system_db: Some(db),
            static_files: None,
            pow,
        }
    }

    pub fn set_static_files(&mut self, store: Arc<StaticFileStore>) {
        self.static_files = Some(store);
    }

    pub fn static_files(&self) -> Option<&Arc<StaticFileStore>> {
        self.static_files.as_ref()
    }

    /// Compact selected block-data RocksDB column families to physically reclaim
    /// space from tombstones. No-op when backed by SQLite or empty `cols`.
    pub fn compact_columns(&self, cols: &[u32]) {
        if cols.is_empty() {
            return;
        }
        if let Some(db) = &self.system_db {
            if let Err(e) = db.compact_columns(cols) {
                warn!("Failed to compact pruned block_db columns: {:?}", e);
            }
        }
    }

    /// Compact pruned block-data RocksDB column families to physically reclaim
    /// space from tombstones (skipping `COL_HASH_BY_BLOCK_NUMBER`).
    pub fn compact_pruned_tables(&self) {
        self.compact_columns(&[
            COL_BLOCKS,
            COL_TX_INDEX,
            COL_EPOCH_NUMBER,
            COL_BLOCK_TRACES,
        ]);
    }
}

impl DBManager {
    pub fn new_from_sqlite(db_path: &Path, pow: Arc<PowComputer>) -> Self {
        if let Err(e) = fs::create_dir_all(db_path) {
            panic!("Error creating database directory: {:?}", e);
        }
        let mut table_db = HashMap::new();
        for table in DBTable::iter() {
            let table_str = sqlite_db_table(table);
            let (_, sqlite_db) = KvdbSqlite::open_or_create(
                &db_path.join(table_str.as_str()), /* Use separate database
                                                    * for different table */
                Arc::new(
                    KvdbSqliteStatements::make_statements(
                        &[&"value"],
                        &[&"BLOB"],
                        table_str.as_str(),
                        false,
                    )
                    .unwrap(),
                ),
                false, /* unsafe_mode */
            )
            .expect("Open sqlite failure");
            table_db.insert(
                table,
                Box::new(sqlite_db)
                    as Box<dyn KeyValueDbTrait<ValueType = Box<[u8]>>>,
            );
        }
        Self {
            table_db,
            system_db: None,
            static_files: None,
            pow,
        }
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
                let raw = match self
                    .static_files
                    .as_ref()?
                    .get(StaticFileKind::Traces, block_hash)
                {
                    Ok(Some(raw)) => raw,
                    Ok(None) => return None,
                    Err(e) => {
                        error!(
                            "static_files read error for block trace {:?}: {:?}",
                            block_hash, e
                        );
                        return None;
                    }
                };
                match BlockTracesWithEpoch::db_decode(&raw) {
                    Ok(val) => Some(val),
                    Err(e) => {
                        error!(
                            "corrupt static_files block trace {:?}: {:?}",
                            block_hash, e
                        );
                        None
                    }
                }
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
                let raw = match self
                    .static_files
                    .as_ref()?
                    .get(StaticFileKind::Headers, hash)
                {
                    Ok(Some(raw)) => raw,
                    Ok(None) => return None,
                    Err(e) => {
                        error!(
                            "static_files read error for block header {:?}: {:?}",
                            hash, e
                        );
                        return None;
                    }
                };
                match BlockHeader::db_decode(&raw) {
                    Ok(val) => Some(val),
                    Err(e) => {
                        error!(
                            "corrupt static_files block header {:?}: {:?}",
                            hash, e
                        );
                        None
                    }
                }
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
                let raw = match self
                    .static_files
                    .as_ref()?
                    .get(StaticFileKind::TxIndices, hash)
                {
                    Ok(Some(raw)) => raw,
                    Ok(None) => return None,
                    Err(e) => {
                        error!(
                            "static_files read error for tx index {:?}: {:?}",
                            hash, e
                        );
                        return None;
                    }
                };
                match TransactionIndex::db_decode(&raw) {
                    Ok(val) => Some(val),
                    Err(e) => {
                        error!(
                            "corrupt static_files tx index {:?}: {:?}",
                            hash, e
                        );
                        None
                    }
                }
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

    pub fn block_body_from_db(
        &self, hash: &H256,
    ) -> Option<Vec<Arc<SignedTransaction>>> {
        let encoded = self
            .load_from_db(DBTable::Blocks, &block_body_key(hash))
            .map(|b| b.into_vec())
            .or_else(|| match self
                .static_files
                .as_ref()?
                .get(StaticFileKind::Bodies, hash)
            {
                Ok(raw) => raw,
                Err(e) => {
                    error!(
                        "static_files read error for block body {:?}: {:?}",
                        hash, e
                    );
                    None
                }
            })?;
        let rlp = Rlp::new(&encoded);
        match Block::decode_body_with_tx_public(&rlp) {
            Ok(body) => Some(body),
            Err(e) => {
                error!("Wrong block rlp format for {:?}: {:?}", hash, e);
                None
            }
        }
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
            let raw = match self
                .static_files
                .as_ref()?
                .get(StaticFileKind::Receipts, hash)
            {
                Ok(Some(raw)) => raw,
                Ok(None) => return None,
                Err(e) => {
                    error!(
                        "static_files read error for block execution result {:?}: {:?}",
                        hash, e
                    );
                    return None;
                }
            };
            match BlockExecutionResultWithEpoch::db_decode(&raw) {
                Ok(val) => Some(val),
                Err(e) => {
                    error!(
                        "corrupt static_files block execution result {:?}: {:?}",
                        hash, e
                    );
                    None
                }
            }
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

    pub fn insert_checkpoint_hashes_to_db(
        &self, checkpoint_prev: &H256, checkpoint_cur: &H256,
    ) {
        self.insert_encodable_val(
            DBTable::Misc,
            b"checkpoint",
            &CheckpointHashes::new(*checkpoint_prev, *checkpoint_cur),
        );
    }

    pub fn checkpoint_hashes_from_db(&self) -> Option<(H256, H256)> {
        let checkpoints: CheckpointHashes =
            self.load_decodable_val(DBTable::Misc, b"checkpoint")?;
        Some((checkpoints.prev_hash, checkpoints.cur_hash))
    }

    pub fn insert_checkpoint_target_difficulty_to_db(
        &self, era_hash: &H256, target_difficulty: &U256,
    ) {
        let mut buf = Vec::with_capacity(64);
        buf.extend_from_slice(era_hash.as_bytes());
        buf.extend_from_slice(&target_difficulty.to_big_endian());
        self.insert_to_db(DBTable::Misc, b"checkpoint_target_difficulty", buf);
    }

    pub fn checkpoint_target_difficulty_from_db(&self) -> Option<(H256, U256)> {
        let bytes = self
            .load_from_db(DBTable::Misc, b"checkpoint_target_difficulty")?;
        if bytes.len() != 64 {
            return None;
        }
        let era_hash = H256::from_slice(&bytes[..32]);
        let target_difficulty = U256::from_big_endian(&bytes[32..64]);
        Some((era_hash, target_difficulty))
    }

    pub fn supports_atomic_batch(&self) -> bool { self.system_db.is_some() }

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

    pub fn insert_instance_id_to_db(&self, instance_id: u64) {
        self.insert_encodable_val(DBTable::Misc, b"instance", &instance_id);
    }

    pub fn instance_id_from_db(&self) -> Option<u64> {
        self.load_decodable_val(DBTable::Misc, b"instance")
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

    /// Record that all eras below `next_era` live in the static files.
    pub fn insert_static_files_next_era_to_db(&self, next_era: u64) {
        self.insert_encodable_val(
            DBTable::Misc,
            STATIC_FILES_NEXT_ERA_KEY,
            &next_era,
        );
    }

    pub fn static_files_next_era_from_db(&self) -> Option<u64> {
        self.load_decodable_val(DBTable::Misc, STATIC_FILES_NEXT_ERA_KEY)
    }

    pub fn insert_pruned_old_era_metadata_epoch_end_to_db(
        &self, epoch_end: u64,
    ) {
        self.insert_to_db(
            DBTable::Misc,
            PRUNED_OLD_ERA_METADATA_EPOCH_END_KEY,
            epoch_end.to_be_bytes().to_vec(),
        );
    }

    pub fn pruned_old_era_metadata_epoch_end_from_db(&self) -> Option<u64> {
        let encoded = self.load_from_db(
            DBTable::Misc,
            PRUNED_OLD_ERA_METADATA_EPOCH_END_KEY,
        )?;
        let bytes: [u8; 8] = encoded.as_ref().try_into().ok()?;
        Some(u64::from_be_bytes(bytes))
    }

    fn insert_hash_height_to_db(&self, key: &[u8], hash: &H256, height: u64) {
        let mut encoded = Vec::with_capacity(H256::len_bytes() + 8);
        encoded.extend_from_slice(hash.as_bytes());
        encoded.extend_from_slice(&height.to_be_bytes());
        self.insert_to_db(DBTable::Misc, key, encoded);
    }

    fn hash_height_from_db(&self, key: &[u8]) -> Option<(H256, u64)> {
        let encoded = self.load_from_db(DBTable::Misc, key)?;
        if encoded.len() != H256::len_bytes() + 8 {
            return None;
        }
        let hash = H256::from_slice(&encoded[..H256::len_bytes()]);
        let height = u64::from_be_bytes(
            encoded[H256::len_bytes()..]
                .try_into()
                .expect("length checked"),
        );
        Some((hash, height))
    }

    pub fn insert_protected_pos_pivot_decision_to_db(
        &self, hash: &H256, height: u64,
    ) {
        self.insert_hash_height_to_db(PROTECTED_POS_PIVOT_KEY, hash, height);
    }

    pub fn protected_pos_pivot_decision_from_db(&self) -> Option<(H256, u64)> {
        self.hash_height_from_db(PROTECTED_POS_PIVOT_KEY)
    }

    pub fn insert_pos_genesis_pivot_to_db(&self, hash: &H256, height: u64) {
        self.insert_hash_height_to_db(POS_GENESIS_PIVOT_KEY, hash, height);
    }

    pub fn pos_genesis_pivot_from_db(&self) -> Option<(H256, u64)> {
        self.hash_height_from_db(POS_GENESIS_PIVOT_KEY)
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
        batch.pending_hash_by_block_number.push((block_number, *hash));
        batch.push_encodable(
            DBTable::HashByBlockNumber,
            block_number.to_be_bytes().to_vec(),
            hash,
        );
    }

    pub fn batch_insert_transaction_index(
        &self, batch: &mut EpochDbBatch, hash: &H256, value: &TransactionIndex,
    ) {
        batch.pending_tx_indices.push((*hash, value.clone()));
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

    pub fn batch_insert_block_header(
        &self, batch: &mut EpochDbBatch, header: &BlockHeader,
    ) {
        batch.push_encodable(
            DBTable::Blocks,
            header.hash().as_bytes().to_vec(),
            header,
        );
    }

    pub fn batch_insert_local_block_info(
        &self, batch: &mut EpochDbBatch, block_hash: &H256,
        info: &LocalBlockInfo,
    ) {
        batch.push_encodable(
            DBTable::Blocks,
            local_block_info_key(block_hash),
            info,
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

    pub fn batch_insert_skipped_epoch_set_hashes(
        &self, batch: &mut EpochDbBatch, epoch: u64,
        skipped_hashes: &Vec<H256>,
    ) {
        batch.push_raw(
            DBTable::EpochNumbers,
            skipped_epoch_set_key(epoch)[0..9].to_vec(),
            db_encode_list(skipped_hashes),
        );
    }

    pub fn batch_insert_checkpoint_target_difficulty(
        &self, batch: &mut EpochDbBatch, era_hash: &H256,
        target_difficulty: &U256,
    ) {
        let mut buf = Vec::with_capacity(64);
        buf.extend_from_slice(era_hash.as_bytes());
        buf.extend_from_slice(&target_difficulty.to_big_endian());
        batch.push_raw(
            DBTable::Misc,
            b"checkpoint_target_difficulty".to_vec(),
            buf,
        );
    }

    pub fn batch_insert_checkpoint_hashes(
        &self, batch: &mut EpochDbBatch, checkpoint_prev: &H256,
        checkpoint_cur: &H256,
    ) {
        batch.push_encodable(
            DBTable::Misc,
            b"checkpoint".to_vec(),
            &CheckpointHashes::new(*checkpoint_prev, *checkpoint_cur),
        );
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

    pub fn try_flush_epoch_batch(
        &self, batch: EpochDbBatch,
    ) -> Result<(), String> {
        if batch.ops.is_empty() {
            return Ok(());
        }
        let Some(ref db) = self.system_db else {
            return Err(
                "checkpoint sync requires RocksDB for atomic batch import"
                    .into(),
            );
        };
        let col_ops = batch
            .ops
            .into_iter()
            .map(|(table, key, value)| (rocks_db_col(table), key, value))
            .collect();
        db.write_puts(col_ops)
            .map_err(|e| format!("db batch insertion failure: {:?}", e))
    }

    pub fn flush_epoch_batch(&self, batch: EpochDbBatch) {
        if batch.ops.is_empty() {
            return;
        }
        if let Some(ref db) = self.system_db {
            let col_ops = batch
                .ops
                .into_iter()
                .map(|(table, key, value)| (rocks_db_col(table), key, value))
                .collect();
            db.write_puts(col_ops).expect("db batch insertion failure");
        } else {
            for (table, key, value) in batch.ops {
                self.insert_to_db(table, &key, value);
            }
        }
    }

    pub fn batch_remove_transaction_index(
        &self, batch: &mut GcDbBatch, hash: &H256,
    ) {
        batch.push_delete(DBTable::Transactions, hash.as_bytes().to_vec());
    }

    pub fn batch_remove_block_body(&self, batch: &mut GcDbBatch, hash: &H256) {
        batch.push_delete(DBTable::Blocks, block_body_key(hash));
    }

    pub fn batch_remove_block_execution_result(
        &self, batch: &mut GcDbBatch, hash: &H256,
    ) {
        batch.push_delete(DBTable::Blocks, block_execution_result_key(hash));
    }

    pub fn batch_remove_block_reward_result(
        &self, batch: &mut GcDbBatch, hash: &H256,
    ) {
        batch.push_delete(DBTable::Blocks, block_reward_result_key(hash));
    }

    pub fn batch_remove_block_trace(&self, batch: &mut GcDbBatch, hash: &H256) {
        batch.push_delete(DBTable::BlockTraces, hash.as_bytes().to_vec());
    }

    pub fn batch_remove_epoch_execution_context(
        &self, batch: &mut GcDbBatch, hash: &H256,
    ) {
        batch.push_delete(DBTable::Blocks, epoch_execution_context_key(hash));
    }

    pub fn batch_remove_epoch_execution_commitment(
        &self, batch: &mut GcDbBatch, hash: &H256,
    ) {
        batch.push_delete(
            DBTable::Blocks,
            epoch_consensus_epoch_execution_commitment_key(hash),
        );
    }

    pub fn batch_remove_local_block_info(
        &self, batch: &mut GcDbBatch, hash: &H256,
    ) {
        batch.push_delete(DBTable::Blocks, local_block_info_key(hash));
    }

    pub fn batch_remove_block_header(
        &self, batch: &mut GcDbBatch, hash: &H256,
    ) {
        batch.push_delete(DBTable::Blocks, hash.as_bytes().to_vec());
    }

    pub fn batch_remove_all_epoch_set_hashes(
        &self, batch: &mut GcDbBatch, epoch: u64,
    ) {
        batch.push_delete(
            DBTable::EpochNumbers,
            executed_epoch_set_key(epoch).to_vec(),
        );
        batch.push_delete(
            DBTable::EpochNumbers,
            skipped_epoch_set_key(epoch).to_vec(),
        );
    }

    pub fn batch_set_pruned_old_era_metadata_epoch_end(
        &self, batch: &mut GcDbBatch, epoch_end: u64,
    ) {
        batch.pending_pruned_epoch_end = Some(
            batch
                .pending_pruned_epoch_end
                .map_or(epoch_end, |prev| prev.max(epoch_end)),
        );
    }

    /// Flush queued GC deletes and watermark updates.
    ///
    /// Candidate `pruned_old_era_metadata_epoch_end` updates are compared
    /// against `committed_pruned_epoch_end`, persisted, and published only
    /// after a successful write while holding the mutex, preventing overlapping
    /// GC passes from regressing the durable watermark or a caught write panic
    /// from suppressing a retry.
    ///
    /// On RocksDB, `pruned_old_era_metadata_epoch_end` and all deletes are
    /// committed atomically in a single `WriteBatch`.
    /// On SQLite, `pruned_old_era_metadata_epoch_end` is persisted first,
    /// followed by deletes after releasing the watermark mutex.
    pub fn flush_gc_batch(
        &self, batch: &mut GcDbBatch, committed_pruned_epoch_end: &Mutex<u64>,
    ) {
        if batch.is_empty() {
            return;
        }
        let candidate_pruned = batch.pending_pruned_epoch_end.take();
        let deletes = std::mem::take(&mut batch.deletes);
        if let Some(ref db) = self.system_db {
            if let Some(candidate) = candidate_pruned {
                let mut cur = committed_pruned_epoch_end.lock();
                let write_watermark = candidate > *cur;
                let mut ops = Vec::with_capacity(
                    deletes.len() + usize::from(write_watermark),
                );
                if write_watermark {
                    ops.push(DbBatchOp::Put(
                        rocks_db_col(DBTable::Misc),
                        PRUNED_OLD_ERA_METADATA_EPOCH_END_KEY.to_vec(),
                        candidate.to_be_bytes().to_vec(),
                    ));
                }
                for (table, key) in deletes {
                    ops.push(DbBatchOp::Delete(rocks_db_col(table), key));
                }
                if !ops.is_empty() {
                    db.write_batch_ops(ops).expect("db gc batch failure");
                }
                if write_watermark {
                    *cur = candidate;
                }
            } else {
                let ops = deletes
                    .into_iter()
                    .map(|(table, key)| {
                        DbBatchOp::Delete(rocks_db_col(table), key)
                    })
                    .collect();
                db.write_batch_ops(ops).expect("db gc batch failure");
            }
        } else {
            if let Some(candidate) = candidate_pruned {
                let mut cur = committed_pruned_epoch_end.lock();
                if candidate > *cur {
                    self.insert_pruned_old_era_metadata_epoch_end_to_db(
                        candidate,
                    );
                    *cur = candidate;
                }
            }
            for (table, key) in deletes {
                self.remove_from_db(table, &key);
            }
        }
    }

    /// The functions below are private utils used by the DBManager to access
    /// database
    fn insert_to_db(&self, table: DBTable, db_key: &[u8], value: Vec<u8>) {
        self.table_db
            .get(&table)
            .unwrap()
            .put(db_key, &value)
            .expect("db insertion failure");
    }

    fn remove_from_db(&self, table: DBTable, db_key: &[u8]) {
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
