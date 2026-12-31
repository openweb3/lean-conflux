// Copyright (c) The Diem Core Contributors
// SPDX-License-Identifier: Apache-2.0

// Copyright 2021 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::pos::consensus::{
    block_storage::{BlockReader, BlockStore},
    logging::{LogEvent, LogSchema},
    network::{ConsensusMsg, ConsensusNetworkSender},
};
use anyhow::{bail, format_err};
use consensus_types::{
    block::Block,
    block_retrieval::{BlockRetrievalRequest, BlockRetrievalStatus},
    common::Author,
    executed_block::ExecutedBlock,
    quorum_cert::QuorumCert,
};
use diem_crypto::HashValue;
use diem_logger::prelude::*;
use diem_types::{
    account_address::AccountAddress, epoch_change::EpochChangeProof,
    ledger_info::LedgerInfoWithSignatures,
};
use rand::{prelude::*, rng};
use std::{clone::Clone, collections::HashMap, time::Duration};

pub const BLOCK_FETCH_BATCH_MAX_SIZE: u64 = 60;
pub const CATCH_UP_COMMIT_BATCH_SIZE: usize =
    BLOCK_FETCH_BATCH_MAX_SIZE as usize;

#[derive(Debug, PartialEq)]
/// Whether we need to do block retrieval if we want to insert a Quorum Cert.
pub enum NeedFetchResult {
    QCRoundBeforeRoot,
    QCAlreadyExist,
    QCBlockExist,
    NeedFetch,
}

impl BlockStore {
    /// Checks if quorum certificate can be inserted in block store without RPC
    /// Returns the enum to indicate the detailed status.
    pub fn need_fetch_for_quorum_cert(
        &self, qc: &QuorumCert,
    ) -> NeedFetchResult {
        if qc.certified_block().round() < self.root().round() {
            return NeedFetchResult::QCRoundBeforeRoot;
        }
        if self
            .get_quorum_cert_for_block(qc.certified_block().id())
            .is_some()
        {
            return NeedFetchResult::QCAlreadyExist;
        }
        if self.block_exists(qc.certified_block().id()) {
            return NeedFetchResult::QCBlockExist;
        }
        NeedFetchResult::NeedFetch
    }

    pub async fn insert_quorum_cert(
        &self, qc: &QuorumCert, retriever: &mut BlockRetriever,
    ) -> anyhow::Result<()> {
        match self.need_fetch_for_quorum_cert(&qc) {
            NeedFetchResult::NeedFetch => {
                self.fetch_quorum_cert(qc.clone(), retriever).await?
            }
            NeedFetchResult::QCBlockExist => {
                self.insert_single_quorum_cert(qc.clone())?
            }
            _ => (),
        }
        if self.root().round() < qc.commit_info().round() {
            let finality_proof = qc.ledger_info();
            self.commit(finality_proof.clone()).await?;
            if qc.ends_epoch() {
                retriever
                    .network
                    .broadcast(
                        ConsensusMsg::EpochChangeProof(Box::new(
                            EpochChangeProof::new(
                                vec![finality_proof.clone()],
                                /* more = */ false,
                            ),
                        )),
                        vec![],
                    )
                    .await;
            }
            // Wait for PoW to process fetched PoS references.
            // We wait after commit `qc`, so PoW can process its pivot decision
            // correctly.
            // This is not needed for correctness/liveness, but we still add the
            // waiting here to make the syncing more predictable and
            // avoid unnecessarily message processing.
            self.pow_handler
                .wait_for_initialization(
                    finality_proof
                        .ledger_info()
                        .pivot_decision()
                        .clone()
                        .unwrap()
                        .block_hash,
                )
                .await;
        }
        Ok(())
    }

    /// Insert the quorum certificate separately from the block, used to split
    /// the processing of updating the consensus state(with qc) and deciding
    /// whether to vote(with block) The missing ancestors are going to be
    /// retrieved from the given peer. If a given peer fails to provide the
    /// missing ancestors, the qc is not going to be added.
    async fn fetch_quorum_cert(
        &self, qc: QuorumCert, retriever: &mut BlockRetriever,
    ) -> anyhow::Result<()> {
        debug!("fetch_quorum_cert: qc={:?}", qc);
        let mut pending = vec![];
        let mut retrieve_qc = qc.clone();
        loop {
            // round 0 blocks is the genesis of every epoch.
            if self.block_exists(retrieve_qc.certified_block().id())
                || retrieve_qc.certified_block().round() <= self.root().round()
            {
                break;
            }
            // This will not underflow because of the check above.
            let round_gap =
                retrieve_qc.certified_block().round() - self.root().round();
            let mut blocks = retriever
                .retrieve_block_for_qc(
                    &retrieve_qc,
                    round_gap.min(BLOCK_FETCH_BATCH_MAX_SIZE),
                )
                .await?;
            // retriever ensures that the blocks are chained.
            retrieve_qc = blocks
                .last()
                .expect("checked by retriever")
                .quorum_cert()
                .clone();
            pending.append(&mut blocks);
        }

        self.insert_catch_up_blocks_and_qc(pending, qc).await
    }

    async fn insert_catch_up_blocks_and_qc(
        &self, pending: Vec<Block>, qc: QuorumCert,
    ) -> anyhow::Result<()> {
        self.insert_catch_up_blocks_and_qc_with_batch_size(
            pending,
            qc,
            CATCH_UP_COMMIT_BATCH_SIZE,
        )
        .await
    }

    async fn flush_and_commit_staged_on_error(
        &self, staged_blocks: &mut Vec<ExecutedBlock>,
        staged_by_id: &mut HashMap<HashValue, usize>,
        staged_qcs: &mut Vec<QuorumCert>, context: &str,
    ) {
        match self.persist_and_insert_staged(
            staged_blocks,
            staged_by_id,
            staged_qcs,
        ) {
            Ok(()) => {
                let highest_commit_qc = self.highest_commit_cert();
                if highest_commit_qc.commit_info().round() > self.root().round()
                {
                    if let Err(commit_err) = self
                        .commit(highest_commit_qc.ledger_info().clone())
                        .await
                    {
                        diem_warn!(
                            "fetch_quorum_cert: commit error after {}={:?}",
                            context,
                            commit_err
                        );
                    }
                }
            }
            Err(flush_err) => {
                diem_error!(
                    error = ?flush_err,
                    "fetch_quorum_cert: failed to flush staged tree after {}",
                    context
                );
            }
        }
    }

    async fn insert_catch_up_blocks_and_qc_with_batch_size(
        &self, mut pending: Vec<Block>, qc: QuorumCert,
        commit_batch_size: usize,
    ) -> anyhow::Result<()> {
        if pending.is_empty() {
            let final_qc_commit_round = qc.commit_info().round();
            self.insert_single_quorum_cert(qc)?;
            let highest_commit_qc = self.highest_commit_cert();
            let highest_commit_round = highest_commit_qc.commit_info().round();
            if highest_commit_round > self.root().round()
                && highest_commit_round > final_qc_commit_round
            {
                if let Err(e) =
                    self.commit(highest_commit_qc.ledger_info().clone()).await
                {
                    diem_warn!("fetch_quorum_cert: commit error={:?}", e);
                }
            }
            return Ok(());
        }

        // Use the `log` crate so PoS catch-up progress also appears in
        // the main node log, not only in the PoS log.
        log::info!(
            "PoS catch-up: fetched {} blocks (round {} to {}), local root round {}, \
             executing and committing them",
            pending.len(),
            pending.last().map_or(0, |b| b.round()),
            pending.first().map_or(0, |b| b.round()),
            self.root().round(),
        );

        let mut staged_blocks: Vec<ExecutedBlock> = Vec::new();
        let mut staged_by_id: HashMap<HashValue, usize> = HashMap::new();
        let mut staged_qcs: Vec<QuorumCert> = Vec::new();
        let mut pending_commit_li: Option<LedgerInfoWithSignatures> = None;
        let mut uncommitted_blocks = 0usize;

        // Execute the blocks in catch_up mode.
        while let Some(block) = pending.pop() {
            // We may receive more blocks than needed in a batch, so check
            // again here.
            if self.block_exists(block.id())
                || staged_by_id.contains_key(&block.id())
                || block.round() <= self.root().round()
            {
                continue;
            }

            if let Err(e) = self.validate_quorum_cert_with_staged(
                block.quorum_cert(),
                &staged_blocks,
                &staged_by_id,
            ) {
                self.flush_and_commit_staged_on_error(
                    &mut staged_blocks,
                    &mut staged_by_id,
                    &mut staged_qcs,
                    "QC error",
                )
                .await;
                return Err(e);
            }
            staged_qcs.push(block.quorum_cert().clone());

            let executed_block = match self.execute_block_for_catch_up(
                block,
                &staged_blocks,
                &staged_by_id,
            ) {
                Ok(executed_block) => executed_block,
                Err(e) => {
                    self.flush_and_commit_staged_on_error(
                        &mut staged_blocks,
                        &mut staged_by_id,
                        &mut staged_qcs,
                        "execution error",
                    )
                    .await;
                    return Err(e);
                }
            };
            staged_by_id.insert(executed_block.id(), staged_blocks.len());
            staged_blocks.push(executed_block);
            uncommitted_blocks += 1;

            let block_qc = staged_qcs.last().expect("just pushed a QC");
            let commit_round = block_qc.commit_info().round();
            let ends_epoch = block_qc.ends_epoch();
            let best_round = pending_commit_li
                .as_ref()
                .map_or(self.root().round(), |li| li.ledger_info().round());
            if commit_round > best_round {
                pending_commit_li = Some(block_qc.ledger_info().clone());
            } else if commit_round <= self.root().round() {
                diem_debug!(
                    "skip commit, qc_round={} root_root={}",
                    commit_round,
                    self.root().round()
                );
            }

            let should_flush = (ends_epoch
                && commit_round > self.root().round())
                || (commit_batch_size > 0
                    && uncommitted_blocks >= commit_batch_size
                    && pending_commit_li.is_some());
            if should_flush {
                self.persist_and_insert_staged(
                    &mut staged_blocks,
                    &mut staged_by_id,
                    &mut staged_qcs,
                )?;
                uncommitted_blocks = 0;
                if let Some(commit_li) = pending_commit_li.take() {
                    if commit_li.ledger_info().round() > self.root().round() {
                        if let Err(e) = self.commit(commit_li).await {
                            // TODO(lpl): Blocks not committed before crash
                            // should be committed
                            // here? Make sure
                            // they are recovered to
                            // BlockStore during start.
                            diem_warn!(
                                "fetch_quorum_cert: commit error={:?}",
                                e
                            );
                        }
                    }
                }
            }
        }

        if let Err(e) = self.validate_quorum_cert_with_staged(
            &qc,
            &staged_blocks,
            &staged_by_id,
        ) {
            self.flush_and_commit_staged_on_error(
                &mut staged_blocks,
                &mut staged_by_id,
                &mut staged_qcs,
                "final QC error",
            )
            .await;
            return Err(e);
        }
        let final_qc_commit_round = qc.commit_info().round();
        staged_qcs.push(qc);
        self.persist_and_insert_staged(
            &mut staged_blocks,
            &mut staged_by_id,
            &mut staged_qcs,
        )?;

        let highest_commit_qc = self.highest_commit_cert();
        let highest_commit_round = highest_commit_qc.commit_info().round();
        if highest_commit_round > self.root().round()
            && highest_commit_round > final_qc_commit_round
        {
            if let Err(e) =
                self.commit(highest_commit_qc.ledger_info().clone()).await
            {
                diem_warn!("fetch_quorum_cert: commit error={:?}", e);
            }
        }
        Ok(())
    }
}

/// BlockRetriever is used internally to retrieve blocks
pub struct BlockRetriever {
    network: ConsensusNetworkSender,
    preferred_peer: Author,
}

impl BlockRetriever {
    pub fn new(
        network: ConsensusNetworkSender, preferred_peer: Author,
    ) -> Self {
        Self {
            network,
            preferred_peer,
        }
    }

    /// Retrieve chain of n blocks for given QC
    ///
    /// Returns Result with Vec that has a size of `[1, num_blocks]`.
    /// This guarantee is based on BlockRetrievalResponse::verify that ensures
    /// that number of blocks in response is within the range.
    ///
    /// The first attempt of block retrieval will always be sent to
    /// preferred_peer to allow the leader to drive quorum certificate
    /// creation The other peers from the quorum certificate
    /// will be randomly tried next.  If all members of the quorum certificate
    /// are exhausted, an error is returned
    pub async fn retrieve_block_for_qc<'a>(
        &'a mut self, qc: &'a QuorumCert, num_blocks: u64,
    ) -> anyhow::Result<Vec<Block>> {
        let block_id = qc.certified_block().id();
        self.request_block(num_blocks, block_id).await
    }

    pub async fn retrieve_block_for_ledger_info(
        &mut self, ledger_info: &LedgerInfoWithSignatures,
    ) -> anyhow::Result<Block> {
        let block_id = ledger_info.ledger_info().consensus_block_id();
        let mut blocks = self.request_block(1, block_id).await?;
        if blocks.len() == 1 {
            Ok(blocks.remove(0))
        } else {
            bail!("retrieve_block_for_ledger_info returns incorrect block number: {}", blocks.len())
        }
    }

    async fn request_block(
        &mut self, num_blocks: u64, block_id: HashValue,
    ) -> anyhow::Result<Vec<Block>> {
        let mut peers: Vec<AccountAddress> = self
            .network
            .network_sender()
            .protocol_handler
            .pos_peer_mapping
            .read()
            .keys()
            .map(Clone::clone)
            .collect();
        let mut attempt = 0_u32;
        loop {
            if peers.is_empty() {
                bail!(
                    "Failed to fetch block {} in {} attempts: no more peers available",
                    block_id,
                    attempt
                );
            }
            let peer = self.pick_peer(attempt, &mut peers);
            attempt += 1;

            diem_debug!(
                LogSchema::new(LogEvent::RetrieveBlock).remote_peer(peer),
                block_id = block_id,
                "Fetching block, attempt {}",
                attempt
            );
            let response = self
                .network
                .request_block(
                    BlockRetrievalRequest::new(block_id, num_blocks),
                    peer,
                    retrieval_timeout(attempt),
                )
                .await;
            match response.and_then(|result| {
                if result.status() == BlockRetrievalStatus::Succeeded {
                    Ok(result.blocks().clone())
                } else {
                    Err(format_err!("{:?}", result.status()))
                }
            }) {
                result @ Ok(_) => return result,
                Err(e) => diem_warn!(
                    remote_peer = peer,
                    block_id = block_id,
                    error = ?e, "Failed to fetch block, trying another peer",
                ),
            }
        }
    }

    fn pick_peer(
        &self, attempt: u32, peers: &mut Vec<AccountAddress>,
    ) -> AccountAddress {
        assert!(!peers.is_empty(), "pick_peer on empty peer list");

        if attempt == 0 {
            // remove preferred_peer if its in list of peers
            // (strictly speaking it is not required to be there)
            for i in 0..peers.len() {
                if peers[i] == self.preferred_peer {
                    peers.remove(i);
                    break;
                }
            }
            return self.preferred_peer;
        }

        let peer_idx = rng().random_range(0..peers.len());
        peers.remove(peer_idx)
    }
}

// Max timeout is 16s=RETRIEVAL_INITIAL_TIMEOUT*(2^RETRIEVAL_MAX_EXP)
const RETRIEVAL_INITIAL_TIMEOUT: Duration = Duration::from_millis(1000);
const RETRIEVAL_MAX_EXP: u32 = 4;

/// Returns exponentially increasing timeout with
/// limit of RETRIEVAL_INITIAL_TIMEOUT*(2^RETRIEVAL_MAX_EXP)
#[allow(clippy::trivially_copy_pass_by_ref)]
fn retrieval_timeout(attempt: u32) -> Duration {
    assert!(attempt > 0, "retrieval_timeout attempt can't be 0");
    let exp = RETRIEVAL_MAX_EXP.min(attempt - 1); // [0..RETRIEVAL_MAX_EXP]
    RETRIEVAL_INITIAL_TIMEOUT * 2_u32.pow(exp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pos::consensus::{
        consensusdb::ConsensusDB,
        persistent_liveness_storage::{PersistentLivenessStorage, RecoveryData},
        state_replication::StateComputer,
        util::mock_time_service::SimulatedTimeService,
    };
    use cached_pos_ledger_db::CachedPosLedgerDB;
    use consensus_types::{
        executed_block::ExecutedBlock, timeout_certificate::TimeoutCertificate,
        vote::Vote, vote_data::VoteData,
    };
    use diem_crypto::{hash::CryptoHash, PrivateKey, Uniform};
    use diem_types::{
        term_state::{
            pos_state_config::{PosStateConfig, POS_STATE_CONFIG},
            NodeID, ROUND_PER_TERM,
        },
        transaction::Transaction,
        validator_config::{ConsensusPrivateKey, ConsensusVRFPrivateKey},
        validator_signer::ValidatorSigner,
    };
    use executor::{db_bootstrapper::maybe_bootstrap, Executor};
    use executor_types::{
        BlockExecutor, Error as ExecutionError, StateComputeResult,
    };
    use pos_ledger_db::PosLedgerDB;
    use safety_rules::SafetyRules;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use storage_interface::{DBReaderForPoW, DbReader, DbReaderWriter};
    use tempfile::TempDir;

    struct CountingStorage {
        inner: Arc<ConsensusDB>,
        pos_ledger_db: Arc<dyn DbReader>,
        save_tree_calls: AtomicUsize,
        fail_on_save_tree_call: AtomicUsize,
    }

    impl CountingStorage {
        fn new(
            inner: Arc<ConsensusDB>, pos_ledger_db: Arc<dyn DbReader>,
        ) -> Self {
            Self {
                inner,
                pos_ledger_db,
                save_tree_calls: AtomicUsize::new(0),
                fail_on_save_tree_call: AtomicUsize::new(0),
            }
        }

        fn save_tree_calls(&self) -> usize {
            self.save_tree_calls.load(Ordering::SeqCst)
        }

        fn fail_save_tree_on_call(&self, call_num: usize) {
            self.fail_on_save_tree_call.store(call_num, Ordering::SeqCst);
        }

        fn reset_counts(&self) {
            self.save_tree_calls.store(0, Ordering::SeqCst);
            self.fail_on_save_tree_call.store(0, Ordering::SeqCst);
        }

        fn recover(&self) -> RecoveryData {
            let raw_data =
                self.inner.get_data().expect("unable to read consensus db");
            let last_vote = raw_data.0.map(|vote_data| {
                bcs::from_bytes(&vote_data[..]).expect("deserialize vote")
            });
            let highest_tc = raw_data.1.map(|tc_data| {
                bcs::from_bytes(&tc_data[..]).expect("deserialize tc")
            });
            let startup_info = self
                .pos_ledger_db
                .get_startup_info(true)
                .expect("read startup info")
                .expect("startup info present");
            let storage_ledger =
                startup_info.latest_ledger_info.ledger_info().clone();
            let frozen_root_hashes = startup_info
                .committed_tree_state
                .ledger_frozen_subtree_hashes
                .clone();
            let root_trees = executor_types::ExecutedTrees::new_with_pos_state(
                startup_info.committed_tree_state,
                startup_info.committed_pos_state,
            );
            RecoveryData::new(
                last_vote,
                &storage_ledger,
                raw_data.2,
                crate::pos::consensus::persistent_liveness_storage::RootMetadata::new(
                    root_trees.txn_accumulator().num_leaves(),
                    root_trees.state_id(),
                    frozen_root_hashes,
                    storage_ledger.pivot_decision().cloned(),
                ),
                raw_data.3,
                highest_tc,
            )
            .expect("recovery should succeed")
        }
    }

    impl PersistentLivenessStorage for CountingStorage {
        fn save_tree(
            &self, blocks: Vec<Block>, quorum_certs: Vec<QuorumCert>,
        ) -> anyhow::Result<()> {
            let call = self.save_tree_calls.fetch_add(1, Ordering::SeqCst) + 1;
            let fail_on = self.fail_on_save_tree_call.load(Ordering::SeqCst);
            if fail_on > 0 && call == fail_on {
                self.fail_on_save_tree_call.store(0, Ordering::SeqCst);
                anyhow::bail!("injected save_tree failure on call {}", call);
            }
            Ok(self
                .inner
                .save_blocks_and_quorum_certificates(blocks, quorum_certs)?)
        }

        fn prune_tree(&self, block_ids: Vec<HashValue>) -> anyhow::Result<()> {
            if !block_ids.is_empty() {
                self.inner
                    .delete_blocks_and_quorum_certificates(block_ids)?;
            }
            Ok(())
        }

        fn save_vote(&self, vote: &Vote) -> anyhow::Result<()> {
            Ok(self.inner.save_vote(bcs::to_bytes(vote)?)?)
        }

        fn start(&self) -> RecoveryData { self.recover() }

        fn save_highest_timeout_cert(
            &self, highest_timeout_cert: TimeoutCertificate,
        ) -> anyhow::Result<()> {
            Ok(self.inner.save_highest_timeout_certificate(bcs::to_bytes(
                &highest_timeout_cert,
            )?)?)
        }

        fn save_ledger_blocks(&self, blocks: Vec<Block>) -> anyhow::Result<()> {
            use consensus_types::db::LedgerBlockRW;
            self.inner.save_ledger_blocks(blocks)
        }

        fn get_ledger_block(
            &self, block_id: &HashValue,
        ) -> anyhow::Result<Option<Block>> {
            use consensus_types::db::LedgerBlockRW;
            self.inner.get_ledger_block(block_id)
        }

        fn pos_ledger_db(&self) -> Arc<dyn DbReader> {
            self.pos_ledger_db.clone()
        }
    }

    struct CountingStateComputer {
        executor: parking_lot::Mutex<Executor>,
        commit_calls: AtomicUsize,
        fail_compute_once_block: parking_lot::Mutex<Option<HashValue>>,
    }

    impl CountingStateComputer {
        fn new(executor: Executor) -> Self {
            Self {
                executor: parking_lot::Mutex::new(executor),
                commit_calls: AtomicUsize::new(0),
                fail_compute_once_block: parking_lot::Mutex::new(None),
            }
        }

        fn fail_compute_once_for(&self, block_id: HashValue) {
            *self.fail_compute_once_block.lock() = Some(block_id);
        }

        fn commit_calls(&self) -> usize {
            self.commit_calls.load(Ordering::SeqCst)
        }

        fn reset_counts(&self) { self.commit_calls.store(0, Ordering::SeqCst); }
    }

    #[async_trait::async_trait]
    impl StateComputer for CountingStateComputer {
        fn compute(
            &self, block: &Block, parent_block_id: HashValue,
            catch_up_mode: bool,
        ) -> Result<StateComputeResult, ExecutionError> {
            {
                let mut guard = self.fail_compute_once_block.lock();
                if guard.as_ref() == Some(&block.id()) {
                    *guard = None;
                    return Err(ExecutionError::InternalError {
                        error: format!(
                            "injected compute failure for {}",
                            block.id()
                        ),
                    });
                }
            }
            let mut transactions =
                vec![Transaction::BlockMetadata(block.into())];
            transactions.extend(
                block
                    .payload()
                    .unwrap_or(&vec![])
                    .iter()
                    .map(|txn| Transaction::UserTransaction(txn.clone())),
            );
            self.executor.lock().execute_block(
                (block.id(), transactions),
                parent_block_id,
                catch_up_mode,
            )
        }

        async fn commit(
            &self, block_ids: Vec<HashValue>,
            finality_proof: LedgerInfoWithSignatures,
        ) -> Result<(), ExecutionError> {
            self.commit_calls.fetch_add(1, Ordering::SeqCst);
            self.executor
                .lock()
                .commit_blocks(block_ids, finality_proof)?;
            Ok(())
        }
    }

    struct TestNode {
        _dir: TempDir,
        consensus_db: Arc<ConsensusDB>,
        ledger: Arc<PosLedgerDB>,
        storage: Arc<CountingStorage>,
        computer: Arc<CountingStateComputer>,
        block_store: BlockStore,
        genesis_id: HashValue,
        genesis_qc: QuorumCert,
    }

    fn make_test_node(
        nodes: &[(NodeID, u64)], committee: &[(AccountAddress, u64)],
    ) -> anyhow::Result<TestNode> {
        POS_STATE_CONFIG.get_or_init(PosStateConfig::default);
        let dir = TempDir::new()?;
        let consensus_db = Arc::new(ConsensusDB::new(&dir));
        let (ledger, db) = DbReaderWriter::wrap(PosLedgerDB::open(
            &dir,
            false,
            Default::default(),
        )?);
        maybe_bootstrap(
            &db,
            Some(Default::default()),
            vec![],
            nodes.to_vec(),
            committee.to_vec(),
        )?;
        let genesis_li = ledger.get_latest_ledger_info()?;
        let genesis_block =
            Block::make_genesis_block_from_ledger_info(genesis_li.ledger_info());
        let genesis_id = genesis_block.id();
        let genesis_qc = QuorumCert::certificate_for_genesis_from_ledger_info(
            genesis_li.ledger_info(),
            genesis_id,
        );
        consensus_db.save_blocks_and_quorum_certificates(
            vec![genesis_block],
            vec![genesis_qc.clone()],
        )?;
        let storage =
            Arc::new(CountingStorage::new(consensus_db.clone(), ledger.clone()));
        let executor = Executor::new(
            Arc::new(CachedPosLedgerDB::new(db)),
            Arc::new(pow_types::FakePowHandler {}),
            consensus_db.clone(),
        );
        let computer = Arc::new(CountingStateComputer::new(executor));
        let initial_data = storage.recover();
        let block_store = BlockStore::new(
            storage.clone(),
            initial_data,
            computer.clone(),
            100,
            Arc::new(SimulatedTimeService::new()),
            Arc::new(pow_types::FakePowHandler {}),
        );
        Ok(TestNode {
            _dir: dir,
            consensus_db,
            ledger,
            storage,
            computer,
            block_store,
            genesis_id,
            genesis_qc,
        })
    }

    fn build_epoch_chain(
        signers: &[ValidatorSigner], node: &TestNode,
    ) -> anyhow::Result<(Vec<Block>, Vec<QuorumCert>)> {
        let state = node.ledger.get_latest_pos_state();
        let verifier = state.epoch_state().verifier();
        let mut qcs = vec![node.genesis_qc.clone()];
        let mut blocks = Vec::new();
        for round in 1..=ROUND_PER_TERM + 1 {
            let parent = qcs.last().unwrap().clone();
            let timestamp = if parent.certified_block().has_reconfiguration() {
                parent.certified_block().timestamp_usecs()
            } else {
                round
            };
            let block = Block::new_proposal(
                vec![],
                round,
                timestamp,
                parent.clone(),
                &signers[0],
            );
            let result = node.computer.compute(&block, block.parent_id(), true)?;
            let executed = ExecutedBlock::new(block, result);
            let data = VoteData::new(
                executed.block_info(),
                parent.certified_block().clone(),
            );
            let info = SafetyRules::construct_ledger_info(
                executed.block(),
                data.hash(),
            )?;
            let signatures = signers
                .iter()
                .map(|s| (s.author(), s.sign(&info)))
                .collect();
            let qc = QuorumCert::new(
                data,
                LedgerInfoWithSignatures::new(info, signatures),
            );
            qc.verify(verifier)?;
            qcs.push(qc);
            blocks.push(executed.block().clone());
        }
        Ok((blocks, qcs))
    }

    fn make_validators() -> (
        Vec<(NodeID, u64)>,
        Vec<(AccountAddress, u64)>,
        Vec<ValidatorSigner>,
    ) {
        let (nodes, signers): (Vec<_>, Vec<_>) = (0..4)
            .map(|_| {
                let key = ConsensusPrivateKey::generate_for_testing();
                let vrf = ConsensusVRFPrivateKey::generate_for_testing();
                let node = NodeID::new(key.public_key(), vrf.public_key());
                let signer = ValidatorSigner::new(node.addr, key, Some(vrf));
                ((node, 1), signer)
            })
            .unzip();
        let committee = signers.iter().map(|s| (s.author(), 1)).collect();
        (nodes, committee, signers)
    }

    #[tokio::test]
    async fn catch_up_batch_commit_matches_per_block_and_recovers(
    ) -> anyhow::Result<()> {
        let (nodes, committee, signers) = make_validators();
        let builder = make_test_node(&nodes, &committee)?;
        let (blocks, qcs) = build_epoch_chain(&signers, &builder)?;
        let end = (ROUND_PER_TERM - 1) as usize;

        // Reference node committing one block at a time (original behavior).
        let ref_node = make_test_node(&nodes, &committee)?;
        for block in &blocks[..end + 2] {
            let block_qc = block.quorum_cert().clone();
            ref_node
                .block_store
                .insert_single_quorum_cert(block_qc.clone())?;
            ref_node
                .block_store
                .execute_and_insert_block(block.clone(), true, true)?;
            if block_qc.commit_info().round()
                > ref_node.block_store.root().round()
            {
                ref_node
                    .block_store
                    .commit(block_qc.ledger_info().clone())
                    .await?;
            }
        }
        ref_node
            .block_store
            .insert_single_quorum_cert(qcs[end + 2].clone())?;
        ref_node
            .block_store
            .commit(qcs[end + 2].ledger_info().clone())
            .await?;

        // Batched catch-up node.
        let batch_node = make_test_node(&nodes, &committee)?;
        batch_node.storage.reset_counts();
        batch_node.computer.reset_counts();

        let target_qc = qcs[end - 1].clone();
        let pending: Vec<Block> = blocks[..end - 1].iter().rev().cloned().collect();
        batch_node
            .block_store
            .insert_catch_up_blocks_and_qc(pending, target_qc.clone())
            .await?;

        assert_eq!(batch_node.storage.save_tree_calls(), 1);
        assert_eq!(batch_node.computer.commit_calls(), 0);

        batch_node
            .block_store
            .commit(target_qc.ledger_info().clone())
            .await?;
        assert_eq!(batch_node.computer.commit_calls(), 1);
        assert!(batch_node
            .ledger
            .get_pos_state(&target_qc.commit_info().id())
            .is_ok());
        let mid_recovery = batch_node.storage.recover();
        assert_eq!(
            mid_recovery.root_block().id(),
            target_qc.commit_info().id()
        );

        // Now complete the remaining blocks through epoch end.
        let remaining_pending: Vec<Block> =
            blocks[end - 1..end + 2].iter().rev().cloned().collect();
        let final_qc = qcs[end + 2].clone();
        batch_node
            .block_store
            .insert_catch_up_blocks_and_qc(remaining_pending, final_qc.clone())
            .await?;
        batch_node
            .block_store
            .commit(final_qc.ledger_info().clone())
            .await?;

        // Verify full state equivalence with per-block reference node.
        for block in &blocks[..end] {
            let id = block.id();
            assert_eq!(
                batch_node.ledger.get_committed_block_by_hash(&id)?,
                ref_node.ledger.get_committed_block_by_hash(&id)?
            );
            assert_eq!(
                batch_node.ledger.get_block_ledger_info(&id)?,
                ref_node.ledger.get_block_ledger_info(&id)?
            );
            assert_eq!(
                batch_node.ledger.get_ledger_info_by_voted_block(&id)?,
                ref_node.ledger.get_ledger_info_by_voted_block(&id)?
            );
        }
        assert!(batch_node
            .ledger
            .get_block_ledger_info(&batch_node.genesis_id)
            .is_err());
        // PosState retention matches per-block execution: Executor::commit_blocks
        // deletes the previous root's PosState on every commit, so only the
        // epoch tip retains its PosState entry.
        for block in &blocks[..end - 1] {
            let id = block.id();
            assert!(batch_node.ledger.get_pos_state(&id).is_err());
            assert!(ref_node.ledger.get_pos_state(&id).is_err());
        }
        let tip_id = blocks[end - 1].id();
        assert_eq!(
            bcs::to_bytes(&batch_node.ledger.get_pos_state(&tip_id)?)?,
            bcs::to_bytes(&ref_node.ledger.get_pos_state(&tip_id)?)?
        );
        assert!(batch_node
            .ledger
            .get_pos_state(&batch_node.genesis_id)
            .is_err());
        assert!(ref_node.ledger.get_pos_state(&ref_node.genesis_id).is_err());
        assert_eq!(
            batch_node.ledger.get_reward_event(1)?,
            ref_node.ledger.get_reward_event(1)?
        );
        assert_eq!(
            batch_node.ledger.get_latest_pos_state().current_view(),
            ref_node.ledger.get_latest_pos_state().current_view()
        );
        assert_eq!(
            batch_node.ledger.get_latest_pos_state().epoch_state(),
            ref_node.ledger.get_latest_pos_state().epoch_state()
        );
        let end_recovery = batch_node.storage.recover();
        assert_eq!(
            end_recovery.root_block().id(),
            Block::make_genesis_block_from_ledger_info(final_qc.ledger_info().ledger_info())
                .id()
        );
        Ok(())
    }

    #[tokio::test]
    async fn catch_up_flushes_at_batch_size_and_tail_gap(
    ) -> anyhow::Result<()> {
        let (nodes, committee, signers) = make_validators();
        let builder = make_test_node(&nodes, &committee)?;
        let (blocks, qcs) = build_epoch_chain(&signers, &builder)?;

        // Part 1: mid-loop flush when uncommitted_blocks hits batch_size = 10.
        let batch_node = make_test_node(&nodes, &committee)?;
        batch_node.storage.reset_counts();
        batch_node.computer.reset_counts();
        let pending: Vec<Block> = blocks[..25].iter().rev().cloned().collect();
        let target_qc = qcs[25].clone();
        batch_node
            .block_store
            .insert_catch_up_blocks_and_qc_with_batch_size(
                pending,
                target_qc.clone(),
                10,
            )
            .await?;
        assert!(batch_node.storage.save_tree_calls() >= 2);
        assert!(batch_node.storage.save_tree_calls() <= 4);
        assert!(batch_node.computer.commit_calls() >= 2);
        assert!(batch_node.computer.commit_calls() <= 3);
        batch_node
            .block_store
            .commit(target_qc.ledger_info().clone())
            .await?;
        assert_eq!(
            batch_node.block_store.root().id(),
            target_qc.commit_info().id()
        );

        // Part 2: tail QC has empty commit_info (round == 0) due to round gap,
        // while an earlier block_qc committed a block. Ensure it gets committed.
        let gap_node = make_test_node(&nodes, &committee)?;
        let state = gap_node.ledger.get_latest_pos_state();
        let verifier = state.epoch_state().verifier();
        let mut gap_blocks = blocks[..6].to_vec();
        let gap_parent_qc = qcs[6].clone();
        let skip_block = Block::new_proposal(
            vec![],
            8, // gap over round 7 -> 3-chain broken -> empty commit_info
            8,
            gap_parent_qc.clone(),
            &signers[0],
        );
        let res = builder
            .computer
            .compute(&skip_block, skip_block.parent_id(), true)?;
        let executed = ExecutedBlock::new(skip_block, res);
        let data = VoteData::new(
            executed.block_info(),
            gap_parent_qc.certified_block().clone(),
        );
        let info =
            SafetyRules::construct_ledger_info(executed.block(), data.hash())?;
        assert_eq!(info.commit_info().round(), 0);
        let signatures = signers
            .iter()
            .map(|s| (s.author(), s.sign(&info)))
            .collect();
        let gap_qc = QuorumCert::new(
            data,
            LedgerInfoWithSignatures::new(info, signatures),
        );
        gap_qc.verify(verifier)?;
        gap_blocks.push(executed.block().clone());

        let expected_commit_round =
            gap_blocks[6].quorum_cert().commit_info().round();
        assert!(expected_commit_round > 0);
        let pending_gap: Vec<Block> = gap_blocks.into_iter().rev().collect();
        gap_node
            .block_store
            .insert_catch_up_blocks_and_qc(pending_gap, gap_qc)
            .await?;
        assert_eq!(gap_node.block_store.root().round(), expected_commit_round);
        Ok(())
    }

    #[tokio::test]
    async fn catch_up_flushes_staged_tree_on_mid_batch_error(
    ) -> anyhow::Result<()> {
        let (nodes, committee, signers) = make_validators();
        let builder = make_test_node(&nodes, &committee)?;
        let (blocks, _qcs) = build_epoch_chain(&signers, &builder)?;

        let node = make_test_node(&nodes, &committee)?;
        node.storage.reset_counts();
        node.computer.reset_counts();

        // First 2 blocks are valid; 3rd block references a missing parent QC.
        let bad_block = Block::new_proposal(
            vec![],
            blocks[5].round(),
            blocks[5].timestamp_usecs(),
            blocks[5].quorum_cert().clone(),
            &signers[0],
        );
        let pending = vec![bad_block, blocks[1].clone(), blocks[0].clone()];
        let err = node
            .block_store
            .insert_catch_up_blocks_and_qc(pending, blocks[5].quorum_cert().clone())
            .await;
        assert!(err.is_err());
        assert_eq!(node.storage.save_tree_calls(), 1);
        let persisted_blocks = node.consensus_db.get_blocks()?;
        assert!(persisted_blocks.contains_key(&blocks[0].id()));
        assert!(persisted_blocks.contains_key(&blocks[1].id()));
        Ok(())
    }

    #[tokio::test]
    async fn catch_up_retries_cleanly_after_final_save_tree_failure(
    ) -> anyhow::Result<()> {
        let (nodes, committee, signers) = make_validators();
        let builder = make_test_node(&nodes, &committee)?;
        let (blocks, qcs) = build_epoch_chain(&signers, &builder)?;

        // Part 1: final flush fails once on a non-epoch QC. Nothing from the
        // failed batch may enter BlockTree, so retrying the same QC runs the
        // fetch/insert path again and commits cleanly without hitting the
        // epoch-end assertion in Executor::commit_blocks.
        let node = make_test_node(&nodes, &committee)?;
        node.storage.reset_counts();
        let pending: Vec<Block> = blocks[..10].iter().rev().cloned().collect();
        let target_qc = qcs[10].clone();
        assert!(!target_qc.ends_epoch());

        node.storage.fail_save_tree_on_call(1);
        let err = node
            .block_store
            .insert_catch_up_blocks_and_qc(pending.clone(), target_qc.clone())
            .await;
        assert!(err.is_err());
        assert_eq!(
            node.block_store.need_fetch_for_quorum_cert(&target_qc),
            NeedFetchResult::NeedFetch
        );
        assert!(!node.block_store.block_exists(blocks[0].id()));
        assert!(!node.block_store.block_exists(blocks[9].id()));

        node.block_store
            .insert_catch_up_blocks_and_qc(pending.clone(), target_qc.clone())
            .await?;
        assert_eq!(
            node.block_store.need_fetch_for_quorum_cert(&target_qc),
            NeedFetchResult::QCAlreadyExist
        );
        node.block_store
            .commit(target_qc.ledger_info().clone())
            .await?;
        assert_eq!(node.block_store.root().id(), target_qc.commit_info().id());
        for block in &blocks[..8] {
            let id = block.id();
            assert!(node.ledger.get_committed_block_by_hash(&id).is_ok());
            assert!(node.ledger.get_block_ledger_info(&id).is_ok());
            assert!(node.ledger.get_ledger_info_by_voted_block(&id).is_ok());
        }

        // Part 2: first mid-loop batch flush succeeds, final flush fails once.
        let node2 = make_test_node(&nodes, &committee)?;
        node2.storage.reset_counts();
        node2.storage.fail_save_tree_on_call(2);
        let err = node2
            .block_store
            .insert_catch_up_blocks_and_qc_with_batch_size(
                pending.clone(),
                target_qc.clone(),
                6,
            )
            .await;
        assert!(err.is_err());
        assert_eq!(
            node2.block_store.root().round(),
            blocks[5].quorum_cert().commit_info().round()
        );
        assert!(!node2.block_store.block_exists(blocks[6].id()));
        assert_eq!(
            node2.block_store.need_fetch_for_quorum_cert(&target_qc),
            NeedFetchResult::NeedFetch
        );

        node2
            .block_store
            .insert_catch_up_blocks_and_qc_with_batch_size(
                pending,
                target_qc.clone(),
                6,
            )
            .await?;
        node2
            .block_store
            .commit(target_qc.ledger_info().clone())
            .await?;
        assert_eq!(node2.block_store.root().id(), target_qc.commit_info().id());
        Ok(())
    }

    #[tokio::test]
    async fn catch_up_epoch_proof_sync_matches_per_block() -> anyhow::Result<()>
    {
        let (nodes, committee, signers) = make_validators();
        let builder = make_test_node(&nodes, &committee)?;
        let (blocks, qcs) = build_epoch_chain(&signers, &builder)?;
        let end = (ROUND_PER_TERM - 1) as usize;

        // Simulate `RoundManager::sync_to_ledger_info`: only tip B_k
        // (`blocks[end - 1]`), its ancestors (`blocks[..end - 1]` + `QC_{k-1}`),
        // and the epoch-ending `LedgerInfoWithSignatures` are available.
        let qc_km1 = blocks[end - 1].quorum_cert().clone();
        let epoch_li = qcs[end + 2].ledger_info().clone();
        assert!(epoch_li.ledger_info().ends_epoch());

        let ref_node = make_test_node(&nodes, &committee)?;
        for block in &blocks[..end - 1] {
            let block_qc = block.quorum_cert().clone();
            ref_node
                .block_store
                .insert_single_quorum_cert(block_qc.clone())?;
            ref_node
                .block_store
                .execute_and_insert_block(block.clone(), true, true)?;
            if block_qc.commit_info().round()
                > ref_node.block_store.root().round()
            {
                ref_node
                    .block_store
                    .commit(block_qc.ledger_info().clone())
                    .await?;
            }
        }
        ref_node
            .block_store
            .insert_single_quorum_cert(qc_km1.clone())?;
        if qc_km1.commit_info().round() > ref_node.block_store.root().round() {
            ref_node
                .block_store
                .commit(qc_km1.ledger_info().clone())
                .await?;
        }
        ref_node.block_store.execute_and_insert_block(
            blocks[end - 1].clone(),
            true,
            false,
        )?;
        ref_node.block_store.commit(epoch_li.clone()).await?;

        let batch_node = make_test_node(&nodes, &committee)?;
        let pending: Vec<Block> =
            blocks[..end - 1].iter().rev().cloned().collect();
        batch_node
            .block_store
            .insert_catch_up_blocks_and_qc(pending, qc_km1.clone())
            .await?;
        if qc_km1.commit_info().round() > batch_node.block_store.root().round()
        {
            batch_node
                .block_store
                .commit(qc_km1.ledger_info().clone())
                .await?;
        }
        batch_node.block_store.execute_and_insert_block(
            blocks[end - 1].clone(),
            true,
            false,
        )?;
        batch_node.block_store.commit(epoch_li.clone()).await?;

        for block in &blocks[..end] {
            let id = block.id();
            assert_eq!(
                batch_node.ledger.get_committed_block_by_hash(&id)?,
                ref_node.ledger.get_committed_block_by_hash(&id)?
            );
        }
        for block in &blocks[..end - 3] {
            let id = block.id();
            assert_eq!(
                batch_node.ledger.get_block_ledger_info(&id)?,
                ref_node.ledger.get_block_ledger_info(&id)?
            );
        }
        // Without QC_k / B_{k+1} / QC_{k+1} in EpochChangeProof, B_{k-2} and
        // B_{k-1} are absent on both batched and per-block epoch-proof sync.
        for block in &blocks[end - 3..end - 1] {
            let id = block.id();
            assert!(batch_node.ledger.get_block_ledger_info(&id).is_err());
            assert!(ref_node.ledger.get_block_ledger_info(&id).is_err());
        }
        let tip_id = blocks[end - 1].id();
        assert_eq!(
            batch_node.ledger.get_block_ledger_info(&tip_id)?,
            ref_node.ledger.get_block_ledger_info(&tip_id)?
        );
        for block in &blocks[..end - 1] {
            let id = block.id();
            assert_eq!(
                batch_node.ledger.get_ledger_info_by_voted_block(&id)?,
                ref_node.ledger.get_ledger_info_by_voted_block(&id)?
            );
        }
        assert!(batch_node
            .ledger
            .get_ledger_info_by_voted_block(&tip_id)
            .is_err());
        assert!(ref_node
            .ledger
            .get_ledger_info_by_voted_block(&tip_id)
            .is_err());
        for block in &blocks[..end - 1] {
            let id = block.id();
            assert!(batch_node.ledger.get_pos_state(&id).is_err());
            assert!(ref_node.ledger.get_pos_state(&id).is_err());
        }
        assert_eq!(
            bcs::to_bytes(&batch_node.ledger.get_pos_state(&tip_id)?)?,
            bcs::to_bytes(&ref_node.ledger.get_pos_state(&tip_id)?)?
        );
        assert_eq!(
            batch_node.ledger.get_reward_event(1)?,
            ref_node.ledger.get_reward_event(1)?
        );
        assert_eq!(
            batch_node.ledger.get_latest_pos_state().current_view(),
            ref_node.ledger.get_latest_pos_state().current_view()
        );
        assert_eq!(
            batch_node.ledger.get_latest_pos_state().epoch_state(),
            ref_node.ledger.get_latest_pos_state().epoch_state()
        );
        assert_eq!(
            batch_node.storage.recover().root_block().id(),
            ref_node.storage.recover().root_block().id()
        );
        Ok(())
    }

    #[tokio::test]
    async fn catch_up_commits_prefix_across_transient_exec_error_and_round_gap(
    ) -> anyhow::Result<()> {
        let (nodes, committee, signers) = make_validators();
        let builder = make_test_node(&nodes, &committee)?;
        let (blocks, qcs) = build_epoch_chain(&signers, &builder)?;

        let node = make_test_node(&nodes, &committee)?;
        let verifier = node
            .ledger
            .get_latest_pos_state()
            .epoch_state()
            .verifier()
            .clone();

        // Build rounds 1..=6, gap over round 7, then rounds 8 and 9.
        // block_r8 carries qcs[6] (commits round 4), while qc_r8 and qc_r9
        // both have empty commit_info (round == 0).
        let block_r8_raw = Block::new_proposal(
            vec![],
            8,
            8,
            qcs[6].clone(),
            &signers[0],
        );
        let res_r8 = builder
            .computer
            .compute(&block_r8_raw, block_r8_raw.parent_id(), true)?;
        let exec_r8 = ExecutedBlock::new(block_r8_raw, res_r8);
        let data_r8 = VoteData::new(
            exec_r8.block_info(),
            qcs[6].certified_block().clone(),
        );
        let info_r8 =
            SafetyRules::construct_ledger_info(exec_r8.block(), data_r8.hash())?;
        let sigs_r8 = signers
            .iter()
            .map(|s| (s.author(), s.sign(&info_r8)))
            .collect();
        let qc_r8 = QuorumCert::new(
            data_r8,
            LedgerInfoWithSignatures::new(info_r8, sigs_r8),
        );
        qc_r8.verify(&verifier)?;

        let block_r9_raw = Block::new_proposal(
            vec![],
            9,
            9,
            qc_r8.clone(),
            &signers[0],
        );
        let res_r9 = builder
            .computer
            .compute(&block_r9_raw, block_r9_raw.parent_id(), true)?;
        let exec_r9 = ExecutedBlock::new(block_r9_raw, res_r9);
        let data_r9 = VoteData::new(
            exec_r9.block_info(),
            qc_r8.certified_block().clone(),
        );
        let info_r9 =
            SafetyRules::construct_ledger_info(exec_r9.block(), data_r9.hash())?;
        let sigs_r9 = signers
            .iter()
            .map(|s| (s.author(), s.sign(&info_r9)))
            .collect();
        let qc_r9 = QuorumCert::new(
            data_r9,
            LedgerInfoWithSignatures::new(info_r9, sigs_r9),
        );
        qc_r9.verify(&verifier)?;

        assert_eq!(qcs[6].commit_info().round(), 4);
        assert_eq!(qc_r8.commit_info().round(), 0);
        assert_eq!(qc_r9.commit_info().round(), 0);

        let block_r8 = exec_r8.block().clone();
        let block_r9 = exec_r9.block().clone();
        let mut pending: Vec<Block> =
            blocks[..6].iter().rev().cloned().collect();
        pending.insert(0, block_r8.clone());
        pending.insert(0, block_r9.clone());

        node.computer.fail_compute_once_for(block_r9.id());
        let err = node
            .block_store
            .insert_catch_up_blocks_and_qc(pending.clone(), qc_r9.clone())
            .await;
        assert!(err.is_err());
        assert!(node.block_store.block_exists(block_r8.id()));
        assert!(!node.block_store.block_exists(block_r9.id()));
        assert_eq!(node.block_store.root().round(), 4);

        node.block_store
            .insert_catch_up_blocks_and_qc(pending, qc_r9.clone())
            .await?;
        assert_eq!(node.block_store.root().round(), 4);
        assert!(node.block_store.block_exists(block_r9.id()));
        assert_eq!(
            node.block_store.need_fetch_for_quorum_cert(&qc_r9),
            NeedFetchResult::QCAlreadyExist
        );
        assert!(node
            .ledger
            .get_committed_block_by_hash(&blocks[3].id())
            .is_ok());
        Ok(())
    }
}
