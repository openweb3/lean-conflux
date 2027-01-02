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
use anyhow::bail;
use consensus_types::{
    block::Block,
    block_retrieval::{
        BlockRetrievalRequest, BlockRetrievalResponse, BlockRetrievalStatus,
    },
    common::{Author, Round},
    executed_block::ExecutedBlock,
    quorum_cert::QuorumCert,
};
use diem_crypto::HashValue;
use diem_logger::prelude::*;
use diem_types::{
    account_address::AccountAddress, epoch_change::EpochChangeProof,
    ledger_info::LedgerInfoWithSignatures,
};
use parking_lot::Mutex;
use rand::{prelude::*, rng};
use std::{
    clone::Clone,
    collections::{HashMap, HashSet},
    sync::Arc,
    time::Duration,
};
use tokio::sync::Notify;

pub const BLOCK_FETCH_BATCH_MAX_SIZE: u64 = 128;
pub const CATCH_UP_COMMIT_BATCH_SIZE: usize =
    BLOCK_FETCH_BATCH_MAX_SIZE as usize;

struct PeerInFlightState {
    in_flight: HashMap<AccountAddress, Option<u64>>,
    cooldown_until: HashMap<AccountAddress, tokio::time::Instant>,
    current_epoch: u64,
    current_epoch_fetched: bool,
    reserved_preferred: Option<AccountAddress>,
    priority_waiters: usize,
}

impl Default for PeerInFlightState {
    fn default() -> Self {
        Self {
            in_flight: HashMap::new(),
            cooldown_until: HashMap::new(),
            current_epoch: u64::MAX,
            current_epoch_fetched: false,
            reserved_preferred: None,
            priority_waiters: 0,
        }
    }
}

fn is_priority_epoch(request_epoch: Option<u64>, current_epoch: u64) -> bool {
    request_epoch.map_or(true, |epoch| epoch <= current_epoch)
}

/// Coordinates concurrent `BlockRetrievalRequest` calls across peers so we
/// do not send multiple in-flight requests to the same peer (remote nodes keep
/// only a size-1 LIFO slot per sender and drop older requests), while giving
/// the current epoch priority and capping speculative lookahead to spare peers.
#[derive(Clone, Default)]
pub struct PeerInFlightTracker {
    state: Arc<Mutex<PeerInFlightState>>,
    notify: Arc<Notify>,
}

impl PeerInFlightTracker {
    #[cfg(test)]
    pub fn new() -> Self { Self::default() }

    pub fn with_preferred_peer(
        current_epoch: u64, preferred_peer: AccountAddress,
    ) -> Self {
        Self {
            state: Arc::new(Mutex::new(PeerInFlightState {
                current_epoch,
                reserved_preferred: Some(preferred_peer),
                ..PeerInFlightState::default()
            })),
            notify: Arc::new(Notify::new()),
        }
    }

    pub fn set_current_epoch(&self, epoch: u64, fetched: bool) {
        {
            let mut state = self.state.lock();
            state.current_epoch = epoch;
            state.current_epoch_fetched = fetched;
        }
        self.notify.notify_waiters();
    }

    pub fn set_current_epoch_fetched(&self, fetched: bool) {
        {
            let mut state = self.state.lock();
            state.current_epoch_fetched = fetched;
        }
        self.notify.notify_waiters();
    }

    /// Place a peer into a short soft cooldown after a transient RPC failure
    /// so concurrent and subsequent retrievals prefer healthy peers while
    /// still allowing fallback when every candidate is cooling.
    pub fn mark_peer_failed(&self, peer: AccountAddress) {
        self.mark_peer_failed_for(peer, PEER_FAILURE_COOLDOWN);
    }

    fn mark_peer_failed_for(&self, peer: AccountAddress, cooldown: Duration) {
        let now = tokio::time::Instant::now();
        let mut state = self.state.lock();
        state.cooldown_until.retain(|_, &mut until| until > now);
        state.cooldown_until.insert(peer, now + cooldown);
    }

    #[cfg(test)]
    async fn acquire(
        &self, preferred: Option<AccountAddress>,
        candidates: &mut Vec<AccountAddress>,
    ) -> Option<(AccountAddress, PeerLeaseGuard)> {
        let total_peers = candidates.len();
        self.acquire_for_epoch(preferred, candidates, total_peers, None, None)
            .await
    }

    async fn acquire_for_epoch(
        &self, preferred: Option<AccountAddress>,
        candidates: &mut Vec<AccountAddress>, total_peers: usize,
        request_epoch: Option<u64>, deadline: Option<tokio::time::Instant>,
    ) -> Option<(AccountAddress, PeerLeaseGuard)> {
        if candidates.is_empty() {
            return None;
        }
        let mut priority_guard: Option<PriorityWaiterGuard> = None;
        loop {
            if deadline.is_some_and(|d| d <= tokio::time::Instant::now()) {
                return None;
            }
            let notified = self.notify.notified();
            tokio::pin!(notified);
            let acquired = {
                let now = tokio::time::Instant::now();
                let mut state = self.state.lock();
                state.cooldown_until.retain(|_, &mut until| until > now);
                let is_cooling = |p: &AccountAddress,
                                  cooldowns: &HashMap<
                    AccountAddress,
                    tokio::time::Instant,
                >| {
                    cooldowns.get(p).is_some_and(|&until| until > now)
                };
                let is_priority =
                    is_priority_epoch(request_epoch, state.current_epoch);
                if is_priority {
                    let chosen = preferred
                        .and_then(|pref| {
                            candidates.iter().position(|p| *p == pref)
                        })
                        .filter(|&pos| {
                            let peer = &candidates[pos];
                            !state.in_flight.contains_key(peer)
                                && !is_cooling(peer, &state.cooldown_until)
                        })
                        .or_else(|| {
                            let healthy_avail: Vec<usize> = candidates
                                .iter()
                                .enumerate()
                                .filter_map(|(idx, p)| {
                                    (!state.in_flight.contains_key(p)
                                        && !is_cooling(
                                            p,
                                            &state.cooldown_until,
                                        ))
                                    .then_some(idx)
                                })
                                .collect();
                            if !healthy_avail.is_empty() {
                                return Some(
                                    healthy_avail[rng()
                                        .random_range(0..healthy_avail.len())],
                                );
                            }
                            preferred
                                .and_then(|pref| {
                                    candidates.iter().position(|p| *p == pref)
                                })
                                .filter(|&pos| {
                                    !state
                                        .in_flight
                                        .contains_key(&candidates[pos])
                                })
                                .or_else(|| {
                                    let avail: Vec<usize> = candidates
                                        .iter()
                                        .enumerate()
                                        .filter_map(|(idx, p)| {
                                            (!state.in_flight.contains_key(p))
                                                .then_some(idx)
                                        })
                                        .collect();
                                    (!avail.is_empty()).then(|| {
                                        avail[rng().random_range(0..avail.len())]
                                    })
                                })
                        });
                    if let Some(pos) = chosen {
                        let peer = candidates.remove(pos);
                        state.in_flight.insert(peer, request_epoch);
                        Some((
                            peer,
                            PeerLeaseGuard {
                                peer,
                                tracker: self.clone(),
                            },
                        ))
                    } else {
                        if priority_guard.is_none() {
                            state.priority_waiters += 1;
                            priority_guard = Some(PriorityWaiterGuard {
                                tracker: self.clone(),
                            });
                        }
                        notified.as_mut().enable();
                        None
                    }
                } else {
                    let allowed = if state.priority_waiters > 0 {
                        false
                    } else {
                        let spare_slots = total_peers.saturating_sub(1);
                        let active_speculative = state
                            .in_flight
                            .values()
                            .filter(|&&e| {
                                !is_priority_epoch(e, state.current_epoch)
                            })
                            .count();
                        if !state.current_epoch_fetched {
                            active_speculative < spare_slots
                        } else if request_epoch
                            == Some(state.current_epoch.saturating_add(1))
                        {
                            true
                        } else {
                            active_speculative < spare_slots
                        }
                    };
                    let chosen = if allowed {
                        let reserve_pref = (!state.current_epoch_fetched)
                            .then_some(state.reserved_preferred)
                            .flatten();
                        let avail: Vec<usize> = candidates
                            .iter()
                            .enumerate()
                            .filter_map(|(idx, p)| {
                                (!state.in_flight.contains_key(p)
                                    && reserve_pref != Some(*p))
                                .then_some(idx)
                            })
                            .collect();
                        if avail.is_empty() {
                            None
                        } else {
                            let healthy_avail: Vec<usize> = avail
                                .iter()
                                .copied()
                                .filter(|&idx| {
                                    !is_cooling(
                                        &candidates[idx],
                                        &state.cooldown_until,
                                    )
                                })
                                .collect();
                            let pool = if healthy_avail.is_empty() {
                                &avail
                            } else {
                                &healthy_avail
                            };
                            let pref_pos = if state.current_epoch_fetched {
                                preferred.and_then(|pref| {
                                    pool.iter()
                                        .copied()
                                        .find(|&idx| candidates[idx] == pref)
                                })
                            } else {
                                None
                            };
                            Some(pref_pos.unwrap_or_else(|| {
                                pool[rng().random_range(0..pool.len())]
                            }))
                        }
                    } else {
                        None
                    };
                    if let Some(pos) = chosen {
                        let peer = candidates.remove(pos);
                        state.in_flight.insert(peer, request_epoch);
                        Some((
                            peer,
                            PeerLeaseGuard {
                                peer,
                                tracker: self.clone(),
                            },
                        ))
                    } else {
                        notified.as_mut().enable();
                        None
                    }
                }
            };
            if let Some(result) = acquired {
                return Some(result);
            }
            let wait_dur = match deadline {
                Some(d) => {
                    let remaining =
                        d.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        return None;
                    }
                    remaining.min(Duration::from_millis(50))
                }
                None => Duration::from_millis(50),
            };
            let _ = tokio::time::timeout(wait_dur, notified).await;
        }
    }

    #[cfg(test)]
    fn is_in_flight(&self, peer: &AccountAddress) -> bool {
        self.state.lock().in_flight.contains_key(peer)
    }
}

struct PriorityWaiterGuard {
    tracker: PeerInFlightTracker,
}

impl Drop for PriorityWaiterGuard {
    fn drop(&mut self) {
        {
            let mut state = self.tracker.state.lock();
            state.priority_waiters = state.priority_waiters.saturating_sub(1);
        }
        self.tracker.notify.notify_waiters();
    }
}

struct PeerLeaseGuard {
    peer: AccountAddress,
    tracker: PeerInFlightTracker,
}

impl Drop for PeerLeaseGuard {
    fn drop(&mut self) {
        self.tracker.state.lock().in_flight.remove(&self.peer);
        self.tracker.notify.notify_waiters();
    }
}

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
        self.insert_quorum_cert_with_prefetched(qc, Vec::new(), retriever, true)
            .await
    }

    pub async fn insert_quorum_cert_with_prefetched(
        &self, qc: &QuorumCert, prefetched_blocks: Vec<Block>,
        retriever: &mut BlockRetriever, wait_for_pow: bool,
    ) -> anyhow::Result<()> {
        match self.need_fetch_for_quorum_cert(qc) {
            NeedFetchResult::NeedFetch => {
                self.fetch_quorum_cert_with_prefetched(
                    qc.clone(),
                    prefetched_blocks,
                    retriever,
                )
                .await?
            }
            NeedFetchResult::QCBlockExist => {
                self.insert_single_quorum_cert(qc.clone())?;
                retriever.mark_current_epoch_fetched();
            }
            _ => retriever.mark_current_epoch_fetched(),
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
            if wait_for_pow {
                self.maybe_wait_for_pow(finality_proof).await;
            }
        }
        Ok(())
    }

    async fn maybe_wait_for_pow(&self, finality_proof: &LedgerInfoWithSignatures) {
        if let Some(pivot) = finality_proof.ledger_info().pivot_decision() {
            self.pow_handler
                .wait_for_initialization(pivot.block_hash)
                .await;
        }
    }

    /// Validates that `prefetched_blocks` forms a contiguous chain starting at
    /// `qc.certified_block().id()` above `self.root().round()`, returning the
    /// valid prefix and the QC to resume fetching from if any tail is missing.
    fn take_valid_prefetched_prefix(
        &self, qc: &QuorumCert, prefetched_blocks: Vec<Block>,
    ) -> (Vec<Block>, QuorumCert) {
        let mut pending = vec![];
        let mut expected_id = qc.certified_block().id();
        for block in prefetched_blocks {
            if self.block_exists(expected_id)
                || block.id() != expected_id
                || block.round() <= self.root().round()
            {
                break;
            }
            expected_id = block.parent_id();
            pending.push(block);
        }
        let retrieve_qc =
            pending.last().map(Block::quorum_cert).unwrap_or(qc).clone();
        (pending, retrieve_qc)
    }

    /// Insert the quorum certificate separately from the block, used to split
    /// the processing of updating the consensus state(with qc) and deciding
    /// whether to vote(with block) The missing ancestors are going to be
    /// retrieved from the given peer. If a given peer fails to provide the
    /// missing ancestors, the qc is not going to be added.
    async fn fetch_quorum_cert_with_prefetched(
        &self, qc: QuorumCert, prefetched_blocks: Vec<Block>,
        retriever: &mut BlockRetriever,
    ) -> anyhow::Result<()> {
        debug!("fetch_quorum_cert: qc={:?}", qc);
        let (mut pending, mut retrieve_qc) =
            self.take_valid_prefetched_prefix(&qc, prefetched_blocks);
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
        retriever.mark_current_epoch_fetched();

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
    in_flight_peers: Option<PeerInFlightTracker>,
    request_epoch: Option<u64>,
}

impl BlockRetriever {
    pub fn new(
        network: ConsensusNetworkSender, preferred_peer: Author,
    ) -> Self {
        Self {
            network,
            preferred_peer,
            in_flight_peers: None,
            request_epoch: None,
        }
    }

    pub fn with_in_flight_tracker(
        network: ConsensusNetworkSender, preferred_peer: Author,
        in_flight_peers: PeerInFlightTracker,
    ) -> Self {
        Self {
            network,
            preferred_peer,
            in_flight_peers: Some(in_flight_peers),
            request_epoch: None,
        }
    }

    pub fn with_in_flight_tracker_for_epoch(
        network: ConsensusNetworkSender, preferred_peer: Author,
        in_flight_peers: PeerInFlightTracker, epoch: u64,
    ) -> Self {
        Self {
            network,
            preferred_peer,
            in_flight_peers: Some(in_flight_peers),
            request_epoch: Some(epoch),
        }
    }

    pub fn mark_current_epoch_fetched(&self) {
        if self.request_epoch.is_none() {
            if let Some(tracker) = &self.in_flight_peers {
                tracker.set_current_epoch_fetched(true);
            }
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

    /// Retrieve the block for `ledger_info` together with its ancestors down to
    /// `stop_round` (exclusive) in large batches, eliminating the extra RTT of
    /// fetching the tip block separately before its ancestors.
    pub async fn retrieve_blocks_for_ledger_info(
        &mut self, ledger_info: &LedgerInfoWithSignatures, stop_round: Round,
        max_blocks: usize,
    ) -> anyhow::Result<Vec<Block>> {
        let initial_block_id = ledger_info.ledger_info().consensus_block_id();
        let initial_round = ledger_info.ledger_info().round();
        let all_peers = self.collect_peers();
        let all_peers = &all_peers;
        let network = &self.network;
        let preferred_peer = self.preferred_peer;
        let in_flight_peers = self.in_flight_peers.as_ref();
        let request_epoch = self.request_epoch;
        retrieve_blocks_chain(
            initial_block_id,
            initial_round,
            stop_round,
            max_blocks,
            |num_blocks, block_id| async move {
                request_block_with_fallback(
                    all_peers,
                    preferred_peer,
                    in_flight_peers,
                    request_epoch,
                    num_blocks,
                    block_id,
                    RETRIEVAL_MAX_TOTAL_WAIT,
                    |peer, batch_size, timeout| async move {
                        network
                            .request_block(
                                BlockRetrievalRequest::new(
                                    block_id,
                                    batch_size,
                                ),
                                peer,
                                timeout,
                            )
                            .await
                    },
                )
                .await
            },
        )
        .await
    }

    fn collect_peers(&self) -> Vec<AccountAddress> {
        self.network
            .network_sender()
            .protocol_handler
            .pos_peer_mapping
            .read()
            .keys()
            .filter(|p| **p != self.network.author)
            .map(Clone::clone)
            .collect()
    }

    async fn request_block(
        &mut self, num_blocks: u64, block_id: HashValue,
    ) -> anyhow::Result<Vec<Block>> {
        let all_peers = self.collect_peers();
        let network = &self.network;
        request_block_with_fallback(
            &all_peers,
            self.preferred_peer,
            self.in_flight_peers.as_ref(),
            self.request_epoch,
            num_blocks,
            block_id,
            RETRIEVAL_MAX_TOTAL_WAIT,
            |peer, batch_size, timeout| async move {
                network
                    .request_block(
                        BlockRetrievalRequest::new(block_id, batch_size),
                        peer,
                        timeout,
                    )
                    .await
            },
        )
        .await
        .map(|(blocks, _)| blocks)
    }
}

async fn retrieve_blocks_chain<F, Fut>(
    initial_block_id: HashValue, initial_round: Round, stop_round: Round,
    max_blocks: usize, mut fetch_batch: F,
) -> anyhow::Result<Vec<Block>>
where
    F: FnMut(u64, HashValue) -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<(Vec<Block>, u64)>>,
{
    let max_blocks = max_blocks.max(1);
    let mut blocks = Vec::new();
    let mut next_block_id = initial_block_id;
    let mut next_round = initial_round;
    let mut batch_size_cap = BLOCK_FETCH_BATCH_MAX_SIZE;

    while next_round > stop_round && blocks.len() < max_blocks {
        let remaining = (max_blocks - blocks.len()) as u64;
        let num_blocks = (next_round - stop_round)
            .min(batch_size_cap)
            .min(remaining)
            .max(1);
        let (mut batch, used_batch_size) =
            match fetch_batch(num_blocks, next_block_id).await {
                Ok(batch) => batch,
                Err(e) if !blocks.is_empty() => {
                    diem_debug!(
                        error = ?e,
                        next_block_id = next_block_id,
                        accumulated_blocks = blocks.len(),
                        "Follow-up batch fetch failed; returning verified prefix",
                    );
                    break;
                }
                Err(e) => return Err(e),
            };
        if used_batch_size < num_blocks {
            batch_size_cap = batch_size_cap.min(used_batch_size.max(1));
        }
        let last = match batch.last() {
            Some(block) => block,
            None => bail!(
                "retrieve_blocks_for_ledger_info received empty batch for {}",
                next_block_id
            ),
        };
        let last_round = last.round();
        let last_qc = last.quorum_cert().certified_block();
        let last_qc_round = last_qc.round();
        let last_qc_id = last_qc.id();
        blocks.append(&mut batch);

        if last_round <= stop_round
            || last_qc_round <= stop_round
            || last_qc_round >= next_round
        {
            break;
        }
        next_block_id = last_qc_id;
        next_round = last_qc_round;
    }

    if blocks.is_empty() {
        return fetch_batch(1, next_block_id)
            .await
            .map(|(blocks, _)| blocks);
    }
    Ok(blocks)
}

fn next_smaller_batch_size(current: u64) -> Option<u64> {
    (current > 1).then_some((current / 2).max(1))
}

async fn request_block_with_fallback<F, Fut>(
    all_peers: &[AccountAddress], preferred_peer: Author,
    in_flight_peers: Option<&PeerInFlightTracker>, request_epoch: Option<u64>,
    num_blocks: u64, block_id: HashValue, max_total_wait: Duration,
    mut fetch_from_peer: F,
) -> anyhow::Result<(Vec<Block>, u64)>
where
    F: FnMut(AccountAddress, u64, Duration) -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<BlockRetrievalResponse>>,
{
    let mut rpc_deadline: Option<tokio::time::Instant> = None;
    let mut current_batch_size = num_blocks.max(1);
    let mut id_not_found_peers: HashSet<AccountAddress> = HashSet::new();
    let mut total_attempts = 0_u32;
    let mut total_failures = 0_u32;

    loop {
        let mut peers: Vec<AccountAddress> = all_peers
            .iter()
            .copied()
            .filter(|p| !id_not_found_peers.contains(p))
            .collect();
        if peers.is_empty() {
            bail!(
                "Failed to fetch block {} in {} attempts: no more peers available",
                block_id,
                total_attempts
            );
        }

        let mut round_attempt = 0_u32;
        let mut size_failures = 0_u32;
        while !peers.is_empty() {
            if rpc_deadline.is_some_and(|d| tokio::time::Instant::now() >= d) {
                bail!(
                    "Failed to fetch block {} in {} attempts: retry budget {:?} exceeded",
                    block_id,
                    total_attempts,
                    max_total_wait
                );
            }
            let (peer, _lease) = match in_flight_peers {
                Some(tracker) => {
                    let preferred =
                        (round_attempt == 0).then_some(preferred_peer);
                    match tracker
                        .acquire_for_epoch(
                            preferred,
                            &mut peers,
                            all_peers.len(),
                            request_epoch,
                            rpc_deadline,
                        )
                        .await
                    {
                        Some((p, g)) => (p, Some(g)),
                        None if peers.is_empty() => break,
                        None => bail!(
                            "Failed to fetch block {} in {} attempts: retry budget {:?} exceeded",
                            block_id,
                            total_attempts,
                            max_total_wait
                        ),
                    }
                }
                None => (
                    pick_peer_from_list(
                        preferred_peer,
                        round_attempt,
                        &mut peers,
                    ),
                    None,
                ),
            };
            let deadline = *rpc_deadline.get_or_insert_with(|| {
                tokio::time::Instant::now() + max_total_wait
            });
            let remaining =
                deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                bail!(
                    "Failed to fetch block {} in {} attempts: retry budget {:?} exceeded",
                    block_id,
                    total_attempts,
                    max_total_wait
                );
            }
            let timeout =
                retrieval_timeout(total_failures + 1, current_batch_size)
                    .min(remaining);
            round_attempt += 1;
            total_attempts += 1;

            diem_debug!(
                LogSchema::new(LogEvent::RetrieveBlock).remote_peer(peer),
                block_id = block_id,
                batch_size = current_batch_size,
                "Fetching block, attempt {}",
                total_attempts
            );
            let response = match tokio::time::timeout_at(
                deadline,
                fetch_from_peer(peer, current_batch_size, timeout),
            )
            .await
            {
                Ok(response) => response,
                Err(_) => bail!(
                    "Failed to fetch block {} in {} attempts: retry budget {:?} exceeded",
                    block_id,
                    total_attempts,
                    max_total_wait
                ),
            };
            match response {
                Ok(result)
                    if result.status() == BlockRetrievalStatus::Succeeded =>
                {
                    return Ok((result.blocks().clone(), current_batch_size));
                }
                Ok(result)
                    if result.status() == BlockRetrievalStatus::IdNotFound =>
                {
                    id_not_found_peers.insert(peer);
                    diem_warn!(
                        remote_peer = peer,
                        block_id = block_id,
                        batch_size = current_batch_size,
                        "Peer reported IdNotFound for block, skipping on smaller retries",
                    );
                }
                Ok(result) => {
                    if let Some(tracker) = in_flight_peers {
                        tracker.mark_peer_failed(peer);
                    }
                    size_failures += 1;
                    total_failures += 1;
                    diem_warn!(
                        remote_peer = peer,
                        block_id = block_id,
                        batch_size = current_batch_size,
                        error = ?result.status(),
                        "Failed to fetch block, trying another peer",
                    );
                    if next_smaller_batch_size(current_batch_size).is_some()
                        && size_failures >= MAX_FAILURES_BEFORE_SHRINK
                    {
                        break;
                    }
                }
                Err(e) => {
                    if let Some(tracker) = in_flight_peers {
                        tracker.mark_peer_failed(peer);
                    }
                    size_failures += 1;
                    total_failures += 1;
                    diem_warn!(
                        remote_peer = peer,
                        block_id = block_id,
                        batch_size = current_batch_size,
                        error = %e,
                        "Failed to fetch block, trying another peer",
                    );
                    if next_smaller_batch_size(current_batch_size).is_some()
                        && size_failures >= MAX_FAILURES_BEFORE_SHRINK
                    {
                        break;
                    }
                }
            }
        }

        if rpc_deadline.map_or(true, |d| tokio::time::Instant::now() < d)
            && all_peers.iter().any(|p| !id_not_found_peers.contains(p))
        {
            if let Some(smaller) = next_smaller_batch_size(current_batch_size) {
                diem_warn!(
                    block_id = block_id,
                    failed_batch_size = current_batch_size,
                    next_batch_size = smaller,
                    "Failed to fetch block batch from all peers; retrying with smaller batch size",
                );
                current_batch_size = smaller;
                continue;
            }
        }
        if rpc_deadline.is_some_and(|d| tokio::time::Instant::now() >= d) {
            bail!(
                "Failed to fetch block {} in {} attempts: retry budget {:?} exceeded",
                block_id,
                total_attempts,
                max_total_wait
            );
        }
        bail!(
            "Failed to fetch block {} in {} attempts: no more peers available",
            block_id,
            total_attempts
        );
    }
}

fn pick_peer_from_list(
    preferred_peer: Author, attempt: u32, peers: &mut Vec<AccountAddress>,
) -> AccountAddress {
    assert!(!peers.is_empty(), "pick_peer on empty peer list");

    if attempt == 0 {
        if let Some(pos) = peers.iter().position(|p| *p == preferred_peer) {
            return peers.remove(pos);
        }
    }

    let peer_idx = rng().random_range(0..peers.len());
    peers.remove(peer_idx)
}

// Max timeout is 16s=RETRIEVAL_MAX_TIMEOUT
const RETRIEVAL_INITIAL_TIMEOUT: Duration = Duration::from_millis(1000);
const RETRIEVAL_BATCH_INITIAL_TIMEOUT: Duration = Duration::from_millis(3000);
const RETRIEVAL_BATCH_TIMEOUT_THRESHOLD: u64 = 4;
const RETRIEVAL_MAX_TIMEOUT: Duration = Duration::from_secs(16);
const RETRIEVAL_MAX_EXP: u32 = 4;
const RETRIEVAL_MAX_TOTAL_WAIT: Duration = Duration::from_secs(32);
const MAX_FAILURES_BEFORE_SHRINK: u32 = 2;
const PEER_FAILURE_COOLDOWN: Duration = Duration::from_secs(3);

/// Returns exponentially increasing timeout capped at `RETRIEVAL_MAX_TIMEOUT`.
/// Catch-up batches larger than `RETRIEVAL_BATCH_TIMEOUT_THRESHOLD` use
/// `RETRIEVAL_BATCH_INITIAL_TIMEOUT` as a floor on the standard backoff so
/// healthy WAN peers are not aborted prematurely (producing `RequestNotFound`
/// responses when replies arrive) while still reserving budget within
/// `RETRIEVAL_MAX_TOTAL_WAIT` to shrink down to smaller batches.
fn retrieval_timeout(attempt: u32, batch_size: u64) -> Duration {
    assert!(attempt > 0, "retrieval_timeout attempt can't be 0");
    let exp = RETRIEVAL_MAX_EXP.min(attempt - 1); // [0..RETRIEVAL_MAX_EXP]
    let timeout = RETRIEVAL_INITIAL_TIMEOUT
        .saturating_mul(2_u32.pow(exp))
        .min(RETRIEVAL_MAX_TIMEOUT);
    if batch_size > RETRIEVAL_BATCH_TIMEOUT_THRESHOLD {
        timeout.max(RETRIEVAL_BATCH_INITIAL_TIMEOUT)
    } else {
        timeout
    }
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
    use anyhow::format_err;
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

    struct RecordingPowHandler {
        waited: parking_lot::Mutex<Vec<cfx_types::H256>>,
    }

    impl RecordingPowHandler {
        fn new() -> Self {
            Self {
                waited: parking_lot::Mutex::new(Vec::new()),
            }
        }

        fn waited(&self) -> Vec<cfx_types::H256> { self.waited.lock().clone() }
    }

    #[async_trait::async_trait]
    impl pow_types::PowInterface for RecordingPowHandler {
        async fn next_pivot_decision(
            &self, _parent_decision: cfx_types::H256,
        ) -> Option<(u64, cfx_types::H256)> {
            None
        }

        fn validate_proposal_pivot_decision(
            &self, _parent_decision: cfx_types::H256,
            _me_decision: cfx_types::H256,
        ) -> bool {
            true
        }

        fn get_staking_events(
            &self, _parent_height: u64, _me_height: u64,
            _parent_decision: cfx_types::H256, _me_decision: cfx_types::H256,
        ) -> anyhow::Result<Vec<pow_types::StakingEvent>> {
            Ok(vec![])
        }

        async fn wait_for_initialization(&self, last_decision: cfx_types::H256) {
            self.waited.lock().push(last_decision);
        }

        fn is_normal_phase(&self) -> bool { false }
    }

    #[test]
    fn pick_peer_skips_disconnected_preferred_peer() {
        let p1 = AccountAddress::new([1u8; 32]);
        let p2 = AccountAddress::new([2u8; 32]);
        let dead = AccountAddress::new([9u8; 32]);

        // When preferred peer is online, attempt 0 picks it.
        let mut peers = vec![p1, p2];
        assert_eq!(pick_peer_from_list(p2, 0, &mut peers), p2);
        assert_eq!(peers, vec![p1]);

        // When preferred peer is disconnected, attempt 0 immediately picks an
        // active peer instead of returning the dead peer.
        let mut peers = vec![p1, p2];
        let picked = pick_peer_from_list(dead, 0, &mut peers);
        assert!(picked == p1 || picked == p2);
        assert_eq!(peers.len(), 1);
    }

    #[tokio::test]
    async fn peer_in_flight_tracker_avoids_same_peer_collision_and_releases_on_drop(
    ) -> anyhow::Result<()> {
        let p1 = AccountAddress::new([1u8; 32]);
        let p2 = AccountAddress::new([2u8; 32]);
        let tracker = PeerInFlightTracker::new();

        let mut c1 = vec![p1, p2];
        let (first, guard1) = tracker
            .acquire(Some(p1), &mut c1)
            .await
            .expect("first lease");
        assert_eq!(first, p1);
        assert!(tracker.is_in_flight(&p1));

        // Second concurrent acquire with the same preferred peer must pick p2.
        let mut c2 = vec![p1, p2];
        let (second, guard2) = tracker
            .acquire(Some(p1), &mut c2)
            .await
            .expect("second lease");
        assert_eq!(second, p2);
        assert!(tracker.is_in_flight(&p2));

        // Third acquire blocks until a guard is dropped.
        let tracker_clone = tracker.clone();
        let waiter = tokio::spawn(async move {
            let mut c3 = vec![p1, p2];
            tracker_clone.acquire(Some(p1), &mut c3).await.map(|(p, _)| p)
        });
        tokio::time::sleep(Duration::from_millis(15)).await;
        assert!(!waiter.is_finished());

        drop(guard1);
        let third = tokio::time::timeout(Duration::from_secs(1), waiter)
            .await??
            .expect("third lease");
        assert_eq!(third, p1);
        assert!(!tracker.is_in_flight(&p1));

        // Aborting a waiting task leaves the remaining lease untouched and
        // dropping guard2 releases it cleanly.
        let tracker_clone = tracker.clone();
        let abort_task = tokio::spawn(async move {
            let mut c4 = vec![p2];
            tracker_clone.acquire(Some(p2), &mut c4).await
        });
        tokio::time::sleep(Duration::from_millis(10)).await;
        abort_task.abort();
        let _ = abort_task.await;
        assert!(tracker.is_in_flight(&p2));
        drop(guard2);
        assert!(!tracker.is_in_flight(&p2));
        Ok(())
    }

    #[tokio::test]
    async fn peer_in_flight_tracker_prioritizes_current_epoch_and_limits_speculation(
    ) -> anyhow::Result<()> {
        let p1 = AccountAddress::new([1u8; 32]);
        let p2 = AccountAddress::new([2u8; 32]);

        // 1-peer case: reserve the single peer until current epoch is fetched,
        // allow epoch+1 while executing on CPU, and preempt speculation for
        // priority waiters.
        let tracker = PeerInFlightTracker::with_preferred_peer(10, p1);
        let t_spec11 = tracker.clone();
        let spec11 = tokio::spawn(async move {
            let mut c = vec![p1];
            t_spec11
                .acquire_for_epoch(Some(p1), &mut c, 1, Some(11), None)
                .await
        });
        tokio::time::sleep(Duration::from_millis(15)).await;
        assert!(!spec11.is_finished());

        let mut c10 = vec![p1];
        let (peer10, guard10) = tracker
            .acquire_for_epoch(Some(p1), &mut c10, 1, Some(10), None)
            .await
            .expect("current epoch gets single peer");
        assert_eq!(peer10, p1);

        drop(guard10);
        tracker.set_current_epoch_fetched(true);
        let (peer11, guard11) = tokio::time::timeout(Duration::from_secs(1), spec11)
            .await??
            .expect("epoch+1 wakes after current epoch fetched");
        assert_eq!(peer11, p1);

        let t_spec12 = tracker.clone();
        let spec12 = tokio::spawn(async move {
            let mut c = vec![p1];
            t_spec12
                .acquire_for_epoch(Some(p1), &mut c, 1, Some(12), None)
                .await
        });
        tokio::time::sleep(Duration::from_millis(15)).await;
        assert!(!spec12.is_finished());

        // Foreground priority waiter preempts speculative re-acquisition.
        let t_prio = tracker.clone();
        let prio_waiter = tokio::spawn(async move {
            let mut c = vec![p1];
            t_prio.acquire_for_epoch(Some(p1), &mut c, 1, None, None).await
        });
        tokio::time::sleep(Duration::from_millis(15)).await;
        assert!(!prio_waiter.is_finished());

        drop(guard11);
        let t_spec11_retry = tracker.clone();
        let spec11_retry = tokio::spawn(async move {
            let mut c = vec![p1];
            t_spec11_retry
                .acquire_for_epoch(Some(p1), &mut c, 1, Some(11), None)
                .await
        });
        let (prio_peer, prio_guard) =
            tokio::time::timeout(Duration::from_secs(1), prio_waiter)
                .await??
                .expect("priority waiter wins released lease");
        assert_eq!(prio_peer, p1);
        tokio::time::sleep(Duration::from_millis(15)).await;
        assert!(!spec11_retry.is_finished());

        // Promoting current epoch to 11 lets epoch 11 proceed once free.
        tracker.set_current_epoch(11, false);
        drop(prio_guard);
        let (promoted_peer, promoted_guard) =
            tokio::time::timeout(Duration::from_secs(1), spec11_retry)
                .await??
                .expect("promoted epoch 11 acquires peer");
        assert_eq!(promoted_peer, p1);
        spec12.abort();
        drop(promoted_guard);

        // 2-peer case: speculation uses spare peer p2, never p1 while current
        // epoch is fetching, and caps active speculative count at 1 spare slot.
        let tracker = PeerInFlightTracker::with_preferred_peer(10, p1);
        let mut c11 = vec![p1, p2];
        let (spec_peer, spec_guard) = tracker
            .acquire_for_epoch(Some(p1), &mut c11, 2, Some(11), None)
            .await
            .expect("speculative acquires spare peer");
        assert_eq!(spec_peer, p2);

        let t_spec12 = tracker.clone();
        let spec12 = tokio::spawn(async move {
            let mut c = vec![p1, p2];
            t_spec12
                .acquire_for_epoch(Some(p1), &mut c, 2, Some(12), None)
                .await
        });
        tokio::time::sleep(Duration::from_millis(15)).await;
        assert!(!spec12.is_finished());

        let mut c10 = vec![p1, p2];
        let (cur_peer, cur_guard) = tracker
            .acquire_for_epoch(Some(p1), &mut c10, 2, Some(10), None)
            .await
            .expect("current epoch gets preferred peer");
        assert_eq!(cur_peer, p1);

        spec12.abort();
        drop(cur_guard);
        drop(spec_guard);

        // Shrunk candidate list still uses original total_peers for spare cap.
        tracker.set_current_epoch_fetched(true);
        let mut shrunk = vec![p2];
        let (shrunk_peer, shrunk_guard) = tokio::time::timeout(
            Duration::from_secs(1),
            tracker.acquire_for_epoch(Some(p1), &mut shrunk, 2, Some(12), None),
        )
        .await?
        .expect("epoch+2 with shrunk candidates keeps spare slot from total_peers");
        assert_eq!(shrunk_peer, p2);
        drop(shrunk_guard);
        Ok(())
    }

    #[tokio::test]
    async fn request_block_shrinks_batch_size_and_skips_id_not_found_peers(
    ) -> anyhow::Result<()> {
        let p1 = AccountAddress::new([1u8; 32]);
        let p2 = AccountAddress::new([2u8; 32]);
        let block_id = HashValue::zero();

        // Oversized response: both peers reject > 60, succeed at <= 60.
        let calls = Arc::new(Mutex::new(Vec::<(AccountAddress, u64)>::new()));
        let calls_ref = Arc::clone(&calls);
        let res = request_block_with_fallback(
            &[p1, p2],
            p1,
            None,
            None,
            128,
            block_id,
            RETRIEVAL_MAX_TOTAL_WAIT,
            move |peer, batch_size, _timeout| {
                let calls = Arc::clone(&calls_ref);
                async move {
                    calls.lock().push((peer, batch_size));
                    if batch_size > 60 {
                        Err(format_err!("packet too large"))
                    } else {
                        Ok(BlockRetrievalResponse::new(
                            BlockRetrievalStatus::Succeeded,
                            vec![],
                        ))
                    }
                }
            },
        )
        .await;
        let (blocks, used_batch_size) = res?;
        assert!(blocks.is_empty());
        assert_eq!(used_batch_size, 32);
        assert_eq!(
            *calls.lock(),
            vec![
                (p1, 128),
                (p2, 128),
                (p1, 64),
                (p2, 64),
                (p1, 32),
            ]
        );

        // All IdNotFound: each peer queried once at 128, no shrinking.
        let calls = Arc::new(Mutex::new(Vec::<(AccountAddress, u64)>::new()));
        let calls_ref = Arc::clone(&calls);
        let res = request_block_with_fallback(
            &[p1, p2],
            p1,
            None,
            None,
            128,
            block_id,
            RETRIEVAL_MAX_TOTAL_WAIT,
            move |peer, batch_size, _timeout| {
                let calls = Arc::clone(&calls_ref);
                async move {
                    calls.lock().push((peer, batch_size));
                    Ok(BlockRetrievalResponse::new(
                        BlockRetrievalStatus::IdNotFound,
                        vec![],
                    ))
                }
            },
        )
        .await;
        assert!(res.is_err());
        assert_eq!(*calls.lock(), vec![(p1, 128), (p2, 128)]);

        // Mixed: p1 reports IdNotFound, p2 fails at 128 and succeeds at 64.
        let calls = Arc::new(Mutex::new(Vec::<(AccountAddress, u64)>::new()));
        let calls_ref = Arc::clone(&calls);
        let res = request_block_with_fallback(
            &[p1, p2],
            p1,
            None,
            None,
            128,
            block_id,
            RETRIEVAL_MAX_TOTAL_WAIT,
            move |peer, batch_size, _timeout| {
                let calls = Arc::clone(&calls_ref);
                async move {
                    calls.lock().push((peer, batch_size));
                    if peer == p1 {
                        Ok(BlockRetrievalResponse::new(
                            BlockRetrievalStatus::IdNotFound,
                            vec![],
                        ))
                    } else if batch_size > 64 {
                        Err(format_err!("packet too large"))
                    } else {
                        Ok(BlockRetrievalResponse::new(
                            BlockRetrievalStatus::Succeeded,
                            vec![],
                        ))
                    }
                }
            },
        )
        .await;
        let (blocks, used_batch_size) = res?;
        assert!(blocks.is_empty());
        assert_eq!(used_batch_size, 64);
        assert_eq!(*calls.lock(), vec![(p1, 128), (p2, 128), (p2, 64)]);

        // Tight total retry budget stops retrying across batch sizes.
        let calls = Arc::new(Mutex::new(Vec::<(AccountAddress, u64)>::new()));
        let calls_ref = Arc::clone(&calls);
        let res = request_block_with_fallback(
            &[p1, p2],
            p1,
            None,
            None,
            128,
            block_id,
            Duration::from_millis(30),
            move |peer, batch_size, _timeout| {
                let calls = Arc::clone(&calls_ref);
                async move {
                    calls.lock().push((peer, batch_size));
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    Err(format_err!("timeout"))
                }
            },
        )
        .await;
        assert!(res.is_err());
        assert!(calls.lock().len() <= 3);
        Ok(())
    }

    #[tokio::test]
    async fn request_block_fallback_with_timeouts_and_scheduling_wait(
    ) -> anyhow::Result<()> {
        let peers: Vec<AccountAddress> =
            (1u8..=6).map(|i| AccountAddress::new([i; 32])).collect();
        let p1 = peers[0];
        let block_id = HashValue::zero();

        // 1. Six peers failing on batch_size > 60 shrink after 2 failures per
        // size while preserving timeout backoff across shrinks, succeeding at 32.
        let calls = Arc::new(Mutex::new(Vec::<(u64, Duration)>::new()));
        let calls_ref = Arc::clone(&calls);
        let res = request_block_with_fallback(
            &peers,
            p1,
            None,
            None,
            128,
            block_id,
            RETRIEVAL_MAX_TOTAL_WAIT,
            move |_peer, batch_size, timeout| {
                let calls = Arc::clone(&calls_ref);
                async move {
                    calls.lock().push((batch_size, timeout));
                    if batch_size > 60 {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        Err(format_err!("timeout"))
                    } else {
                        Ok(BlockRetrievalResponse::new(
                            BlockRetrievalStatus::Succeeded,
                            vec![],
                        ))
                    }
                }
            },
        )
        .await;
        let (_blocks, used_batch_size) = res?;
        assert_eq!(used_batch_size, 32);
        assert_eq!(
            *calls.lock(),
            vec![
                (128, retrieval_timeout(1, 128)),
                (128, retrieval_timeout(2, 128)),
                (64, retrieval_timeout(3, 64)),
                (64, retrieval_timeout(4, 64)),
                (32, retrieval_timeout(5, 32)),
            ]
        );

        // 2. timeout_at enforces the absolute retry deadline even if the RPC
        // ignores the supplied timeout, and releases the peer lease on expiry.
        let tracker = PeerInFlightTracker::new();
        let budget = Duration::from_millis(80);
        let started = tokio::time::Instant::now();
        let res = request_block_with_fallback(
            &[p1],
            p1,
            Some(&tracker),
            None,
            128,
            block_id,
            budget,
            move |_peer, _batch_size, timeout| async move {
                assert!(timeout <= budget);
                tokio::time::sleep(Duration::from_secs(10)).await;
                Ok(BlockRetrievalResponse::new(
                    BlockRetrievalStatus::Succeeded,
                    vec![],
                ))
            },
        )
        .await;
        assert!(res.is_err());
        assert!(started.elapsed() < Duration::from_millis(250));
        assert!(!tracker.is_in_flight(&p1));

        // 3. Speculative scheduling wait longer than max_total_wait does not
        // consume the RPC retry budget.
        let tracker = PeerInFlightTracker::with_preferred_peer(10, p1);
        let mut c10 = vec![p1];
        let (_peer10, guard10) = tracker
            .acquire_for_epoch(Some(p1), &mut c10, 1, Some(10), None)
            .await
            .expect("epoch 10 acquires p1");
        let tracker_spec = tracker.clone();
        let calls = Arc::new(Mutex::new(Vec::<u64>::new()));
        let calls_ref = Arc::clone(&calls);
        let spec_task = tokio::spawn(async move {
            request_block_with_fallback(
                &[p1],
                p1,
                Some(&tracker_spec),
                Some(11),
                128,
                block_id,
                Duration::from_millis(60),
                move |_peer, batch_size, _timeout| {
                    let calls = Arc::clone(&calls_ref);
                    async move {
                        calls.lock().push(batch_size);
                        if batch_size > 64 {
                            tokio::time::sleep(Duration::from_millis(10)).await;
                            Err(format_err!("timeout"))
                        } else {
                            Ok(BlockRetrievalResponse::new(
                                BlockRetrievalStatus::Succeeded,
                                vec![],
                            ))
                        }
                    }
                },
            )
            .await
        });
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(!spec_task.is_finished());
        drop(guard10);
        tracker.set_current_epoch_fetched(true);
        let (res, used_batch_size) =
            tokio::time::timeout(Duration::from_secs(1), spec_task).await???;
        assert!(res.is_empty());
        assert_eq!(used_batch_size, 64);
        assert_eq!(*calls.lock(), vec![128, 64]);

        // 4. In-retry peer acquisition respects Some(deadline) promptly.
        let tracker = PeerInFlightTracker::with_preferred_peer(10, p1);
        let mut c10 = vec![p1];
        let (_peer10, _guard10) = tracker
            .acquire_for_epoch(Some(p1), &mut c10, 1, Some(10), None)
            .await
            .expect("epoch 10 holds p1");
        let started = tokio::time::Instant::now();
        let deadline = started + Duration::from_millis(80);
        let mut c11 = vec![p1];
        let acquired = tracker
            .acquire_for_epoch(Some(p1), &mut c11, 1, Some(11), Some(deadline))
            .await;
        assert!(acquired.is_none());
        let elapsed = started.elapsed();
        assert!(elapsed >= Duration::from_millis(70));
        assert!(elapsed < Duration::from_millis(250));
        Ok(())
    }

    #[tokio::test]
    async fn retrieve_blocks_chain_carries_fallback_cap_and_preserves_prefix(
    ) -> anyhow::Result<()> {
        let (nodes, committee, signers) = make_validators();
        let builder = make_test_node(&nodes, &committee)?;
        let (blocks, _qcs) = build_epoch_chain(&signers, &builder)?;
        let descending: Vec<Block> = blocks.into_iter().rev().collect();
        assert!(descending.len() >= 5);
        let tip = &descending[0];
        let tip_id = tip.id();
        let tip_round = tip.round();

        // 1. Reduced used_batch_size after fallback is carried forward as a cap.
        let requested = Arc::new(Mutex::new(Vec::<u64>::new()));
        let req_ref = Arc::clone(&requested);
        let by_id: HashMap<HashValue, usize> = descending
            .iter()
            .enumerate()
            .map(|(idx, b)| (b.id(), idx))
            .collect();
        let chain_a = descending.clone();
        let fetched = retrieve_blocks_chain(
            tip_id,
            tip_round,
            0,
            descending.len(),
            move |num_blocks, block_id| {
                req_ref.lock().push(num_blocks);
                let idx = by_id[&block_id];
                let used = if idx == 0 {
                    2.min(num_blocks)
                } else {
                    num_blocks
                };
                let take = if idx == 0 {
                    1
                } else {
                    (used as usize).min(chain_a.len() - idx)
                };
                let batch = chain_a[idx..idx + take].to_vec();
                async move { Ok((batch, used)) }
            },
        )
        .await?;
        assert_eq!(fetched.len(), descending.len());
        let reqs = requested.lock().clone();
        assert_eq!(reqs[0], tip_round);
        assert!(reqs.len() >= 3);
        assert!(reqs[1..].iter().all(|&r| r <= 2));

        // 2. Short response without fallback (used_batch_size == requested) does
        // not lower batch_size_cap.
        let requested = Arc::new(Mutex::new(Vec::<u64>::new()));
        let req_ref = Arc::clone(&requested);
        let chain_b = descending.clone();
        let by_id_b: HashMap<HashValue, usize> = chain_b
            .iter()
            .enumerate()
            .map(|(idx, b)| (b.id(), idx))
            .collect();
        let fetched = retrieve_blocks_chain(
            tip_id,
            tip_round,
            0,
            chain_b.len(),
            move |num_blocks, block_id| {
                req_ref.lock().push(num_blocks);
                let idx = by_id_b[&block_id];
                let take = if idx == 0 { 1 } else { chain_b.len() - idx };
                let batch = chain_b[idx..idx + take].to_vec();
                async move { Ok((batch, num_blocks)) }
            },
        )
        .await?;
        assert_eq!(fetched.len(), descending.len());
        assert_eq!(*requested.lock(), vec![tip_round, tip_round - 1]);

        // 3. Follow-up error returns the accumulated verified prefix.
        let tip_clone = tip.clone();
        let fetched = retrieve_blocks_chain(
            tip_id,
            tip_round,
            0,
            descending.len(),
            move |num_blocks, block_id| {
                let tip_clone = tip_clone.clone();
                async move {
                    if block_id == tip_id {
                        Ok((vec![tip_clone], num_blocks))
                    } else {
                        Err(format_err!("follow-up failed"))
                    }
                }
            },
        )
        .await?;
        assert_eq!(fetched.len(), 1);
        assert_eq!(fetched[0].id(), tip_id);
        Ok(())
    }

    #[tokio::test]
    async fn prefetched_catch_up_matches_per_block_state_and_handles_mismatches(
    ) -> anyhow::Result<()> {
        let (nodes, committee, signers) = make_validators();
        let builder = make_test_node(&nodes, &committee)?;
        let (blocks, qcs) = build_epoch_chain(&signers, &builder)?;

        let ref_node = make_test_node(&nodes, &committee)?;
        let batch_node = make_test_node(&nodes, &committee)?;
        let last_qc = qcs.last().unwrap().clone();
        let full_prefetched: Vec<Block> =
            blocks.iter().rev().cloned().collect();

        // Reference: per-block catch-up + caller's final commit.
        ref_node
            .block_store
            .insert_catch_up_blocks_and_qc_with_batch_size(
                full_prefetched.clone(),
                last_qc.clone(),
                1,
            )
            .await?;
        if ref_node.block_store.root().round() < last_qc.commit_info().round() {
            ref_node
                .block_store
                .commit(last_qc.ledger_info().clone())
                .await?;
        }

        // Valid full prefetched prefix needs zero follow-up fetches (resume QC
        // is already at round 0).
        let (prefix, resume_qc) = batch_node
            .block_store
            .take_valid_prefetched_prefix(&last_qc, full_prefetched.clone());
        assert_eq!(prefix.len(), blocks.len());
        assert_eq!(
            resume_qc.certified_block().round(),
            batch_node.block_store.root().round()
        );

        // Partial prefetched chain with a mismatched block stops cleanly before
        // the mismatch so caller resumes fetching from the last valid block.
        let mut corrupted = full_prefetched.clone();
        corrupted[2] = full_prefetched[0].clone();
        let (partial_prefix, partial_resume_qc) = batch_node
            .block_store
            .take_valid_prefetched_prefix(&last_qc, corrupted);
        assert_eq!(partial_prefix.len(), 2);
        assert_eq!(
            partial_resume_qc.certified_block().id(),
            partial_prefix[1].parent_id()
        );

        // Execute the validated prefix + caller's final commit and verify full
        // DB/PosState parity.
        batch_node
            .block_store
            .insert_catch_up_blocks_and_qc(prefix, last_qc.clone())
            .await?;
        if batch_node.block_store.root().round() < last_qc.commit_info().round()
        {
            batch_node
                .block_store
                .commit(last_qc.ledger_info().clone())
                .await?;
        }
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
        let tip_id = last_qc.commit_info().id();
        assert_eq!(
            bcs::to_bytes(&batch_node.ledger.get_pos_state(&tip_id)?)?,
            bcs::to_bytes(&ref_node.ledger.get_pos_state(&tip_id)?)?
        );

        // Verify wait_for_pow gating via RecordingPowHandler.
        let pow = Arc::new(RecordingPowHandler::new());
        let pow_node_dir = TempDir::new()?;
        let pow_cdb = Arc::new(ConsensusDB::new(&pow_node_dir));
        let (pow_ledger, pow_db) = DbReaderWriter::wrap(PosLedgerDB::open(
            &pow_node_dir,
            false,
            Default::default(),
        )?);
        maybe_bootstrap(
            &pow_db,
            Some(Default::default()),
            vec![],
            nodes.to_vec(),
            committee.to_vec(),
        )?;
        let genesis_li = pow_ledger.get_latest_ledger_info()?;
        let genesis_block =
            Block::make_genesis_block_from_ledger_info(genesis_li.ledger_info());
        let genesis_qc = QuorumCert::certificate_for_genesis_from_ledger_info(
            genesis_li.ledger_info(),
            genesis_block.id(),
        );
        pow_cdb.save_blocks_and_quorum_certificates(
            vec![genesis_block],
            vec![genesis_qc],
        )?;
        let pow_storage =
            Arc::new(CountingStorage::new(pow_cdb.clone(), pow_ledger.clone()));
        let pow_executor = Executor::new(
            Arc::new(CachedPosLedgerDB::new(pow_db)),
            pow.clone(),
            pow_cdb,
        );
        let pow_store = BlockStore::new(
            pow_storage.clone(),
            pow_storage.recover(),
            Arc::new(CountingStateComputer::new(pow_executor)),
            100,
            Arc::new(SimulatedTimeService::new()),
            pow.clone(),
        );
        let expected_hash = last_qc
            .ledger_info()
            .ledger_info()
            .pivot_decision()
            .expect("pivot decision present")
            .block_hash;
        pow_store.maybe_wait_for_pow(last_qc.ledger_info()).await;
        assert_eq!(pow.waited(), vec![expected_hash]);
        Ok(())
    }

    #[test]
    fn retrieval_timeout_scales_for_large_batches() {
        for small in [1, 2, 4] {
            assert_eq!(retrieval_timeout(1, small), Duration::from_secs(1));
            assert_eq!(retrieval_timeout(2, small), Duration::from_secs(2));
            assert_eq!(retrieval_timeout(3, small), Duration::from_secs(4));
            assert_eq!(retrieval_timeout(4, small), Duration::from_secs(8));
            assert_eq!(retrieval_timeout(5, small), Duration::from_secs(16));
            assert_eq!(retrieval_timeout(10, small), Duration::from_secs(16));
        }
        for large in [5, 60, 128] {
            assert_eq!(retrieval_timeout(1, large), Duration::from_secs(3));
            assert_eq!(retrieval_timeout(2, large), Duration::from_secs(3));
            assert_eq!(retrieval_timeout(3, large), Duration::from_secs(4));
            assert_eq!(retrieval_timeout(4, large), Duration::from_secs(8));
            assert_eq!(retrieval_timeout(5, large), Duration::from_secs(16));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn request_block_fallback_recovers_at_32_after_full_timeouts(
    ) -> anyhow::Result<()> {
        let peers: Vec<AccountAddress> =
            (1u8..=6).map(|i| AccountAddress::new([i; 32])).collect();
        let p1 = peers[0];
        let block_id = HashValue::zero();
        let calls = Arc::new(Mutex::new(Vec::<(u64, Duration)>::new()));
        let calls_ref = Arc::clone(&calls);

        let (_blocks, used_batch_size) = request_block_with_fallback(
            &peers,
            p1,
            None,
            None,
            128,
            block_id,
            RETRIEVAL_MAX_TOTAL_WAIT,
            move |_peer, batch_size, timeout| {
                let calls = Arc::clone(&calls_ref);
                async move {
                    calls.lock().push((batch_size, timeout));
                    if batch_size > 60 {
                        tokio::time::sleep(timeout).await;
                        Err(format_err!("timeout"))
                    } else {
                        Ok(BlockRetrievalResponse::new(
                            BlockRetrievalStatus::Succeeded,
                            vec![],
                        ))
                    }
                }
            },
        )
        .await?;

        assert_eq!(used_batch_size, 32);
        assert_eq!(
            *calls.lock(),
            vec![
                (128, Duration::from_secs(3)),
                (128, Duration::from_secs(3)),
                (64, Duration::from_secs(4)),
                (64, Duration::from_secs(8)),
                (32, Duration::from_secs(14)),
            ]
        );
        Ok(())
    }

    #[tokio::test]
    async fn peer_tracker_soft_cooldown_prefers_healthy_and_falls_back(
    ) -> anyhow::Result<()> {
        let p1 = AccountAddress::new([1u8; 32]);
        let p2 = AccountAddress::new([2u8; 32]);
        let tracker = PeerInFlightTracker::with_preferred_peer(10, p1);
        tracker.mark_peer_failed_for(p1, Duration::from_secs(5));

        // Priority acquisition skips cooling preferred peer p1 for healthy p2.
        let mut candidates = vec![p1, p2];
        let (picked, guard) = tracker
            .acquire_for_epoch(Some(p1), &mut candidates, 2, Some(10), None)
            .await
            .expect("should pick healthy peer");
        assert_eq!(picked, p2);
        drop(guard);

        // Speculative acquisition (after current epoch fetched) also prefers
        // healthy p2 even when p1 is preferred.
        tracker.set_current_epoch_fetched(true);
        let mut candidates = vec![p1, p2];
        let (picked, guard) = tracker
            .acquire_for_epoch(Some(p1), &mut candidates, 2, Some(11), None)
            .await
            .expect("speculative should pick healthy peer");
        assert_eq!(picked, p2);
        drop(guard);

        // When all candidates are cooling, soft fallback still succeeds.
        tracker.mark_peer_failed_for(p2, Duration::from_secs(5));
        let mut candidates = vec![p1, p2];
        let (picked, guard) = tracker
            .acquire_for_epoch(Some(p1), &mut candidates, 2, Some(10), None)
            .await
            .expect("should fall back when all peers cooling");
        assert_eq!(picked, p1);
        drop(guard);

        let mut candidates = vec![p1, p2];
        let (picked, guard) = tracker
            .acquire_for_epoch(Some(p1), &mut candidates, 2, Some(11), None)
            .await
            .expect("speculative should fall back when all peers cooling");
        assert_eq!(picked, p1);
        drop(guard);

        // request_block_with_fallback marks failing peer in cooldown before
        // releasing its lease.
        let tracker = PeerInFlightTracker::with_preferred_peer(20, p1);
        let block_id = HashValue::zero();
        let attempted = Arc::new(Mutex::new(Vec::<AccountAddress>::new()));
        let attempted_ref = Arc::clone(&attempted);
        let (_blocks, _used) = request_block_with_fallback(
            &[p1, p2],
            p1,
            Some(&tracker),
            Some(20),
            60,
            block_id,
            Duration::from_secs(5),
            move |peer, _batch_size, _timeout| {
                let attempted = Arc::clone(&attempted_ref);
                async move {
                    attempted.lock().push(peer);
                    if peer == p1 {
                        Err(format_err!("simulated rpc timeout"))
                    } else {
                        Ok(BlockRetrievalResponse::new(
                            BlockRetrievalStatus::Succeeded,
                            vec![],
                        ))
                    }
                }
            },
        )
        .await?;
        assert_eq!(*attempted.lock(), vec![p1, p2]);
        assert!(tracker
            .state
            .lock()
            .cooldown_until
            .contains_key(&p1));

        // Next acquisition immediately steers away from p1.
        let mut candidates = vec![p1, p2];
        let (picked, _guard) = tracker
            .acquire_for_epoch(Some(p1), &mut candidates, 2, Some(20), None)
            .await
            .expect("should steer away from cooled p1");
        assert_eq!(picked, p2);
        Ok(())
    }
}
